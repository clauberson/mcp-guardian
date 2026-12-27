//! Operation-bound approval authority for the trusted decision path.
//!
//! Unlike [`crate::approval`], this module computes and owns the exact
//! operation binding: callers never supply a parameter digest or timestamp.
//! The approver identity is bound when the authority is constructed, not on
//! each approval call. Despite the name, this is still an in-process fixture
//! authority: it neither authenticates a human nor exposes an IPC/UI surface.
//! No secrets or raw parameter values are logged or persisted.
use crate::mediation::MAX_FRAME;
use crate::protocol::RequestId;
use crate::{valid_id, Finding, Mode};
use std::collections::BTreeMap;
use std::time::Instant;

pub const MAX_TTL_SECONDS: u64 = 120;
const MAX_PENDING: usize = 64;

/// Monotonic time source owned by the authority. Whole-second granularity may
/// shorten a TTL by less than one second, but never extends it.
pub trait Clock {
    fn tick(&self) -> u64;
}

/// Production clock facade. Callers cannot inject timestamps into the ledger.
#[derive(Debug)]
pub struct MonotonicClock {
    started: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self { started: Instant::now() }
    }
}

impl Clock for MonotonicClock {
    fn tick(&self) -> u64 {
        self.started.elapsed().as_secs()
    }
}

/// Deterministic clock for synthetic tests; no sleeping or wall-clock input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyntheticClock {
    tick: u64,
}

impl SyntheticClock {
    pub fn new(tick: u64) -> Self {
        Self { tick }
    }

    pub fn set(&mut self, tick: u64) {
        self.tick = tick;
    }

    pub fn advance(&mut self, seconds: u64) {
        self.tick = self.tick.saturating_add(seconds);
    }
}

impl Clock for SyntheticClock {
    fn tick(&self) -> u64 {
        self.tick
    }
}

/// Identity fixed at construction from trusted configuration. It is not a
/// credential: real human authentication belongs to a separately reviewed
/// transport/UI boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproverIdentity {
    id: String,
}

impl ApproverIdentity {
    pub fn new(id: &str) -> Result<Self, TrustedError> {
        if valid_id(id) {
            Ok(Self { id: id.to_owned() })
        } else {
            Err(TrustedError::InvalidApprover)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.id
    }
}

/// The exact operation an approval is bound to. `parameters` must be the
/// canonical bytes derived by the trusted caller, never attacker-supplied
/// display text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation<'a> {
    pub principal: &'a str,
    pub session: &'a str,
    pub server: &'a str,
    pub tool: &'a str,
    pub request_id: RequestId,
    pub parameters: &'a [u8],
    pub destination: &'a str,
    pub policy_revision: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnedOperation {
    principal: String,
    session: String,
    server: String,
    tool: String,
    request_id: RequestId,
    parameters: Vec<u8>,
    destination: String,
    policy_revision: String,
}

impl OwnedOperation {
    fn new(op: &Operation<'_>) -> Self {
        Self {
            principal: op.principal.to_owned(),
            session: op.session.to_owned(),
            server: op.server.to_owned(),
            tool: op.tool.to_owned(),
            request_id: op.request_id.clone(),
            parameters: op.parameters.to_vec(),
            destination: op.destination.to_owned(),
            policy_revision: op.policy_revision.to_owned(),
        }
    }

    fn borrowed(&self) -> Operation<'_> {
        Operation {
            principal: &self.principal,
            session: &self.session,
            server: &self.server,
            tool: &self.tool,
            request_id: self.request_id.clone(),
            parameters: &self.parameters,
            destination: &self.destination,
            policy_revision: &self.policy_revision,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustedError {
    InvalidApprover,
    InvalidOperation,
    TooLarge,
    NotEligible,
    InvalidLifetime,
    Capacity,
    ClockRegression,
    InvalidTicket,
    Mismatch,
    NotApproved,
    Exhausted,
}

struct Pending {
    operation: OwnedOperation,
    expires: u64,
    approved: bool,
}

fn validate(op: &Operation<'_>) -> Result<(), TrustedError> {
    if ![op.principal, op.session, op.server, op.tool, op.destination, op.policy_revision]
        .iter()
        .all(|v| valid_id(v))
    {
        return Err(TrustedError::InvalidOperation);
    }
    if op.parameters.len() > MAX_FRAME {
        return Err(TrustedError::TooLarge);
    }
    Ok(())
}

/// Owns pending approvals, the clock and the approver identity. Tickets are
/// local state handles, not bearer credentials. A successful authorization is
/// a decision in this fixture model, never runtime execution permission.
pub struct TrustedApprovals<C: Clock = MonotonicClock> {
    clock: C,
    approver: ApproverIdentity,
    last_tick: u64,
    next: u64,
    pending: BTreeMap<u64, Pending>,
}

impl<C: Clock> TrustedApprovals<C> {
    pub fn new(approver: &str, clock: C) -> Result<Self, TrustedError> {
        Ok(Self {
            approver: ApproverIdentity::new(approver)?,
            clock,
            last_tick: 0,
            next: 0,
            pending: BTreeMap::new(),
        })
    }

    pub fn approver(&self) -> &str {
        self.approver.as_str()
    }

    /// Exposed for deterministic synthetic clocks only. Production callers
    /// must not substitute or manipulate the time source after construction.
    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    fn advance(&mut self, now: u64) -> Result<(), TrustedError> {
        if now < self.last_tick {
            self.pending.clear();
            self.last_tick = now;
            return Err(TrustedError::ClockRegression);
        }
        self.last_tick = now;
        self.pending.retain(|_, p| now < p.expires);
        Ok(())
    }

    /// Bind a pending request to the exact operation. Only INTERACTIVE plus a
    /// `require_approval` finding is eligible; deny/unknown/lockdown cannot be
    /// turned into an approval request.
    pub fn request(
        &mut self,
        mode: Mode,
        finding: Finding,
        op: &Operation<'_>,
        ttl_seconds: u64,
    ) -> Result<u64, TrustedError> {
        let now = self.clock.tick();
        self.advance(now)?;
        if mode != Mode::Interactive || finding != Finding::ApprovalRequired {
            return Err(TrustedError::NotEligible);
        }
        validate(op)?;
        if ttl_seconds == 0 || ttl_seconds > MAX_TTL_SECONDS {
            return Err(TrustedError::InvalidLifetime);
        }
        let expires = now.checked_add(ttl_seconds).ok_or(TrustedError::InvalidLifetime)?;
        if self.pending.len() >= MAX_PENDING {
            return Err(TrustedError::Capacity);
        }
        let id = self.next.checked_add(1).ok_or(TrustedError::Exhausted)?;
        self.next = id;
        self.pending.insert(
            id,
            Pending { operation: OwnedOperation::new(op), expires, approved: false },
        );
        Ok(id)
    }

    /// Record the configured approver's positive decision. No identity is
    /// accepted from the caller of this method.
    pub fn approve(&mut self, ticket: u64) -> Result<(), TrustedError> {
        let now = self.clock.tick();
        self.advance(now)?;
        let entry = self.pending.get_mut(&ticket).ok_or(TrustedError::InvalidTicket)?;
        entry.approved = true;
        Ok(())
    }

    /// Explicit negative decision, including cancellation of an earlier
    /// approval that has not been consumed yet.
    pub fn reject(&mut self, ticket: u64) -> Result<(), TrustedError> {
        let now = self.clock.tick();
        self.advance(now)?;
        self.pending.remove(&ticket).ok_or(TrustedError::InvalidTicket)?;
        Ok(())
    }

    /// Atomic consume: the ticket is removed before any check, so a mismatch
    /// or an error cannot be retried. `mode`, `finding` and `op` must be
    /// re-derived immediately before forwarding.
    pub fn authorize(
        &mut self,
        ticket: u64,
        mode: Mode,
        finding: Finding,
        op: &Operation<'_>,
    ) -> Result<(), TrustedError> {
        let now = self.clock.tick();
        self.advance(now)?;
        let entry = self.pending.remove(&ticket).ok_or(TrustedError::InvalidTicket)?;
        if mode != Mode::Interactive || finding != Finding::ApprovalRequired {
            return Err(TrustedError::NotEligible);
        }
        if entry.operation.borrowed() != op.clone() {
            return Err(TrustedError::Mismatch);
        }
        if !entry.approved {
            return Err(TrustedError::NotApproved);
        }
        Ok(())
    }

    /// True while a ticket for this request is still held, i.e. approved or
    /// pending approval but not yet forwarded. Used to reject server responses
    /// that arrive before the corresponding request reached the downstream.
    pub fn has_pending_request(&self, id: &RequestId) -> bool {
        self.pending.values().any(|p| p.operation.request_id == *id)
    }

    pub fn revoke_session(&mut self, principal: &str, session: &str) {
        self.pending.retain(|_, p| {
            !(p.operation.principal == principal && p.operation.session == session)
        });
    }

    pub fn revoke_revision(&mut self, revision: &str) {
        self.pending.retain(|_, p| p.operation.policy_revision != revision);
    }

    pub fn revoke_all(&mut self) {
        self.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op() -> Operation<'static> {
        Operation {
            principal: "operator",
            session: "session1",
            server: "demo",
            tool: "fixture",
            request_id: RequestId::Integer(2),
            parameters: b"{\"token\":\"synthetic\"}",
            destination: "local",
            policy_revision: "rev1",
        }
    }

    fn setup() -> TrustedApprovals<SyntheticClock> {
        TrustedApprovals::new("operator", SyntheticClock::new(1)).unwrap()
    }

    fn request(a: &mut TrustedApprovals<SyntheticClock>) -> u64 {
        a.request(Mode::Interactive, Finding::ApprovalRequired, &op(), 10).unwrap()
    }

    #[test]
    fn approval_is_single_use_and_consumed_even_on_mismatch() {
        let mut a = setup();
        let ticket = request(&mut a);
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::NotApproved));
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()), Ok(()));
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        let changed = Operation { tool: "other", ..op() };
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &changed),
            Err(TrustedError::Mismatch));
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
    }

    #[test]
    fn every_operation_field_is_bound() {
        let changed = [
            Operation { principal: "other", ..op() },
            Operation { session: "other", ..op() },
            Operation { server: "other", ..op() },
            Operation { tool: "other", ..op() },
            Operation { request_id: RequestId::Integer(3), ..op() },
            Operation { parameters: b"{\"token\":\"changed\"}", ..op() },
            Operation { destination: "other", ..op() },
            Operation { policy_revision: "rev2", ..op() },
        ];
        for current in changed {
            let mut a = setup();
            let ticket = request(&mut a);
            a.approve(ticket).unwrap();
            assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &current),
                Err(TrustedError::Mismatch));
        }
    }

    #[test]
    fn non_eligible_modes_and_findings_are_rejected() {
        for (mode, finding) in [
            (Mode::Interactive, Finding::Deny),
            (Mode::Interactive, Finding::Unknown),
            (Mode::Interactive, Finding::Allow),
            (Mode::Enforce, Finding::ApprovalRequired),
            (Mode::Lockdown, Finding::ApprovalRequired),
            (Mode::Observe, Finding::ApprovalRequired),
            (Mode::Simulate, Finding::ApprovalRequired),
        ] {
            let mut a = setup();
            assert_eq!(a.request(mode, finding, &op(), 10), Err(TrustedError::NotEligible));
            let ticket = request(&mut a);
            a.approve(ticket).unwrap();
            assert_eq!(a.authorize(ticket, mode, finding, &op()), Err(TrustedError::NotEligible));
        }
    }

    #[test]
    fn invalid_operation_lifetime_and_approver_are_rejected() {
        assert_eq!(TrustedApprovals::new("bad id", SyntheticClock::new(1)).map(|_| ()),
            Err(TrustedError::InvalidApprover));
        let mut a = setup();
        assert_eq!(a.request(Mode::Interactive, Finding::ApprovalRequired, &op(), 0),
            Err(TrustedError::InvalidLifetime));
        assert_eq!(a.request(Mode::Interactive, Finding::ApprovalRequired, &op(), MAX_TTL_SECONDS + 1),
            Err(TrustedError::InvalidLifetime));
        let invalid = Operation { session: "bad id", ..op() };
        assert_eq!(a.request(Mode::Interactive, Finding::ApprovalRequired, &invalid, 10),
            Err(TrustedError::InvalidOperation));
        let oversized = vec![0; MAX_FRAME + 1];
        let large = Operation { parameters: &oversized, ..op() };
        assert_eq!(a.request(Mode::Interactive, Finding::ApprovalRequired, &large, 10),
            Err(TrustedError::TooLarge));
    }

    #[test]
    fn expired_and_regressed_tickets_are_not_authorizable() {
        let mut a = setup();
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        a.clock_mut().advance(11);
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        a.clock_mut().set(1);
        assert_eq!(a.approve(ticket), Err(TrustedError::ClockRegression));
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
    }

    #[test]
    fn revocation_and_rejection_invalidate_even_approved_tickets() {
        let mut a = setup();
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        a.revoke_revision("rev1");
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        a.revoke_session("operator", "session1");
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        a.reject(ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        a.revoke_all();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
    }

    #[test]
    fn session_revocation_is_scoped_to_the_exact_principal_pair() {
        let mut a = setup();
        let ticket = request(&mut a);
        let other = Operation { principal: "other", ..op() };
        let other_ticket = a.request(Mode::Interactive, Finding::ApprovalRequired, &other, 10).unwrap();
        let another = Operation { session: "session2", ..op() };
        let another_ticket = a.request(Mode::Interactive, Finding::ApprovalRequired, &another, 10).unwrap();
        a.revoke_session("operator", "session1");
        a.approve(other_ticket).unwrap();
        a.approve(another_ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        assert_eq!(a.authorize(other_ticket, Mode::Interactive, Finding::ApprovalRequired, &other), Ok(()));
        assert_eq!(a.authorize(another_ticket, Mode::Interactive, Finding::ApprovalRequired, &another), Ok(()));
    }

    #[test]
    fn revision_revocation_is_scoped_to_the_named_revision() {
        let mut a = setup();
        let ticket = request(&mut a);
        let new = Operation { policy_revision: "rev2", ..op() };
        let new_ticket = a.request(Mode::Interactive, Finding::ApprovalRequired, &new, 10).unwrap();
        a.revoke_revision("rev1");
        a.approve(new_ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        assert_eq!(a.authorize(new_ticket, Mode::Interactive, Finding::ApprovalRequired, &new), Ok(()));
    }

    #[test]
    fn capacity_and_fixed_approver_identity() {
        let mut a = setup();
        assert_eq!(a.approver(), "operator");
        for _ in 0..MAX_PENDING {
            request(&mut a);
        }
        assert_eq!(a.request(Mode::Interactive, Finding::ApprovalRequired, &op(), 10),
            Err(TrustedError::Capacity));
    }

    #[test]
    fn expiry_boundary_last_valid_tick_and_exact_expiry_tick() {
        // Requested at tick 1 with TTL 10: expires at tick 11.
        let mut a = setup();
        let ticket = request(&mut a);
        a.clock_mut().set(10);
        a.approve(ticket).unwrap();
        assert!(a.has_pending_request(&RequestId::Integer(2)));
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()), Ok(()));
        assert!(!a.has_pending_request(&RequestId::Integer(2)));
        // At the exact expiry tick the ticket is already gone: it can
        // neither be approved nor authorized.
        let mut a = setup();
        let ticket = request(&mut a);
        a.clock_mut().set(11);
        assert_eq!(a.approve(ticket), Err(TrustedError::InvalidTicket));
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
        assert!(!a.has_pending_request(&RequestId::Integer(2)));
    }

    #[test]
    fn approval_for_one_ticket_does_not_authorize_another() {
        let second_op = Operation {
            tool: "other",
            request_id: RequestId::Integer(3),
            parameters: b"{\"token\":\"other\"}",
            ..op()
        };
        let mut a = setup();
        let first = request(&mut a);
        let second = a.request(Mode::Interactive, Finding::ApprovalRequired, &second_op, 10).unwrap();
        a.approve(first).unwrap();
        // The second ticket was never approved, even though the first was;
        // the failed attempt burns only the second ticket.
        assert_eq!(a.authorize(second, Mode::Interactive, Finding::ApprovalRequired, &second_op),
            Err(TrustedError::NotApproved));
        assert_eq!(a.approve(second), Err(TrustedError::InvalidTicket));
        assert!(!a.has_pending_request(&RequestId::Integer(3)));
        assert!(a.has_pending_request(&RequestId::Integer(2)));
        assert_eq!(a.authorize(first, Mode::Interactive, Finding::ApprovalRequired, &op()), Ok(()));
        // Presenting the first ticket for the second operation is a
        // mismatch and leaves the second ticket usable.
        let mut a = setup();
        let first = request(&mut a);
        let second = a.request(Mode::Interactive, Finding::ApprovalRequired, &second_op, 10).unwrap();
        a.approve(first).unwrap();
        assert_eq!(a.authorize(first, Mode::Interactive, Finding::ApprovalRequired, &second_op),
            Err(TrustedError::Mismatch));
        a.approve(second).unwrap();
        assert_eq!(a.authorize(second, Mode::Interactive, Finding::ApprovalRequired, &second_op), Ok(()));
    }

    #[test]
    fn fabricated_tickets_and_ineligible_consumption_never_authorize() {
        let mut a = setup();
        // Default deny: a ticket that was never issued authorizes nothing.
        for fabricated in [0, 999] {
            assert_eq!(a.approve(fabricated), Err(TrustedError::InvalidTicket));
            assert_eq!(a.reject(fabricated), Err(TrustedError::InvalidTicket));
            assert_eq!(a.authorize(fabricated, Mode::Interactive, Finding::ApprovalRequired, &op()),
                Err(TrustedError::InvalidTicket));
        }
        // Authorizing under an ineligible mode burns an approved ticket.
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Enforce, Finding::ApprovalRequired, &op()),
            Err(TrustedError::NotEligible));
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()),
            Err(TrustedError::InvalidTicket));
    }

    #[test]
    fn exact_bounds_are_accepted_and_capacity_is_released_by_expiry() {
        // Parameters of exactly MAX_FRAME bytes and a TTL of exactly
        // MAX_TTL_SECONDS are inside the bounds.
        let mut a = setup();
        let exact = vec![0; MAX_FRAME];
        let large = Operation { parameters: &exact, ..op() };
        let ticket = a.request(Mode::Interactive, Finding::ApprovalRequired, &large, MAX_TTL_SECONDS).unwrap();
        a.approve(ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &large), Ok(()));
        // Pending tickets requested at tick 1 with TTL 10 expire at tick 11,
        // freeing capacity without any explicit revocation.
        let mut a = setup();
        for _ in 0..MAX_PENDING {
            request(&mut a);
        }
        assert_eq!(a.request(Mode::Interactive, Finding::ApprovalRequired, &op(), 10),
            Err(TrustedError::Capacity));
        a.clock_mut().set(11);
        let ticket = request(&mut a);
        a.approve(ticket).unwrap();
        assert_eq!(a.authorize(ticket, Mode::Interactive, Finding::ApprovalRequired, &op()), Ok(()));
    }
}
