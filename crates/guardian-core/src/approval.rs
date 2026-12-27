//! In-memory approval state model for synthetic fixtures, not a trusted authority.
//! No identity authentication, human UI, digest calculation or runtime permission.
use std::collections::BTreeMap;
use std::time::Instant;
use crate::{valid_id, Finding, Mode};

const MAX_PENDING: usize = 64;
const MAX_TTL: u64 = 120;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub principal: &'a str,
    pub session: &'a str,
    pub server: &'a str,
    pub tool: &'a str,
    pub destination: &'a str,
    pub policy_revision: &'a str,
    /// Synthetic digest supplied by fixture. A future trusted layer must
    /// compute it over canonical parameters, not accept it from a caller.
    pub parameters_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalError {
    InvalidBinding,
    InvalidLifetime,
    NotEligible,
    Capacity,
    ClockRegression,
    InvalidTicket,
    Mismatch,
    NotApproved,
    Exhausted,
}

struct Pending<'a> {
    binding: Binding<'a>,
    expires: u64,
    approved: bool,
}

/// Ticket numbers are local state handles, not bearer credentials.
#[derive(Default)]
pub struct FixtureApprovals<'a> {
    next: u64,
    last_tick: u64,
    pending: BTreeMap<u64, Pending<'a>>,
}

impl<'a> FixtureApprovals<'a> {
    fn advance(&mut self, now: u64) -> Result<(), ApprovalError> {
        if now < self.last_tick {
            self.pending.clear();
            return Err(ApprovalError::ClockRegression);
        }
        self.last_tick = now;
        self.pending.retain(|_, p| now < p.expires);
        Ok(())
    }

    pub fn request(&mut self, mode: Mode, finding: Finding, binding: Binding<'a>,
                   now: u64, ttl: u64) -> Result<u64, ApprovalError> {
        self.advance(now)?;
        if mode != Mode::Interactive || finding != Finding::ApprovalRequired {
            return Err(ApprovalError::NotEligible);
        }
        if ![binding.principal, binding.session, binding.server, binding.tool,
             binding.destination, binding.policy_revision].iter().all(|v| valid_id(v)) {
            return Err(ApprovalError::InvalidBinding);
        }
        if ttl == 0 || ttl > MAX_TTL {
            return Err(ApprovalError::InvalidLifetime);
        }
        let expires = now.checked_add(ttl).ok_or(ApprovalError::InvalidLifetime)?;
        if self.pending.len() >= MAX_PENDING {
            return Err(ApprovalError::Capacity);
        }
        let id = self.next.checked_add(1).ok_or(ApprovalError::Exhausted)?;
        self.next = id;
        self.pending.insert(id, Pending { binding, expires, approved: false });
        Ok(id)
    }

    /// Model a trusted human approval event in a fixture only.
    pub fn record_fixture_approval(&mut self, ticket: u64, now: u64) -> Result<(), ApprovalError> {
        self.advance(now)?;
        let entry = self.pending.get_mut(&ticket).ok_or(ApprovalError::InvalidTicket)?;
        entry.approved = true;
        Ok(())
    }

    /// Consume a ticket exactly once, even on a mismatched attempt.
    /// Success is a model outcome, never a real execution permission.
    pub fn consume(&mut self, ticket: u64, mode: Mode, finding: Finding,
                   binding: Binding<'_>, now: u64) -> Result<(), ApprovalError> {
        self.advance(now)?;
        let entry = self.pending.remove(&ticket).ok_or(ApprovalError::InvalidTicket)?;
        if mode != Mode::Interactive || finding != Finding::ApprovalRequired {
            return Err(ApprovalError::NotEligible);
        }
        if entry.binding != binding {
            return Err(ApprovalError::Mismatch);
        }
        if !entry.approved {
            return Err(ApprovalError::NotApproved);
        }
        Ok(())
    }

    /// Explicit negative decision: remove the pending ticket, approved or not.
    pub fn reject_fixture_approval(&mut self, ticket: u64, now: u64) -> Result<(), ApprovalError> {
        self.advance(now)?;
        self.pending.remove(&ticket).ok_or(ApprovalError::InvalidTicket)?;
        Ok(())
    }

    /// Revoke only the exact principal/session pair (session identifiers may
    /// overlap across principals).
    pub fn revoke_session(&mut self, principal: &str, session: &str) {
        self.pending.retain(|_, p| !(p.binding.principal == principal
            && p.binding.session == session));
    }

    /// On policy replacement, invalidate approvals for the old revision.
    pub fn revoke_revision(&mut self, revision: &str) {
        self.pending.retain(|_, p| p.binding.policy_revision != revision);
    }

    pub fn revoke_all(&mut self) {
        self.pending.clear();
    }
}

/// A process-local monotonic clock facade for the synthetic ledger.
/// Callers no longer supply timestamps. The remaining identities, policy
/// findings, digest and approval event are still fixture values, not trusted.
/// The facade owns the ledger and exposes no way to replace its clock.
pub struct TimedFixtureApprovals<'a> {
    started: Instant,
    ledger: FixtureApprovals<'a>,
}

impl<'a> Default for TimedFixtureApprovals<'a> {
    fn default() -> Self {
        Self { started: Instant::now(), ledger: FixtureApprovals::default() }
    }
}

impl<'a> TimedFixtureApprovals<'a> {
    // Whole elapsed seconds; quantization can shorten a TTL by less than
    // one second, but never extends it. No wall-clock input.
    fn tick(&self) -> u64 { self.started.elapsed().as_secs() }

    pub fn request(&mut self, mode: Mode, finding: Finding, binding: Binding<'a>,
                   ttl_seconds: u64) -> Result<u64, ApprovalError> {
        let now = self.tick();
        self.ledger.request(mode, finding, binding, now, ttl_seconds)
    }

    pub fn record_fixture_approval(&mut self, ticket: u64) -> Result<(), ApprovalError> {
        let now = self.tick();
        self.ledger.record_fixture_approval(ticket, now)
    }

    pub fn reject_fixture_approval(&mut self, ticket: u64) -> Result<(), ApprovalError> {
        let now = self.tick();
        self.ledger.reject_fixture_approval(ticket, now)
    }

    pub fn consume(&mut self, ticket: u64, mode: Mode, finding: Finding,
                   binding: Binding<'_>) -> Result<(), ApprovalError> {
        let now = self.tick();
        self.ledger.consume(ticket, mode, finding, binding, now)
    }

    pub fn revoke_session(&mut self, principal: &str, session: &str) {
        self.ledger.revoke_session(principal, session);
    }

    pub fn revoke_revision(&mut self, revision: &str) {
        self.ledger.revoke_revision(revision);
    }

    pub fn revoke_all(&mut self) { self.ledger.revoke_all(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding<'static> {
        Binding { principal: "operator", session: "session1", server: "demo", tool: "fixture",
                  destination: "local", policy_revision: "rev1", parameters_digest: [1; 32] }
    }

    fn request(ledger: &mut FixtureApprovals<'static>, now: u64) -> u64 {
        ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), now, 10).unwrap()
    }

    #[test]
    fn successful_consumption_is_single_use() {
        let mut ledger = FixtureApprovals::default();
        let ticket = request(&mut ledger, 1);
        ledger.record_fixture_approval(ticket, 2).unwrap();
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 3), Ok(()));
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 3), Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn unapproved_and_expired_tickets_are_rejected() {
        let mut ledger = FixtureApprovals::default();
        let ticket = request(&mut ledger, 1);
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 2), Err(ApprovalError::NotApproved));
        let ticket = request(&mut ledger, 3);
        ledger.record_fixture_approval(ticket, 4).unwrap();
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 13), Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn every_binding_field_must_match() {
        let b = binding();
        for changed in [
            Binding { principal: "other", ..b }, Binding { session: "other", ..b },
            Binding { server: "other", ..b }, Binding { tool: "other", ..b },
            Binding { destination: "other", ..b }, Binding { policy_revision: "rev2", ..b },
            Binding { parameters_digest: [2; 32], ..b },
        ] {
            let mut ledger = FixtureApprovals::default();
            let ticket = request(&mut ledger, 1);
            ledger.record_fixture_approval(ticket, 2).unwrap();
            assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, changed, 3), Err(ApprovalError::Mismatch));
            assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, b, 3), Err(ApprovalError::InvalidTicket));
        }
    }

    #[test]
    fn deny_lockdown_and_unknown_cannot_be_overridden() {
        for (mode, finding) in [(Mode::Interactive, Finding::Deny),
            (Mode::Interactive, Finding::Unknown), (Mode::Lockdown, Finding::ApprovalRequired),
            (Mode::Enforce, Finding::ApprovalRequired), (Mode::Observe, Finding::ApprovalRequired)] {
            let mut ledger = FixtureApprovals::default();
            assert_eq!(ledger.request(mode, finding, binding(), 1, 10), Err(ApprovalError::NotEligible));
            let ticket = request(&mut ledger, 2);
            ledger.record_fixture_approval(ticket, 3).unwrap();
            assert_eq!(ledger.consume(ticket, mode, finding, binding(), 4), Err(ApprovalError::NotEligible));
        }
    }

    #[test]
    fn bounds_revoke_and_clock_regression() {
        let mut ledger = FixtureApprovals::default();
        assert_eq!(ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 1, MAX_TTL + 1), Err(ApprovalError::InvalidLifetime));
        let invalid = Binding { session: "bad id", ..binding() };
        assert_eq!(ledger.request(Mode::Interactive, Finding::ApprovalRequired, invalid, 1, 10), Err(ApprovalError::InvalidBinding));
        for _ in 0..MAX_PENDING { request(&mut ledger, 2); }
        assert_eq!(ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 2, 10), Err(ApprovalError::Capacity));
        ledger.revoke_all();
        let ticket = request(&mut ledger, 3);
        assert_eq!(ledger.record_fixture_approval(ticket, 2), Err(ApprovalError::ClockRegression));
        assert_eq!(ledger.record_fixture_approval(ticket, 3), Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn negative_decision_invalidates_even_previously_approved_ticket() {
        let mut ledger = FixtureApprovals::default();
        let ticket = request(&mut ledger, 1);
        ledger.record_fixture_approval(ticket, 2).unwrap();
        ledger.reject_fixture_approval(ticket, 3).unwrap();
        assert_eq!(ledger.record_fixture_approval(ticket, 4), Err(ApprovalError::InvalidTicket));
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 4),
            Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn session_revocation_is_scoped_to_principal_and_session() {
        let mut ledger = FixtureApprovals::default();
        let ticket = request(&mut ledger, 1);
        let other = Binding { principal: "other", ..binding() };
        let other_ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, other, 1, 10).unwrap();
        let another = Binding { session: "session2", ..binding() };
        let another_ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, another, 1, 10).unwrap();
        ledger.revoke_session("operator", "session1");
        assert_eq!(ledger.record_fixture_approval(ticket, 2), Err(ApprovalError::InvalidTicket));
        ledger.record_fixture_approval(other_ticket, 2).unwrap();
        ledger.record_fixture_approval(another_ticket, 2).unwrap();
        assert_eq!(ledger.consume(other_ticket, Mode::Interactive, Finding::ApprovalRequired, other, 3), Ok(()));
        assert_eq!(ledger.consume(another_ticket, Mode::Interactive, Finding::ApprovalRequired, another, 3), Ok(()));
    }

    #[test]
    fn revision_revocation_leaves_other_revision_intact() {
        let mut ledger = FixtureApprovals::default();
        let old = request(&mut ledger, 1);
        let new = Binding { policy_revision: "rev2", ..binding() };
        let current = ledger.request(Mode::Interactive, Finding::ApprovalRequired, new, 1, 10).unwrap();
        ledger.record_fixture_approval(old, 2).unwrap();
        ledger.revoke_revision("rev1");
        assert_eq!(ledger.consume(old, Mode::Interactive, Finding::ApprovalRequired, binding(), 3),
            Err(ApprovalError::InvalidTicket));
        ledger.record_fixture_approval(current, 3).unwrap();
        assert_eq!(ledger.consume(current, Mode::Interactive, Finding::ApprovalRequired, new, 4), Ok(()));
    }

    #[test]
    fn monotonic_facade_uses_existing_bounds_and_single_use() {
        let mut ledger = TimedFixtureApprovals::default();
        assert_eq!(ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 0),
            Err(ApprovalError::InvalidLifetime));
        assert_eq!(ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), MAX_TTL + 1),
            Err(ApprovalError::InvalidLifetime));
        let ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), MAX_TTL).unwrap();
        ledger.record_fixture_approval(ticket).unwrap();
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding()), Ok(()));
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding()),
            Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn monotonic_facade_rejects_expired_ticket_without_sleep() {
        let mut ledger = TimedFixtureApprovals::default();
        let ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 1).unwrap();
        ledger.started = Instant::now().checked_sub(std::time::Duration::from_secs(3)).unwrap();
        assert_eq!(ledger.record_fixture_approval(ticket), Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn expiry_boundary_last_valid_tick_and_exact_expiry_tick() {
        let mut ledger = FixtureApprovals::default();
        // Requested at tick 10 with TTL 5: expires at tick 15.
        let ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 10, 5).unwrap();
        ledger.record_fixture_approval(ticket, 14).unwrap();
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 14), Ok(()));
        // At the exact expiry tick the ticket is already gone: it can
        // neither be approved nor consumed.
        let ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 15, 5).unwrap();
        assert_eq!(ledger.record_fixture_approval(ticket, 20), Err(ApprovalError::InvalidTicket));
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 20),
            Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn fabricated_tickets_and_failed_consumption_never_authorize() {
        let mut ledger = FixtureApprovals::default();
        // Default deny: a ticket that was never issued authorizes nothing.
        for fabricated in [0, 999] {
            assert_eq!(ledger.record_fixture_approval(fabricated, 1), Err(ApprovalError::InvalidTicket));
            assert_eq!(ledger.reject_fixture_approval(fabricated, 1), Err(ApprovalError::InvalidTicket));
            assert_eq!(ledger.consume(fabricated, Mode::Interactive, Finding::ApprovalRequired, binding(), 1),
                Err(ApprovalError::InvalidTicket));
        }
        // Simulate and an explicit allow finding cannot create a ticket.
        assert_eq!(ledger.request(Mode::Simulate, Finding::ApprovalRequired, binding(), 1, 10),
            Err(ApprovalError::NotEligible));
        assert_eq!(ledger.request(Mode::Interactive, Finding::Allow, binding(), 1, 10),
            Err(ApprovalError::NotEligible));
        // Consuming before approval burns the ticket; a later approval
        // cannot resurrect it.
        let ticket = request(&mut ledger, 2);
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 3),
            Err(ApprovalError::NotApproved));
        assert_eq!(ledger.record_fixture_approval(ticket, 3), Err(ApprovalError::InvalidTicket));
        // Consuming under an ineligible mode also burns an approved ticket.
        let ticket = request(&mut ledger, 4);
        ledger.record_fixture_approval(ticket, 5).unwrap();
        assert_eq!(ledger.consume(ticket, Mode::Simulate, Finding::ApprovalRequired, binding(), 6),
            Err(ApprovalError::NotEligible));
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 6),
            Err(ApprovalError::InvalidTicket));
        // A negative decision cannot be repeated.
        let ticket = request(&mut ledger, 7);
        ledger.reject_fixture_approval(ticket, 8).unwrap();
        assert_eq!(ledger.reject_fixture_approval(ticket, 8), Err(ApprovalError::InvalidTicket));
    }

    #[test]
    fn capacity_is_released_when_pending_tickets_expire() {
        let mut ledger = FixtureApprovals::default();
        for _ in 0..MAX_PENDING { request(&mut ledger, 1); }
        assert_eq!(ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 1, 10),
            Err(ApprovalError::Capacity));
        // The pending tickets expire at tick 11, freeing capacity without
        // any explicit revocation.
        let ticket = ledger.request(Mode::Interactive, Finding::ApprovalRequired, binding(), 11, 10).unwrap();
        ledger.record_fixture_approval(ticket, 11).unwrap();
        assert_eq!(ledger.consume(ticket, Mode::Interactive, Finding::ApprovalRequired, binding(), 11), Ok(()));
    }
}
