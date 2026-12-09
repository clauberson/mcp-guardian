//! In-memory approval state model for synthetic fixtures, not a trusted authority.
//! No identity authentication, human UI, digest calculation or runtime permission.
use std::collections::BTreeMap;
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

    pub fn revoke_all(&mut self) {
        self.pending.clear();
    }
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
}
