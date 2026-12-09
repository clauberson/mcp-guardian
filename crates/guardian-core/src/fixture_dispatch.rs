//! Controlled in-process dispatch for synthetic tests only.
//! No authenticated identity, runtime transport or actual approval authority.
use crate::{evaluate, propose, Finding, Mode, ProposedAction, Rule};
use crate::mediation::{FixtureCall, ObserveError, MAX_FRAME};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchObservation {
    pub finding: Option<Finding>,
    pub proposed: ProposedAction,
    pub invoked: bool,
}

/// A fixed-mode, fixed-policy fixture harness. It cannot consume approval
/// tickets or change policies. Recreate the harness to model a policy change.
pub struct FixtureDispatch<'a> {
    mode: Mode,
    rules: &'a [Rule<'a>],
    closed: bool,
}

impl<'a> FixtureDispatch<'a> {
    pub fn new(mode: Mode, rules: &'a [Rule<'a>]) -> Self {
        Self { mode, rules, closed: false }
    }

    pub fn close(&mut self) { self.closed = true; }

    /// Execute only a caller-provided synthetic callback. In active fixture
    /// modes, a fresh policy evaluation is mandatory. No external authority
    /// or caller-supplied approval can override a finding.
    pub fn dispatch<T>(&self, call: &FixtureCall<'_>,
        fixture: impl FnOnce(&FixtureCall<'_>) -> Result<T, ObserveError>)
        -> Result<(DispatchObservation, Option<Result<T, ObserveError>>), ObserveError> {
        if self.closed { return Err(ObserveError::InvalidState); }
        if call.parameters.len() > MAX_FRAME || !crate::valid_id(call.server_id)
            || !crate::valid_id(call.tool_id) {
            return Err(ObserveError::InvalidInput);
        }
        let finding = evaluate(self.rules, call.server_id, call.tool_id);
        let proposed = propose(self.mode, finding);
        let invoked = matches!(proposed, ProposedAction::ObserveOnly | ProposedAction::Permit);
        let observation = DispatchObservation { finding: finding.ok(), proposed, invoked };
        let result = if invoked { Some(fixture(call)) } else { None };
        Ok((observation, result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Effect;
    use std::cell::Cell;

    fn rule(effect: Effect) -> Rule<'static> {
        Rule { server_id: "fixture", tool_id: "read", effect }
    }
    fn call() -> FixtureCall<'static> {
        FixtureCall { server_id: "fixture", tool_id: "read", parameters: b"{}" }
    }

    #[test]
    fn denied_active_operation_does_not_invoke_callback() {
        let rules = [rule(Effect::Allow), rule(Effect::Deny)];
        let count = Cell::new(0);
        for mode in [Mode::Enforce, Mode::Interactive, Mode::Lockdown] {
            let d = FixtureDispatch::new(mode, &rules);
            let (event, result) = d.dispatch(&call(), |_| { count.set(count.get() + 1); Ok(42) }).unwrap();
            assert_eq!(event.finding, Some(Finding::Deny));
            assert_eq!(event.proposed, ProposedAction::Block);
            assert_eq!(result, None);
            assert!(!event.invoked);
        }
        assert_eq!(count.get(), 0);
    }

    #[test]
    fn observe_does_not_block_and_simulate_never_executes() {
        let rules = [rule(Effect::Deny)];
        let count = Cell::new(0);
        let (event, result) = FixtureDispatch::new(Mode::Observe, &rules)
            .dispatch(&call(), |_| { count.set(count.get() + 1); Ok(42) }).unwrap();
        assert_eq!(result, Some(Ok(42)));
        assert_eq!(event.finding, Some(Finding::Deny));
        assert!(event.invoked);
        let (event, result) = FixtureDispatch::new(Mode::Simulate, &rules)
            .dispatch(&call(), |_| { count.set(count.get() + 1); Ok(42) }).unwrap();
        assert_eq!(event.proposed, ProposedAction::SimulateOnly);
        assert_eq!(result, None);
        assert_eq!(count.get(), 1);
    }

    #[test]
    fn unknown_invalid_policy_and_pending_approval_never_execute_in_active_modes() {
        let bad = [Rule { server_id: "bad id", ..rule(Effect::Allow) }];
        let approval = [rule(Effect::RequireApproval)];
        for (rules, mode, expected) in [
            (&[][..], Mode::Enforce, ProposedAction::Block),
            (&bad[..], Mode::Enforce, ProposedAction::Block),
            (&approval[..], Mode::Interactive, ProposedAction::AwaitApproval),
            (&approval[..], Mode::Enforce, ProposedAction::Block),
        ] {
            let (event, result) = FixtureDispatch::new(mode, rules)
                .dispatch::<()>(&call(), |_| panic!("unexpected callback")).unwrap();
            assert_eq!(event.proposed, expected);
            assert_eq!(result, None);
        }
    }

    #[test]
    fn allowed_call_invoked_once_and_failure_not_retried() {
        let rules = [rule(Effect::Allow)];
        let count = Cell::new(0);
        let d = FixtureDispatch::new(Mode::Enforce, &rules);
        let (event, result) = d.dispatch::<()>(&call(), |_| {
            count.set(count.get() + 1);
            Err(ObserveError::FixtureFailure)
        }).unwrap();
        assert_eq!(event.proposed, ProposedAction::Permit);
        assert_eq!(result, Some(Err(ObserveError::FixtureFailure)));
        assert_eq!(count.get(), 1);
    }

    #[test]
    fn closed_and_structurally_invalid_inputs_do_not_dispatch() {
        let mut d = FixtureDispatch::new(Mode::Observe, &[]);
        let oversized = vec![0; MAX_FRAME + 1];
        let invalid = FixtureCall { parameters: &oversized, ..call() };
        assert_eq!(d.dispatch::<()>(&invalid, |_| panic!("unexpected callback")), Err(ObserveError::InvalidInput));
        d.close();
        assert_eq!(d.dispatch::<()>(&call(), |_| panic!("unexpected callback")), Err(ObserveError::InvalidState));
    }
}
