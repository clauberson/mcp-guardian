//! Experimental pure policy decision model, not a runtime authorization boundary.
#![forbid(unsafe_code)]

pub mod mediation;
pub mod approval;
pub mod protocol;
pub mod fixture_dispatch;
pub mod fixture_data;

const MAX_RULES: usize = 256;
const MAX_ID: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Allow,
    Deny,
    ApprovalRequired,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Observe,
    Simulate,
    Enforce,
    Interactive,
    Lockdown,
}

/// Descriptive outcome only. No I/O or actual permission is granted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposedAction {
    ObserveOnly,
    SimulateOnly,
    Permit,
    Block,
    AwaitApproval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidInput {
    InvalidIdentifier,
    TooManyRules,
}

pub struct Rule<'a> {
    pub server_id: &'a str,
    pub tool_id: &'a str,
    pub effect: Effect,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Evaluate trusted fixture rules against stable synthetic identities.
/// Caller-provided identities are not authenticated by this library.
pub fn evaluate(
    rules: &[Rule<'_>],
    server_id: &str,
    tool_id: &str,
) -> Result<Finding, InvalidInput> {
    if rules.len() > MAX_RULES {
        return Err(InvalidInput::TooManyRules);
    }
    if !valid_id(server_id)
        || !valid_id(tool_id)
        || rules.iter().any(|r| !valid_id(r.server_id) || !valid_id(r.tool_id))
    {
        return Err(InvalidInput::InvalidIdentifier);
    }
    let mut finding = Finding::Unknown;
    for rule in rules.iter().filter(|r| r.server_id == server_id && r.tool_id == tool_id) {
        finding = match (finding, rule.effect) {
            (_, Effect::Deny) | (Finding::Deny, _) => Finding::Deny,
            (_, Effect::RequireApproval) | (Finding::ApprovalRequired, _) => Finding::ApprovalRequired,
            (_, Effect::Allow) => Finding::Allow,
        };
    }
    Ok(finding)
}

/// Unknown evidence and evaluation errors block in active modes.
/// Observe/Simulate are descriptive and do not grant permission.
pub fn propose(mode: Mode, finding: Result<Finding, InvalidInput>) -> ProposedAction {
    match mode {
        Mode::Observe => ProposedAction::ObserveOnly,
        Mode::Simulate => ProposedAction::SimulateOnly,
        Mode::Lockdown => ProposedAction::Block,
        Mode::Enforce | Mode::Interactive => match finding {
            Ok(Finding::Allow) => ProposedAction::Permit,
            Ok(Finding::ApprovalRequired) if mode == Mode::Interactive => ProposedAction::AwaitApproval,
            _ => ProposedAction::Block,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(effect: Effect) -> Rule<'static> {
        Rule { server_id: "demo", tool_id: "fixture", effect }
    }

    #[test]
    fn deny_overrides_other_rules_in_any_order() {
        for rules in [
            [rule(Effect::Allow), rule(Effect::RequireApproval), rule(Effect::Deny)],
            [rule(Effect::Deny), rule(Effect::Allow), rule(Effect::RequireApproval)],
        ] {
            assert_eq!(evaluate(&rules, "demo", "fixture"), Ok(Finding::Deny));
        }
    }

    #[test]
    fn approval_overrides_allow() {
        let rules = [rule(Effect::RequireApproval), rule(Effect::Allow)];
        assert_eq!(evaluate(&rules, "demo", "fixture"), Ok(Finding::ApprovalRequired));
    }

    #[test]
    fn matching_is_exact_and_unknown_is_not_allowed() {
        assert_eq!(evaluate(&[rule(Effect::Allow)], "demo", "fixture"), Ok(Finding::Allow));
        assert_eq!(evaluate(&[rule(Effect::Allow)], "demo", "other"), Ok(Finding::Unknown));
        assert_eq!(propose(Mode::Enforce, Ok(Finding::Unknown)), ProposedAction::Block);
    }

    #[test]
    fn invalid_rules_are_not_ignored() {
        let invalid = Rule { server_id: "other", tool_id: "bad id", effect: Effect::Allow };
        assert_eq!(evaluate(&[invalid], "demo", "fixture"), Err(InvalidInput::InvalidIdentifier));
        assert_eq!(propose(Mode::Enforce, Err(InvalidInput::InvalidIdentifier)), ProposedAction::Block);
        let many: Vec<_> = (0..=MAX_RULES).map(|_| rule(Effect::Allow)).collect();
        assert_eq!(evaluate(&many, "demo", "fixture"), Err(InvalidInput::TooManyRules));
    }

    #[test]
    fn mode_outcomes_are_distinct() {
        assert_eq!(propose(Mode::Observe, Ok(Finding::Deny)), ProposedAction::ObserveOnly);
        assert_eq!(propose(Mode::Simulate, Ok(Finding::Allow)), ProposedAction::SimulateOnly);
        assert_eq!(propose(Mode::Lockdown, Ok(Finding::Allow)), ProposedAction::Block);
        assert_eq!(propose(Mode::Interactive, Ok(Finding::ApprovalRequired)), ProposedAction::AwaitApproval);
        assert_eq!(propose(Mode::Enforce, Ok(Finding::ApprovalRequired)), ProposedAction::Block);
    }
}
