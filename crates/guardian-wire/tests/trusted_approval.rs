//! Synthetic integration tests for the operation-bound approval decision path.
//! No real identity, transport, approval surface or execution is involved.
use guardian_core::protocol::{Method as CoreMethod, State};
use guardian_core::trusted_approval::{Clock, SyntheticClock, TrustedError};
use guardian_core::{Effect, Finding, Mode, ProposedAction, Rule};
use guardian_wire::session::authorized_gate::{
    AuthorizedError, AuthorizedGate, AuthorizedOutcome, GateConfig,
};
use guardian_wire::session::{Accepted, SessionError};
use std::io::{self, Write};

const INIT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
const RESULT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
const NOTIFY: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";

fn call(id: u64, name: &str, arguments: &str) -> Vec<u8> {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{arguments}}}}}\n"
    )
    .into_bytes()
}

fn config(mode: Mode) -> GateConfig<'static> {
    GateConfig {
        principal: "operator",
        session_id: "session1",
        server_id: "demo",
        destination: "local",
        policy_revision: "rev1",
        mode,
    }
}

fn rule(effect: Effect) -> Rule<'static> {
    Rule { server_id: "demo", tool_id: "fixture", effect }
}

fn ready<C: Clock>(gate: &mut AuthorizedGate<'_, C>) {
    let mut sink = Vec::new();
    gate.relay_client(INIT, &mut sink).unwrap();
    gate.relay_server(RESULT, &mut sink).unwrap();
    gate.relay_client(NOTIFY, &mut sink).unwrap();
    assert_eq!(gate.state(), State::Ready);
}

struct Witness {
    bytes: Vec<u8>,
    writes: usize,
    flushes: usize,
    fail: bool,
}

impl Witness {
    fn fresh() -> Self {
        Self { bytes: Vec::new(), writes: 0, flushes: 0, fail: false }
    }

    fn untouched(&self) -> bool {
        self.bytes.is_empty() && self.writes == 0 && self.flushes == 0
    }
}

impl Write for Witness {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.fail {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.fail {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}

fn interactive<'a>(
    rules: &'a [Rule<'a>],
) -> AuthorizedGate<'a, SyntheticClock> {
    let gate = AuthorizedGate::new(
        config(Mode::Interactive),
        rules,
        SyntheticClock::new(1),
        "operator",
    )
    .unwrap();
    gate
}

fn pending(gate: &mut AuthorizedGate<'_, SyntheticClock>, id: u64, name: &str, args: &str, out: &mut Witness) -> u64 {
    let frame = call(id, name, args);
    match gate.relay_client(&frame, out) {
        Ok(AuthorizedOutcome::Pending(ticket)) => ticket,
        other => panic!("expected pending outcome, got {other:?}"),
    }
}

#[test]
fn approval_is_requested_then_forwarded_exactly_once() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let frame = call(2, "fixture", r#"{"token":"synthetic"}"#);
    let mut out = Witness::fresh();
    assert_eq!(gate.relay_client(&frame, &mut out), Ok(AuthorizedOutcome::Pending(1)));
    assert!(out.untouched());
    assert_eq!(gate.state(), State::Ready);

    gate.approvals().approve(1).unwrap();
    assert_eq!(
        gate.relay_authorized(1, &frame, &mut out),
        Ok(AuthorizedOutcome::Tool {
            finding: Some(Finding::ApprovalRequired),
            action: ProposedAction::Permit,
            forwarded: true,
        })
    );
    assert_eq!(out.bytes, frame);
    assert_eq!(out.writes, 1);
    assert_eq!(out.flushes, 1);

    assert_eq!(
        gate.relay_authorized(1, &frame, &mut out),
        Err(AuthorizedError::Approval(TrustedError::InvalidTicket))
    );
    assert_eq!(out.writes, 1);
}

#[test]
fn unapproved_ticket_never_forwards_and_consumes_on_failure() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let frame = call(2, "fixture", r#"{"token":"synthetic"}"#);
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", r#"{"token":"synthetic"}"#, &mut out);
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Err(AuthorizedError::Approval(TrustedError::NotApproved))
    );
    assert!(out.untouched());
    assert_eq!(gate.state(), State::Closed);
    // Even a later approval cannot resurrect the consumed ticket.
    assert_eq!(gate.approvals().approve(ticket), Err(TrustedError::InvalidTicket));
    assert!(out.untouched());
}

#[test]
fn l07_changed_operation_after_approval_is_rejected() {
    let rules = [
        rule(Effect::RequireApproval),
        Rule { server_id: "demo", tool_id: "other", effect: Effect::RequireApproval },
    ];
    let mut out = Witness::fresh();

    // Changed arguments.
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let ticket = pending(&mut gate, 2, "fixture", r#"{"token":"synthetic"}"#, &mut out);
    gate.approvals().approve(ticket).unwrap();
    let changed = call(3, "fixture", r#"{"token":"changed"}"#);
    assert_eq!(
        gate.relay_authorized(ticket, &changed, &mut out),
        Err(AuthorizedError::Approval(TrustedError::Mismatch))
    );
    assert!(out.untouched());
    assert_eq!(gate.approvals().approve(ticket), Err(TrustedError::InvalidTicket));
    assert!(out.untouched());

    // Changed tool name.
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let ticket = pending(&mut gate, 2, "fixture", r#"{"token":"synthetic"}"#, &mut out);
    gate.approvals().approve(ticket).unwrap();
    let changed = call(3, "other", r#"{"token":"synthetic"}"#);
    assert_eq!(
        gate.relay_authorized(ticket, &changed, &mut out),
        Err(AuthorizedError::Approval(TrustedError::Mismatch))
    );
    assert!(out.untouched());
    assert_eq!(gate.approvals().approve(ticket), Err(TrustedError::InvalidTicket));
}

#[test]
fn changed_trusted_config_after_approval_is_rejected() {
    let rules = [rule(Effect::RequireApproval)];
    let mut out = Witness::fresh();
    let variants = [
        GateConfig { destination: "other", ..config(Mode::Interactive) },
        GateConfig { session_id: "session2", ..config(Mode::Interactive) },
        GateConfig { policy_revision: "rev2", ..config(Mode::Interactive) },
        GateConfig { principal: "other", ..config(Mode::Interactive) },
    ];
    for changed in variants {
        let mut gate = AuthorizedGate::new(
            config(Mode::Interactive),
            &rules,
            SyntheticClock::new(1),
            "operator",
        )
        .unwrap();
        ready(&mut gate);
        let frame = call(2, "fixture", r#"{"token":"synthetic"}"#);
        let ticket = pending(&mut gate, 2, "fixture", r#"{"token":"synthetic"}"#, &mut out);
        gate.approvals().approve(ticket).unwrap();
        gate.set_config(changed);
        assert_eq!(
            gate.relay_authorized(ticket, &frame, &mut out),
            Err(AuthorizedError::Approval(TrustedError::Mismatch))
        );
        assert!(out.untouched());
    }
}

#[test]
fn deny_unknown_invalid_policy_and_enforce_approval_never_forward() {
    let deny = [rule(Effect::Allow), rule(Effect::Deny)];
    let bad = [Rule { server_id: "bad id", ..rule(Effect::Allow) }];
    let approval = [rule(Effect::RequireApproval)];
    for (rules, mode, finding, action) in [
        (&deny[..], Mode::Enforce, Some(Finding::Deny), ProposedAction::Block),
        (&[][..], Mode::Enforce, Some(Finding::Unknown), ProposedAction::Block),
        (&bad[..], Mode::Enforce, None, ProposedAction::Block),
        (&approval[..], Mode::Enforce, Some(Finding::ApprovalRequired), ProposedAction::Block),
    ] {
        let mut gate = AuthorizedGate::new(config(mode), rules, SyntheticClock::new(1), "operator").unwrap();
        ready(&mut gate);
        let mut out = Witness::fresh();
        assert_eq!(
            gate.relay_client(&call(2, "fixture", "{}"), &mut out),
            Ok(AuthorizedOutcome::Tool { finding, action, forwarded: false })
        );
        assert!(out.untouched());
        assert_eq!(gate.state(), State::Closed);
    }
}

#[test]
fn observe_and_enforce_allow_forward_without_approval() {
    let deny = [rule(Effect::Deny)];
    let allow = [rule(Effect::Allow)];
    for (rules, mode, finding, action) in [
        (&deny[..], Mode::Observe, Some(Finding::Deny), ProposedAction::ObserveOnly),
        (&allow[..], Mode::Enforce, Some(Finding::Allow), ProposedAction::Permit),
    ] {
        let mut gate = AuthorizedGate::new(config(mode), rules, SyntheticClock::new(1), "operator").unwrap();
        ready(&mut gate);
        let frame = call(2, "fixture", "{}");
        let mut out = Witness::fresh();
        assert_eq!(
            gate.relay_client(&frame, &mut out),
            Ok(AuthorizedOutcome::Tool { finding, action, forwarded: true })
        );
        assert_eq!(out.bytes, frame);
    }
}

#[test]
fn expiry_rejection_and_revocation_never_forward() {
    let rules = [rule(Effect::RequireApproval)];
    let mut out = Witness::fresh();

    let mut gate = interactive(&rules);
    ready(&mut gate);
    let frame = call(2, "fixture", "{}");
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().approve(ticket).unwrap();
    gate.approvals().clock_mut().advance(61);
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Err(AuthorizedError::Approval(TrustedError::InvalidTicket))
    );
    assert!(out.untouched());

    for revoke in ["revision", "session", "all", "reject"] {
        let mut gate = interactive(&rules);
        ready(&mut gate);
        let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
        gate.approvals().approve(ticket).unwrap();
        match revoke {
            "revision" => gate.approvals().revoke_revision("rev1"),
            "session" => gate.approvals().revoke_session("operator", "session1"),
            "all" => gate.approvals().revoke_all(),
            _ => gate.approvals().reject(ticket).unwrap(),
        }
        assert_eq!(
            gate.relay_authorized(ticket, &frame, &mut out),
            Err(AuthorizedError::Approval(TrustedError::InvalidTicket))
        );
        assert!(out.untouched());
    }
}

#[test]
fn lockdown_and_simulate_emit_no_traffic_and_revoke_approvals() {
    let rules = [rule(Effect::Allow)];
    for (mode, action) in [
        (Mode::Lockdown, ProposedAction::Block),
        (Mode::Simulate, ProposedAction::SimulateOnly),
    ] {
        let mut gate =
            AuthorizedGate::new(config(mode), &rules, SyntheticClock::new(1), "operator").unwrap();
        let mut out = Witness::fresh();
        assert_eq!(gate.relay_client(INIT, &mut out), Ok(AuthorizedOutcome::Halted(action)));
        assert!(out.untouched());
        assert_eq!(gate.state(), State::Closed);
    }

    let approval = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&approval);
    ready(&mut gate);
    let frame = call(2, "fixture", "{}");
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().approve(ticket).unwrap();
    gate.set_config(config(Mode::Lockdown));
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Ok(AuthorizedOutcome::Halted(ProposedAction::Block))
    );
    assert!(out.untouched());
    // Lockdown revoked the ticket; a later mode change cannot revive it.
    gate.set_config(config(Mode::Interactive));
    assert_eq!(gate.approvals().approve(ticket), Err(TrustedError::InvalidTicket));
    assert!(out.untouched());
}

#[test]
fn output_failure_consumes_ticket_without_retry() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let frame = call(2, "fixture", "{}");
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().approve(ticket).unwrap();
    out.fail = true;
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Err(AuthorizedError::Session(SessionError::Output))
    );
    assert_eq!(out.writes, 1);
    out.fail = false;
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Err(AuthorizedError::InvalidState)
    );
    assert_eq!(out.writes, 1);
}

#[test]
fn request_id_is_bound_to_the_ticket() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().approve(ticket).unwrap();
    // Same operation, different correlation ID: the held request was ID 2.
    let other_id = call(3, "fixture", "{}");
    assert_eq!(
        gate.relay_authorized(ticket, &other_id, &mut out),
        Err(AuthorizedError::Approval(TrustedError::Mismatch))
    );
    assert!(out.untouched());
}

#[test]
fn forwarded_call_response_correlates() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let frame = call(2, "fixture", "{}");
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().approve(ticket).unwrap();
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Ok(AuthorizedOutcome::Tool {
            finding: Some(Finding::ApprovalRequired),
            action: ProposedAction::Permit,
            forwarded: true,
        })
    );
    out.bytes.clear();
    out.writes = 0;
    out.flushes = 0;
    let response = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n";
    assert_eq!(
        gate.relay_server(response, &mut out),
        Ok(AuthorizedOutcome::Control(Accepted::Response(CoreMethod::ToolsCall)))
    );
    assert_eq!(out.bytes, response);
    assert_eq!(gate.state(), State::Ready);
}

#[test]
fn response_for_held_call_is_rejected() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let mut out = Witness::fresh();
    pending(&mut gate, 2, "fixture", "{}", &mut out);
    let response = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n";
    assert_eq!(
        gate.relay_server(response, &mut out),
        Err(AuthorizedError::Session(SessionError::Lifecycle))
    );
    assert!(out.untouched());
    assert_eq!(gate.state(), State::Closed);
}

#[test]
fn rounded_numbers_never_receive_an_approval_binding() {
    let rules = [rule(Effect::RequireApproval)];
    for value in ["18446744073709551616", "18446744073709551617"] {
        let mut gate = interactive(&rules);
        ready(&mut gate);
        let mut out = Witness::fresh();
        let frame = call(2, "fixture", &format!(r#"{{"n":{value}}}"#));
        assert_eq!(
            gate.relay_client(&frame, &mut out),
            Err(AuthorizedError::Session(SessionError::Shape))
        );
        assert!(out.untouched());
        assert_eq!(gate.state(), State::Closed);
    }
}

#[test]
fn approval_expiry_boundary_at_the_gate() {
    let rules = [rule(Effect::RequireApproval)];
    let frame = call(2, "fixture", "{}");

    // Ticket created at tick 1 with the 60-second TTL expires at tick 61;
    // tick 60 is the last valid tick.
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().clock_mut().advance(59);
    gate.approvals().approve(ticket).unwrap();
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Ok(AuthorizedOutcome::Tool {
            finding: Some(Finding::ApprovalRequired),
            action: ProposedAction::Permit,
            forwarded: true,
        })
    );
    assert_eq!(out.bytes, frame);

    // At the exact expiry tick the ticket can neither be approved nor
    // forwarded.
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
    gate.approvals().clock_mut().advance(60);
    assert_eq!(gate.approvals().approve(ticket), Err(TrustedError::InvalidTicket));
    assert_eq!(
        gate.relay_authorized(ticket, &frame, &mut out),
        Err(AuthorizedError::Approval(TrustedError::InvalidTicket))
    );
    assert!(out.untouched());
    assert_eq!(gate.state(), State::Closed);
}

#[test]
fn fabricated_ticket_and_divergent_policy_never_forward() {
    let rules = [
        rule(Effect::RequireApproval),
        Rule { server_id: "demo", tool_id: "denied", effect: Effect::Deny },
        Rule { server_id: "demo", tool_id: "allowed", effect: Effect::Allow },
    ];
    let frame = call(2, "fixture", "{}");

    // Default deny: presenting a ticket that was never issued forwards
    // nothing and closes the session.
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let mut out = Witness::fresh();
    assert_eq!(
        gate.relay_authorized(999, &frame, &mut out),
        Err(AuthorizedError::Approval(TrustedError::InvalidTicket))
    );
    assert!(out.untouched());
    assert_eq!(gate.state(), State::Closed);

    // Policy divergence at consumption time: an approval for "fixture"
    // cannot be spent on a tool the policy denies or allows outright,
    // and the divergence burns the ticket instead of leaving it pending
    // until expiry. Nothing is forwarded, the session closes, and the
    // same ticket can neither be approved nor spent afterwards.
    for name in ["denied", "allowed"] {
        let mut gate = interactive(&rules);
        ready(&mut gate);
        let mut out = Witness::fresh();
        let ticket = pending(&mut gate, 2, "fixture", "{}", &mut out);
        gate.approvals().approve(ticket).unwrap();
        assert_eq!(
            gate.relay_authorized(ticket, &call(3, name, "{}"), &mut out),
            Err(AuthorizedError::Approval(TrustedError::NotEligible))
        );
        assert!(out.untouched());
        assert_eq!(gate.state(), State::Closed);
        assert_eq!(
            gate.approvals().approve(ticket),
            Err(TrustedError::InvalidTicket)
        );
    }
}

#[test]
fn canonical_arguments_ignore_key_order_and_whitespace() {
    let rules = [rule(Effect::RequireApproval)];
    let mut gate = interactive(&rules);
    ready(&mut gate);
    let mut out = Witness::fresh();
    let ticket = pending(&mut gate, 2, "fixture", r#"{"a":1,"b":2}"#, &mut out);
    gate.approvals().approve(ticket).unwrap();
    // Same operation, different key order and whitespace in the frame:
    // the canonical binding is unchanged and the frame forwards once.
    let reordered = call(2, "fixture", r#"{ "b" : 2, "a" : 1 }"#);
    assert_eq!(
        gate.relay_authorized(ticket, &reordered, &mut out),
        Ok(AuthorizedOutcome::Tool {
            finding: Some(Finding::ApprovalRequired),
            action: ProposedAction::Permit,
            forwarded: true,
        })
    );
    assert_eq!(out.bytes, reordered);
    assert_eq!(out.writes, 1);
}

#[test]
fn fractional_numbers_never_receive_an_approval_binding() {
    let rules = [rule(Effect::RequireApproval)];
    for arguments in [r#"{"n":1.5}"#, r#"{"n":[1,2.5]}"#, r#"{"n":{"m":0.5}}"#] {
        let mut gate = interactive(&rules);
        ready(&mut gate);
        let mut out = Witness::fresh();
        let frame = call(2, "fixture", arguments);
        assert_eq!(
            gate.relay_client(&frame, &mut out),
            Err(AuthorizedError::Session(SessionError::Shape))
        );
        assert!(out.untouched());
        assert_eq!(gate.state(), State::Closed);
    }
}
