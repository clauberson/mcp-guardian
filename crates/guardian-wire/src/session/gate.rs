//! Policy-aware relay for synthetic, explicitly supplied streams only.
//! This is not an authenticated runtime gateway or trusted policy loader.
pub mod audit;

use super::{Accepted, SessionError, WireSession};
use crate::parse_frame;
use guardian_core::{evaluate, propose, Finding, Mode, ProposedAction, Rule};
use guardian_core::protocol::{Method, State};
use serde_json::Value;
use std::io::Write;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateOutcome {
    Control(Accepted),
    Tool { finding: Option<Finding>, action: ProposedAction, forwarded: bool },
    Halted(ProposedAction),
}

/// The caller configures an unauthenticated fixture identity and immutable
/// policy. The gate itself derives the tool name from the frame being sent.
pub struct FixtureGate<'a> {
    wire: WireSession,
    server_id: &'a str,
    rules: &'a [Rule<'a>],
    mode: Mode,
}

impl<'a> FixtureGate<'a> {
    pub fn new(server_id: &'a str, rules: &'a [Rule<'a>], mode: Mode) -> Self {
        Self { wire: WireSession::default(), server_id, rules, mode }
    }
    pub fn state(&self) -> State { self.wire.state() }
    pub fn close(&mut self) { self.wire.close(); }

    fn halted(&mut self) -> Option<GateOutcome> {
        let action = match self.mode {
            Mode::Lockdown => ProposedAction::Block,
            Mode::Simulate => ProposedAction::SimulateOnly,
            _ => return None,
        };
        self.close();
        Some(GateOutcome::Halted(action))
    }

    fn client_inner(&mut self, raw: &[u8], writer: &mut impl Write)
        -> Result<GateOutcome, SessionError> {
        if let Some(event) = self.halted() { return Ok(event); }
        let parsed = parse_frame(raw)?;
        let accepted = self.wire.client_value(&parsed)?;
        if accepted == Accepted::Request(Method::ToolsCall) {
            let tool = parsed.get("params").and_then(|p| p.get("name"))
                .and_then(Value::as_str).ok_or(SessionError::Shape)?;
            let finding = evaluate(self.rules, self.server_id, tool);
            let action = propose(self.mode, finding);
            let forwarded = matches!(action, ProposedAction::ObserveOnly | ProposedAction::Permit);
            if forwarded {
                writer.write_all(raw).and_then(|_| writer.flush()).map_err(|_| SessionError::Output)?;
            } else {
                // No downstream write or flush. End the session because no
                // synthetic JSON-RPC denial response is generated yet.
                self.close();
            }
            Ok(GateOutcome::Tool { finding: finding.ok(), action, forwarded })
        } else {
            writer.write_all(raw).and_then(|_| writer.flush()).map_err(|_| SessionError::Output)?;
            Ok(GateOutcome::Control(accepted))
        }
    }

    /// Structural validation and policy evaluation precede any tool-call write.
    /// The caller must discard both streams after closure or output errors.
    pub fn relay_client(&mut self, raw: &[u8], writer: &mut impl Write)
        -> Result<GateOutcome, SessionError> {
        let result = self.client_inner(raw, writer);
        if result.is_err() { self.close(); }
        result
    }

    pub fn relay_server(&mut self, raw: &[u8], writer: &mut impl Write)
        -> Result<GateOutcome, SessionError> {
        if let Some(event) = self.halted() { return Ok(event); }
        self.wire.relay_server(raw, writer).map(GateOutcome::Control)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_core::Effect;
    use std::io::{self, Write};

    const INIT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const RESULT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const NOTIFY: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
    const CALL: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"arguments\":{}}}\n";

    #[derive(Default)]
    struct Witness { bytes: Vec<u8>, writes: usize, flushes: usize }
    impl Write for Witness {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> { self.flushes += 1; Ok(()) }
    }
    impl Witness {
        fn untouched(&self) -> bool { self.bytes.is_empty() && self.writes == 0 && self.flushes == 0 }
    }
    fn rule(effect: Effect) -> Rule<'static> {
        Rule { server_id: "synthetic", tool_id: "fixture", effect }
    }
    fn ready<'a>(rules: &'a [Rule<'a>], mode: Mode) -> FixtureGate<'a> {
        let mut gate = FixtureGate::new("synthetic", rules, mode);
        gate.relay_client(INIT, &mut io::sink()).unwrap();
        gate.relay_server(RESULT, &mut io::sink()).unwrap();
        gate.relay_client(NOTIFY, &mut io::sink()).unwrap();
        assert_eq!(gate.state(), State::Ready);
        gate
    }

    #[test]
    fn explicit_deny_and_unknown_do_not_touch_downstream_writer() {
        let deny = [rule(Effect::Allow), rule(Effect::Deny)];
        for (rules, finding) in [(&deny[..], Finding::Deny), (&[][..], Finding::Unknown)] {
            for mode in [Mode::Enforce, Mode::Interactive] {
                let mut gate = ready(rules, mode);
                let mut witness = Witness::default();
                assert_eq!(gate.relay_client(CALL, &mut witness),
                    Ok(GateOutcome::Tool { finding: Some(finding), action: ProposedAction::Block, forwarded: false }));
                assert!(witness.untouched());
                assert_eq!(gate.state(), State::Closed);
                assert!(gate.relay_client(CALL, &mut witness).is_err());
                assert!(witness.untouched());
            }
        }
    }

    #[test]
    fn observe_preserves_denied_bytes_and_allow_preserves_bytes() {
        for (mode, effect, finding, action) in [
            (Mode::Observe, Effect::Deny, Finding::Deny, ProposedAction::ObserveOnly),
            (Mode::Enforce, Effect::Allow, Finding::Allow, ProposedAction::Permit),
        ] {
            let rules = [rule(effect)];
            let mut gate = ready(&rules, mode);
            let mut witness = Witness::default();
            assert_eq!(gate.relay_client(CALL, &mut witness),
                Ok(GateOutcome::Tool { finding: Some(finding), action, forwarded: true }));
            assert_eq!(witness.bytes, CALL);
            assert_eq!(witness.writes, 1);
            assert_eq!(witness.flushes, 1);
        }
    }

    #[test]
    fn actual_wire_tool_name_controls_decision() {
        let rules = [rule(Effect::Allow)];
        let mut gate = ready(&rules, Mode::Enforce);
        let altered = std::str::from_utf8(CALL).unwrap().replace("fixture", "other");
        let mut witness = Witness::default();
        assert_eq!(gate.relay_client(altered.as_bytes(), &mut witness),
            Ok(GateOutcome::Tool { finding: Some(Finding::Unknown), action: ProposedAction::Block, forwarded: false }));
        assert!(witness.untouched());
    }

    #[test]
    fn invalid_policy_and_pending_approval_never_forward() {
        let invalid = [Rule { server_id: "bad id", ..rule(Effect::Allow) }];
        let approval = [rule(Effect::RequireApproval)];
        for (rules, finding, action) in [
            (&invalid[..], None, ProposedAction::Block),
            (&approval[..], Some(Finding::ApprovalRequired), ProposedAction::AwaitApproval),
        ] {
            let mut gate = ready(rules, Mode::Interactive);
            let mut witness = Witness::default();
            assert_eq!(gate.relay_client(CALL, &mut witness),
                Ok(GateOutcome::Tool { finding, action, forwarded: false }));
            assert!(witness.untouched());
            assert_eq!(gate.state(), State::Closed);
        }
    }

    #[test]
    fn lockdown_and_simulation_send_no_traffic() {
        let rules = [rule(Effect::Allow)];
        for (mode, action) in [(Mode::Lockdown, ProposedAction::Block), (Mode::Simulate, ProposedAction::SimulateOnly)] {
            let mut gate = FixtureGate::new("synthetic", &rules, mode);
            let mut witness = Witness::default();
            assert_eq!(gate.relay_client(INIT, &mut witness), Ok(GateOutcome::Halted(action)));
            assert_eq!(gate.relay_server(RESULT, &mut witness), Ok(GateOutcome::Halted(action)));
            assert!(witness.untouched());
            assert_eq!(gate.state(), State::Closed);
        }
    }

    #[test]
    fn malformed_calls_never_touch_writer_even_in_observe() {
        let rules = [rule(Effect::Allow)];
        let mut gate = ready(&rules, Mode::Observe);
        let mut witness = Witness::default();
        let invalid = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"name\":\"other\"}}\n";
        assert_eq!(gate.relay_client(invalid, &mut witness), Err(SessionError::Wire));
        assert!(witness.untouched());
        assert_eq!(gate.state(), State::Closed);
    }
}
