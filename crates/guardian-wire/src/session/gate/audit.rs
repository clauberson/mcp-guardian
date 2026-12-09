//! Bounded, payload-free audit witness for the synthetic wire gate.
//! Not persistent, authenticated, tamper-evident or suitable as a production audit sink.
use super::{FixtureGate, GateOutcome};
use crate::session::SessionError;
use guardian_core::{Mode, Rule};
use guardian_core::protocol::State;
use std::io::Write;

pub const MAX_EVENTS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction { Client, Server }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    pub sequence: u64,
    pub mode: Mode,
    pub direction: Direction,
    pub outcome: Result<GateOutcome, SessionError>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditError { Capacity, Relay(SessionError) }

/// Owns the fixture gate, preventing accidental unaudited calls via this wrapper.
/// All successful reservations are recorded, including output failures. The
/// fixed event budget is reserved before any relay operation. No eviction.
pub struct AuditedFixture<'a> {
    gate: FixtureGate<'a>,
    mode: Mode,
    events: Vec<Event>,
    exhausted: bool,
}

impl<'a> AuditedFixture<'a> {
    pub fn new(server_id: &'a str, rules: &'a [Rule<'a>], mode: Mode) -> Self {
        Self { gate: FixtureGate::new(server_id, rules, mode), mode,
               events: Vec::with_capacity(MAX_EVENTS), exhausted: false }
    }
    pub fn events(&self) -> &[Event] { &self.events }
    pub fn exhausted(&self) -> bool { self.exhausted }
    pub fn state(&self) -> State { self.gate.state() }
    pub fn close(&mut self) { self.gate.close(); }

    fn relay(&mut self, direction: Direction, raw: &[u8], writer: &mut impl Write)
        -> Result<GateOutcome, AuditError> {
        if self.events.len() == MAX_EVENTS {
            self.exhausted = true;
            self.gate.close();
            return Err(AuditError::Capacity);
        }
        let outcome = match direction {
            Direction::Client => self.gate.relay_client(raw, writer),
            Direction::Server => self.gate.relay_server(raw, writer),
        };
        self.events.push(Event { sequence: self.events.len() as u64 + 1,
            mode: self.mode, direction, outcome });
        outcome.map_err(AuditError::Relay)
    }
    pub fn relay_client(&mut self, raw: &[u8], writer: &mut impl Write)
        -> Result<GateOutcome, AuditError> {
        self.relay(Direction::Client, raw, writer)
    }
    pub fn relay_server(&mut self, raw: &[u8], writer: &mut impl Write)
        -> Result<GateOutcome, AuditError> {
        self.relay(Direction::Server, raw, writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_core::{Effect, Finding, ProposedAction};
    use std::io;
    const INIT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const RESULT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const NOTIFY: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
    const CALL: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":\"synthetic-private-id\",\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"arguments\":{\"token\":\"synthetic-secret\"}}}\n";
    fn ready<'a>(rules: &'a [Rule<'a>], mode: Mode) -> AuditedFixture<'a> {
        let mut a = AuditedFixture::new("demo", rules, mode);
        a.relay_client(INIT, &mut io::sink()).unwrap();
        a.relay_server(RESULT, &mut io::sink()).unwrap();
        a.relay_client(NOTIFY, &mut io::sink()).unwrap();
        a
    }
    #[test]
    fn denial_audit_contains_only_fixed_metadata() {
        let rules = [Rule { server_id: "demo", tool_id: "fixture", effect: Effect::Deny }];
        let mut a = ready(&rules, Mode::Enforce);
        let mut out = Vec::new();
        let outcome = a.relay_client(CALL, &mut out).unwrap();
        assert_eq!(outcome, GateOutcome::Tool { finding: Some(Finding::Deny),
            action: ProposedAction::Block, forwarded: false });
        assert!(out.is_empty());
        assert_eq!(a.events().iter().map(|e| e.sequence).collect::<Vec<_>>(), vec![1,2,3,4]);
        assert_eq!(a.events()[1].direction, Direction::Server);
        assert_eq!(a.events()[3].outcome, Ok(outcome));
        let text = format!("{:?}", a.events());
        for secret in ["synthetic-secret", "synthetic-private-id", "fixture", "demo"] {
            assert!(!text.contains(secret));
        }
    }
    #[test]
    fn wire_and_writer_errors_are_recorded() {
        let mut a = AuditedFixture::new("demo", &[], Mode::Observe);
        assert_eq!(a.relay_client(b"invalid\n", &mut io::sink()), Err(AuditError::Relay(SessionError::Wire)));
        assert_eq!(a.events()[0].outcome, Err(SessionError::Wire));
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> { Err(io::ErrorKind::BrokenPipe.into()) }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let mut a = AuditedFixture::new("demo", &[], Mode::Observe);
        assert_eq!(a.relay_client(INIT, &mut Broken), Err(AuditError::Relay(SessionError::Output)));
        assert_eq!(a.events()[0].outcome, Err(SessionError::Output));
        assert_eq!(a.state(), State::Closed);
    }
    #[test]
    fn capacity_ends_session_before_further_output_without_eviction() {
        let mut a = ready(&[], Mode::Observe);
        for n in 2..=127 {
            let req = format!("{{\"jsonrpc\":\"2.0\",\"id\":{n},\"method\":\"ping\"}}\n");
            let res = format!("{{\"jsonrpc\":\"2.0\",\"id\":{n},\"result\":{{}}}}\n");
            a.relay_client(req.as_bytes(), &mut io::sink()).unwrap();
            a.relay_server(res.as_bytes(), &mut io::sink()).unwrap();
        }
        a.relay_client(b"{\"jsonrpc\":\"2.0\",\"id\":128,\"method\":\"ping\"}\n", &mut io::sink()).unwrap();
        assert_eq!(a.events().len(), MAX_EVENTS);
        let mut out = Vec::new();
        assert_eq!(a.relay_server(b"{\"jsonrpc\":\"2.0\",\"id\":128,\"result\":{}}\n", &mut out), Err(AuditError::Capacity));
        assert!(out.is_empty());
        assert!(a.exhausted());
        assert_eq!(a.state(), State::Closed);
        assert_eq!(a.events().len(), MAX_EVENTS);
        assert_eq!(a.events()[0].sequence, 1);
        assert_eq!(a.events()[MAX_EVENTS-1].sequence, MAX_EVENTS as u64);
    }
}
