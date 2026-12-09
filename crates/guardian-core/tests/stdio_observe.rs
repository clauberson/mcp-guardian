//! Real local pipes for a fixed synthetic transcript, not an arbitrary MCP proxy.
use guardian_core::{Effect, Finding, Rule};
use guardian_core::mediation::{read_frame, FixtureCall, FixtureSession, ObserveError};
use guardian_core::protocol::{Method, RequestId, Session, State};
use std::io::{BufReader, Write, BufRead};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const INIT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
const INIT_RESULT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}"#;
const NOTIFY: &[u8] = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LIST: &[u8] = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
const LIST_RESULT: &[u8] = br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"fixture","inputSchema":{"type":"object"}}]}}"#;
const CALL: &[u8] = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fixture","arguments":{}}}"#;
const CALL_RESULT: &[u8] = br#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"synthetic-result"}]}}"#;

fn send(writer: &mut impl Write, frame: &[u8]) -> Result<(), ObserveError> {
    writer.write_all(frame).and_then(|_| writer.write_all(b"\n"))
        .and_then(|_| writer.flush()).map_err(|_| ObserveError::FixtureFailure)
}
fn receive(reader: &mut impl BufRead, expected: &[u8]) -> Result<(), ObserveError> {
    let frame = read_frame(reader).map_err(|_| ObserveError::FixtureFailure)?
        .ok_or(ObserveError::FixtureFailure)?;
    if frame == expected { Ok(()) } else { Err(ObserveError::FixtureFailure) }
}

fn roundtrip(mut writer: impl Write, mut reader: impl BufRead, effect: Option<Effect>)
    -> Result<Finding, ObserveError> {
    let mut protocol = Session::default();
    let mut observe = FixtureSession::default();
    let id1 = RequestId::Integer(1);
    protocol.request(id1.clone(), Method::Initialize).map_err(|_| ObserveError::FixtureFailure)?;
    send(&mut writer, INIT)?;
    receive(&mut reader, INIT_RESULT)?;
    protocol.response(&id1, true, true).map_err(|_| ObserveError::FixtureFailure)?;
    send(&mut writer, NOTIFY)?;
    protocol.initialized().map_err(|_| ObserveError::FixtureFailure)?;
    observe.initialize()?;
    let id2 = RequestId::Integer(2);
    protocol.request(id2.clone(), Method::ToolsList).map_err(|_| ObserveError::FixtureFailure)?;
    send(&mut writer, LIST)?;
    receive(&mut reader, LIST_RESULT)?;
    protocol.response(&id2, true, true).map_err(|_| ObserveError::FixtureFailure)?;
    let id3 = RequestId::Integer(3);
    protocol.request(id3.clone(), Method::ToolsCall).map_err(|_| ObserveError::FixtureFailure)?;
    let rules: Vec<_> = effect.into_iter().map(|effect| Rule {
        server_id: "fixture-server", tool_id: "fixture", effect
    }).collect();
    let call = FixtureCall { server_id: "fixture-server", tool_id: "fixture", parameters: b"{}" };
    let (observation, result) = observe.observe(&rules, &call, |_| {
        send(&mut writer, CALL)?;
        receive(&mut reader, CALL_RESULT)?;
        protocol.response(&id3, true, true).map_err(|_| ObserveError::FixtureFailure)?;
        Ok(())
    })?;
    result?;
    if !observation.fixture_completed { return Err(ObserveError::FixtureFailure); }
    protocol.close();
    observe.close();
    if protocol.state() != State::Closed { return Err(ObserveError::FixtureFailure); }
    observation.finding.ok_or(ObserveError::FixtureFailure)
}

fn run(effect: Option<Effect>) -> Finding {
    // The only executable is Cargo's repository-built fixed fixture.
    let mut child = Command::new(env!("CARGO_BIN_EXE_guardian-lab-stdio-fixture"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().expect("start fixed fixture");
    let writer = child.stdin.take().expect("fixture stdin");
    let reader = BufReader::new(child.stdout.take().expect("fixture stdout"));
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || { let _ = tx.send(roundtrip(writer, reader, effect)); });
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = rx.recv_timeout(Duration::from_secs(5));
    let mut exit = None;
    while result.is_ok() && Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() { exit = Some(status); break; }
        thread::sleep(Duration::from_millis(10));
    }
    if exit.is_none() { let _ = child.kill(); let _ = child.wait(); }
    worker.join().expect("fixture worker");
    assert!(exit.is_some_and(|status| status.success()), "fixture failed or exceeded deadline");
    result.expect("fixture timeout").expect("fixture roundtrip")
}

#[test]
fn fixed_local_stdio_observe_preserves_results() {
    for (effect, expected) in [(Some(Effect::Allow), Finding::Allow),
                               (Some(Effect::Deny), Finding::Deny),
                               (None, Finding::Unknown)] {
        assert_eq!(run(effect), expected);
    }
}
