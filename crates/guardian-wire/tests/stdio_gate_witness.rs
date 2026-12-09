//! Verify actual downstream process observations for a fixed synthetic transcript.
use guardian_core::{Effect, Finding, Mode, ProposedAction, Rule};
use guardian_core::mediation::read_frame;
use guardian_core::protocol::State;
use guardian_wire::session::gate::{FixtureGate, GateOutcome};
use std::io::{self, BufReader, BufRead, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const INIT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
const RESULT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
const NOTIFY: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
const CALL: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"arguments\":{}}}\n";
const RESPONSE: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"fixture-received\"}]}}\n";

fn frame(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, ()> {
    read_frame(reader).map(|frame| frame.map(|mut bytes| { bytes.push(b'\n'); bytes })).map_err(|_| ())
}

fn exchange(mut input: impl Write, mut output: impl BufRead, mode: Mode, effect: Option<Effect>)
    -> Result<(GateOutcome, bool), ()> {
    let rules: Vec<_> = effect.into_iter().map(|effect| Rule {
        server_id: "synthetic", tool_id: "fixture", effect
    }).collect();
    let mut gate = FixtureGate::new("synthetic", &rules, mode);
    gate.relay_client(INIT, &mut input).map_err(|_| ())?;
    let init = frame(&mut output)?.ok_or(())?;
    if init != RESULT { return Err(()); }
    gate.relay_server(&init, &mut io::sink()).map_err(|_| ())?;
    gate.relay_client(NOTIFY, &mut input).map_err(|_| ())?;
    if gate.state() != State::Ready { return Err(()); }
    let outcome = gate.relay_client(CALL, &mut input).map_err(|_| ())?;
    // Deliver EOF to the fixed child. The child independently reports
    // whether it received the call; a local policy finding is not evidence.
    drop(input);
    let received = match frame(&mut output)? {
        Some(response) => {
            if response != RESPONSE { return Err(()); }
            gate.relay_server(&response, &mut io::sink()).map_err(|_| ())?;
            if frame(&mut output)?.is_some() { return Err(()); }
            true
        }
        None => false,
    };
    gate.close();
    Ok((outcome, received))
}

fn run(mode: Mode, effect: Option<Effect>) -> (GateOutcome, bool, i32) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_guardian-wire-lab-child"))
        .env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().expect("start repository-built fixed child");
    let input = child.stdin.take().expect("child stdin");
    let output = BufReader::new(child.stdout.take().expect("child stdout"));
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || { let _ = tx.send(exchange(input, output, mode, effect)); });
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = rx.recv_timeout(Duration::from_secs(10));
    let mut exit = None;
    while result.is_ok() && Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() { exit = status.code(); break; }
        thread::sleep(Duration::from_millis(10));
    }
    if exit.is_none() { let _ = child.kill(); let _ = child.wait(); }
    worker.join().expect("fixture worker");
    let (outcome, received) = result.expect("fixture timeout").expect("fixture exchange");
    (outcome, received, exit.expect("fixture exit code"))
}

#[test]
fn real_child_observes_no_denied_call_and_one_permitted_call() {
    for (mode, effect, finding, action, forwarded) in [
        (Mode::Enforce, Some(Effect::Deny), Finding::Deny, ProposedAction::Block, false),
        (Mode::Enforce, None, Finding::Unknown, ProposedAction::Block, false),
        (Mode::Interactive, Some(Effect::RequireApproval), Finding::ApprovalRequired, ProposedAction::AwaitApproval, false),
        (Mode::Enforce, Some(Effect::Allow), Finding::Allow, ProposedAction::Permit, true),
        (Mode::Observe, Some(Effect::Deny), Finding::Deny, ProposedAction::ObserveOnly, true),
    ] {
        let (event, child_response, child_code) = run(mode, effect);
        assert_eq!(event, GateOutcome::Tool { finding: Some(finding), action, forwarded });
        assert_eq!(child_response, forwarded);
        assert_eq!(child_code, if forwarded { 10 } else { 0 });
    }
}
