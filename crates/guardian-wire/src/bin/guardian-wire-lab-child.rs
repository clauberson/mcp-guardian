//! Fixed synthetic subprocess witness. No configurable command or tool execution.
#![forbid(unsafe_code)]
use guardian_core::mediation::read_frame;
use std::io::{self, Write};

const INIT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
const RESULT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}"#;
const NOTIFY: &[u8] = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const CALL: &[u8] = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fixture","arguments":{}}}"#;
const RESPONSE: &[u8] = br#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"fixture-received"}]}}"#;

fn run() -> Result<u8, ()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    if read_frame(&mut input).map_err(|_| ())?.as_deref() != Some(INIT) { return Err(()); }
    output.write_all(RESULT).and_then(|_| output.write_all(b"\n"))
        .and_then(|_| output.flush()).map_err(|_| ())?;
    if read_frame(&mut input).map_err(|_| ())?.as_deref() != Some(NOTIFY) { return Err(()); }
    match read_frame(&mut input).map_err(|_| ())? {
        None => Ok(0), // Independent child observed EOF without a tool call.
        Some(frame) if frame == CALL => {
            output.write_all(RESPONSE).and_then(|_| output.write_all(b"\n"))
                .and_then(|_| output.flush()).map_err(|_| ())?;
            if read_frame(&mut input).map_err(|_| ())?.is_some() { return Err(()); }
            Ok(10) // Independent child received exactly one fixed call.
        }
        _ => Err(()),
    }
}
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(run().unwrap_or(2))
}
