//! Fixed synthetic child for integration tests only; never executes tool arguments.
#![forbid(unsafe_code)]
use guardian_core::mediation::read_frame;
use std::io::{self, Write};

fn run() -> Result<(), ()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let transcript: [(&[u8], Option<&[u8]>); 4] = [
        (br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#,
         Some(br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}"#)),
        (br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, None),
        (br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
         Some(br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"fixture","inputSchema":{"type":"object"}}]}}"#)),
        (br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fixture","arguments":{}}}"#,
         Some(br#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"synthetic-result"}]}}"#)),
    ];
    for (expected, response) in transcript {
        let frame = read_frame(&mut input).map_err(|_| ())?.ok_or(())?;
        if frame != expected { return Err(()); }
        if let Some(bytes) = response {
            output.write_all(bytes).map_err(|_| ())?;
            output.write_all(b"\n").map_err(|_| ())?;
            output.flush().map_err(|_| ())?;
        }
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    if run().is_ok() { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::from(2) }
}
