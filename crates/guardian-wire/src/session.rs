//! Bounded directional wire/session bridge for an explicit MCP fixture subset.
//! Not authentication, policy enforcement or a complete transport.
use super::{decode_value, only, parse_frame, Envelope, Id, Method, WireError};
use guardian_core::protocol::{Method as CoreMethod, RequestId, Session, State};
use serde_json::{Map, Value};
use std::io::Write;

pub mod gate;

pub const FIXTURE_VERSION: &str = "2025-06-18";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    Wire,
    Shape,
    Direction,
    Lifecycle,
    Unsupported,
    Output,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accepted {
    Request(CoreMethod),
    Initialized,
    Response(CoreMethod),
}

fn id(value: Id) -> RequestId {
    match value {
        Id::Integer(i) => RequestId::Integer(i),
        Id::Text(s) => RequestId::Text(s),
    }
}

fn object(value: Option<&Value>) -> Result<&Map<String, Value>, SessionError> {
    value.and_then(Value::as_object).ok_or(SessionError::Shape)
}
fn bounded_label(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| !s.is_empty() && s.len() <= 128
        && !s.chars().any(char::is_control))
}
fn empty_params(o: &Map<String, Value>) -> bool {
    o.get("params").is_none_or(|p| p.as_object().is_some_and(Map::is_empty))
}
fn info(value: Option<&Value>) -> Result<(), SessionError> {
    let obj = object(value)?;
    if !only(obj, &["name", "version"]) || !bounded_label(obj.get("name"))
        || !bounded_label(obj.get("version")) {
        return Err(SessionError::Shape);
    }
    Ok(())
}
fn client_init(o: &Map<String, Value>) -> Result<(), SessionError> {
    let p = object(o.get("params"))?;
    if !only(p, &["protocolVersion", "capabilities", "clientInfo"])
        || p.get("protocolVersion").and_then(Value::as_str) != Some(FIXTURE_VERSION) {
        return Err(SessionError::Unsupported);
    }
    if !object(p.get("capabilities"))?.is_empty() { return Err(SessionError::Unsupported); }
    info(p.get("clientInfo"))
}
fn server_init(o: &Map<String, Value>) -> Result<bool, SessionError> {
    let r = object(o.get("result"))?;
    if !only(r, &["protocolVersion", "capabilities", "serverInfo"])
        || r.get("protocolVersion").and_then(Value::as_str) != Some(FIXTURE_VERSION) {
        return Err(SessionError::Unsupported);
    }
    info(r.get("serverInfo"))?;
    let caps = object(r.get("capabilities"))?;
    if !only(caps, &["tools"]) { return Err(SessionError::Unsupported); }
    match caps.get("tools") {
        None => Ok(false),
        Some(Value::Object(tools)) if tools.is_empty() => Ok(true),
        _ => Err(SessionError::Unsupported),
    }
}
fn call_params(o: &Map<String, Value>) -> Result<(), SessionError> {
    let p = object(o.get("params"))?;
    if !only(p, &["name", "arguments"]) || !bounded_label(p.get("name"))
        || p.get("arguments").is_some_and(|a| !a.is_object()) {
        return Err(SessionError::Shape);
    }
    Ok(())
}
impl From<WireError> for SessionError {
    fn from(_: WireError) -> Self { Self::Wire }
}

/// One direction-aware session. Errors close it permanently. No IDs, payloads
/// or error text are returned by the public relay API.
#[derive(Default)]
pub struct WireSession {
    core: Session,
    tools: bool,
}
impl WireSession {
    pub fn state(&self) -> State { self.core.state() }
    pub fn close(&mut self) { self.core.close(); self.tools = false; }

    fn client(&mut self, raw: &[u8]) -> Result<Accepted, SessionError> {
        self.client_value(&parse_frame(raw)?)
    }
    fn client_value(&mut self, parsed: &Value) -> Result<Accepted, SessionError> {
        let o = parsed.as_object().ok_or(SessionError::Shape)?;
        match decode_value(parsed)? {
            Envelope::Request { id: request_id, method } => {
                let m = match method {
                    Method::Initialize => { client_init(o)?; CoreMethod::Initialize }
                    Method::Ping if empty_params(o) => CoreMethod::Ping,
                    Method::ToolsList if self.tools && empty_params(o) => CoreMethod::ToolsList,
                    Method::ToolsCall if self.tools => { call_params(o)?; CoreMethod::ToolsCall }
                    _ => return Err(SessionError::Unsupported),
                };
                self.core.request(id(request_id), m).map_err(|_| SessionError::Lifecycle)?;
                Ok(Accepted::Request(m))
            }
            Envelope::Notification { method: Method::Initialized } if empty_params(o) => {
                self.core.initialized().map_err(|_| SessionError::Lifecycle)?;
                Ok(Accepted::Initialized)
            }
            _ => Err(SessionError::Direction),
        }
    }
    fn server(&mut self, raw: &[u8]) -> Result<Accepted, SessionError> {
        let parsed = parse_frame(raw)?;
        let o = parsed.as_object().ok_or(SessionError::Shape)?;
        match decode_value(&parsed)? {
            Envelope::Response { id: response_id, success } => {
                let initializing = self.core.state() == State::Initializing;
                let tools = if initializing && success { server_init(o)? } else { false };
                let m = self.core.response(&id(response_id), success, true)
                    .map_err(|_| SessionError::Lifecycle)?;
                if initializing { self.tools = tools; }
                Ok(Accepted::Response(m))
            }
            _ => Err(SessionError::Direction),
        }
    }

    fn relay(&mut self, raw: &[u8], writer: &mut impl Write, from_client: bool)
        -> Result<Accepted, SessionError> {
        let accepted = if from_client { self.client(raw) } else { self.server(raw) };
        let result = accepted.and_then(|event| {
            writer.write_all(raw).and_then(|_| writer.flush())
                .map_err(|_| SessionError::Output)?;
            Ok(event)
        });
        if result.is_err() { self.close(); }
        result
    }

    /// Validate direction, envelope and lifecycle before writing original bytes.
    /// No authorization is performed; caller must discard both streams on error.
    pub fn relay_client(&mut self, raw: &[u8], writer: &mut impl Write) -> Result<Accepted, SessionError> {
        self.relay(raw, writer, true)
    }
    pub fn relay_server(&mut self, raw: &[u8], writer: &mut impl Write) -> Result<Accepted, SessionError> {
        self.relay(raw, writer, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    const INIT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const RESULT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const NO_TOOLS: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n";
    const NOTIFY: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
    const CALL: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"arguments\":{}}}\n";
    const RESPONSE: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n";

    fn ready(result: &[u8]) -> WireSession {
        let mut s = WireSession::default();
        let mut out = Vec::new();
        s.relay_client(INIT, &mut out).unwrap();
        assert_eq!(out, INIT);
        out.clear();
        s.relay_server(result, &mut out).unwrap();
        assert_eq!(out, result);
        out.clear();
        s.relay_client(NOTIFY, &mut out).unwrap();
        assert_eq!(out, NOTIFY);
        assert_eq!(s.state(), State::Ready);
        s
    }
    #[test]
    fn valid_transcript_preserves_exact_bytes() {
        let mut s = ready(RESULT);
        let mut out = Vec::new();
        assert_eq!(s.relay_client(CALL, &mut out), Ok(Accepted::Request(CoreMethod::ToolsCall)));
        assert_eq!(out, CALL);
        out.clear();
        assert_eq!(s.relay_server(RESPONSE, &mut out), Ok(Accepted::Response(CoreMethod::ToolsCall)));
        assert_eq!(out, RESPONSE);
        out.clear();
        assert_eq!(s.relay_server(RESPONSE, &mut out), Err(SessionError::Lifecycle));
        assert!(out.is_empty());
        assert_eq!(s.state(), State::Closed);
    }
    #[test]
    fn premature_wrong_direction_and_unsupported_capability_never_write() {
        for mut s in [WireSession::default(), ready(NO_TOOLS)] {
            let mut out = Vec::new();
            assert!(s.relay_client(CALL, &mut out).is_err());
            assert!(out.is_empty());
            assert_eq!(s.state(), State::Closed);
        }
        let mut s = ready(RESULT);
        let mut out = Vec::new();
        assert_eq!(s.relay_server(CALL, &mut out), Err(SessionError::Direction));
        assert!(out.is_empty());
    }
    #[test]
    fn actual_version_mismatch_rejects_response() {
        let mut s = WireSession::default();
        s.relay_client(INIT, &mut io::sink()).unwrap();
        let changed = std::str::from_utf8(RESULT).unwrap().replace(FIXTURE_VERSION, "unsupported");
        let mut out = Vec::new();
        assert_eq!(s.relay_server(changed.as_bytes(), &mut out), Err(SessionError::Unsupported));
        assert!(out.is_empty());
        assert_eq!(s.state(), State::Closed);
    }
    #[test]
    fn invalid_call_or_duplicate_id_closes_before_write() {
        let mut s = ready(RESULT);
        let invalid = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"name\":\"other\"}}\n";
        let mut out = Vec::new();
        assert_eq!(s.relay_client(invalid, &mut out), Err(SessionError::Wire));
        assert!(out.is_empty());
        let mut s = ready(RESULT);
        s.relay_client(CALL, &mut io::sink()).unwrap();
        assert_eq!(s.relay_client(CALL, &mut out), Err(SessionError::Lifecycle));
        assert!(out.is_empty());
    }
    #[test]
    fn failed_output_terminates_session() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> { Err(io::ErrorKind::BrokenPipe.into()) }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let mut s = WireSession::default();
        assert_eq!(s.relay_client(INIT, &mut Broken), Err(SessionError::Output));
        assert_eq!(s.state(), State::Closed);
        let mut out = Vec::new();
        assert!(s.relay_client(INIT, &mut out).is_err());
        assert!(out.is_empty());
    }
}
