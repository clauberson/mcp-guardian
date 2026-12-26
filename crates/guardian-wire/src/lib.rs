//! Experimental strict JSON envelope parser; no transport or authorization.
#![forbid(unsafe_code)]

pub mod session;
pub mod policy;
#[cfg(target_os = "linux")]
pub mod local_peer;
#[cfg(target_os = "linux")]
pub mod local_listener;
use serde_core::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

const MAX_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError { Invalid }
#[derive(Clone, Eq, PartialEq)]
pub enum Id { Integer(i64), Text(String) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method { Initialize, Ping, ToolsList, ToolsCall, Initialized }
#[derive(Clone, Eq, PartialEq)]
pub enum Envelope {
    Request { id: Id, method: Method },
    Notification { method: Method },
    Response { id: Id, success: bool },
}

struct Strict(usize);
impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.0 > MAX_DEPTH { return Err(de::Error::custom("depth limit")); }
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("bounded JSON") }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> { Ok(Value::Bool(v)) }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> { Ok(Value::Number(v.into())) }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> { Ok(Value::Number(v.into())) }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> { Ok(Value::String(v.into())) }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> { Ok(Value::String(v)) }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(v) = a.next_element_seed(Strict(self.0 + 1))? { values.push(v); }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if values.contains_key(&k) { return Err(de::Error::custom("duplicate field")); }
            let v = a.next_value_seed(Strict(self.0 + 1))?;
            values.insert(k, v);
        }
        Ok(Value::Object(values))
    }
}

fn parse_id(v: Option<&Value>) -> Result<Id, WireError> {
    match v {
        Some(Value::Number(n)) => n.as_i64().map(Id::Integer).ok_or(WireError::Invalid),
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 128
            && !s.chars().any(char::is_control) => Ok(Id::Text(s.clone())),
        _ => Err(WireError::Invalid),
    }
}
fn only(map: &Map<String, Value>, fields: &[&str]) -> bool {
    map.keys().all(|key| fields.contains(&key.as_str()))
}

/// Decode a single explicit LF-terminated fixture frame. Return metadata only;
/// IDs may contain sensitive data and must not be logged. No execution or grant.
fn parse_frame(raw: &[u8]) -> Result<Value, WireError> {
    if raw.len() > MAX_BYTES + 1 || raw.last() != Some(&b'\n') { return Err(WireError::Invalid); }
    let body = &raw[..raw.len()-1];
    if body.contains(&b'\n') { return Err(WireError::Invalid); }
    parse_document(body)
}

fn parse_document(body: &[u8]) -> Result<Value, WireError> {
    if body.len() > MAX_BYTES || std::str::from_utf8(body).is_err() { return Err(WireError::Invalid); }
    let mut d = serde_json::Deserializer::from_slice(body);
    let v = Strict(1).deserialize(&mut d).map_err(|_| WireError::Invalid)?;
    d.end().map_err(|_| WireError::Invalid)?;
    Ok(v)
}

pub fn decode_frame(raw: &[u8]) -> Result<Envelope, WireError> {
    decode_value(&parse_frame(raw)?)
}

fn decode_value(v: &Value) -> Result<Envelope, WireError> {
    let o = v.as_object().ok_or(WireError::Invalid)?;
    if o.get("jsonrpc").and_then(Value::as_str) != Some("2.0") { return Err(WireError::Invalid); }
    if let Some(method) = o.get("method") {
        if !only(o, &["jsonrpc", "method", "id", "params"])
            || o.get("params").is_some_and(|p| !p.is_object()) { return Err(WireError::Invalid); }
        let m = match method.as_str() {
            Some("initialize") => Method::Initialize,
            Some("ping") => Method::Ping,
            Some("tools/list") => Method::ToolsList,
            Some("tools/call") => Method::ToolsCall,
            Some("notifications/initialized") => Method::Initialized,
            _ => return Err(WireError::Invalid),
        };
        return if m == Method::Initialized && !o.contains_key("id") {
            Ok(Envelope::Notification { method: m })
        } else if m != Method::Initialized {
            Ok(Envelope::Request { id: parse_id(o.get("id"))?, method: m })
        } else { Err(WireError::Invalid) };
    }
    let id = parse_id(o.get("id"))?;
    if o.len() == 3 && o.contains_key("result") { return Ok(Envelope::Response { id, success: true }); }
    if o.len() == 3 {
        if let Some(e) = o.get("error").and_then(Value::as_object) {
            if only(e, &["code", "message", "data"]) && e.get("code").and_then(Value::as_i64).is_some()
                && e.get("message").is_some_and(Value::is_string) {
                return Ok(Envelope::Response { id, success: false });
            }
        }
    }
    Err(WireError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supported_shapes() {
        assert!(matches!(decode_frame(b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":7,\"params\":{}}\n"), Ok(Envelope::Request { id: Id::Integer(7), method: Method::ToolsCall })));
        assert!(matches!(decode_frame(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"), Ok(Envelope::Notification { method: Method::Initialized })));
        assert!(matches!(decode_frame(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":null}\n"), Ok(Envelope::Response { id: Id::Integer(7), success: true })));
    }
    #[test]
    fn malformed_and_ambiguous_envelopes_rejected() {
        for raw in [
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"ping\"}\n".as_slice(),
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"a\":1,\"a\":2}}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1.0,\"method\":\"ping\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{},\"error\":{}}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"unsupported\"}\n",
            b"{}\n{}\n", b"{}",
        ] { assert!(matches!(decode_frame(raw), Err(WireError::Invalid))); }
    }
    #[test]
    fn bounded_frames_and_depth() {
        let mut oversized = vec![b' '; MAX_BYTES + 1]; oversized.push(b'\n');
        assert!(matches!(decode_frame(&oversized), Err(WireError::Invalid)));
        let deep = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}0{}}}\n", "[".repeat(80), "]".repeat(80));
        assert!(matches!(decode_frame(deep.as_bytes()), Err(WireError::Invalid)));
        assert!(matches!(decode_frame(&[0xff,b'\n']), Err(WireError::Invalid)));
    }
    #[test]
    fn envelope_shape_and_id_negatives_rejected() {
        // Framing/shape: empty frame, truncated JSON, trailing document,
        // non-object top level, missing/wrong-typed jsonrpc version.
        for raw in [
            b"\n".as_slice(),
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"\n",
            b"{} {}\n",
            b"[]\n", b"null\n", b"\"ping\"\n", b"123\n",
            b"{\"method\":\"ping\",\"id\":1}\n",
            b"{\"jsonrpc\":\"1.0\",\"method\":\"ping\",\"id\":1}\n",
            b"{\"jsonrpc\":2,\"method\":\"ping\",\"id\":1}\n",
            // Id: absent, null, empty/oversized/control text, above i64,
            // array and object ids.
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":null}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":\"\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":\"\\u0001\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":9223372036854775808}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":[1]}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":{}}\n",
            // Params must be an object; no extra top-level fields;
            // the initialized notification must not carry an id.
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1,\"params\":[]}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1,\"params\":\"x\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1,\"extra\":true}\n",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"id\":1}\n",
            // Malformed error responses.
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":\"x\",\"message\":\"m\"}}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1}}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1,\"message\":2}}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1,\"message\":\"m\",\"extra\":1}}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":\"boom\"}\n",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{},\"extra\":1}\n",
        ] { assert!(matches!(decode_frame(raw), Err(WireError::Invalid)), "{raw:?}"); }
        let long_id = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":\"{}\"}}\n",
            "a".repeat(129));
        assert!(matches!(decode_frame(long_id.as_bytes()), Err(WireError::Invalid)));
        // Boundary: a 128-byte text id is still accepted.
        let max_id = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":\"{}\"}}\n",
            "a".repeat(128));
        assert!(matches!(decode_frame(max_id.as_bytes()),
            Ok(Envelope::Request { method: Method::Ping, .. })));
    }
}
