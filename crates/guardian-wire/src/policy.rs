//! Strict, immutable fixture policy document loader.
//! Validity is not authenticity: callers must not treat untrusted bytes as authority.
use crate::{only, parse_document};
use guardian_core::{evaluate, Effect, Rule};
use serde_json::Value;

const MAX_RULES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError { Invalid }

struct OwnedRule {
    server_id: String,
    tool_id: String,
    effect: Effect,
}

pub struct FixturePolicy {
    revision: String,
    rules: Vec<OwnedRule>,
}

fn identifier(value: Option<&Value>) -> Result<&str, PolicyError> {
    value.and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 64
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
        .ok_or(PolicyError::Invalid)
}

impl FixturePolicy {
    /// Parses one explicitly supplied document, at most 64 KiB.
    /// Never skips invalid rules or falls back to another policy.
    pub fn load(bytes: &[u8]) -> Result<Self, PolicyError> {
        let value = parse_document(bytes).map_err(|_| PolicyError::Invalid)?;
        let root = value.as_object().ok_or(PolicyError::Invalid)?;
        if !only(root, &["schema_version", "revision", "rules"])
            || root.get("schema_version").and_then(Value::as_u64) != Some(1) {
            return Err(PolicyError::Invalid);
        }
        let revision = identifier(root.get("revision"))?.to_owned();
        let entries = root.get("rules").and_then(Value::as_array).ok_or(PolicyError::Invalid)?;
        if entries.len() > MAX_RULES { return Err(PolicyError::Invalid); }
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            let obj = entry.as_object().ok_or(PolicyError::Invalid)?;
            if !only(obj, &["server_id", "tool_id", "effect"]) { return Err(PolicyError::Invalid); }
            let server_id = identifier(obj.get("server_id"))?.to_owned();
            let tool_id = identifier(obj.get("tool_id"))?.to_owned();
            let effect = match obj.get("effect").and_then(Value::as_str) {
                Some("allow") => Effect::Allow,
                Some("deny") => Effect::Deny,
                Some("require_approval") => Effect::RequireApproval,
                _ => return Err(PolicyError::Invalid),
            };
            rules.push(OwnedRule { server_id, tool_id, effect });
        }
        let policy = Self { revision, rules };
        // Keep the core's actual validation authoritative if its limits change.
        evaluate(&policy.rules(), "fixture", "fixture").map_err(|_| PolicyError::Invalid)?;
        Ok(policy)
    }

    /// A label from the document, not a cryptographic revision or signature.
    pub fn revision(&self) -> &str { &self.revision }

    pub fn rules(&self) -> Vec<Rule<'_>> {
        self.rules.iter().map(|r| Rule {
            server_id: &r.server_id, tool_id: &r.tool_id, effect: r.effect,
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_core::{Finding, Mode, ProposedAction, propose};
    use crate::session::gate::{FixtureGate, GateOutcome};

    #[test]
    fn strict_document_feeds_existing_deny_precedence() {
        let p = FixturePolicy::load(br#"{
          "schema_version":1,"revision":"fixture-v1","rules":[
            {"server_id":"demo","tool_id":"fixture","effect":"allow"},
            {"server_id":"demo","tool_id":"fixture","effect":"deny"}
          ]
        }"#).unwrap();
        assert_eq!(p.revision(), "fixture-v1");
        assert_eq!(evaluate(&p.rules(), "demo", "fixture"), Ok(Finding::Deny));
        assert_eq!(evaluate(&p.rules(), "demo", "other"), Ok(Finding::Unknown));
    }

    #[test]
    fn invalid_or_unknown_fields_reject_entire_document() {
        for raw in [
            br#"{"schema_version":1,"revision":"rev","rules":[],"extra":true}"#.as_slice(),
            br#"{"schema_version":1,"revision":"rev","rules":[{"server_id":"demo","tool_id":"fixture","effect":"allow"},{"server_id":"demo","tool_id":"fixture","effect":"unsupported"}]}"#,
            br#"{"schema_version":true,"revision":"rev","rules":[]}"#,
            br#"{"schema_version":1.0,"revision":"rev","rules":[]}"#,
            br#"{"schema_version":1,"revision":"bad id","rules":[]}"#,
            br#"{"schema_version":1,"revision":"rev","rules":[{"server_id":"demo","tool_id":"*","effect":"allow"}]}"#,
            br#"{"schema_version":1,"revision":"rev","rules":[{"server_id":"demo","tool_id":"fixture","effect":"allow","effect":"deny"}]}"#,
            br#"{"schema_version":1,"revision":"rev","rules":[{"server_id":"demo","tool_id":"fixture","effect":"allow","secret":"synthetic"}]}"#,
            br#"{"schema_version":1,"revision":"rev"}"#,
            br#"{"schema_version":1,"revision":"rev","rules":[]} {}"#,
        ] {
            assert!(matches!(FixturePolicy::load(raw), Err(PolicyError::Invalid)));
        }
    }

    #[test]
    fn bounds_and_default_deny() {
        let empty = FixturePolicy::load(br#"{"schema_version":1,"revision":"rev","rules":[]}"#).unwrap();
        assert_eq!(propose(Mode::Enforce, evaluate(&empty.rules(), "demo", "fixture")), ProposedAction::Block);
        let rule = r#"{"server_id":"demo","tool_id":"fixture","effect":"allow"}"#;
        let many = format!(r#"{{"schema_version":1,"revision":"rev","rules":[{}]}}"#,
            vec![rule; MAX_RULES+1].join(","));
        assert!(FixturePolicy::load(many.as_bytes()).is_err());
        assert!(FixturePolicy::load(&vec![b' '; 65537]).is_err());
    }

    #[test]
    fn loaded_policy_controls_wire_fixture_without_payload_logging() {
        let p = FixturePolicy::load(br#"{"schema_version":1,"revision":"rev","rules":[{"server_id":"demo","tool_id":"fixture","effect":"deny"}]}"#).unwrap();
        let rules = p.rules();
        let mut gate = FixtureGate::new("demo", &rules, Mode::Enforce);
        gate.relay_client(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n", &mut std::io::sink()).unwrap();
        gate.relay_server(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}\n", &mut std::io::sink()).unwrap();
        gate.relay_client(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n", &mut std::io::sink()).unwrap();
        let mut output = Vec::new();
        let event = gate.relay_client(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fixture\",\"arguments\":{\"token\":\"synthetic-secret\"}}}\n", &mut output).unwrap();
        assert_eq!(event, GateOutcome::Tool { finding: Some(Finding::Deny), action: ProposedAction::Block, forwarded: false });
        assert!(output.is_empty());
    }
}
