//! Trusted-configuration gate with operation-bound approval consumption.
//!
//! The wire path can request and consume approvals but can never approve.
//! Approvals live on a separate surface returned by [`AuthorizedGate::approvals`].
//! This is still a synthetic fixture: identities come from trusted local
//! configuration and no authenticated IPC, human UI or production grant exists.
use super::{call_params, id as typed_id, Accepted, SessionError, WireSession};
use crate::parse_frame;
use guardian_core::protocol::{Method as CoreMethod, RequestId, State};
use guardian_core::trusted_approval::{
    Clock, MonotonicClock, Operation, TrustedApprovals, TrustedError,
};
use guardian_core::{evaluate, propose, Finding, Mode, ProposedAction, Rule};
use serde_json::{Map, Value};
use std::io::Write;

pub const APPROVAL_TTL_SECONDS: u64 = 60;

/// Trusted local configuration. None of these fields may be inferred from
/// tool descriptions, wire payloads or model text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GateConfig<'a> {
    pub principal: &'a str,
    pub session_id: &'a str,
    pub server_id: &'a str,
    pub destination: &'a str,
    pub policy_revision: &'a str,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizedOutcome {
    Control(Accepted),
    Tool { finding: Option<Finding>, action: ProposedAction, forwarded: bool },
    Pending(u64),
    Halted(ProposedAction),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizedError {
    Session(SessionError),
    Approval(TrustedError),
    InvalidState,
}

impl From<crate::WireError> for AuthorizedError {
    fn from(value: crate::WireError) -> Self {
        Self::Session(SessionError::from(value))
    }
}

impl From<SessionError> for AuthorizedError {
    fn from(value: SessionError) -> Self {
        Self::Session(value)
    }
}

impl From<TrustedError> for AuthorizedError {
    fn from(value: TrustedError) -> Self {
        Self::Approval(value)
    }
}

/// The only way to approve or revoke. Never supplied to wire relay methods.
pub struct ApprovalSurface<'g, C: Clock> {
    approvals: &'g mut TrustedApprovals<C>,
}

impl<'g, C: Clock> ApprovalSurface<'g, C> {
    pub fn approver(&self) -> &str {
        self.approvals.approver()
    }

    pub fn approve(&mut self, ticket: u64) -> Result<(), TrustedError> {
        self.approvals.approve(ticket)
    }

    pub fn reject(&mut self, ticket: u64) -> Result<(), TrustedError> {
        self.approvals.reject(ticket)
    }

    /// Only meaningful for synthetic clocks; production clocks are opaque.
    pub fn clock_mut(&mut self) -> &mut C {
        self.approvals.clock_mut()
    }

    pub fn revoke_session(&mut self, principal: &str, session: &str) {
        self.approvals.revoke_session(principal, session);
    }

    pub fn revoke_revision(&mut self, revision: &str) {
        self.approvals.revoke_revision(revision);
    }

    pub fn revoke_all(&mut self) {
        self.approvals.revoke_all();
    }
}

fn write_forward(writer: &mut impl Write, raw: &[u8]) -> Result<(), SessionError> {
    writer
        .write_all(raw)
        .and_then(|_| writer.flush())
        .map_err(|_| SessionError::Output)
}

/// Reject any number whose parsed representation would lose information.
/// Integers above `u64_MAX` become `f64` in the strict parser, so two distinct
/// values can serialize to the same bytes and share an approval binding.
/// Failing closed here prevents that aliasing; no rounded value is bound.
fn lossless_numbers(value: &Value) -> Result<(), SessionError> {
    match value {
        Value::Number(number) if !(number.is_i64() || number.is_u64()) => {
            Err(SessionError::Shape)
        }
        Value::Array(items) => {
            for item in items {
                lossless_numbers(item)?;
            }
            Ok(())
        }
        Value::Object(entries) => {
            for entry in entries.values() {
                lossless_numbers(entry)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Canonical argument bytes: a parsed JSON object serialized with stable key
/// order and no whitespace. The trusted authority derives them from the
/// frame; untrusted text can never supply the approval binding.
fn canonical_arguments(parsed: &Value) -> Result<Vec<u8>, SessionError> {
    let root = parsed.as_object().ok_or(SessionError::Shape)?;
    let arguments = root
        .get("params")
        .and_then(|p| p.get("arguments"))
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    if !arguments.is_object() {
        return Err(SessionError::Shape);
    }
    lossless_numbers(&arguments)?;
    serde_json::to_vec(&arguments).map_err(|_| SessionError::Shape)
}

/// Typed request ID from the decoded envelope. It is part of the approval
/// binding so a held call cannot be forwarded under a different correlation ID.
fn request_id(parsed: &Value) -> Result<RequestId, SessionError> {
    match crate::decode_value(parsed)? {
        crate::Envelope::Request { id, .. } | crate::Envelope::Response { id, .. } => {
            Ok(typed_id(id))
        }
        crate::Envelope::Notification { .. } => Err(SessionError::Direction),
    }
}

pub struct AuthorizedGate<'a, C: Clock = MonotonicClock> {
    wire: WireSession,
    config: GateConfig<'a>,
    rules: &'a [Rule<'a>],
    approvals: TrustedApprovals<C>,
}

impl<'a, C: Clock> AuthorizedGate<'a, C> {
    pub fn new(
        config: GateConfig<'a>,
        rules: &'a [Rule<'a>],
        clock: C,
        approver: &str,
    ) -> Result<Self, TrustedError> {
        Ok(Self {
            wire: WireSession::default(),
            config,
            rules,
            approvals: TrustedApprovals::new(approver, clock)?,
        })
    }

    /// Replace trusted local configuration, e.g. after a policy reload or a
    /// change of session identity. Pending approvals are not implicitly
    /// revoked; call the corresponding revoke method on the approval surface.
    pub fn set_config(&mut self, config: GateConfig<'a>) {
        self.config = config;
    }

    pub fn state(&self) -> State {
        self.wire.state()
    }

    pub fn close(&mut self) {
        self.wire.close();
    }

    pub fn approvals(&mut self) -> ApprovalSurface<'_, C> {
        ApprovalSurface { approvals: &mut self.approvals }
    }

    fn halted(&mut self) -> Option<AuthorizedOutcome> {
        let action = match self.config.mode {
            Mode::Lockdown => ProposedAction::Block,
            Mode::Simulate => ProposedAction::SimulateOnly,
            _ => return None,
        };
        self.close();
        self.approvals.revoke_all();
        Some(AuthorizedOutcome::Halted(action))
    }

    fn operation<'b>(
        &self,
        tool: &'b str,
        request_id: &RequestId,
        parameters: &'b [u8],
    ) -> Operation<'b>
    where
        'a: 'b,
    {
        Operation {
            principal: self.config.principal,
            session: self.config.session_id,
            server: self.config.server_id,
            tool,
            request_id: request_id.clone(),
            parameters,
            destination: self.config.destination,
            policy_revision: self.config.policy_revision,
        }
    }

    fn client_inner(
        &mut self,
        raw: &[u8],
        writer: &mut impl Write,
    ) -> Result<AuthorizedOutcome, AuthorizedError> {
        let parsed = parse_frame(raw)?;
        let accepted = self.wire.client_value(&parsed)?;
        if accepted != Accepted::Request(CoreMethod::ToolsCall) {
            write_forward(writer, raw)?;
            return Ok(AuthorizedOutcome::Control(accepted));
        }
        let tool = parsed
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .ok_or(SessionError::Shape)?;
        let finding = evaluate(self.rules, self.config.server_id, tool);
        let action = propose(self.config.mode, finding);
        match action {
            ProposedAction::ObserveOnly | ProposedAction::Permit => {
                write_forward(writer, raw)?;
                Ok(AuthorizedOutcome::Tool { finding: finding.ok(), action, forwarded: true })
            }
            ProposedAction::AwaitApproval => {
                let parameters = canonical_arguments(&parsed)?;
                let rid = request_id(&parsed)?;
                let op = self.operation(tool, &rid, &parameters);
                let finding = finding.unwrap_or(Finding::Unknown);
                let ticket = self.approvals.request(
                    self.config.mode,
                    finding,
                    &op,
                    APPROVAL_TTL_SECONDS,
                )?;
                Ok(AuthorizedOutcome::Pending(ticket))
            }
            _ => {
                // Deny, unknown and policy errors end the session: no denial
                // response is generated and no byte reaches the downstream.
                self.close();
                Ok(AuthorizedOutcome::Tool { finding: finding.ok(), action, forwarded: false })
            }
        }
    }

    /// Structural validation and policy evaluation precede any tool-call write.
    /// On a pending approval the session stays open and no byte is written.
    pub fn relay_client(
        &mut self,
        raw: &[u8],
        writer: &mut impl Write,
    ) -> Result<AuthorizedOutcome, AuthorizedError> {
        if let Some(event) = self.halted() {
            return Ok(event);
        }
        if self.wire.state() == State::Closed {
            return Err(AuthorizedError::InvalidState);
        }
        let result = self.client_inner(raw, writer);
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Re-evaluate policy and consume the ticket atomically before forwarding.
    /// The ticket is gone even on mismatch or write failure; never retry.
    pub fn relay_authorized(
        &mut self,
        ticket: u64,
        raw: &[u8],
        writer: &mut impl Write,
    ) -> Result<AuthorizedOutcome, AuthorizedError> {
        if let Some(event) = self.halted() {
            return Ok(event);
        }
        if self.wire.state() == State::Closed {
            return Err(AuthorizedError::InvalidState);
        }
        let result = self.authorized_inner(ticket, raw, writer);
        if result.is_err() {
            self.close();
        }
        result
    }

    fn authorized_inner(
        &mut self,
        ticket: u64,
        raw: &[u8],
        writer: &mut impl Write,
    ) -> Result<AuthorizedOutcome, AuthorizedError> {
        let parsed = parse_frame(raw)?;
        let root = parsed.as_object().ok_or(SessionError::Shape)?;
        if !matches!(
            crate::decode_value(&parsed)?,
            crate::Envelope::Request { method: crate::Method::ToolsCall, .. }
        ) {
            return Err(SessionError::Direction.into());
        }
        call_params(root)?;
        let tool = root
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .ok_or(SessionError::Shape)?;
        let finding = evaluate(self.rules, self.config.server_id, tool);
        let action = propose(self.config.mode, finding);
        if action != ProposedAction::AwaitApproval {
            // Policy divergence at consumption time burns the ticket:
            // the policy decision it was issued for no longer exists, so
            // it must not stay pending (holding ledger capacity) or be
            // retried if policy flips back. A fresh ticket is required.
            // Burning is best-effort here: an unknown ticket is already
            // unusable, and the divergence error stands either way.
            let _ = self.approvals.reject(ticket);
            return Err(TrustedError::NotEligible.into());
        }
        let parameters = canonical_arguments(&parsed)?;
        let rid = request_id(&parsed)?;
        let op = self.operation(tool, &rid, &parameters);
        let finding = finding.unwrap_or(Finding::Unknown);
        self.approvals.authorize(ticket, self.config.mode, finding, &op)?;
        // Consume succeeded: forward exactly once, even if the write fails.
        write_forward(writer, raw)?;
        Ok(AuthorizedOutcome::Tool {
            finding: Some(finding),
            action: ProposedAction::Permit,
            forwarded: true,
        })
    }

    /// A response for a request still held for approval is never accepted:
    /// no request bytes reached the downstream, so such a response would
    /// consume the correlation entry needed by the real, later response.
    pub fn relay_server(
        &mut self,
        raw: &[u8],
        writer: &mut impl Write,
    ) -> Result<AuthorizedOutcome, AuthorizedError> {
        if let Some(event) = self.halted() {
            return Ok(event);
        }
        if self.wire.state() == State::Closed {
            return Err(AuthorizedError::InvalidState);
        }
        let result = self.relay_server_inner(raw, writer);
        if result.is_err() {
            self.close();
        }
        result
    }

    fn relay_server_inner(
        &mut self,
        raw: &[u8],
        writer: &mut impl Write,
    ) -> Result<AuthorizedOutcome, AuthorizedError> {
        let parsed = parse_frame(raw)?;
        if matches!(
            crate::decode_value(&parsed)?,
            crate::Envelope::Response { id, .. }
                if self.approvals.has_pending_request(&typed_id(id.clone()))
        ) {
            return Err(SessionError::Lifecycle.into());
        }
        self.wire.relay_server(raw, writer).map(AuthorizedOutcome::Control).map_err(Into::into)
    }
}
