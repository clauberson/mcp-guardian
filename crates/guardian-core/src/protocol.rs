//! Bounded typed protocol correlation for synthetic sessions.
//! Wire parsing, negotiated capabilities and authenticated transport are not implemented.
use std::collections::{BTreeMap, BTreeSet};

const MAX_PENDING: usize = 64;
const MAX_SESSION_REQUESTS: usize = 4096;
const MAX_TEXT_ID: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RequestId {
    Integer(i64),
    Text(String),
}

impl RequestId {
    fn valid(&self) -> bool {
        match self {
            Self::Integer(_) => true,
            Self::Text(value) => !value.is_empty() && value.len() <= MAX_TEXT_ID
                && !value.chars().any(char::is_control),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Initialize,
    Ping,
    ToolsList,
    ToolsCall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    New,
    Initializing,
    AwaitInitialized,
    Ready,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    InvalidState,
    InvalidId,
    DuplicateId,
    UnexpectedResponse,
    Capacity,
    NegotiationFailed,
}

pub struct Session {
    state: State,
    pending: BTreeMap<RequestId, Method>,
    used: BTreeSet<RequestId>,
}

impl Default for Session {
    fn default() -> Self {
        Self { state: State::New, pending: BTreeMap::new(), used: BTreeSet::new() }
    }
}

impl Session {
    pub fn state(&self) -> State { self.state }

    /// Record a typed fixture request; caller must validate wire input first.
    /// Does not forward the request or grant permission.
    pub fn request(&mut self, id: RequestId, method: Method) -> Result<(), ProtocolError> {
        match (self.state, method) {
            (State::New, Method::Initialize) => (),
            (State::Ready, Method::Ping | Method::ToolsList | Method::ToolsCall) => (),
            _ => return Err(ProtocolError::InvalidState),
        }
        if !id.valid() { return Err(ProtocolError::InvalidId); }
        if self.used.contains(&id) { return Err(ProtocolError::DuplicateId); }
        if self.pending.len() >= MAX_PENDING || self.used.len() >= MAX_SESSION_REQUESTS {
            return Err(ProtocolError::Capacity);
        }
        self.used.insert(id.clone());
        self.pending.insert(id, method);
        if method == Method::Initialize { self.state = State::Initializing; }
        Ok(())
    }

    /// Correlate a typed response exactly once. The version-compatible flag
    /// is synthetic evidence; this module does not parse or trust wire versions.
    pub fn response(&mut self, id: &RequestId, success: bool, version_compatible: bool)
        -> Result<Method, ProtocolError> {
        if !matches!(self.state, State::Initializing | State::Ready) {
            return Err(ProtocolError::InvalidState);
        }
        let method = self.pending.remove(id).ok_or(ProtocolError::UnexpectedResponse)?;
        if method == Method::Initialize {
            if !success || !version_compatible {
                self.close();
                return Err(ProtocolError::NegotiationFailed);
            }
            self.state = State::AwaitInitialized;
        }
        Ok(method)
    }

    /// Model receipt of the initialized notification.
    pub fn initialized(&mut self) -> Result<(), ProtocolError> {
        if self.state != State::AwaitInitialized { return Err(ProtocolError::InvalidState); }
        self.state = State::Ready;
        Ok(())
    }

    /// No outstanding requests survive closure.
    pub fn close(&mut self) {
        self.pending.clear();
        self.used.clear();
        self.state = State::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> Session {
        let mut s = Session::default();
        s.request(RequestId::Integer(0), Method::Initialize).unwrap();
        s.response(&RequestId::Integer(0), true, true).unwrap();
        s.initialized().unwrap();
        s
    }

    #[test]
    fn lifecycle_requires_completed_handshake() {
        let mut s = Session::default();
        assert_eq!(s.request(RequestId::Integer(1), Method::ToolsCall), Err(ProtocolError::InvalidState));
        s.request(RequestId::Integer(0), Method::Initialize).unwrap();
        assert_eq!(s.initialized(), Err(ProtocolError::InvalidState));
        assert_eq!(s.response(&RequestId::Integer(9), true, true), Err(ProtocolError::UnexpectedResponse));
        s.response(&RequestId::Integer(0), true, true).unwrap();
        assert_eq!(s.request(RequestId::Integer(1), Method::ToolsList), Err(ProtocolError::InvalidState));
        s.initialized().unwrap();
        assert_eq!(s.state(), State::Ready);
        assert_eq!(s.request(RequestId::Integer(2), Method::Initialize), Err(ProtocolError::InvalidState));
    }

    #[test]
    fn failed_negotiation_closes_session() {
        for (success, compatible) in [(false, true), (true, false)] {
            let mut s = Session::default();
            s.request(RequestId::Integer(0), Method::Initialize).unwrap();
            assert_eq!(s.response(&RequestId::Integer(0), success, compatible), Err(ProtocolError::NegotiationFailed));
            assert_eq!(s.state(), State::Closed);
            assert_eq!(s.initialized(), Err(ProtocolError::InvalidState));
        }
    }

    #[test]
    fn ids_are_typed_correlated_and_never_reused() {
        let mut s = ready();
        let numeric = RequestId::Integer(1);
        let text = RequestId::Text("1".into());
        s.request(numeric.clone(), Method::ToolsList).unwrap();
        s.request(text.clone(), Method::Ping).unwrap();
        assert_eq!(s.request(numeric.clone(), Method::ToolsCall), Err(ProtocolError::DuplicateId));
        assert_eq!(s.response(&text, false, false), Ok(Method::Ping));
        assert_eq!(s.response(&numeric, true, true), Ok(Method::ToolsList));
        assert_eq!(s.response(&numeric, true, true), Err(ProtocolError::UnexpectedResponse));
        assert_eq!(s.request(numeric, Method::ToolsCall), Err(ProtocolError::DuplicateId));
    }

    #[test]
    fn input_and_pending_limits() {
        let mut s = ready();
        for id in ["".to_string(), "x".repeat(MAX_TEXT_ID + 1), "\n".into()] {
            assert_eq!(s.request(RequestId::Text(id), Method::Ping), Err(ProtocolError::InvalidId));
        }
        for i in 1..=MAX_PENDING as i64 { s.request(RequestId::Integer(i), Method::Ping).unwrap(); }
        assert_eq!(s.request(RequestId::Integer(1000), Method::Ping), Err(ProtocolError::Capacity));
        s.response(&RequestId::Integer(1), true, true).unwrap();
        s.request(RequestId::Integer(1000), Method::Ping).unwrap();
        s.close();
        assert_eq!(s.response(&RequestId::Integer(1000), true, true), Err(ProtocolError::InvalidState));
    }

    #[test]
    fn total_session_history_is_bounded() {
        let mut s = ready();
        for i in 1..MAX_SESSION_REQUESTS as i64 {
            let id = RequestId::Integer(i);
            s.request(id.clone(), Method::Ping).unwrap();
            s.response(&id, true, true).unwrap();
        }
        assert_eq!(s.request(RequestId::Integer(MAX_SESSION_REQUESTS as i64), Method::Ping), Err(ProtocolError::Capacity));
    }
}
