//! Bounded framing and typed in-process OBSERVE fixture adapter.
//! Not a JSON-RPC parser, authenticated IPC endpoint or live MCP proxy.

use std::io::{self, BufRead};
use crate::{evaluate, valid_id, Finding, Rule};

pub const MAX_FRAME: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    Io,
    Oversized,
    Truncated,
    Empty,
    InvalidUtf8,
}

/// Read one newline-delimited UTF-8 frame without unbounded allocation.
/// On failure the stream must be discarded; resynchronization is unsupported.
/// Delimiters are excluded from the limit. JSON validity is not established.
pub fn read_frame(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, FrameError> {
    let mut frame = Vec::new();
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FrameError::Io),
        };
        if buf.is_empty() {
            return if frame.is_empty() { Ok(None) } else { Err(FrameError::Truncated) };
        }
        let end = buf.iter().position(|b| *b == b'\n');
        let count = end.unwrap_or(buf.len());
        // The limit covers content only, excluding the delimiter. The
        // buffer may hold one extra byte for a trailing CR whose LF has
        // not arrived yet; anything beyond that is oversized, so the
        // reader never buffers more than MAX_FRAME + 1 bytes.
        if frame.len() + count > MAX_FRAME + 1 {
            return Err(FrameError::Oversized);
        }
        frame.extend_from_slice(&buf[..count]);
        reader.consume(count + usize::from(end.is_some()));
        if end.is_some() {
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            if frame.len() > MAX_FRAME {
                return Err(FrameError::Oversized);
            }
            if frame.is_empty() {
                return Err(FrameError::Empty);
            }
            if std::str::from_utf8(&frame).is_err() {
                return Err(FrameError::InvalidUtf8);
            }
            return Ok(Some(frame));
        }
        // No delimiter yet: MAX_FRAME + 1 buffered bytes are only
        // tolerable as content plus a pending CR. Anything else is
        // already over the content limit, delimiter or not.
        if frame.len() > MAX_FRAME && frame.last() != Some(&b'\r') {
            return Err(FrameError::Oversized);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    New,
    Ready,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserveError {
    InvalidState,
    InvalidInput,
    FixtureFailure,
}

/// Contains no raw arguments or response payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub finding: Option<Finding>,
    pub fixture_completed: bool,
}

/// A synthetic operation. The provided identifiers are not authenticated.
pub struct FixtureCall<'a> {
    pub server_id: &'a str,
    pub tool_id: &'a str,
    pub parameters: &'a [u8],
}

pub struct FixtureSession {
    state: State,
}

impl Default for FixtureSession {
    fn default() -> Self {
        Self { state: State::New }
    }
}

impl FixtureSession {
    /// Simulate initialization; no MCP handshake is implemented here.
    pub fn initialize(&mut self) -> Result<(), ObserveError> {
        if self.state != State::New {
            return Err(ObserveError::InvalidState);
        }
        self.state = State::Ready;
        Ok(())
    }

    pub fn close(&mut self) {
        self.state = State::Closed;
    }

    /// Run an explicitly supplied synthetic fixture callback.
    /// Policy findings do not suppress valid calls in OBSERVE. Invalid
    /// lifecycle or framing inputs are rejected separately from policy.
    pub fn observe<T>(
        &self,
        rules: &[Rule<'_>],
        call: &FixtureCall<'_>,
        fixture: impl FnOnce(&FixtureCall<'_>) -> Result<T, ObserveError>,
    ) -> Result<(Observation, Result<T, ObserveError>), ObserveError> {
        if self.state != State::Ready {
            return Err(ObserveError::InvalidState);
        }
        if !valid_id(call.server_id) || !valid_id(call.tool_id)
            || call.parameters.len() > MAX_FRAME {
            return Err(ObserveError::InvalidInput);
        }
        let finding = evaluate(rules, call.server_id, call.tool_id).ok();
        let result = fixture(call);
        let observation = Observation { finding, fixture_completed: result.is_ok() };
        Ok((observation, result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Effect;
    use std::io::{BufReader, Cursor};
    use std::cell::Cell;

    #[test]
    fn frames_are_bounded_and_separate() {
        let mut reader = BufReader::with_capacity(3, Cursor::new(b"first\nsecond\r\n"));
        assert_eq!(read_frame(&mut reader), Ok(Some(b"first".to_vec())));
        assert_eq!(read_frame(&mut reader), Ok(Some(b"second".to_vec())));
        assert_eq!(read_frame(&mut reader), Ok(None));
        let mut exact = vec![b'x'; MAX_FRAME];
        exact.push(b'\n');
        assert_eq!(read_frame(&mut Cursor::new(exact)).unwrap().unwrap().len(), MAX_FRAME);
        let mut over = vec![b'x'; MAX_FRAME + 1];
        over.push(b'\n');
        assert_eq!(read_frame(&mut Cursor::new(over)), Err(FrameError::Oversized));
    }

    #[test]
    fn malformed_frames_do_not_pass() {
        assert_eq!(read_frame(&mut Cursor::new(b"partial")), Err(FrameError::Truncated));
        assert_eq!(read_frame(&mut Cursor::new(b"\n")), Err(FrameError::Empty));
        assert_eq!(read_frame(&mut Cursor::new([0xff, b'\n'])), Err(FrameError::InvalidUtf8));
    }

    #[test]
    fn observe_preserves_fixture_result_even_when_policy_denies() {
        let mut session = FixtureSession::default();
        session.initialize().unwrap();
        let call = FixtureCall { server_id: "demo", tool_id: "fixture", parameters: b"synthetic" };
        let rules = [Rule { server_id: "demo", tool_id: "fixture", effect: Effect::Deny }];
        let invoked = Cell::new(0);
        let (observation, response) = session.observe(&rules, &call, |_| {
            invoked.set(invoked.get() + 1);
            Ok(42)
        }).unwrap();
        assert_eq!(invoked.get(), 1);
        assert_eq!(observation, Observation { finding: Some(Finding::Deny), fixture_completed: true });
        assert_eq!(response, Ok(42));
        let (observation, result) = session.observe::<()>(&[], &call, |_| Err(ObserveError::FixtureFailure)).unwrap();
        assert_eq!(observation.finding, Some(Finding::Unknown));
        assert!(!observation.fixture_completed);
        assert_eq!(result, Err(ObserveError::FixtureFailure));
    }

    #[test]
    fn lifecycle_and_invalid_input_do_not_invoke_fixture() {
        let mut session = FixtureSession::default();
        let valid = FixtureCall { server_id: "demo", tool_id: "fixture", parameters: b"" };
        assert_eq!(session.observe::<()>(&[], &valid, |_| panic!("unexpected callback")), Err(ObserveError::InvalidState));
        session.initialize().unwrap();
        assert_eq!(session.initialize(), Err(ObserveError::InvalidState));
        let invalid = FixtureCall { server_id: "bad id", tool_id: "fixture", parameters: b"" };
        assert_eq!(session.observe::<()>(&[], &invalid, |_| panic!("unexpected callback")), Err(ObserveError::InvalidInput));
        session.close();
        assert_eq!(session.observe::<()>(&[], &valid, |_| panic!("unexpected callback")), Err(ObserveError::InvalidState));
    }

    #[test]
    fn observe_reports_policy_error_without_claiming_safety() {
        let mut session = FixtureSession::default();
        session.initialize().unwrap();
        let call = FixtureCall { server_id: "demo", tool_id: "fixture", parameters: b"" };
        let bad = [Rule { server_id: "invalid id", tool_id: "fixture", effect: Effect::Allow }];
        let (observation, response) = session.observe(&bad, &call, |_| Ok(())).unwrap();
        assert_eq!(observation.finding, None);
        assert_eq!(response, Ok(()));
    }
    #[test]
    fn frame_edges_and_io_failures() {
        // CRLF-only frame is empty once the delimiter is stripped.
        assert_eq!(read_frame(&mut Cursor::new(b"\r\n")), Err(FrameError::Empty));
        // Oversized without a delimiter is Oversized, not Truncated;
        // exactly at the limit without a delimiter is Truncated.
        assert_eq!(read_frame(&mut Cursor::new(vec![b'x'; MAX_FRAME + 1])),
                   Err(FrameError::Oversized));
        assert_eq!(read_frame(&mut Cursor::new(vec![b'x'; MAX_FRAME])),
                   Err(FrameError::Truncated));
        // The delimiter is outside the limit: exactly MAX_FRAME bytes of
        // content pass with LF and with CRLF alike, including when the
        // CR and LF arrive in separate reads.
        let mut exact_crlf = vec![b'x'; MAX_FRAME];
        exact_crlf.extend_from_slice(b"\r\n");
        assert_eq!(read_frame(&mut Cursor::new(exact_crlf.clone())).unwrap().unwrap().len(),
                   MAX_FRAME);
        let mut split = BufReader::with_capacity(MAX_FRAME + 1, Cursor::new(exact_crlf));
        assert_eq!(read_frame(&mut split).unwrap().unwrap().len(), MAX_FRAME);
        // One byte over the content limit is Oversized with either
        // delimiter.
        let mut over_crlf = vec![b'x'; MAX_FRAME + 1];
        over_crlf.extend_from_slice(b"\r\n");
        assert_eq!(read_frame(&mut Cursor::new(over_crlf)), Err(FrameError::Oversized));
    }

    struct Flaky {
        interrupted: bool,
        inner: Cursor<Vec<u8>>,
    }
    impl io::Read for Flaky {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.inner.read(out)
        }
    }
    impl BufRead for Flaky {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.inner.fill_buf()
        }
        fn consume(&mut self, amount: usize) {
            self.inner.consume(amount);
        }
    }

    struct Broken;
    impl io::Read for Broken {
        fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }
    impl BufRead for Broken {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn consume(&mut self, _amount: usize) {}
    }

    #[test]
    fn interrupted_reads_retry_and_io_errors_fail_closed() {
        let mut flaky = Flaky { interrupted: false, inner: Cursor::new(b"frame\n".to_vec()) };
        assert_eq!(read_frame(&mut flaky), Ok(Some(b"frame".to_vec())));
        assert_eq!(read_frame(&mut Broken), Err(FrameError::Io));
    }
}
