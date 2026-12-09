//! Linux kernel peer UID admission for an already connected Unix stream.
//! This identifies an OS account at connection time, not a human or application.
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};
use std::net::Shutdown;
use std::io::{self, Read, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerError { Credentials, Denied, TimeoutConfiguration }

/// Owns the exact connected stream on which credentials were checked.
/// No caller-provided identity, PID lookup, network listener or fallback.
pub struct AdmittedPeer {
    stream: UnixStream,
    deadline: Option<Instant>,
}
impl AdmittedPeer {
    /// Expected UID must come from trusted operator configuration, never the peer.
    /// Reject before reading application data. A passed descriptor or another
    /// process of the same UID remains within the admitted OS-account boundary.
    pub fn admit(stream: UnixStream, expected_uid: u32) -> Result<Self, PeerError> {
        let credentials = getsockopt(&stream, PeerCredentials).map_err(|_| PeerError::Credentials)?;
        if credentials.pid() <= 0 || credentials.uid() != expected_uid {
            return Err(PeerError::Denied);
        }
        let timeout = Some(Duration::from_secs(5));
        stream.set_read_timeout(timeout).map_err(|_| PeerError::TimeoutConfiguration)?;
        stream.set_write_timeout(timeout).map_err(|_| PeerError::TimeoutConfiguration)?;
        Ok(Self { stream, deadline: None })
    }
    /// Opt-in total I/O budget, measured on a monotonic clock. Consumes the
    /// admitted connection; zero or unrepresentable budgets are rejected.
    /// Call before wrapping in a buffer; discard all buffered data on failure.
    pub fn with_budget(mut self, budget: Duration) -> io::Result<Self> {
        if budget.is_zero() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let deadline = Instant::now().checked_add(budget)
            .ok_or(io::ErrorKind::InvalidInput)?;
        // A second call may shorten, but never extend, an existing budget.
        self.deadline = Some(self.deadline.map_or(deadline, |old| old.min(deadline)));
        self.remaining()?;
        Ok(self)
    }

    /// Check again before acting on buffered data or forwarding a frame.
    pub fn ensure_budget(&self) -> io::Result<()> { self.remaining().map(|_| ()) }

    fn remaining(&self) -> io::Result<Option<Duration>> {
        match self.deadline {
            None => Ok(None),
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => Ok(Some(left.min(Duration::from_secs(5)))),
                _ => {
                    let _ = self.stream.shutdown(Shutdown::Both);
                    Err(io::ErrorKind::TimedOut.into())
                }
            },
        }
    }
}
impl Read for AdmittedPeer {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.remaining()? {
            self.stream.set_read_timeout(Some(left))?;
        }
        let result = self.stream.read(bytes);
        // Preserve Read's contract for bytes already delivered by the kernel.
        // The next operation will reject an expired budget.
        let _ = self.remaining();
        result
    }
}
impl Write for AdmittedPeer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.remaining()? {
            self.stream.set_write_timeout(Some(left))?;
        }
        let result = self.stream.write(bytes);
        // A successful partial write must report its byte count, even if the
        // deadline raced completion. Never suggest that those bytes were unsent.
        let _ = self.remaining();
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_uid_admits_exact_connected_stream() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let uid = getsockopt(&a, PeerCredentials).unwrap().uid();
        let mut admitted = AdmittedPeer::admit(a, uid).unwrap();
        b.write_all(b"fixture").unwrap();
        let mut data = [0; 7];
        admitted.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"fixture");
        admitted.write_all(b"ok").unwrap();
        let mut reply = [0; 2];
        b.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok");
    }
    #[test]
    fn mismatched_uid_drops_stream_before_application_read() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let uid = getsockopt(&a, PeerCredentials).unwrap().uid();
        let other = if uid == 0 { 1 } else { 0 };
        assert!(matches!(AdmittedPeer::admit(a, other), Err(PeerError::Denied)));
        let mut data = [0; 1];
        assert_eq!(b.read(&mut data).unwrap(), 0);
    }
    #[test]
    fn admission_can_feed_existing_bounded_frame_reader() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let uid = getsockopt(&a, PeerCredentials).unwrap().uid();
        let admitted = AdmittedPeer::admit(a, uid).unwrap();
        b.write_all(b"synthetic\n").unwrap();
        let mut reader = std::io::BufReader::new(admitted);
        assert_eq!(guardian_core::mediation::read_frame(&mut reader).unwrap(), Some(b"synthetic".to_vec()));
    }
    #[test]
    fn budget_allows_data_and_cannot_be_extended() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let uid = getsockopt(&a, PeerCredentials).unwrap().uid();
        let admitted = AdmittedPeer::admit(a, uid).unwrap()
            .with_budget(Duration::from_secs(5)).unwrap();
        let deadline = admitted.deadline;
        let mut admitted = admitted.with_budget(Duration::from_secs(60)).unwrap();
        assert_eq!(admitted.deadline, deadline);
        b.write_all(b"ok").unwrap();
        let mut data = [0; 2];
        admitted.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ok");
    }

    #[test]
    fn expired_budget_rejects_reads_writes_and_flush() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let uid = getsockopt(&a, PeerCredentials).unwrap().uid();
        let mut admitted = AdmittedPeer::admit(a, uid).unwrap()
            .with_budget(Duration::from_secs(5)).unwrap();
        // Deterministic expired state, without sleeps or scheduling assumptions.
        admitted.deadline = Some(Instant::now());
        let mut data = [0; 1];
        assert_eq!(admitted.read(&mut data).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(admitted.write(b"x").unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(admitted.flush().unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(admitted.ensure_budget().unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(b.read(&mut data).unwrap(), 0);
    }

    #[test]
    fn zero_budget_is_rejected() {
        let (a, _b) = UnixStream::pair().unwrap();
        let uid = getsockopt(&a, PeerCredentials).unwrap().uid();
        let admitted = AdmittedPeer::admit(a, uid).unwrap();
        assert!(matches!(admitted.with_budget(Duration::ZERO),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput));
    }
}
