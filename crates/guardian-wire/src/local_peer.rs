//! Linux kernel peer UID admission for an already connected Unix stream.
//! This identifies an OS account at connection time, not a human or application.
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use std::io::{self, Read, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerError { Credentials, Denied, TimeoutConfiguration }

/// Owns the exact connected stream on which credentials were checked.
/// No caller-provided identity, PID lookup, network listener or fallback.
pub struct AdmittedPeer {
    stream: UnixStream,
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
        Ok(Self { stream })
    }
}
impl Read for AdmittedPeer {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { self.stream.read(bytes) }
}
impl Write for AdmittedPeer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.stream.write(bytes) }
    fn flush(&mut self) -> io::Result<()> { self.stream.flush() }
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
}
