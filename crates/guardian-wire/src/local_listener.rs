//! Opt-in Linux local listener for synthetic validation, not a running service.
//! The operator supplies an exclusively controlled parent directory.
use crate::local_peer::{AdmittedPeer, PeerError};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

pub enum AcceptOutcome {
    Pending,
    Admitted(AdmittedPeer),
    Rejected(PeerError),
}

/// Owns a nonblocking listener. The directory and socket names are reserved
/// until the operator removes them after shutdown; no automatic unlinking.
pub struct PrivateListener {
    listener: UnixListener,
    socket: PathBuf,
    expected_uid: u32,
}

impl PrivateListener {
    /// The new directory must not exist. Its absolute parent must be canonical,
    /// non-group/other-writable and trusted by the operator for the entire
    /// listener lifetime, including all ancestors and mount points.
    /// The UID is trusted configuration, not supplied by a connecting client.
    pub fn bind(directory: &Path, expected_uid: u32) -> io::Result<Self> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        let parent = directory.parent().ok_or_else(invalid)?;
        let name = directory.file_name().ok_or_else(invalid)?;
        if !directory.is_absolute() || parent.canonicalize()? != parent
            || parent.join(name) != directory {
            return Err(invalid());
        }
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }

        // Atomic directory creation with restrictive initial permissions,
        // independent of a permissive umask. Never reuse an existing path.
        DirBuilder::new().mode(0o700).create(directory)?;
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let socket = directory.join("guardian.sock");
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, socket, expected_uid })
    }

    pub fn socket_path(&self) -> &Path { &self.socket }

    /// One attempt only. No busy loop, application reads, or implicit fallback.
    /// A credential mismatch drops that stream before returning Rejected.
    pub fn try_accept(&self) -> io::Result<AcceptOutcome> {
        let (stream, _) = match self.listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(AcceptOutcome::Pending),
            Err(e) => return Err(e),
        };
        stream.set_nonblocking(false)?;
        Ok(match AdmittedPeer::admit(stream, self.expected_uid) {
            Ok(peer) => AcceptOutcome::Admitted(peer),
            Err(error) => AcceptOutcome::Rejected(error),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    use std::io::{Read, Write};
    use std::os::unix::fs::{symlink, FileTypeExt};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap();
            loop {
                let path = root.join(format!("mg-listener-{}-{}", std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)));
                match DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("scratch creation failed: {e}"),
                }
            }
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    fn uid() -> u32 {
        let (a, _b) = UnixStream::pair().unwrap();
        getsockopt(&a, PeerCredentials).unwrap().uid()
    }

    #[test]
    fn private_listener_admits_and_transfers_fixture_bytes() {
        let root = Scratch::new();
        let dir = root.0.join("new");
        let listener = PrivateListener::bind(&dir, uid()).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let meta = fs::symlink_metadata(listener.socket_path()).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert!(matches!(listener.try_accept().unwrap(), AcceptOutcome::Pending));
        let mut client = UnixStream::connect(listener.socket_path()).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let AcceptOutcome::Admitted(mut peer) = listener.try_accept().unwrap() else {
            panic!("expected admitted peer");
        };
        client.write_all(b"ok").unwrap();
        let mut bytes = [0; 2];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"ok");
        peer.write_all(b"hi").unwrap();
        client.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"hi");
    }

    #[test]
    fn wrong_expected_uid_is_rejected_and_listener_stays_available() {
        let root = Scratch::new();
        let current = uid();
        let other = if current == 0 { 1 } else { 0 };
        let listener = PrivateListener::bind(&root.0.join("new"), other).unwrap();
        let mut client = UnixStream::connect(listener.socket_path()).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(matches!(listener.try_accept().unwrap(), AcceptOutcome::Rejected(PeerError::Denied)));
        assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
        assert!(matches!(listener.try_accept().unwrap(), AcceptOutcome::Pending));
    }

    #[test]
    fn never_reuses_existing_directory_or_symlink() {
        let root = Scratch::new();
        let dir = root.0.join("new");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("sentinel"), b"unchanged").unwrap();
        assert!(PrivateListener::bind(&dir, uid()).is_err());
        assert_eq!(fs::read(dir.join("sentinel")).unwrap(), b"unchanged");
        let link = root.0.join("link");
        symlink(&dir, &link).unwrap();
        assert!(PrivateListener::bind(&link, uid()).is_err());
        assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
    }

    #[test]
    fn rejects_relative_symlinked_and_writable_parent() {
        let root = Scratch::new();
        let parent = root.0.join("parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(PrivateListener::bind(&parent.join("new"), uid()).is_err());
        assert!(!parent.join("new").exists());
        let link = root.0.join("link");
        symlink(&parent, &link).unwrap();
        assert!(PrivateListener::bind(&link.join("new"), uid()).is_err());
        assert!(PrivateListener::bind(Path::new("relative"), uid()).is_err());
    }

    #[test]
    fn shutdown_leaves_reserved_names_for_operator_cleanup() {
        let root = Scratch::new();
        let dir = root.0.join("new");
        let listener = PrivateListener::bind(&dir, uid()).unwrap();
        let socket = listener.socket_path().to_owned();
        drop(listener);
        assert!(socket.exists());
        assert!(UnixStream::connect(&socket).is_err());
        assert!(PrivateListener::bind(&dir, uid()).is_err());
    }
}
