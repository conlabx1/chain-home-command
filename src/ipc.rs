use std::path::{Path, PathBuf};

pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

pub fn default_socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join("run").join("ch.sock")
}

#[cfg(unix)]
mod imp {
    use super::MAX_UNIX_SOCKET_PATH_BYTES;
    use crate::ledger::with_lock;
    use std::{
        fs, io,
        os::unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::{Path, PathBuf},
    };

    #[cfg(test)]
    const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
    #[cfg(test)]
    const CLIENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

    pub struct UnixSocketServer {
        listener: UnixListener,
        path: PathBuf,
        lock_path: PathBuf,
        dev: u64,
        ino: u64,
    }

    fn lock_path_for(sock_path: &Path) -> PathBuf {
        let mut os = sock_path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    fn secure_socket_parent(parent: &Path) -> io::Result<()> {
        if !parent.exists() {
            crate::fs_util::ensure_private_dir(parent)?;
        }
        let meta = fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket parent directory must be a non-symlink directory",
            ));
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
    }

    #[cfg(test)]
    fn reject_crlf_or_nul(value: &str, name: &str) -> io::Result<()> {
        if value.contains(['\r', '\n', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("IPC {name} contains forbidden control character"),
            ));
        }
        Ok(())
    }

    impl UnixSocketServer {
        pub fn bind(path: &Path) -> io::Result<Self> {
            let raw_len = path.as_os_str().as_bytes().len();
            if raw_len == 0 || raw_len > MAX_UNIX_SOCKET_PATH_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unix socket path length {raw_len} exceeds limit {MAX_UNIX_SOCKET_PATH_BYTES}"
                    ),
                ));
            }
            let parent = path.parent().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "socket path needs parent dir")
            })?;
            secure_socket_parent(parent)?;
            let lock_path = lock_path_for(path);
            let (listener, dev, ino) = with_lock(&lock_path, || {
                if let Ok(meta) = fs::symlink_metadata(path) {
                    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "refusing to replace non-socket entry at socket path",
                        ));
                    }
                    match UnixStream::connect(path) {
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                "another chain-home control server is already listening on socket",
                            ));
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                            ) =>
                        {
                            fs::remove_file(path)?;
                        }
                        Err(e) => return Err(e),
                    }
                }
                let listener = UnixListener::bind(path)?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                listener.set_nonblocking(true)?;
                let meta = fs::symlink_metadata(path)?;
                Ok((listener, meta.dev(), meta.ino()))
            })?;
            Ok(Self {
                listener,
                path: path.to_owned(),
                lock_path,
                dev,
                ino,
            })
        }

        pub fn accept(&self) -> io::Result<UnixStream> {
            let (stream, _) = self.listener.accept()?;
            Ok(stream)
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for UnixSocketServer {
        fn drop(&mut self) {
            let res = with_lock(&self.lock_path, || {
                if let Ok(meta) = fs::symlink_metadata(&self.path) {
                    if meta.file_type().is_socket()
                        && meta.dev() == self.dev
                        && meta.ino() == self.ino
                    {
                        fs::remove_file(&self.path)?;
                    }
                }
                Ok(())
            });
            if let Err(e) = res {
                eprintln!("chain-home: IPC socket cleanup failed: {e}");
            }
        }
    }

    #[cfg(test)]
    pub fn request_unix(
        path: &Path,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> io::Result<(u16, Vec<u8>)> {
        use std::io::{Read, Write};
        reject_crlf_or_nul(method, "method")?;
        reject_crlf_or_nul(target, "target")?;
        let mut req = format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\n");
        for (k, v) in headers {
            reject_crlf_or_nul(k, "header name")?;
            reject_crlf_or_nul(v, "header value")?;
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(payload) = body {
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("Connection: close\r\n\r\n");
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
        stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
        stream.write_all(req.as_bytes())?;
        if let Some(payload) = body {
            stream.write_all(payload)?;
        }
        stream.flush()?;

        let mut buf = Vec::new();
        stream
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC response exceeded size limit",
            ));
        }
        let sep = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response"))?;
        let head = std::str::from_utf8(&buf[..sep])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status"))?;
        Ok((status, buf[sep + 4..].to_vec()))
    }
}

#[cfg(not(unix))]
mod imp {
    use std::{io, path::Path};

    pub struct UnixSocketServer;

    impl UnixSocketServer {
        pub fn bind(_path: &Path) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unix domain sockets are unavailable on this platform",
            ))
        }

        pub fn path(&self) -> &Path {
            Path::new("")
        }
    }

    pub fn request_unix(
        _path: &Path,
        _method: &str,
        _target: &str,
        _headers: &[(&str, &str)],
        _body: Option<&[u8]>,
    ) -> io::Result<(u16, Vec<u8>)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unix domain sockets are unavailable on this platform",
        ))
    }
}

#[cfg(test)]
pub use imp::request_unix;
pub use imp::UnixSocketServer;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs, io,
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };

    fn short_tmp(label: &str) -> PathBuf {
        loop {
            let name = format!("ch-{label}-{:08x}", rand::random::<u32>());
            let mut dir = std::env::temp_dir().join(&name);
            if default_socket_path(&dir).as_os_str().len() > MAX_UNIX_SOCKET_PATH_BYTES {
                dir = Path::new("/tmp").join(name);
            }
            match crate::fs_util::create_private_dir(&dir) {
                Ok(()) => return dir,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create socket directory: {e}"),
            }
        }
    }

    #[test]
    fn binds_with_private_permissions_and_cleans_up_on_drop() {
        let root = short_tmp("ipc1");
        let sock = root.join("run").join("ch.sock");
        let server = UnixSocketServer::bind(&sock).unwrap();
        let parent_mode = fs::metadata(sock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
        assert_eq!(server.path(), sock.as_path());
        assert_eq!(
            UnixSocketServer::bind(&sock).err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(
            request_unix(&sock, "GET\r\nEvil", "/health", &[], None)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        drop(server);
        assert!(!sock.exists());
        drop(fs::remove_dir_all(&root));
    }

    #[test]
    fn recovers_stale_socket_and_rejects_non_socket_or_symlink() {
        let root = short_tmp("ipc2");
        let sock = root.join("run").join("ch.sock");
        crate::fs_util::ensure_private_dir(sock.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        drop(listener);
        assert!(sock.exists());
        let server = UnixSocketServer::bind(&sock).unwrap();
        drop(server);

        let file_sock = root.join("run").join("file.sock");
        fs::write(&file_sock, b"not a socket").unwrap();
        assert_eq!(
            UnixSocketServer::bind(&file_sock).err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );

        let link_sock = root.join("run").join("link.sock");
        std::os::unix::fs::symlink(&file_sock, &link_sock).unwrap();
        assert_eq!(
            UnixSocketServer::bind(&link_sock).err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(fs::remove_dir_all(&root));
    }
}
