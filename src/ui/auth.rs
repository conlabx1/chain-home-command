use super::{controls, ensure_private_dir, write_checked};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

fn private_run_dir(state_dir: &Path) -> io::Result<PathBuf> {
    reject_symlink_dir(state_dir)?;
    let run_dir = state_dir.join("run");
    reject_symlink_dir(&run_dir)?;
    ensure_private_dir(&run_dir)?;
    reject_symlink_dir(state_dir)?;
    reject_symlink_dir(&run_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(run_dir)
}

#[cfg(unix)]
pub(super) fn validate_unix_socket_path(state_dir: &Path, socket_path: &Path) -> io::Result<()> {
    use std::path::Component;
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unix socket path must reside inside state_dir/run",
        )
    };
    if socket_path.as_os_str().is_empty()
        || !socket_path.is_absolute()
        || socket_path.components().any(|c| c == Component::ParentDir)
    {
        return Err(denied());
    }
    let run_dir = private_run_dir(state_dir)?;
    let canon_run = fs::canonicalize(&run_dir)?;
    let parent = socket_path.parent().ok_or_else(denied)?;
    let rel = parent
        .strip_prefix(&run_dir)
        .or_else(|_| parent.strip_prefix(&canon_run))
        .map_err(|_| denied())?;
    let mut ancestor = canon_run.clone();
    for component in rel.components() {
        let next = ancestor.join(component);
        match fs::symlink_metadata(&next) {
            Ok(meta) if meta.is_dir() => ancestor = next,
            Ok(_) => return Err(denied()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    if !fs::canonicalize(ancestor)?.starts_with(&canon_run) {
        return Err(denied());
    }
    match fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.is_symlink() => Err(denied()),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub(super) const TIMEOUT: Duration = Duration::from_secs(2);
const HEADER_LIMIT: usize = 8192;
pub(super) const SESSION_COOKIE_NAME: &str = "chain_home_session";
const OPEN_NONCE_TTL: Duration = Duration::from_secs(60);
const UNLOCK_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
const UNLOCK_DIALOG_TITLE: &str = "Chain Home Control 웹 UI 제어 잠금 해제";
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";
pub(super) const JSON: &str = "application/json; charset=utf-8";
const HTTP_OWS: [char; 2] = [' ', '\t'];

pub(super) enum ApiError {
    Reject(&'static str),
    Json(&'static str, Vec<u8>),
}

pub(super) fn respond(
    stream: &mut impl io::Write,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
    session: Option<&str>,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    )?;
    if let Some(secret) = session {
        write!(
            stream,
            "Set-Cookie: {SESSION_COOKIE_NAME}={secret}; HttpOnly; SameSite=Strict; Path=/\r\n"
        )?;
    }
    stream.write_all(b"\r\n")?;
    if !head {
        stream.write_all(body)?;
    }
    Ok(())
}

pub(super) fn reject(stream: &mut impl io::Write, status: &str) -> io::Result<()> {
    respond(
        stream,
        status,
        "text/plain; charset=utf-8",
        &[],
        false,
        None,
    )
}

pub(super) fn new_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    OsRng.try_fill_bytes(&mut bytes).map_err(io::Error::other)?;
    let mut token = String::with_capacity(64);
    for byte in bytes {
        write!(token, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(token)
}

pub(super) fn ct_eq_str(a: &str, b: &str) -> bool {
    !a.is_empty() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub(super) fn valid_token(header: &str, expected: &str) -> bool {
    matches!(
        field(header, "X-Chain-Home-Token"),
        Ok(Some(value)) if ct_eq_str(expected, value)
    )
}

pub(super) fn valid_session_cookie(header: &str, expected: &str) -> bool {
    let Ok(Some(cookie_header)) = field(header, "Cookie") else {
        return false;
    };
    let mut found: Option<&str> = None;
    for part in cookie_header.split(';') {
        let trimmed = part.trim_matches(HTTP_OWS);
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            if trimmed == SESSION_COOKIE_NAME {
                return false;
            }
            continue;
        };
        if name.trim_matches(HTTP_OWS) == SESSION_COOKIE_NAME {
            if found.is_some() {
                return false;
            }
            found = Some(value.trim_matches(HTTP_OWS));
        }
    }
    found.is_some_and(|value| ct_eq_str(expected, value))
}

pub(super) fn field<'a>(header: &'a str, name: &str) -> Result<Option<&'a str>, ()> {
    let mut matches = header
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.trim().eq_ignore_ascii_case(name));
    let value = matches.next().map(|(_, v)| v.trim());
    if matches.next().is_some() {
        return Err(());
    }
    Ok(value)
}

pub(super) fn validate_loopback_host(host: &str) -> io::Result<&'static str> {
    match host.to_ascii_lowercase().as_str() {
        "localhost" | "127.0.0.1" => Ok("127.0.0.1"),
        "::1" | "[::1]" => Ok("::1"),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ui server only binds to loopback addresses",
        )),
    }
}

pub(super) fn authority(value: &str) -> Option<(&'static str, u16)> {
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) if !value.ends_with(']') => {
            if port.starts_with('0') || !port.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (host, port.parse().ok()?)
        }
        _ => (value, 80),
    };
    ["localhost", "127.0.0.1", "[::1]"]
        .into_iter()
        .find(|name| host.eq_ignore_ascii_case(name))
        .map(|name| (name, port))
}

// A Unix socket has no HTTP Host requirement, but browser origins must still be local.
pub(super) fn origin_allowed(header: &str, host: Option<&str>, allow_none: bool) -> bool {
    let matches = |value: &str| {
        authority(value).is_some_and(|a| host.is_none_or(|h| authority(h) == Some(a)))
    };
    let optional =
        |key, check: &dyn Fn(&str) -> bool| field(header, key).is_ok_and(|v| v.is_none_or(check));
    optional("Sec-Fetch-Site", &|v| {
        v.eq_ignore_ascii_case("same-origin") || (allow_none && v.eq_ignore_ascii_case("none"))
    }) && optional("Origin", &|v| {
        v.strip_prefix("http://").is_some_and(matches)
    }) && optional("Referer", &|v| {
        v.strip_prefix("http://")
            .and_then(|rest| rest.split(['/', '?', '#']).next())
            .is_some_and(matches)
    })
}

pub(super) fn reject_symlink_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected a non-symlink directory",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(super) fn regular_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    crate::ledger::check_regular_pre(path, true).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidInput => io::Error::new(io::ErrorKind::PermissionDenied, e),
        _ => e,
    })
}

fn remove_file_if_present(path: &Path) {
    if let Err(e) = fs::remove_file(path) {
        if e.kind() != io::ErrorKind::NotFound {
            eprintln!("chain-home: warning: failed to remove token file: {e}");
        }
    }
}

pub(super) fn write_open_redirect_html(
    state_dir: &Path,
    open_url: &str,
) -> io::Result<BootstrapTokenFile> {
    // Only the server-generated loopback URL and hexadecimal nonce belong in this document.
    if !open_url.starts_with("http://") || open_url.contains(['"', '<', '>', '\\', '\r', '\n']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid browser redirect URL",
        ));
    }
    let path = private_run_dir(state_dir)?.join(format!("open-{}.html", new_token()?));
    let html = format!(
        r#"<!doctype html><meta http-equiv="refresh" content="0;url={open_url}"><script>location.replace("{open_url}")</script>"#
    );
    let guard = BootstrapTokenFile::write(path, &html)?;
    let cleanup = guard.clone();
    std::thread::Builder::new().spawn(move || {
        std::thread::sleep(Duration::from_secs(15));
        drop(cleanup);
    })?;
    Ok(guard)
}

#[derive(Clone)]
pub(super) struct BootstrapTokenFile {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    expected_token: String,
}

impl BootstrapTokenFile {
    pub(super) fn create(state_dir: &Path, token: &str) -> io::Result<Self> {
        #[cfg(unix)]
        let dir = private_run_dir(state_dir)?;
        #[cfg(not(unix))]
        let dir = {
            reject_symlink_dir(state_dir)?;
            ensure_private_dir(state_dir)?;
            reject_symlink_dir(state_dir)?;
            state_dir
        };
        Self::write(dir.join("ui.token"), token)
    }

    fn write(path: PathBuf, contents: &str) -> io::Result<Self> {
        write_checked(&path, contents, 0o600)?;
        // A second server may have published its token between rename and stat.
        let meta = regular_file(&path)?;
        let file = crate::paths::open_regular_nofollow(&path)?;
        let _meta = crate::ledger::verify_opened_regular(&path, &file, meta.as_ref())?;
        let mut actual = Vec::new();
        file.take(contents.len() as u64 + 1)
            .read_to_end(&mut actual)?;
        if !bool::from(actual.ct_eq(contents.as_bytes())) {
            return Err(io::Error::other("bootstrap file replaced"));
        }
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            path,
            #[cfg(unix)]
            dev: _meta.dev(),
            #[cfg(unix)]
            ino: _meta.ino(),
            #[cfg(not(unix))]
            expected_token: contents.to_owned(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BootstrapTokenFile {
    fn drop(&mut self) {
        let Ok(Some(_meta)) = regular_file(&self.path) else {
            return;
        };
        #[cfg(unix)]
        let ours = {
            use std::os::unix::fs::MetadataExt;
            _meta.dev() == self.dev && _meta.ino() == self.ino
        };
        #[cfg(not(unix))]
        let ours =
            fs::read_to_string(&self.path).is_ok_and(|s| ct_eq_str(&s, &self.expected_token));
        if ours {
            remove_file_if_present(&self.path);
        }
    }
}

#[derive(Default)]
pub(super) struct OpenNonce {
    pub(super) slot: Mutex<Option<(String, Instant)>>,
}

impl OpenNonce {
    pub(super) fn issue(&self) -> io::Result<String> {
        let token = new_token()?;
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    pub(super) fn consume_nonce(&self, candidate: &str) -> bool {
        if candidate.len() != 64 || !candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        let Some((expected, issued_at)) = guard.as_ref() else {
            return false;
        };
        if issued_at.elapsed() >= OPEN_NONCE_TTL {
            *guard = None;
            return false;
        }
        if ct_eq_str(candidate, expected) {
            *guard = None;
            return true;
        }
        false
    }
}

#[derive(Default)]
pub(super) struct UnlockCooldown(Mutex<Option<Instant>>);

impl UnlockCooldown {
    fn check(&self) -> Result<(), ApiError> {
        let until = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if until.is_some_and(|deadline| Instant::now() < deadline) {
            return Err(json_error(
                "429 Too Many Requests",
                "unlock cooldown active",
            ));
        }
        Ok(())
    }

    fn rejection(&self) -> ApiError {
        let mut until = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if until.is_some_and(|deadline| now < deadline) {
            return json_error("429 Too Many Requests", "unlock cooldown active");
        }
        *until = Some(now + UNLOCK_FAILURE_COOLDOWN);
        json_error("403 Forbidden", "invalid bootstrap token")
    }
}

#[derive(Deserialize, Debug)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum UnlockRequest {
    Token { token: String },
    Bootstrap { nonce: String },
    MacosApproval { challenge: String },
}

pub(super) fn valid_unlock_challenge(challenge: &str) -> bool {
    (6..=12).contains(&challenge.len()) && challenge.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub(super) fn unlock_dialog_summary(challenge: &str) -> String {
    format!(
        "Chain Home Control 웹 UI 제어 잠금 해제\n확인 코드: {challenge}\n브라우저 화면에 표시된 코드와 일치할 때만 [승인]을 누르세요."
    )
}

pub(super) fn json_error(status: &'static str, msg: &str) -> ApiError {
    let body = serde_json::to_vec(&serde_json::json!({"ok": false, "error": msg}))
        .unwrap_or_else(|_| br#"{"ok":false}"#.to_vec());
    ApiError::Json(status, body)
}

pub(super) fn read_header(stream: &mut impl Read) -> io::Result<String> {
    let mut buf = [0; HEADER_LIMIT];
    let mut len: usize = 0;
    let start = Instant::now();
    while len < buf.len() && start.elapsed() < TIMEOUT {
        if stream.read(&mut buf[len..len + 1])? == 0 {
            break;
        }
        len += 1;
        if buf[len - 1] == 0 {
            break;
        }
        if let Some(head) = buf[..len]
            .strip_suffix(b"\r\n\r\n")
            .or_else(|| buf[..len].strip_suffix(b"\n\n"))
        {
            let text = std::str::from_utf8(head)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if text.replace("\r\n", "\n").contains('\r')
                || !text.lines().skip(1).all(|line| {
                    line.split_once(':').is_some_and(|(key, _)| {
                        !key.is_empty() && !key.bytes().any(|b| b.is_ascii_whitespace())
                    })
                })
            {
                break;
            }
            return Ok(text.to_owned());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid request headers",
    ))
}

pub(super) fn ensure_json_content_type(header: &str) -> Result<(), &'static str> {
    let content_type = field(header, "Content-Type")
        .map_err(|_| "400 Bad Request")?
        .ok_or("415 Unsupported Media Type")?;
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err("415 Unsupported Media Type");
    }
    Ok(())
}

pub(super) fn read_json_body<T: serde::de::DeserializeOwned>(
    header: &str,
    stream: &mut impl Read,
) -> Result<T, &'static str> {
    const BAD: &str = "400 Bad Request";
    if field(header, "Transfer-Encoding") != Ok(None) {
        return Err(BAD);
    }
    let size = field(header, "Content-Length")
        .map_err(|_| BAD)?
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=4096).contains(n))
        .ok_or(BAD)?;
    let mut buf = vec![0; size];
    let start = Instant::now();
    let mut pos = 0;
    while pos < size {
        if start.elapsed() >= TIMEOUT {
            return Err(BAD);
        }
        let n = stream.read(&mut buf[pos..]).map_err(|_| BAD)?;
        if n == 0 {
            return Err(BAD);
        }
        pos += n;
    }
    if start.elapsed() >= TIMEOUT {
        return Err(BAD);
    }
    serde_json::from_slice(&buf).map_err(|_| BAD)
}

pub(super) fn control_error_response(err: controls::ControlError) -> ApiError {
    use controls::ControlError;
    match err {
        ControlError::InvalidInput(_) => json_error("400 Bad Request", "invalid control request"),
        #[cfg(any(target_os = "macos", test))]
        ControlError::ApprovalDenied(_) => {
            json_error("403 Forbidden", "approval denied or timed out")
        }
        ControlError::PermissionDenied(_) => json_error("403 Forbidden", "permission denied"),
        ControlError::Unsupported(_) => {
            json_error("501 Not Implemented", "controls not supported on this OS")
        }
        ControlError::ConfigChanged => json_error("409 Conflict", &err.to_string()),
        ControlError::InFlight(msg) => json_error("429 Too Many Requests", msg),
        ControlError::InvalidData(msg) => {
            eprintln!("chain-home: controls rejected invalid config: {msg}");
            json_error(
                "422 Unprocessable Entity",
                "local config is not safely editable",
            )
        }
        ControlError::RollbackFailed(msg) => {
            eprintln!("chain-home: controls partial write: {msg}");
            json_error(
                "500 Internal Server Error",
                "partial write; check local.toml",
            )
        }
        ControlError::Io(io_err) => {
            eprintln!("chain-home: controls update failed: {io_err}");
            ApiError::Reject("500 Internal Server Error")
        }
    }
}

pub(super) fn handle_unlock_request(
    req: &UnlockRequest,
    bootstrap_token: &str,
    open_nonce: &OpenNonce,
    ui_token: &str,
    cooldown: &UnlockCooldown,
) -> Result<Vec<u8>, ApiError> {
    match req {
        UnlockRequest::Token { token } => {
            cooldown.check()?;
            if !ct_eq_str(bootstrap_token, token) {
                return Err(cooldown.rejection());
            }
        }
        UnlockRequest::Bootstrap { nonce } => {
            if !open_nonce.consume_nonce(nonce) {
                return Err(json_error(
                    "403 Forbidden",
                    "invalid or expired bootstrap nonce",
                ));
            }
        }
        UnlockRequest::MacosApproval { challenge } => {
            if !valid_unlock_challenge(challenge) {
                return Err(json_error("400 Bad Request", "invalid unlock challenge"));
            }
            let summary = unlock_dialog_summary(challenge);
            controls::request_serialized_os_approval(UNLOCK_DIALOG_TITLE, &summary)
                .map_err(control_error_response)?;
        }
    }
    serde_json::to_vec(&serde_json::json!({"ok": true, "token": ui_token}))
        .map_err(|_| ApiError::Reject("500 Internal Server Error"))
}
