use super::controls;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use std::{
    borrow::Cow,
    fmt::Write as _,
    fs,
    io::{self, Read, Write as _},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

fn private_run_dir(state_dir: &Path) -> io::Result<PathBuf> {
    reject_symlink_dir(state_dir)?;
    let run_dir = state_dir.join("run");
    reject_symlink_dir(&run_dir)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&run_dir)?;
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
    Json(&'static str, Cow<'static, [u8]>),
}

pub(super) fn respond_with_headers(
    stream: &mut impl io::Write,
    status: &str,
    mime: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    )?;
    for (name, value) in extra_headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    if !head {
        stream.write_all(body)?;
    }
    Ok(())
}

pub(super) fn respond(
    stream: &mut impl io::Write,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    respond_with_headers(stream, status, mime, &[], body, head)
}

pub(super) fn forbidden_post(stream: &mut impl io::Write) -> io::Result<()> {
    respond(
        stream,
        "403 Forbidden",
        JSON,
        br#"{"ok":false,"error":"forbidden"}"#,
        false,
    )
}

pub(super) fn reject(stream: &mut impl io::Write, status: &str) -> io::Result<()> {
    respond(stream, status, "text/plain; charset=utf-8", &[], false)
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(HTTP_OWS)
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
        let trimmed = trim_ows(part);
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            if trimmed == SESSION_COOKIE_NAME {
                return false;
            }
            continue;
        };
        if trim_ows(name) == SESSION_COOKIE_NAME {
            if found.is_some() {
                return false;
            }
            found = Some(trim_ows(value));
        }
    }
    found.is_some_and(|value| ct_eq_str(expected, value))
}

pub(super) fn session_cookie_header(session_secret: &str) -> String {
    format!("{SESSION_COOKIE_NAME}={session_secret}; HttpOnly; SameSite=Strict; Path=/")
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

fn valid_port(port: &str) -> Option<u16> {
    if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok()
}

fn split_authority(value: &str) -> (&str, Option<&str>) {
    match value.rsplit_once(':') {
        Some((host, port)) if !value.ends_with(']') => (host, Some(port)),
        _ => (value, None),
    }
}

fn normalize_authority_host(host: &str) -> Option<&'static str> {
    if host.eq_ignore_ascii_case("localhost") {
        Some("localhost")
    } else if host == "127.0.0.1" {
        Some("127.0.0.1")
    } else if host == "[::1]" {
        Some("[::1]")
    } else {
        None
    }
}

fn normalized_authority(value: &str) -> Option<(&'static str, u16)> {
    let (host, port) = split_authority(value);
    let norm_host = normalize_authority_host(host)?;
    let norm_port = match port {
        Some(p) => valid_port(p)?,
        None => 80,
    };
    Some((norm_host, norm_port))
}

pub(super) fn valid_authority(value: &str) -> bool {
    normalized_authority(value).is_some()
}

fn origin_matches_host(origin: &str, host: &str) -> bool {
    let Some(host_auth) = normalized_authority(host) else {
        return false;
    };
    origin
        .strip_prefix("http://")
        .and_then(normalized_authority)
        .is_some_and(|origin_auth| origin_auth == host_auth)
}

fn referer_matches_host(referer: &str, host: &str) -> bool {
    let Some(host_auth) = normalized_authority(host) else {
        return false;
    };
    let Some(rest) = referer.strip_prefix("http://") else {
        return false;
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    normalized_authority(auth).is_some_and(|ref_auth| ref_auth == host_auth)
}

fn sec_fetch_site_allowed(header: &str, allow_none: bool) -> bool {
    match field(header, "Sec-Fetch-Site") {
        Ok(None) => true,
        Ok(Some(v)) => {
            v.eq_ignore_ascii_case("same-origin") || (allow_none && v.eq_ignore_ascii_case("none"))
        }
        Err(()) => false,
    }
}

pub(super) fn browser_origin_allowed(
    header: &str,
    host: &str,
    allow_none_fetch_site: bool,
    check_referer: bool,
) -> bool {
    if !sec_fetch_site_allowed(header, allow_none_fetch_site) {
        return false;
    }
    let origin_ok = match field(header, "Origin") {
        Ok(None) => true,
        Ok(Some(origin)) => origin_matches_host(origin, host),
        Err(()) => false,
    };
    if !origin_ok {
        return false;
    }
    if !check_referer {
        return true;
    }
    match field(header, "Referer") {
        Ok(None) => true,
        Ok(Some(referer)) => referer_matches_host(referer, host),
        Err(()) => false,
    }
}

#[cfg(unix)]
pub(super) fn unix_origin_allowed(header: &str) -> bool {
    if !sec_fetch_site_allowed(header, true) {
        return false;
    }
    let origin_ok = match field(header, "Origin") {
        Ok(None) => true,
        Ok(Some(origin)) => origin.strip_prefix("http://").is_some_and(valid_authority),
        Err(()) => false,
    };
    if !origin_ok {
        return false;
    }
    match field(header, "Referer") {
        Ok(None) => true,
        Ok(Some(referer)) => referer.strip_prefix("http://").is_some_and(|rest| {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            valid_authority(auth)
        }),
        Err(()) => false,
    }
}

pub(super) fn action_allowed(header: &str, host: &str, expected: &str) -> bool {
    field(header, "X-Chain-Home-Action") == Ok(Some(expected))
        && browser_origin_allowed(header, host, false, true)
}

fn reject_symlink_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "token directory must be a non-symlink directory",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn reject_symlink_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "token file must be a regular non-symlink file",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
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
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    let result = file
        .write_all(html.as_bytes())
        .and_then(|()| file.metadata());
    drop(file);
    let meta = result.inspect_err(|_| remove_file_if_present(&path))?;
    #[cfg(unix)]
    let guard = {
        use std::os::unix::fs::MetadataExt;
        BootstrapTokenFile {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        }
    };
    #[cfg(not(unix))]
    let guard = {
        let _ = meta;
        BootstrapTokenFile {
            path,
            expected_token: html,
        }
    };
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
    #[cfg(unix)]
    pub(super) fn create(state_dir: &Path, token: &str) -> io::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let run_dir = private_run_dir(state_dir)?;
        let path = run_dir.join("ui.token");
        reject_symlink_file(&path)?;

        let nonce = rand::random::<u64>();
        let tmp_path = run_dir.join(format!(".ui.token.{nonce:016x}"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        if let Err(e) = file.write_all(token.as_bytes()).and_then(|()| file.flush()) {
            drop(file);
            remove_file_if_present(&tmp_path);
            return Err(e);
        }
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(e) => {
                drop(file);
                remove_file_if_present(&tmp_path);
                return Err(e);
            }
        };
        let (dev, ino) = (meta.dev(), meta.ino());
        drop(file);
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .and_then(|()| reject_symlink_file(&path))
            .and_then(|()| fs::rename(&tmp_path, &path))
        {
            remove_file_if_present(&tmp_path);
            return Err(e);
        }
        Ok(Self { path, dev, ino })
    }

    #[cfg(not(unix))]
    pub(super) fn create(state_dir: &Path, token: &str) -> io::Result<Self> {
        reject_symlink_dir(state_dir)?;
        fs::create_dir_all(state_dir)?;
        reject_symlink_dir(state_dir)?;
        let path = state_dir.join("ui.token");
        reject_symlink_file(&path)?;

        let nonce = rand::random::<u64>();
        let tmp_path = state_dir.join(format!(".ui.token.{nonce:016x}"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        if let Err(e) = file.write_all(token.as_bytes()).and_then(|()| file.flush()) {
            drop(file);
            remove_file_if_present(&tmp_path);
            return Err(e);
        }
        drop(file);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                remove_file_if_present(&tmp_path);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "token file must be a regular non-symlink file",
                ));
            }
            remove_file_if_present(&path);
        }
        if let Err(e) = fs::rename(&tmp_path, &path) {
            remove_file_if_present(&tmp_path);
            return Err(e);
        }
        Ok(Self {
            path,
            expected_token: token.to_owned(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BootstrapTokenFile {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = fs::symlink_metadata(&self.path) {
                if !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && meta.dev() == self.dev
                    && meta.ino() == self.ino
                {
                    remove_file_if_present(&self.path);
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Ok(meta) = fs::symlink_metadata(&self.path) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    if let Ok(contents) = fs::read_to_string(&self.path) {
                        if ct_eq_str(&contents, &self.expected_token) {
                            remove_file_if_present(&self.path);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct OpenNonce {
    slot: Mutex<Option<(String, Instant)>>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CooldownAttempt {
    Allowed,
    CooldownActive,
    Rejected,
}

#[derive(Default)]
pub(super) struct UnlockCooldown {
    until: Mutex<Option<Instant>>,
}

impl UnlockCooldown {
    pub(super) fn verify_and_record_failure(
        &self,
        verify: impl FnOnce() -> bool,
    ) -> CooldownAttempt {
        if verify() {
            return CooldownAttempt::Allowed;
        }
        let mut guard = self.until.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if guard.is_some_and(|deadline| now < deadline) {
            return CooldownAttempt::CooldownActive;
        }
        *guard = Some(now + UNLOCK_FAILURE_COOLDOWN);
        CooldownAttempt::Rejected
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

fn json_error(status: &'static str, msg: &str) -> ApiError {
    let body = serde_json::to_vec(&serde_json::json!({"ok": false, "error": msg}))
        .unwrap_or_else(|_| br#"{"ok":false}"#.to_vec());
    ApiError::Json(status, Cow::Owned(body))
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NUL byte in request headers",
            ));
        }
        if let Some(head) = buf[..len]
            .strip_suffix(b"\r\n\r\n")
            .or_else(|| buf[..len].strip_suffix(b"\n\n"))
        {
            let text = String::from_utf8(head.to_vec())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            // Reject bare CR or whitespace inside header field names.
            let bytes = text.as_bytes();
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bare CR in request headers",
                    ));
                }
            }
            for line in text.lines().skip(1).take_while(|l| !l.is_empty()) {
                let Some((key, _)) = line.split_once(':') else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed header line",
                    ));
                };
                if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid header field name",
                    ));
                }
            }
            return Ok(text);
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

pub(super) fn read_unlock(
    header: &str,
    stream: &mut impl Read,
) -> Result<UnlockRequest, &'static str> {
    ensure_json_content_type(header)?;
    read_json_body(header, stream)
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
            match cooldown.verify_and_record_failure(|| ct_eq_str(bootstrap_token, token)) {
                CooldownAttempt::Allowed => {}
                CooldownAttempt::CooldownActive => {
                    return Err(json_error(
                        "429 Too Many Requests",
                        "unlock cooldown active",
                    ));
                }
                CooldownAttempt::Rejected => {
                    return Err(json_error("403 Forbidden", "invalid bootstrap token"));
                }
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
