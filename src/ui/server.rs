use super::{orca, UiArgs, DASHBOARD};
use crate::{
    boost,
    config::{load_global_config, state_dir_path},
    ledger, modes, watchdog,
};
use std::{
    borrow::Cow,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(2);
const HEADER_LIMIT: usize = 8192;
const MAX_CLIENTS: usize = 16;
const FAILURE_CACHE_TTL: Duration = Duration::from_secs(45);
const CACHE_TTL: Duration = Duration::from_secs(15);
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";
const JSON: &str = "application/json; charset=utf-8";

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

fn valid_authority(value: &str) -> bool {
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) if !value.ends_with(']') => (host, Some(port)),
        _ => (value, None),
    };
    host != "::1"
        && validate_loopback_host(host).is_ok()
        && port.is_none_or(|s| valid_port(s).is_some())
}

fn authority_port(value: &str) -> Option<u16> {
    match value.rsplit_once(':') {
        Some((_, port)) if !value.ends_with(']') => valid_port(port),
        _ => Some(80),
    }
}

fn origin_matches_host(origin: &str, host: &str) -> bool {
    origin
        .strip_prefix("http://")
        .is_some_and(|auth| valid_authority(auth) && authority_port(auth) == authority_port(host))
}

fn referer_matches_host(referer: &str, host: &str) -> bool {
    let Some(rest) = referer.strip_prefix("http://") else {
        return false;
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    valid_authority(auth) && authority_port(auth) == authority_port(host)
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

fn browser_origin_allowed(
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

#[derive(Debug, PartialEq)]
pub(super) enum Route {
    Home,
    Snapshot(bool),
    Health,
    Wake,
    Boost,
    Modes,
}

fn field<'a>(header: &'a str, name: &str) -> Result<Option<&'a str>, ()> {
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

fn action_allowed(header: &str, host: &str, expected: &str) -> bool {
    field(header, "X-Chain-Home-Action") == Ok(Some(expected))
        && browser_origin_allowed(header, host, false, true)
}

#[derive(serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct WakeRequest {
    address: String,
    #[serde(default)]
    interrupt: bool,
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
enum BoostAction {
    Set,
    Extend,
    ExtendAll,
    Clear,
    ClearAll,
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BoostRequest {
    action: BoostAction,
    scope: Option<boost::BoostScope>,
    target: Option<String>,
    score_bonus: Option<f64>,
    max_slots: Option<usize>,
    duration_sec: Option<i64>,
    until: Option<String>,
    note: Option<String>,
}

impl BoostRequest {
    fn apply(self, dir: &std::path::Path) -> io::Result<Vec<boost::RuntimeBoost>> {
        let now = ledger::now();
        let target = || {
            self.target
                .as_deref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing boost target"))
        };
        let has_settings =
            self.score_bonus.is_some() || self.max_slots.is_some() || self.note.is_some();
        match self.action {
            BoostAction::Set => boost::set_boost(
                dir,
                self.scope,
                target()?,
                self.score_bonus,
                self.max_slots,
                self.until.as_deref(),
                self.duration_sec,
                self.note.as_deref(),
                now,
            ),
            BoostAction::Extend => {
                if has_settings {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "extend does not accept scoreBonus, maxSlots, or note",
                    ));
                }
                boost::extend_boost(
                    dir,
                    self.scope,
                    target()?,
                    self.until.as_deref(),
                    self.duration_sec,
                    now,
                )
            }
            BoostAction::ExtendAll => {
                if self.target.is_some() || has_settings {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "extendAll does not accept target, scoreBonus, maxSlots, or note",
                    ));
                }
                boost::extend_all_boosts(
                    dir,
                    self.scope,
                    self.until.as_deref(),
                    self.duration_sec,
                    now,
                )
            }
            BoostAction::Clear => boost::clear_boost(dir, self.scope, target()?, now),
            BoostAction::ClearAll => boost::clear_all_boosts(dir, now),
        }
    }
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ModesRequest {
    claude_ultracode: Option<bool>,
    gpt_astra_persistent: Option<bool>,
    #[serde(default)]
    clear_all: bool,
}

pub(super) fn read_modes(
    header: &str,
    stream: &mut impl Read,
) -> Result<ModesRequest, &'static str> {
    read_json_body(header, stream)
}

pub(super) fn read_boost(
    header: &str,
    stream: &mut impl Read,
) -> Result<BoostRequest, &'static str> {
    read_json_body(header, stream)
}

pub(super) fn read_wake(header: &str, stream: &mut impl Read) -> Result<WakeRequest, &'static str> {
    let request: WakeRequest = read_json_body(header, stream)?;
    if !orca::is_valid_orca_address(&request.address) {
        return Err("400 Bad Request");
    }
    Ok(request)
}

fn read_json_body<T: serde::de::DeserializeOwned>(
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

pub(super) fn route(header: &str) -> Result<(Route, bool), &'static str> {
    let mut lines = header.lines();
    let mut request = lines.next().unwrap_or_default().split_ascii_whitespace();
    let method = request.next().ok_or("400 Bad Request")?;
    let target = request.next().ok_or("400 Bad Request")?;
    if !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1")) || request.next().is_some() {
        return Err("400 Bad Request");
    }
    let mut hosts = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("host"));
    let host_value = hosts
        .next()
        .map(|(_, value)| value.trim())
        .filter(|value| valid_authority(value));
    let Some(host_value) = host_value else {
        return Err("403 Forbidden");
    };
    if hosts.next().is_some() {
        return Err("403 Forbidden");
    }
    if method == "POST" {
        let (action, route) = match target {
            "/api/wake" => ("wake", Route::Wake),
            "/api/boost" => ("boost", Route::Boost),
            "/api/modes" => ("modes", Route::Modes),
            _ => return Err("405 Method Not Allowed"),
        };
        return if action_allowed(header, host_value, action) {
            Ok((route, false))
        } else {
            Err("403 Forbidden")
        };
    }
    if !matches!(method, "GET" | "HEAD") {
        return Err("405 Method Not Allowed");
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let route = match path {
        "/" => Route::Home,
        "/health" => Route::Health,
        "/api/snapshot" => {
            let refresh = query.split('&').any(|pair| pair == "refresh=1");
            if !browser_origin_allowed(header, host_value, !refresh, true) {
                return Err("403 Forbidden");
            }
            Route::Snapshot(refresh)
        }
        _ => return Err("404 Not Found"),
    };
    Ok((route, method == "HEAD"))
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
        if let Some(head) = buf[..len]
            .strip_suffix(b"\r\n\r\n")
            .or_else(|| buf[..len].strip_suffix(b"\n\n"))
        {
            return String::from_utf8(head.to_vec())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid request headers",
    ))
}

pub(super) fn respond(
    stream: &mut impl Write,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    if !head {
        stream.write_all(body)?;
    }
    Ok(())
}

fn reject(stream: &mut impl Write, status: &str) -> io::Result<()> {
    respond(stream, status, "text/plain; charset=utf-8", &[], false)
}

struct OrcaRefreshGuard<'a>(&'a AtomicUsize);

impl Drop for OrcaRefreshGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) struct Server {
    args: UiArgs,
    dir: PathBuf,
    pub(super) state_dir: PathBuf,
    pub(super) mode_paths: modes::ModePaths,
    pub(super) cache: Mutex<Option<(Instant, orca::OrcaSnapshot)>>,
    pub(super) orca_refreshing: AtomicUsize,
    refresh: AtomicBool,
    clients: AtomicUsize,
}

enum ApiError {
    Reject(&'static str),
    Json(&'static str, &'static [u8]),
}

impl Server {
    pub(super) fn new(args: UiArgs, dir: PathBuf) -> Self {
        Server {
            refresh: AtomicBool::new(args.refresh),
            args,
            dir,
            state_dir: state_dir_path(),
            mode_paths: modes::ModePaths::from_env(),
            cache: Mutex::new(None),
            orca_refreshing: AtomicUsize::new(0),
            clients: AtomicUsize::new(0),
        }
    }
    pub(super) fn orca(&self, refresh: bool) -> orca::OrcaSnapshot {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let fallback_cached = if let Some((at, data)) = cache.as_ref() {
            let ttl = if data.available {
                CACHE_TTL
            } else {
                FAILURE_CACHE_TTL
            };
            if !refresh && at.elapsed() < ttl {
                return data.clone();
            }
            Some(data.clone())
        } else {
            None
        };
        drop(cache);

        if !refresh && self.orca_refreshing.load(Ordering::Acquire) > 0 {
            return fallback_cached.unwrap_or_default();
        }
        let prev = self.orca_refreshing.fetch_add(1, Ordering::AcqRel);
        let _guard = OrcaRefreshGuard(&self.orca_refreshing);
        if prev > 0 && !refresh {
            return fallback_cached.unwrap_or_default();
        }
        let started = Instant::now();
        let data = orca::inspect(&self.dir, self.args.no_orca);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.as_ref().is_none_or(|(at, _)| started >= *at) {
            *cache = Some((started, data.clone()));
        }
        data
    }

    fn snapshot(&self, force: bool) -> io::Result<Vec<u8>> {
        let refresh = self.refresh.swap(false, Ordering::Relaxed) || force;
        let data = self
            .args
            .collect(&self.dir, refresh, self.orca(refresh), &self.mode_paths)?;
        Ok(serde_json::to_vec(&data)?)
    }

    fn handle_modes(&self, header: &str, reader: &mut impl Read) -> Result<Vec<u8>, ApiError> {
        let req = read_modes(header, reader).map_err(ApiError::Reject)?;
        let session_modes = modes::set_modes_and_sync(
            &self.mode_paths,
            req.claude_ultracode,
            req.gpt_astra_persistent,
            req.clear_all,
            ledger::now(),
        )
        .map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidInput {
                ApiError::Reject("400 Bad Request")
            } else {
                eprintln!("chain-home: modes update failed: {e}");
                ApiError::Reject("500 Internal Server Error")
            }
        })?;
        serde_json::to_vec(&serde_json::json!({"ok":true,"sessionModes":session_modes}))
            .map_err(|_| ApiError::Reject("500 Internal Server Error"))
    }

    fn handle_boost(&self, header: &str, reader: &mut impl Read) -> Result<Vec<u8>, ApiError> {
        let req = read_boost(header, reader).map_err(ApiError::Reject)?;
        let boosts = req.apply(&self.state_dir).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidInput {
                ApiError::Reject("400 Bad Request")
            } else {
                eprintln!("chain-home: boost failed: {e}");
                ApiError::Reject("500 Internal Server Error")
            }
        })?;
        serde_json::to_vec(&serde_json::json!({"ok":true,"boosts":boosts}))
            .map_err(|_| ApiError::Reject("500 Internal Server Error"))
    }

    fn handle_wake(&self, header: &str, reader: &mut impl Read) -> Result<Vec<u8>, ApiError> {
        let req = read_wake(header, reader).map_err(ApiError::Reject)?;
        if self.args.no_orca || orca::disabled() {
            return Err(ApiError::Reject("403 Forbidden"));
        }
        let result = watchdog::wake_target(&self.dir, &self.state_dir, &req.address, req.interrupt)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidInput {
                    ApiError::Reject("400 Bad Request")
                } else {
                    eprintln!("chain-home: manual wake failed: {e}");
                    ApiError::Json("502 Bad Gateway", br#"{"ok":false,"error":"wake failed"}"#)
                }
            })?;
        serde_json::to_vec(&result).map_err(|_| ApiError::Reject("500 Internal Server Error"))
    }

    pub(super) fn handle(&self, mut stream: impl Read + Write) -> io::Result<()> {
        let mut reader = io::BufReader::new(&mut stream);
        let header = match read_header(&mut reader) {
            Ok(header) => header,
            Err(_) => return reject(&mut stream, "400 Bad Request"),
        };
        let (route, head) = match route(&header) {
            Ok(request) => request,
            Err(status) => return reject(&mut stream, status),
        };
        let result: Result<(&str, Cow<'static, [u8]>), ApiError> = match route {
            Route::Modes => self
                .handle_modes(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Boost => self
                .handle_boost(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Wake => self
                .handle_wake(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Home => Ok((
                "text/html; charset=utf-8",
                Cow::Borrowed(DASHBOARD.as_bytes()),
            )),
            Route::Health => Ok((JSON, Cow::Borrowed(br#"{"ok":true}"#))),
            Route::Snapshot(refresh) => self
                .snapshot(refresh)
                .map(|b| (JSON, Cow::Owned(b)))
                .map_err(|e| {
                    eprintln!("chain-home: {e}");
                    ApiError::Reject("500 Internal Server Error")
                }),
        };
        match result {
            Ok((mime, body)) => respond(&mut stream, "200 OK", mime, &body, head),
            Err(ApiError::Reject(status)) => reject(&mut stream, status),
            Err(ApiError::Json(status, body)) => respond(&mut stream, status, JSON, body, false),
        }
    }
}

struct Client(Arc<Server>);

impl Drop for Client {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Ordering::Relaxed);
    }
}

fn accept(server: &Arc<Server>, mut stream: TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let client = Client(Arc::clone(server));
    if server.clients.fetch_add(1, Ordering::Relaxed) >= MAX_CLIENTS {
        return reject(&mut stream, "503 Service Unavailable");
    }
    thread::Builder::new().spawn(move || {
        if let Err(e) = client.0.handle(stream) {
            eprintln!("chain-home: UI request failed: {e}");
        }
    })?;
    Ok(())
}

fn open_browser(url: &str) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = Command::new("xdg-open");
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "start", ""]);
        cmd
    };
    let mut child = cmd.arg(url).spawn()?;
    thread::spawn(move || {
        if let Err(e) = child.wait() {
            eprintln!("chain-home: browser wait failed: {e}");
        }
    });
    Ok(())
}

pub(super) fn serve(args: UiArgs, dir: PathBuf) -> io::Result<()> {
    let bind_host = validate_loopback_host(&args.host)?;
    let listener = TcpListener::bind((bind_host, args.port))?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed)).map_err(io::Error::other)?;
    let url = format!("http://{local_addr}");
    println!("Chain Home UI: {url}");
    io::stdout().flush()?;
    if args.open {
        if let Err(e) = open_browser(&url) {
            eprintln!("chain-home: {e}");
        }
    }
    let cfg = load_global_config()?.watchdog;
    let monitor =
        if !args.no_orca && !orca::disabled() && cfg.enabled && (args.watch || cfg.auto_wake_in_ui)
        {
            let shutdown = shutdown.clone();
            let dir = dir.clone();
            Some(thread::Builder::new().spawn(move || {
                let state = state_dir_path();
                let opts = watchdog::WatchOptions {
                    wake: true,
                    ..Default::default()
                };
                while !shutdown.load(Ordering::Relaxed) {
                    if let Err(e) = watchdog::run_pass(&dir, &state, &cfg, opts) {
                        eprintln!("chain-home: watchdog: {e}");
                    }
                    watchdog::wait_interval(&shutdown, cfg.check_interval_sec);
                }
            })?)
        } else {
            None
        };
    let server = Arc::new(Server::new(args, dir));
    let mut result = Ok(());
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(e) = accept(&server, stream) {
                    eprintln!("chain-home: {e}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    shutdown.store(true, Ordering::Relaxed);
    if let Some(worker) = monitor {
        worker
            .join()
            .map_err(|_| io::Error::other("watchdog thread panicked"))?;
    }
    result
}
