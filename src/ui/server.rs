#[cfg(unix)]
use super::auth::unix_origin_allowed;
use super::{
    auth::{
        self, action_allowed, browser_origin_allowed, ensure_json_content_type, field,
        read_json_body, valid_authority, TIMEOUT,
    },
    dashboard_html, orca, UiArgs,
};

pub(super) use super::auth::{control_error_response, read_header, validate_loopback_host};
use crate::{
    boost,
    config::{load_global_config, state_dir_path},
    ledger, modes, watchdog,
};
use std::{
    borrow::Cow,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_CLIENTS: usize = 16;
const FAILURE_CACHE_TTL: Duration = Duration::from_secs(45);
const CACHE_TTL: Duration = Duration::from_secs(15);
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";
const JSON: &str = "application/json; charset=utf-8";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    #[cfg(unix)]
    UnixSocket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SnapshotRefresh {
    Cached,
    OrcaOnly,
    Full,
}

#[derive(Debug, PartialEq)]
pub(super) enum Route {
    Home,
    Bootstrap,
    Snapshot(SnapshotRefresh),
    Policy,
    Health,
    Unlock,
    Wake,
    Boost,
    Modes,
    Controls,
}

fn default_true() -> bool {
    true
}

#[derive(serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct WakeRequest {
    address: String,
    #[serde(default = "default_true")]
    pub(super) interrupt: bool,
}

pub(crate) fn wake_request_default_interrupt() -> bool {
    serde_json::from_str::<WakeRequest>(r#"{"address":"dispatch:demo"}"#)
        .is_ok_and(|req| req.address == "dispatch:demo" && req.interrupt)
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

pub(super) fn read_controls(
    header: &str,
    stream: &mut impl Read,
) -> Result<super::controls::ControlRequest, &'static str> {
    ensure_json_content_type(header)?;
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

#[cfg(test)]
pub(super) fn route(header: &str) -> Result<(Route, bool), &'static str> {
    route_with_transport(header, Transport::Tcp)
}

pub(super) fn route_with_transport(
    header: &str,
    transport: Transport,
) -> Result<(Route, bool), &'static str> {
    let mut lines = header.lines();
    let mut request = lines.next().unwrap_or_default().split_ascii_whitespace();
    let method = request.next().ok_or("400 Bad Request")?;
    let target = request.next().ok_or("400 Bad Request")?;
    if !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1")) || request.next().is_some() {
        return Err("400 Bad Request");
    }
    let host_value = match transport {
        Transport::Tcp => match field(header, "Host") {
            Ok(Some(host)) if valid_authority(host) => Some(host),
            _ => return Err("403 Forbidden"),
        },
        #[cfg(unix)]
        Transport::UnixSocket => {
            if !unix_origin_allowed(header) {
                return Err("403 Forbidden");
            }
            None
        }
    };
    if method == "POST" {
        let (action, route) = match target {
            "/api/unlock" => ("unlock", Route::Unlock),
            "/api/wake" => ("wake", Route::Wake),
            "/api/boost" => ("boost", Route::Boost),
            "/api/modes" => ("modes", Route::Modes),
            "/api/controls" => ("controls", Route::Controls),
            _ => return Err("405 Method Not Allowed"),
        };
        let allowed = match host_value {
            Some(host) => action_allowed(header, host, action),
            None => field(header, "X-Chain-Home-Action") == Ok(Some(action)),
        };
        return if allowed {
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
        "/" => {
            if auth::has_bootstrap_query(target) {
                if method != "GET" {
                    return Err("405 Method Not Allowed");
                }
                if let Some(host) = host_value {
                    if !browser_origin_allowed(header, host, true, true) {
                        return Err("403 Forbidden");
                    }
                }
                Route::Bootstrap
            } else {
                Route::Home
            }
        }
        "/health" => Route::Health,
        "/api/policy" => {
            if let Some(host) = host_value {
                if !browser_origin_allowed(header, host, true, true) {
                    return Err("403 Forbidden");
                }
            }
            Route::Policy
        }
        "/api/snapshot" => {
            let refresh = if query.split('&').any(|pair| pair == "refresh=1") {
                SnapshotRefresh::Full
            } else if query.split('&').any(|pair| pair == "refresh=orca") {
                SnapshotRefresh::OrcaOnly
            } else {
                SnapshotRefresh::Cached
            };
            let allow_none = refresh == SnapshotRefresh::Cached;
            if let Some(host) = host_value {
                if !browser_origin_allowed(header, host, allow_none, true) {
                    return Err("403 Forbidden");
                }
            }
            Route::Snapshot(refresh)
        }
        "/api/controls" | "/api/unlock" => return Err("405 Method Not Allowed"),
        _ => return Err("404 Not Found"),
    };
    Ok((route, method == "HEAD"))
}

pub(super) fn respond_with_headers(
    stream: &mut impl Write,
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
    stream: &mut impl Write,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    respond_with_headers(stream, status, mime, &[], body, head)
}

fn forbidden_post(stream: &mut impl Write) -> io::Result<()> {
    respond(
        stream,
        "403 Forbidden",
        JSON,
        br#"{"ok":false,"error":"forbidden"}"#,
        false,
    )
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
    bootstrap_token: String,
    open_nonce: auth::OpenNonce,
    session_secret: String,
    ui_token: String,
    unlock_cooldown: auth::UnlockCooldown,
    args: UiArgs,
    dir: PathBuf,
    pub(super) state_dir: PathBuf,
    pub(super) mode_paths: modes::ModePaths,
    pub(super) cache: Mutex<Option<(Instant, orca::OrcaSnapshot)>>,
    orca_refresh_marks: Mutex<(Option<Instant>, Option<Instant>)>,
    preserved_orca: Mutex<Option<orca::OrcaSnapshot>>,
    pub(super) orca_refreshing: AtomicUsize,
    refresh: AtomicBool,
    tcp_clients: AtomicUsize,
    #[cfg(unix)]
    ipc_clients: AtomicUsize,
}

pub(super) enum ApiError {
    Reject(&'static str),
    Json(&'static str, Cow<'static, [u8]>),
}

fn sanitize_log(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

impl Server {
    pub(super) fn new(args: UiArgs, dir: PathBuf) -> io::Result<Self> {
        Ok(Server {
            bootstrap_token: auth::new_token()?,
            open_nonce: auth::OpenNonce::default(),
            session_secret: auth::new_token()?,
            ui_token: auth::new_token()?,
            unlock_cooldown: auth::UnlockCooldown::default(),
            refresh: AtomicBool::new(args.refresh),
            args,
            dir,
            state_dir: state_dir_path(),
            mode_paths: modes::ModePaths::from_env(),
            cache: Mutex::new(None),
            orca_refresh_marks: Mutex::new((None, None)),
            preserved_orca: Mutex::new(None),
            orca_refreshing: AtomicUsize::new(0),
            tcp_clients: AtomicUsize::new(0),
            #[cfg(unix)]
            ipc_clients: AtomicUsize::new(0),
        })
    }

    pub(super) fn bootstrap_token(&self) -> &str {
        &self.bootstrap_token
    }

    pub(super) fn issue_open_nonce(&self) -> io::Result<String> {
        self.open_nonce.issue()
    }

    #[cfg(test)]
    pub(super) fn session_secret(&self) -> &str {
        &self.session_secret
    }

    #[cfg(test)]
    pub(super) fn ui_token(&self) -> &str {
        &self.ui_token
    }

    pub(super) fn invalidate_orca_cache(&self) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.orca_refresh_marks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1 = None;
        if let Some((_, prev)) = cache.take() {
            *self
                .preserved_orca
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(prev);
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
        let mut marks = self
            .orca_refresh_marks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cache_is_fast = marks
            .1
            .is_some_and(|fast_at| cache.as_ref().is_some_and(|(at, _)| *at == fast_at));
        let newer_full = marks.0.is_none_or(|at| started >= at);
        if newer_full && (cache_is_fast || cache.as_ref().is_none_or(|(at, _)| started >= *at)) {
            *cache = Some((started, data.clone()));
            *marks = (Some(started), None);
            *self
                .preserved_orca
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        data
    }

    fn cached_orca_fallback(&self) -> orca::OrcaSnapshot {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, data)) = cache.as_ref() {
            return data.clone();
        }
        drop(cache);
        self.preserved_orca
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default()
    }

    fn orca_fast(&self) -> orca::OrcaSnapshot {
        if self.orca_refreshing.load(Ordering::Acquire) > 0 {
            return self.cached_orca_fallback();
        }
        let prev = self.orca_refreshing.fetch_add(1, Ordering::AcqRel);
        let _guard = OrcaRefreshGuard(&self.orca_refreshing);
        if prev > 0 {
            return self.cached_orca_fallback();
        }
        let started = Instant::now();
        let mut snap = orca::inspect_worktrees_only(&self.dir, self.args.no_orca);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, prev_snap)) = cache.as_ref() {
            snap.merge_items_from(prev_snap);
        } else if let Some(prev_snap) = self
            .preserved_orca
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            snap.merge_items_from(prev_snap);
        }
        if !snap.available {
            if let Some((_, prev_snap)) = cache.as_ref().filter(|(_, p)| p.available) {
                return prev_snap.clone();
            }
        }
        if cache.as_ref().is_none_or(|(at, _)| started >= *at) {
            *cache = Some((started, snap.clone()));
            self.orca_refresh_marks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .1 = Some(started);
        }
        snap
    }

    fn snapshot(&self, mode: SnapshotRefresh) -> io::Result<Vec<u8>> {
        let (refresh, orca) = if mode == SnapshotRefresh::OrcaOnly {
            (false, self.orca_fast())
        } else {
            let r = self.refresh.swap(false, Ordering::Relaxed) || mode == SnapshotRefresh::Full;
            (r, self.orca(r))
        };
        let data = self
            .args
            .collect(&self.dir, refresh, orca, &self.mode_paths)?;
        Ok(serde_json::to_vec(&data)?)
    }

    fn handle_controls(&self, header: &str, reader: &mut impl Read) -> Result<Vec<u8>, ApiError> {
        let req = read_controls(header, reader).map_err(ApiError::Reject)?;
        let (summary, controls) = super::controls::apply_control(&self.mode_paths, &req)
            .map_err(control_error_response)?;
        serde_json::to_vec(&serde_json::json!({"ok":true,"summary":summary,"controls":controls}))
            .map_err(|_| ApiError::Reject("500 Internal Server Error"))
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
                    eprintln!(
                        "chain-home: manual wake failed: {}",
                        sanitize_log(&e.to_string())
                    );
                    ApiError::Json(
                        "502 Bad Gateway",
                        Cow::Borrowed(br#"{"ok":false,"error":"wake failed"}"#),
                    )
                }
            })?;
        self.invalidate_orca_cache();
        serde_json::to_vec(&result).map_err(|_| ApiError::Reject("500 Internal Server Error"))
    }

    pub(super) fn handle(&self, stream: impl Read + Write) -> io::Result<()> {
        self.handle_with_transport(stream, Transport::Tcp)
    }

    pub(super) fn handle_with_transport(
        &self,
        mut stream: impl Read + Write,
        transport: Transport,
    ) -> io::Result<()> {
        let mut reader = io::BufReader::new(&mut stream);
        let header = match read_header(&mut reader) {
            Ok(header) => header,
            Err(_) => return reject(&mut stream, "400 Bad Request"),
        };
        let (route, head) = match route_with_transport(&header, transport) {
            Ok(request) => request,
            Err("403 Forbidden") if header.split_ascii_whitespace().next() == Some("POST") => {
                return forbidden_post(&mut stream);
            }
            Err(status) => return reject(&mut stream, status),
        };
        if transport == Transport::Tcp
            && matches!(
                route,
                Route::Controls | Route::Modes | Route::Boost | Route::Wake
            )
            && !(auth::valid_session_cookie(&header, &self.session_secret)
                && auth::valid_token(&header, &self.ui_token))
        {
            return forbidden_post(&mut stream);
        }
        let result: Result<(&str, Cow<'static, [u8]>), ApiError> = match route {
            Route::Bootstrap => {
                if self.open_nonce.consume_header(&header) {
                    let cookie = auth::session_cookie_header(&self.session_secret);
                    return respond_with_headers(
                        &mut stream,
                        "303 See Other",
                        "text/plain; charset=utf-8",
                        &[("Location", "/"), ("Set-Cookie", &cookie)],
                        b"",
                        false,
                    );
                }
                return reject(&mut stream, "403 Forbidden");
            }
            Route::Unlock => {
                let req = match auth::read_unlock(&header, &mut reader) {
                    Ok(req) => req,
                    Err(status) => return reject(&mut stream, status),
                };
                return match auth::handle_unlock_request(
                    &req,
                    &self.bootstrap_token,
                    &self.ui_token,
                    &self.unlock_cooldown,
                ) {
                    Ok(body) => {
                        let cookie = auth::session_cookie_header(&self.session_secret);
                        respond_with_headers(
                            &mut stream,
                            "200 OK",
                            JSON,
                            &[("Set-Cookie", &cookie)],
                            &body,
                            false,
                        )
                    }
                    Err(ApiError::Reject(status)) => reject(&mut stream, status),
                    Err(ApiError::Json(status, body)) => {
                        respond(&mut stream, status, JSON, &body, false)
                    }
                };
            }
            Route::Controls => self
                .handle_controls(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Modes => self
                .handle_modes(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Boost => self
                .handle_boost(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Wake => self
                .handle_wake(&header, &mut reader)
                .map(|b| (JSON, Cow::Owned(b))),
            Route::Home => {
                let token = if transport == Transport::Tcp
                    && !auth::valid_session_cookie(&header, &self.session_secret)
                {
                    ""
                } else {
                    self.ui_token.as_str()
                };
                Ok((
                    "text/html; charset=utf-8",
                    Cow::Owned(dashboard_html(token).into_bytes()),
                ))
            }
            Route::Health => Ok((JSON, Cow::Borrowed(br#"{"ok":true}"#))),
            Route::Policy => load_global_config()
                .and_then(|cfg| {
                    serde_json::to_vec(&cfg.policy)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
                })
                .map(|b| (JSON, Cow::Owned(b)))
                .map_err(|e| {
                    eprintln!("chain-home: {e}");
                    ApiError::Reject("500 Internal Server Error")
                }),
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
            Err(ApiError::Json(status, body)) => respond(&mut stream, status, JSON, &body, false),
        }
    }
}

struct Client {
    server: Arc<Server>,
    #[cfg(unix)]
    ipc: bool,
}

impl Drop for Client {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.ipc {
            self.server.ipc_clients.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        self.server.tcp_clients.fetch_sub(1, Ordering::Relaxed);
    }
}

fn accept(server: &Arc<Server>, mut stream: TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let client = Client {
        server: Arc::clone(server),
        #[cfg(unix)]
        ipc: false,
    };
    if server.tcp_clients.fetch_add(1, Ordering::Relaxed) >= MAX_CLIENTS {
        return reject(&mut stream, "503 Service Unavailable");
    }
    thread::Builder::new().spawn(move || {
        if let Err(e) = client.server.handle(stream) {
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

#[cfg(unix)]
fn accept_unix(server: &Arc<Server>, stream: std::os::unix::net::UnixStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let client = Client {
        server: Arc::clone(server),
        ipc: true,
    };
    if server.ipc_clients.fetch_add(1, Ordering::Relaxed) >= MAX_CLIENTS {
        let mut s = stream;
        return reject(&mut s, "503 Service Unavailable");
    }
    thread::Builder::new().spawn(move || {
        if let Err(e) = client
            .server
            .handle_with_transport(stream, Transport::UnixSocket)
        {
            eprintln!("chain-home: IPC request failed: {e}");
        }
    })?;
    Ok(())
}

#[cfg(unix)]
fn bind_unix_socket(args: &UiArgs) -> io::Result<Option<crate::ipc::UnixSocketServer>> {
    if args.no_socket {
        return Ok(None);
    }
    let require_socket = args.socket.is_some() || args.no_tcp;
    let path = args
        .socket
        .clone()
        .unwrap_or_else(|| crate::ipc::default_socket_path(&state_dir_path()));
    match crate::ipc::UnixSocketServer::bind(&path) {
        Ok(sock) => Ok(Some(sock)),
        Err(e) if require_socket => Err(e),
        Err(e) => {
            eprintln!("chain-home: warning: IPC socket disabled ({e})");
            Ok(None)
        }
    }
}

fn spawn_watchdog(
    args: &UiArgs,
    dir: &Path,
    shutdown: &Arc<AtomicBool>,
) -> io::Result<Option<thread::JoinHandle<()>>> {
    let cfg = load_global_config()?.watchdog;
    if args.no_orca || orca::disabled() || !cfg.enabled || (!args.watch && !cfg.auto_wake_in_ui) {
        return Ok(None);
    }
    let shutdown = shutdown.clone();
    let dir = dir.to_path_buf();
    let handle = thread::Builder::new().spawn(move || {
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
    })?;
    Ok(Some(handle))
}

pub(super) fn serve(args: UiArgs, dir: PathBuf) -> io::Result<()> {
    let listener = if args.no_tcp {
        None
    } else {
        let bind_host = validate_loopback_host(&args.host)?;
        let listener = TcpListener::bind((bind_host, args.port))?;
        listener.set_nonblocking(true)?;
        Some(listener)
    };
    let local_addr = listener.as_ref().map(TcpListener::local_addr).transpose()?;
    #[cfg(unix)]
    let unix_socket = bind_unix_socket(&args)?;
    #[cfg(unix)]
    if args.no_tcp && unix_socket.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--no-tcp requires an active Unix socket listener",
        ));
    }
    let server = Arc::new(Server::new(args, dir)?);
    let _bootstrap_file = if !server.args.no_tcp {
        match auth::BootstrapTokenFile::create(&server.state_dir, server.bootstrap_token()) {
            Ok(file) => Some(file),
            Err(e) => {
                eprintln!("chain-home: warning: bootstrap token file unavailable ({e})");
                None
            }
        }
    } else {
        None
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed)).map_err(io::Error::other)?;
    if let Some(addr) = local_addr {
        let url = format!("http://{addr}");
        println!("Chain Home UI: {url}");
        io::stdout().flush()?;
        if server.args.open {
            match server.issue_open_nonce() {
                Ok(nonce) => {
                    let open_url = format!("{url}/?bootstrap={nonce}");
                    if let Err(e) = open_browser(&open_url) {
                        eprintln!("chain-home: {e}");
                    }
                }
                Err(e) => eprintln!("chain-home: {e}"),
            }
        }
    } else {
        println!("Chain Home UI: disabled (--no-tcp)");
        io::stdout().flush()?;
    }
    #[cfg(unix)]
    if let Some(ref sock) = unix_socket {
        eprintln!("Chain Home IPC: {}", sock.path().display());
    }
    let monitor = spawn_watchdog(&server.args, &server.dir, &shutdown)?;
    let mut result = Ok(());
    while !shutdown.load(Ordering::Relaxed) {
        let mut did_work = false;
        if let Some(ref listener) = listener {
            match listener.accept() {
                Ok((stream, _)) => {
                    did_work = true;
                    if let Err(e) = accept(&server, stream) {
                        eprintln!("chain-home: {e}");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        #[cfg(unix)]
        if let Some(ref sock) = unix_socket {
            match sock.accept() {
                Ok(stream) => {
                    did_work = true;
                    if let Err(e) = accept_unix(&server, stream) {
                        eprintln!("chain-home: {e}");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => eprintln!("chain-home: IPC accept failed: {e}"),
            }
        }
        if !did_work {
            thread::sleep(Duration::from_millis(100));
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

#[cfg(test)]
pub(crate) fn fuzz_parse_and_route(raw: &[u8], use_unix: bool) -> Result<bool, &'static str> {
    let mut cursor = io::Cursor::new(raw);
    let header = read_header(&mut cursor).map_err(|_| "400 Bad Request")?;
    #[cfg(unix)]
    let transport = if use_unix {
        Transport::UnixSocket
    } else {
        Transport::Tcp
    };
    #[cfg(not(unix))]
    let transport = {
        let _ = use_unix;
        Transport::Tcp
    };
    route_with_transport(&header, transport).map(|(_, head)| head)
}
