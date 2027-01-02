use super::{
    auth::{
        self, field, json_error, read_header, read_json_body, reject, respond,
        validate_loopback_host, ApiError, JSON, TIMEOUT,
    },
    controls::{BoostRequest, ModesRequest},
    dashboard, orca, UiArgs,
};
use crate::{
    config::{load_global_config, state_dir_path},
    modes, watchdog,
};
use serde_json::json;
use std::{
    borrow::Cow,
    io::{self, Read, Write},
    net::TcpListener,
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

pub(super) fn route_with_transport(
    header: &str,
    transport: Transport,
) -> Result<(Route, bool), &'static str> {
    let mut request = header
        .lines()
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace();
    let method = request.next().ok_or("400 Bad Request")?;
    let target = request.next().ok_or("400 Bad Request")?;
    if !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1")) || request.next().is_some() {
        return Err("400 Bad Request");
    }
    let host_value = match transport {
        Transport::Tcp => match field(header, "Host") {
            Ok(Some(host)) if auth::authority(host).is_some() => Some(host),
            _ => return Err("403 Forbidden"),
        },
        #[cfg(unix)]
        Transport::UnixSocket => {
            if !auth::origin_allowed(header, None, true) {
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
        if field(header, "X-Chain-Home-Action") != Ok(Some(action))
            || host_value.is_some() && !auth::origin_allowed(header, host_value, false)
        {
            return Err("403 Forbidden");
        }
        return Ok((route, false));
    }
    if !matches!(method, "GET" | "HEAD") {
        return Err("405 Method Not Allowed");
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let route = match path {
        "/" => Route::Home,
        "/health" => Route::Health,
        "/api/policy" => Route::Policy,
        "/api/snapshot" => {
            let refresh = if query.split('&').any(|pair| pair == "refresh=1") {
                SnapshotRefresh::Full
            } else if query.split('&').any(|pair| pair == "refresh=orca") {
                SnapshotRefresh::OrcaOnly
            } else {
                SnapshotRefresh::Cached
            };
            Route::Snapshot(refresh)
        }
        "/api/controls" | "/api/unlock" => return Err("405 Method Not Allowed"),
        _ => return Err("404 Not Found"),
    };
    if host_value.is_some() && matches!(route, Route::Policy | Route::Snapshot(_)) {
        let allow_none = matches!(
            route,
            Route::Policy | Route::Snapshot(SnapshotRefresh::Cached)
        );
        if !auth::origin_allowed(header, host_value, allow_none) {
            return Err("403 Forbidden");
        }
    }
    Ok((route, method == "HEAD"))
}

#[derive(Default)]
pub(super) struct Cache {
    pub(super) data: Option<orca::OrcaSnapshot>,
    generation: u64,
    invalidated: bool,
}

pub(super) struct Server {
    pub(super) bootstrap_token: String,
    pub(super) open_nonce: auth::OpenNonce,
    pub(super) session_secret: String,
    pub(super) ui_token: String,
    unlock_cooldown: auth::UnlockCooldown,
    args: UiArgs,
    dir: PathBuf,
    pub(super) state_dir: PathBuf,
    pub(super) mode_paths: modes::ModePaths,
    pub(super) cache: Mutex<Cache>,
    pub(super) refreshing: Mutex<()>,
    refresh: AtomicBool,
    tcp_clients: AtomicUsize,
    #[cfg(unix)]
    ipc_clients: AtomicUsize,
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
            cache: Mutex::default(),
            refreshing: Mutex::default(),
            tcp_clients: AtomicUsize::new(0),
            #[cfg(unix)]
            ipc_clients: AtomicUsize::new(0),
        })
    }

    pub(super) fn invalidate_orca_cache(&self) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.generation += 1;
        cache.invalidated = true;
    }

    // Keep the last good items during a fast worktree refresh. Only a full
    // inspection advances their TTL. Pollers never wait on the Orca process.
    pub(super) fn orca(&self, mode: SnapshotRefresh) -> orca::OrcaSnapshot {
        use SnapshotRefresh::*;
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(data) = &cache.data {
            let ttl = if data.available {
                CACHE_TTL
            } else {
                FAILURE_CACHE_TTL
            };
            if mode == Cached
                && !cache.invalidated
                && data.items_at.is_some_and(|at| at.elapsed() < ttl)
            {
                return data.clone();
            }
        }
        let _guard = match self.refreshing.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(_) => return cache.data.clone().unwrap_or_default(),
        };
        let generation = cache.generation;
        drop(cache);
        let started = Instant::now();
        let mut data = if mode == OrcaOnly {
            orca::inspect_worktrees_only(&self.dir, self.args.no_orca)
        } else {
            orca::inspect(&self.dir, self.args.no_orca)
        };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if mode == OrcaOnly {
            if !data.available {
                return cache.data.clone().unwrap_or(data);
            }
            if let Some(prev) = &cache.data {
                data.merge_items_from(prev);
            }
        } else {
            data.items_at = Some(started);
        }
        if generation == cache.generation {
            cache.data = Some(data.clone());
            cache.invalidated = false;
        }
        data
    }

    fn response_body(
        &self,
        route: Route,
        header: &str,
        reader: &mut impl Read,
    ) -> Result<Cow<'static, [u8]>, ApiError> {
        use Route::*;
        if matches!(route, Controls | Unlock) {
            auth::ensure_json_content_type(header).map_err(ApiError::Reject)?;
        }
        match route {
            Home => Ok(Cow::Borrowed(dashboard().as_bytes())),
            Health => Ok(Cow::Borrowed(br#"{"ok":true}"#)),
            Policy => json_response(&load_global_config().map_err(internal)?.policy),
            Snapshot(mut mode) => {
                if mode != SnapshotRefresh::OrcaOnly && self.refresh.swap(false, Ordering::Relaxed)
                {
                    mode = SnapshotRefresh::Full;
                }
                let data = self
                    .args
                    .collect(
                        &self.dir,
                        mode == SnapshotRefresh::Full,
                        self.orca(mode),
                        &self.mode_paths,
                    )
                    .map_err(internal)?;
                json_response(&data)
            }
            Unlock => auth::handle_unlock_request(
                &read_json_body(header, reader).map_err(ApiError::Reject)?,
                &self.bootstrap_token,
                &self.open_nonce,
                &self.ui_token,
                &self.unlock_cooldown,
            )
            .map(Cow::Owned),
            Controls => {
                let req = read_json_body(header, reader).map_err(ApiError::Reject)?;
                let (summary, controls) = super::controls::apply_control(&self.mode_paths, &req)
                    .map_err(auth::control_error_response)?;
                json_response(&json!({"ok":true,"summary":summary,"controls":controls}))
            }
            Modes => {
                let req: ModesRequest = read_json_body(header, reader).map_err(ApiError::Reject)?;
                let modes = req.apply(&self.mode_paths).map_err(update_error)?;
                json_response(&json!({"ok":true,"sessionModes":modes}))
            }
            Boost => {
                let req: BoostRequest = read_json_body(header, reader).map_err(ApiError::Reject)?;
                let boosts = req.apply(&self.state_dir).map_err(update_error)?;
                json_response(&json!({"ok":true,"boosts":boosts}))
            }
            Wake => {
                let req: WakeRequest = read_json_body(header, reader).map_err(ApiError::Reject)?;
                if !orca::is_valid_orca_address(&req.address) {
                    return Err(ApiError::Reject("400 Bad Request"));
                }
                if self.args.no_orca || orca::disabled() {
                    return Err(ApiError::Reject("403 Forbidden"));
                }
                let result =
                    watchdog::wake_target(&self.dir, &self.state_dir, &req.address, req.interrupt)
                        .map_err(|e| match e.kind() {
                            io::ErrorKind::InvalidInput => ApiError::Reject("400 Bad Request"),
                            io::ErrorKind::WouldBlock => {
                                json_error("409 Conflict", "wake already in progress")
                            }
                            _ => {
                                eprintln!(
                                    "chain-home: manual wake failed: {}",
                                    sanitize_log(&e.to_string())
                                );
                                json_error("502 Bad Gateway", "wake failed")
                            }
                        })?;
                self.invalidate_orca_cache();
                json_response(&result)
            }
        }
    }

    pub(super) fn handle_with_transport(
        &self,
        mut stream: impl Read + Write,
        transport: Transport,
    ) -> io::Result<()> {
        let mut reader = io::BufReader::new(&mut stream);
        let Ok(header) = read_header(&mut reader) else {
            return reject(&mut stream, "400 Bad Request");
        };
        let forbidden = |stream: &mut _| {
            let body = br#"{"ok":false,"error":"forbidden"}"#;
            respond(stream, "403 Forbidden", JSON, body, false, None)
        };
        let (route, head) = match route_with_transport(&header, transport) {
            Ok(pair) => pair,
            Err("403 Forbidden") if header.split_ascii_whitespace().next() == Some("POST") => {
                return forbidden(&mut stream)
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
            return forbidden(&mut stream);
        }
        let mime = if route == Route::Home {
            "text/html; charset=utf-8"
        } else {
            JSON
        };
        let session = (route == Route::Unlock).then_some(self.session_secret.as_str());
        match self.response_body(route, &header, &mut reader) {
            Ok(body) => respond(&mut stream, "200 OK", mime, &body, head, session),
            Err(ApiError::Reject(status)) => reject(&mut stream, status),
            Err(ApiError::Json(status, body)) => {
                respond(&mut stream, status, JSON, &body, false, None)
            }
        }
    }
}

fn json_response(value: &impl serde::Serialize) -> Result<Cow<'static, [u8]>, ApiError> {
    serde_json::to_vec(value).map(Cow::Owned).map_err(internal)
}
fn internal(e: impl std::fmt::Display) -> ApiError {
    eprintln!("chain-home: {e}");
    ApiError::Reject("500 Internal Server Error")
}
fn update_error(e: io::Error) -> ApiError {
    if e.kind() == io::ErrorKind::InvalidInput {
        ApiError::Reject("400 Bad Request")
    } else {
        internal(e)
    }
}

struct Client(Arc<Server>, Transport);
impl Client {
    fn counter(&self) -> &AtomicUsize {
        match self.1 {
            Transport::Tcp => &self.0.tcp_clients,
            #[cfg(unix)]
            Transport::UnixSocket => &self.0.ipc_clients,
        }
    }
    fn serve(self, stream: impl Read + Write) {
        if let Err(e) = self.0.handle_with_transport(stream, self.1) {
            eprintln!("chain-home: UI request failed: {e}");
        }
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.counter().fetch_sub(1, Ordering::Relaxed);
    }
}

fn accept(
    server: &Arc<Server>,
    mut stream: impl Read + Write + Send + 'static,
    transport: Transport,
) -> io::Result<()> {
    let client = Client(server.clone(), transport);
    if client.counter().fetch_add(1, Ordering::Relaxed) >= MAX_CLIENTS {
        return reject(&mut stream, "503 Service Unavailable");
    }
    thread::Builder::new().spawn(move || client.serve(stream))?;
    Ok(())
}

fn open_browser(path: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = Command::new("xdg-open");
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = Command::new("rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler").arg(path);
        cmd
    };
    #[cfg(not(windows))]
    cmd.arg(path);
    let mut child = cmd.spawn()?;
    thread::spawn(move || {
        if let Err(e) = child.wait() {
            eprintln!("chain-home: browser wait failed: {e}");
        }
    });
    Ok(())
}

#[cfg(unix)]
fn bind_unix_socket(
    args: &UiArgs,
    state_dir: &Path,
) -> io::Result<Option<crate::ipc::UnixSocketServer>> {
    if args.no_socket {
        return Ok(None);
    }
    let require_socket = args.socket.is_some() || args.no_tcp;
    let path = args
        .socket
        .clone()
        .unwrap_or_else(|| crate::ipc::default_socket_path(state_dir));
    auth::validate_unix_socket_path(state_dir, &path)?;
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
    let unix_socket = bind_unix_socket(&args, &state_dir_path())?;
    #[cfg(unix)]
    if args.no_tcp && unix_socket.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--no-tcp requires an active Unix socket listener",
        ));
    }
    let server = Arc::new(Server::new(args, dir)?);
    let _bootstrap_file = if !server.args.no_tcp {
        match auth::BootstrapTokenFile::create(&server.state_dir, &server.bootstrap_token) {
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
    let mut _open_redirect = None;
    if let Some(addr) = local_addr {
        let url = format!("http://{addr}");
        println!("Chain Home UI: {url}");
        io::stdout().flush()?;
        if server.args.open {
            match server.open_nonce.issue().and_then(|nonce| {
                let open_url = format!("{url}/#bootstrap={nonce}");
                let file = auth::write_open_redirect_html(&server.state_dir, &open_url)?;
                open_browser(file.path())?;
                Ok(file)
            }) {
                Ok(file) => _open_redirect = Some(file),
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
    let result = listen(
        &server,
        &shutdown,
        listener,
        #[cfg(unix)]
        unix_socket,
    );
    shutdown.store(true, Ordering::Relaxed);
    if let Some(worker) = monitor {
        worker
            .join()
            .map_err(|_| io::Error::other("watchdog thread panicked"))?;
    }
    result
}

fn listen(
    server: &Arc<Server>,
    shutdown: &AtomicBool,
    listener: Option<TcpListener>,
    #[cfg(unix)] unix_socket: Option<crate::ipc::UnixSocketServer>,
) -> io::Result<()> {
    while !shutdown.load(Ordering::Relaxed) {
        let mut did_work = false;
        macro_rules! dispatch {
            ($stream:expr,$transport:expr) => {{
                did_work = true;
                let stream = $stream;
                let setup = || {
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(TIMEOUT))?;
                    stream.set_write_timeout(Some(TIMEOUT))?;
                    accept(server, stream, $transport)
                };
                if let Err(e) = setup() {
                    eprintln!("chain-home: {e}");
                }
            }};
        }
        if let Some(ref tcp) = listener {
            match tcp.accept() {
                Ok((stream, _)) => dispatch!(stream, Transport::Tcp),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        #[cfg(unix)]
        if let Some(ref sock) = unix_socket {
            match sock.accept() {
                Ok(stream) => dispatch!(stream, Transport::UnixSocket),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => eprintln!("chain-home: IPC accept failed: {e}"),
            }
        }
        if !did_work {
            thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn fuzz_parse_and_route(raw: &[u8], use_unix: bool) -> Result<bool, &'static str> {
    let mut cursor = io::Cursor::new(raw);
    let header = read_header(&mut cursor).map_err(|_| "400 Bad Request")?;
    let transport = match use_unix {
        #[cfg(unix)]
        true => Transport::UnixSocket,
        _ => Transport::Tcp,
    };
    route_with_transport(&header, transport).map(|(_, head)| head)
}
