use crate::server::{get_server, ServerState};
use ferrox_core::metrics::{constant_time_eq, QUEUE_WAIT_BUCKET_LABELS};
use magnus::{prelude::*, Error, RArray, Ruby, Value};
use mio::{Events, Interest, Poll, Token, Waker};
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CONTROL_LISTENER_TOKEN: Token = Token(0);
const CONTROL_WAKER_TOKEN: Token = Token(1);

enum ControlListener {
    Tcp(mio::net::TcpListener),
    #[cfg(unix)]
    Unix(mio::net::UnixListener),
}

impl ControlListener {
    fn accept_blocking_stream(&self) -> std::io::Result<ControlStream> {
        match self {
            ControlListener::Tcp(l) => l.accept().map(|(s, _)| {
                let std_s: TcpStream = unsafe {
                    use std::os::unix::io::{FromRawFd, IntoRawFd};
                    TcpStream::from_raw_fd(s.into_raw_fd())
                };
                let _ = std_s.set_nonblocking(false);
                ControlStream::Tcp(std_s)
            }),
            #[cfg(unix)]
            ControlListener::Unix(l) => l.accept().map(|(s, _)| {
                let std_s: UnixStream = unsafe {
                    use std::os::unix::io::{FromRawFd, IntoRawFd};
                    UnixStream::from_raw_fd(s.into_raw_fd())
                };
                let _ = std_s.set_nonblocking(false);
                ControlStream::Unix(std_s)
            }),
        }
    }

    fn register(&mut self, poll: &Poll) -> std::io::Result<()> {
        match self {
            ControlListener::Tcp(l) => {
                poll.registry()
                    .register(l, CONTROL_LISTENER_TOKEN, Interest::READABLE)
            }
            #[cfg(unix)]
            ControlListener::Unix(l) => {
                poll.registry()
                    .register(l, CONTROL_LISTENER_TOKEN, Interest::READABLE)
            }
        }
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> RawFd {
        match self {
            ControlListener::Tcp(l) => l.as_raw_fd(),
            ControlListener::Unix(l) => l.as_raw_fd(),
        }
    }
}

enum ControlStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Read for ControlStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ControlStream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            ControlStream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for ControlStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ControlStream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            ControlStream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            ControlStream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            ControlStream::Unix(s) => s.flush(),
        }
    }
}

impl ControlStream {
    fn set_timeouts(&self, dur: Option<Duration>) {
        match self {
            ControlStream::Tcp(s) => {
                let _ = s.set_read_timeout(dur);
                let _ = s.set_write_timeout(dur);
            }
            #[cfg(unix)]
            ControlStream::Unix(s) => {
                let _ = s.set_read_timeout(dur);
                let _ = s.set_write_timeout(dur);
            }
        }
    }
}

pub struct MasterControlState {
    pub started_at: Instant,
    pub mode: String,
    pub port: u16,
    pub processes: usize,
    pub workers_per_process: usize,
    pub ready: AtomicBool,
    pub draining: AtomicBool,
    pub respawns: AtomicU64,
    pub alive_children: AtomicUsize,
    pub pids: Mutex<Vec<i32>>,
}

enum ControlTarget {
    Single {
        server: Arc<ServerState>,
        mode: String,
        port: u16,
    },
    Master(Arc<MasterControlState>),
}

struct ControlState {
    target: ControlTarget,
    token: Option<String>,
    unix_path: Option<String>,
    #[cfg(unix)]
    listener_fd: RawFd,
    shutdown: AtomicBool,
    waker: Mutex<Option<Waker>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

static CONTROL_REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<ControlState>>>> = OnceLock::new();
static NEXT_CONTROL_ID: AtomicU64 = AtomicU64::new(1);

fn control_registry() -> &'static Mutex<HashMap<u64, Arc<ControlState>>> {
    CONTROL_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn bind_control_listener(
    ruby: &Ruby,
    bind: &str,
) -> Result<(ControlListener, u16, Option<String>), Error> {
    let trimmed = bind.trim();
    if let Some(raw_sock) = trimmed.strip_prefix("unix://") {
        #[cfg(unix)]
        {
            if raw_sock.is_empty() {
                return Err(Error::new(
                    ruby.exception_arg_error(),
                    "control_bind unix socket path cannot be empty",
                ));
            }
            if let Ok(meta) = std::fs::symlink_metadata(raw_sock) {
                if meta.file_type().is_socket() {
                    std::fs::remove_file(raw_sock).map_err(|e| {
                        Error::new(
                            ruby.exception_runtime_error(),
                            format!("failed to remove stale control socket {raw_sock}: {e}"),
                        )
                    })?;
                } else {
                    return Err(Error::new(
                        ruby.exception_runtime_error(),
                        format!("control socket path exists and is not a socket: {raw_sock}"),
                    ));
                }
            }
            let std_unix = UnixListener::bind(raw_sock).map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("control unix bind failed ({raw_sock}): {e}"),
                )
            })?;
            std_unix.set_nonblocking(true).map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("control unix set_nonblocking failed: {e}"),
                )
            })?;
            return Ok((
                ControlListener::Unix(mio::net::UnixListener::from_std(std_unix)),
                0u16,
                Some(raw_sock.to_string()),
            ));
        }
        #[cfg(not(unix))]
        {
            let _ = raw_sock;
            return Err(Error::new(
                ruby.exception_not_imp_error(),
                "Unix control sockets are not supported on this platform",
            ));
        }
    }

    let addr_str = trimmed.strip_prefix("tcp://").unwrap_or(trimmed);
    let addr: SocketAddr = addr_str.parse().map_err(|e| {
        Error::new(
            ruby.exception_arg_error(),
            format!("Invalid control_bind address {bind}: {e}"),
        )
    })?;
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("control socket failed: {e}"),
            )
        })?;
    socket.set_reuse_address(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control reuseaddr failed: {e}"),
        )
    })?;
    socket.bind(&addr.into()).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control bind failed: {e}"),
        )
    })?;
    socket.listen(128).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control listen failed: {e}"),
        )
    })?;
    let std_listener: TcpListener = socket.into();
    let bound_port = std_listener
        .local_addr()
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("control local_addr failed: {e}"),
            )
        })?
        .port();
    std_listener.set_nonblocking(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control set_nonblocking failed: {e}"),
        )
    })?;

    Ok((
        ControlListener::Tcp(mio::net::TcpListener::from_std(std_listener)),
        bound_port,
        None,
    ))
}

fn spawn_control_server(
    ruby: &Ruby,
    bind: String,
    token: Option<String>,
    target: ControlTarget,
) -> Result<(u64, u16), Error> {
    let (mut listener, bound_port, unix_path) = bind_control_listener(ruby, &bind)?;
    #[cfg(unix)]
    let listener_fd = listener.as_raw_fd();

    let poll = Poll::new().map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control Poll::new failed: {e}"),
        )
    })?;
    listener.register(&poll).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control register failed: {e}"),
        )
    })?;
    let waker = Waker::new(poll.registry(), CONTROL_WAKER_TOKEN).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("control Waker::new failed: {e}"),
        )
    })?;

    let control_id = NEXT_CONTROL_ID.fetch_add(1, Ordering::Relaxed);
    let state = Arc::new(ControlState {
        target,
        token: token.filter(|t| !t.is_empty()),
        unix_path,
        #[cfg(unix)]
        listener_fd,
        shutdown: AtomicBool::new(false),
        waker: Mutex::new(Some(waker)),
        thread: Mutex::new(None),
    });

    let thread_state = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("ferrox-control".to_string())
        .spawn(move || run_control_loop(poll, listener, thread_state))
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("Failed to spawn control thread: {e}"),
            )
        })?;
    *state.thread.lock() = Some(handle);
    control_registry().lock().insert(control_id, state);
    Ok((control_id, bound_port))
}

pub fn control_start_for_server(
    ruby: &Ruby,
    server_id: u64,
    bind: String,
    token: Option<String>,
    mode: String,
    port: u16,
) -> Result<RArray, Error> {
    let server = get_server(server_id).ok_or_else(|| {
        Error::new(
            ruby.exception_arg_error(),
            format!("Unknown server_id {server_id}"),
        )
    })?;
    let (cid, bound_port) = spawn_control_server(
        ruby,
        bind,
        token,
        ControlTarget::Single { server, mode, port },
    )?;
    Ok(ruby.ary_new_from_values(&[
        ruby.integer_from_u64(cid).as_value(),
        ruby.integer_from_u64(u64::from(bound_port)).as_value(),
    ]))
}

pub fn control_start_master(
    ruby: &Ruby,
    bind: String,
    token: Option<String>,
    mode: String,
    port: u16,
    processes: usize,
    workers_per_process: usize,
) -> Result<RArray, Error> {
    let master = Arc::new(MasterControlState {
        started_at: Instant::now(),
        mode,
        port,
        processes,
        workers_per_process,
        ready: AtomicBool::new(false),
        draining: AtomicBool::new(false),
        respawns: AtomicU64::new(0),
        alive_children: AtomicUsize::new(0),
        pids: Mutex::new(Vec::new()),
    });
    let (cid, bound_port) = spawn_control_server(ruby, bind, token, ControlTarget::Master(master))?;
    Ok(ruby.ary_new_from_values(&[
        ruby.integer_from_u64(cid).as_value(),
        ruby.integer_from_u64(u64::from(bound_port)).as_value(),
    ]))
}

pub fn control_update_master(
    ruby: &Ruby,
    control_id: u64,
    ready: bool,
    draining: bool,
    respawns: u64,
    pids: RArray,
) -> Result<Value, Error> {
    let parsed_pids = Vec::<i32>::try_convert(pids.as_value())?;
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.ready.store(ready, Ordering::Release);
            master.draining.store(draining, Ordering::Release);
            master.respawns.store(respawns, Ordering::Relaxed);
            let alive = parsed_pids.iter().filter(|&&p| p > 0).count();
            master.alive_children.store(alive, Ordering::Relaxed);
            *master.pids.lock() = parsed_pids;
        }
    }
    Ok(ruby.qnil().as_value())
}

pub fn control_set_draining(control_id: u64) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        match &state.target {
            ControlTarget::Single { server, .. } => {
                server.draining.store(true, Ordering::SeqCst);
            }
            ControlTarget::Master(master) => {
                master.draining.store(true, Ordering::SeqCst);
            }
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_stop(control_id: u64) -> Value {
    let state = control_registry().lock().remove(&control_id);
    if let Some(state) = state {
        state.shutdown.store(true, Ordering::SeqCst);
        if let Some(ref waker) = *state.waker.lock() {
            let _ = waker.wake();
        }
        let handle = state.thread.lock().take();
        crate::gvl::without_gvl(|| {
            if let Some(h) = handle {
                let _ = h.join();
            }
        });
        let _ = state.waker.lock().take();
        if let Some(ref sock_path) = state.unix_path {
            let _ = std::fs::remove_file(sock_path);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

/// Detaches inherited control-plane file descriptors in a forked child process.
/// Prevents macOS GC/Drop of the stale inherited `mio::Waker` (`kqueue` fd) from closing
/// an unrelated reused fd in the child, while closing the inherited listening socket.
pub fn control_detach_in_child(control_id: u64) -> Value {
    let state = control_registry().lock().remove(&control_id);
    if let Some(state) = state {
        if let Some(waker) = state.waker.lock().take() {
            std::mem::forget(waker);
        }
        let _ = state.thread.lock().take();
        #[cfg(unix)]
        if state.listener_fd >= 0 {
            unsafe {
                libc::close(state.listener_fd);
            }
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

fn run_control_loop(mut poll: Poll, listener: ControlListener, state: Arc<ControlState>) {
    let mut events = Events::with_capacity(16);
    while !state.shutdown.load(Ordering::Acquire) {
        match poll.poll(&mut events, Some(Duration::from_millis(250))) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }
        for ev in events.iter() {
            if ev.token() == CONTROL_WAKER_TOKEN && state.shutdown.load(Ordering::Acquire) {
                return;
            }
            if ev.token() == CONTROL_LISTENER_TOKEN {
                loop {
                    match listener.accept_blocking_stream() {
                        Ok(mut stream) => {
                            stream.set_timeouts(Some(Duration::from_secs(2)));
                            handle_control_connection(&mut stream, &state);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

fn handle_control_connection(stream: &mut ControlStream, state: &ControlState) {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    let mut header_end = None;

    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }

    let Some(end) = header_end else {
        let _ = write_control_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            "{\"error\":\"bad request\"}\n",
            false,
        );
        return;
    };

    let head = match std::str::from_utf8(&buf[..end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_control_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid utf-8\"}\n",
                false,
            );
            return;
        }
    };

    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    if method != "GET" && method != "HEAD" {
        let _ = write_control_response(
            stream,
            405,
            "Method Not Allowed",
            "application/json",
            "{\"error\":\"method not allowed\"}\n",
            false,
        );
        return;
    }
    let is_head = method == "HEAD";

    let mut bearer_token: Option<&str> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let trimmed = val.trim();
                if let Some(rest) = trimmed.strip_prefix("Bearer ").or_else(|| {
                    trimmed
                        .get(..7)
                        .filter(|p| p.eq_ignore_ascii_case("bearer "))
                        .map(|_| &trimmed[7..])
                }) {
                    bearer_token = Some(rest.trim());
                }
            }
        }
    }

    match path {
        "/live" => {
            let _ = write_control_response(
                stream,
                200,
                "OK",
                "application/json",
                "{\"status\":\"live\"}\n",
                is_head,
            );
        }
        "/ready" => {
            let (status_code, reason, body) = match readiness_status(&state.target) {
                Readiness::Ready => (200, "OK", "{\"status\":\"ready\"}\n"),
                Readiness::Draining => (503, "Service Unavailable", "{\"status\":\"draining\"}\n"),
                Readiness::Booting => (503, "Service Unavailable", "{\"status\":\"booting\"}\n"),
            };
            let _ = write_control_response(
                stream,
                status_code,
                reason,
                "application/json",
                body,
                is_head,
            );
        }
        "/stats" => {
            if !authorized(state.token.as_deref(), bearer_token) {
                let _ = write_control_response(
                    stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"unauthorized\"}\n",
                    is_head,
                );
                return;
            }
            let body = render_stats_json(&state.target);
            let _ = write_control_response(stream, 200, "OK", "application/json", &body, is_head);
        }
        "/metrics" => {
            if !authorized(state.token.as_deref(), bearer_token) {
                let _ = write_control_response(
                    stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"unauthorized\"}\n",
                    is_head,
                );
                return;
            }
            let body = render_prometheus_metrics(&state.target);
            let _ = write_control_response(
                stream,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
                is_head,
            );
        }
        _ => {
            let _ = write_control_response(
                stream,
                404,
                "Not Found",
                "application/json",
                "{\"error\":\"not found\"}\n",
                is_head,
            );
        }
    }
}

fn authorized(expected: Option<&str>, supplied: Option<&str>) -> bool {
    match expected {
        None => true,
        Some(exp) => supplied.is_some_and(|got| constant_time_eq(exp.as_bytes(), got.as_bytes())),
    }
}

enum Readiness {
    Ready,
    Booting,
    Draining,
}

fn readiness_status(target: &ControlTarget) -> Readiness {
    match target {
        ControlTarget::Single { server, .. } => {
            if server.draining.load(Ordering::Acquire) || server.shutdown.load(Ordering::Acquire) {
                Readiness::Draining
            } else if server.ready_workers.load(Ordering::Acquire) >= server.num_workers {
                Readiness::Ready
            } else {
                Readiness::Booting
            }
        }
        ControlTarget::Master(master) => {
            if master.draining.load(Ordering::Acquire) {
                Readiness::Draining
            } else if master.ready.load(Ordering::Acquire)
                && master.alive_children.load(Ordering::Relaxed) > 0
            {
                Readiness::Ready
            } else {
                Readiness::Booting
            }
        }
    }
}

fn json_escape_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn render_stats_json(target: &ControlTarget) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let state_str = match readiness_status(target) {
        Readiness::Ready => "running",
        Readiness::Booting => "booting",
        Readiness::Draining => "draining",
    };

    let mut out = String::with_capacity(1024);
    match target {
        ControlTarget::Single { server, mode, port } => {
            let now_ns = server.elapsed_ns();
            let uptime = (now_ns as f64) / 1_000_000_000.0;
            let active_connections: usize = server
                .io_shards
                .iter()
                .map(|s| s.active_conns.load(Ordering::Relaxed))
                .sum();
            let qw = server.stats.queue_wait.snapshot();
            let _ = write!(out, "{{\"state\":\"{}\",\"version\":", state_str);
            json_escape_str(version, &mut out);
            out.push_str(",\"mode\":");
            json_escape_str(mode, &mut out);
            let _ = write!(
                out,
                ",\"port\":{},\"uptime\":{:.3},\"workers\":{},\"ready_workers\":{},\"requests_total\":{},\"requests_rejected\":{},\"requests_timed_out\":{},\"in_flight_requests\":{},\"queue_depth\":{},\"active_connections\":{},\"respawns\":{},\"queue_wait_count\":{},\"queue_wait_seconds_sum\":{:.9},\"worker_status\":[",
                port,
                uptime,
                server.num_workers,
                server.ready_workers.load(Ordering::Relaxed),
                server.stats.requests_total.load(Ordering::Relaxed),
                server.stats.requests_rejected.load(Ordering::Relaxed),
                server.stats.requests_timed_out.load(Ordering::Relaxed),
                server.stats.in_flight_requests.load(Ordering::Relaxed),
                server.dispatcher.queue_len(),
                active_connections,
                server.stats.respawns.load(Ordering::Relaxed),
                qw.count,
                qw.sum_seconds,
            );
            for (idx, slot) in server.worker_slots.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let in_flight = slot.in_flight.load(Ordering::Relaxed);
                let since = slot.busy_since_ns.load(Ordering::Relaxed);
                let busy_ms = if in_flight == 0 || since == 0 {
                    0.0
                } else {
                    (now_ns.saturating_sub(since) as f64) / 1_000_000.0
                };
                let _ = write!(
                    out,
                    "{{\"id\":{},\"served\":{},\"in_flight\":{},\"busy_ms\":{:.3}}}",
                    idx,
                    slot.served.load(Ordering::Relaxed),
                    in_flight,
                    busy_ms,
                );
            }
            out.push_str("]}\n");
        }
        ControlTarget::Master(master) => {
            let uptime = master.started_at.elapsed().as_secs_f64();
            let pids = master.pids.lock();
            let _ = write!(out, "{{\"state\":\"{}\",\"version\":", state_str);
            json_escape_str(version, &mut out);
            out.push_str(",\"mode\":");
            json_escape_str(&master.mode, &mut out);
            let _ = write!(
                out,
                ",\"port\":{},\"uptime\":{:.3},\"processes\":{},\"workers\":{},\"total_workers\":{},\"alive_children\":{},\"respawns\":{},\"pids\":[",
                master.port,
                uptime,
                master.processes,
                master.workers_per_process,
                master.processes * master.workers_per_process,
                master.alive_children.load(Ordering::Relaxed),
                master.respawns.load(Ordering::Relaxed),
            );
            let mut first = true;
            for &pid in pids.iter() {
                if pid <= 0 {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                let _ = write!(out, "{}", pid);
            }
            out.push_str("]}\n");
        }
    }
    out
}

fn render_prometheus_metrics(target: &ControlTarget) -> String {
    let ready_val = match readiness_status(target) {
        Readiness::Ready => 1,
        Readiness::Booting | Readiness::Draining => 0,
    };

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "# TYPE ferrox_up gauge\nferrox_up 1");
    let _ = writeln!(out, "# TYPE ferrox_ready gauge\nferrox_ready {ready_val}");

    match target {
        ControlTarget::Single { server, .. } => {
            let now_ns = server.elapsed_ns();
            let active_connections: usize = server
                .io_shards
                .iter()
                .map(|s| s.active_conns.load(Ordering::Relaxed))
                .sum();
            let _ = writeln!(
                out,
                "# TYPE ferrox_requests_total counter\nferrox_requests_total {}",
                server.stats.requests_total.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_requests_rejected_total counter\nferrox_requests_rejected_total {}",
                server.stats.requests_rejected.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_requests_timed_out_total counter\nferrox_requests_timed_out_total {}",
                server.stats.requests_timed_out.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_in_flight_requests gauge\nferrox_in_flight_requests {}",
                server.stats.in_flight_requests.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_queue_depth gauge\nferrox_queue_depth {}",
                server.dispatcher.queue_len()
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_active_connections gauge\nferrox_active_connections {active_connections}"
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_workers gauge\nferrox_workers {}",
                server.num_workers
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_ready_workers gauge\nferrox_ready_workers {}",
                server.ready_workers.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_respawns_total counter\nferrox_respawns_total {}",
                server.stats.respawns.load(Ordering::Relaxed)
            );

            let qw = server.stats.queue_wait.snapshot();
            let _ = writeln!(out, "# TYPE ferrox_request_queue_seconds histogram");
            for (i, label) in QUEUE_WAIT_BUCKET_LABELS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "ferrox_request_queue_seconds_bucket{{le=\"{label}\"}} {}",
                    qw.buckets[i]
                );
            }
            let _ = writeln!(
                out,
                "ferrox_request_queue_seconds_bucket{{le=\"+Inf\"}} {}",
                qw.count
            );
            let _ = writeln!(
                out,
                "ferrox_request_queue_seconds_sum {:.9}",
                qw.sum_seconds
            );
            let _ = writeln!(out, "ferrox_request_queue_seconds_count {}", qw.count);

            let _ = writeln!(out, "# TYPE ferrox_worker_requests_total counter");
            for (idx, slot) in server.worker_slots.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "ferrox_worker_requests_total{{worker=\"{idx}\"}} {}",
                    slot.served.load(Ordering::Relaxed)
                );
            }
            let _ = writeln!(out, "# TYPE ferrox_worker_in_flight gauge");
            for (idx, slot) in server.worker_slots.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "ferrox_worker_in_flight{{worker=\"{idx}\"}} {}",
                    slot.in_flight.load(Ordering::Relaxed)
                );
            }
            let _ = writeln!(out, "# TYPE ferrox_worker_busy_ms gauge");
            for (idx, slot) in server.worker_slots.iter().enumerate() {
                let in_flight = slot.in_flight.load(Ordering::Relaxed);
                let since = slot.busy_since_ns.load(Ordering::Relaxed);
                let busy_ms = if in_flight == 0 || since == 0 {
                    0.0
                } else {
                    (now_ns.saturating_sub(since) as f64) / 1_000_000.0
                };
                let _ = writeln!(
                    out,
                    "ferrox_worker_busy_ms{{worker=\"{idx}\"}} {busy_ms:.3}"
                );
            }
        }
        ControlTarget::Master(master) => {
            let _ = writeln!(
                out,
                "# TYPE ferrox_processes gauge\nferrox_processes {}",
                master.processes
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_alive_children gauge\nferrox_alive_children {}",
                master.alive_children.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_workers gauge\nferrox_workers {}",
                master.processes * master.workers_per_process
            );
            let _ = writeln!(
                out,
                "# TYPE ferrox_respawns_total counter\nferrox_respawns_total {}",
                master.respawns.load(Ordering::Relaxed)
            );
        }
    }
    out
}

fn write_control_response(
    stream: &mut ControlStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    is_head: bool,
) -> std::io::Result<()> {
    let mut head = String::with_capacity(256);
    let _ = write!(
        head,
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len(),
    );
    stream.write_all(head.as_bytes())?;
    if !is_head {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}
