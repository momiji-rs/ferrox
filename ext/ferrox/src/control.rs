use crate::server::{get_cluster_metrics, get_server, ServerState};
use ferrox_core::cluster_metrics::SharedClusterMetrics;
use ferrox_core::metrics::{constant_time_eq, QUEUE_WAIT_BUCKET_LABELS};
use magnus::{prelude::*, Error, RArray, Ruby, Value};
use mio::{Events, Interest, Poll, Token, Waker};
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CONTROL_LISTENER_TOKEN: Token = Token(0);
const CONTROL_WAKER_TOKEN: Token = Token(1);
const MAX_CONTROL_CONNS: usize = 64;
const MAX_CONTROL_REQ_BYTES: usize = 8192;
const CONTROL_CONN_TIMEOUT: Duration = Duration::from_secs(2);

#[inline]
fn conn_token(id: usize) -> Token {
    Token(id + 2)
}

#[inline]
fn token_to_conn_id(token: Token) -> Option<usize> {
    token.0.checked_sub(2)
}

enum ControlListener {
    Tcp(mio::net::TcpListener),
    #[cfg(unix)]
    Unix(mio::net::UnixListener),
}

enum MioControlStream {
    Tcp(mio::net::TcpStream),
    #[cfg(unix)]
    Unix(mio::net::UnixStream),
}

impl Read for MioControlStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            MioControlStream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            MioControlStream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for MioControlStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            MioControlStream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            MioControlStream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            MioControlStream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            MioControlStream::Unix(s) => s.flush(),
        }
    }
}

impl MioControlStream {
    fn register(&mut self, poll: &Poll, token: Token, interest: Interest) -> std::io::Result<()> {
        match self {
            MioControlStream::Tcp(s) => poll.registry().register(s, token, interest),
            #[cfg(unix)]
            MioControlStream::Unix(s) => poll.registry().register(s, token, interest),
        }
    }

    fn reregister(&mut self, poll: &Poll, token: Token, interest: Interest) -> std::io::Result<()> {
        match self {
            MioControlStream::Tcp(s) => poll.registry().reregister(s, token, interest),
            #[cfg(unix)]
            MioControlStream::Unix(s) => poll.registry().reregister(s, token, interest),
        }
    }

    fn deregister(&mut self, poll: &Poll) {
        match self {
            MioControlStream::Tcp(s) => {
                let _ = poll.registry().deregister(s);
            }
            #[cfg(unix)]
            MioControlStream::Unix(s) => {
                let _ = poll.registry().deregister(s);
            }
        }
    }
}

impl ControlListener {
    fn accept_nonblocking(&self) -> std::io::Result<MioControlStream> {
        match self {
            ControlListener::Tcp(l) => l.accept().map(|(s, _)| {
                let _ = s.set_nodelay(true);
                MioControlStream::Tcp(s)
            }),
            #[cfg(unix)]
            ControlListener::Unix(l) => l.accept().map(|(s, _)| MioControlStream::Unix(s)),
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

struct ControlConn {
    stream: MioControlStream,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    writing: bool,
    opened_at: Instant,
}

impl ControlConn {
    fn new(stream: MioControlStream) -> Self {
        Self {
            stream,
            read_buf: Vec::with_capacity(512),
            write_buf: Vec::new(),
            write_pos: 0,
            writing: false,
            opened_at: Instant::now(),
        }
    }
}

pub struct MasterControlState {
    pub started_at: Instant,
    pub mode: String,
    pub port: u16,
    pub processes: AtomicUsize,
    pub max_processes: usize,
    pub workers_per_process: usize,
    pub ready: AtomicBool,
    pub draining: AtomicBool,
    pub respawns: AtomicU64,
    pub phased_restart_requested: AtomicBool,
    pub phased_restarting: AtomicBool,
    pub phased_restarts: AtomicU64,
    pub fork_worker_enabled: AtomicBool,
    pub refork_requested: AtomicBool,
    pub reforks: AtomicU64,
    pub watchdog_kills: AtomicU64,
    pub rss_rotations: AtomicU64,
    pub alive_children: AtomicUsize,
    pub pids: Mutex<Vec<i32>>,
    pub cluster_metrics: Option<Arc<SharedClusterMetrics>>,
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
    scale_target: AtomicUsize,
    hot_restart_requested: AtomicBool,
    stop_requested: AtomicBool,
    halt_requested: AtomicBool,
    waker: Mutex<Option<Waker>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

static CONTROL_REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<ControlState>>>> = OnceLock::new();
static NEXT_CONTROL_ID: AtomicU64 = AtomicU64::new(1);

fn control_registry() -> &'static Mutex<HashMap<u64, Arc<ControlState>>> {
    CONTROL_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "macos")]
pub fn current_rss_bytes() -> u64 {
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            (&raw mut info).cast::<libc::rusage_info_t>(),
        )
    };
    if rc == 0 {
        info.ri_phys_footprint
    } else {
        0
    }
}

#[cfg(target_os = "linux")]
pub fn current_rss_bytes() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(resident_pages) = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 0;
    };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size > 0 {
        resident_pages.saturating_mul(page_size as u64)
    } else {
        resident_pages.saturating_mul(4096)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn current_rss_bytes() -> u64 {
    0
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
        scale_target: AtomicUsize::new(0),
        hot_restart_requested: AtomicBool::new(false),
        stop_requested: AtomicBool::new(false),
        halt_requested: AtomicBool::new(false),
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

#[allow(clippy::too_many_arguments)]
pub fn control_start_master(
    ruby: &Ruby,
    bind: String,
    token: Option<String>,
    mode: String,
    port: u16,
    processes: usize,
    max_processes: usize,
    workers_per_process: usize,
    cluster_metrics_id: Option<u64>,
) -> Result<RArray, Error> {
    let cluster_metrics = cluster_metrics_id.and_then(get_cluster_metrics);
    let master = Arc::new(MasterControlState {
        started_at: Instant::now(),
        mode,
        port,
        processes: AtomicUsize::new(processes),
        max_processes: max_processes.max(processes),
        workers_per_process,
        ready: AtomicBool::new(false),
        draining: AtomicBool::new(false),
        respawns: AtomicU64::new(0),
        phased_restart_requested: AtomicBool::new(false),
        phased_restarting: AtomicBool::new(false),
        phased_restarts: AtomicU64::new(0),
        fork_worker_enabled: AtomicBool::new(false),
        refork_requested: AtomicBool::new(false),
        reforks: AtomicU64::new(0),
        watchdog_kills: AtomicU64::new(0),
        rss_rotations: AtomicU64::new(0),
        alive_children: AtomicUsize::new(0),
        pids: Mutex::new(Vec::new()),
        cluster_metrics,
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

pub fn control_take_phased_restart(control_id: u64) -> bool {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            return master
                .phased_restart_requested
                .swap(false, Ordering::AcqRel);
        }
    }
    false
}

pub fn control_set_phased_restarting(control_id: u64, active: bool) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.phased_restarting.store(active, Ordering::Release);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_record_phased_restart(control_id: u64) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.phased_restarts.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_update_master_processes(control_id: u64, processes: usize) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.processes.store(processes, Ordering::Release);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_record_watchdog_kill(control_id: u64) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.watchdog_kills.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_record_rss_rotation(control_id: u64) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.rss_rotations.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_set_fork_worker(control_id: u64, enabled: bool) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.fork_worker_enabled.store(enabled, Ordering::Release);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_take_refork(control_id: u64) -> bool {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            return master.refork_requested.swap(false, Ordering::AcqRel);
        }
    }
    false
}

pub fn control_record_refork(control_id: u64) -> Value {
    if let Some(state) = control_registry().lock().get(&control_id).cloned() {
        if let ControlTarget::Master(ref master) = state.target {
            master.reforks.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn control_take_scale_target(control_id: u64) -> Option<usize> {
    let state = control_registry().lock().get(&control_id).cloned()?;
    let n = state.scale_target.swap(0, Ordering::AcqRel);
    if n > 0 {
        Some(n)
    } else {
        None
    }
}

pub fn control_take_hot_restart(control_id: u64) -> bool {
    let Some(state) = control_registry().lock().get(&control_id).cloned() else {
        return false;
    };
    state.hot_restart_requested.swap(false, Ordering::AcqRel)
}

pub fn control_take_stop(control_id: u64) -> bool {
    let Some(state) = control_registry().lock().get(&control_id).cloned() else {
        return false;
    };
    state.stop_requested.swap(false, Ordering::AcqRel)
}

pub fn control_take_halt(control_id: u64) -> bool {
    let Some(state) = control_registry().lock().get(&control_id).cloned() else {
        return false;
    };
    state.halt_requested.swap(false, Ordering::AcqRel)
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

fn close_control_conn(
    poll: &Poll,
    conns: &mut [Option<ControlConn>],
    free: &mut Vec<usize>,
    cid: usize,
) {
    if let Some(mut c) = conns[cid].take() {
        c.stream.deregister(poll);
        free.push(cid);
    }
}

fn try_flush_conn(conn: &mut ControlConn) -> std::io::Result<bool> {
    while conn.write_pos < conn.write_buf.len() {
        match conn.stream.write(&conn.write_buf[conn.write_pos..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "control peer closed",
                ));
            }
            Ok(n) => conn.write_pos += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn handle_readable_conn(
    poll: &Poll,
    conns: &mut [Option<ControlConn>],
    free: &mut Vec<usize>,
    cid: usize,
    state: &ControlState,
) {
    let mut tmp = [0u8; 2048];
    let mut ready_head_end = None;
    let mut overflow = false;
    let mut eof_before_head = false;
    let mut io_err = false;

    if let Some(conn) = conns[cid].as_mut() {
        if conn.writing {
            return;
        }
        loop {
            match conn.stream.read(&mut tmp) {
                Ok(0) => {
                    eof_before_head = true;
                    break;
                }
                Ok(n) => {
                    if conn.read_buf.len() + n > MAX_CONTROL_REQ_BYTES {
                        overflow = true;
                        break;
                    }
                    conn.read_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = conn.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        ready_head_end = Some(pos + 4);
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    io_err = true;
                    break;
                }
            }
        }
    }

    if io_err || (eof_before_head && ready_head_end.is_none() && !overflow) {
        close_control_conn(poll, conns, free, cid);
        return;
    }

    let response = if overflow {
        build_http_response(
            431,
            "Request Header Fields Too Large",
            "application/json",
            "{\"error\":\"request headers too large\"}\n",
            false,
        )
    } else if let Some(end) = ready_head_end {
        let buf = &conns[cid].as_ref().unwrap().read_buf[..end];
        build_response_for_request(buf, state)
    } else {
        return;
    };

    let done = if let Some(conn) = conns[cid].as_mut() {
        conn.write_buf = response;
        conn.write_pos = 0;
        conn.writing = true;
        match try_flush_conn(conn) {
            Ok(true) => true,
            Ok(false) => conn
                .stream
                .reregister(poll, conn_token(cid), Interest::WRITABLE)
                .is_err(),
            Err(_) => true,
        }
    } else {
        true
    };

    if done {
        close_control_conn(poll, conns, free, cid);
    }
}

fn handle_writable_conn(
    poll: &Poll,
    conns: &mut [Option<ControlConn>],
    free: &mut Vec<usize>,
    cid: usize,
) {
    let done = if let Some(conn) = conns[cid].as_mut() {
        !conn.writing || !matches!(try_flush_conn(conn), Ok(false))
    } else {
        true
    };
    if done {
        close_control_conn(poll, conns, free, cid);
    }
}

fn run_control_loop(poll: Poll, listener: ControlListener, state: Arc<ControlState>) {
    let mut poll = poll;
    let mut events = Events::with_capacity(64);
    let mut conns: Vec<Option<ControlConn>> = (0..MAX_CONTROL_CONNS).map(|_| None).collect();
    let mut free: Vec<usize> = (0..MAX_CONTROL_CONNS).rev().collect();
    let mut expired = Vec::with_capacity(16);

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
            let tok = ev.token();
            if tok == CONTROL_WAKER_TOKEN {
                if state.shutdown.load(Ordering::Acquire) {
                    return;
                }
            } else if tok == CONTROL_LISTENER_TOKEN {
                loop {
                    match listener.accept_nonblocking() {
                        Ok(mut stream) => {
                            let Some(cid) = free.pop() else {
                                drop(stream);
                                continue;
                            };
                            if stream
                                .register(&poll, conn_token(cid), Interest::READABLE)
                                .is_err()
                            {
                                free.push(cid);
                                drop(stream);
                                continue;
                            }
                            conns[cid] = Some(ControlConn::new(stream));
                            if ev.is_readable() {
                                handle_readable_conn(&poll, &mut conns, &mut free, cid, &state);
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            } else if let Some(cid) = token_to_conn_id(tok) {
                if cid < MAX_CONTROL_CONNS && conns[cid].is_some() {
                    if ev.is_writable() {
                        handle_writable_conn(&poll, &mut conns, &mut free, cid);
                    }
                    if ev.is_readable() && conns[cid].is_some() {
                        handle_readable_conn(&poll, &mut conns, &mut free, cid, &state);
                    }
                    if (ev.is_read_closed() || ev.is_write_closed() || ev.is_error())
                        && conns[cid].is_some()
                    {
                        close_control_conn(&poll, &mut conns, &mut free, cid);
                    }
                }
            }
        }

        expired.clear();
        for (cid, slot) in conns.iter().enumerate() {
            if let Some(c) = slot {
                if c.opened_at.elapsed() >= CONTROL_CONN_TIMEOUT {
                    expired.push(cid);
                }
            }
        }
        for &cid in &expired {
            close_control_conn(&poll, &mut conns, &mut free, cid);
        }
    }
}

fn require_post_authorized(
    method: &str,
    expected_token: Option<&str>,
    bearer_token: Option<&str>,
) -> Option<Vec<u8>> {
    if method != "POST" {
        return Some(build_http_response(
            405,
            "Method Not Allowed",
            "application/json",
            "{\"error\":\"method not allowed\"}\n",
            method == "HEAD",
        ));
    }
    if !authorized(expected_token, bearer_token) {
        return Some(build_http_response(
            401,
            "Unauthorized",
            "application/json",
            "{\"error\":\"unauthorized\"}\n",
            false,
        ));
    }
    None
}

fn is_target_draining(target: &ControlTarget) -> bool {
    match target {
        ControlTarget::Single { server, .. } => {
            server.draining.load(Ordering::Acquire) || server.shutdown.load(Ordering::Acquire)
        }
        ControlTarget::Master(master) => master.draining.load(Ordering::Acquire),
    }
}

fn build_response_for_request(req_bytes: &[u8], state: &ControlState) -> Vec<u8> {
    let head = match std::str::from_utf8(req_bytes) {
        Ok(s) => s,
        Err(_) => {
            return build_http_response(
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid utf-8\"}\n",
                false,
            );
        }
    };

    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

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

    if path == "/stop" {
        if let Some(err) = require_post_authorized(method, state.token.as_deref(), bearer_token) {
            return err;
        }
        if is_target_draining(&state.target) {
            return build_http_response(
                503,
                "Service Unavailable",
                "application/json",
                "{\"error\":\"server is draining\"}\n",
                false,
            );
        }
        state.stop_requested.store(true, Ordering::Release);
        return build_http_response(
            202,
            "Accepted",
            "application/json",
            "{\"status\":\"stopping\"}\n",
            false,
        );
    }

    if path == "/halt" {
        if let Some(err) = require_post_authorized(method, state.token.as_deref(), bearer_token) {
            return err;
        }
        state.halt_requested.store(true, Ordering::Release);
        return build_http_response(
            202,
            "Accepted",
            "application/json",
            "{\"status\":\"halting\"}\n",
            false,
        );
    }

    if path == "/hot-restart" {
        if let Some(err) = require_post_authorized(method, state.token.as_deref(), bearer_token) {
            return err;
        }
        if is_target_draining(&state.target) {
            return build_http_response(
                503,
                "Service Unavailable",
                "application/json",
                "{\"error\":\"server is draining\"}\n",
                false,
            );
        }
        state.hot_restart_requested.store(true, Ordering::Release);
        return build_http_response(
            202,
            "Accepted",
            "application/json",
            "{\"status\":\"hot_restarting\"}\n",
            false,
        );
    }

    if path == "/scale" {
        if let Some(err) = require_post_authorized(method, state.token.as_deref(), bearer_token) {
            return err;
        }
        return handle_scale_request(raw_target, state);
    }

    if path == "/refork" {
        if let Some(err) = require_post_authorized(method, state.token.as_deref(), bearer_token) {
            return err;
        }
        return match &state.target {
            ControlTarget::Single { .. } => build_http_response(
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"refork requires fork_worker mode with processes > 1\"}\n",
                false,
            ),
            ControlTarget::Master(master) => {
                if !master.fork_worker_enabled.load(Ordering::Acquire) {
                    build_http_response(
                        400,
                        "Bad Request",
                        "application/json",
                        "{\"error\":\"refork requires fork_worker mode\"}\n",
                        false,
                    )
                } else if master.draining.load(Ordering::Acquire) {
                    build_http_response(
                        503,
                        "Service Unavailable",
                        "application/json",
                        "{\"error\":\"server is draining\"}\n",
                        false,
                    )
                } else {
                    master.refork_requested.store(true, Ordering::Release);
                    build_http_response(
                        202,
                        "Accepted",
                        "application/json",
                        "{\"status\":\"reforking\"}\n",
                        false,
                    )
                }
            }
        };
    }

    if path == "/phased-restart" {
        if let Some(err) = require_post_authorized(method, state.token.as_deref(), bearer_token) {
            return err;
        }
        return match &state.target {
            ControlTarget::Single { .. } => build_http_response(
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"phased restart requires multiprocess mode (processes > 1)\"}\n",
                false,
            ),
            ControlTarget::Master(master) => {
                if master.draining.load(Ordering::Acquire) {
                    build_http_response(
                        503,
                        "Service Unavailable",
                        "application/json",
                        "{\"error\":\"server is draining\"}\n",
                        false,
                    )
                } else {
                    master
                        .phased_restart_requested
                        .store(true, Ordering::Release);
                    build_http_response(
                        202,
                        "Accepted",
                        "application/json",
                        "{\"status\":\"restarting\"}\n",
                        false,
                    )
                }
            }
        };
    }

    if method != "GET" && method != "HEAD" {
        return build_http_response(
            405,
            "Method Not Allowed",
            "application/json",
            "{\"error\":\"method not allowed\"}\n",
            false,
        );
    }
    let is_head = method == "HEAD";

    match path {
        "/live" => build_http_response(
            200,
            "OK",
            "application/json",
            "{\"status\":\"live\"}\n",
            is_head,
        ),
        "/ready" => {
            let (status_code, reason, body) = match readiness_status(&state.target) {
                Readiness::Ready => (200, "OK", "{\"status\":\"ready\"}\n"),
                Readiness::Draining => (503, "Service Unavailable", "{\"status\":\"draining\"}\n"),
                Readiness::Booting => (503, "Service Unavailable", "{\"status\":\"booting\"}\n"),
            };
            build_http_response(status_code, reason, "application/json", body, is_head)
        }
        "/stats" => {
            if !authorized(state.token.as_deref(), bearer_token) {
                return build_http_response(
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"unauthorized\"}\n",
                    is_head,
                );
            }
            let body = render_stats_json(&state.target);
            build_http_response(200, "OK", "application/json", &body, is_head)
        }
        "/metrics" => {
            if !authorized(state.token.as_deref(), bearer_token) {
                return build_http_response(
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"unauthorized\"}\n",
                    is_head,
                );
            }
            let body = render_prometheus_metrics(&state.target);
            build_http_response(
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
                is_head,
            )
        }
        _ => build_http_response(
            404,
            "Not Found",
            "application/json",
            "{\"error\":\"not found\"}\n",
            is_head,
        ),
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
            } else if server.ready_workers.load(Ordering::Acquire)
                >= server.target_workers.load(Ordering::Acquire)
            {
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
    let rss_bytes = current_rss_bytes();

    let mut out = String::with_capacity(2048);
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
            let max_busy_ms = (server.max_worker_busy_us(now_ns) as f64) / 1_000.0;
            let _ = write!(out, "{{\"state\":\"{}\",\"version\":", state_str);
            json_escape_str(version, &mut out);
            out.push_str(",\"mode\":");
            json_escape_str(mode, &mut out);
            let target_workers = server
                .target_workers
                .load(Ordering::Acquire)
                .min(server.worker_slots.len());
            let _ = write!(
                out,
                ",\"port\":{},\"uptime\":{:.3},\"rss_bytes\":{},\"workers\":{},\"ready_workers\":{},\"requests_total\":{},\"requests_rejected\":{},\"requests_timed_out\":{},\"responses_aborted\":{},\"in_flight_requests\":{},\"queue_depth\":{},\"active_connections\":{},\"respawns\":{},\"max_worker_busy_ms\":{:.3},\"queue_wait_count\":{},\"queue_wait_seconds_sum\":{:.9},\"worker_status\":[",
                port,
                uptime,
                rss_bytes,
                target_workers,
                server.ready_workers.load(Ordering::Relaxed),
                server.stats.requests_total.load(Ordering::Relaxed),
                server.stats.requests_rejected.load(Ordering::Relaxed),
                server.stats.requests_timed_out.load(Ordering::Relaxed),
                server.stats.responses_aborted.load(Ordering::Relaxed),
                server.stats.in_flight_requests.load(Ordering::Relaxed),
                server.dispatcher.queue_len(),
                active_connections,
                server.stats.respawns.load(Ordering::Relaxed),
                max_busy_ms,
                qw.count,
                qw.sum_seconds,
            );
            for (idx, slot) in server.worker_slots[..target_workers].iter().enumerate() {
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
            let snap = master.cluster_metrics.as_ref().map(|cm| cm.snapshot());
            let _ = write!(out, "{{\"state\":\"{}\",\"version\":", state_str);
            json_escape_str(version, &mut out);
            out.push_str(",\"mode\":");
            json_escape_str(&master.mode, &mut out);
            let cur_processes = master.processes.load(Ordering::Acquire);
            let _ = write!(
                out,
                ",\"port\":{},\"uptime\":{:.3},\"rss_bytes\":{},\"processes\":{},\"workers\":{},\"total_workers\":{},\"alive_children\":{},\"respawns\":{},\"phased_restarts\":{},\"phased_restarting\":{},\"reforks\":{},\"watchdog_kills\":{},\"rss_rotations\":{}",
                master.port,
                uptime,
                rss_bytes,
                cur_processes,
                master.workers_per_process,
                cur_processes * master.workers_per_process,
                master.alive_children.load(Ordering::Relaxed),
                master.respawns.load(Ordering::Relaxed),
                master.phased_restarts.load(Ordering::Relaxed),
                master.phased_restarting.load(Ordering::Relaxed),
                master.reforks.load(Ordering::Relaxed),
                master.watchdog_kills.load(Ordering::Relaxed),
                master.rss_rotations.load(Ordering::Relaxed),
            );
            if let Some(ref s) = snap {
                let _ = write!(
                    out,
                    ",\"requests_total\":{},\"requests_rejected\":{},\"requests_timed_out\":{},\"responses_aborted\":{},\"in_flight_requests\":{},\"active_connections\":{},\"queue_depth\":{},\"ready_workers\":{},\"worker_respawns\":{},\"max_worker_busy_ms\":{:.3},\"queue_wait_count\":{},\"queue_wait_seconds_sum\":{:.9}",
                    s.requests_total,
                    s.requests_rejected,
                    s.requests_timed_out,
                    s.responses_aborted,
                    s.in_flight_requests,
                    s.active_connections,
                    s.queue_depth,
                    s.ready_workers,
                    s.worker_respawns,
                    s.max_worker_busy_ms,
                    s.queue_wait.count,
                    s.queue_wait.sum_seconds,
                );
            }
            out.push_str(",\"pids\":[");
            let mut first = true;
            for &pid in pids.iter() {
                if pid <= 0 {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                let _ = write!(out, "{pid}");
            }
            out.push(']');
            if let Some(ref s) = snap {
                out.push_str(",\"children\":[");
                for (i, c) in s.children.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        "{{\"index\":{},\"pid\":{},\"requests_total\":{},\"requests_rejected\":{},\"requests_timed_out\":{},\"responses_aborted\":{},\"in_flight_requests\":{},\"active_connections\":{},\"queue_depth\":{},\"ready_workers\":{},\"worker_respawns\":{},\"max_worker_busy_ms\":{:.3},\"rss_bytes\":{}}}",
                        c.index,
                        c.pid,
                        c.requests_total,
                        c.requests_rejected,
                        c.requests_timed_out,
                        c.responses_aborted,
                        c.in_flight_requests,
                        c.active_connections,
                        c.queue_depth,
                        c.ready_workers,
                        c.worker_respawns,
                        c.max_worker_busy_ms,
                        c.rss_bytes,
                    );
                }
                out.push(']');
            }
            out.push_str("}\n");
        }
    }
    out
}

fn write_prom_metric_header(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn render_prometheus_metrics(target: &ControlTarget) -> String {
    let ready_val = match readiness_status(target) {
        Readiness::Ready => 1,
        Readiness::Booting | Readiness::Draining => 0,
    };
    let rss_bytes = current_rss_bytes();

    let mut out = String::with_capacity(4096);
    write_prom_metric_header(
        &mut out,
        "ferrox_up",
        "Whether the Ferrox control plane is reachable.",
        "gauge",
    );
    let _ = writeln!(out, "ferrox_up 1");
    write_prom_metric_header(
        &mut out,
        "ferrox_ready",
        "Whether workers are ready to accept traffic (1 ready, 0 booting/draining).",
        "gauge",
    );
    let _ = writeln!(out, "ferrox_ready {ready_val}");
    write_prom_metric_header(
        &mut out,
        "ferrox_process_resident_memory_bytes",
        "Resident physical footprint in bytes of the controller process.",
        "gauge",
    );
    let _ = writeln!(out, "ferrox_process_resident_memory_bytes {rss_bytes}");

    match target {
        ControlTarget::Single { server, .. } => {
            let now_ns = server.elapsed_ns();
            let uptime = (now_ns as f64) / 1_000_000_000.0;
            let active_connections: usize = server
                .io_shards
                .iter()
                .map(|s| s.active_conns.load(Ordering::Relaxed))
                .sum();
            write_prom_metric_header(
                &mut out,
                "ferrox_uptime_seconds",
                "Server uptime in seconds.",
                "gauge",
            );
            let _ = writeln!(out, "ferrox_uptime_seconds {uptime:.3}");
            write_prom_metric_header(
                &mut out,
                "ferrox_requests_total",
                "Total HTTP requests dispatched to workers.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_requests_total {}",
                server.stats.requests_total.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_requests_rejected_total",
                "Total requests rejected due to queue or connection limits.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_requests_rejected_total {}",
                server.stats.requests_rejected.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_requests_timed_out_total",
                "Total requests terminated by intake or request timeouts.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_requests_timed_out_total {}",
                server.stats.requests_timed_out.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_responses_aborted_total",
                "Total in-flight or streaming responses aborted before completion.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_responses_aborted_total {}",
                server.stats.responses_aborted.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_in_flight_requests",
                "Current number of requests executing in Ruby workers.",
                "gauge",
            );
            let _ = writeln!(
                out,
                "ferrox_in_flight_requests {}",
                server.stats.in_flight_requests.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_queue_depth",
                "Current queued request count awaiting worker pickup.",
                "gauge",
            );
            let _ = writeln!(out, "ferrox_queue_depth {}", server.dispatcher.queue_len());
            write_prom_metric_header(
                &mut out,
                "ferrox_active_connections",
                "Current open client connections.",
                "gauge",
            );
            let _ = writeln!(out, "ferrox_active_connections {active_connections}");
            write_prom_metric_header(
                &mut out,
                "ferrox_workers",
                "Configured Ruby worker count.",
                "gauge",
            );
            let target_workers = server
                .target_workers
                .load(Ordering::Acquire)
                .min(server.worker_slots.len());
            let _ = writeln!(out, "ferrox_workers {}", target_workers);
            write_prom_metric_header(
                &mut out,
                "ferrox_ready_workers",
                "Currently alive and ready Ruby workers.",
                "gauge",
            );
            let _ = writeln!(
                out,
                "ferrox_ready_workers {}",
                server.ready_workers.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_respawns_total",
                "Total automatic worker respawns.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_respawns_total {}",
                server.stats.respawns.load(Ordering::Relaxed)
            );

            let qw = server.stats.queue_wait.snapshot();
            write_prom_metric_header(
                &mut out,
                "ferrox_request_queue_seconds",
                "Time requests waited in the dispatcher queue before Ruby execution.",
                "histogram",
            );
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

            write_prom_metric_header(
                &mut out,
                "ferrox_worker_requests_total",
                "Total requests completed per worker slot.",
                "counter",
            );
            for (idx, slot) in server.worker_slots[..target_workers].iter().enumerate() {
                let _ = writeln!(
                    out,
                    "ferrox_worker_requests_total{{worker=\"{idx}\"}} {}",
                    slot.served.load(Ordering::Relaxed)
                );
            }
            write_prom_metric_header(
                &mut out,
                "ferrox_worker_in_flight",
                "In-flight requests per worker slot.",
                "gauge",
            );
            for (idx, slot) in server.worker_slots[..target_workers].iter().enumerate() {
                let _ = writeln!(
                    out,
                    "ferrox_worker_in_flight{{worker=\"{idx}\"}} {}",
                    slot.in_flight.load(Ordering::Relaxed)
                );
            }
            write_prom_metric_header(
                &mut out,
                "ferrox_worker_busy_ms",
                "Elapsed busy milliseconds for the active request in each worker slot.",
                "gauge",
            );
            for (idx, slot) in server.worker_slots[..target_workers].iter().enumerate() {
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
            let uptime = master.started_at.elapsed().as_secs_f64();
            write_prom_metric_header(
                &mut out,
                "ferrox_uptime_seconds",
                "Master supervisor uptime in seconds.",
                "gauge",
            );
            let _ = writeln!(out, "ferrox_uptime_seconds {uptime:.3}");
            let cur_processes = master.processes.load(Ordering::Acquire);
            write_prom_metric_header(
                &mut out,
                "ferrox_processes",
                "Configured child worker process count.",
                "gauge",
            );
            let _ = writeln!(out, "ferrox_processes {}", cur_processes);
            write_prom_metric_header(
                &mut out,
                "ferrox_alive_children",
                "Currently running child worker processes.",
                "gauge",
            );
            let _ = writeln!(
                out,
                "ferrox_alive_children {}",
                master.alive_children.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_workers",
                "Total configured Ruby workers across all child processes.",
                "gauge",
            );
            let _ = writeln!(
                out,
                "ferrox_workers {}",
                cur_processes * master.workers_per_process
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_respawns_total",
                "Total automatic child process respawns.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_respawns_total {}",
                master.respawns.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_phased_restarts_total",
                "Total completed zero-downtime phased restarts.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_phased_restarts_total {}",
                master.phased_restarts.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_reforks_total",
                "Total completed zero-downtime worker-0 reforks.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_reforks_total {}",
                master.reforks.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_watchdog_kills_total",
                "Total hung child process kills triggered by worker_timeout watchdog.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_watchdog_kills_total {}",
                master.watchdog_kills.load(Ordering::Relaxed)
            );
            write_prom_metric_header(
                &mut out,
                "ferrox_rss_rotations_total",
                "Total zero-downtime child process rotations triggered by max_worker_rss.",
                "counter",
            );
            let _ = writeln!(
                out,
                "ferrox_rss_rotations_total {}",
                master.rss_rotations.load(Ordering::Relaxed)
            );

            if let Some(ref cm) = master.cluster_metrics {
                let snap = cm.snapshot();
                write_prom_metric_header(
                    &mut out,
                    "ferrox_requests_total",
                    "Cluster-wide HTTP requests dispatched across all child processes.",
                    "counter",
                );
                let _ = writeln!(out, "ferrox_requests_total {}", snap.requests_total);
                write_prom_metric_header(
                    &mut out,
                    "ferrox_requests_rejected_total",
                    "Cluster-wide rejected requests.",
                    "counter",
                );
                let _ = writeln!(
                    out,
                    "ferrox_requests_rejected_total {}",
                    snap.requests_rejected
                );
                write_prom_metric_header(
                    &mut out,
                    "ferrox_requests_timed_out_total",
                    "Cluster-wide timed out requests.",
                    "counter",
                );
                let _ = writeln!(
                    out,
                    "ferrox_requests_timed_out_total {}",
                    snap.requests_timed_out
                );
                write_prom_metric_header(
                    &mut out,
                    "ferrox_responses_aborted_total",
                    "Cluster-wide aborted responses.",
                    "counter",
                );
                let _ = writeln!(
                    out,
                    "ferrox_responses_aborted_total {}",
                    snap.responses_aborted
                );
                write_prom_metric_header(
                    &mut out,
                    "ferrox_in_flight_requests",
                    "Cluster-wide current in-flight requests.",
                    "gauge",
                );
                let _ = writeln!(out, "ferrox_in_flight_requests {}", snap.in_flight_requests);
                write_prom_metric_header(
                    &mut out,
                    "ferrox_queue_depth",
                    "Cluster-wide current dispatcher queue depth.",
                    "gauge",
                );
                let _ = writeln!(out, "ferrox_queue_depth {}", snap.queue_depth);
                write_prom_metric_header(
                    &mut out,
                    "ferrox_active_connections",
                    "Cluster-wide current open connections.",
                    "gauge",
                );
                let _ = writeln!(out, "ferrox_active_connections {}", snap.active_connections);
                write_prom_metric_header(
                    &mut out,
                    "ferrox_ready_workers",
                    "Cluster-wide ready worker count.",
                    "gauge",
                );
                let _ = writeln!(out, "ferrox_ready_workers {}", snap.ready_workers);

                write_prom_metric_header(
                    &mut out,
                    "ferrox_request_queue_seconds",
                    "Cluster-wide time requests waited in queues before Ruby execution.",
                    "histogram",
                );
                for (i, label) in QUEUE_WAIT_BUCKET_LABELS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "ferrox_request_queue_seconds_bucket{{le=\"{label}\"}} {}",
                        snap.queue_wait.buckets[i]
                    );
                }
                let _ = writeln!(
                    out,
                    "ferrox_request_queue_seconds_bucket{{le=\"+Inf\"}} {}",
                    snap.queue_wait.count
                );
                let _ = writeln!(
                    out,
                    "ferrox_request_queue_seconds_sum {:.9}",
                    snap.queue_wait.sum_seconds
                );
                let _ = writeln!(
                    out,
                    "ferrox_request_queue_seconds_count {}",
                    snap.queue_wait.count
                );

                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_requests_total",
                    "HTTP requests handled per child process slot.",
                    "counter",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_requests_total{{child=\"{}\"}} {}",
                        c.index, c.requests_total
                    );
                }
                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_rss_bytes",
                    "Resident set size in bytes per child process slot.",
                    "gauge",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_rss_bytes{{child=\"{}\"}} {}",
                        c.index, c.rss_bytes
                    );
                }
                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_active_connections",
                    "Open client connections per child process slot.",
                    "gauge",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_active_connections{{child=\"{}\"}} {}",
                        c.index, c.active_connections
                    );
                }
                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_in_flight_requests",
                    "In-flight requests per child process slot.",
                    "gauge",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_in_flight_requests{{child=\"{}\"}} {}",
                        c.index, c.in_flight_requests
                    );
                }
                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_queue_depth",
                    "Dispatcher queue depth per child process slot.",
                    "gauge",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_queue_depth{{child=\"{}\"}} {}",
                        c.index, c.queue_depth
                    );
                }
                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_ready_workers",
                    "Ready workers per child process slot.",
                    "gauge",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_ready_workers{{child=\"{}\"}} {}",
                        c.index, c.ready_workers
                    );
                }
                write_prom_metric_header(
                    &mut out,
                    "ferrox_child_max_worker_busy_ms",
                    "Longest active request duration in ms per child process slot.",
                    "gauge",
                );
                for c in &snap.children {
                    let _ = writeln!(
                        out,
                        "ferrox_child_max_worker_busy_ms{{child=\"{}\"}} {:.3}",
                        c.index, c.max_worker_busy_ms
                    );
                }
            }
        }
    }
    out
}

fn parse_query_param<'a>(raw_target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = raw_target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn handle_scale_request(raw_target: &str, state: &ControlState) -> Vec<u8> {
    match &state.target {
        ControlTarget::Single { server, .. } => {
            if server.draining.load(Ordering::Acquire) || server.shutdown.load(Ordering::Acquire) {
                return build_http_response(
                    503,
                    "Service Unavailable",
                    "application/json",
                    "{\"error\":\"server is draining\"}\n",
                    false,
                );
            }
            if parse_query_param(raw_target, "processes").is_some() {
                return build_http_response(
                    400,
                    "Bad Request",
                    "application/json",
                    "{\"error\":\"process scaling requires multiprocess mode (processes > 1)\"}\n",
                    false,
                );
            }
            let Some(val_str) = parse_query_param(raw_target, "workers") else {
                return build_http_response(
                    400,
                    "Bad Request",
                    "application/json",
                    "{\"error\":\"missing workers query parameter\"}\n",
                    false,
                );
            };
            let Ok(n) = val_str.parse::<usize>() else {
                return build_http_response(
                    400,
                    "Bad Request",
                    "application/json",
                    "{\"error\":\"invalid workers parameter\"}\n",
                    false,
                );
            };
            if n == 0 || n > server.max_workers {
                let msg = format!(
                    "{{\"error\":\"workers must be in 1..={}\"}}\n",
                    server.max_workers
                );
                return build_http_response(400, "Bad Request", "application/json", &msg, false);
            }
            state.scale_target.store(n, Ordering::Release);
            let body = format!("{{\"status\":\"scaling\",\"workers\":{n}}}\n");
            build_http_response(202, "Accepted", "application/json", &body, false)
        }
        ControlTarget::Master(master) => {
            if master.draining.load(Ordering::Acquire) {
                return build_http_response(
                    503,
                    "Service Unavailable",
                    "application/json",
                    "{\"error\":\"server is draining\"}\n",
                    false,
                );
            }
            if parse_query_param(raw_target, "workers").is_some() {
                return build_http_response(
                    400,
                    "Bad Request",
                    "application/json",
                    "{\"error\":\"worker scaling is only supported in single-process mode\"}\n",
                    false,
                );
            }
            let Some(val_str) = parse_query_param(raw_target, "processes") else {
                return build_http_response(
                    400,
                    "Bad Request",
                    "application/json",
                    "{\"error\":\"missing processes query parameter\"}\n",
                    false,
                );
            };
            let Ok(n) = val_str.parse::<usize>() else {
                return build_http_response(
                    400,
                    "Bad Request",
                    "application/json",
                    "{\"error\":\"invalid processes parameter\"}\n",
                    false,
                );
            };
            if n == 0 || n > master.max_processes {
                let msg = format!(
                    "{{\"error\":\"processes must be in 1..={}\"}}\n",
                    master.max_processes
                );
                return build_http_response(400, "Bad Request", "application/json", &msg, false);
            }
            state.scale_target.store(n, Ordering::Release);
            let body = format!("{{\"status\":\"scaling\",\"processes\":{n}}}\n");
            build_http_response(202, "Accepted", "application/json", &body, false)
        }
    }
}

fn build_http_response(
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    is_head: bool,
) -> Vec<u8> {
    let mut head = String::with_capacity(256 + if is_head { 0 } else { body.len() });
    let _ = write!(
        head,
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len(),
    );
    if !is_head {
        head.push_str(body);
    }
    head.into_bytes()
}
