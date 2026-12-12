use crate::h3_shard::{bind_h3_udp_socket, run_h3_shard, H3ListenerSpec};
use crate::io_shard::{run_io_shard, IoShardHandle};
use crate::transport::{
    load_h3_tls_config_with_sni, load_tls_config_with_sni, ClientAuthMode, ConnStream, Listener,
    TlsCertPair,
};
use ferrox_core::access_log::AccessLogFormat;
use ferrox_core::async_log::{AsyncLogger, LogTarget, DEFAULT_MAX_QUEUE_BYTES};
use ferrox_core::cluster_metrics::SharedClusterMetrics;
use ferrox_core::cors::{CorsEngine, CorsRuleConfig};
use ferrox_core::dispatch::{BufferPool, Dispatcher};
use ferrox_core::proxy_protocol::ProxyProtocolMode;
use magnus::{prelude::*, Error, RArray, RHash, Ruby, Value};
use mio::{Events, Interest, Poll, Token, Waker};
use parking_lot::{Condvar, Mutex};
use rustls::{ServerConfig, ServerConnection};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::io::{FromRawFd, IntoRawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Instant;

const ACCEPT_WAKER_TOKEN: Token = Token(usize::MAX - 1);
const SHARD_WAKER_TOKEN: Token = Token(usize::MAX);

#[derive(Clone, Copy, Debug, Default)]
pub struct ServerLimits {
    pub max_connections: usize,
    pub tls_handshake_timeout_ms: u64,
    pub header_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub keepalive_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub shutdown_timeout_ms: u64,
    pub queue_depth: usize,
    pub max_body_size: usize,
    pub stream_input: bool,
    pub http3: bool,
}

#[derive(Default)]
pub struct WorkerSlotStats {
    pub gen: AtomicU64,
    pub ready: AtomicBool,
    pub served: AtomicU64,
    pub in_flight: AtomicUsize,
    pub busy_since_ns: AtomicU64,
}

#[derive(Default)]
pub struct ServerStats {
    pub requests_total: AtomicU64,
    pub requests_rejected: AtomicU64,
    pub requests_timed_out: AtomicU64,
    pub responses_aborted: AtomicU64,
    pub in_flight_requests: AtomicUsize,
    pub respawns: AtomicU64,
    pub queue_wait: ferrox_core::metrics::QueueWaitHistogram,
}

pub struct ServerState {
    pub started_at: Instant,
    pub draining: AtomicBool,
    pub immediate_halt: AtomicBool,
    pub shared_slot: Option<(Arc<SharedClusterMetrics>, usize)>,
    pub cors: CorsEngine,
    pub limits: ServerLimits,
    pub stats: ServerStats,
    pub access_log: Option<(AccessLogFormat, Arc<AsyncLogger>)>,
    pub unix_path: Option<String>,
    pub extra_unix_paths: Vec<String>,
    pub bound_ports: Vec<u16>,
    pub h3_ports: Vec<u16>,
    pub shared_listener: bool,
    pub skip_unix_unlink: AtomicBool,
    pub listener_fds: Mutex<Vec<i32>>,
    pub acceptor_stop: AtomicBool,
    pub shards_shutdown: AtomicBool,
    pub shutdown: AtomicBool,
    pub oob_dirty: AtomicBool,
    pub oob_running: AtomicBool,
    pub buffer_pool: BufferPool,
    pub dispatcher: Dispatcher,
    pub io_shards: Vec<Arc<IoShardHandle>>,
    pub worker_slots: Vec<WorkerSlotStats>,
    pub ready_workers: AtomicUsize,
    pub target_workers: AtomicUsize,
    pub max_workers: usize,
    ready_mu: Mutex<()>,
    ready_cv: Condvar,
    acceptor_waker: Mutex<Option<Waker>>,
    acceptor_thread: Mutex<Option<JoinHandle<()>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl ServerState {
    #[inline]
    pub fn elapsed_ns(&self) -> u64 {
        self.started_at.elapsed().as_nanos().max(1) as u64
    }

    pub fn mark_worker_started(&self, worker_id: usize) -> u64 {
        let slot_gen = if let Some(slot) = self.worker_slots.get(worker_id) {
            slot.in_flight.store(0, Ordering::Release);
            slot.busy_since_ns.store(0, Ordering::Release);
            let gen = slot.gen.fetch_add(1, Ordering::AcqRel) + 1;
            if !slot.ready.swap(true, Ordering::AcqRel) {
                let prev = self.ready_workers.fetch_add(1, Ordering::Release);
                if prev + 1 >= self.target_workers.load(Ordering::Acquire) {
                    let _guard = self.ready_mu.lock();
                    self.ready_cv.notify_all();
                }
            }
            gen
        } else {
            self.mark_worker_ready();
            1
        };
        self.sync_shared_slot();
        slot_gen
    }

    pub fn mark_worker_exited(&self, worker_id: usize, slot_gen: u64) {
        if let Some(slot) = self.worker_slots.get(worker_id) {
            if slot.gen.load(Ordering::Acquire) == slot_gen {
                slot.in_flight.store(0, Ordering::Release);
                slot.busy_since_ns.store(0, Ordering::Release);
                if slot.ready.swap(false, Ordering::AcqRel) {
                    let mut cur = self.ready_workers.load(Ordering::Acquire);
                    while cur > 0 {
                        match self.ready_workers.compare_exchange_weak(
                            cur,
                            cur - 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                }
            }
        }
        self.sync_shared_slot();
    }

    #[inline]
    pub fn max_worker_busy_us(&self, now_ns: u64) -> u64 {
        let mut max_us = 0u64;
        let active = self
            .target_workers
            .load(Ordering::Acquire)
            .min(self.worker_slots.len());
        for slot in &self.worker_slots[..active] {
            if slot.in_flight.load(Ordering::Relaxed) > 0 {
                let since = slot.busy_since_ns.load(Ordering::Relaxed);
                if since > 0 {
                    let us = now_ns.saturating_sub(since) / 1_000;
                    if us > max_us {
                        max_us = us;
                    }
                }
            }
        }
        max_us
    }

    #[inline]
    pub fn sync_shared_slot(&self) {
        let Some((ref cm, raw_idx)) = self.shared_slot else {
            return;
        };
        let Some(slot) = cm.raw_slot(raw_idx) else {
            return;
        };
        slot.pid.store(std::process::id() as i32, Ordering::Relaxed);
        slot.requests_total.store(
            self.stats.requests_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        slot.requests_rejected.store(
            self.stats.requests_rejected.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        slot.requests_timed_out.store(
            self.stats.requests_timed_out.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        slot.responses_aborted.store(
            self.stats.responses_aborted.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        slot.in_flight_requests.store(
            self.stats.in_flight_requests.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        let active_conns: usize = self
            .io_shards
            .iter()
            .map(|s| s.active_conns.load(Ordering::Relaxed))
            .sum();
        slot.active_connections
            .store(active_conns, Ordering::Relaxed);
        slot.queue_depth
            .store(self.dispatcher.queue_len(), Ordering::Relaxed);
        slot.ready_workers.store(
            self.ready_workers.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        slot.worker_respawns.store(
            self.stats.respawns.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        let now_ns = self.elapsed_ns();
        slot.max_worker_busy_us
            .store(self.max_worker_busy_us(now_ns), Ordering::Relaxed);
        let raw_buckets = self.stats.queue_wait.raw_buckets();
        for (i, val) in raw_buckets.into_iter().enumerate() {
            slot.queue_wait_buckets[i].store(val, Ordering::Relaxed);
        }
        slot.queue_wait_count
            .store(self.stats.queue_wait.count(), Ordering::Relaxed);
        slot.queue_wait_sum_ns
            .store(self.stats.queue_wait.sum_ns(), Ordering::Relaxed);
    }

    pub fn mark_worker_ready(&self) {
        let prev = self.ready_workers.fetch_add(1, Ordering::Release);
        if prev + 1 >= self.target_workers.load(Ordering::Acquire) {
            let _guard = self.ready_mu.lock();
            self.ready_cv.notify_all();
        }
    }
}

pub fn record_respawn(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.stats.respawns.fetch_add(1, Ordering::Relaxed);
        state.sync_shared_slot();
        if let Some((ref cm, raw_idx)) = state.shared_slot {
            if let Some(slot) = cm.raw_slot(raw_idx) {
                slot.rss_bytes
                    .store(crate::control::current_rss_bytes(), Ordering::Relaxed);
            }
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn mark_draining(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.draining.store(true, Ordering::SeqCst);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn server_set_immediate_halt(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.immediate_halt.store(true, Ordering::Release);
        if state.shards_shutdown.load(Ordering::Acquire) {
            for shard in &state.io_shards {
                shard.wake();
            }
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn server_heartbeat(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.sync_shared_slot();
        if let Some((ref cm, raw_idx)) = state.shared_slot {
            if let Some(slot) = cm.raw_slot(raw_idx) {
                slot.rss_bytes
                    .store(crate::control::current_rss_bytes(), Ordering::Relaxed);
                slot.heartbeat_seq.fetch_add(1, Ordering::Release);
            }
        }
    }
    Ruby::get().unwrap().qnil().as_value()
}

static CLUSTER_METRICS_REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<SharedClusterMetrics>>>> =
    OnceLock::new();
static NEXT_CLUSTER_METRICS_ID: AtomicU64 = AtomicU64::new(1);

fn cluster_registry() -> &'static Mutex<HashMap<u64, Arc<SharedClusterMetrics>>> {
    CLUSTER_METRICS_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn get_cluster_metrics(id: u64) -> Option<Arc<SharedClusterMetrics>> {
    cluster_registry().lock().get(&id).cloned()
}

pub fn cluster_metrics_create(ruby: &Ruby, num_children: usize) -> Result<u64, Error> {
    if num_children == 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            "num_children must be >= 1",
        ));
    }
    let cm = SharedClusterMetrics::new(num_children).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("cluster metrics mmap failed: {e}"),
        )
    })?;
    let id = NEXT_CLUSTER_METRICS_ID.fetch_add(1, Ordering::Relaxed);
    cluster_registry().lock().insert(id, Arc::new(cm));
    Ok(id)
}

pub fn cluster_metrics_create_with_capacity(
    ruby: &Ruby,
    initial_children: usize,
    max_children: usize,
) -> Result<u64, Error> {
    if initial_children == 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            "initial_children must be >= 1",
        ));
    }
    if max_children < initial_children {
        return Err(Error::new(
            ruby.exception_arg_error(),
            "max_children must be >= initial_children",
        ));
    }
    let cm = SharedClusterMetrics::with_capacity(initial_children, max_children).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("cluster metrics mmap failed: {e}"),
        )
    })?;
    let id = NEXT_CLUSTER_METRICS_ID.fetch_add(1, Ordering::Relaxed);
    cluster_registry().lock().insert(id, Arc::new(cm));
    Ok(id)
}

pub fn cluster_metrics_set_active(ruby: &Ruby, id: u64, n: usize) -> Result<Value, Error> {
    if let Some(cm) = get_cluster_metrics(id) {
        if n == 0 || n > cm.max_children() {
            return Err(Error::new(
                ruby.exception_arg_error(),
                format!("active_children must be in 1..={}", cm.max_children()),
            ));
        }
        cm.set_active_children(n);
    }
    Ok(ruby.qnil().as_value())
}

pub fn cluster_metrics_bank_slot(id: u64, idx: usize) -> Value {
    if let Some(cm) = get_cluster_metrics(id) {
        cm.bank_and_reset_slot(idx);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn cluster_metrics_shadow_slot(id: u64, idx: usize) -> Option<usize> {
    get_cluster_metrics(id).and_then(|cm| cm.shadow_raw_slot(idx))
}

pub fn cluster_metrics_promote_shadow(id: u64, idx: usize) -> Option<usize> {
    get_cluster_metrics(id).and_then(|cm| cm.promote_shadow_slot(idx))
}

pub fn cluster_metrics_bank_raw_slot(id: u64, raw_idx: usize) -> Value {
    if let Some(cm) = get_cluster_metrics(id) {
        cm.bank_and_reset_raw_slot(raw_idx);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn cluster_metrics_destroy(id: u64) -> Value {
    cluster_registry().lock().remove(&id);
    Ruby::get().unwrap().qnil().as_value()
}

pub fn cluster_metrics_snapshot(ruby: &Ruby, id: u64) -> Result<RHash, Error> {
    let h = ruby.hash_new();
    let Some(cm) = get_cluster_metrics(id) else {
        return Ok(h);
    };
    let snap = cm.snapshot();
    h.aset(ruby.to_symbol("requests_total"), snap.requests_total)?;
    h.aset(ruby.to_symbol("requests_rejected"), snap.requests_rejected)?;
    h.aset(
        ruby.to_symbol("requests_timed_out"),
        snap.requests_timed_out,
    )?;
    h.aset(ruby.to_symbol("responses_aborted"), snap.responses_aborted)?;
    h.aset(
        ruby.to_symbol("in_flight_requests"),
        snap.in_flight_requests,
    )?;
    h.aset(
        ruby.to_symbol("active_connections"),
        snap.active_connections,
    )?;
    h.aset(ruby.to_symbol("queue_depth"), snap.queue_depth)?;
    h.aset(ruby.to_symbol("ready_workers"), snap.ready_workers)?;
    h.aset(ruby.to_symbol("worker_respawns"), snap.worker_respawns)?;
    h.aset(
        ruby.to_symbol("max_worker_busy_ms"),
        snap.max_worker_busy_ms,
    )?;
    h.aset(ruby.to_symbol("queue_wait_count"), snap.queue_wait.count)?;
    h.aset(
        ruby.to_symbol("queue_wait_seconds_sum"),
        snap.queue_wait.sum_seconds,
    )?;

    let children = ruby.ary_new_capa(snap.children.len());
    for c in snap.children {
        let ch = ruby.hash_new();
        ch.aset(ruby.to_symbol("index"), c.index)?;
        ch.aset(ruby.to_symbol("pid"), c.pid)?;
        ch.aset(ruby.to_symbol("requests_total"), c.requests_total)?;
        ch.aset(ruby.to_symbol("requests_rejected"), c.requests_rejected)?;
        ch.aset(ruby.to_symbol("requests_timed_out"), c.requests_timed_out)?;
        ch.aset(ruby.to_symbol("responses_aborted"), c.responses_aborted)?;
        ch.aset(ruby.to_symbol("in_flight_requests"), c.in_flight_requests)?;
        ch.aset(ruby.to_symbol("active_connections"), c.active_connections)?;
        ch.aset(ruby.to_symbol("queue_depth"), c.queue_depth)?;
        ch.aset(ruby.to_symbol("ready_workers"), c.ready_workers)?;
        ch.aset(ruby.to_symbol("worker_respawns"), c.worker_respawns)?;
        ch.aset(ruby.to_symbol("max_worker_busy_ms"), c.max_worker_busy_ms)?;
        ch.aset(ruby.to_symbol("rss_bytes"), c.rss_bytes)?;
        ch.aset(ruby.to_symbol("heartbeat_seq"), c.heartbeat_seq)?;
        children.push(ch)?;
    }
    h.aset(ruby.to_symbol("children"), children)?;
    Ok(h)
}

static REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<ServerState>>>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<ServerState>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn get_server(server_id: u64) -> Option<Arc<ServerState>> {
    registry().lock().get(&server_id).cloned()
}

fn parse_cors_rules(ruby: &Ruby, arr: RArray) -> Result<Vec<CorsRuleConfig>, Error> {
    let mut configs = Vec::with_capacity(arr.len());
    for item in arr.into_iter() {
        let h = RHash::from_value(item)
            .ok_or_else(|| Error::new(ruby.exception_type_error(), "CORS rule must be a Hash"))?;

        let origins: Vec<String> = h
            .get(ruby.str_new("origins"))
            .map(Vec::<String>::try_convert)
            .transpose()?
            .unwrap_or_default();
        let paths: Vec<String> = h
            .get(ruby.str_new("paths"))
            .map(Vec::<String>::try_convert)
            .transpose()?
            .unwrap_or_else(|| vec!["/*".to_string()]);
        let methods: Option<Vec<String>> = h
            .get(ruby.str_new("methods"))
            .filter(|&v| !v.is_nil())
            .map(Vec::<String>::try_convert)
            .transpose()?;
        let headers_any: bool = h
            .get(ruby.str_new("headers_any"))
            .map(bool::try_convert)
            .transpose()?
            .unwrap_or(true);
        let headers_list: Vec<String> = h
            .get(ruby.str_new("headers_list"))
            .map(Vec::<String>::try_convert)
            .transpose()?
            .unwrap_or_default();
        let expose: Vec<String> = h
            .get(ruby.str_new("expose"))
            .map(Vec::<String>::try_convert)
            .transpose()?
            .unwrap_or_default();
        let max_age: Option<i64> = h
            .get(ruby.str_new("max_age"))
            .filter(|&v| !v.is_nil())
            .map(i64::try_convert)
            .transpose()?;
        let credentials: bool = h
            .get(ruby.str_new("credentials"))
            .map(bool::try_convert)
            .transpose()?
            .unwrap_or(false);
        let allow_private_network: bool = h
            .get(ruby.str_new("allow_private_network"))
            .map(bool::try_convert)
            .transpose()?
            .unwrap_or(false);
        let vary: Vec<String> = h
            .get(ruby.str_new("vary"))
            .map(Vec::<String>::try_convert)
            .transpose()?
            .unwrap_or_default();
        let preflight_status: u16 = h
            .get(ruby.str_new("preflight_status"))
            .filter(|&v| !v.is_nil())
            .map(u16::try_convert)
            .transpose()?
            .unwrap_or(204);

        configs.push(CorsRuleConfig {
            origins,
            paths,
            methods,
            headers_any,
            headers_list,
            expose,
            max_age,
            credentials,
            allow_private_network,
            vary,
            preflight_status,
        });
    }
    Ok(configs)
}

fn hash_opt(ruby: &Ruby, h: RHash, name: &str) -> Option<Value> {
    h.get(ruby.to_symbol(name))
        .or_else(|| h.get(ruby.str_new(name)))
        .filter(|v| !v.is_nil())
}

fn parse_timeout_ms(ruby: &Ruby, h: RHash, name: &str) -> Result<u64, Error> {
    let Some(val) = hash_opt(ruby, h, name) else {
        return Ok(0);
    };
    let secs = f64::try_convert(val)?;
    if secs <= 0.0 || !secs.is_finite() {
        return Ok(0);
    }
    Ok((secs * 1000.0).ceil().clamp(1.0, u64::MAX as f64) as u64)
}

fn parse_usize_opt(ruby: &Ruby, h: RHash, name: &str) -> Result<usize, Error> {
    let Some(val) = hash_opt(ruby, h, name) else {
        return Ok(0);
    };
    let n = i64::try_convert(val)?;
    if n < 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            format!("{name} must be >= 0"),
        ));
    }
    Ok(n as usize)
}

fn parse_string_opt(ruby: &Ruby, h: RHash, name: &str) -> Result<Option<String>, Error> {
    let Some(val) = hash_opt(ruby, h, name) else {
        return Ok(None);
    };
    let s = String::try_convert(val)?;
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(s))
}

fn parse_i32_opt(ruby: &Ruby, h: RHash, name: &str) -> Result<Option<i32>, Error> {
    let Some(val) = hash_opt(ruby, h, name) else {
        return Ok(None);
    };
    let n = i32::try_convert(val)?;
    if n < 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            format!("{name} must be >= 0"),
        ));
    }
    Ok(Some(n))
}

fn parse_u64_opt(ruby: &Ruby, h: RHash, name: &str) -> Result<Option<u64>, Error> {
    let Some(val) = hash_opt(ruby, h, name) else {
        return Ok(None);
    };
    let n = i64::try_convert(val)?;
    if n < 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            format!("{name} must be >= 0"),
        ));
    }
    Ok(Some(n as u64))
}

fn parse_bool_opt(_ruby: &Ruby, h: RHash, name: &str) -> Result<bool, Error> {
    let Some(val) = hash_opt(_ruby, h, name) else {
        return Ok(false);
    };
    bool::try_convert(val)
}

#[cfg(unix)]
fn fd_is_unix(fd: i32) -> bool {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            fd,
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    rc == 0 && i32::from(storage.ss_family) == libc::AF_UNIX
}

fn bind_one_listener(
    ruby: &Ruby,
    host: &str,
    port: u16,
    unix_path: Option<&str>,
    listener_fd: Option<i32>,
) -> Result<(Listener, u16), Error> {
    if let Some(fd) = listener_fd {
        #[cfg(unix)]
        {
            let dup_fd = unsafe { libc::dup(fd) };
            if dup_fd < 0 {
                return Err(Error::new(
                    ruby.exception_runtime_error(),
                    format!(
                        "dup(listener_fd={fd}) failed: {}",
                        std::io::Error::last_os_error()
                    ),
                ));
            }
            if unix_path.is_some() || fd_is_unix(fd) {
                let std_unix = unsafe { std::os::unix::net::UnixListener::from_raw_fd(dup_fd) };
                std_unix.set_nonblocking(true).map_err(|e| {
                    Error::new(
                        ruby.exception_runtime_error(),
                        format!("unix set_nonblocking failed: {e}"),
                    )
                })?;
                return Ok((
                    Listener::Unix(mio::net::UnixListener::from_std(std_unix)),
                    0u16,
                ));
            }
            let std_listener = unsafe { TcpListener::from_raw_fd(dup_fd) };
            let bound_port = std_listener
                .local_addr()
                .map_err(|e| {
                    Error::new(
                        ruby.exception_runtime_error(),
                        format!("local_addr failed: {e}"),
                    )
                })?
                .port();
            std_listener.set_nonblocking(true).map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("set_nonblocking failed: {e}"),
                )
            })?;
            return Ok((
                Listener::Tcp(mio::net::TcpListener::from_std(std_listener)),
                bound_port,
            ));
        }
        #[cfg(not(unix))]
        {
            let _ = fd;
            return Err(Error::new(
                ruby.exception_not_imp_error(),
                "listener_fd is not supported on this platform",
            ));
        }
    }

    if let Some(sock_path) = unix_path {
        #[cfg(unix)]
        {
            if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
                if meta.file_type().is_socket() {
                    std::fs::remove_file(sock_path).map_err(|e| {
                        Error::new(
                            ruby.exception_runtime_error(),
                            format!("failed to remove stale unix socket {sock_path}: {e}"),
                        )
                    })?;
                } else {
                    return Err(Error::new(
                        ruby.exception_runtime_error(),
                        format!("unix socket path exists and is not a socket: {sock_path}"),
                    ));
                }
            }
            let std_unix = std::os::unix::net::UnixListener::bind(sock_path).map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("unix bind failed ({sock_path}): {e}"),
                )
            })?;
            std_unix.set_nonblocking(true).map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("unix set_nonblocking failed: {e}"),
                )
            })?;
            let mio_unix = mio::net::UnixListener::from_std(std_unix);
            return Ok((Listener::Unix(mio_unix), 0u16));
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err(Error::new(
                ruby.exception_not_imp_error(),
                "Unix domain sockets are not supported on this platform",
            ));
        }
    }

    let addr: SocketAddr = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
    {
        SocketAddr::new(ip, port)
    } else {
        format!("{host}:{port}").parse().map_err(|e| {
            Error::new(
                ruby.exception_arg_error(),
                format!("Invalid bind address {host}:{port}: {e}"),
            )
        })?
    };

    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("socket failed: {e}"),
            )
        })?;
    socket.set_reuse_address(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("reuseaddr failed: {e}"),
        )
    })?;
    socket
        .bind(&addr.into())
        .map_err(|e| Error::new(ruby.exception_runtime_error(), format!("bind failed: {e}")))?;
    socket.listen(1024).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("listen failed: {e}"),
        )
    })?;

    let std_listener: TcpListener = socket.into();
    let local_addr = std_listener.local_addr().map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("local_addr failed: {e}"),
        )
    })?;
    let bound_port = local_addr.port();

    std_listener.set_nonblocking(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("set_nonblocking failed: {e}"),
        )
    })?;
    Ok((
        Listener::Tcp(mio::net::TcpListener::from_std(std_listener)),
        bound_port,
    ))
}

#[cfg(unix)]
pub fn bind_listener(
    ruby: &Ruby,
    host: String,
    port: u16,
    unix_path: Option<String>,
) -> Result<RArray, Error> {
    let clean_unix = unix_path.filter(|s| !s.is_empty());
    if let Some(ref sock_path) = clean_unix {
        if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
            if meta.file_type().is_socket() {
                std::fs::remove_file(sock_path).map_err(|e| {
                    Error::new(
                        ruby.exception_runtime_error(),
                        format!("failed to remove stale unix socket {sock_path}: {e}"),
                    )
                })?;
            } else {
                return Err(Error::new(
                    ruby.exception_runtime_error(),
                    format!("unix socket path exists and is not a socket: {sock_path}"),
                ));
            }
        }
        let std_unix = std::os::unix::net::UnixListener::bind(sock_path).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("unix bind failed ({sock_path}): {e}"),
            )
        })?;
        std_unix.set_nonblocking(true).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("unix set_nonblocking failed: {e}"),
            )
        })?;
        let raw_fd = std_unix.into_raw_fd();
        return Ok(ruby.ary_new_from_values(&[
            ruby.integer_from_i64(i64::from(raw_fd)).as_value(),
            ruby.integer_from_u64(0).as_value(),
        ]));
    }

    let addr: SocketAddr = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
    {
        SocketAddr::new(ip, port)
    } else {
        format!("{host}:{port}").parse().map_err(|e| {
            Error::new(
                ruby.exception_arg_error(),
                format!("Invalid bind address {host}:{port}: {e}"),
            )
        })?
    };
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("socket failed: {e}"),
            )
        })?;
    socket.set_reuse_address(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("reuseaddr failed: {e}"),
        )
    })?;
    socket
        .bind(&addr.into())
        .map_err(|e| Error::new(ruby.exception_runtime_error(), format!("bind failed: {e}")))?;
    socket.listen(1024).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("listen failed: {e}"),
        )
    })?;

    let std_listener: TcpListener = socket.into();
    let local_addr = std_listener.local_addr().map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("local_addr failed: {e}"),
        )
    })?;
    let bound_port = local_addr.port();
    std_listener.set_nonblocking(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("set_nonblocking failed: {e}"),
        )
    })?;
    let raw_fd = std_listener.into_raw_fd();

    Ok(ruby.ary_new_from_values(&[
        ruby.integer_from_i64(i64::from(raw_fd)).as_value(),
        ruby.integer_from_u64(u64::from(bound_port)).as_value(),
    ]))
}

#[cfg(not(unix))]
pub fn bind_listener(
    ruby: &Ruby,
    _host: String,
    _port: u16,
    _unix_path: Option<String>,
) -> Result<RArray, Error> {
    Err(Error::new(
        ruby.exception_not_imp_error(),
        "Shared listener binding requires Unix",
    ))
}

pub fn close_fd(fd: i32) -> Value {
    #[cfg(unix)]
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
    #[cfg(not(unix))]
    let _ = fd;
    Ruby::get().unwrap().qnil().as_value()
}

pub fn dup_fd(ruby: &Ruby, fd: i32) -> Result<i32, Error> {
    if fd < 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            format!("invalid fd {fd}"),
        ));
    }
    #[cfg(unix)]
    {
        let new_fd = unsafe { libc::dup(fd) };
        if new_fd < 0 {
            return Err(Error::new(
                ruby.exception_runtime_error(),
                format!("dup({fd}) failed: {}", std::io::Error::last_os_error()),
            ));
        }
        Ok(new_fd)
    }
    #[cfg(not(unix))]
    {
        Err(Error::new(
            ruby.exception_not_imp_error(),
            "dup_fd is not supported on this platform",
        ))
    }
}

pub fn set_fd_cloexec(fd: i32, cloexec: bool) -> bool {
    if fd < 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return false;
        }
        let next = if cloexec {
            flags | libc::FD_CLOEXEC
        } else {
            flags & !libc::FD_CLOEXEC
        };
        unsafe { libc::fcntl(fd, libc::F_SETFD, next) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = cloexec;
        false
    }
}

#[cfg(unix)]
pub fn inspect_listener_fd(ruby: &Ruby, fd: i32) -> Result<RHash, Error> {
    if fd < 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            format!("invalid listener fd {fd}"),
        ));
    }
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            fd,
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        let exc = match err.raw_os_error() {
            Some(libc::EBADF) | Some(libc::ENOTSOCK) => ruby.exception_arg_error(),
            _ => ruby.exception_runtime_error(),
        };
        return Err(Error::new(exc, format!("getsockname({fd}) failed: {err}")));
    }

    let h = ruby.hash_new();
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            let sin = unsafe { *(&raw const storage).cast::<libc::sockaddr_in>() };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            h.aset(ruby.to_symbol("kind"), ruby.to_symbol("tcp"))?;
            h.aset(ruby.to_symbol("host"), ip.to_string())?;
            h.aset(ruby.to_symbol("port"), u64::from(port))?;
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { *(&raw const storage).cast::<libc::sockaddr_in6>() };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            h.aset(ruby.to_symbol("kind"), ruby.to_symbol("tcp"))?;
            h.aset(ruby.to_symbol("host"), ip.to_string())?;
            h.aset(ruby.to_symbol("port"), u64::from(port))?;
        }
        libc::AF_UNIX => {
            let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let copy_len = (len as usize).min(std::mem::size_of::<libc::sockaddr_un>());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&raw const storage).cast::<u8>(),
                    (&raw mut sun).cast::<u8>(),
                    copy_len,
                );
            }
            let path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
            let max_bytes = copy_len.saturating_sub(path_offset).min(sun.sun_path.len());
            let raw_slice = unsafe {
                std::slice::from_raw_parts(sun.sun_path.as_ptr().cast::<u8>(), max_bytes)
            };
            let end = raw_slice
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_slice.len());
            let unix_path = String::from_utf8_lossy(&raw_slice[..end]).into_owned();
            h.aset(ruby.to_symbol("kind"), ruby.to_symbol("unix"))?;
            h.aset(ruby.to_symbol("unix"), unix_path)?;
            h.aset(ruby.to_symbol("port"), 0u64)?;
        }
        other => {
            return Err(Error::new(
                ruby.exception_arg_error(),
                format!("unsupported socket family {other} for fd {fd}"),
            ));
        }
    }
    Ok(h)
}

#[cfg(not(unix))]
pub fn inspect_listener_fd(ruby: &Ruby, _fd: i32) -> Result<RHash, Error> {
    Err(Error::new(
        ruby.exception_not_imp_error(),
        "inspect_listener_fd requires Unix",
    ))
}

fn parse_server_limits(ruby: &Ruby, options: Value) -> Result<ServerLimits, Error> {
    if options.is_nil() {
        return Ok(ServerLimits {
            tls_handshake_timeout_ms: 5_000,
            shutdown_timeout_ms: 30_000,
            ..ServerLimits::default()
        });
    }
    let h = RHash::from_value(options)
        .ok_or_else(|| Error::new(ruby.exception_type_error(), "options must be a Hash"))?;
    let tls_handshake_timeout_ms = if hash_opt(ruby, h, "tls_handshake_timeout").is_some() {
        parse_timeout_ms(ruby, h, "tls_handshake_timeout")?
    } else {
        5_000
    };
    let request_timeout_ms = parse_timeout_ms(ruby, h, "request_timeout")?;
    let shutdown_timeout_ms = if hash_opt(ruby, h, "shutdown_timeout").is_some() {
        parse_timeout_ms(ruby, h, "shutdown_timeout")?
    } else if request_timeout_ms > 0 {
        request_timeout_ms
    } else {
        30_000
    };
    Ok(ServerLimits {
        max_connections: parse_usize_opt(ruby, h, "max_connections")?,
        tls_handshake_timeout_ms,
        header_timeout_ms: parse_timeout_ms(ruby, h, "header_timeout")?,
        body_timeout_ms: parse_timeout_ms(ruby, h, "body_timeout")?,
        keepalive_timeout_ms: parse_timeout_ms(ruby, h, "keepalive_timeout")?,
        request_timeout_ms,
        shutdown_timeout_ms,
        queue_depth: parse_usize_opt(ruby, h, "queue_depth")?,
        max_body_size: parse_usize_opt(ruby, h, "max_body_size")?,
        stream_input: hash_opt(ruby, h, "stream_input")
            .and_then(|v| (!v.is_nil()).then(|| bool::try_convert(v)).transpose().ok())
            .flatten()
            .unwrap_or(false),
        http3: hash_opt(ruby, h, "http3")
            .and_then(|v| (!v.is_nil()).then(|| bool::try_convert(v)).transpose().ok())
            .flatten()
            .unwrap_or(false),
    })
}

fn parse_proxy_protocol_opt(ruby: &Ruby, h: RHash, key: &str) -> Result<ProxyProtocolMode, Error> {
    let Some(raw) = hash_opt(ruby, h, key) else {
        return Ok(ProxyProtocolMode::Off);
    };
    if raw.is_nil() {
        return Ok(ProxyProtocolMode::Off);
    }
    if let Ok(s) = String::try_convert(raw) {
        return match s.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" | "false" => Ok(ProxyProtocolMode::Off),
            "v1" => Ok(ProxyProtocolMode::V1),
            "v2" => Ok(ProxyProtocolMode::V2),
            "auto" | "true" => Ok(ProxyProtocolMode::Auto),
            _ => Err(Error::new(
                ruby.exception_arg_error(),
                format!("invalid {key}: {s} (expected false/off, v1, v2, or auto)"),
            )),
        };
    }
    if bool::try_convert(raw)? {
        Ok(ProxyProtocolMode::Auto)
    } else {
        Ok(ProxyProtocolMode::Off)
    }
}

fn parse_client_auth(
    ruby: &Ruby,
    verify_client: Option<&str>,
    has_ca: bool,
) -> Result<ClientAuthMode, Error> {
    match verify_client {
        None => {
            if has_ca {
                Ok(ClientAuthMode::Required)
            } else {
                Ok(ClientAuthMode::None)
            }
        }
        Some("none") => Ok(ClientAuthMode::None),
        Some("optional") => Ok(ClientAuthMode::Optional),
        Some("required") => Ok(ClientAuthMode::Required),
        Some(other) => Err(Error::new(
            ruby.exception_arg_error(),
            format!("invalid tls_verify_client: {other} (expected none, optional, or required)"),
        )),
    }
}

fn parse_tls_sni_opt(ruby: &Ruby, h: RHash, key: &str) -> Result<Vec<TlsCertPair>, Error> {
    let Some(raw) = hash_opt(ruby, h, key) else {
        return Ok(Vec::new());
    };
    let arr = RArray::from_value(raw).ok_or_else(|| {
        Error::new(
            ruby.exception_type_error(),
            format!("{key} must be an Array"),
        )
    })?;
    let mut pairs = Vec::with_capacity(arr.len());
    for item in arr.into_iter() {
        let entry = RHash::from_value(item).ok_or_else(|| {
            Error::new(
                ruby.exception_type_error(),
                format!("each {key} entry must be a Hash"),
            )
        })?;
        let cert_path = parse_string_opt(ruby, entry, "cert")?.ok_or_else(|| {
            Error::new(
                ruby.exception_arg_error(),
                format!("{key} entry requires :cert"),
            )
        })?;
        let key_path = parse_string_opt(ruby, entry, "key")?.ok_or_else(|| {
            Error::new(
                ruby.exception_arg_error(),
                format!("{key} entry requires :key"),
            )
        })?;
        let host_val = hash_opt(ruby, entry, "hostnames").ok_or_else(|| {
            Error::new(
                ruby.exception_arg_error(),
                format!("{key} entry requires :hostnames"),
            )
        })?;
        let hostnames = Vec::<String>::try_convert(host_val)?;
        pairs.push(TlsCertPair {
            cert_path,
            key_path,
            hostnames,
        });
    }
    Ok(pairs)
}

struct ParsedTlsConfigs {
    tcp: Option<Arc<ServerConfig>>,
    h3: Option<Arc<ServerConfig>>,
}

impl ParsedTlsConfigs {
    #[inline]
    fn into_tuple(self) -> (Option<Arc<ServerConfig>>, Option<Arc<ServerConfig>>) {
        (self.tcp, self.h3)
    }
}

fn parse_tls_config_with_h3_from_hash(
    ruby: &Ruby,
    h: RHash,
    sni_certs: &[TlsCertPair],
    with_h3: bool,
) -> Result<ParsedTlsConfigs, Error> {
    let tls_cert = parse_string_opt(ruby, h, "tls_cert")?;
    let tls_key = parse_string_opt(ruby, h, "tls_key")?;
    let tls_ca = parse_string_opt(ruby, h, "tls_ca")?;
    let tls_verify_client = parse_string_opt(ruby, h, "tls_verify_client")?;
    let client_auth = parse_client_auth(ruby, tls_verify_client.as_deref(), tls_ca.is_some())?;
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            let tcp =
                load_tls_config_with_sni(&cert, &key, sni_certs, tls_ca.as_deref(), client_auth)
                    .map_err(|msg| Error::new(ruby.exception_arg_error(), msg))?;
            let h3 = if with_h3 {
                Some(
                    load_h3_tls_config_with_sni(
                        &cert,
                        &key,
                        sni_certs,
                        tls_ca.as_deref(),
                        client_auth,
                    )
                    .map_err(|msg| Error::new(ruby.exception_arg_error(), msg))?,
                )
            } else {
                None
            };
            Ok(ParsedTlsConfigs { tcp: Some(tcp), h3 })
        }
        (Some(_), None) | (None, Some(_)) => Err(Error::new(
            ruby.exception_arg_error(),
            "both tls_cert and tls_key must be provided together",
        )),
        (None, None) => {
            if tls_ca.is_some() || !sni_certs.is_empty() {
                return Err(Error::new(
                    ruby.exception_arg_error(),
                    "tls_ca and tls_sni require tls_cert and tls_key",
                ));
            }
            Ok(ParsedTlsConfigs {
                tcp: None,
                h3: None,
            })
        }
    }
}

pub fn server_start(
    ruby: &Ruby,
    host: String,
    port: u16,
    workers: usize,
    cors_rules: RArray,
    options: Value,
) -> Result<RArray, Error> {
    if workers == 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            "workers must be >= 1",
        ));
    }

    let limits = parse_server_limits(ruby, options)?;
    let (
        unix_path,
        tls_config,
        primary_h3_tls_config,
        access_log,
        listener_fd,
        shared_listener,
        cluster_metrics_id,
        child_index,
        metrics_slot,
        extra_binds_val,
        max_workers_opt,
        primary_proxy_mode,
    ) = if options.is_nil() {
        (
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            0,
            ProxyProtocolMode::Off,
        )
    } else {
        let h = RHash::from_value(options)
            .ok_or_else(|| Error::new(ruby.exception_type_error(), "options must be a Hash"))?;
        let primary_sni = parse_tls_sni_opt(ruby, h, "tls_sni")?;
        let ParsedTlsConfigs {
            tcp: primary_tls,
            h3: primary_h3_tls,
        } = parse_tls_config_with_h3_from_hash(ruby, h, &primary_sni, limits.http3)?;
        let access_log_target = parse_string_opt(ruby, h, "access_log")?;
        let access_log_format_str = parse_string_opt(ruby, h, "access_log_format")?;
        let access_log = if let Some(target_raw) = access_log_target {
            let fmt_name = access_log_format_str.as_deref().unwrap_or("json");
            let fmt = AccessLogFormat::from_str_name(fmt_name).ok_or_else(|| {
                Error::new(
                    ruby.exception_arg_error(),
                    format!(
                        "invalid access_log_format: {fmt_name} (expected json, clf, combined, or text)"
                    ),
                )
            })?;
            let target = match target_raw.trim().to_ascii_lowercase().as_str() {
                "stdout" => LogTarget::Stdout,
                "stderr" => LogTarget::Stderr,
                _ => LogTarget::File(std::path::PathBuf::from(target_raw)),
            };
            let logger = AsyncLogger::new(target, DEFAULT_MAX_QUEUE_BYTES).map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("failed to open access_log: {e}"),
                )
            })?;
            Some((fmt, Arc::new(logger)))
        } else {
            None
        };
        (
            parse_string_opt(ruby, h, "unix")?,
            primary_tls,
            primary_h3_tls,
            access_log,
            parse_i32_opt(ruby, h, "listener_fd")?,
            parse_bool_opt(ruby, h, "shared_listener")?,
            parse_u64_opt(ruby, h, "cluster_metrics_id")?,
            hash_opt(ruby, h, "child_index")
                .map(|_| parse_usize_opt(ruby, h, "child_index"))
                .transpose()?,
            hash_opt(ruby, h, "metrics_slot")
                .map(|_| parse_usize_opt(ruby, h, "metrics_slot"))
                .transpose()?,
            hash_opt(ruby, h, "extra_binds"),
            parse_usize_opt(ruby, h, "max_workers")?,
            parse_proxy_protocol_opt(ruby, h, "proxy_protocol")?,
        )
    };
    let max_workers = if max_workers_opt == 0 {
        workers.max(64)
    } else {
        if max_workers_opt < workers {
            return Err(Error::new(
                ruby.exception_arg_error(),
                format!("max_workers ({max_workers_opt}) must be >= workers ({workers})"),
            ));
        }
        max_workers_opt
    };
    let shared_slot = match (cluster_metrics_id, metrics_slot, child_index) {
        (Some(cm_id), Some(raw_idx), _) => get_cluster_metrics(cm_id)
            .filter(|cm| raw_idx < cm.total_raw_slots())
            .map(|cm| (cm, raw_idx)),
        (Some(cm_id), None, Some(idx)) => get_cluster_metrics(cm_id)
            .and_then(|cm| cm.active_raw_slot(idx).map(|raw_idx| (cm, raw_idx))),
        _ => None,
    };

    let configs = parse_cors_rules(ruby, cors_rules)?;
    let cors = CorsEngine::from_configs(configs)
        .map_err(|msg| Error::new(ruby.exception_arg_error(), msg))?;

    let (primary_listener, actual_port) =
        bind_one_listener(ruby, &host, port, unix_path.as_deref(), listener_fd)?;
    let mut listeners = vec![primary_listener];
    let mut listener_proxy_modes = vec![primary_proxy_mode];
    let mut listener_tls_configs = vec![tls_config.clone()];
    let mut listener_h3_ports: Vec<u16> = vec![0];
    let mut bound_ports = vec![actual_port];
    let mut h3_listeners: Vec<H3ListenerSpec> = Vec::new();
    let mut h3_ports: Vec<u16> = Vec::new();
    let mut extra_unix_paths = Vec::new();

    if limits.http3 {
        if let Some(ref h3_tls) = primary_h3_tls_config {
            if let Listener::Tcp(ref tcp_l) = listeners[0] {
                if let Ok(addr) = tcp_l.local_addr() {
                    let udp_sock = bind_h3_udp_socket(addr, shared_listener).map_err(|e| {
                        Error::new(
                            ruby.exception_runtime_error(),
                            format!("HTTP/3 UDP bind {addr} failed: {e}"),
                        )
                    })?;
                    let udp_port = udp_sock
                        .local_addr()
                        .map(|a| a.port())
                        .unwrap_or(actual_port);
                    listener_h3_ports[0] = udp_port;
                    h3_ports.push(udp_port);
                    h3_listeners.push(H3ListenerSpec {
                        socket: udp_sock,
                        _port: udp_port,
                        tls_config: Arc::clone(h3_tls),
                    });
                }
            }
        }
    }

    if let Some(val) = extra_binds_val {
        let arr = RArray::from_value(val).ok_or_else(|| {
            Error::new(ruby.exception_type_error(), "extra_binds must be an Array")
        })?;
        for item in arr.into_iter() {
            let bh = RHash::from_value(item).ok_or_else(|| {
                Error::new(
                    ruby.exception_type_error(),
                    "each extra_bind entry must be a Hash",
                )
            })?;
            let b_unix = parse_string_opt(ruby, bh, "unix")?;
            let b_host =
                parse_string_opt(ruby, bh, "host")?.unwrap_or_else(|| "127.0.0.1".to_string());
            let b_port_raw = hash_opt(ruby, bh, "port")
                .map(u16::try_convert)
                .transpose()?
                .unwrap_or(0);
            let b_fd = parse_i32_opt(ruby, bh, "listener_fd")?;
            let b_proxy = if hash_opt(ruby, bh, "proxy_protocol").is_some() {
                parse_proxy_protocol_opt(ruby, bh, "proxy_protocol")?
            } else {
                primary_proxy_mode
            };
            let explicit_tls_false = hash_opt(ruby, bh, "tls")
                .is_some_and(|raw| bool::try_convert(raw).is_ok_and(|b| !b));
            let b_http3_opt = hash_opt(ruby, bh, "http3")
                .and_then(|v| (!v.is_nil()).then(|| bool::try_convert(v)).transpose().ok())
                .flatten();
            let b_want_h3 = b_http3_opt.unwrap_or(limits.http3);
            let b_sni = parse_tls_sni_opt(ruby, bh, "tls_sni")?;
            let (b_tls, b_h3_tls) = if explicit_tls_false {
                if b_http3_opt == Some(true) {
                    return Err(Error::new(
                        ruby.exception_arg_error(),
                        "http3 requires TLS (tls_cert and tls_key, or ssl_bind)",
                    ));
                }
                (None, None)
            } else if hash_opt(ruby, bh, "tls_cert").is_some()
                || hash_opt(ruby, bh, "tls_key").is_some()
                || hash_opt(ruby, bh, "tls_ca").is_some()
                || !b_sni.is_empty()
            {
                parse_tls_config_with_h3_from_hash(ruby, bh, &b_sni, b_want_h3)?.into_tuple()
            } else if b_http3_opt == Some(true) {
                (tls_config.clone(), primary_h3_tls_config.clone())
            } else {
                (tls_config.clone(), None)
            };
            let (extra_listener, extra_port) =
                bind_one_listener(ruby, &b_host, b_port_raw, b_unix.as_deref(), b_fd)?;
            let mut extra_h3_port = 0u16;
            if b_want_h3 {
                if let (Listener::Tcp(ref tcp_l), Some(ref h3_tls)) = (&extra_listener, &b_h3_tls) {
                    if let Ok(addr) = tcp_l.local_addr() {
                        let udp_sock = bind_h3_udp_socket(addr, shared_listener).map_err(|e| {
                            Error::new(
                                ruby.exception_runtime_error(),
                                format!("HTTP/3 UDP bind {addr} failed: {e}"),
                            )
                        })?;
                        let udp_port = udp_sock
                            .local_addr()
                            .map(|a| a.port())
                            .unwrap_or(extra_port);
                        extra_h3_port = udp_port;
                        h3_ports.push(udp_port);
                        h3_listeners.push(H3ListenerSpec {
                            socket: udp_sock,
                            _port: udp_port,
                            tls_config: Arc::clone(h3_tls),
                        });
                    }
                } else if b_http3_opt == Some(true) {
                    return Err(Error::new(
                        ruby.exception_arg_error(),
                        "http3 requires TLS on the listener",
                    ));
                }
            }
            listeners.push(extra_listener);
            listener_proxy_modes.push(b_proxy);
            listener_tls_configs.push(b_tls);
            listener_h3_ports.push(extra_h3_port);
            bound_ports.push(extra_port);
            if let Some(u_path) = b_unix {
                extra_unix_paths.push(u_path);
            }
        }
    }

    if limits.http3 && h3_listeners.is_empty() {
        return Err(Error::new(
            ruby.exception_arg_error(),
            "http3 requires TLS (tls_cert and tls_key, or ssl_bind)",
        ));
    }

    let mut listener_fds = Vec::with_capacity(listeners.len());
    #[cfg(unix)]
    for listener in &listeners {
        let dfd = unsafe { libc::dup(listener.as_raw_fd()) };
        if dfd >= 0 {
            let _ = set_fd_cloexec(dfd, true);
            listener_fds.push(dfd);
        }
    }

    let mut accept_poll = Poll::new().map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("acceptor Poll::new failed: {e}"),
        )
    })?;
    for (idx, listener) in listeners.iter_mut().enumerate() {
        accept_poll
            .registry()
            .register(listener, Token(idx), Interest::READABLE)
            .map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("acceptor register failed: {e}"),
                )
            })?;
    }
    let acceptor_waker = Mutex::new(Some(
        Waker::new(accept_poll.registry(), ACCEPT_WAKER_TOKEN).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("acceptor Waker::new failed: {e}"),
            )
        })?,
    ));

    let num_shards = (workers / 2).clamp(1, 4);
    let has_h3_shard = !h3_listeners.is_empty();
    let total_shards = num_shards + usize::from(has_h3_shard);
    let mut shard_polls = Vec::with_capacity(num_shards);
    let mut io_shards = Vec::with_capacity(total_shards);
    for _ in 0..num_shards {
        let poll = Poll::new().map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("shard Poll::new failed: {e}"),
            )
        })?;
        let waker = Waker::new(poll.registry(), SHARD_WAKER_TOKEN).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("shard Waker::new failed: {e}"),
            )
        })?;
        io_shards.push(Arc::new(IoShardHandle::new(waker)));
        shard_polls.push(poll);
    }

    let h3_poll_and_handle = if has_h3_shard {
        let poll = Poll::new().map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("h3 shard Poll::new failed: {e}"),
            )
        })?;
        let waker = Waker::new(poll.registry(), SHARD_WAKER_TOKEN).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("h3 shard Waker::new failed: {e}"),
            )
        })?;
        let h = Arc::new(IoShardHandle::new(waker));
        io_shards.push(Arc::clone(&h));
        Some((poll, h))
    } else {
        None
    };

    let mut worker_slots = Vec::with_capacity(max_workers);
    for _ in 0..max_workers {
        worker_slots.push(WorkerSlotStats::default());
    }

    let state = Arc::new(ServerState {
        started_at: Instant::now(),
        draining: AtomicBool::new(false),
        immediate_halt: AtomicBool::new(false),
        shared_slot,
        cors,
        limits,
        stats: ServerStats::default(),
        access_log,
        unix_path,
        extra_unix_paths,
        bound_ports,
        h3_ports,
        shared_listener,
        skip_unix_unlink: AtomicBool::new(false),
        listener_fds: Mutex::new(listener_fds),
        acceptor_stop: AtomicBool::new(false),
        shards_shutdown: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
        oob_dirty: AtomicBool::new(false),
        oob_running: AtomicBool::new(false),
        buffer_pool: BufferPool::default(),
        dispatcher: Dispatcher::with_max_depth(max_workers, limits.queue_depth),
        io_shards,
        worker_slots,
        ready_workers: AtomicUsize::new(0),
        target_workers: AtomicUsize::new(workers),
        max_workers,
        ready_mu: Mutex::new(()),
        ready_cv: Condvar::new(),
        acceptor_waker,
        acceptor_thread: Mutex::new(None),
        threads: Mutex::new(Vec::with_capacity(total_shards)),
    });
    state.sync_shared_slot();
    if let Some((ref cm, raw_idx)) = state.shared_slot {
        if let Some(slot) = cm.raw_slot(raw_idx) {
            slot.rss_bytes
                .store(crate::control::current_rss_bytes(), Ordering::Relaxed);
        }
    }

    for (shard_id, poll) in shard_polls.into_iter().enumerate() {
        let handle = Arc::clone(&state.io_shards[shard_id]);
        let shard_state = Arc::clone(&state);
        let t = std::thread::Builder::new()
            .name(format!("ferrox-io-{shard_id}"))
            .spawn(move || run_io_shard(shard_id, poll, handle, shard_state))
            .map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("Failed to spawn io shard: {e}"),
                )
            })?;
        state.threads.lock().push(t);
    }

    if let Some((h3_poll, h3_handle)) = h3_poll_and_handle {
        let h3_shard_id = num_shards;
        let h3_state = Arc::clone(&state);
        let t = std::thread::Builder::new()
            .name("ferrox-h3-0".to_string())
            .spawn(move || run_h3_shard(h3_shard_id, h3_poll, h3_handle, h3_state, h3_listeners))
            .map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("Failed to spawn h3 shard: {e}"),
                )
            })?;
        state.threads.lock().push(t);
    }

    let acceptor_state = Arc::clone(&state);
    let accept_thread = std::thread::Builder::new()
        .name("ferrox-acceptor".to_string())
        .spawn(move || {
            let mut events = Events::with_capacity(64);
            let mut next = 0usize;
            let mut pending = vec![false; listeners.len()];
            let mut pending_pause_us: u64 = 0;
            let mut rr_start = 0usize;
            let max_burst = if acceptor_state.shared_listener {
                1
            } else {
                usize::MAX
            };
            loop {
                if acceptor_state.acceptor_stop.load(Ordering::Acquire) {
                    break;
                }
                let any_pending_before = pending.iter().any(|&p| p);
                let poll_timeout = if any_pending_before {
                    if pending_pause_us > 0 {
                        std::thread::sleep(std::time::Duration::from_micros(pending_pause_us));
                    }
                    if acceptor_state.acceptor_stop.load(Ordering::Acquire) {
                        break;
                    }
                    Some(std::time::Duration::ZERO)
                } else {
                    None
                };
                match accept_poll.poll(&mut events, poll_timeout) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
                if acceptor_state.acceptor_stop.load(Ordering::Acquire) {
                    break;
                }
                for event in events.iter() {
                    let tok = event.token();
                    if tok == ACCEPT_WAKER_TOKEN {
                        if acceptor_state.acceptor_stop.load(Ordering::Acquire) {
                            return;
                        }
                    } else if tok.0 < listeners.len() {
                        pending[tok.0] = true;
                    }
                }
                let mut any_hit_burst = false;
                let num_listeners = listeners.len();
                for off in 0..num_listeners {
                    if acceptor_state.acceptor_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let lidx = (rr_start + off) % num_listeners;
                    if !pending[lidx] {
                        continue;
                    }
                    let mut accepted_in_burst = 0usize;
                    loop {
                        if acceptor_state.acceptor_stop.load(Ordering::Acquire) {
                            break;
                        }
                        if accepted_in_burst >= max_burst {
                            any_hit_burst = true;
                            break;
                        }
                        match listeners[lidx].accept() {
                            Ok((raw_stream, peer_ip)) => {
                                accepted_in_burst += 1;
                                let n = num_shards;
                                let mut total_active = 0usize;
                                let mut best_idx = next % n;
                                let mut best_load = usize::MAX;
                                for off in 0..n {
                                    let cand = (next + off) % n;
                                    let load = acceptor_state.io_shards[cand]
                                        .active_conns
                                        .load(Ordering::Relaxed);
                                    total_active = total_active.saturating_add(load);
                                    if load < best_load {
                                        best_load = load;
                                        best_idx = cand;
                                    }
                                }
                                let proxy_mode = listener_proxy_modes[lidx];
                                let listener_tls = &listener_tls_configs[lidx];
                                let max_conns = acceptor_state.limits.max_connections;
                                if max_conns > 0 && total_active >= max_conns {
                                    acceptor_state
                                        .stats
                                        .requests_rejected
                                        .fetch_add(1, Ordering::Relaxed);
                                    let mut s = raw_stream;
                                    if listener_tls.is_none()
                                        && proxy_mode == ProxyProtocolMode::Off
                                    {
                                        s.set_nodelay(true);
                                        let _ = std::io::Write::write(
                                            &mut s,
                                            b"HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
                                        );
                                    }
                                    drop(s);
                                    next = next.wrapping_add(1);
                                    continue;
                                }
                                raw_stream.set_nodelay(true);
                                let (conn_stream, pending_tls) = if proxy_mode != ProxyProtocolMode::Off {
                                    (
                                        ConnStream::Plain(raw_stream),
                                        listener_tls.clone(),
                                    )
                                } else if let Some(ref tls_cfg) = listener_tls {
                                    match ServerConnection::new(Arc::clone(tls_cfg)) {
                                        Ok(conn) => (
                                            ConnStream::Tls {
                                                io: raw_stream,
                                                tls: Box::new(conn),
                                            },
                                            None,
                                        ),
                                        Err(_) => {
                                            drop(raw_stream);
                                            next = next.wrapping_add(1);
                                            continue;
                                        }
                                    }
                                } else {
                                    (ConnStream::Plain(raw_stream), None)
                                };
                                let remote_addr: Option<std::sync::Arc<str>> = match peer_ip {
                                    Some(std::net::IpAddr::V4(v4))
                                        if v4 == std::net::Ipv4Addr::LOCALHOST =>
                                    {
                                        None
                                    }
                                    Some(ip) => Some(std::sync::Arc::from(ip.to_string())),
                                    None => None,
                                };
                                next = next.wrapping_add(1);
                                acceptor_state.io_shards[best_idx].push_new_conn(
                                    conn_stream,
                                    remote_addr,
                                    proxy_mode,
                                    pending_tls,
                                    listener_h3_ports[lidx],
                                );
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                pending[lidx] = false;
                                break;
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => {
                                pending[lidx] = false;
                                break;
                            }
                        }
                    }
                }
                rr_start = (rr_start + 1) % num_listeners;
                pending_pause_us = if any_hit_burst {
                    let active: usize = acceptor_state
                        .io_shards
                        .iter()
                        .map(|s| s.active_conns.load(Ordering::Relaxed))
                        .sum();
                    ((active as u64) + 1).min(8) * 150
                } else {
                    0
                };
            }
        })
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("Failed to spawn acceptor thread: {e}"),
            )
        })?;

    *state.acceptor_thread.lock() = Some(accept_thread);

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    registry().lock().insert(id, state);

    Ok(ruby.ary_new_from_values(&[
        ruby.integer_from_u64(id).as_value(),
        ruby.integer_from_u64(u64::from(actual_port)).as_value(),
    ]))
}

pub fn workers_ready(server_id: u64) -> bool {
    let Some(state) = get_server(server_id) else {
        return false;
    };
    state.ready_workers.load(Ordering::Acquire) >= state.target_workers.load(Ordering::Acquire)
}

pub fn wait_workers_ready(server_id: u64) -> bool {
    let Some(state) = get_server(server_id) else {
        return false;
    };
    let target = state.target_workers.load(Ordering::Acquire);
    if state.ready_workers.load(Ordering::Acquire) >= target
        || state.shutdown.load(Ordering::Acquire)
    {
        return state.ready_workers.load(Ordering::Acquire) >= target;
    }
    crate::gvl::without_gvl(|| {
        let mut guard = state.ready_mu.lock();
        while state.ready_workers.load(Ordering::Acquire)
            < state.target_workers.load(Ordering::Acquire)
            && !state.shutdown.load(Ordering::Acquire)
        {
            state.ready_cv.wait(&mut guard);
        }
    });
    state.ready_workers.load(Ordering::Acquire) >= state.target_workers.load(Ordering::Acquire)
}

pub fn server_set_target_workers(
    ruby: &Ruby,
    server_id: u64,
    target: usize,
) -> Result<Value, Error> {
    let Some(state) = get_server(server_id) else {
        return Ok(ruby.qnil().as_value());
    };
    if target == 0 || target > state.max_workers {
        return Err(Error::new(
            ruby.exception_arg_error(),
            format!("target workers must be in 1..={}", state.max_workers),
        ));
    }
    state.target_workers.store(target, Ordering::Release);
    if state.ready_workers.load(Ordering::Acquire) >= target {
        let _guard = state.ready_mu.lock();
        state.ready_cv.notify_all();
    }
    Ok(ruby.qnil().as_value())
}

pub fn server_retire_worker(server_id: u64, worker_id: usize) -> Value {
    if let Some(state) = get_server(server_id) {
        state.dispatcher.retire_worker(worker_id);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn server_unretire_worker(server_id: u64, worker_id: usize) -> Value {
    if let Some(state) = get_server(server_id) {
        state.dispatcher.unretire_worker(worker_id);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn server_stats(ruby: &Ruby, server_id: u64) -> Result<RHash, Error> {
    let h = ruby.hash_new();
    let Some(state) = get_server(server_id) else {
        return Ok(h);
    };
    let active_connections: usize = state
        .io_shards
        .iter()
        .map(|s| s.active_conns.load(Ordering::Relaxed))
        .sum();
    h.aset(
        ruby.to_symbol("requests_total"),
        state.stats.requests_total.load(Ordering::Relaxed),
    )?;
    h.aset(
        ruby.to_symbol("requests_rejected"),
        state.stats.requests_rejected.load(Ordering::Relaxed),
    )?;
    h.aset(
        ruby.to_symbol("requests_timed_out"),
        state.stats.requests_timed_out.load(Ordering::Relaxed),
    )?;
    h.aset(
        ruby.to_symbol("in_flight_requests"),
        state.stats.in_flight_requests.load(Ordering::Relaxed),
    )?;
    h.aset(ruby.to_symbol("queue_depth"), state.dispatcher.queue_len())?;
    h.aset(ruby.to_symbol("active_connections"), active_connections)?;
    let target_workers = state
        .target_workers
        .load(Ordering::Acquire)
        .min(state.worker_slots.len());
    h.aset(ruby.to_symbol("workers"), target_workers)?;
    h.aset(ruby.to_symbol("max_workers"), state.max_workers)?;
    h.aset(
        ruby.to_symbol("ready_workers"),
        state.ready_workers.load(Ordering::Relaxed),
    )?;
    h.aset(
        ruby.to_symbol("respawns"),
        state.stats.respawns.load(Ordering::Relaxed),
    )?;
    h.aset(
        ruby.to_symbol("responses_aborted"),
        state.stats.responses_aborted.load(Ordering::Relaxed),
    )?;
    let qw = state.stats.queue_wait.snapshot();
    h.aset(ruby.to_symbol("queue_wait_count"), qw.count)?;
    h.aset(ruby.to_symbol("queue_wait_seconds_sum"), qw.sum_seconds)?;
    let now_ns = state.elapsed_ns();
    h.aset(
        ruby.to_symbol("max_worker_busy_ms"),
        (state.max_worker_busy_us(now_ns) as f64) / 1_000.0,
    )?;
    let worker_status = ruby.ary_new_capa(target_workers);
    for (idx, slot) in state.worker_slots[..target_workers].iter().enumerate() {
        let wh = ruby.hash_new();
        let since = slot.busy_since_ns.load(Ordering::Relaxed);
        let in_flight = slot.in_flight.load(Ordering::Relaxed);
        let busy_ms = if in_flight == 0 || since == 0 {
            0.0
        } else {
            (now_ns.saturating_sub(since) as f64) / 1_000_000.0
        };
        wh.aset(ruby.to_symbol("id"), idx)?;
        wh.aset(
            ruby.to_symbol("served"),
            slot.served.load(Ordering::Relaxed),
        )?;
        wh.aset(ruby.to_symbol("in_flight"), in_flight)?;
        wh.aset(ruby.to_symbol("busy_ms"), busy_ms)?;
        worker_status.push(wh)?;
    }
    h.aset(ruby.to_symbol("worker_status"), worker_status)?;
    Ok(h)
}

pub fn server_stop(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.draining.store(true, Ordering::SeqCst);
        state.acceptor_stop.store(true, Ordering::SeqCst);
        if let Some(ref waker) = *state.acceptor_waker.lock() {
            let _ = waker.wake();
        }
        let accept_handle = state.acceptor_thread.lock().take();
        crate::gvl::without_gvl(|| {
            if let Some(h) = accept_handle {
                let _ = h.join();
            }
        });
        let _ = state.acceptor_waker.lock().take();

        state.shards_shutdown.store(true, Ordering::SeqCst);
        for shard in &state.io_shards {
            shard.wake();
        }
        let handles: Vec<JoinHandle<()>> = state.threads.lock().drain(..).collect();
        crate::gvl::without_gvl(|| {
            for h in handles {
                let _ = h.join();
            }
        });

        state.shutdown.store(true, Ordering::SeqCst);
        {
            let _guard = state.ready_mu.lock();
            state.ready_cv.notify_all();
        }
        state.dispatcher.wake_all();
        for shard in &state.io_shards {
            shard.close_fds();
        }
        if !state.shared_listener && !state.skip_unix_unlink.load(Ordering::Acquire) {
            if let Some(ref sock_path) = state.unix_path {
                let _ = std::fs::remove_file(sock_path);
            }
            for sock_path in &state.extra_unix_paths {
                let _ = std::fs::remove_file(sock_path);
            }
        }
        for fd in state.listener_fds.lock().drain(..) {
            #[cfg(unix)]
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
            #[cfg(not(unix))]
            let _ = fd;
        }
        if let Some((_, ref logger)) = state.access_log {
            crate::gvl::without_gvl(|| {
                logger.flush();
                logger.close();
            });
        }
        registry().lock().remove(&server_id);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn server_reopen_access_log(server_id: u64) -> bool {
    let Some(state) = get_server(server_id) else {
        return false;
    };
    let Some((_, ref logger)) = state.access_log else {
        return false;
    };
    crate::gvl::without_gvl(|| {
        logger.reopen();
    });
    true
}

pub fn server_mark_inherited(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.skip_unix_unlink.store(true, Ordering::Release);
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn server_dup_listener_fds(ruby: &Ruby, server_id: u64) -> Result<RArray, Error> {
    let Some(state) = get_server(server_id) else {
        return Ok(ruby.ary_new());
    };
    let ary = ruby.ary_new();
    #[cfg(unix)]
    {
        let fds = state.listener_fds.lock();
        for &fd in fds.iter() {
            if fd >= 0 {
                let dfd = unsafe { libc::dup(fd) };
                if dfd < 0 {
                    return Err(Error::new(
                        ruby.exception_runtime_error(),
                        format!("dup({fd}) failed: {}", std::io::Error::last_os_error()),
                    ));
                }
                let _ = set_fd_cloexec(dfd, false);
                ary.push(i64::from(dfd))?;
            }
        }
    }
    Ok(ary)
}

pub fn server_bound_ports(ruby: &Ruby, server_id: u64) -> Result<RArray, Error> {
    let Some(state) = get_server(server_id) else {
        return Ok(ruby.ary_new());
    };
    let ary = ruby.ary_new_capa(state.bound_ports.len());
    for &p in &state.bound_ports {
        ary.push(u64::from(p))?;
    }
    Ok(ary)
}

pub fn server_h3_ports(ruby: &Ruby, server_id: u64) -> Result<RArray, Error> {
    let Some(state) = get_server(server_id) else {
        return Ok(ruby.ary_new());
    };
    let ary = ruby.ary_new_capa(state.h3_ports.len());
    for &p in &state.h3_ports {
        ary.push(u64::from(p))?;
    }
    Ok(ary)
}
