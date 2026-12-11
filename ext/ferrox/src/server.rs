use crate::io_shard::{run_io_shard, IoShardHandle};
use crate::transport::{load_tls_config, ConnStream, Listener};
use ferrox_core::cors::{CorsEngine, CorsRuleConfig};
use ferrox_core::dispatch::{BufferPool, Dispatcher};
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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

const ACCEPT_LISTENER_TOKEN: Token = Token(0);
const ACCEPT_WAKER_TOKEN: Token = Token(1);
const SHARD_WAKER_TOKEN: Token = Token(usize::MAX);

#[derive(Clone, Copy, Debug, Default)]
pub struct ServerLimits {
    pub max_connections: usize,
    pub header_timeout_ms: u64,
    pub keepalive_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub queue_depth: usize,
}

#[derive(Default)]
pub struct ServerStats {
    pub requests_total: AtomicU64,
    pub requests_rejected: AtomicU64,
    pub requests_timed_out: AtomicU64,
    pub in_flight_requests: AtomicUsize,
}

pub struct ServerState {
    pub cors: CorsEngine,
    pub limits: ServerLimits,
    pub stats: ServerStats,
    pub tls_config: Option<Arc<ServerConfig>>,
    pub unix_path: Option<String>,
    pub shutdown: AtomicBool,
    pub buffer_pool: BufferPool,
    pub dispatcher: Dispatcher,
    pub io_shards: Vec<Arc<IoShardHandle>>,
    pub ready_workers: AtomicUsize,
    pub num_workers: usize,
    ready_mu: Mutex<()>,
    ready_cv: Condvar,
    acceptor_waker: Arc<Waker>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl ServerState {
    pub fn mark_worker_ready(&self) {
        let prev = self.ready_workers.fetch_add(1, Ordering::Release);
        if prev + 1 >= self.num_workers {
            let _guard = self.ready_mu.lock();
            self.ready_cv.notify_all();
        }
    }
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

fn parse_server_limits(ruby: &Ruby, options: Value) -> Result<ServerLimits, Error> {
    if options.is_nil() {
        return Ok(ServerLimits::default());
    }
    let h = RHash::from_value(options)
        .ok_or_else(|| Error::new(ruby.exception_type_error(), "options must be a Hash"))?;
    Ok(ServerLimits {
        max_connections: parse_usize_opt(ruby, h, "max_connections")?,
        header_timeout_ms: parse_timeout_ms(ruby, h, "header_timeout")?,
        keepalive_timeout_ms: parse_timeout_ms(ruby, h, "keepalive_timeout")?,
        request_timeout_ms: parse_timeout_ms(ruby, h, "request_timeout")?,
        queue_depth: parse_usize_opt(ruby, h, "queue_depth")?,
    })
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
    let (unix_path, tls_cert, tls_key) = if options.is_nil() {
        (None, None, None)
    } else {
        let h = RHash::from_value(options)
            .ok_or_else(|| Error::new(ruby.exception_type_error(), "options must be a Hash"))?;
        (
            parse_string_opt(ruby, h, "unix")?,
            parse_string_opt(ruby, h, "tls_cert")?,
            parse_string_opt(ruby, h, "tls_key")?,
        )
    };
    let tls_config = match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => Some(
            load_tls_config(&cert, &key)
                .map_err(|msg| Error::new(ruby.exception_arg_error(), msg))?,
        ),
        (Some(_), None) | (None, Some(_)) => {
            return Err(Error::new(
                ruby.exception_arg_error(),
                "both tls_cert and tls_key must be provided together",
            ));
        }
        (None, None) => None,
    };

    let configs = parse_cors_rules(ruby, cors_rules)?;
    let cors = CorsEngine::from_configs(configs)
        .map_err(|msg| Error::new(ruby.exception_arg_error(), msg))?;

    let (mut listener, actual_port) = if let Some(ref sock_path) = unix_path {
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
            (Listener::Unix(mio_unix), 0u16)
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err(Error::new(
                ruby.exception_not_imp_error(),
                "Unix domain sockets are not supported on this platform",
            ));
        }
    } else {
        let addr: SocketAddr = format!("{host}:{port}").parse().map_err(|e| {
            Error::new(
                ruby.exception_arg_error(),
                format!("Invalid bind address {host}:{port}: {e}"),
            )
        })?;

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
        (
            Listener::Tcp(mio::net::TcpListener::from_std(std_listener)),
            bound_port,
        )
    };

    let mut accept_poll = Poll::new().map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("acceptor Poll::new failed: {e}"),
        )
    })?;
    accept_poll
        .registry()
        .register(&mut listener, ACCEPT_LISTENER_TOKEN, Interest::READABLE)
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("acceptor register failed: {e}"),
            )
        })?;
    let acceptor_waker = Arc::new(
        Waker::new(accept_poll.registry(), ACCEPT_WAKER_TOKEN).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("acceptor Waker::new failed: {e}"),
            )
        })?,
    );

    let num_shards = (workers / 2).clamp(1, 4);
    let mut shard_polls = Vec::with_capacity(num_shards);
    let mut io_shards = Vec::with_capacity(num_shards);
    for _ in 0..num_shards {
        let poll = Poll::new().map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("shard Poll::new failed: {e}"),
            )
        })?;
        let waker = Arc::new(Waker::new(poll.registry(), SHARD_WAKER_TOKEN).map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("shard Waker::new failed: {e}"),
            )
        })?);
        io_shards.push(Arc::new(IoShardHandle::new(waker)));
        shard_polls.push(poll);
    }

    let state = Arc::new(ServerState {
        cors,
        limits,
        stats: ServerStats::default(),
        tls_config,
        unix_path,
        shutdown: AtomicBool::new(false),
        buffer_pool: BufferPool::default(),
        dispatcher: Dispatcher::with_max_depth(workers, limits.queue_depth),
        io_shards,
        ready_workers: AtomicUsize::new(0),
        num_workers: workers,
        ready_mu: Mutex::new(()),
        ready_cv: Condvar::new(),
        acceptor_waker,
        threads: Mutex::new(Vec::with_capacity(num_shards + 1)),
    });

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

    let acceptor_state = Arc::clone(&state);
    let accept_thread = std::thread::Builder::new()
        .name("ferrox-acceptor".to_string())
        .spawn(move || {
            let mut events = Events::with_capacity(64);
            let mut next = 0usize;
            loop {
                if acceptor_state.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                match accept_poll.poll(&mut events, None) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
                if acceptor_state.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                for event in events.iter() {
                    if event.token() == ACCEPT_WAKER_TOKEN {
                        if acceptor_state.shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        continue;
                    }
                    if event.token() == ACCEPT_LISTENER_TOKEN {
                        loop {
                            match listener.accept() {
                                Ok(raw_stream) => {
                                    if acceptor_state.shutdown.load(Ordering::Relaxed) {
                                        drop(raw_stream);
                                        return;
                                    }
                                    let n = acceptor_state.io_shards.len();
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
                                    let max_conns = acceptor_state.limits.max_connections;
                                    if max_conns > 0 && total_active >= max_conns {
                                        let mut s = raw_stream;
                                        if acceptor_state.tls_config.is_none() {
                                            s.set_nodelay(true);
                                            let _ = std::io::Write::write(
                                                &mut s,
                                                b"HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
                                            );
                                        }
                                        acceptor_state
                                            .stats
                                            .requests_rejected
                                            .fetch_add(1, Ordering::Relaxed);
                                        drop(s);
                                        next = next.wrapping_add(1);
                                        continue;
                                    }
                                    raw_stream.set_nodelay(true);
                                    let conn_stream = if let Some(ref tls_cfg) =
                                        acceptor_state.tls_config
                                    {
                                        match ServerConnection::new(Arc::clone(tls_cfg)) {
                                            Ok(conn) => ConnStream::Tls {
                                                io: raw_stream,
                                                tls: Box::new(conn),
                                            },
                                            Err(_) => {
                                                drop(raw_stream);
                                                next = next.wrapping_add(1);
                                                continue;
                                            }
                                        }
                                    } else {
                                        ConnStream::Plain(raw_stream)
                                    };
                                    next = next.wrapping_add(1);
                                    acceptor_state.io_shards[best_idx].push_new_conn(conn_stream);
                                }
                                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                    }
                }
            }
        })
        .map_err(|e| {
            Error::new(
                ruby.exception_runtime_error(),
                format!("Failed to spawn acceptor thread: {e}"),
            )
        })?;

    state.threads.lock().push(accept_thread);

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
    state.ready_workers.load(Ordering::Acquire) >= state.num_workers
}

pub fn wait_workers_ready(server_id: u64) -> bool {
    let Some(state) = get_server(server_id) else {
        return false;
    };
    if state.ready_workers.load(Ordering::Acquire) >= state.num_workers
        || state.shutdown.load(Ordering::Acquire)
    {
        return state.ready_workers.load(Ordering::Acquire) >= state.num_workers;
    }
    crate::gvl::without_gvl(|| {
        let mut guard = state.ready_mu.lock();
        while state.ready_workers.load(Ordering::Acquire) < state.num_workers
            && !state.shutdown.load(Ordering::Acquire)
        {
            state.ready_cv.wait(&mut guard);
        }
    });
    state.ready_workers.load(Ordering::Acquire) >= state.num_workers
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
    h.aset(ruby.to_symbol("workers"), state.num_workers)?;
    h.aset(
        ruby.to_symbol("ready_workers"),
        state.ready_workers.load(Ordering::Relaxed),
    )?;
    Ok(h)
}

pub fn server_stop(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.shutdown.store(true, Ordering::SeqCst);
        {
            let _guard = state.ready_mu.lock();
            state.ready_cv.notify_all();
        }
        let _ = state.acceptor_waker.wake();
        for shard in &state.io_shards {
            let _ = shard.waker.wake();
        }
        state.dispatcher.wake_all();
        let handles: Vec<JoinHandle<()>> = state.threads.lock().drain(..).collect();
        crate::gvl::without_gvl(|| {
            for h in handles {
                let _ = h.join();
            }
        });
        if let Some(ref sock_path) = state.unix_path {
            let _ = std::fs::remove_file(sock_path);
        }
        registry().lock().remove(&server_id);
    }
    Ruby::get().unwrap().qnil().as_value()
}
