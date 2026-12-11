use crate::io_shard::{run_io_shard, IoShardHandle};
use ferrox_core::cors::{CorsEngine, CorsRuleConfig};
use ferrox_core::dispatch::{BufferPool, Dispatcher};
use magnus::{prelude::*, Error, RArray, RHash, Ruby, Value};
use mio::{Events, Interest, Poll, Token, Waker};
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

const ACCEPT_LISTENER_TOKEN: Token = Token(0);
const ACCEPT_WAKER_TOKEN: Token = Token(1);
const SHARD_WAKER_TOKEN: Token = Token(usize::MAX);

pub struct ServerState {
    pub cors: CorsEngine,
    pub shutdown: AtomicBool,
    pub buffer_pool: BufferPool,
    pub dispatcher: Dispatcher,
    pub io_shards: Vec<Arc<IoShardHandle>>,
    pub ready_workers: AtomicUsize,
    pub num_workers: usize,
    acceptor_waker: Arc<Waker>,
    threads: Mutex<Vec<JoinHandle<()>>>,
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

pub fn server_start(
    ruby: &Ruby,
    host: String,
    port: u16,
    workers: usize,
    cors_rules: RArray,
) -> Result<RArray, Error> {
    if workers == 0 {
        return Err(Error::new(
            ruby.exception_arg_error(),
            "workers must be >= 1",
        ));
    }

    let configs = parse_cors_rules(ruby, cors_rules)?;
    let cors = CorsEngine::from_configs(configs)
        .map_err(|msg| Error::new(ruby.exception_arg_error(), msg))?;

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
    let actual_port = local_addr.port();

    std_listener.set_nonblocking(true).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("set_nonblocking failed: {e}"),
        )
    })?;
    let mut mio_listener = mio::net::TcpListener::from_std(std_listener);

    let mut accept_poll = Poll::new().map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("acceptor Poll::new failed: {e}"),
        )
    })?;
    accept_poll
        .registry()
        .register(&mut mio_listener, ACCEPT_LISTENER_TOKEN, Interest::READABLE)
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
        shutdown: AtomicBool::new(false),
        buffer_pool: BufferPool::default(),
        dispatcher: Dispatcher::new(workers),
        io_shards,
        ready_workers: AtomicUsize::new(0),
        num_workers: workers,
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
                            match mio_listener.accept() {
                                Ok((stream, _)) => {
                                    if acceptor_state.shutdown.load(Ordering::Relaxed) {
                                        drop(stream);
                                        return;
                                    }
                                    let _ = stream.set_nodelay(true);
                                    let n = acceptor_state.io_shards.len();
                                    let mut best_idx = next % n;
                                    let mut best_load = acceptor_state.io_shards[best_idx]
                                        .active_conns
                                        .load(Ordering::Relaxed);
                                    for off in 1..n {
                                        let cand = (next + off) % n;
                                        let load = acceptor_state.io_shards[cand]
                                            .active_conns
                                            .load(Ordering::Relaxed);
                                        if load < best_load {
                                            best_load = load;
                                            best_idx = cand;
                                        }
                                    }
                                    next = next.wrapping_add(1);
                                    acceptor_state.io_shards[best_idx].push_new_conn(stream);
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

pub fn server_stop(server_id: u64) -> Value {
    if let Some(state) = get_server(server_id) {
        state.shutdown.store(true, Ordering::SeqCst);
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
        registry().lock().remove(&server_id);
    }
    Ruby::get().unwrap().qnil().as_value()
}
