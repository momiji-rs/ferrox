use crate::server::ServerState;
use crate::transport::ConnStream;
use ferrox_core::access_log::{format_access_log, AccessLogRecord};
use ferrox_core::body::{BodyBuffer, FinishedBody, BODY_SPILL_THRESHOLD};
use ferrox_core::date::current_http_date;
use ferrox_core::dispatch::{
    pack_req_id, BodyStream, HeaderKeyKind, InputStreamError, ParsedRequest, ReadyResponse,
    StreamControl,
};
use ferrox_core::h2::{
    h2_request_to_parsed, H2Conn, H2Event, CLIENT_PREFACE, ERR_INTERNAL_ERROR, ERR_NO_ERROR,
};
use ferrox_core::http::{
    find_header_end, parse_http_head, write_error_response, BodyFraming, ChunkedDecoder,
    ChunkedFeedResult, HeadParseResult, ParseError, ParsedHead, MAX_HEADER_BYTES,
};
use ferrox_core::proxy_protocol::{
    parse_proxy_protocol, ProxyHeader, ProxyParseResult, ProxyProtocolMode,
};
use mio::{Events, Interest, Poll, Token, Waker};
use parking_lot::{Condvar, Mutex};
use rustls::ServerConfig;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WAKER_TOKEN: Token = Token(usize::MAX);
const MAX_READ_CHUNK: usize = 16 * 1024;
const MAX_LOCAL_BUFS: usize = 64;
const MAX_RETAINED_CAP: usize = 64 * 1024;

pub struct HijackResult {
    pub fd: i32,
    pub is_unix: bool,
    pub leftover: Vec<u8>,
}

pub type HijackReply = Arc<(Mutex<Option<Result<HijackResult, ()>>>, Condvar)>;

pub struct HijackRequest {
    pub conn_id: usize,
    pub gen: u16,
    pub reply: HijackReply,
}

pub struct NewConn {
    pub stream: ConnStream,
    pub remote_addr: Option<Arc<str>>,
    pub proxy_mode: ProxyProtocolMode,
    pub pending_tls: Option<Arc<ServerConfig>>,
    pub h3_port: u16,
}

pub struct InputResume {
    pub conn_id: usize,
    pub gen: u16,
    pub h2_stream_id: u32,
    pub credit: u32,
}

pub struct IoShardHandle {
    pub new_conns: Mutex<VecDeque<NewConn>>,
    pub resp_inbox: Mutex<VecDeque<ReadyResponse>>,
    pub hijack_inbox: Mutex<VecDeque<HijackRequest>>,
    pub input_resume_inbox: Mutex<VecDeque<InputResume>>,
    pub sleeping: AtomicBool,
    pub pending: AtomicUsize,
    pub waker: Mutex<Option<Waker>>,
    pub active_conns: AtomicUsize,
}

impl IoShardHandle {
    pub fn new(waker: Waker) -> Self {
        Self {
            new_conns: Mutex::new(VecDeque::with_capacity(64)),
            resp_inbox: Mutex::new(VecDeque::with_capacity(128)),
            hijack_inbox: Mutex::new(VecDeque::with_capacity(16)),
            input_resume_inbox: Mutex::new(VecDeque::with_capacity(32)),
            sleeping: AtomicBool::new(false),
            pending: AtomicUsize::new(0),
            waker: Mutex::new(Some(waker)),
            active_conns: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn wake(&self) {
        if let Some(ref waker) = *self.waker.lock() {
            let _ = waker.wake();
        }
    }

    /// Release all OS file descriptors held by this shard handle once its thread has joined.
    pub fn close_fds(&self) {
        let _ = self.waker.lock().take();
        self.new_conns.lock().clear();
        self.hijack_inbox.lock().clear();
        self.resp_inbox.lock().clear();
        self.input_resume_inbox.lock().clear();
    }

    #[inline]
    pub fn push_hijack(&self, req: HijackRequest) {
        {
            self.hijack_inbox.lock().push_back(req);
        }
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.sleeping.swap(false, Ordering::SeqCst) {
            self.wake();
        }
    }

    #[inline]
    pub fn push_new_conn(
        &self,
        stream: ConnStream,
        remote_addr: Option<Arc<str>>,
        proxy_mode: ProxyProtocolMode,
        pending_tls: Option<Arc<ServerConfig>>,
        h3_port: u16,
    ) {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        {
            self.new_conns.lock().push_back(NewConn {
                stream,
                remote_addr,
                proxy_mode,
                pending_tls,
                h3_port,
            });
        }
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.sleeping.swap(false, Ordering::SeqCst) {
            self.wake();
        }
    }

    #[inline]
    pub fn push_response(&self, resp: ReadyResponse) {
        {
            self.resp_inbox.lock().push_back(resp);
        }
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.sleeping.swap(false, Ordering::SeqCst) {
            self.wake();
        }
    }

    #[inline]
    pub fn push_input_resume(&self, msg: InputResume) {
        {
            self.input_resume_inbox.lock().push_back(msg);
        }
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.sleeping.swap(false, Ordering::SeqCst) {
            self.wake();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnState {
    ProxyProtocol,
    Reading,
    InFlight,
    Writing,
    Streaming,
    H2,
    LingeringClose,
}

enum ActiveBodyKind {
    Fixed { remaining: usize },
    Chunked(ChunkedDecoder),
}

struct ActiveBody {
    head: Option<ParsedHead>,
    header_buf: Option<Vec<u8>>,
    kind: ActiveBodyKind,
    body: BodyBuffer,
    stream: Option<Arc<BodyStream>>,
}

enum ActiveBodyStep {
    NeedMore,
    Complete { trailing_offset: usize },
    Invalid,
    TooLarge,
    IoError,
}

fn consume_active_body(active: &mut ActiveBody, chunk: &[u8]) -> ActiveBodyStep {
    match active.kind {
        ActiveBodyKind::Fixed { ref mut remaining } => {
            if *remaining == 0 {
                return ActiveBodyStep::Complete { trailing_offset: 0 };
            }
            let take = chunk.len().min(*remaining);
            if let Some(ref bs) = active.stream {
                bs.push_chunk(&chunk[..take]);
            } else if active.body.write_all(&chunk[..take]).is_err() {
                return ActiveBodyStep::IoError;
            }
            *remaining -= take;
            if *remaining == 0 {
                ActiveBodyStep::Complete {
                    trailing_offset: take,
                }
            } else {
                ActiveBodyStep::NeedMore
            }
        }
        ActiveBodyKind::Chunked(ref mut decoder) => {
            if let Some(ref bs) = active.stream {
                match decoder.feed(chunk, |data| {
                    bs.push_chunk(data);
                    Ok(())
                }) {
                    ChunkedFeedResult::NeedMore { .. } => ActiveBodyStep::NeedMore,
                    ChunkedFeedResult::Complete { consumed } => ActiveBodyStep::Complete {
                        trailing_offset: consumed,
                    },
                    ChunkedFeedResult::Invalid => ActiveBodyStep::Invalid,
                    ChunkedFeedResult::TooLarge => ActiveBodyStep::TooLarge,
                    ChunkedFeedResult::IoError => ActiveBodyStep::IoError,
                }
            } else {
                let body = &mut active.body;
                match decoder.feed(chunk, |data| body.write_all(data)) {
                    ChunkedFeedResult::NeedMore { .. } => ActiveBodyStep::NeedMore,
                    ChunkedFeedResult::Complete { consumed } => ActiveBodyStep::Complete {
                        trailing_offset: consumed,
                    },
                    ChunkedFeedResult::Invalid => ActiveBodyStep::Invalid,
                    ChunkedFeedResult::TooLarge => ActiveBodyStep::TooLarge,
                    ChunkedFeedResult::IoError => ActiveBodyStep::IoError,
                }
            }
        }
    }
}

struct PendingFile {
    file: std::fs::File,
    offset: u64,
    remaining: u64,
}

struct Conn {
    stream: ConnStream,
    remote_addr: Option<Arc<str>>,
    gen: u16,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Option<Vec<u8>>,
    write_queue: VecDeque<Vec<u8>>,
    write_pos: usize,
    send_file: Option<PendingFile>,
    state: ConnState,
    state_since: Instant,
    body_activity_since: Instant,
    served_requests: u64,
    keep_alive: bool,
    tls_handshaking: bool,
    reading_body: bool,
    sent_100_continue: bool,
    linger_after_write: bool,
    linger_discarded: usize,
    active_body: Option<ActiveBody>,
    pending_read: bool,
    stream_done: bool,
    stream_ctrl: Option<Arc<StreamControl>>,
    h2: Option<Box<H2Conn>>,
    h2_write_credits: Vec<(Arc<StreamControl>, usize)>,
    proxy_mode: ProxyProtocolMode,
    pending_tls: Option<Arc<ServerConfig>>,
    h3_port: u16,
}

impl Conn {
    #[allow(clippy::too_many_arguments)]
    fn new(
        stream: ConnStream,
        remote_addr: Option<Arc<str>>,
        proxy_mode: ProxyProtocolMode,
        pending_tls: Option<Arc<ServerConfig>>,
        h3_port: u16,
        gen: u16,
        read_buf: Vec<u8>,
        now: Instant,
    ) -> Self {
        let initial_state = if proxy_mode == ProxyProtocolMode::Off {
            ConnState::Reading
        } else {
            ConnState::ProxyProtocol
        };
        let tls_handshaking = proxy_mode == ProxyProtocolMode::Off && stream.is_handshaking();
        Self {
            stream,
            remote_addr,
            gen,
            read_buf,
            read_pos: 0,
            write_buf: None,
            write_queue: VecDeque::new(),
            write_pos: 0,
            send_file: None,
            state: initial_state,
            state_since: now,
            body_activity_since: now,
            served_requests: 0,
            keep_alive: true,
            tls_handshaking,
            reading_body: false,
            sent_100_continue: false,
            linger_after_write: false,
            linger_discarded: 0,
            active_body: None,
            pending_read: false,
            stream_done: false,
            stream_ctrl: None,
            h2: None,
            h2_write_credits: Vec::new(),
            proxy_mode,
            pending_tls,
            h3_port,
        }
    }
}

struct ShardRunner {
    shard_id: usize,
    poll: Poll,
    events: Events,
    handle: Arc<IoShardHandle>,
    server: Arc<ServerState>,
    conns: Vec<Option<Conn>>,
    gens: Vec<u16>,
    free_ids: Vec<usize>,
    ready_queue: VecDeque<usize>,
    active_conns: usize,
    scratch_read_buf: Box<[u8; MAX_READ_CHUNK]>,
    to_read: Vec<usize>,
    to_write: Vec<usize>,
    to_close: Vec<usize>,
    to_timeout_408: Vec<usize>,
    to_timeout_504: Vec<usize>,
    to_flush_h2: Vec<usize>,
    to_mark_readable: Vec<usize>,
    local_bufs: Vec<Vec<u8>>,
    scratch_resps: Vec<ReadyResponse>,
    scratch_new_conns: Vec<NewConn>,
    shutdown_deadline: Option<Instant>,
    sweep_interval: Option<Duration>,
    next_sweep: Instant,
}

fn compute_sweep_interval(server: &ServerState) -> Option<Duration> {
    let mut min_ms = u64::MAX;
    for &ms in &[
        server.limits.tls_handshake_timeout_ms,
        server.limits.header_timeout_ms,
        server.limits.body_timeout_ms,
        server.limits.keepalive_timeout_ms,
        server.limits.request_timeout_ms,
    ] {
        if ms > 0 && ms < min_ms {
            min_ms = ms;
        }
    }
    if min_ms == u64::MAX {
        Some(Duration::from_millis(125))
    } else {
        let step_ms = (min_ms / 4).clamp(5, 250);
        Some(Duration::from_millis(step_ms))
    }
}

pub fn run_io_shard(
    shard_id: usize,
    poll: Poll,
    handle: Arc<IoShardHandle>,
    server: Arc<ServerState>,
) {
    let sweep_interval = compute_sweep_interval(&server);
    let now = Instant::now();
    let mut runner = ShardRunner {
        shard_id,
        poll,
        events: Events::with_capacity(512),
        handle,
        server,
        conns: Vec::with_capacity(512),
        gens: Vec::with_capacity(512),
        free_ids: Vec::with_capacity(64),
        ready_queue: VecDeque::with_capacity(128),
        active_conns: 0,
        scratch_read_buf: Box::new([0u8; MAX_READ_CHUNK]),
        to_read: Vec::with_capacity(128),
        to_write: Vec::with_capacity(128),
        to_close: Vec::with_capacity(32),
        to_timeout_408: Vec::with_capacity(32),
        to_timeout_504: Vec::with_capacity(32),
        to_flush_h2: Vec::with_capacity(32),
        to_mark_readable: Vec::with_capacity(64),
        local_bufs: Vec::with_capacity(MAX_LOCAL_BUFS),
        scratch_resps: Vec::with_capacity(128),
        scratch_new_conns: Vec::with_capacity(64),
        shutdown_deadline: None,
        sweep_interval,
        next_sweep: now + sweep_interval.unwrap_or_else(|| Duration::from_secs(60)),
    };
    runner.run_loop();
}

impl ShardRunner {
    #[inline]
    fn take_buf(&mut self) -> Vec<u8> {
        self.local_bufs
            .pop()
            .unwrap_or_else(|| self.server.buffer_pool.take())
    }

    #[inline]
    fn put_buf(&mut self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > MAX_RETAINED_CAP {
            return;
        }
        buf.clear();
        if self.local_bufs.len() < MAX_LOCAL_BUFS {
            self.local_bufs.push(buf);
        } else {
            self.server.buffer_pool.put(buf);
        }
    }

    fn run_loop(&mut self) {
        loop {
            self.drain_hijacks();
            self.drain_input_resumes();
            self.drain_responses();

            let shutdown = self.server.shards_shutdown.load(Ordering::Acquire);
            if shutdown {
                if self.server.immediate_halt.load(Ordering::Acquire) {
                    self.discard_inbox_and_idle();
                    self.close_all_conns();
                    break;
                }
                if self.shutdown_deadline.is_none() {
                    self.shutdown_deadline = Some(
                        Instant::now()
                            + Duration::from_millis(self.server.limits.shutdown_timeout_ms),
                    );
                }
                self.accept_new_conns();
                self.drain_ready();
                self.discard_inbox_and_idle();
                if self.active_conns == 0 {
                    break;
                }
                if self
                    .shutdown_deadline
                    .is_some_and(|dl| Instant::now() >= dl)
                {
                    self.close_all_conns();
                    break;
                }
            } else {
                self.accept_new_conns();
                self.drain_ready();
                if let Some(interval) = self.sweep_interval {
                    let now = Instant::now();
                    if now >= self.next_sweep {
                        self.sweep_timeouts(now);
                        self.server.sync_shared_slot();
                        self.next_sweep = now + interval;
                    }
                }
            }

            let mut timeout = if !self.ready_queue.is_empty() {
                Some(Duration::ZERO)
            } else if shutdown {
                Some(Duration::from_millis(10))
            } else if let Some(interval) = self.sweep_interval {
                Some(Duration::from_millis(50).min(interval))
            } else {
                Some(Duration::from_millis(50))
            };

            if timeout != Some(Duration::ZERO) {
                self.handle.sleeping.store(true, Ordering::SeqCst);
                if self.handle.pending.load(Ordering::SeqCst) > 0
                    || self.server.shards_shutdown.load(Ordering::SeqCst)
                {
                    self.handle.sleeping.store(false, Ordering::Release);
                    timeout = Some(Duration::ZERO);
                }
            }

            if let Err(e) = self.poll.poll(&mut self.events, timeout) {
                if e.kind() != ErrorKind::Interrupted {
                    break;
                }
            }
            self.handle.sleeping.store(false, Ordering::Release);

            self.drain_hijacks();
            self.drain_input_resumes();
            self.drain_responses();
            self.process_events();
            self.server.sync_shared_slot();
        }
    }

    fn drain_input_resumes(&mut self) {
        let mut msgs: Vec<InputResume> = Vec::new();
        {
            let mut inbox = self.handle.input_resume_inbox.lock();
            if !inbox.is_empty() {
                msgs.extend(inbox.drain(..));
            }
        }
        let count = msgs.len();
        if count == 0 {
            return;
        }
        self.handle.pending.fetch_sub(count, Ordering::SeqCst);
        for msg in msgs {
            let valid = self
                .conns
                .get(msg.conn_id)
                .and_then(|c| c.as_ref())
                .is_some_and(|c| c.gen == msg.gen);
            if !valid {
                continue;
            }
            if msg.h2_stream_id != 0 {
                if let Some(conn) = self.conns[msg.conn_id].as_mut() {
                    if conn.state == ConnState::H2 {
                        if let Some(ref mut h2) = conn.h2 {
                            h2.replenish_stream_input(msg.h2_stream_id, msg.credit);
                        }
                    }
                }
                self.flush_h2_conn(msg.conn_id);
            } else if self.conns[msg.conn_id]
                .as_ref()
                .is_some_and(|c| c.active_body.as_ref().is_some_and(|ab| ab.stream.is_some()))
            {
                self.ready_queue.push_back(msg.conn_id);
            }
        }
    }

    fn drain_hijacks(&mut self) {
        let mut reqs: Vec<HijackRequest> = Vec::new();
        {
            let mut inbox = self.handle.hijack_inbox.lock();
            if inbox.is_empty() {
                return;
            }
            reqs.extend(inbox.drain(..));
        }
        self.handle.pending.fetch_sub(reqs.len(), Ordering::SeqCst);

        for req in reqs {
            let result = {
                let valid = self
                    .conns
                    .get(req.conn_id)
                    .and_then(|c| c.as_ref())
                    .is_some_and(|c| c.gen == req.gen && c.state == ConnState::InFlight);
                if valid {
                    let mut conn = self.conns[req.conn_id].take().unwrap();
                    self.server
                        .stats
                        .in_flight_requests
                        .fetch_sub(1, Ordering::Relaxed);
                    let _ = self.poll.registry().deregister(&mut conn.stream);
                    let leftover = if conn.read_pos < conn.read_buf.len() {
                        conn.read_buf[conn.read_pos..].to_vec()
                    } else {
                        Vec::new()
                    };
                    self.put_buf(conn.read_buf);
                    if let Some(wb) = conn.write_buf {
                        self.put_buf(wb);
                    }
                    for wb in conn.write_queue.drain(..) {
                        self.put_buf(wb);
                    }
                    self.free_ids.push(req.conn_id);
                    self.active_conns = self.active_conns.saturating_sub(1);
                    self.handle.active_conns.fetch_sub(1, Ordering::Relaxed);
                    #[cfg(unix)]
                    match conn.stream.into_hijacked_fd() {
                        Ok((fd, is_unix)) => Ok(HijackResult {
                            fd,
                            is_unix,
                            leftover,
                        }),
                        Err(_) => Err(()),
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = leftover;
                        Err(())
                    }
                } else {
                    Err(())
                }
            };
            let (lock, cv) = &*req.reply;
            *lock.lock() = Some(result);
            cv.notify_one();
        }
    }

    fn discard_inbox_and_idle(&mut self) {
        self.drain_hijacks();
        self.drain_input_resumes();
        let now = Instant::now();
        let grace = Duration::from_millis(50);
        for conn_id in 0..self.conns.len() {
            let mut close_now = false;
            let mut flush_h2 = false;
            match self.conns[conn_id].as_mut() {
                Some(c) if c.state == ConnState::LingeringClose => {
                    close_now = true;
                }
                Some(c) if c.state == ConnState::Reading => {
                    close_now = !c.reading_body
                        && c.active_body.is_none()
                        && c.read_pos >= c.read_buf.len()
                        && (c.served_requests > 0 || now.duration_since(c.state_since) >= grace);
                }
                Some(c) if c.state == ConnState::H2 => {
                    if let Some(ref mut h2) = c.h2 {
                        let idle_ready = h2.in_flight_count() == 0
                            && (c.served_requests > 0
                                || now.duration_since(c.state_since) >= grace);
                        if idle_ready {
                            if !h2.is_closed() {
                                h2.send_goaway(ERR_NO_ERROR);
                                flush_h2 = true;
                            } else if h2.has_outbound()
                                || c.write_buf.is_some()
                                || !c.write_queue.is_empty()
                                || c.stream.wants_write()
                            {
                                flush_h2 = true;
                            } else {
                                close_now = true;
                            }
                        }
                    } else {
                        close_now = true;
                    }
                }
                _ => {}
            }
            if flush_h2 {
                self.flush_h2_conn(conn_id);
            } else if close_now {
                self.close_conn(conn_id);
            }
        }
    }

    fn close_all_conns(&mut self) {
        for conn_id in 0..self.conns.len() {
            if self.conns[conn_id].is_some() {
                self.close_conn(conn_id);
            }
        }
    }

    fn accept_new_conns(&mut self) {
        let mut drained = std::mem::take(&mut self.scratch_new_conns);
        drained.clear();
        {
            let mut inbox = self.handle.new_conns.lock();
            if !inbox.is_empty() {
                drained.extend(inbox.drain(..));
            }
        }
        let drained_count = drained.len();
        if drained_count > 0 {
            let now = Instant::now();
            self.handle
                .pending
                .fetch_sub(drained_count, Ordering::SeqCst);
            for nc in drained.drain(..) {
                let (conn_id, gen) = if let Some(id) = self.free_ids.pop() {
                    let g = self.gens[id].wrapping_add(1);
                    self.gens[id] = g;
                    (id, g)
                } else {
                    let id = self.conns.len();
                    self.conns.push(None);
                    self.gens.push(1);
                    (id, 1)
                };
                let read_buf = self.take_buf();
                let mut conn = Conn::new(
                    nc.stream,
                    nc.remote_addr,
                    nc.proxy_mode,
                    nc.pending_tls,
                    nc.h3_port,
                    gen,
                    read_buf,
                    now,
                );
                if self
                    .poll
                    .registry()
                    .register(&mut conn.stream, Token(conn_id), Interest::READABLE)
                    .is_ok()
                {
                    self.conns[conn_id] = Some(conn);
                    self.active_conns += 1;
                    self.ready_queue.push_back(conn_id);
                } else {
                    self.put_buf(conn.read_buf);
                    self.free_ids.push(conn_id);
                    self.handle.active_conns.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        self.scratch_new_conns = drained;
    }

    fn drain_responses(&mut self) {
        let mut resps = std::mem::take(&mut self.scratch_resps);
        resps.clear();
        {
            let mut inbox = self.handle.resp_inbox.lock();
            if !inbox.is_empty() {
                resps.extend(inbox.drain(..));
            }
        }
        let count = resps.len();
        if count > 0 {
            self.handle.pending.fetch_sub(count, Ordering::SeqCst);
            for resp in resps.drain(..) {
                if resp.abort {
                    self.server
                        .stats
                        .responses_aborted
                        .fetch_add(1, Ordering::Relaxed);
                }
                let state_opt = self
                    .conns
                    .get(resp.conn_id)
                    .and_then(|c| c.as_ref())
                    .filter(|c| c.gen == resp.gen)
                    .map(|c| c.state);

                match state_opt {
                    Some(ConnState::H2) if resp.h2_stream_id != 0 => {
                        let sid = resp.h2_stream_id;
                        let resp_buf = resp.buf;
                        let is_abort = resp.abort;
                        let is_final = resp.is_final;
                        let h2_head = resp.h2_head;
                        let h2_trailers = resp.h2_trailers;
                        let stream_ctrl = resp.stream_ctrl;
                        let finished_in_flight = if let Some(conn) =
                            self.conns[resp.conn_id].as_mut()
                        {
                            conn.state_since = Instant::now();
                            if let Some(ref mut h2) = conn.h2 {
                                if is_abort {
                                    if let Some(ctrl) = stream_ctrl {
                                        ctrl.mark_closed();
                                    }
                                    if h2.has_active_stream(sid) {
                                        h2.send_rst_stream(sid, ERR_INTERNAL_ERROR);
                                    }
                                    h2.mark_stream_done(sid)
                                } else if let Some(head) = h2_head {
                                    h2.send_response_with_trailers(
                                        sid,
                                        head.status,
                                        &head.headers,
                                        &resp_buf,
                                        is_final,
                                        stream_ctrl,
                                        h2_trailers,
                                    );
                                    if is_final {
                                        h2.mark_stream_done(sid)
                                    } else {
                                        false
                                    }
                                } else if let Some(trailers) = h2_trailers.filter(|_| is_final) {
                                    if !resp_buf.is_empty() {
                                        h2.send_data(sid, &resp_buf, false);
                                    }
                                    h2.send_trailers(sid, trailers);
                                    h2.mark_stream_done(sid)
                                } else {
                                    h2.send_data(sid, &resp_buf, is_final);
                                    if is_final {
                                        h2.mark_stream_done(sid)
                                    } else {
                                        false
                                    }
                                }
                            } else {
                                if let Some(ctrl) = stream_ctrl {
                                    ctrl.mark_closed();
                                }
                                false
                            }
                        } else {
                            if let Some(ctrl) = stream_ctrl {
                                ctrl.mark_closed();
                            }
                            false
                        };
                        if finished_in_flight {
                            self.server
                                .stats
                                .in_flight_requests
                                .fetch_sub(1, Ordering::Relaxed);
                        }
                        self.put_buf(resp_buf);
                        self.flush_h2_conn(resp.conn_id);
                    }
                    Some(ConnState::InFlight) if resp.abort => {
                        self.put_buf(resp.buf);
                        self.close_conn(resp.conn_id);
                    }
                    Some(ConnState::InFlight) if resp.is_final => {
                        self.server
                            .stats
                            .in_flight_requests
                            .fetch_sub(1, Ordering::Relaxed);
                        let send_file = resp.file.and_then(|(file, remaining)| {
                            (remaining > 0).then_some(PendingFile {
                                file,
                                offset: 0,
                                remaining,
                            })
                        });
                        let old = {
                            let conn = self.conns[resp.conn_id].as_mut().unwrap();
                            conn.state = ConnState::Writing;
                            conn.state_since = Instant::now();
                            conn.send_file = send_file;
                            let prev = if conn.write_buf.is_some() {
                                conn.write_queue.push_back(resp.buf);
                                None
                            } else {
                                let prev = conn.write_buf.replace(resp.buf);
                                conn.write_pos = 0;
                                prev
                            };
                            conn.keep_alive = if conn.active_body.is_some() {
                                false
                            } else {
                                resp.keep_alive
                            };
                            prev
                        };
                        if let Some(old_buf) = old {
                            self.put_buf(old_buf);
                        }
                        self.finish_write_or_arm(resp.conn_id);
                    }
                    Some(ConnState::InFlight) => {
                        let resp_buf = resp.buf;
                        let (old, empty_to_recycle) = {
                            let conn = self.conns[resp.conn_id].as_mut().unwrap();
                            conn.state = ConnState::Streaming;
                            conn.state_since = Instant::now();
                            conn.stream_done = false;
                            conn.keep_alive = resp.keep_alive;
                            conn.stream_ctrl = resp.stream_ctrl;
                            if resp_buf.is_empty() {
                                (None, Some(resp_buf))
                            } else if conn.write_buf.is_some() {
                                conn.write_queue.push_back(resp_buf);
                                (None, None)
                            } else {
                                conn.write_pos = 0;
                                (conn.write_buf.replace(resp_buf), None)
                            }
                        };
                        if let Some(b) = empty_to_recycle {
                            self.put_buf(b);
                        }
                        if let Some(old_buf) = old {
                            self.put_buf(old_buf);
                        }
                        self.flush_streaming_conn(resp.conn_id);
                    }
                    Some(ConnState::Streaming) if resp.abort => {
                        self.put_buf(resp.buf);
                        self.close_conn(resp.conn_id);
                    }
                    Some(ConnState::Streaming) => {
                        let resp_buf = resp.buf;
                        let empty_to_recycle = {
                            let conn = self.conns[resp.conn_id].as_mut().unwrap();
                            conn.state_since = Instant::now();
                            if resp.is_final {
                                conn.stream_done = true;
                                conn.keep_alive = if conn.active_body.is_some() {
                                    false
                                } else {
                                    resp.keep_alive
                                };
                            }
                            if resp_buf.is_empty() {
                                Some(resp_buf)
                            } else {
                                if conn.write_buf.is_none() {
                                    conn.write_buf = Some(resp_buf);
                                    conn.write_pos = 0;
                                } else {
                                    conn.write_queue.push_back(resp_buf);
                                }
                                None
                            }
                        };
                        if let Some(b) = empty_to_recycle {
                            self.put_buf(b);
                        }
                        self.flush_streaming_conn(resp.conn_id);
                    }
                    _ => {
                        if let Some(ctrl) = resp.stream_ctrl {
                            ctrl.mark_closed();
                        }
                        self.put_buf(resp.buf);
                    }
                }
            }
        }
        self.scratch_resps = resps;
    }

    fn process_events(&mut self) {
        self.to_read.clear();
        self.to_write.clear();
        self.to_close.clear();
        self.to_mark_readable.clear();

        for event in self.events.iter() {
            let token = event.token();
            if token == WAKER_TOKEN {
                continue;
            }
            let conn_id = token.0;
            let Some(conn) = self.conns.get(conn_id).and_then(|c| c.as_ref()) else {
                continue;
            };
            if event.is_error() || (conn.state == ConnState::Streaming && event.is_write_closed()) {
                self.to_close.push(conn_id);
                continue;
            }
            if (event.is_writable() || event.is_write_closed())
                && (conn.state == ConnState::Writing
                    || conn.state == ConnState::Streaming
                    || conn.state == ConnState::H2
                    || conn.write_buf.is_some()
                    || conn.stream.wants_write())
            {
                self.to_write.push(conn_id);
            }
            if event.is_readable() || event.is_read_closed() {
                let has_streaming_input = conn
                    .active_body
                    .as_ref()
                    .is_some_and(|ab| ab.stream.is_some());
                if has_streaming_input
                    || conn.state == ConnState::ProxyProtocol
                    || conn.state == ConnState::Reading
                    || conn.state == ConnState::H2
                    || conn.state == ConnState::LingeringClose
                {
                    self.to_read.push(conn_id);
                } else {
                    // Preserve edge-triggered (EPOLLET) readability while InFlight or Writing.
                    self.to_mark_readable.push(conn_id);
                }
            }
        }

        for i in 0..self.to_mark_readable.len() {
            let conn_id = self.to_mark_readable[i];
            if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
                conn.pending_read = true;
            }
        }
        for i in 0..self.to_close.len() {
            self.close_conn(self.to_close[i]);
        }
        for i in 0..self.to_write.len() {
            self.flush_writing_conn(self.to_write[i]);
        }
        for i in 0..self.to_read.len() {
            self.handle_readable(self.to_read[i]);
        }
    }

    fn drain_ready(&mut self) {
        while let Some(conn_id) = self.ready_queue.pop_front() {
            self.handle_readable(conn_id);
        }
    }

    fn close_conn(&mut self, conn_id: usize) {
        if let Some(slot) = self.conns.get_mut(conn_id) {
            if let Some(mut conn) = slot.take() {
                if let Some(mut h2) = conn.h2.take() {
                    let h2_in_flight = h2.in_flight_count();
                    h2.signal_all_closed();
                    if h2_in_flight > 0 {
                        self.server
                            .stats
                            .in_flight_requests
                            .fetch_sub(h2_in_flight, Ordering::Relaxed);
                    }
                }
                if conn.state == ConnState::InFlight || conn.state == ConnState::Streaming {
                    self.server
                        .stats
                        .in_flight_requests
                        .fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(ctrl) = conn.stream_ctrl.take() {
                    ctrl.mark_closed();
                }
                for (ctrl, _) in conn.h2_write_credits.drain(..) {
                    ctrl.mark_closed();
                }
                conn.send_file = None;
                if let Some(mut ab) = conn.active_body.take() {
                    if let Some(bs) = ab.stream.take() {
                        bs.fail(InputStreamError::Aborted);
                    }
                    if let Some(hb) = ab.header_buf.take() {
                        self.put_buf(hb);
                    }
                }
                conn.stream.send_close_notify();
                let _ = self.poll.registry().deregister(&mut conn.stream);
                self.put_buf(conn.read_buf);
                if let Some(wb) = conn.write_buf {
                    self.put_buf(wb);
                }
                for wb in conn.write_queue.drain(..) {
                    self.put_buf(wb);
                }
                self.free_ids.push(conn_id);
                self.active_conns = self.active_conns.saturating_sub(1);
                self.handle.active_conns.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn sweep_timeouts(&mut self, now: Instant) {
        if self.active_conns == 0 {
            return;
        }
        let tls_handshake_ms = self.server.limits.tls_handshake_timeout_ms;
        let header_ms = self.server.limits.header_timeout_ms;
        let body_ms = self.server.limits.body_timeout_ms;
        let keepalive_ms = self.server.limits.keepalive_timeout_ms;
        let request_ms = self.server.limits.request_timeout_ms;
        self.to_close.clear();
        self.to_timeout_408.clear();
        self.to_timeout_504.clear();
        self.to_flush_h2.clear();

        for (conn_id, slot) in self.conns.iter_mut().enumerate() {
            let Some(conn) = slot.as_mut() else {
                continue;
            };
            let elapsed_ms = now.saturating_duration_since(conn.state_since).as_millis() as u64;
            match conn.state {
                ConnState::ProxyProtocol => {
                    let timeout_ms = if conn.pending_tls.is_some() && tls_handshake_ms > 0 {
                        tls_handshake_ms
                    } else {
                        header_ms
                    };
                    if timeout_ms > 0 && elapsed_ms >= timeout_ms {
                        self.to_close.push(conn_id);
                    }
                }
                ConnState::Reading => {
                    if conn.tls_handshaking {
                        if tls_handshake_ms > 0 && elapsed_ms >= tls_handshake_ms {
                            self.to_close.push(conn_id);
                        }
                        continue;
                    }
                    let is_idle_keepalive = !conn.reading_body
                        && conn.served_requests > 0
                        && conn.read_pos >= conn.read_buf.len();
                    if is_idle_keepalive {
                        if keepalive_ms > 0 && elapsed_ms >= keepalive_ms {
                            self.to_close.push(conn_id);
                        }
                    } else if conn.reading_body {
                        if body_ms > 0 && elapsed_ms >= body_ms {
                            self.to_timeout_408.push(conn_id);
                        }
                    } else if header_ms > 0 && elapsed_ms >= header_ms {
                        self.to_timeout_408.push(conn_id);
                    }
                }
                ConnState::InFlight => {
                    if body_ms > 0
                        && conn
                            .active_body
                            .as_ref()
                            .and_then(|ab| ab.stream.as_ref())
                            .is_some_and(|bs| !bs.is_paused() && !bs.is_closed_by_reader())
                        && (now
                            .saturating_duration_since(conn.body_activity_since)
                            .as_millis() as u64)
                            >= body_ms
                    {
                        if let Some(mut ab) = conn.active_body.take() {
                            if let Some(bs) = ab.stream.take() {
                                bs.fail(InputStreamError::Timeout);
                            }
                        }
                        conn.keep_alive = false;
                    }
                    if request_ms > 0 && elapsed_ms >= request_ms {
                        self.to_timeout_504.push(conn_id);
                    }
                }
                ConnState::Streaming => {
                    if body_ms > 0
                        && conn
                            .active_body
                            .as_ref()
                            .and_then(|ab| ab.stream.as_ref())
                            .is_some_and(|bs| !bs.is_paused() && !bs.is_closed_by_reader())
                        && (now
                            .saturating_duration_since(conn.body_activity_since)
                            .as_millis() as u64)
                            >= body_ms
                    {
                        if let Some(mut ab) = conn.active_body.take() {
                            if let Some(bs) = ab.stream.take() {
                                bs.fail(InputStreamError::Timeout);
                            }
                        }
                        conn.keep_alive = false;
                    }
                    if request_ms > 0 && elapsed_ms >= request_ms {
                        self.server
                            .stats
                            .requests_timed_out
                            .fetch_add(1, Ordering::Relaxed);
                        self.to_close.push(conn_id);
                    }
                }
                ConnState::H2 => {
                    let Some(ref mut h2) = conn.h2 else {
                        continue;
                    };
                    let outcome = h2.sweep_timeouts(now, header_ms, body_ms, request_ms);
                    let timed_out_total = outcome.body_timeouts
                        + outcome.request_timeouts
                        + usize::from(outcome.header_timed_out);
                    if timed_out_total > 0 {
                        self.server
                            .stats
                            .requests_timed_out
                            .fetch_add(timed_out_total as u64, Ordering::Relaxed);
                    }
                    if outcome.request_timeouts > 0 {
                        self.server
                            .stats
                            .in_flight_requests
                            .fetch_sub(outcome.request_timeouts, Ordering::Relaxed);
                    }
                    if outcome.close_conn {
                        if h2.has_outbound() {
                            self.to_flush_h2.push(conn_id);
                        } else {
                            self.to_close.push(conn_id);
                        }
                    } else if outcome.body_timeouts > 0 || outcome.request_timeouts > 0 {
                        self.to_flush_h2.push(conn_id);
                    } else {
                        let idle = h2.in_flight_count() == 0
                            && !h2.has_pending_body()
                            && h2.preface_received()
                            && !h2.has_continuing();
                        if idle && keepalive_ms > 0 && elapsed_ms >= keepalive_ms {
                            self.to_close.push(conn_id);
                        }
                    }
                }
                ConnState::LingeringClose => {
                    if elapsed_ms >= 500 {
                        self.to_close.push(conn_id);
                    }
                }
                ConnState::Writing => {}
            }
        }

        for i in 0..self.to_close.len() {
            self.close_conn(self.to_close[i]);
        }
        for i in 0..self.to_flush_h2.len() {
            let cid = self.to_flush_h2[i];
            self.flush_h2_conn(cid);
        }
        for i in 0..self.to_timeout_408.len() {
            let cid = self.to_timeout_408[i];
            self.server
                .stats
                .requests_timed_out
                .fetch_add(1, Ordering::Relaxed);
            self.send_error_and_close(cid, ParseError::RequestTimeout);
        }
        for i in 0..self.to_timeout_504.len() {
            let cid = self.to_timeout_504[i];
            self.server
                .stats
                .requests_timed_out
                .fetch_add(1, Ordering::Relaxed);
            self.send_error_and_close(cid, ParseError::GatewayTimeout);
        }
    }

    fn flush_streaming_conn(&mut self, conn_id: usize) {
        loop {
            let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                return;
            };
            if conn.state != ConnState::Streaming {
                return;
            }
            let (write_res, written) = flush_conn_write(conn);
            if written > 0 {
                if let Some(ref ctrl) = conn.stream_ctrl {
                    ctrl.on_bytes_flushed(written);
                }
            }
            match write_res {
                Ok(true) => {
                    let recycled = conn.write_buf.take();
                    conn.write_pos = 0;
                    let next = conn.write_queue.pop_front();
                    if let Some(next_buf) = next {
                        conn.write_buf = Some(next_buf);
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        continue;
                    }
                    if let Some(wb) = recycled {
                        self.put_buf(wb);
                    }
                    let conn = self.conns[conn_id].as_mut().unwrap();
                    match conn.stream.flush_tls() {
                        Ok(true) => {}
                        Ok(false) => {
                            let _ = self.poll.registry().reregister(
                                &mut conn.stream,
                                Token(conn_id),
                                Interest::READABLE | Interest::WRITABLE,
                            );
                            return;
                        }
                        Err(_) => {
                            self.close_conn(conn_id);
                            return;
                        }
                    }
                    if conn.stream_done {
                        self.server
                            .stats
                            .in_flight_requests
                            .fetch_sub(1, Ordering::Relaxed);
                        conn.state = ConnState::Reading;
                        conn.reading_body = false;
                        conn.sent_100_continue = false;
                        conn.stream_done = false;
                        conn.stream_ctrl = None;
                        if !conn.keep_alive || self.server.shards_shutdown.load(Ordering::Relaxed) {
                            self.close_conn(conn_id);
                            return;
                        }
                        conn.state_since = Instant::now();
                        let _ = self.poll.registry().reregister(
                            &mut conn.stream,
                            Token(conn_id),
                            Interest::READABLE,
                        );
                        if conn.read_pos < conn.read_buf.len() || conn.pending_read {
                            conn.pending_read = false;
                            self.ready_queue.push_back(conn_id);
                        }
                        return;
                    }
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE,
                    );
                    return;
                }
                Ok(false) => {
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE | Interest::WRITABLE,
                    );
                    return;
                }
                Err(()) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
    }

    fn flush_writing_conn(&mut self, conn_id: usize) {
        let state = match self.conns.get(conn_id).and_then(|c| c.as_ref()) {
            Some(c) => c.state,
            None => return,
        };
        if state == ConnState::Streaming {
            self.flush_streaming_conn(conn_id);
            return;
        }
        if state == ConnState::H2 {
            self.flush_h2_conn(conn_id);
            return;
        }
        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.state == ConnState::Reading || conn.state == ConnState::InFlight {
            if conn.write_buf.is_some() || conn.stream.wants_write() {
                match flush_conn_write(conn).0 {
                    Ok(true) => {
                        let recycled = conn.write_buf.take();
                        conn.write_pos = 0;
                        let _ = self.poll.registry().reregister(
                            &mut conn.stream,
                            Token(conn_id),
                            Interest::READABLE,
                        );
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                    }
                    Ok(false) => {}
                    Err(()) => self.close_conn(conn_id),
                }
            }
            return;
        }
        if conn.state != ConnState::Writing {
            return;
        }
        loop {
            let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                return;
            };
            if conn.state != ConnState::Writing {
                return;
            }
            match flush_conn_write(conn).0 {
                Ok(true) => {
                    let recycled = conn.write_buf.take();
                    conn.write_pos = 0;
                    if let Some(next_buf) = conn.write_queue.pop_front() {
                        conn.write_buf = Some(next_buf);
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        continue;
                    }
                    if conn.linger_after_write {
                        conn.linger_after_write = false;
                        conn.stream.shutdown_write();
                        conn.state = ConnState::LingeringClose;
                        conn.state_since = Instant::now();
                        conn.linger_discarded = 0;
                        conn.read_buf.clear();
                        conn.read_pos = 0;
                        let _ = self.poll.registry().reregister(
                            &mut conn.stream,
                            Token(conn_id),
                            Interest::READABLE,
                        );
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        return;
                    }
                    if !conn.keep_alive || self.server.shards_shutdown.load(Ordering::Relaxed) {
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        self.close_conn(conn_id);
                        return;
                    }
                    conn.state = ConnState::Reading;
                    conn.reading_body = false;
                    conn.sent_100_continue = false;
                    conn.state_since = Instant::now();
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE,
                    );
                    if conn.read_pos < conn.read_buf.len() || conn.pending_read {
                        conn.pending_read = false;
                        self.ready_queue.push_back(conn_id);
                    }
                    if let Some(wb) = recycled {
                        self.put_buf(wb);
                    }
                    return;
                }
                Ok(false) => return,
                Err(()) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
    }

    fn finish_write_or_arm(&mut self, conn_id: usize) {
        loop {
            let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                return;
            };
            match flush_conn_write(conn).0 {
                Ok(true) => {
                    let recycled = conn.write_buf.take();
                    conn.write_pos = 0;
                    if let Some(next_buf) = conn.write_queue.pop_front() {
                        conn.write_buf = Some(next_buf);
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        continue;
                    }
                    if !conn.keep_alive || self.server.shards_shutdown.load(Ordering::Relaxed) {
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        self.close_conn(conn_id);
                        return;
                    }
                    conn.state = ConnState::Reading;
                    conn.reading_body = false;
                    conn.sent_100_continue = false;
                    conn.state_since = Instant::now();
                    if conn.read_pos < conn.read_buf.len() || conn.pending_read {
                        conn.pending_read = false;
                        self.ready_queue.push_back(conn_id);
                    }
                    if let Some(wb) = recycled {
                        self.put_buf(wb);
                    }
                    return;
                }
                Ok(false) => {
                    conn.state = ConnState::Writing;
                    conn.state_since = Instant::now();
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE | Interest::WRITABLE,
                    );
                    return;
                }
                Err(()) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
    }

    fn send_error_and_close(&mut self, conn_id: usize, err: ParseError) {
        let mut wb = self.take_buf();
        wb.clear();
        write_error_response(err, &mut wb);
        if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
            let recycled_hb = conn.active_body.take().and_then(|mut ab| {
                if let Some(bs) = ab.stream.take() {
                    bs.fail(InputStreamError::Aborted);
                }
                ab.header_buf.take()
            });
            conn.write_buf = Some(wb);
            conn.write_pos = 0;
            conn.keep_alive = false;
            let _ = flush_conn_write(conn).0;
            if let Some(hb) = recycled_hb {
                self.put_buf(hb);
            }
        } else {
            self.put_buf(wb);
        }
        self.close_conn(conn_id);
    }

    fn send_error_and_linger(&mut self, conn_id: usize, err: ParseError) {
        let mut wb = self.take_buf();
        wb.clear();
        write_error_response(err, &mut wb);
        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
            self.put_buf(wb);
            return;
        };
        let recycled_hb = conn.active_body.take().and_then(|mut ab| {
            if let Some(bs) = ab.stream.take() {
                bs.fail(InputStreamError::Aborted);
            }
            ab.header_buf.take()
        });
        conn.reading_body = false;
        conn.keep_alive = false;
        let prev_wb = conn.write_buf.replace(wb);
        conn.write_pos = 0;
        if let Some(hb) = recycled_hb {
            self.put_buf(hb);
        }
        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
            if let Some(b) = prev_wb {
                self.put_buf(b);
            }
            return;
        };
        match flush_conn_write(conn).0 {
            Ok(true) => {
                let done_wb = conn.write_buf.take();
                conn.write_pos = 0;
                conn.linger_after_write = false;
                conn.stream.shutdown_write();
                conn.state = ConnState::LingeringClose;
                conn.state_since = Instant::now();
                conn.linger_discarded = 0;
                conn.read_buf.clear();
                conn.read_pos = 0;
                let _ = self.poll.registry().reregister(
                    &mut conn.stream,
                    Token(conn_id),
                    Interest::READABLE,
                );
                if let Some(b) = prev_wb {
                    self.put_buf(b);
                }
                if let Some(b) = done_wb {
                    self.put_buf(b);
                }
            }
            Ok(false) => {
                conn.state = ConnState::Writing;
                conn.linger_after_write = true;
                conn.state_since = Instant::now();
                let _ = self.poll.registry().reregister(
                    &mut conn.stream,
                    Token(conn_id),
                    Interest::READABLE | Interest::WRITABLE,
                );
                if let Some(b) = prev_wb {
                    self.put_buf(b);
                }
            }
            Err(()) => {
                if let Some(b) = prev_wb {
                    self.put_buf(b);
                }
                self.close_conn(conn_id);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_head_and_body(
        &mut self,
        conn_id: usize,
        head: ParsedHead,
        header_buf: Vec<u8>,
        body_span: ferrox_core::dispatch::Span,
        finished: FinishedBody,
        trailers: Vec<(String, String)>,
        body_stream: Option<Arc<BodyStream>>,
    ) {
        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
            self.put_buf(header_buf);
            return;
        };
        let slice = &header_buf[..head.header_len.min(header_buf.len())];
        let pending_cors = head.origin_span.and_then(|orig| {
            self.server
                .cors
                .evaluate_actual(head.path_info.slice(slice), orig.slice(slice))
        });

        conn.keep_alive = head.keep_alive;
        let is_tls = conn.stream.is_tls();
        let h3_alt_svc_port = if is_tls { conn.h3_port } else { 0 };
        let client_cert_verified = conn.stream.has_verified_client_cert();
        let remote_addr = conn.remote_addr.clone();
        let (decoded_body, body_file) = match finished {
            FinishedBody::Empty => (None, None),
            FinishedBody::Memory(v) => (Some(v), None),
            FinishedBody::File { file, len } => (None, Some((file, len))),
        };

        let parsed_req = ParsedRequest {
            req_id: pack_req_id(self.shard_id, conn.gen, conn_id),
            h2_stream_id: 0,
            enqueued_at_ns: self.server.elapsed_ns(),
            raw_buf: header_buf,
            method: head.method,
            path_info: head.path_info,
            query_string: head.query_string,
            headers: head.headers,
            body: body_span,
            decoded_body,
            body_file,
            body_stream,
            http11: head.http11,
            keep_alive: head.keep_alive,
            is_head: head.is_head,
            is_tls,
            is_h3: false,
            h3_alt_svc_port,
            client_cert_verified,
            remote_addr,
            pending_cors,
            trailers,
        };

        match self.server.dispatcher.try_dispatch(parsed_req) {
            Ok(()) => {
                if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
                    conn.state = ConnState::InFlight;
                    conn.reading_body = false;
                    conn.sent_100_continue = false;
                    conn.state_since = Instant::now();
                    conn.served_requests += 1;
                }
                self.server
                    .stats
                    .requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.server
                    .stats
                    .in_flight_requests
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(rejected) => {
                self.put_buf(rejected.raw_buf);
                self.server
                    .stats
                    .requests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                self.send_error_and_close(conn_id, ParseError::ServiceUnavailable);
            }
        }
    }

    fn handle_active_body_readable(&mut self, conn_id: usize) {
        const MAX_BODY_TURN_BYTES: usize = 256 * 1024;
        let mut turn_bytes = 0usize;
        let mut eof = false;

        loop {
            let read_res = {
                let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                    return;
                };
                conn.pending_read = false;
                conn.stream.read_plain(self.scratch_read_buf.as_mut())
            };
            match read_res {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    turn_bytes += n;
                    let step = {
                        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut())
                        else {
                            return;
                        };
                        conn.state_since = Instant::now();
                        let Some(ref mut active) = conn.active_body else {
                            return;
                        };
                        consume_active_body(active, &self.scratch_read_buf[..n])
                    };
                    match step {
                        ActiveBodyStep::NeedMore => {
                            if turn_bytes >= MAX_BODY_TURN_BYTES {
                                self.ready_queue.push_back(conn_id);
                                return;
                            }
                        }
                        ActiveBodyStep::Complete { trailing_offset } => {
                            let mut active = {
                                let conn = self.conns[conn_id].as_mut().unwrap();
                                let a = conn.active_body.take().unwrap();
                                conn.read_buf.clear();
                                conn.read_pos = 0;
                                if trailing_offset < n {
                                    conn.read_buf.extend_from_slice(
                                        &self.scratch_read_buf[trailing_offset..n],
                                    );
                                }
                                a
                            };
                            let trailers = match active.kind {
                                ActiveBodyKind::Chunked(ref mut dec) => dec.take_trailers(),
                                ActiveBodyKind::Fixed { .. } => Vec::new(),
                            };
                            match active.body.finish() {
                                Ok(finished) => {
                                    self.dispatch_head_and_body(
                                        conn_id,
                                        active.head.take().expect("active head present"),
                                        active
                                            .header_buf
                                            .take()
                                            .expect("active header_buf present"),
                                        ferrox_core::dispatch::Span::empty(),
                                        finished,
                                        trailers,
                                        None,
                                    );
                                }
                                Err(_) => {
                                    if let Some(hb) = active.header_buf.take() {
                                        self.put_buf(hb);
                                    }
                                    self.close_conn(conn_id);
                                }
                            }
                            return;
                        }
                        ActiveBodyStep::Invalid => {
                            let active = self.conns[conn_id]
                                .as_mut()
                                .and_then(|c| c.active_body.take());
                            if let Some(mut a) = active {
                                if let Some(hb) = a.header_buf.take() {
                                    self.put_buf(hb);
                                }
                            }
                            self.send_error_and_close(conn_id, ParseError::BadRequest);
                            return;
                        }
                        ActiveBodyStep::TooLarge => {
                            let active = self.conns[conn_id]
                                .as_mut()
                                .and_then(|c| c.active_body.take());
                            if let Some(mut a) = active {
                                if let Some(hb) = a.header_buf.take() {
                                    self.put_buf(hb);
                                }
                            }
                            self.send_error_and_linger(conn_id, ParseError::ContentTooLarge);
                            return;
                        }
                        ActiveBodyStep::IoError => {
                            let active = self.conns[conn_id]
                                .as_mut()
                                .and_then(|c| c.active_body.take());
                            if let Some(mut a) = active {
                                if let Some(hb) = a.header_buf.take() {
                                    self.put_buf(hb);
                                }
                            }
                            self.close_conn(conn_id);
                            return;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }

        if eof {
            self.close_conn(conn_id);
            return;
        }
        if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
            if conn.write_buf.is_some() || conn.stream.wants_write() {
                let _ = self.poll.registry().reregister(
                    &mut conn.stream,
                    Token(conn_id),
                    Interest::READABLE | Interest::WRITABLE,
                );
            }
        }
    }

    fn handle_streaming_body_readable(&mut self, conn_id: usize) {
        const MAX_BODY_TURN_BYTES: usize = 256 * 1024;
        let paused = self
            .conns
            .get(conn_id)
            .and_then(|c| c.as_ref())
            .is_some_and(|c| {
                c.active_body
                    .as_ref()
                    .and_then(|ab| ab.stream.as_ref())
                    .is_some_and(|bs| bs.is_paused())
            });
        if paused {
            return;
        }

        let mut turn_bytes = 0usize;
        let mut eof = false;

        loop {
            let read_res = {
                let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                    return;
                };
                conn.pending_read = false;
                conn.stream.read_plain(self.scratch_read_buf.as_mut())
            };
            match read_res {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    turn_bytes += n;
                    let (step, paused_now) = {
                        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut())
                        else {
                            return;
                        };
                        conn.body_activity_since = Instant::now();
                        let Some(ref mut active) = conn.active_body else {
                            return;
                        };
                        let step = consume_active_body(active, &self.scratch_read_buf[..n]);
                        let p = active.stream.as_ref().is_some_and(|bs| bs.is_paused());
                        (step, p)
                    };
                    match step {
                        ActiveBodyStep::NeedMore => {
                            if paused_now {
                                return;
                            }
                            if turn_bytes >= MAX_BODY_TURN_BYTES {
                                self.ready_queue.push_back(conn_id);
                                return;
                            }
                        }
                        ActiveBodyStep::Complete { trailing_offset } => {
                            let mut active = {
                                let conn = self.conns[conn_id].as_mut().unwrap();
                                let a = conn.active_body.take().unwrap();
                                conn.read_buf.clear();
                                conn.read_pos = 0;
                                if trailing_offset < n {
                                    conn.read_buf.extend_from_slice(
                                        &self.scratch_read_buf[trailing_offset..n],
                                    );
                                }
                                a
                            };
                            let trailers = match active.kind {
                                ActiveBodyKind::Chunked(ref mut dec) => dec.take_trailers(),
                                ActiveBodyKind::Fixed { .. } => Vec::new(),
                            };
                            if let Some(bs) = active.stream.take() {
                                bs.finish(trailers);
                            }
                            return;
                        }
                        ActiveBodyStep::Invalid => {
                            self.fail_streaming_body(conn_id, InputStreamError::Malformed);
                            return;
                        }
                        ActiveBodyStep::TooLarge => {
                            self.fail_streaming_body(conn_id, InputStreamError::TooLarge);
                            return;
                        }
                        ActiveBodyStep::IoError => {
                            self.fail_streaming_body(conn_id, InputStreamError::Aborted);
                            return;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.fail_streaming_body(conn_id, InputStreamError::Aborted);
                    return;
                }
            }
        }
        if eof {
            self.fail_streaming_body(conn_id, InputStreamError::Aborted);
        }
    }

    fn fail_streaming_body(&mut self, conn_id: usize, err: InputStreamError) {
        if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
            conn.keep_alive = false;
            if let Some(mut ab) = conn.active_body.take() {
                if let Some(bs) = ab.stream.take() {
                    bs.fail(err);
                }
            }
        }
    }

    fn handle_proxy_protocol_readable(&mut self, conn_id: usize) {
        const MAX_PROXY_PRELUDE_BYTES: usize = 4096 + 64;
        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
            return;
        };
        conn.pending_read = false;

        let mut eof = false;
        loop {
            match conn.stream.read_plain(self.scratch_read_buf.as_mut()) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    conn.read_buf.extend_from_slice(&self.scratch_read_buf[..n]);
                    if conn.read_buf[conn.read_pos..].len() > MAX_PROXY_PRELUDE_BYTES {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }

        let mode = conn.proxy_mode;
        match parse_proxy_protocol(&conn.read_buf[conn.read_pos..], mode) {
            ProxyParseResult::NeedMore => {
                if eof || conn.read_buf[conn.read_pos..].len() > MAX_PROXY_PRELUDE_BYTES {
                    self.close_conn(conn_id);
                }
            }
            ProxyParseResult::Invalid => {
                self.close_conn(conn_id);
            }
            ProxyParseResult::Complete { header, consumed } => {
                if let ProxyHeader::Proxied { src_ip, .. } = header {
                    conn.remote_addr = Some(Arc::from(src_ip.to_canonical().to_string()));
                }
                conn.read_pos += consumed;
                conn.proxy_mode = ProxyProtocolMode::Off;

                if let Some(tls_cfg) = conn.pending_tls.take() {
                    let leftover = conn.read_buf[conn.read_pos..].to_vec();
                    conn.read_buf.clear();
                    conn.read_pos = 0;

                    let mut owned_conn = self.conns[conn_id].take().unwrap();
                    let raw_stream = owned_conn.stream;
                    match raw_stream.into_tls(tls_cfg, &leftover) {
                        Ok(tls_stream) => {
                            owned_conn.stream = tls_stream;
                            owned_conn.state = ConnState::Reading;
                            owned_conn.tls_handshaking = owned_conn.stream.is_handshaking();
                            owned_conn.state_since = Instant::now();
                            let wants_write = owned_conn.stream.wants_write();
                            self.conns[conn_id] = Some(owned_conn);
                            if wants_write {
                                if let Some(c) = self.conns[conn_id].as_mut() {
                                    let _ = self.poll.registry().reregister(
                                        &mut c.stream,
                                        Token(conn_id),
                                        Interest::READABLE | Interest::WRITABLE,
                                    );
                                }
                            }
                            if eof
                                && self.conns[conn_id]
                                    .as_ref()
                                    .is_some_and(|c| c.tls_handshaking)
                            {
                                self.close_conn(conn_id);
                            } else {
                                self.handle_readable(conn_id);
                            }
                        }
                        Err((restored_stream, _)) => {
                            owned_conn.stream = restored_stream;
                            self.conns[conn_id] = Some(owned_conn);
                            self.close_conn(conn_id);
                        }
                    }
                    return;
                }

                conn.state = ConnState::Reading;
                conn.state_since = Instant::now();
                if conn.read_pos < conn.read_buf.len() {
                    self.handle_readable(conn_id);
                } else {
                    conn.read_buf.clear();
                    conn.read_pos = 0;
                    if eof {
                        self.close_conn(conn_id);
                    }
                }
            }
        }
    }

    fn handle_readable(&mut self, conn_id: usize) {
        let state = match self.conns.get(conn_id).and_then(|c| c.as_ref()) {
            Some(c) => c.state,
            None => return,
        };
        if state == ConnState::ProxyProtocol {
            self.handle_proxy_protocol_readable(conn_id);
            return;
        }
        if state == ConnState::LingeringClose {
            let conn = self.conns[conn_id].as_mut().unwrap();
            let mut close_now = false;
            loop {
                match conn.stream.read_plain(self.scratch_read_buf.as_mut()) {
                    Ok(0) => {
                        close_now = true;
                        break;
                    }
                    Ok(n) => {
                        conn.linger_discarded = conn.linger_discarded.saturating_add(n);
                        if conn.linger_discarded >= 4 * 1024 * 1024 {
                            close_now = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        close_now = true;
                        break;
                    }
                }
            }
            if close_now {
                self.close_conn(conn_id);
            }
            return;
        }
        if state == ConnState::H2 {
            self.handle_h2_readable(conn_id);
            return;
        }
        if self.conns[conn_id]
            .as_ref()
            .is_some_and(|c| c.active_body.as_ref().is_some_and(|ab| ab.stream.is_some()))
        {
            self.handle_streaming_body_readable(conn_id);
            return;
        }
        if state != ConnState::Reading {
            return;
        }
        if self.conns[conn_id]
            .as_ref()
            .is_some_and(|c| c.active_body.is_some())
        {
            self.handle_active_body_readable(conn_id);
            return;
        }
        let conn = self.conns[conn_id].as_mut().unwrap();
        conn.pending_read = false;
        let was_idle_keepalive = conn.served_requests > 0 && conn.read_pos >= conn.read_buf.len();

        let mut eof = false;
        let mut read_any = false;
        loop {
            match conn.stream.read_plain(self.scratch_read_buf.as_mut()) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    read_any = true;
                    conn.read_buf.extend_from_slice(&self.scratch_read_buf[..n]);
                    let buffered = &conn.read_buf[conn.read_pos..];
                    if buffered.len() > MAX_HEADER_BYTES && find_header_end(buffered).is_none() {
                        self.send_error_and_close(conn_id, ParseError::TooManyHeaders);
                        return;
                    }
                    if buffered.len() >= MAX_HEADER_BYTES + BODY_SPILL_THRESHOLD {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
        if conn.tls_handshaking && !conn.stream.is_handshaking() {
            conn.tls_handshaking = false;
            conn.state_since = Instant::now();
        } else if was_idle_keepalive && read_any {
            conn.state_since = Instant::now();
        }
        let h2_max_body = self.server.limits.max_body_size;
        let h2_stream_input = self.server.limits.stream_input;
        if conn.served_requests == 0 && conn.h2.is_none() && conn.stream.negotiated_h2() {
            if conn.read_pos > 0 {
                conn.read_buf.drain(..conn.read_pos);
                conn.read_pos = 0;
            }
            conn.state = ConnState::H2;
            conn.state_since = Instant::now();
            conn.h2 = Some(Box::new(H2Conn::with_limits(h2_max_body, h2_stream_input)));
            self.feed_and_flush_h2(conn_id, eof);
            return;
        }

        loop {
            let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                return;
            };
            if conn.read_pos >= conn.read_buf.len() {
                conn.read_buf.clear();
                conn.read_pos = 0;
                if eof {
                    self.close_conn(conn_id);
                } else if conn.write_buf.is_some() || conn.stream.wants_write() {
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE | Interest::WRITABLE,
                    );
                }
                return;
            }

            let slice = &conn.read_buf[conn.read_pos..];
            if conn.served_requests == 0 && conn.h2.is_none() {
                if slice.starts_with(CLIENT_PREFACE) {
                    if conn.read_pos > 0 {
                        conn.read_buf.drain(..conn.read_pos);
                        conn.read_pos = 0;
                    }
                    conn.state = ConnState::H2;
                    conn.state_since = Instant::now();
                    conn.h2 = Some(Box::new(H2Conn::with_limits(h2_max_body, h2_stream_input)));
                    self.feed_and_flush_h2(conn_id, eof);
                    return;
                }
                if !eof && slice.len() < CLIENT_PREFACE.len() && CLIENT_PREFACE.starts_with(slice) {
                    if conn.read_pos > 0 {
                        conn.read_buf.drain(..conn.read_pos);
                        conn.read_pos = 0;
                    }
                    return;
                }
            }

            let max_body_size = self.server.limits.max_body_size;
            let head = match parse_http_head(slice, MAX_HEADER_BYTES, max_body_size) {
                HeadParseResult::Complete(h) => h,
                HeadParseResult::Partial => {
                    if conn.read_pos > 0 {
                        conn.read_buf.drain(..conn.read_pos);
                        conn.read_pos = 0;
                    }
                    if eof {
                        self.close_conn(conn_id);
                    } else if conn.write_buf.is_some() || conn.stream.wants_write() {
                        let _ = self.poll.registry().reregister(
                            &mut conn.stream,
                            Token(conn_id),
                            Interest::READABLE | Interest::WRITABLE,
                        );
                    }
                    return;
                }
                HeadParseResult::Error(err) => {
                    if err == ParseError::ContentTooLarge {
                        self.send_error_and_linger(conn_id, err);
                    } else {
                        self.send_error_and_close(conn_id, err);
                    }
                    return;
                }
            };

            // Pre-Ruby Rust CORS Preflight handled directly in I/O Shard!
            if self.server.cors.has_rules()
                && head.is_preflight
                && head.framing == BodyFraming::None
            {
                if let (Some(orig_span), Some(acrm_span)) =
                    (head.preflight_origin, head.preflight_acrm)
                {
                    let mut wb = self
                        .local_bufs
                        .pop()
                        .unwrap_or_else(|| self.server.buffer_pool.take());
                    wb.clear();
                    let slice = &self.conns[conn_id].as_ref().unwrap().read_buf
                        [self.conns[conn_id].as_ref().unwrap().read_pos..];
                    let path_bytes = head.path_info.slice(slice);
                    let origin_bytes = orig_span.slice(slice);
                    let acrm_bytes = acrm_span.slice(slice);
                    let acrh_bytes = head
                        .preflight_acrh
                        .filter(|s| s.len > 0)
                        .map(|s| s.slice(slice));

                    current_http_date(|date_str| {
                        self.server.cors.write_preflight_response(
                            path_bytes,
                            origin_bytes,
                            acrm_bytes,
                            acrh_bytes,
                            head.req_pna,
                            head.keep_alive,
                            date_str,
                            &mut wb,
                        );
                    });

                    if let Some((fmt, ref logger)) = self.server.access_log {
                        let status = wb
                            .get(9..12)
                            .and_then(|b| std::str::from_utf8(b).ok())
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(204);
                        let conn_ref = self.conns[conn_id].as_ref().unwrap();
                        let path_s = String::from_utf8_lossy(path_bytes);
                        let query_s = String::from_utf8_lossy(head.query_string.slice(slice));
                        let mut request_id = None;
                        let mut user_agent = None;
                        let mut referer = None;
                        for &(kind, val_span) in head.headers.as_slice() {
                            match kind {
                                HeaderKeyKind::XRequestId if request_id.is_none() => {
                                    request_id =
                                        Some(String::from_utf8_lossy(val_span.slice(slice)));
                                }
                                HeaderKeyKind::UserAgent if user_agent.is_none() => {
                                    user_agent =
                                        Some(String::from_utf8_lossy(val_span.slice(slice)));
                                }
                                HeaderKeyKind::Other(nspan)
                                    if referer.is_none()
                                        && nspan.slice(slice).eq_ignore_ascii_case(b"referer") =>
                                {
                                    referer = Some(String::from_utf8_lossy(val_span.slice(slice)));
                                }
                                _ => {}
                            }
                        }
                        let rec = AccessLogRecord {
                            remote_addr: conn_ref.remote_addr.as_deref().unwrap_or("127.0.0.1"),
                            method: "OPTIONS",
                            path: &path_s,
                            query: &query_s,
                            protocol: if head.http11 { "HTTP/1.1" } else { "HTTP/1.0" },
                            scheme: if conn_ref.stream.is_tls() {
                                "https"
                            } else {
                                "http"
                            },
                            status,
                            bytes: 0,
                            duration_us: 0,
                            queue_wait_us: 0,
                            request_id: request_id.as_deref(),
                            user_agent: user_agent.as_deref(),
                            referer: referer.as_deref(),
                        };
                        let mut log_line = Vec::with_capacity(256);
                        format_access_log(&rec, fmt, &mut log_line);
                        logger.write(&log_line);
                    }

                    let conn = self.conns[conn_id].as_mut().unwrap();
                    conn.write_buf = Some(wb);
                    conn.write_pos = 0;
                    conn.read_pos += head.header_len;
                    conn.keep_alive = head.keep_alive;
                    conn.served_requests += 1;
                    self.server
                        .stats
                        .requests_total
                        .fetch_add(1, Ordering::Relaxed);
                    match flush_conn_write(conn).0 {
                        Ok(true) => {
                            let recycled = conn.write_buf.take();
                            conn.write_pos = 0;
                            conn.reading_body = false;
                            conn.sent_100_continue = false;
                            conn.state_since = Instant::now();
                            if let Some(b) = recycled {
                                self.put_buf(b);
                            }
                            if !head.keep_alive {
                                self.close_conn(conn_id);
                                return;
                            }
                            continue;
                        }
                        Ok(false) => {
                            conn.state = ConnState::Writing;
                            conn.state_since = Instant::now();
                            let _ = self.poll.registry().reregister(
                                &mut conn.stream,
                                Token(conn_id),
                                Interest::READABLE | Interest::WRITABLE,
                            );
                            return;
                        }
                        Err(()) => {
                            self.close_conn(conn_id);
                            return;
                        }
                    }
                }
            }

            let stream_input = self.server.limits.stream_input;
            let avail_after_head = conn.read_buf.len() - conn.read_pos - head.header_len;
            let fast_body_len = match head.framing {
                BodyFraming::None | BodyFraming::ContentLength(0) => Some(0usize),
                BodyFraming::ContentLength(cl)
                    if !stream_input && cl <= BODY_SPILL_THRESHOLD && avail_after_head >= cl =>
                {
                    Some(cl)
                }
                _ => None,
            };

            if let Some(cl) = fast_body_len {
                let total_req_len = head.header_len + cl;
                let body_span = if cl > 0 {
                    ferrox_core::dispatch::Span {
                        start: head.header_len as u32,
                        len: cl as u32,
                    }
                } else {
                    ferrox_core::dispatch::Span::empty()
                };
                // Zero-copy swap when this request occupies the entire read_buf at offset 0!
                let next_buf = self
                    .local_bufs
                    .pop()
                    .unwrap_or_else(|| self.server.buffer_pool.take());
                let header_buf = if conn.read_pos == 0 && total_req_len == conn.read_buf.len() {
                    std::mem::replace(&mut conn.read_buf, next_buf)
                } else {
                    let mut b = next_buf;
                    b.extend_from_slice(
                        &conn.read_buf[conn.read_pos..conn.read_pos + total_req_len],
                    );
                    conn.read_pos += total_req_len;
                    if conn.read_pos >= conn.read_buf.len() {
                        conn.read_buf.clear();
                        conn.read_pos = 0;
                    }
                    b
                };
                self.dispatch_head_and_body(
                    conn_id,
                    head,
                    header_buf,
                    body_span,
                    FinishedBody::Empty,
                    Vec::new(),
                    None,
                );
                return;
            }

            // Streaming / large / chunked / incomplete request body path
            let mut header_buf = self
                .local_bufs
                .pop()
                .unwrap_or_else(|| self.server.buffer_pool.take());
            header_buf.clear();
            let header_end_abs = conn.read_pos + head.header_len;
            header_buf.extend_from_slice(&conn.read_buf[conn.read_pos..header_end_abs]);

            let send_100 = head.expect_continue && !conn.sent_100_continue;
            let kind = match head.framing {
                BodyFraming::None => ActiveBodyKind::Fixed { remaining: 0 },
                BodyFraming::ContentLength(cl) => ActiveBodyKind::Fixed { remaining: cl },
                BodyFraming::Chunked => ActiveBodyKind::Chunked(ChunkedDecoder::new(max_body_size)),
            };
            let body_stream_opt = stream_input.then(|| Arc::new(BodyStream::new()));
            let mut active = ActiveBody {
                head: Some(head),
                header_buf: Some(header_buf),
                kind,
                body: BodyBuffer::new(),
                stream: body_stream_opt.clone(),
            };

            let step = if header_end_abs < conn.read_buf.len() {
                consume_active_body(&mut active, &conn.read_buf[header_end_abs..])
            } else {
                ActiveBodyStep::NeedMore
            };

            match step {
                ActiveBodyStep::Complete { trailing_offset } => {
                    let tail_start = header_end_abs + trailing_offset;
                    let conn = self.conns[conn_id].as_mut().unwrap();
                    if tail_start < conn.read_buf.len() {
                        conn.read_buf.drain(..tail_start);
                        conn.read_pos = 0;
                    } else {
                        conn.read_buf.clear();
                        conn.read_pos = 0;
                    }
                    let trailers = match active.kind {
                        ActiveBodyKind::Chunked(ref mut dec) => dec.take_trailers(),
                        ActiveBodyKind::Fixed { .. } => Vec::new(),
                    };
                    if let Some(bs) = active.stream.take() {
                        bs.finish(trailers.clone());
                        self.dispatch_head_and_body(
                            conn_id,
                            active.head.take().expect("active head present"),
                            active.header_buf.take().expect("active header_buf present"),
                            ferrox_core::dispatch::Span::empty(),
                            FinishedBody::Empty,
                            trailers,
                            Some(bs),
                        );
                    } else {
                        match active.body.finish() {
                            Ok(finished) => {
                                self.dispatch_head_and_body(
                                    conn_id,
                                    active.head.take().expect("active head present"),
                                    active.header_buf.take().expect("active header_buf present"),
                                    ferrox_core::dispatch::Span::empty(),
                                    finished,
                                    trailers,
                                    None,
                                );
                            }
                            Err(_) => {
                                if let Some(hb) = active.header_buf.take() {
                                    self.put_buf(hb);
                                }
                                self.close_conn(conn_id);
                            }
                        }
                    }
                    return;
                }
                ActiveBodyStep::NeedMore => {
                    if let Some(bs) = body_stream_opt {
                        let req_head = active.head.take().expect("active head present");
                        let req_header_buf =
                            active.header_buf.take().expect("active header_buf present");
                        let conn = self.conns[conn_id].as_mut().unwrap();
                        conn.read_buf.clear();
                        conn.read_pos = 0;
                        conn.reading_body = true;
                        conn.state_since = Instant::now();
                        conn.body_activity_since = Instant::now();

                        if send_100 {
                            conn.sent_100_continue = true;
                            let mut wb = self
                                .local_bufs
                                .pop()
                                .unwrap_or_else(|| self.server.buffer_pool.take());
                            wb.clear();
                            wb.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                            let conn = self.conns[conn_id].as_mut().unwrap();
                            conn.write_buf = Some(wb);
                            conn.write_pos = 0;
                            match flush_conn_write(conn).0 {
                                Ok(true) => {
                                    if let Some(done_wb) = conn.write_buf.take() {
                                        conn.write_pos = 0;
                                        self.put_buf(done_wb);
                                    }
                                }
                                Ok(false) => {
                                    let _ = self.poll.registry().reregister(
                                        &mut conn.stream,
                                        Token(conn_id),
                                        Interest::READABLE | Interest::WRITABLE,
                                    );
                                }
                                Err(()) => {
                                    bs.fail(InputStreamError::Aborted);
                                    self.put_buf(req_header_buf);
                                    self.close_conn(conn_id);
                                    return;
                                }
                            }
                        }
                        if eof {
                            bs.fail(InputStreamError::Aborted);
                            self.conns[conn_id].as_mut().unwrap().keep_alive = false;
                            self.dispatch_head_and_body(
                                conn_id,
                                req_head,
                                req_header_buf,
                                ferrox_core::dispatch::Span::empty(),
                                FinishedBody::Empty,
                                Vec::new(),
                                Some(bs),
                            );
                            self.conns[conn_id].as_mut().unwrap().keep_alive = false;
                            return;
                        }
                        self.conns[conn_id].as_mut().unwrap().active_body = Some(active);
                        self.dispatch_head_and_body(
                            conn_id,
                            req_head,
                            req_header_buf,
                            ferrox_core::dispatch::Span::empty(),
                            FinishedBody::Empty,
                            Vec::new(),
                            Some(bs),
                        );
                        return;
                    }

                    let conn = self.conns[conn_id].as_mut().unwrap();
                    conn.read_buf.clear();
                    conn.read_pos = 0;
                    conn.reading_body = true;
                    conn.state_since = Instant::now();
                    conn.active_body = Some(active);

                    if send_100 {
                        conn.sent_100_continue = true;
                        let mut wb = self
                            .local_bufs
                            .pop()
                            .unwrap_or_else(|| self.server.buffer_pool.take());
                        wb.clear();
                        wb.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        let conn = self.conns[conn_id].as_mut().unwrap();
                        conn.write_buf = Some(wb);
                        conn.write_pos = 0;
                        match flush_conn_write(conn).0 {
                            Ok(true) => {
                                if let Some(done_wb) = conn.write_buf.take() {
                                    conn.write_pos = 0;
                                    self.put_buf(done_wb);
                                }
                            }
                            Ok(false) => {}
                            Err(()) => {
                                self.close_conn(conn_id);
                                return;
                            }
                        }
                    }
                    if eof {
                        self.close_conn(conn_id);
                        return;
                    }
                    self.handle_active_body_readable(conn_id);
                    return;
                }
                ActiveBodyStep::Invalid => {
                    if let Some(hb) = active.header_buf.take() {
                        self.put_buf(hb);
                    }
                    self.send_error_and_close(conn_id, ParseError::BadRequest);
                    return;
                }
                ActiveBodyStep::TooLarge => {
                    if let Some(hb) = active.header_buf.take() {
                        self.put_buf(hb);
                    }
                    self.send_error_and_linger(conn_id, ParseError::ContentTooLarge);
                    return;
                }
                ActiveBodyStep::IoError => {
                    if let Some(hb) = active.header_buf.take() {
                        self.put_buf(hb);
                    }
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
    }

    fn handle_h2_readable(&mut self, conn_id: usize) {
        const MAX_H2_READ_TURN: usize = 128 * 1024;
        let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.state != ConnState::H2 {
            return;
        }
        conn.pending_read = false;
        let mut eof = false;
        let mut read_bytes = 0usize;
        let mut hit_burst_cap = false;
        loop {
            match conn.stream.read_plain(self.scratch_read_buf.as_mut()) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    conn.read_buf.extend_from_slice(&self.scratch_read_buf[..n]);
                    read_bytes += n;
                    if read_bytes >= MAX_H2_READ_TURN {
                        hit_burst_cap = true;
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
        self.feed_and_flush_h2(conn_id, eof);
        if hit_burst_cap
            && !eof
            && self
                .conns
                .get(conn_id)
                .and_then(|c| c.as_ref())
                .is_some_and(|c| c.state == ConnState::H2)
        {
            self.ready_queue.push_back(conn_id);
        }
    }

    fn feed_and_flush_h2(&mut self, conn_id: usize, eof: bool) {
        let mut events = Vec::new();
        let (feed_res, conn_gen) = {
            let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                return;
            };
            let Some(ref mut h2) = conn.h2 else {
                return;
            };
            conn.state_since = Instant::now();
            (h2.feed(&mut conn.read_buf, &mut events), conn.gen)
        };

        if let Err(code) = feed_res {
            if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
                if let Some(ref mut h2) = conn.h2 {
                    h2.send_goaway(code);
                }
            }
            self.flush_h2_conn(conn_id);
            return;
        }

        let mut accepted_any = false;
        for ev in events {
            match ev {
                H2Event::Request(h2_req) => {
                    let sid = h2_req.stream_id;
                    let req_id = pack_req_id(self.shard_id, conn_gen, conn_id);
                    let raw_buf = self.take_buf();
                    let (is_tls, client_cert_verified, remote_addr, h3_alt_svc_port) = self
                        .conns
                        .get(conn_id)
                        .and_then(|c| c.as_ref())
                        .map_or((false, false, None, 0), |c| {
                            let tls = c.stream.is_tls();
                            (
                                tls,
                                c.stream.has_verified_client_cert(),
                                c.remote_addr.clone(),
                                if tls { c.h3_port } else { 0 },
                            )
                        });
                    let mut parsed =
                        h2_request_to_parsed(h2_req, req_id, &self.server.cors, raw_buf);
                    parsed.enqueued_at_ns = self.server.elapsed_ns();
                    parsed.is_tls = is_tls;
                    parsed.h3_alt_svc_port = h3_alt_svc_port;
                    parsed.client_cert_verified = client_cert_verified;
                    parsed.remote_addr = remote_addr;
                    match self.server.dispatcher.try_dispatch(parsed) {
                        Ok(()) => {
                            accepted_any = true;
                            if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut())
                            {
                                if let Some(ref mut h2) = conn.h2 {
                                    h2.mark_stream_in_flight(sid);
                                }
                            }
                            self.server
                                .stats
                                .requests_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.server
                                .stats
                                .in_flight_requests
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(rejected) => {
                            self.put_buf(rejected.raw_buf);
                            self.server
                                .stats
                                .requests_rejected
                                .fetch_add(1, Ordering::Relaxed);
                            if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut())
                            {
                                if let Some(ref mut h2) = conn.h2 {
                                    h2.send_response(sid, 503, &[], b"", true, None);
                                }
                            }
                        }
                    }
                }
                H2Event::StreamReset(_) => {
                    self.server
                        .stats
                        .in_flight_requests
                        .fetch_sub(1, Ordering::Relaxed);
                }
                H2Event::GoAway => {}
            }
        }

        if let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) {
            if accepted_any {
                conn.served_requests += 1;
            }
            if eof {
                let no_pending = conn
                    .h2
                    .as_ref()
                    .is_some_and(|h| h.in_flight_count() == 0 && !h.has_outbound())
                    && conn.write_buf.is_none()
                    && conn.write_queue.is_empty();
                if no_pending {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
        self.flush_h2_conn(conn_id);
    }

    fn flush_h2_conn(&mut self, conn_id: usize) {
        loop {
            let need_buf = self
                .conns
                .get(conn_id)
                .and_then(|c| c.as_ref())
                .is_some_and(|c| {
                    c.write_buf.is_none()
                        && c.write_queue.is_empty()
                        && c.h2.as_ref().is_some_and(|h| h.has_outbound())
                });
            if need_buf {
                let mut buf = self.take_buf();
                buf.clear();
                let conn = self.conns[conn_id].as_mut().unwrap();
                let credits = if let Some(ref mut h2) = conn.h2 {
                    h2.take_outbound_with_credits(&mut buf)
                } else {
                    Vec::new()
                };
                if buf.is_empty() {
                    for (ctrl, n) in credits {
                        ctrl.on_bytes_flushed(n);
                    }
                    self.put_buf(buf);
                } else {
                    conn.write_buf = Some(buf);
                    conn.write_pos = 0;
                    conn.h2_write_credits.extend(credits);
                }
            }

            let Some(conn) = self.conns.get_mut(conn_id).and_then(|c| c.as_mut()) else {
                return;
            };
            if conn.state != ConnState::H2 {
                return;
            }
            match flush_conn_write(conn).0 {
                Ok(true) => {
                    let recycled = conn.write_buf.take();
                    conn.write_pos = 0;
                    for (ctrl, n) in conn.h2_write_credits.drain(..) {
                        ctrl.on_bytes_flushed(n);
                    }
                    let next = conn.write_queue.pop_front();
                    if let Some(nb) = next {
                        conn.write_buf = Some(nb);
                        if let Some(wb) = recycled {
                            self.put_buf(wb);
                        }
                        continue;
                    }
                    if let Some(wb) = recycled {
                        self.put_buf(wb);
                    }
                    let conn = self.conns[conn_id].as_mut().unwrap();
                    if let Some(ref mut h2) = conn.h2 {
                        h2.pump_outbound();
                    }
                    if conn.h2.as_ref().is_some_and(|h| h.has_outbound()) {
                        continue;
                    }
                    let should_close = conn
                        .h2
                        .as_ref()
                        .is_some_and(|h| h.is_closed() && h.in_flight_count() == 0);
                    if should_close {
                        self.close_conn(conn_id);
                        return;
                    }
                    if self.server.shards_shutdown.load(Ordering::Relaxed)
                        && conn.served_requests > 0
                        && conn.h2.as_ref().is_some_and(|h| h.in_flight_count() == 0)
                    {
                        let queued_goaway = conn.h2.as_mut().is_some_and(|h| {
                            if !h.is_closed() {
                                h.send_goaway(ERR_NO_ERROR);
                                true
                            } else {
                                false
                            }
                        });
                        if queued_goaway {
                            continue;
                        }
                        self.close_conn(conn_id);
                        return;
                    }
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE,
                    );
                    return;
                }
                Ok(false) => {
                    let _ = self.poll.registry().reregister(
                        &mut conn.stream,
                        Token(conn_id),
                        Interest::READABLE | Interest::WRITABLE,
                    );
                    return;
                }
                Err(()) => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
    }
}

#[inline]
fn flush_conn_write(conn: &mut Conn) -> (Result<bool, ()>, usize) {
    let mut written = 0usize;
    if let Some(ref buf) = conn.write_buf {
        while conn.write_pos < buf.len() {
            match conn.stream.write_plain(&buf[conn.write_pos..]) {
                Ok(0) => return (Err(()), written),
                Ok(n) => {
                    conn.write_pos += n;
                    written += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return (Ok(false), written),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return (Err(()), written),
            }
        }
    }
    if let Some(ref mut pf) = conn.send_file {
        match conn
            .stream
            .sendfile_chunk(&pf.file, &mut pf.offset, &mut pf.remaining)
        {
            Ok(true) => conn.send_file = None,
            Ok(false) => return (Ok(false), written),
            Err(_) => return (Err(()), written),
        }
    }
    match conn.stream.flush_tls() {
        Ok(done) => (Ok(done), written),
        Err(_) => (Err(()), written),
    }
}
