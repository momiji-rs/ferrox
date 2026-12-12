use crate::cors::PendingCors;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const STREAM_HIGH_WATER: usize = 512 * 1024;
pub const STREAM_LOW_WATER: usize = 256 * 1024;
pub const STREAM_CHUNK_SIZE: usize = 256 * 1024;

struct StreamWaitState {
    wake_fd: i32,
    interrupted: bool,
}

/// Coordinates per-stream close notification and high/low-water backpressure across threads and Fibers.
pub struct StreamControl {
    closed: AtomicBool,
    queued_bytes: AtomicUsize,
    wait_state: Mutex<StreamWaitState>,
    wait_cv: Condvar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamWaitResult {
    Writable,
    Closed,
    Interrupted,
}

impl Default for StreamControl {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamControl {
    pub fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            queued_bytes: AtomicUsize::new(0),
            wait_state: Mutex::new(StreamWaitState {
                wake_fd: -1,
                interrupted: false,
            }),
            wait_cv: Condvar::new(),
        }
    }

    #[cfg(unix)]
    #[inline]
    fn write_wake_byte(fd: i32) {
        if fd >= 0 {
            let byte = 1u8;
            unsafe {
                let _ = libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1);
            }
        }
    }

    #[cfg(not(unix))]
    #[inline]
    fn write_wake_byte(_fd: i32) {}

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn add_queued(&self, n: usize) {
        if n > 0 {
            self.queued_bytes.fetch_add(n, Ordering::Release);
        }
    }

    #[inline]
    pub fn on_bytes_flushed(&self, n: usize) {
        if n == 0 {
            return;
        }
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        let next = loop {
            let candidate = cur.saturating_sub(n);
            match self.queued_bytes.compare_exchange_weak(
                cur,
                candidate,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break candidate,
                Err(actual) => cur = actual,
            }
        };
        if next <= STREAM_LOW_WATER {
            let st = self.wait_state.lock();
            if st.wake_fd >= 0 {
                Self::write_wake_byte(st.wake_fd);
            }
            self.wait_cv.notify_all();
        }
    }

    #[inline]
    pub fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let st = self.wait_state.lock();
            if st.wake_fd >= 0 {
                Self::write_wake_byte(st.wake_fd);
            }
            self.wait_cv.notify_all();
        }
    }

    #[inline]
    pub fn notify_interrupt(&self) {
        let mut st = self.wait_state.lock();
        st.interrupted = true;
        if st.wake_fd >= 0 {
            Self::write_wake_byte(st.wake_fd);
        }
        self.wait_cv.notify_all();
    }

    pub fn arm_wake_fd(&self, fd: i32) {
        #[cfg(unix)]
        if fd >= 0 {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 && (flags & libc::O_NONBLOCK) == 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
        }
        let mut st = self.wait_state.lock();
        st.wake_fd = fd;
        if self.is_closed() || self.queued_bytes.load(Ordering::Acquire) <= STREAM_LOW_WATER {
            Self::write_wake_byte(fd);
        }
    }

    pub fn disarm_wake_fd(&self) {
        let mut st = self.wait_state.lock();
        st.wake_fd = -1;
    }

    pub fn wait_until_writable(&self, shutdown: &AtomicBool) -> StreamWaitResult {
        let mut st = self.wait_state.lock();
        st.interrupted = false;
        loop {
            if self.is_closed() || shutdown.load(Ordering::Acquire) {
                return StreamWaitResult::Closed;
            }
            if self.queued_bytes.load(Ordering::Acquire) <= STREAM_LOW_WATER {
                return StreamWaitResult::Writable;
            }
            if st.interrupted {
                st.interrupted = false;
                return StreamWaitResult::Interrupted;
            }
            self.wait_cv.wait(&mut st);
        }
    }
}

pub const INPUT_STREAM_HIGH_WATER: usize = 256 * 1024;
pub const INPUT_STREAM_LOW_WATER: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputStreamError {
    Aborted,
    Malformed,
    TooLarge,
    Timeout,
}

impl InputStreamError {
    #[inline]
    pub fn message(self) -> &'static str {
        match self {
            InputStreamError::Aborted => "request body stream aborted",
            InputStreamError::Malformed => "malformed chunked request body",
            InputStreamError::TooLarge => "request body exceeded max_body_size",
            InputStreamError::Timeout => "request body read timed out",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyReadResult {
    Data(usize),
    WouldBlock,
    Eof,
    Error(InputStreamError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyWaitResult {
    Readable,
    Closed,
    Interrupted,
}

#[derive(Debug)]
struct BodyStreamState {
    chunks: VecDeque<Vec<u8>>,
    front_pos: usize,
    buffered_bytes: usize,
    eof: bool,
    error: Option<InputStreamError>,
    closed_by_reader: bool,
    trailers: Option<Vec<(String, String)>>,
    read_wake_fd: i32,
    interrupted: bool,
}

/// Thread/Ractor-safe inbound request body stream with bounded high/low-water backpressure.
#[derive(Debug)]
pub struct BodyStream {
    producer_paused: AtomicBool,
    state: Mutex<BodyStreamState>,
    read_cv: Condvar,
}

impl Default for BodyStream {
    fn default() -> Self {
        Self::new()
    }
}

impl BodyStream {
    pub fn new() -> Self {
        Self {
            producer_paused: AtomicBool::new(false),
            state: Mutex::new(BodyStreamState {
                chunks: VecDeque::with_capacity(8),
                front_pos: 0,
                buffered_bytes: 0,
                eof: false,
                error: None,
                closed_by_reader: false,
                trailers: None,
                read_wake_fd: -1,
                interrupted: false,
            }),
            read_cv: Condvar::new(),
        }
    }

    #[cfg(unix)]
    #[inline]
    fn write_wake_byte(fd: i32) {
        if fd >= 0 {
            let byte = 1u8;
            unsafe {
                let _ = libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1);
            }
        }
    }

    #[cfg(not(unix))]
    #[inline]
    fn write_wake_byte(_fd: i32) {}

    #[inline]
    pub fn is_paused(&self) -> bool {
        self.producer_paused.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_closed_by_reader(&self) -> bool {
        self.state.lock().closed_by_reader
    }

    #[inline]
    pub fn is_eof(&self) -> bool {
        let st = self.state.lock();
        st.closed_by_reader || (st.eof && st.chunks.is_empty())
    }

    #[inline]
    pub fn buffered_bytes(&self) -> usize {
        self.state.lock().buffered_bytes
    }

    pub fn trailers_snapshot(&self) -> Option<Vec<(String, String)>> {
        self.state.lock().trailers.clone()
    }

    pub fn push_chunk(&self, data: &[u8]) -> bool {
        if data.is_empty() {
            return self.is_paused();
        }
        let mut st = self.state.lock();
        if st.closed_by_reader || st.eof || st.error.is_some() {
            return false;
        }
        st.chunks.push_back(data.to_vec());
        st.buffered_bytes = st.buffered_bytes.saturating_add(data.len());
        let paused = st.buffered_bytes >= INPUT_STREAM_HIGH_WATER;
        if paused {
            self.producer_paused.store(true, Ordering::Release);
        }
        if st.read_wake_fd >= 0 {
            Self::write_wake_byte(st.read_wake_fd);
        }
        self.read_cv.notify_all();
        self.producer_paused.load(Ordering::Acquire)
    }

    pub fn finish(&self, trailers: Vec<(String, String)>) {
        let mut st = self.state.lock();
        if !st.eof && st.error.is_none() {
            st.eof = true;
            if !trailers.is_empty() {
                st.trailers = Some(trailers);
            }
        }
        if st.read_wake_fd >= 0 {
            Self::write_wake_byte(st.read_wake_fd);
        }
        self.read_cv.notify_all();
    }

    pub fn fail(&self, err: InputStreamError) {
        let mut st = self.state.lock();
        if !st.eof && st.error.is_none() {
            st.error = Some(err);
        }
        if st.read_wake_fd >= 0 {
            Self::write_wake_byte(st.read_wake_fd);
        }
        self.read_cv.notify_all();
    }

    /// Reads up to `max_len` buffered bytes into `dst`.
    /// Returns `(BodyReadResult, should_resume_producer)`.
    pub fn read_nonblock(&self, max_len: usize, dst: &mut Vec<u8>) -> (BodyReadResult, bool) {
        let mut st = self.state.lock();
        if st.closed_by_reader {
            return (BodyReadResult::Eof, false);
        }
        if max_len == 0 {
            if !st.chunks.is_empty() {
                return (BodyReadResult::Data(0), false);
            }
            if let Some(err) = st.error {
                return (BodyReadResult::Error(err), false);
            }
            if st.eof {
                return (BodyReadResult::Eof, false);
            }
            return (BodyReadResult::WouldBlock, false);
        }

        let mut read_total = 0usize;
        while read_total < max_len {
            let (front_len, take) = {
                let Some(front) = st.chunks.front() else {
                    break;
                };
                let avail = front.len() - st.front_pos;
                let take = (max_len - read_total).min(avail);
                dst.extend_from_slice(&front[st.front_pos..st.front_pos + take]);
                (front.len(), take)
            };
            st.front_pos += take;
            st.buffered_bytes = st.buffered_bytes.saturating_sub(take);
            read_total += take;
            if st.front_pos >= front_len {
                st.chunks.pop_front();
                st.front_pos = 0;
            }
        }

        if read_total > 0 {
            let should_resume = if st.buffered_bytes <= INPUT_STREAM_LOW_WATER {
                self.producer_paused.swap(false, Ordering::AcqRel)
            } else {
                false
            };
            return (BodyReadResult::Data(read_total), should_resume);
        }

        if let Some(err) = st.error {
            return (BodyReadResult::Error(err), false);
        }
        if st.eof {
            return (BodyReadResult::Eof, false);
        }
        (BodyReadResult::WouldBlock, false)
    }

    pub fn wait_readable(&self, shutdown: &AtomicBool) -> BodyWaitResult {
        let mut st = self.state.lock();
        st.interrupted = false;
        loop {
            if st.closed_by_reader || st.buffered_bytes > 0 || st.eof || st.error.is_some() {
                return BodyWaitResult::Readable;
            }
            if shutdown.load(Ordering::Acquire) {
                return BodyWaitResult::Closed;
            }
            if st.interrupted {
                st.interrupted = false;
                return BodyWaitResult::Interrupted;
            }
            self.read_cv.wait(&mut st);
        }
    }

    pub fn arm_read_wake_fd(&self, fd: i32) {
        #[cfg(unix)]
        if fd >= 0 {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 && (flags & libc::O_NONBLOCK) == 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
        }
        let mut st = self.state.lock();
        st.read_wake_fd = fd;
        if st.closed_by_reader || st.buffered_bytes > 0 || st.eof || st.error.is_some() {
            Self::write_wake_byte(fd);
        }
    }

    pub fn disarm_read_wake_fd(&self) {
        let mut st = self.state.lock();
        st.read_wake_fd = -1;
    }

    #[inline]
    pub fn notify_interrupt(&self) {
        let mut st = self.state.lock();
        st.interrupted = true;
        if st.read_wake_fd >= 0 {
            Self::write_wake_byte(st.read_wake_fd);
        }
        self.read_cv.notify_all();
    }

    pub fn close_reader(&self) -> bool {
        let mut st = self.state.lock();
        st.closed_by_reader = true;
        st.read_wake_fd = -1;
        st.chunks.clear();
        st.front_pos = 0;
        st.buffered_bytes = 0;
        let was_paused = self.producer_paused.swap(false, Ordering::AcqRel);
        self.read_cv.notify_all();
        was_paused
    }
}

const MAX_POOLED_BUFFERS: usize = 256;
const MAX_RETAINED_CAP: usize = 64 * 1024;
const DEFAULT_BUF_CAP: usize = 4096;
pub const INLINE_HEADERS: usize = 16;

#[derive(Default)]
pub struct BufferPool {
    bufs: Mutex<Vec<Vec<u8>>>,
}

impl BufferPool {
    #[inline]
    pub fn take(&self) -> Vec<u8> {
        let mut guard = self.bufs.lock();
        guard
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(DEFAULT_BUF_CAP))
    }

    #[inline]
    pub fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_RETAINED_CAP || buf.capacity() == 0 {
            return;
        }
        buf.clear();
        let mut guard = self.bufs.lock();
        if guard.len() < MAX_POOLED_BUFFERS {
            guard.push(buf);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u32,
    pub len: u32,
}

impl Span {
    #[inline]
    pub fn empty() -> Self {
        Self { start: 0, len: 0 }
    }

    #[inline]
    pub fn slice(self, buf: &[u8]) -> &[u8] {
        let s = self.start as usize;
        &buf[s..s + (self.len as usize)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodKind {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Head,
    Query,
    Other(Span),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderKeyKind {
    Host,
    UserAgent,
    Accept,
    AcceptEncoding,
    AcceptLanguage,
    Connection,
    Origin,
    Cookie,
    ContentType,
    ContentLength,
    Authorization,
    CacheControl,
    Acrm,
    Acrh,
    XForwardedFor,
    XForwardedProto,
    XRequestId,
    Other(Span),
}

// Unboxed inline array avoids a heap allocation on the common (<= 16 headers) request path.
#[allow(clippy::large_enum_variant)]
pub enum ParsedHeaders {
    Inline {
        buf: [(HeaderKeyKind, Span); INLINE_HEADERS],
        len: usize,
    },
    Heap(Vec<(HeaderKeyKind, Span)>),
}

impl ParsedHeaders {
    #[inline]
    pub fn as_slice(&self) -> &[(HeaderKeyKind, Span)] {
        match self {
            ParsedHeaders::Inline { buf, len } => &buf[..*len],
            ParsedHeaders::Heap(v) => v.as_slice(),
        }
    }
}

pub struct ParsedRequest {
    pub req_id: u64,
    pub h2_stream_id: u32,
    pub enqueued_at_ns: u64,
    pub raw_buf: Vec<u8>,
    pub method: MethodKind,
    pub path_info: Span,
    pub query_string: Span,
    pub headers: ParsedHeaders,
    pub body: Span,
    pub decoded_body: Option<Vec<u8>>,
    pub body_file: Option<(std::fs::File, u64)>,
    pub body_stream: Option<Arc<BodyStream>>,
    pub http11: bool,
    pub keep_alive: bool,
    pub is_head: bool,
    pub is_tls: bool,
    pub is_h3: bool,
    pub h3_alt_svc_port: u16,
    pub client_cert_verified: bool,
    pub remote_addr: Option<Arc<str>>,
    pub pending_cors: Option<PendingCors>,
    pub trailers: Vec<(String, String)>,
}

pub struct H2Head {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

pub struct ReadyResponse {
    pub conn_id: usize,
    pub gen: u16,
    pub keep_alive: bool,
    pub is_final: bool,
    pub abort: bool,
    pub stream_ctrl: Option<Arc<StreamControl>>,
    pub buf: Vec<u8>,
    pub file: Option<(std::fs::File, u64)>,
    pub h2_stream_id: u32,
    pub h2_head: Option<H2Head>,
    pub h2_trailers: Option<Vec<(String, String)>>,
}

impl ReadyResponse {
    #[inline]
    pub fn single(conn_id: usize, gen: u16, keep_alive: bool, buf: Vec<u8>) -> Self {
        Self {
            conn_id,
            gen,
            keep_alive,
            is_final: true,
            abort: false,
            stream_ctrl: None,
            buf,
            file: None,
            h2_stream_id: 0,
            h2_head: None,
            h2_trailers: None,
        }
    }

    #[inline]
    pub fn file(
        conn_id: usize,
        gen: u16,
        keep_alive: bool,
        buf: Vec<u8>,
        file: std::fs::File,
        len: u64,
    ) -> Self {
        Self {
            conn_id,
            gen,
            keep_alive,
            is_final: true,
            abort: false,
            stream_ctrl: None,
            buf,
            file: Some((file, len)),
            h2_stream_id: 0,
            h2_head: None,
            h2_trailers: None,
        }
    }
}

#[inline]
pub fn pack_req_id(shard_id: usize, gen: u16, conn_id: usize) -> u64 {
    ((shard_id as u64) << 48) | ((gen as u64) << 32) | (conn_id as u64 & 0xffff_ffff)
}

#[inline]
pub fn unpack_req_id(req_id: u64) -> (usize, u16, usize) {
    let shard_id = ((req_id >> 48) & 0xffff) as usize;
    let gen = ((req_id >> 32) & 0xffff) as u16;
    let conn_id = (req_id & 0xffff_ffff) as usize;
    (shard_id, gen, conn_id)
}

pub struct WorkerSlot {
    pub cv: Condvar,
    pub interrupt: AtomicBool,
    pub retire: AtomicBool,
}

impl WorkerSlot {
    fn new() -> Self {
        Self {
            cv: Condvar::new(),
            interrupt: AtomicBool::new(false),
            retire: AtomicBool::new(false),
        }
    }
}

struct QueueState {
    queue: VecDeque<ParsedRequest>,
    idle_stack: Vec<usize>,
}

pub struct Dispatcher {
    state: Mutex<QueueState>,
    max_queue_depth: usize,
    pub slots: Vec<WorkerSlot>,
}

impl Dispatcher {
    pub fn new(workers: usize) -> Self {
        Self::with_max_depth(workers, 0)
    }

    pub fn with_max_depth(workers: usize, max_queue_depth: usize) -> Self {
        let mut slots = Vec::with_capacity(workers);
        for _ in 0..workers {
            slots.push(WorkerSlot::new());
        }
        Self {
            state: Mutex::new(QueueState {
                queue: VecDeque::with_capacity(256),
                idle_stack: Vec::with_capacity(workers),
            }),
            max_queue_depth,
            slots,
        }
    }

    #[inline]
    pub fn max_queue_depth(&self) -> usize {
        self.max_queue_depth
    }

    #[inline]
    pub fn queue_len(&self) -> usize {
        self.state.lock().queue.len()
    }

    #[inline]
    pub fn dispatch(&self, req: ParsedRequest) {
        let wake_wid = {
            let mut st = self.state.lock();
            st.queue.push_back(req);
            st.idle_stack.pop()
        };
        if let Some(wid) = wake_wid {
            self.slots[wid].cv.notify_one();
        }
    }

    /// Dispatches `req` unless `max_queue_depth > 0` and queued requests already reached it.
    #[inline]
    #[allow(clippy::result_large_err)]
    pub fn try_dispatch(&self, req: ParsedRequest) -> Result<(), ParsedRequest> {
        let wake_wid = {
            let mut st = self.state.lock();
            if self.max_queue_depth > 0 && st.queue.len() >= self.max_queue_depth {
                return Err(req);
            }
            st.queue.push_back(req);
            st.idle_stack.pop()
        };
        if let Some(wid) = wake_wid {
            self.slots[wid].cv.notify_one();
        }
        Ok(())
    }

    #[inline]
    pub fn try_take(&self) -> Option<ParsedRequest> {
        self.state.lock().queue.pop_front()
    }

    pub fn retire_worker(&self, worker_id: usize) {
        if let Some(slot) = self.slots.get(worker_id) {
            slot.retire.store(true, Ordering::SeqCst);
            let _g = self.state.lock();
            slot.cv.notify_one();
        }
    }

    pub fn unretire_worker(&self, worker_id: usize) {
        if let Some(slot) = self.slots.get(worker_id) {
            slot.retire.store(false, Ordering::SeqCst);
        }
    }

    #[inline]
    pub fn is_retired(&self, worker_id: usize) -> bool {
        self.slots
            .get(worker_id)
            .is_some_and(|s| s.retire.load(Ordering::Acquire))
    }

    pub fn wait_take(
        &self,
        worker_id: usize,
        timeout: Option<Duration>,
        shutdown: &AtomicBool,
    ) -> Option<ParsedRequest> {
        let slot = &self.slots[worker_id];
        let mut st = self.state.lock();

        if slot.retire.load(Ordering::Acquire) {
            if !st.queue.is_empty() {
                if let Some(next_wid) = st.idle_stack.pop() {
                    self.slots[next_wid].cv.notify_one();
                }
            }
            return None;
        }
        if let Some(req) = st.queue.pop_front() {
            return Some(req);
        }
        if shutdown.load(Ordering::Acquire) || slot.interrupt.swap(false, Ordering::AcqRel) {
            return None;
        }

        st.idle_stack.push(worker_id);
        match timeout {
            Some(dur) => {
                let _ = slot.cv.wait_for(&mut st, dur);
            }
            None => {
                slot.cv.wait(&mut st);
            }
        }
        if let Some(pos) = st.idle_stack.iter().position(|&id| id == worker_id) {
            st.idle_stack.swap_remove(pos);
        }
        slot.interrupt.store(false, Ordering::Release);
        if slot.retire.load(Ordering::Acquire) {
            if !st.queue.is_empty() {
                if let Some(next_wid) = st.idle_stack.pop() {
                    self.slots[next_wid].cv.notify_one();
                }
            }
            return None;
        }
        st.queue.pop_front()
    }

    #[inline]
    pub fn wake_worker(&self, worker_id: usize) {
        let slot = &self.slots[worker_id];
        slot.interrupt.store(true, Ordering::SeqCst);
        {
            let _g = self.state.lock();
        }
        slot.cv.notify_one();
    }

    pub fn wake_all(&self) {
        for slot in &self.slots {
            slot.interrupt.store(true, Ordering::SeqCst);
        }
        {
            let _g = self.state.lock();
        }
        for slot in &self.slots {
            slot.cv.notify_one();
        }
    }
}
