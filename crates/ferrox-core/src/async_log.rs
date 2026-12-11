use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

pub const DEFAULT_MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const BATCH_TARGET_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogTarget {
    Stdout,
    Stderr,
    File(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggerStats {
    pub written_lines: u64,
    pub written_bytes: u64,
    pub dropped_lines: u64,
    pub dropped_bytes: u64,
    pub queued_bytes: usize,
    pub flushes: u64,
    pub closed: bool,
}

struct QueueState {
    pending: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
    flush_gen: u64,
    flushed_gen: u64,
    reopen_gen: u64,
    reopened_gen: u64,
}

struct QueueRuntime {
    state: Mutex<QueueState>,
    wake_cv: Condvar,
    flushed_cv: Condvar,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl QueueRuntime {
    fn new(closed: bool) -> Self {
        Self {
            state: Mutex::new(QueueState {
                pending: VecDeque::with_capacity(256),
                queued_bytes: 0,
                closed,
                flush_gen: 0,
                flushed_gen: 0,
                reopen_gen: 0,
                reopened_gen: 0,
            }),
            wake_cv: Condvar::new(),
            flushed_cv: Condvar::new(),
            thread: Mutex::new(None),
        }
    }
}

struct Inner {
    target: LogTarget,
    max_queue_bytes: usize,
    closed: AtomicBool,
    owner_pid: AtomicU32,
    init_lock: AtomicU32,
    runtime: AtomicPtr<QueueRuntime>,
    written_lines: AtomicU64,
    written_bytes: AtomicU64,
    dropped_lines: AtomicU64,
    dropped_bytes: AtomicU64,
    flushes: AtomicU64,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if self.owner_pid.load(Ordering::Acquire) == std::process::id() {
            let ptr = self.runtime.load(Ordering::Acquire);
            if !ptr.is_null() {
                unsafe {
                    drop(Arc::from_raw(ptr));
                }
            }
        }
    }
}

enum WriterSink {
    Stdout(io::Stdout),
    Stderr(io::Stderr),
    File(File),
}

impl WriterSink {
    fn open(target: &LogTarget) -> io::Result<Self> {
        match target {
            LogTarget::Stdout => Ok(Self::Stdout(io::stdout())),
            LogTarget::Stderr => Ok(Self::Stderr(io::stderr())),
            LogTarget::File(path) => {
                let file = OpenOptions::new().create(true).append(true).open(path)?;
                Ok(Self::File(file))
            }
        }
    }

    fn write_all_batch(&mut self, data: &[u8]) {
        match self {
            Self::Stdout(out) => {
                let _ = out.write_all(data);
                let _ = out.flush();
            }
            Self::Stderr(err) => {
                let _ = err.write_all(data);
                let _ = err.flush();
            }
            Self::File(file) => {
                let _ = file.write_all(data);
            }
        }
    }

    fn flush(&mut self) {
        match self {
            Self::Stdout(out) => {
                let _ = out.flush();
            }
            Self::Stderr(err) => {
                let _ = err.flush();
            }
            Self::File(file) => {
                let _ = file.flush();
            }
        }
    }
}

/// Bounded lock-free-enqueue/batching async logger with logrotate `reopen` and `fork(2)` safety.
pub struct AsyncLogger {
    inner: Arc<Inner>,
}

impl Drop for AsyncLogger {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.close();
        }
    }
}

impl AsyncLogger {
    pub fn new(target: LogTarget, max_queue_bytes: usize) -> io::Result<Self> {
        let cap = if max_queue_bytes == 0 {
            DEFAULT_MAX_QUEUE_BYTES
        } else {
            max_queue_bytes
        };
        let sink = WriterSink::open(&target)?;
        let rt = Arc::new(QueueRuntime::new(false));
        let raw_rt = Arc::into_raw(Arc::clone(&rt)) as *mut QueueRuntime;
        let inner = Arc::new(Inner {
            target,
            max_queue_bytes: cap,
            closed: AtomicBool::new(false),
            owner_pid: AtomicU32::new(std::process::id()),
            init_lock: AtomicU32::new(0),
            runtime: AtomicPtr::new(raw_rt),
            written_lines: AtomicU64::new(0),
            written_bytes: AtomicU64::new(0),
            dropped_lines: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
        });
        let handle = spawn_flusher(Arc::clone(&inner), Arc::clone(&rt), sink)?;
        *rt.thread.lock() = Some(handle);
        Ok(Self { inner })
    }

    /// Returns a process-local `QueueRuntime`, recreating it lock-free in child processes after `fork(2)`.
    fn ensure_runtime(&self) -> Arc<QueueRuntime> {
        let cur_pid = std::process::id();
        loop {
            if self.inner.owner_pid.load(Ordering::Acquire) == cur_pid {
                let ptr = self.inner.runtime.load(Ordering::Acquire);
                unsafe { Arc::increment_strong_count(ptr) };
                return unsafe { Arc::from_raw(ptr) };
            }

            if self
                .inner
                .init_lock
                .compare_exchange_weak(0, cur_pid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if self.inner.owner_pid.load(Ordering::Acquire) != cur_pid {
                    let is_closed = self.inner.closed.load(Ordering::Acquire);
                    let new_rt = Arc::new(QueueRuntime::new(is_closed));
                    if !is_closed {
                        if let Ok(sink) = WriterSink::open(&self.inner.target) {
                            if let Ok(handle) =
                                spawn_flusher(Arc::clone(&self.inner), Arc::clone(&new_rt), sink)
                            {
                                *new_rt.thread.lock() = Some(handle);
                            }
                        } else {
                            new_rt.state.lock().closed = true;
                        }
                    }
                    // Intentionally leak parent's inherited runtime ref in the child so we never
                    // destroy inherited OS mutex/condvar primitives from a multi-threaded parent.
                    let raw = Arc::into_raw(Arc::clone(&new_rt)) as *mut QueueRuntime;
                    self.inner.runtime.store(raw, Ordering::Release);
                    self.inner.owner_pid.store(cur_pid, Ordering::Release);
                    self.inner.init_lock.store(0, Ordering::Release);
                    return new_rt;
                }
                self.inner.init_lock.store(0, Ordering::Release);
            } else {
                std::hint::spin_loop();
            }
        }
    }

    pub fn write(&self, data: &[u8]) -> bool {
        let rt = self.ensure_runtime();
        if data.is_empty() {
            return true;
        }
        let mut st = rt.state.lock();
        if st.closed
            || self.inner.closed.load(Ordering::Relaxed)
            || st.queued_bytes.saturating_add(data.len()) > self.inner.max_queue_bytes
        {
            self.inner.dropped_lines.fetch_add(1, Ordering::Relaxed);
            self.inner
                .dropped_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            return false;
        }
        st.queued_bytes += data.len();
        st.pending.push_back(data.to_vec());
        rt.wake_cv.notify_one();
        true
    }

    pub fn flush(&self) {
        let rt = self.ensure_runtime();
        let mut st = rt.state.lock();
        if st.closed {
            return;
        }
        st.flush_gen += 1;
        let target = st.flush_gen;
        rt.wake_cv.notify_one();
        while st.flushed_gen < target && !st.closed {
            rt.flushed_cv.wait(&mut st);
        }
    }

    pub fn reopen(&self) {
        let rt = self.ensure_runtime();
        let mut st = rt.state.lock();
        if st.closed {
            return;
        }
        st.reopen_gen += 1;
        let target = st.reopen_gen;
        rt.wake_cv.notify_one();
        while st.reopened_gen < target && !st.closed {
            rt.flushed_cv.wait(&mut st);
        }
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        if self.inner.owner_pid.load(Ordering::Acquire) == std::process::id() {
            let rt = self.ensure_runtime();
            {
                let mut st = rt.state.lock();
                st.closed = true;
                rt.wake_cv.notify_all();
                rt.flushed_cv.notify_all();
            }
            let handle = rt.thread.lock().take();
            if let Some(h) = handle {
                let _ = h.join();
            }
        }
    }

    pub fn stats(&self) -> LoggerStats {
        let rt = self.ensure_runtime();
        let st = rt.state.lock();
        LoggerStats {
            written_lines: self.inner.written_lines.load(Ordering::Relaxed),
            written_bytes: self.inner.written_bytes.load(Ordering::Relaxed),
            dropped_lines: self.inner.dropped_lines.load(Ordering::Relaxed),
            dropped_bytes: self.inner.dropped_bytes.load(Ordering::Relaxed),
            queued_bytes: st.queued_bytes,
            flushes: self.inner.flushes.load(Ordering::Relaxed),
            closed: st.closed || self.inner.closed.load(Ordering::Relaxed),
        }
    }
}

fn spawn_flusher(
    inner: Arc<Inner>,
    rt: Arc<QueueRuntime>,
    sink: WriterSink,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("ferrox-logger".to_string())
        .spawn(move || run_flusher(inner, rt, sink))
}

fn run_flusher(inner: Arc<Inner>, rt: Arc<QueueRuntime>, mut sink: WriterSink) {
    let mut batch = Vec::with_capacity(BATCH_TARGET_BYTES);

    loop {
        let (batch_lines, reopen_target, flush_target, should_exit) = {
            let mut st = rt.state.lock();
            while st.pending.is_empty()
                && st.reopen_gen == st.reopened_gen
                && st.flush_gen == st.flushed_gen
                && !st.closed
            {
                rt.wake_cv.wait(&mut st);
            }

            batch.clear();
            let mut lines = 0u64;
            while let Some(front) = st.pending.front() {
                if !batch.is_empty() && batch.len() + front.len() > BATCH_TARGET_BYTES {
                    break;
                }
                let item = st.pending.pop_front().unwrap();
                st.queued_bytes = st.queued_bytes.saturating_sub(item.len());
                batch.extend_from_slice(&item);
                lines += 1;
                if batch.len() >= BATCH_TARGET_BYTES {
                    break;
                }
            }

            let pending_empty = st.pending.is_empty();
            let reopen_t = if pending_empty && st.reopen_gen > st.reopened_gen {
                Some(st.reopen_gen)
            } else {
                None
            };
            let flush_t = if pending_empty && st.flush_gen > st.flushed_gen {
                Some(st.flush_gen)
            } else {
                None
            };
            let exit_now = pending_empty && st.closed;
            (lines, reopen_t, flush_t, exit_now)
        };

        if batch_lines > 0 {
            sink.write_all_batch(&batch);
            inner
                .written_lines
                .fetch_add(batch_lines, Ordering::Relaxed);
            inner
                .written_bytes
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
        }

        if let Some(target_reopen) = reopen_target {
            sink.flush();
            if let Ok(new_sink) = WriterSink::open(&inner.target) {
                sink = new_sink;
            }
            let mut st = rt.state.lock();
            if st.reopened_gen < target_reopen {
                st.reopened_gen = target_reopen;
            }
            rt.flushed_cv.notify_all();
        }

        if let Some(target_flush) = flush_target {
            sink.flush();
            inner.flushes.fetch_add(1, Ordering::Relaxed);
            let mut st = rt.state.lock();
            if st.flushed_gen < target_flush {
                st.flushed_gen = target_flush;
            }
            rt.flushed_cv.notify_all();
        }

        if should_exit {
            sink.flush();
            let mut st = rt.state.lock();
            st.reopened_gen = st.reopen_gen;
            st.flushed_gen = st.flush_gen;
            rt.flushed_cv.notify_all();
            break;
        }
    }
}
