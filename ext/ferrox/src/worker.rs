use crate::body_stream::NativeBodyStream;
use crate::env_strings;
use crate::gvl::{thread_schedule, without_gvl, without_gvl_stream, without_gvl_worker};
use crate::io_shard::HijackRequest;
use crate::server::{get_server, ServerState};
use ferrox_core::access_log::{format_access_log, AccessLogRecord};
use ferrox_core::cors::PendingCors;
use ferrox_core::date::current_http_date;
use ferrox_core::dispatch::{
    unpack_req_id, H2Head, HeaderKeyKind, MethodKind, ParsedRequest, ReadyResponse, StreamControl,
    StreamWaitResult, STREAM_CHUNK_SIZE, STREAM_HIGH_WATER,
};
use ferrox_core::h2::is_hop_by_hop_lower;
use ferrox_core::http::{
    is_forbidden_trailer_name, is_valid_token, write_chunk_frame, write_final_chunk_with_trailers,
    write_merged_vary, write_status_line, FINAL_CHUNK,
};
use magnus::r_hash::ForEach;
use magnus::{
    prelude::*, DataTypeFunctions, Error, RArray, RHash, RString, Ruby, TypedData, Value,
};
use parking_lot::Mutex;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_WORKER_BUFS: usize = 16;
const MAX_RETAINED_CAP: usize = 64 * 1024;

struct AccessLogMeta {
    remote_addr: Option<Arc<str>>,
    method: String,
    path: String,
    query: String,
    protocol: &'static str,
    scheme: &'static str,
    request_id: Option<String>,
    user_agent: Option<String>,
    referer: Option<String>,
    enqueued_at_ns: u64,
    queue_wait_ns: u64,
    stream_status: u16,
    stream_bytes: u64,
}

fn extract_access_log_meta(req: &ParsedRequest, queue_wait_ns: u64) -> Box<AccessLogMeta> {
    let raw = &req.raw_buf;
    let method = match req.method {
        MethodKind::Get => "GET".to_string(),
        MethodKind::Post => "POST".to_string(),
        MethodKind::Put => "PUT".to_string(),
        MethodKind::Patch => "PATCH".to_string(),
        MethodKind::Delete => "DELETE".to_string(),
        MethodKind::Options => "OPTIONS".to_string(),
        MethodKind::Head => "HEAD".to_string(),
        MethodKind::Query => "QUERY".to_string(),
        MethodKind::Other(span) => String::from_utf8_lossy(span.slice(raw)).into_owned(),
    };
    let path = String::from_utf8_lossy(req.path_info.slice(raw)).into_owned();
    let query = String::from_utf8_lossy(req.query_string.slice(raw)).into_owned();
    let protocol = if req.is_h3 {
        "HTTP/3"
    } else if req.h2_stream_id != 0 {
        "HTTP/2"
    } else if req.http11 {
        "HTTP/1.1"
    } else {
        "HTTP/1.0"
    };
    let scheme = if req.is_tls { "https" } else { "http" };

    let mut request_id = None;
    let mut user_agent = None;
    let mut referer = None;
    for &(kind, val_span) in req.headers.as_slice() {
        match kind {
            HeaderKeyKind::XRequestId if request_id.is_none() => {
                request_id = Some(String::from_utf8_lossy(val_span.slice(raw)).into_owned());
            }
            HeaderKeyKind::UserAgent if user_agent.is_none() => {
                user_agent = Some(String::from_utf8_lossy(val_span.slice(raw)).into_owned());
            }
            HeaderKeyKind::Other(name_span)
                if referer.is_none() && name_span.slice(raw).eq_ignore_ascii_case(b"referer") =>
            {
                referer = Some(String::from_utf8_lossy(val_span.slice(raw)).into_owned());
            }
            _ => {}
        }
    }

    Box::new(AccessLogMeta {
        remote_addr: req.remote_addr.clone(),
        method,
        path,
        query,
        protocol,
        scheme,
        request_id,
        user_agent,
        referer,
        enqueued_at_ns: req.enqueued_at_ns,
        queue_wait_ns,
        stream_status: 200,
        stream_bytes: 0,
    })
}

fn emit_access_log(
    server: &ServerState,
    log_meta: Option<Box<AccessLogMeta>>,
    status: u16,
    bytes: u64,
) {
    let (Some((fmt, ref logger)), Some(m)) = (&server.access_log, log_meta) else {
        return;
    };
    let duration_us = server.elapsed_ns().saturating_sub(m.enqueued_at_ns) / 1_000;
    let queue_wait_us = m.queue_wait_ns / 1_000;
    let remote = m.remote_addr.as_deref().unwrap_or("127.0.0.1");
    let rec = AccessLogRecord {
        remote_addr: remote,
        method: &m.method,
        path: &m.path,
        query: &m.query,
        protocol: m.protocol,
        scheme: m.scheme,
        status,
        bytes,
        duration_us,
        queue_wait_us,
        request_id: m.request_id.as_deref(),
        user_agent: m.user_agent.as_deref(),
        referer: m.referer.as_deref(),
    };
    let mut line = Vec::with_capacity(256);
    format_access_log(&rec, *fmt, &mut line);
    logger.write(&line);
}

struct RequestMeta {
    req_id: u64,
    h2_stream_id: u32,
    keep_alive: bool,
    http11: bool,
    is_head: bool,
    is_tls: bool,
    is_h3: bool,
    h3_alt_svc_port: u16,
    chunked: bool,
    early_hints_sent: bool,
    stream_ctrl: Option<Arc<StreamControl>>,
    pending_cors: Option<PendingCors>,
    access_log: Option<Box<AccessLogMeta>>,
}

struct WorkerInner {
    gvl_since: Instant,
    next_token: u64,
    closed: bool,
    in_flight_meta: Vec<(u64, RequestMeta)>,
    local_bufs: Vec<Vec<u8>>,
}

impl WorkerInner {
    #[inline]
    fn take_buf(&mut self, server: &ServerState) -> Vec<u8> {
        self.local_bufs
            .pop()
            .unwrap_or_else(|| server.buffer_pool.take())
    }

    #[inline]
    fn put_buf(&mut self, server: &ServerState, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > MAX_RETAINED_CAP {
            return;
        }
        buf.clear();
        if self.local_bufs.len() < MAX_WORKER_BUFS {
            self.local_bufs.push(buf);
        } else {
            server.buffer_pool.put(buf);
        }
    }
}

#[derive(TypedData)]
#[magnus(class = "Ferrox::Native::Worker", free_immediately, size)]
pub struct NativeWorker {
    server: Arc<ServerState>,
    worker_id: usize,
    slot_gen: u64,
    threaded: bool,
    inner: Mutex<WorkerInner>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativeWorker>();
};

impl DataTypeFunctions for NativeWorker {
    fn size(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        if let Some(inner) = self.inner.try_lock() {
            let meta_bytes =
                inner.in_flight_meta.capacity() * std::mem::size_of::<(u64, RequestMeta)>();
            let buf_bytes: usize = inner.local_bufs.iter().map(|b| b.capacity()).sum();
            base + meta_bytes + buf_bytes
        } else {
            base
        }
    }
}

impl Drop for NativeWorker {
    fn drop(&mut self) {
        self.close();
    }
}

impl NativeWorker {
    pub fn new(
        ruby: &Ruby,
        server_id: u64,
        worker_id: usize,
        threaded: bool,
    ) -> Result<Self, Error> {
        let server = get_server(server_id).ok_or_else(|| {
            Error::new(
                ruby.exception_arg_error(),
                format!("Unknown server_id {server_id}"),
            )
        })?;
        if worker_id >= server.max_workers {
            return Err(Error::new(
                ruby.exception_arg_error(),
                format!("Invalid worker_id {worker_id}"),
            ));
        }

        let slot_gen = server.mark_worker_started(worker_id);

        Ok(Self {
            server,
            worker_id,
            slot_gen,
            threaded,
            inner: Mutex::new(WorkerInner {
                gvl_since: Instant::now(),
                next_token: 1,
                closed: false,
                in_flight_meta: Vec::with_capacity(32),
                local_bufs: Vec::with_capacity(MAX_WORKER_BUFS),
            }),
        })
    }

    #[inline]
    fn mark_req_started(&self, enqueued_at_ns: u64) {
        let now_ns = self.server.elapsed_ns();
        if enqueued_at_ns > 0 {
            self.server
                .stats
                .queue_wait
                .observe_ns(now_ns.saturating_sub(enqueued_at_ns));
        }
        if let Some(slot) = self.server.worker_slots.get(self.worker_id) {
            let prev = slot.in_flight.fetch_add(1, Ordering::Relaxed);
            if prev == 0 {
                slot.busy_since_ns.store(now_ns, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn mark_req_finished(&self) {
        self.server.oob_dirty.store(true, Ordering::Release);
        if let Some(slot) = self.server.worker_slots.get(self.worker_id) {
            slot.served.fetch_add(1, Ordering::Relaxed);
            let mut cur = slot.in_flight.load(Ordering::Relaxed);
            loop {
                let next = cur.saturating_sub(1);
                match slot.in_flight.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        if next == 0 {
                            slot.busy_since_ns.store(0, Ordering::Relaxed);
                        }
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    pub fn close(&self) {
        let abandoned = {
            let Some(mut inner) = self.inner.try_lock() else {
                self.server
                    .mark_worker_exited(self.worker_id, self.slot_gen);
                return;
            };
            if inner.closed {
                return;
            }
            inner.closed = true;
            std::mem::take(&mut inner.in_flight_meta)
        };

        for (_, meta) in abandoned {
            let (shard_id, gen, conn_id) = unpack_req_id(meta.req_id);
            if let Some(shard) = self.server.io_shards.get(shard_id) {
                shard.push_response(ReadyResponse {
                    conn_id,
                    gen,
                    keep_alive: false,
                    is_final: true,
                    abort: true,
                    stream_ctrl: meta.stream_ctrl,
                    buf: Vec::new(),
                    file: None,
                    h2_stream_id: meta.h2_stream_id,
                    h2_head: None,
                    h2_trailers: None,
                });
            }
        }
        self.server
            .mark_worker_exited(self.worker_id, self.slot_gen);
    }

    pub fn wake(&self) {
        self.server.dispatcher.wake_worker(self.worker_id);
    }

    pub fn fiber_parked(&self) {}

    pub fn fiber_resumed(&self) {}

    pub fn is_shutdown(&self) -> bool {
        self.server.shards_shutdown.load(Ordering::Acquire)
            || self.server.shutdown.load(Ordering::Acquire)
    }

    pub fn try_claim_out_of_band(&self) -> bool {
        if !self.server.oob_dirty.load(Ordering::Acquire) {
            return false;
        }
        if self.server.draining.load(Ordering::Acquire)
            || self.server.shards_shutdown.load(Ordering::Acquire)
            || self.server.shutdown.load(Ordering::Acquire)
        {
            return false;
        }
        if self.server.dispatcher.queue_len() > 0
            || self.server.stats.in_flight_requests.load(Ordering::Acquire) > 0
        {
            return false;
        }
        if self
            .server
            .oob_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.server.oob_dirty.store(false, Ordering::Release);
        if self.server.dispatcher.queue_len() > 0
            || self.server.stats.in_flight_requests.load(Ordering::Acquire) > 0
            || self.server.draining.load(Ordering::Acquire)
            || self.server.shards_shutdown.load(Ordering::Acquire)
            || self.server.shutdown.load(Ordering::Acquire)
        {
            self.server.oob_dirty.store(true, Ordering::Release);
            self.server.oob_running.store(false, Ordering::Release);
            return false;
        }
        true
    }

    pub fn finish_out_of_band(&self) {
        self.server.oob_running.store(false, Ordering::Release);
    }

    fn do_take_one_us(&self, ruby: &Ruby, timeout_us: i64, out_slot: RArray) -> Result<i32, Error> {
        if self.threaded && self.server.target_workers.load(Ordering::Relaxed) > 1 {
            let elapsed = self.inner.lock().gvl_since.elapsed();
            if elapsed >= Duration::from_millis(1) {
                thread_schedule();
                self.inner.lock().gvl_since = Instant::now();
            }
        }

        if self.server.dispatcher.is_retired(self.worker_id) {
            return Ok(-1);
        }

        let mut req_opt = self.server.dispatcher.try_take();

        if req_opt.is_none() {
            if self.server.shutdown.load(Ordering::Acquire)
                || self.server.dispatcher.is_retired(self.worker_id)
            {
                return Ok(-1);
            }
            if timeout_us != 0 {
                let timeout = if timeout_us > 0 {
                    Some(Duration::from_micros(timeout_us as u64))
                } else {
                    None
                };
                req_opt = without_gvl_worker(&self.server.dispatcher, self.worker_id, || {
                    self.server
                        .dispatcher
                        .wait_take(self.worker_id, timeout, &self.server.shutdown)
                });
                if self.threaded {
                    self.inner.lock().gvl_since = Instant::now();
                }
            }
        }

        let Some(mut req) = req_opt else {
            return if self.server.shutdown.load(Ordering::Acquire)
                || self.server.dispatcher.is_retired(self.worker_id)
            {
                Ok(-1)
            } else {
                Ok(0)
            };
        };

        let req_id = req.req_id;
        let enqueued_at_ns = req.enqueued_at_ns;
        let queue_wait_ns = if enqueued_at_ns > 0 {
            self.server.elapsed_ns().saturating_sub(enqueued_at_ns)
        } else {
            0
        };
        let access_log = if self.server.access_log.is_some() {
            Some(extract_access_log_meta(&req, queue_wait_ns))
        } else {
            None
        };
        let is_tls = req.is_tls;
        let meta = RequestMeta {
            req_id,
            h2_stream_id: req.h2_stream_id,
            keep_alive: req.keep_alive,
            http11: req.http11,
            is_head: req.is_head,
            is_tls,
            is_h3: req.is_h3,
            h3_alt_svc_port: req.h3_alt_svc_port,
            chunked: false,
            early_hints_sent: false,
            stream_ctrl: None,
            pending_cors: req.pending_cors.take(),
            access_log,
        };

        let env_res = build_rack_env(ruby, &self.server, &mut req, is_tls);
        let token = {
            let mut inner = self.inner.lock();
            inner.put_buf(&self.server, req.raw_buf);
            let tok = inner.next_token;
            if env_res.is_ok() {
                inner.next_token = tok.wrapping_add(1).max(1);
                inner.in_flight_meta.push((tok, meta));
            }
            tok
        };

        let env = env_res?;
        self.mark_req_started(enqueued_at_ns);
        out_slot.store(0, ruby.integer_from_u64(token))?;
        out_slot.store(1, env)?;
        Ok(1)
    }

    fn do_respond(
        &self,
        ruby: &Ruby,
        req_id: u64,
        status: u16,
        headers: RHash,
        body: Value,
    ) -> Result<(), Error> {
        self.do_respond_inner(ruby, req_id, status, headers, body, None)
    }

    fn do_respond_inner(
        &self,
        ruby: &Ruby,
        req_id: u64,
        status: u16,
        headers: RHash,
        body: Value,
        trailers: Option<Vec<(String, String)>>,
    ) -> Result<(), Error> {
        let (meta, mut write_buf) = {
            let mut inner = self.inner.lock();
            let pos = inner
                .in_flight_meta
                .iter()
                .position(|(id, _)| *id == req_id);
            let Some(idx) = pos else {
                return Ok(());
            };
            let meta = inner.in_flight_meta.swap_remove(idx).1;
            let buf = inner.take_buf(&self.server);
            (meta, buf)
        };
        self.mark_req_finished();
        write_buf.clear();

        let eff_trailers = if status == 204 || status == 304 || meta.is_head {
            None
        } else {
            trailers.filter(|t| !t.is_empty())
        };

        if meta.h2_stream_id != 0 {
            let mut h2_headers = match collect_h2_headers(headers, &meta) {
                Ok(h) => h,
                Err(e) => {
                    self.inner.lock().put_buf(&self.server, write_buf);
                    return Err(e);
                }
            };
            if meta.is_head
                && status != 204
                && status != 304
                && !h2_headers.iter().any(|(k, _)| k == "content-length")
            {
                if let Some(ary) = RArray::from_value(body) {
                    let total_len: usize = unsafe { ary.as_slice() }
                        .iter()
                        .filter_map(|item| RString::from_value(*item).map(|s| s.len()))
                        .sum();
                    if total_len > 0 {
                        h2_headers.push(("content-length".to_string(), total_len.to_string()));
                    }
                }
            }
            if !(status == 204 || status == 304 || meta.is_head) {
                if let Some(s) = RString::from_value(body) {
                    write_buf.extend_from_slice(unsafe { s.as_slice() });
                } else if let Some(ary) = RArray::from_value(body) {
                    let slice = unsafe { ary.as_slice() };
                    for item in slice {
                        if let Some(s) = RString::from_value(*item) {
                            write_buf.extend_from_slice(unsafe { s.as_slice() });
                        } else {
                            let s = item.to_r_string()?;
                            write_buf.extend_from_slice(unsafe { s.as_slice() });
                        }
                    }
                } else {
                    let collected = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
                    let collected_cb = Arc::clone(&collected);
                    let proc = ruby.proc_from_fn(move |_ruby, args, _block| {
                        let mut guard = collected_cb.lock();
                        for v in args {
                            if let Some(s) = RString::from_value(*v) {
                                guard.extend_from_slice(unsafe { s.as_slice() });
                            }
                        }
                        Ok(())
                    });
                    body.funcall_with_block::<_, _, Value>("each", (), proc)?;
                    if body.respond_to("close", false)? {
                        let _ = body.funcall::<_, _, Value>("close", ());
                    }
                    let data = collected.lock();
                    write_buf.extend_from_slice(&data);
                }
            }

            let body_bytes = write_buf.len() as u64;
            let (shard_id, gen, conn_id) = unpack_req_id(meta.req_id);
            if let Some(shard) = self.server.io_shards.get(shard_id) {
                shard.push_response(ReadyResponse {
                    conn_id,
                    gen,
                    keep_alive: true,
                    is_final: true,
                    abort: false,
                    stream_ctrl: None,
                    buf: write_buf,
                    file: None,
                    h2_stream_id: meta.h2_stream_id,
                    h2_head: Some(H2Head {
                        status,
                        headers: h2_headers,
                    }),
                    h2_trailers: eff_trailers,
                });
            } else {
                self.inner.lock().put_buf(&self.server, write_buf);
            }
            emit_access_log(&self.server, meta.access_log, status, body_bytes);
            return Ok(());
        }

        if let Some(ref tr) = eff_trailers.filter(|_| meta.http11) {
            if let Err(e) = write_response_head(status, headers, &meta, false, true, &mut write_buf)
            {
                self.inner.lock().put_buf(&self.server, write_buf);
                return Err(e);
            }
            write_buf.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");

            let mut body_bytes = 0u64;
            if let Some(s) = RString::from_value(body) {
                let slice = unsafe { s.as_slice() };
                body_bytes = slice.len() as u64;
                write_chunk_frame(slice, &mut write_buf);
            } else if let Some(ary) = RArray::from_value(body) {
                for item in unsafe { ary.as_slice() } {
                    if let Some(s) = RString::from_value(*item) {
                        let slice = unsafe { s.as_slice() };
                        body_bytes += slice.len() as u64;
                        write_chunk_frame(slice, &mut write_buf);
                    } else {
                        let s = item.to_r_string()?;
                        let slice = unsafe { s.as_slice() };
                        body_bytes += slice.len() as u64;
                        write_chunk_frame(slice, &mut write_buf);
                    }
                }
            } else {
                let collected = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
                let collected_cb = Arc::clone(&collected);
                let proc = ruby.proc_from_fn(move |_ruby, args, _block| {
                    let mut guard = collected_cb.lock();
                    for v in args {
                        if let Some(s) = RString::from_value(*v) {
                            guard.extend_from_slice(unsafe { s.as_slice() });
                        }
                    }
                    Ok(())
                });
                body.funcall_with_block::<_, _, Value>("each", (), proc)?;
                if body.respond_to("close", false)? {
                    let _ = body.funcall::<_, _, Value>("close", ());
                }
                let data = collected.lock();
                body_bytes = data.len() as u64;
                write_chunk_frame(&data, &mut write_buf);
            }
            write_final_chunk_with_trailers(tr, &mut write_buf);

            let (shard_id, gen, conn_id) = unpack_req_id(meta.req_id);
            if let Some(shard) = self.server.io_shards.get(shard_id) {
                shard.push_response(ReadyResponse::single(
                    conn_id,
                    gen,
                    meta.keep_alive,
                    write_buf,
                ));
            } else {
                self.inner.lock().put_buf(&self.server, write_buf);
            }
            emit_access_log(&self.server, meta.access_log, status, body_bytes);
            return Ok(());
        }

        let (saw_content_length, _) =
            match write_response_head(status, headers, &meta, false, false, &mut write_buf) {
                Ok(pair) => pair,
                Err(e) => {
                    self.inner.lock().put_buf(&self.server, write_buf);
                    return Err(e);
                }
            };

        let mut body_bytes = 0u64;
        if status == 204 || status == 304 {
            write_buf.extend_from_slice(b"\r\n");
        } else if meta.is_head {
            if !saw_content_length {
                if let Some(ary) = RArray::from_value(body) {
                    let total_len: usize = unsafe { ary.as_slice() }
                        .iter()
                        .filter_map(|item| RString::from_value(*item).map(|s| s.len()))
                        .sum();
                    if total_len > 0 {
                        write_buf.extend_from_slice(b"content-length: ");
                        let mut buf = itoa::Buffer::new();
                        write_buf.extend_from_slice(buf.format(total_len).as_bytes());
                        write_buf.extend_from_slice(b"\r\n");
                    }
                }
            }
            write_buf.extend_from_slice(b"\r\n");
        } else if let Some(s) = RString::from_value(body) {
            let slice = unsafe { s.as_slice() };
            body_bytes = slice.len() as u64;
            if !saw_content_length {
                write_buf.extend_from_slice(b"content-length: ");
                let mut buf = itoa::Buffer::new();
                write_buf.extend_from_slice(buf.format(slice.len()).as_bytes());
                write_buf.extend_from_slice(b"\r\n");
            }
            write_buf.extend_from_slice(b"\r\n");
            write_buf.extend_from_slice(slice);
        } else if let Some(ary) = RArray::from_value(body) {
            let slice = unsafe { ary.as_slice() };
            let mut total_len = 0usize;
            for item in slice {
                if let Some(s) = RString::from_value(*item) {
                    total_len += s.len();
                }
            }
            if !saw_content_length {
                write_buf.extend_from_slice(b"content-length: ");
                let mut buf = itoa::Buffer::new();
                write_buf.extend_from_slice(buf.format(total_len).as_bytes());
                write_buf.extend_from_slice(b"\r\n");
            }
            write_buf.extend_from_slice(b"\r\n");
            let head_end = write_buf.len();
            write_buf.reserve(total_len);
            for item in slice {
                if let Some(s) = RString::from_value(*item) {
                    write_buf.extend_from_slice(unsafe { s.as_slice() });
                } else {
                    let s = item.to_r_string()?;
                    write_buf.extend_from_slice(unsafe { s.as_slice() });
                }
            }
            body_bytes = (write_buf.len() - head_end) as u64;
        } else {
            let collected = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
            let collected_cb = Arc::clone(&collected);
            let proc = ruby.proc_from_fn(move |_ruby, args, _block| {
                let mut guard = collected_cb.lock();
                for v in args {
                    if let Some(s) = RString::from_value(*v) {
                        guard.extend_from_slice(unsafe { s.as_slice() });
                    }
                }
                Ok(())
            });
            body.funcall_with_block::<_, _, Value>("each", (), proc)?;
            if body.respond_to("close", false)? {
                let _ = body.funcall::<_, _, Value>("close", ());
            }

            let data = collected.lock();
            body_bytes = data.len() as u64;
            if !saw_content_length {
                write_buf.extend_from_slice(b"content-length: ");
                let mut buf = itoa::Buffer::new();
                write_buf.extend_from_slice(buf.format(data.len()).as_bytes());
                write_buf.extend_from_slice(b"\r\n");
            }
            write_buf.extend_from_slice(b"\r\n");
            write_buf.extend_from_slice(&data);
        }

        let (shard_id, gen, conn_id) = unpack_req_id(meta.req_id);
        if let Some(shard) = self.server.io_shards.get(shard_id) {
            shard.push_response(ReadyResponse::single(
                conn_id,
                gen,
                meta.keep_alive,
                write_buf,
            ));
        } else {
            self.inner.lock().put_buf(&self.server, write_buf);
        }
        emit_access_log(&self.server, meta.access_log, status, body_bytes);
        Ok(())
    }

    pub fn stream_start(
        rb_self: &Self,
        req_id: u64,
        status: u16,
        headers: RHash,
    ) -> Result<bool, Error> {
        let (meta_snapshot, mut write_buf) = {
            let mut inner = rb_self.inner.lock();
            let pos = inner
                .in_flight_meta
                .iter()
                .position(|(id, _)| *id == req_id);
            let Some(idx) = pos else {
                return Ok(false);
            };
            let m = &inner.in_flight_meta[idx].1;
            let snapshot = RequestMeta {
                req_id: m.req_id,
                h2_stream_id: m.h2_stream_id,
                keep_alive: m.keep_alive,
                http11: m.http11,
                is_head: m.is_head,
                is_tls: m.is_tls,
                is_h3: m.is_h3,
                h3_alt_svc_port: m.h3_alt_svc_port,
                chunked: false,
                early_hints_sent: m.early_hints_sent,
                stream_ctrl: None,
                pending_cors: m.pending_cors.clone(),
                access_log: None,
            };
            let buf = inner.take_buf(&rb_self.server);
            (snapshot, buf)
        };
        write_buf.clear();

        if meta_snapshot.h2_stream_id != 0 {
            let h2_headers = match collect_h2_headers(headers, &meta_snapshot) {
                Ok(h) => h,
                Err(e) => {
                    rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
                    return Err(e);
                }
            };
            let stream_ctrl = Arc::new(StreamControl::new());
            {
                let mut inner = rb_self.inner.lock();
                if let Some((_, m)) = inner
                    .in_flight_meta
                    .iter_mut()
                    .find(|(id, _)| *id == req_id)
                {
                    m.chunked = false;
                    m.keep_alive = true;
                    m.stream_ctrl = Some(Arc::clone(&stream_ctrl));
                    if let Some(ref mut al) = m.access_log {
                        al.stream_status = status;
                    }
                } else {
                    inner.put_buf(&rb_self.server, write_buf);
                    return Ok(false);
                }
            }
            let (shard_id, gen, conn_id) = unpack_req_id(meta_snapshot.req_id);
            if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
                shard.push_response(ReadyResponse {
                    conn_id,
                    gen,
                    keep_alive: true,
                    is_final: false,
                    abort: false,
                    stream_ctrl: Some(stream_ctrl),
                    buf: write_buf,
                    file: None,
                    h2_stream_id: meta_snapshot.h2_stream_id,
                    h2_head: Some(H2Head {
                        status,
                        headers: h2_headers,
                    }),
                    h2_trailers: None,
                });
                return Ok(true);
            }
            rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
            return Ok(false);
        }

        let (saw_content_length, effective_keep_alive) =
            match write_response_head(status, headers, &meta_snapshot, true, false, &mut write_buf)
            {
                Ok(pair) => pair,
                Err(e) => {
                    rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
                    return Err(e);
                }
            };

        let chunked = status != 101 && meta_snapshot.http11 && !saw_content_length;
        if chunked {
            write_buf.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
        write_buf.extend_from_slice(b"\r\n");

        let stream_ctrl = Arc::new(StreamControl::new());
        {
            let mut inner = rb_self.inner.lock();
            if let Some((_, m)) = inner
                .in_flight_meta
                .iter_mut()
                .find(|(id, _)| *id == req_id)
            {
                m.chunked = chunked;
                m.keep_alive = effective_keep_alive;
                m.stream_ctrl = Some(Arc::clone(&stream_ctrl));
                if let Some(ref mut al) = m.access_log {
                    al.stream_status = status;
                }
            } else {
                inner.put_buf(&rb_self.server, write_buf);
                return Ok(false);
            }
        }

        let (shard_id, gen, conn_id) = unpack_req_id(meta_snapshot.req_id);
        if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
            stream_ctrl.add_queued(write_buf.len());
            shard.push_response(ReadyResponse {
                conn_id,
                gen,
                keep_alive: effective_keep_alive,
                is_final: false,
                abort: false,
                stream_ctrl: Some(stream_ctrl),
                buf: write_buf,
                file: None,
                h2_stream_id: 0,
                h2_head: None,
                h2_trailers: None,
            });
            Ok(true)
        } else {
            rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
            Ok(false)
        }
    }

    pub fn stream_write(rb_self: &Self, req_id: u64, chunk: RString) -> Result<bool, Error> {
        let (wire_req_id, h2_stream_id, keep_alive, chunked, ctrl) = {
            let inner = rb_self.inner.lock();
            let Some((_, meta)) = inner.in_flight_meta.iter().find(|(id, _)| *id == req_id) else {
                return Ok(false);
            };
            let Some(ref ctrl) = meta.stream_ctrl else {
                return Ok(false);
            };
            if ctrl.is_closed() {
                return Ok(false);
            }
            (
                meta.req_id,
                meta.h2_stream_id,
                meta.keep_alive,
                meta.h2_stream_id == 0 && meta.chunked,
                Arc::clone(ctrl),
            )
        };

        let (shard_id, gen, conn_id) = unpack_req_id(wire_req_id);
        let Some(shard) = rb_self.server.io_shards.get(shard_id) else {
            return Ok(false);
        };

        let mut offset = 0usize;
        loop {
            let total_len = unsafe { chunk.as_slice() }.len();
            if offset >= total_len {
                return Ok(true);
            }

            while ctrl.queued_bytes() >= STREAM_HIGH_WATER {
                if ctrl.is_closed() || rb_self.server.shutdown.load(Ordering::Acquire) {
                    return Ok(false);
                }
                let res = without_gvl_stream(&ctrl, || {
                    ctrl.wait_until_writable(&rb_self.server.shutdown)
                });
                match res {
                    StreamWaitResult::Writable => break,
                    StreamWaitResult::Closed => return Ok(false),
                    StreamWaitResult::Interrupted => {
                        thread_schedule();
                    }
                }
            }
            if ctrl.is_closed() || rb_self.server.shutdown.load(Ordering::Acquire) {
                return Ok(false);
            }

            let write_buf = {
                let slice = unsafe { chunk.as_slice() };
                if offset >= slice.len() {
                    return Ok(true);
                }
                let end = (offset + STREAM_CHUNK_SIZE).min(slice.len());
                let piece = &slice[offset..end];
                offset = end;
                let mut inner = rb_self.inner.lock();
                if let Some((_, m)) = inner
                    .in_flight_meta
                    .iter_mut()
                    .find(|(id, _)| *id == req_id)
                {
                    if let Some(ref mut al) = m.access_log {
                        al.stream_bytes = al.stream_bytes.saturating_add(piece.len() as u64);
                    }
                }
                let mut buf = inner.take_buf(&rb_self.server);
                buf.clear();
                if chunked {
                    write_chunk_frame(piece, &mut buf);
                } else {
                    buf.extend_from_slice(piece);
                }
                buf
            };

            ctrl.add_queued(write_buf.len());
            shard.push_response(ReadyResponse {
                conn_id,
                gen,
                keep_alive,
                is_final: false,
                abort: false,
                stream_ctrl: None,
                buf: write_buf,
                file: None,
                h2_stream_id,
                h2_head: None,
                h2_trailers: None,
            });
        }
    }

    pub fn stream_write_nonblock(
        rb_self: &Self,
        req_id: u64,
        chunk: RString,
    ) -> Result<i32, Error> {
        let (wire_req_id, h2_stream_id, keep_alive, write_buf, ctrl) = {
            let mut inner = rb_self.inner.lock();
            let Some((_, meta)) = inner
                .in_flight_meta
                .iter_mut()
                .find(|(id, _)| *id == req_id)
            else {
                return Ok(-1);
            };
            let Some(ref ctrl) = meta.stream_ctrl else {
                return Ok(-1);
            };
            if ctrl.is_closed() || rb_self.server.shutdown.load(Ordering::Acquire) {
                return Ok(-1);
            }
            let slice = unsafe { chunk.as_slice() };
            if slice.is_empty() {
                return Ok(1);
            }
            if ctrl.queued_bytes() >= STREAM_HIGH_WATER {
                return Ok(0);
            }
            let chunked = meta.h2_stream_id == 0 && meta.chunked;
            let keep_alive = meta.keep_alive;
            let wire_req_id = meta.req_id;
            let h2_stream_id = meta.h2_stream_id;
            let ctrl_arc = Arc::clone(ctrl);
            if let Some(ref mut al) = meta.access_log {
                al.stream_bytes = al.stream_bytes.saturating_add(slice.len() as u64);
            }
            let mut buf = inner.take_buf(&rb_self.server);
            buf.clear();
            if chunked {
                write_chunk_frame(slice, &mut buf);
            } else {
                buf.extend_from_slice(slice);
            }
            (wire_req_id, h2_stream_id, keep_alive, buf, ctrl_arc)
        };

        let (shard_id, gen, conn_id) = unpack_req_id(wire_req_id);
        if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
            ctrl.add_queued(write_buf.len());
            shard.push_response(ReadyResponse {
                conn_id,
                gen,
                keep_alive,
                is_final: false,
                abort: false,
                stream_ctrl: None,
                buf: write_buf,
                file: None,
                h2_stream_id,
                h2_head: None,
                h2_trailers: None,
            });
            Ok(1)
        } else {
            rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
            Ok(-1)
        }
    }

    pub fn stream_arm_wake(rb_self: &Self, req_id: u64, fd: i32) -> Result<bool, Error> {
        let ctrl = {
            let inner = rb_self.inner.lock();
            let Some((_, meta)) = inner.in_flight_meta.iter().find(|(id, _)| *id == req_id) else {
                return Ok(false);
            };
            meta.stream_ctrl.as_ref().map(Arc::clone)
        };
        let Some(ctrl) = ctrl else {
            return Ok(false);
        };
        if ctrl.is_closed() {
            return Ok(false);
        }
        ctrl.arm_wake_fd(fd);
        Ok(true)
    }

    pub fn stream_disarm_wake(rb_self: &Self, req_id: u64) -> Result<(), Error> {
        let ctrl = {
            let inner = rb_self.inner.lock();
            inner
                .in_flight_meta
                .iter()
                .find(|(id, _)| *id == req_id)
                .and_then(|(_, meta)| meta.stream_ctrl.as_ref().map(Arc::clone))
        };
        if let Some(ctrl) = ctrl {
            ctrl.disarm_wake_fd();
        }
        Ok(())
    }

    pub fn stream_finish(rb_self: &Self, req_id: u64, clean: bool) -> Result<(), Error> {
        Self::stream_finish_inner(rb_self, req_id, clean, None)
    }

    pub fn stream_finish_with_trailers(
        rb_self: &Self,
        req_id: u64,
        clean: bool,
        trailers: RHash,
    ) -> Result<(), Error> {
        let clean_trailers = if clean {
            collect_clean_trailers(trailers)?
        } else {
            Vec::new()
        };
        let opt_trailers = if clean_trailers.is_empty() {
            None
        } else {
            Some(clean_trailers)
        };
        Self::stream_finish_inner(rb_self, req_id, clean, opt_trailers)
    }

    fn stream_finish_inner(
        rb_self: &Self,
        req_id: u64,
        clean: bool,
        trailers: Option<Vec<(String, String)>>,
    ) -> Result<(), Error> {
        let (meta, write_buf, h2_trailers) = {
            let mut inner = rb_self.inner.lock();
            let pos = inner
                .in_flight_meta
                .iter()
                .position(|(id, _)| *id == req_id);
            let Some(idx) = pos else {
                return Ok(());
            };
            let meta = inner.in_flight_meta.swap_remove(idx).1;
            let mut buf = inner.take_buf(&rb_self.server);
            buf.clear();
            let h2_tr = if clean && meta.h2_stream_id != 0 && !meta.is_head {
                trailers.filter(|t| !t.is_empty())
            } else {
                if clean && meta.h2_stream_id == 0 && meta.chunked {
                    if let Some(ref tr) = trailers.filter(|t| !t.is_empty() && !meta.is_head) {
                        write_final_chunk_with_trailers(tr, &mut buf);
                    } else {
                        buf.extend_from_slice(FINAL_CHUNK);
                    }
                }
                None
            };
            (meta, buf, h2_tr)
        };
        if let Some(ref ctrl) = meta.stream_ctrl {
            ctrl.disarm_wake_fd();
        }
        rb_self.mark_req_finished();

        let (shard_id, gen, conn_id) = unpack_req_id(meta.req_id);
        if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
            shard.push_response(ReadyResponse {
                conn_id,
                gen,
                keep_alive: meta.keep_alive,
                is_final: true,
                abort: !clean,
                stream_ctrl: None,
                buf: write_buf,
                file: None,
                h2_stream_id: meta.h2_stream_id,
                h2_head: None,
                h2_trailers,
            });
        } else {
            rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
        }
        if let Some(log_meta) = meta.access_log {
            let status = log_meta.stream_status;
            let bytes = log_meta.stream_bytes;
            emit_access_log(&rb_self.server, Some(log_meta), status, bytes);
        }
        Ok(())
    }

    pub fn respond_file(
        rb_self: &Self,
        req_id: u64,
        status: u16,
        headers: RHash,
        path: String,
    ) -> Result<bool, Error> {
        if status == 206 {
            return Ok(false);
        }
        if rb_self
            .inner
            .lock()
            .in_flight_meta
            .iter()
            .find(|(id, _)| *id == req_id)
            .is_some_and(|(_, m)| m.h2_stream_id != 0 || m.early_hints_sent)
        {
            return Ok(false);
        }
        let Ok(file) = std::fs::File::open(&path) else {
            return Ok(false);
        };
        let Ok(file_meta) = file.metadata() else {
            return Ok(false);
        };
        if !file_meta.is_file() {
            return Ok(false);
        }
        let file_len = file_meta.len();

        let mut eligible = true;
        headers.foreach(|key: RString, val: Value| -> Result<ForEach, Error> {
            if val.is_nil() {
                return Ok(ForEach::Continue);
            }
            let kbytes = unsafe { key.as_slice() };
            if kbytes.eq_ignore_ascii_case(b"content-range") {
                eligible = false;
                return Ok(ForEach::Stop);
            }
            if kbytes.eq_ignore_ascii_case(b"content-length") {
                let parsed = if let Some(s) = RString::from_value(val) {
                    unsafe { std::str::from_utf8(s.as_slice()) }
                        .ok()
                        .and_then(|t| t.trim().parse::<u64>().ok())
                } else {
                    None
                };
                if parsed != Some(file_len) {
                    eligible = false;
                    return Ok(ForEach::Stop);
                }
            }
            Ok(ForEach::Continue)
        })?;
        if !eligible {
            return Ok(false);
        }

        let (meta, mut write_buf) = {
            let mut inner = rb_self.inner.lock();
            let pos = inner
                .in_flight_meta
                .iter()
                .position(|(id, _)| *id == req_id);
            let Some(idx) = pos else {
                return Ok(true);
            };
            let meta = inner.in_flight_meta.swap_remove(idx).1;
            let buf = inner.take_buf(&rb_self.server);
            (meta, buf)
        };
        rb_self.mark_req_finished();
        write_buf.clear();

        let (saw_content_length, effective_keep_alive) =
            match write_response_head(status, headers, &meta, false, false, &mut write_buf) {
                Ok(pair) => pair,
                Err(e) => {
                    rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
                    return Err(e);
                }
            };
        if !saw_content_length {
            write_buf.extend_from_slice(b"content-length: ");
            let mut itoa_buf = itoa::Buffer::new();
            write_buf.extend_from_slice(itoa_buf.format(file_len).as_bytes());
            write_buf.extend_from_slice(b"\r\n");
        }
        write_buf.extend_from_slice(b"\r\n");

        let (shard_id, gen, conn_id) = unpack_req_id(meta.req_id);
        if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
            shard.push_response(ReadyResponse::file(
                conn_id,
                gen,
                effective_keep_alive,
                write_buf,
                file,
                file_len,
            ));
        } else {
            rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
        }
        let logged_bytes = if meta.is_head { 0 } else { file_len };
        emit_access_log(&rb_self.server, meta.access_log, status, logged_bytes);
        Ok(true)
    }

    pub fn hijack(ruby: &Ruby, rb_self: &Self, req_id: u64) -> Result<Value, Error> {
        let (wire_req_id, access_log) = {
            let mut inner = rb_self.inner.lock();
            let pos = inner
                .in_flight_meta
                .iter()
                .position(|(id, _)| *id == req_id);
            let Some(idx) = pos else {
                return Ok(ruby.qnil().as_value());
            };
            if inner.in_flight_meta[idx].1.is_tls {
                return Err(Error::new(
                    ruby.exception_not_imp_error(),
                    "full rack.hijack is not supported on TLS connections",
                ));
            }
            if inner.in_flight_meta[idx].1.h2_stream_id != 0 {
                return Err(Error::new(
                    ruby.exception_not_imp_error(),
                    "full rack.hijack is not supported on HTTP/2 or HTTP/3 connections",
                ));
            }
            let meta = inner.in_flight_meta.swap_remove(idx).1;
            (meta.req_id, meta.access_log)
        };
        emit_access_log(&rb_self.server, access_log, 101, 0);
        rb_self.mark_req_finished();

        let (shard_id, gen, conn_id) = unpack_req_id(wire_req_id);
        let Some(shard) = rb_self.server.io_shards.get(shard_id) else {
            return Ok(ruby.qnil().as_value());
        };

        let reply = Arc::new((parking_lot::Mutex::new(None), parking_lot::Condvar::new()));
        shard.push_hijack(HijackRequest {
            conn_id,
            gen,
            reply: Arc::clone(&reply),
        });

        let res = without_gvl(|| {
            let (lock, cv) = &*reply;
            let mut guard = lock.lock();
            while guard.is_none() {
                cv.wait(&mut guard);
            }
            guard.take().unwrap()
        });

        match res {
            Ok(h) => Ok(ruby
                .ary_new_from_values(&[
                    ruby.integer_from_i64(i64::from(h.fd)).as_value(),
                    if h.is_unix {
                        ruby.qtrue().as_value()
                    } else {
                        ruby.qfalse().as_value()
                    },
                    ruby.str_from_slice(&h.leftover).as_value(),
                ])
                .as_value()),
            Err(()) => Ok(ruby.qnil().as_value()),
        }
    }

    pub fn take_one(
        ruby: &Ruby,
        rb_self: &Self,
        timeout_ms: i64,
        out_slot: RArray,
    ) -> Result<i32, Error> {
        rb_self.do_take_one_us(ruby, timeout_ms.saturating_mul(1000), out_slot)
    }

    pub fn take_one_us(
        ruby: &Ruby,
        rb_self: &Self,
        timeout_us: i64,
        out_slot: RArray,
    ) -> Result<i32, Error> {
        rb_self.do_take_one_us(ruby, timeout_us, out_slot)
    }

    pub fn respond(
        ruby: &Ruby,
        rb_self: &Self,
        req_id: u64,
        status: u16,
        headers: RHash,
        body: Value,
    ) -> Result<(), Error> {
        rb_self.do_respond(ruby, req_id, status, headers, body)
    }

    pub fn respond_with_trailers(
        ruby: &Ruby,
        rb_self: &Self,
        req_id: u64,
        status: u16,
        headers: RHash,
        body: Value,
        trailers: RHash,
    ) -> Result<(), Error> {
        let clean_trailers = collect_clean_trailers(trailers)?;
        let opt_trailers = if clean_trailers.is_empty() || status == 204 || status == 304 {
            None
        } else {
            Some(clean_trailers)
        };
        rb_self.do_respond_inner(ruby, req_id, status, headers, body, opt_trailers)
    }

    pub fn send_early_hints(rb_self: &Self, req_id: u64, headers: RHash) -> Result<bool, Error> {
        let (meta_snapshot, mut write_buf) = {
            let mut inner = rb_self.inner.lock();
            let pos = inner
                .in_flight_meta
                .iter()
                .position(|(id, _)| *id == req_id);
            let Some(idx) = pos else {
                return Ok(false);
            };
            let m = &inner.in_flight_meta[idx].1;
            if m.stream_ctrl.is_some() || (m.h2_stream_id == 0 && !m.http11) {
                return Ok(false);
            }
            let snapshot = RequestMeta {
                req_id: m.req_id,
                h2_stream_id: m.h2_stream_id,
                keep_alive: m.keep_alive,
                http11: m.http11,
                is_head: m.is_head,
                is_tls: m.is_tls,
                is_h3: m.is_h3,
                h3_alt_svc_port: m.h3_alt_svc_port,
                chunked: m.chunked,
                early_hints_sent: true,
                stream_ctrl: None,
                pending_cors: None,
                access_log: None,
            };
            let buf = inner.take_buf(&rb_self.server);
            (snapshot, buf)
        };
        write_buf.clear();

        if meta_snapshot.h2_stream_id != 0 {
            let h2_headers = match collect_clean_headers(headers) {
                Ok(h) => h,
                Err(e) => {
                    rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
                    return Err(e);
                }
            };
            {
                let mut inner = rb_self.inner.lock();
                if let Some((_, m)) = inner
                    .in_flight_meta
                    .iter_mut()
                    .find(|(id, _)| *id == req_id)
                {
                    m.early_hints_sent = true;
                } else {
                    inner.put_buf(&rb_self.server, write_buf);
                    return Ok(false);
                }
            }
            let (shard_id, gen, conn_id) = unpack_req_id(meta_snapshot.req_id);
            if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
                shard.push_response(ReadyResponse {
                    conn_id,
                    gen,
                    keep_alive: true,
                    is_final: false,
                    abort: false,
                    stream_ctrl: None,
                    buf: write_buf,
                    file: None,
                    h2_stream_id: meta_snapshot.h2_stream_id,
                    h2_head: Some(H2Head {
                        status: 103,
                        headers: h2_headers,
                    }),
                    h2_trailers: None,
                });
                return Ok(true);
            }
            rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
            return Ok(false);
        }

        write_buf.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
        let pairs = match collect_clean_headers(headers) {
            Ok(p) => p,
            Err(e) => {
                rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
                return Err(e);
            }
        };
        for (k, v) in &pairs {
            write_buf.extend_from_slice(k.as_bytes());
            write_buf.extend_from_slice(b": ");
            write_buf.extend_from_slice(v.as_bytes());
            write_buf.extend_from_slice(b"\r\n");
        }
        write_buf.extend_from_slice(b"\r\n");

        {
            let mut inner = rb_self.inner.lock();
            if let Some((_, m)) = inner
                .in_flight_meta
                .iter_mut()
                .find(|(id, _)| *id == req_id)
            {
                m.early_hints_sent = true;
            } else {
                inner.put_buf(&rb_self.server, write_buf);
                return Ok(false);
            }
        }

        let (shard_id, gen, conn_id) = unpack_req_id(meta_snapshot.req_id);
        if let Some(shard) = rb_self.server.io_shards.get(shard_id) {
            shard.push_response(ReadyResponse {
                conn_id,
                gen,
                keep_alive: meta_snapshot.keep_alive,
                is_final: false,
                abort: false,
                stream_ctrl: None,
                buf: write_buf,
                file: None,
                h2_stream_id: 0,
                h2_head: None,
                h2_trailers: None,
            });
            return Ok(true);
        }
        rb_self.inner.lock().put_buf(&rb_self.server, write_buf);
        Ok(false)
    }

    // Exposed directly to Ruby as a 6-argument fused response/poll FFI method.
    #[allow(clippy::too_many_arguments)]
    pub fn respond_and_take_one(
        ruby: &Ruby,
        rb_self: &Self,
        req_id: u64,
        status: u16,
        headers: RHash,
        body: Value,
        timeout_us: i64,
        out_slot: RArray,
    ) -> Result<i32, Error> {
        rb_self.do_respond(ruby, req_id, status, headers, body)?;
        rb_self.do_take_one_us(ruby, timeout_us, out_slot)
    }
}

fn collect_clean_headers(headers: RHash) -> Result<Vec<(String, String)>, Error> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(8);
    headers.foreach(|key: RString, val: Value| -> Result<ForEach, Error> {
        if val.is_nil() {
            return Ok(ForEach::Continue);
        }
        let kbytes = unsafe { key.as_slice() };
        let klower = std::str::from_utf8(kbytes)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if klower.is_empty()
            || klower.contains([':', '\r', '\n'])
            || is_hop_by_hop_lower(klower.as_bytes())
        {
            return Ok(ForEach::Continue);
        }

        let push_val = |vstr: &str, dst: &mut Vec<(String, String)>, key_s: &str| {
            for line in vstr.split('\n') {
                let clean = line.trim_end_matches('\r');
                dst.push((key_s.to_string(), clean.to_string()));
            }
        };

        if let Some(vs) = RString::from_value(val) {
            let vstr = unsafe { std::str::from_utf8(vs.as_slice()) }.unwrap_or("");
            push_val(vstr, &mut out, &klower);
        } else if let Some(arr) = RArray::from_value(val) {
            for elem in unsafe { arr.as_slice() } {
                if let Some(vs) = RString::from_value(*elem) {
                    let vstr = unsafe { std::str::from_utf8(vs.as_slice()) }.unwrap_or("");
                    push_val(vstr, &mut out, &klower);
                }
            }
        } else {
            let vs = val.to_r_string()?;
            let vstr = unsafe { std::str::from_utf8(vs.as_slice()) }.unwrap_or("");
            push_val(vstr, &mut out, &klower);
        }
        Ok(ForEach::Continue)
    })?;
    Ok(out)
}

fn collect_h2_headers(headers: RHash, meta: &RequestMeta) -> Result<Vec<(String, String)>, Error> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(12);
    current_http_date(|date_str| {
        out.push(("date".to_string(), date_str.to_string()));
    });

    let mut saw_acao = false;
    let mut saw_acac = false;
    let mut saw_aceh = false;
    let mut saw_alt_svc = false;
    let mut existing_vary: Option<String> = None;
    let has_cors = meta.pending_cors.is_some();

    headers.foreach(|key: RString, val: Value| -> Result<ForEach, Error> {
        if val.is_nil() {
            return Ok(ForEach::Continue);
        }
        let kbytes = unsafe { key.as_slice() };
        let klower = std::str::from_utf8(kbytes)
            .unwrap_or("")
            .to_ascii_lowercase();
        if klower.is_empty() || is_hop_by_hop_lower(klower.as_bytes()) {
            return Ok(ForEach::Continue);
        }
        if klower == "access-control-allow-origin" {
            saw_acao = true;
        } else if klower == "access-control-allow-credentials" {
            saw_acac = true;
        } else if klower == "access-control-expose-headers" {
            saw_aceh = true;
        } else if klower == "alt-svc" {
            saw_alt_svc = true;
        } else if klower == "vary" && has_cors {
            if let Some(vs) = RString::from_value(val) {
                let s = unsafe { std::str::from_utf8(vs.as_slice()) }
                    .unwrap_or("")
                    .to_string();
                existing_vary = Some(s);
                return Ok(ForEach::Continue);
            }
        }

        if let Some(vs) = RString::from_value(val) {
            let vbytes = unsafe { vs.as_slice() };
            let vstr = std::str::from_utf8(vbytes).unwrap_or("");
            if !vstr.contains('\n') {
                out.push((klower, vstr.to_string()));
            } else {
                for line in vstr.split('\n') {
                    out.push((klower.clone(), line.to_string()));
                }
            }
        } else if let Some(arr) = RArray::from_value(val) {
            for elem in unsafe { arr.as_slice() } {
                if let Some(vs) = RString::from_value(*elem) {
                    let vstr = unsafe { std::str::from_utf8(vs.as_slice()) }.unwrap_or("");
                    out.push((klower.clone(), vstr.to_string()));
                }
            }
        } else {
            let vs = val.to_r_string()?;
            let vstr = unsafe { std::str::from_utf8(vs.as_slice()) }.unwrap_or("");
            out.push((klower, vstr.to_string()));
        }
        Ok(ForEach::Continue)
    })?;

    if let Some(ref cors) = meta.pending_cors {
        if let Some(ref acao) = cors.allow_origin {
            if !saw_acao {
                out.push(("access-control-allow-origin".to_string(), acao.clone()));
            }
            if cors.credentials && !saw_acac {
                out.push((
                    "access-control-allow-credentials".to_string(),
                    "true".to_string(),
                ));
            }
            if let Some(ref expose) = cors.expose_header {
                if !saw_aceh {
                    out.push(("access-control-expose-headers".to_string(), expose.clone()));
                }
            }
        }
        if let Some(existing) = existing_vary {
            let mut merged = Vec::with_capacity(existing.len() + cors.vary.len() + 2);
            write_merged_vary(&existing, &cors.vary, &mut merged);
            if let Ok(s) = String::from_utf8(merged) {
                out.push(("vary".to_string(), s));
            }
        } else {
            out.push(("vary".to_string(), cors.vary.clone()));
        }
    }

    if meta.h3_alt_svc_port != 0 && !meta.is_h3 && !saw_alt_svc {
        out.push((
            "alt-svc".to_string(),
            format!("h3=\":{}\"; ma=86400", meta.h3_alt_svc_port),
        ));
    }

    Ok(out)
}

#[inline]
fn write_response_head(
    status: u16,
    headers: RHash,
    meta: &RequestMeta,
    is_streaming: bool,
    strip_content_length: bool,
    write_buf: &mut Vec<u8>,
) -> Result<(bool, bool), Error> {
    write_status_line(status, write_buf);
    current_http_date(|date_str| {
        write_buf.extend_from_slice(b"date: ");
        write_buf.extend_from_slice(date_str.as_bytes());
        write_buf.extend_from_slice(b"\r\n");
    });

    let mut saw_acao = false;
    let mut saw_acac = false;
    let mut saw_aceh = false;
    let mut saw_alt_svc = false;
    let mut saw_content_length = false;
    let mut existing_vary: Option<String> = None;
    let has_cors = meta.pending_cors.is_some();

    headers.foreach(|key: RString, val: Value| -> Result<ForEach, Error> {
        if val.is_nil() {
            return Ok(ForEach::Continue);
        }
        let kbytes = unsafe { key.as_slice() };
        if kbytes.eq_ignore_ascii_case(b"connection")
            || kbytes.eq_ignore_ascii_case(b"transfer-encoding")
            || kbytes.eq_ignore_ascii_case(b"rack.hijack")
            || (strip_content_length && kbytes.eq_ignore_ascii_case(b"content-length"))
        {
            return Ok(ForEach::Continue);
        }
        if kbytes.eq_ignore_ascii_case(b"content-length") {
            saw_content_length = true;
        } else if kbytes.eq_ignore_ascii_case(b"access-control-allow-origin") {
            saw_acao = true;
        } else if kbytes.eq_ignore_ascii_case(b"access-control-allow-credentials") {
            saw_acac = true;
        } else if kbytes.eq_ignore_ascii_case(b"access-control-expose-headers") {
            saw_aceh = true;
        } else if kbytes.eq_ignore_ascii_case(b"alt-svc") {
            saw_alt_svc = true;
        } else if kbytes.eq_ignore_ascii_case(b"vary") && has_cors {
            if let Some(vs) = RString::from_value(val) {
                let s = unsafe { std::str::from_utf8(vs.as_slice()) }
                    .unwrap_or("")
                    .to_string();
                existing_vary = Some(s);
                return Ok(ForEach::Continue);
            }
        }

        if let Some(vs) = RString::from_value(val) {
            let vbytes = unsafe { vs.as_slice() };
            if !vbytes.contains(&b'\n') {
                write_buf.extend_from_slice(kbytes);
                write_buf.extend_from_slice(b": ");
                write_buf.extend_from_slice(vbytes);
                write_buf.extend_from_slice(b"\r\n");
            } else {
                for line in vbytes.split(|&b| b == b'\n') {
                    write_buf.extend_from_slice(kbytes);
                    write_buf.extend_from_slice(b": ");
                    write_buf.extend_from_slice(line);
                    write_buf.extend_from_slice(b"\r\n");
                }
            }
        } else if let Some(arr) = RArray::from_value(val) {
            for elem in unsafe { arr.as_slice() } {
                if let Some(vs) = RString::from_value(*elem) {
                    let vbytes = unsafe { vs.as_slice() };
                    write_buf.extend_from_slice(kbytes);
                    write_buf.extend_from_slice(b": ");
                    write_buf.extend_from_slice(vbytes);
                    write_buf.extend_from_slice(b"\r\n");
                }
            }
        } else {
            let vs = val.to_r_string()?;
            let vbytes = unsafe { vs.as_slice() };
            write_buf.extend_from_slice(kbytes);
            write_buf.extend_from_slice(b": ");
            write_buf.extend_from_slice(vbytes);
            write_buf.extend_from_slice(b"\r\n");
        }
        Ok(ForEach::Continue)
    })?;

    let effective_keep_alive = if is_streaming && !meta.http11 && !saw_content_length {
        false
    } else {
        meta.keep_alive
    };
    if effective_keep_alive {
        write_buf.extend_from_slice(b"connection: keep-alive\r\n");
    } else {
        write_buf.extend_from_slice(b"connection: close\r\n");
    }

    if let Some(ref cors) = meta.pending_cors {
        if let Some(ref acao) = cors.allow_origin {
            if !saw_acao {
                write_buf.extend_from_slice(b"access-control-allow-origin: ");
                write_buf.extend_from_slice(acao.as_bytes());
                write_buf.extend_from_slice(b"\r\n");
            }
            if cors.credentials && !saw_acac {
                write_buf.extend_from_slice(b"access-control-allow-credentials: true\r\n");
            }
            if let Some(ref expose) = cors.expose_header {
                if !saw_aceh {
                    write_buf.extend_from_slice(b"access-control-expose-headers: ");
                    write_buf.extend_from_slice(expose.as_bytes());
                    write_buf.extend_from_slice(b"\r\n");
                }
            }
        }
        write_buf.extend_from_slice(b"vary: ");
        if let Some(existing) = existing_vary {
            write_merged_vary(&existing, &cors.vary, write_buf);
        } else {
            write_buf.extend_from_slice(cors.vary.as_bytes());
        }
        write_buf.extend_from_slice(b"\r\n");
    }

    if meta.h3_alt_svc_port != 0 && !meta.is_h3 && !saw_alt_svc {
        write_buf.extend_from_slice(b"alt-svc: h3=\":");
        let mut pbuf = itoa::Buffer::new();
        write_buf.extend_from_slice(pbuf.format(meta.h3_alt_svc_port).as_bytes());
        write_buf.extend_from_slice(b"\"; ma=86400\r\n");
    }

    Ok((saw_content_length, effective_keep_alive))
}

#[inline]
fn set_or_merge_known(
    ruby: &Ruby,
    env: RHash,
    key: RString,
    val: RString,
    seen_mask: &mut u32,
    bit_idx: u8,
    sep: &[u8],
) -> Result<(), Error> {
    let bit = 1u32 << bit_idx;
    if (*seen_mask & bit) == 0 {
        *seen_mask |= bit;
        env.aset(key, val)
    } else {
        merge_env_header(ruby, env, key, val, sep)
    }
}

fn merge_env_header(
    ruby: &Ruby,
    env: RHash,
    key: RString,
    new_val: RString,
    sep: &[u8],
) -> Result<(), Error> {
    if let Some(existing_val) = env.get(key) {
        if let Some(existing_str) = RString::from_value(existing_val) {
            let a = unsafe { existing_str.as_slice() };
            let b = unsafe { new_val.as_slice() };
            let mut merged = Vec::with_capacity(a.len() + sep.len() + b.len());
            merged.extend_from_slice(a);
            merged.extend_from_slice(sep);
            merged.extend_from_slice(b);
            return env.aset(key, ruby.str_from_slice(&merged));
        }
    }
    env.aset(key, new_val)
}

fn build_rack_env(
    ruby: &Ruby,
    server: &Arc<ServerState>,
    req: &mut ParsedRequest,
    is_tls: bool,
) -> Result<RHash, Error> {
    let es = env_strings::get();
    let raw = &req.raw_buf;
    let header_slice = req.headers.as_slice();
    let env = ruby.hash_new_capa(14 + header_slice.len());

    let method_val = match req.method {
        MethodKind::Get => ruby.get_inner(es.v_get),
        MethodKind::Post => ruby.get_inner(es.v_post),
        MethodKind::Put => ruby.get_inner(es.v_put),
        MethodKind::Patch => ruby.get_inner(es.v_patch),
        MethodKind::Delete => ruby.get_inner(es.v_delete),
        MethodKind::Options => ruby.get_inner(es.v_options),
        MethodKind::Head => ruby.get_inner(es.v_head),
        MethodKind::Query => ruby.get_inner(es.v_query),
        MethodKind::Other(span) => ruby.str_from_slice(span.slice(raw)),
    };
    env.aset(ruby.get_inner(es.k_request_method), method_val)?;
    env.aset(
        ruby.get_inner(es.k_path_info),
        ruby.str_from_slice(req.path_info.slice(raw)),
    )?;
    if req.query_string.len == 0 {
        env.aset(
            ruby.get_inner(es.k_query_string),
            ruby.get_inner(es.v_empty),
        )?;
    } else {
        env.aset(
            ruby.get_inner(es.k_query_string),
            ruby.str_from_slice(req.query_string.slice(raw)),
        )?;
    }
    env.aset(ruby.get_inner(es.k_script_name), ruby.get_inner(es.v_empty))?;
    env.aset(
        ruby.get_inner(es.k_server_name),
        ruby.get_inner(es.v_server_name),
    )?;
    env.aset(
        ruby.get_inner(es.k_server_port),
        ruby.get_inner(es.v_server_port),
    )?;
    env.aset(
        ruby.get_inner(es.k_server_protocol),
        if req.is_h3 {
            ruby.get_inner(es.v_http3)
        } else if req.h2_stream_id != 0 {
            ruby.get_inner(es.v_http2)
        } else if req.http11 {
            ruby.get_inner(es.v_http11)
        } else {
            ruby.get_inner(es.v_http10)
        },
    )?;
    env.aset(
        ruby.get_inner(es.k_rack_url_scheme),
        if is_tls {
            ruby.get_inner(es.v_https)
        } else {
            ruby.get_inner(es.v_http)
        },
    )?;
    env.aset(
        ruby.get_inner(es.k_rack_errors),
        ruby.get_inner(es.v_errors_stream),
    )?;
    env.aset(ruby.get_inner(es.k_rack_hijack_q), ruby.qtrue())?;
    let remote_addr_val = match req.remote_addr {
        Some(ref addr) => ruby.str_new(addr),
        None => ruby.get_inner(es.v_remote_addr),
    };
    env.aset(ruby.get_inner(es.k_remote_addr), remote_addr_val)?;
    if req.client_cert_verified {
        env.aset(
            ruby.get_inner(es.k_ssl_client_verify),
            ruby.get_inner(es.v_ssl_verify_success),
        )?;
    }

    if let Some(bs) = req.body_stream.take() {
        let native_bs = NativeBodyStream::new(bs, Arc::clone(server), req.req_id, req.h2_stream_id);
        let stream_input_cls = ruby.get_inner(es.c_stream_input);
        let input_io = stream_input_cls.funcall::<_, _, Value>("new", (native_bs,))?;
        env.aset(ruby.get_inner(es.k_rack_input), input_io)?;
    } else if let Some((file, len)) = req.body_file.take() {
        #[cfg(unix)]
        {
            use std::os::unix::io::IntoRawFd;
            let raw_fd = file.into_raw_fd();
            let file_input_cls = ruby.get_inner(es.c_file_input);
            match file_input_cls.funcall::<_, _, Value>("new", (raw_fd, len)) {
                Ok(input_io) => env.aset(ruby.get_inner(es.k_rack_input), input_io)?,
                Err(e) => {
                    unsafe {
                        libc::close(raw_fd);
                    }
                    return Err(e);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let mut buf = Vec::with_capacity(len as usize);
            let mut f = file;
            let _ = std::io::Read::read_to_end(&mut f, &mut buf);
            let stringio_cls = ruby.get_inner(es.c_stringio);
            let body_rstr = ruby.str_from_slice(&buf);
            let input_io = stringio_cls.funcall::<_, _, Value>("new", (body_rstr,))?;
            env.aset(ruby.get_inner(es.k_rack_input), input_io)?;
        }
    } else if let Some(ref decoded) = req.decoded_body {
        if decoded.is_empty() {
            env.aset(
                ruby.get_inner(es.k_rack_input),
                ruby.get_inner(es.v_empty_input),
            )?;
        } else {
            let stringio_cls = ruby.get_inner(es.c_stringio);
            let body_rstr = ruby.str_from_slice(decoded);
            let input_io = stringio_cls.funcall::<_, _, Value>("new", (body_rstr,))?;
            env.aset(ruby.get_inner(es.k_rack_input), input_io)?;
        }
    } else if req.body.len == 0 {
        env.aset(
            ruby.get_inner(es.k_rack_input),
            ruby.get_inner(es.v_empty_input),
        )?;
    } else {
        let stringio_cls = ruby.get_inner(es.c_stringio);
        let body_rstr = ruby.str_from_slice(req.body.slice(raw));
        let input_io = stringio_cls.funcall::<_, _, Value>("new", (body_rstr,))?;
        env.aset(ruby.get_inner(es.k_rack_input), input_io)?;
    }

    let mut seen_known: u32 = 0;
    let mut key_buf = [0u8; 128];
    for &(kind, val_span) in header_slice {
        let vbytes = val_span.slice(raw);
        match kind {
            HeaderKeyKind::Host => {
                let val = if vbytes == es.host_header_bytes.as_bytes() {
                    ruby.get_inner(es.v_host_header)
                } else {
                    ruby.str_from_slice(vbytes)
                };
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_host),
                    val,
                    &mut seen_known,
                    0,
                    b", ",
                )?;
            }
            HeaderKeyKind::UserAgent => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_user_agent),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    1,
                    b", ",
                )?;
            }
            HeaderKeyKind::Accept => {
                let val = if vbytes == b"*/*" {
                    ruby.get_inner(es.v_any_accept)
                } else {
                    ruby.str_from_slice(vbytes)
                };
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_accept),
                    val,
                    &mut seen_known,
                    2,
                    b", ",
                )?;
            }
            HeaderKeyKind::AcceptEncoding => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_accept_encoding),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    3,
                    b", ",
                )?;
            }
            HeaderKeyKind::AcceptLanguage => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_accept_language),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    4,
                    b", ",
                )?;
            }
            HeaderKeyKind::Connection => {
                let val = if vbytes == b"keep-alive" {
                    ruby.get_inner(es.v_keep_alive)
                } else if vbytes == b"close" {
                    ruby.get_inner(es.v_close)
                } else {
                    ruby.str_from_slice(vbytes)
                };
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_connection),
                    val,
                    &mut seen_known,
                    5,
                    b", ",
                )?;
            }
            HeaderKeyKind::Origin => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_origin),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    6,
                    b", ",
                )?;
            }
            HeaderKeyKind::Cookie => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_cookie),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    7,
                    b"; ",
                )?;
            }
            HeaderKeyKind::ContentType => {
                let val = if vbytes == b"application/json" {
                    ruby.get_inner(es.v_app_json)
                } else if vbytes == b"text/plain" {
                    ruby.get_inner(es.v_text_plain)
                } else if vbytes == b"application/x-www-form-urlencoded" {
                    ruby.get_inner(es.v_form_urlencoded)
                } else {
                    ruby.str_from_slice(vbytes)
                };
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_content_type),
                    val,
                    &mut seen_known,
                    8,
                    b", ",
                )?;
            }
            HeaderKeyKind::ContentLength => {
                let val = if vbytes == b"0" {
                    ruby.get_inner(es.v_zero)
                } else if vbytes == b"1" {
                    ruby.get_inner(es.v_one)
                } else {
                    ruby.str_from_slice(vbytes)
                };
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_content_length),
                    val,
                    &mut seen_known,
                    9,
                    b", ",
                )?;
            }
            HeaderKeyKind::Authorization => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_authorization),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    10,
                    b", ",
                )?;
            }
            HeaderKeyKind::CacheControl => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_cache_control),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    11,
                    b", ",
                )?;
            }
            HeaderKeyKind::Acrm => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_acrm),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    12,
                    b", ",
                )?;
            }
            HeaderKeyKind::Acrh => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_acrh),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    13,
                    b", ",
                )?;
            }
            HeaderKeyKind::XForwardedFor => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_x_forwarded_for),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    14,
                    b", ",
                )?;
            }
            HeaderKeyKind::XForwardedProto => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_x_forwarded_proto),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    15,
                    b", ",
                )?;
            }
            HeaderKeyKind::XRequestId => {
                set_or_merge_known(
                    ruby,
                    env,
                    ruby.get_inner(es.k_http_x_request_id),
                    ruby.str_from_slice(vbytes),
                    &mut seen_known,
                    16,
                    b", ",
                )?;
            }
            HeaderKeyKind::Other(name_span) => {
                let name_bytes = name_span.slice(raw);
                if name_bytes.contains(&b'_') {
                    continue;
                }
                if req.h2_stream_id == 0
                    && !is_tls
                    && name_bytes.eq_ignore_ascii_case(b"upgrade")
                    && vbytes.eq_ignore_ascii_case(b"websocket")
                {
                    env.aset(
                        ruby.get_inner(es.k_rack_upgrade_q),
                        ruby.to_symbol("websocket"),
                    )?;
                }
                let key_val = if 5 + name_bytes.len() <= key_buf.len() {
                    key_buf[..5].copy_from_slice(b"HTTP_");
                    for (i, &b) in name_bytes.iter().enumerate() {
                        key_buf[5 + i] = if b == b'-' {
                            b'_'
                        } else {
                            b.to_ascii_uppercase()
                        };
                    }
                    ruby.str_from_slice(&key_buf[..5 + name_bytes.len()])
                } else {
                    let mut s = Vec::with_capacity(5 + name_bytes.len());
                    s.extend_from_slice(b"HTTP_");
                    for &b in name_bytes {
                        s.push(if b == b'-' {
                            b'_'
                        } else {
                            b.to_ascii_uppercase()
                        });
                    }
                    ruby.str_from_slice(&s)
                };
                merge_env_header(ruby, env, key_val, ruby.str_from_slice(vbytes), b", ")?;
            }
        }
    }

    if !req.trailers.is_empty() {
        let trailers_hash = ruby.hash_new_capa(req.trailers.len());
        for (name, val) in &req.trailers {
            let k_rstr = ruby.str_new(name);
            let v_rstr = ruby.str_new(val);
            merge_env_header(ruby, trailers_hash, k_rstr, v_rstr, b", ")?;

            let name_bytes = name.as_bytes();
            if name_bytes.contains(&b'_') {
                continue;
            }
            let env_key_val = if 5 + name_bytes.len() <= key_buf.len() {
                key_buf[..5].copy_from_slice(b"HTTP_");
                for (i, &b) in name_bytes.iter().enumerate() {
                    key_buf[5 + i] = if b == b'-' {
                        b'_'
                    } else {
                        b.to_ascii_uppercase()
                    };
                }
                ruby.str_from_slice(&key_buf[..5 + name_bytes.len()])
            } else {
                let mut s = Vec::with_capacity(5 + name_bytes.len());
                s.extend_from_slice(b"HTTP_");
                for &b in name_bytes {
                    s.push(if b == b'-' {
                        b'_'
                    } else {
                        b.to_ascii_uppercase()
                    });
                }
                ruby.str_from_slice(&s)
            };
            merge_env_header(ruby, env, env_key_val, ruby.str_new(val), b", ")?;
        }
        env.aset(ruby.str_new("rack.trailers"), trailers_hash)?;
    }

    Ok(env)
}

fn collect_clean_trailers(trailers: RHash) -> Result<Vec<(String, String)>, Error> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(trailers.len());
    trailers.foreach(|key: Value, val: Value| -> Result<ForEach, Error> {
        if val.is_nil() {
            return Ok(ForEach::Continue);
        }
        let key_rstr = if let Some(s) = RString::from_value(key) {
            s
        } else {
            key.to_r_string()?
        };
        let kbytes = unsafe { key_rstr.as_slice() };
        let Ok(kstr) = std::str::from_utf8(kbytes) else {
            return Ok(ForEach::Continue);
        };
        let ktrimmed = kstr.trim();
        if !is_valid_token(ktrimmed.as_bytes()) {
            return Ok(ForEach::Continue);
        }
        let klower = ktrimmed.to_ascii_lowercase();
        if is_forbidden_trailer_name(&klower) {
            return Ok(ForEach::Continue);
        }

        let push_val = |vstr: &str, dst: &mut Vec<(String, String)>, key_s: &str| {
            if vstr.contains('\r') || vstr.contains('\n') {
                return;
            }
            let clean = vstr.trim_matches(|c| c == ' ' || c == '\t');
            dst.push((key_s.to_string(), clean.to_string()));
        };

        if let Some(vs) = RString::from_value(val) {
            if let Ok(vstr) = unsafe { std::str::from_utf8(vs.as_slice()) } {
                push_val(vstr, &mut out, &klower);
            }
        } else if let Some(arr) = RArray::from_value(val) {
            for elem in unsafe { arr.as_slice() } {
                if elem.is_nil() {
                    continue;
                }
                let vs = if let Some(s) = RString::from_value(*elem) {
                    s
                } else {
                    elem.to_r_string()?
                };
                if let Ok(vstr) = unsafe { std::str::from_utf8(vs.as_slice()) } {
                    push_val(vstr, &mut out, &klower);
                }
            }
        } else {
            let vs = val.to_r_string()?;
            if let Ok(vstr) = unsafe { std::str::from_utf8(vs.as_slice()) } {
                push_val(vstr, &mut out, &klower);
            }
        }
        Ok(ForEach::Continue)
    })?;
    Ok(out)
}
