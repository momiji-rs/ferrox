use crate::gvl::{thread_schedule, without_gvl_body_stream};
use crate::io_shard::InputResume;
use crate::server::ServerState;
use ferrox_core::dispatch::{unpack_req_id, BodyReadResult, BodyStream, BodyWaitResult};
use magnus::{prelude::*, DataTypeFunctions, Error, RString, Ruby, TypedData, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const MAX_READ_SLICE: usize = 64 * 1024;
const H2_STREAM_REPLENISH_THRESHOLD: usize = 32 * 1024;

#[derive(TypedData)]
#[magnus(class = "Ferrox::Native::BodyStream", free_immediately, size)]
pub struct NativeBodyStream {
    stream: Arc<BodyStream>,
    server: Arc<ServerState>,
    wire_req_id: u64,
    h2_stream_id: u32,
    unacked_h2_bytes: AtomicUsize,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativeBodyStream>();
};

impl DataTypeFunctions for NativeBodyStream {
    fn size(&self) -> usize {
        std::mem::size_of::<Self>() + self.stream.buffered_bytes()
    }
}

impl Drop for NativeBodyStream {
    fn drop(&mut self) {
        self.close_internal();
    }
}

impl NativeBodyStream {
    pub fn new(
        stream: Arc<BodyStream>,
        server: Arc<ServerState>,
        wire_req_id: u64,
        h2_stream_id: u32,
    ) -> Self {
        Self {
            stream,
            server,
            wire_req_id,
            h2_stream_id,
            unacked_h2_bytes: AtomicUsize::new(0),
        }
    }

    fn notify_shard_credit(&self, consumed: usize, should_resume: bool) {
        let (shard_id, gen, conn_id) = unpack_req_id(self.wire_req_id);
        let Some(shard) = self.server.io_shards.get(shard_id) else {
            return;
        };

        if self.h2_stream_id != 0 {
            let prev = self.unacked_h2_bytes.fetch_add(consumed, Ordering::AcqRel);
            let total = prev.saturating_add(consumed);
            if total > 0 && (should_resume || total >= H2_STREAM_REPLENISH_THRESHOLD) {
                let credit = self.unacked_h2_bytes.swap(0, Ordering::AcqRel);
                if credit > 0 {
                    shard.push_input_resume(InputResume {
                        conn_id,
                        gen,
                        h2_stream_id: self.h2_stream_id,
                        credit: credit.min(u32::MAX as usize) as u32,
                    });
                }
            }
        } else if should_resume {
            shard.push_input_resume(InputResume {
                conn_id,
                gen,
                h2_stream_id: 0,
                credit: 0,
            });
        }
    }

    fn close_internal(&self) {
        let was_paused = self.stream.close_reader();
        if self.h2_stream_id == 0 && was_paused {
            let (shard_id, gen, conn_id) = unpack_req_id(self.wire_req_id);
            if let Some(shard) = self.server.io_shards.get(shard_id) {
                shard.push_input_resume(InputResume {
                    conn_id,
                    gen,
                    h2_stream_id: 0,
                    credit: 0,
                });
            }
        }
    }

    pub fn read_nonblock(ruby: &Ruby, rb_self: &Self, max_len: usize) -> Result<Value, Error> {
        if max_len == 0 {
            return Ok(ruby.str_from_slice(&[]).as_value());
        }
        let cap = max_len.min(MAX_READ_SLICE);
        let mut buf = rb_self.server.buffer_pool.take();
        buf.clear();
        let (res, should_resume) = rb_self.stream.read_nonblock(cap, &mut buf);
        match res {
            BodyReadResult::Data(n) => {
                rb_self.notify_shard_credit(n, should_resume);
                let rstr = ruby.str_from_slice(&buf);
                rb_self.server.buffer_pool.put(buf);
                Ok(rstr.as_value())
            }
            BodyReadResult::WouldBlock => {
                rb_self.server.buffer_pool.put(buf);
                Ok(ruby.to_symbol("wait_readable").as_value())
            }
            BodyReadResult::Eof => {
                rb_self.server.buffer_pool.put(buf);
                Ok(ruby.qnil().as_value())
            }
            BodyReadResult::Error(err) => {
                rb_self.server.buffer_pool.put(buf);
                Err(Error::new(ruby.exception_io_error(), err.message()))
            }
        }
    }

    pub fn read_blocking(ruby: &Ruby, rb_self: &Self, max_len: usize) -> Result<Value, Error> {
        if max_len == 0 {
            return Ok(ruby.str_from_slice(&[]).as_value());
        }
        let cap = max_len.min(MAX_READ_SLICE);
        let mut buf = rb_self.server.buffer_pool.take();
        loop {
            buf.clear();
            let (res, should_resume) = rb_self.stream.read_nonblock(cap, &mut buf);
            match res {
                BodyReadResult::Data(n) => {
                    rb_self.notify_shard_credit(n, should_resume);
                    let rstr = ruby.str_from_slice(&buf);
                    rb_self.server.buffer_pool.put(buf);
                    return Ok(rstr.as_value());
                }
                BodyReadResult::Eof => {
                    rb_self.server.buffer_pool.put(buf);
                    return Ok(ruby.qnil().as_value());
                }
                BodyReadResult::Error(err) => {
                    rb_self.server.buffer_pool.put(buf);
                    return Err(Error::new(ruby.exception_io_error(), err.message()));
                }
                BodyReadResult::WouldBlock => {
                    let wait_res = without_gvl_body_stream(&rb_self.stream, || {
                        rb_self.stream.wait_readable(&rb_self.server.shutdown)
                    });
                    match wait_res {
                        BodyWaitResult::Readable => {}
                        BodyWaitResult::Closed => {
                            rb_self.server.buffer_pool.put(buf);
                            return Ok(ruby.qnil().as_value());
                        }
                        BodyWaitResult::Interrupted => {
                            thread_schedule();
                        }
                    }
                }
            }
        }
    }

    pub fn arm_wake(rb_self: &Self, fd: i32) -> bool {
        rb_self.stream.arm_read_wake_fd(fd);
        true
    }

    pub fn disarm_wake(rb_self: &Self) {
        rb_self.stream.disarm_read_wake_fd();
    }

    pub fn is_eof(rb_self: &Self) -> bool {
        rb_self.stream.is_eof()
    }

    pub fn is_closed(rb_self: &Self) -> bool {
        rb_self.stream.is_closed_by_reader()
    }

    pub fn close(rb_self: &Self) {
        rb_self.close_internal();
    }

    pub fn trailers(ruby: &Ruby, rb_self: &Self) -> Result<Value, Error> {
        let Some(pairs) = rb_self.stream.trailers_snapshot() else {
            return Ok(ruby.qnil().as_value());
        };
        let hash = ruby.hash_new_capa(pairs.len());
        for (k, v) in pairs {
            let k_rstr = ruby.str_new(&k);
            let v_rstr = ruby.str_new(&v);
            if let Some(existing) = hash.get(k_rstr) {
                if let Some(ex_str) = RString::from_value(existing) {
                    let ex_bytes = unsafe { ex_str.as_slice() };
                    let mut merged = Vec::with_capacity(ex_bytes.len() + 2 + v.len());
                    merged.extend_from_slice(ex_bytes);
                    merged.extend_from_slice(b", ");
                    merged.extend_from_slice(v.as_bytes());
                    hash.aset(k_rstr, ruby.str_from_slice(&merged))?;
                    continue;
                }
            }
            hash.aset(k_rstr, v_rstr)?;
        }
        Ok(hash.as_value())
    }
}
