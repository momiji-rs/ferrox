use ferrox_core::dispatch::{BodyStream, Dispatcher, StreamControl};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct UbfCtx {
    dispatcher: *const Dispatcher,
    worker_id: usize,
}

unsafe extern "C" fn trampoline<F, R>(arg: *mut c_void) -> *mut c_void
where
    F: FnOnce() -> R,
{
    let slot = unsafe { &mut *(arg as *mut (Option<F>, Option<std::thread::Result<R>>)) };
    let f = slot.0.take().expect("nogvl closure already taken");
    slot.1 = Some(catch_unwind(AssertUnwindSafe(f)));
    std::ptr::null_mut()
}

unsafe extern "C" fn worker_ubf(arg: *mut c_void) {
    if !arg.is_null() {
        let ctx = unsafe { &*(arg as *const UbfCtx) };
        let dispatcher = unsafe { &*ctx.dispatcher };
        dispatcher.wake_worker(ctx.worker_id);
    }
}

/// Releases the per-Ractor GVL for `f`, waking `worker_id` if the Ruby VM interrupts this thread.
pub fn without_gvl_worker<F, R>(dispatcher: &Dispatcher, worker_id: usize, f: F) -> R
where
    F: FnOnce() -> R,
{
    let mut slot: (Option<F>, Option<std::thread::Result<R>>) = (Some(f), None);
    let mut ctx = UbfCtx {
        dispatcher: dispatcher as *const Dispatcher,
        worker_id,
    };
    unsafe {
        rb_sys::rb_thread_call_without_gvl(
            Some(trampoline::<F, R>),
            (&mut slot as *mut (Option<F>, Option<std::thread::Result<R>>)).cast::<c_void>(),
            Some(worker_ubf),
            (&mut ctx as *mut UbfCtx).cast::<c_void>(),
        );
    }
    match slot.1.expect("nogvl closure did not run") {
        Ok(val) => val,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Releases the GVL for a non-interruptible blocking wait (such as joining native threads on stop).
pub fn without_gvl<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    let mut slot: (Option<F>, Option<std::thread::Result<R>>) = (Some(f), None);
    unsafe {
        rb_sys::rb_thread_call_without_gvl(
            Some(trampoline::<F, R>),
            (&mut slot as *mut (Option<F>, Option<std::thread::Result<R>>)).cast::<c_void>(),
            None,
            std::ptr::null_mut(),
        );
    }
    match slot.1.expect("nogvl closure did not run") {
        Ok(val) => val,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

struct StreamUbfCtx {
    ctrl: *const StreamControl,
}

unsafe extern "C" fn stream_ubf(arg: *mut c_void) {
    if !arg.is_null() {
        let ctx = unsafe { &*(arg as *const StreamUbfCtx) };
        let ctrl = unsafe { &*ctx.ctrl };
        ctrl.notify_interrupt();
    }
}

/// Releases the per-Ractor GVL while waiting for streaming backpressure to drain.
pub fn without_gvl_stream<F, R>(ctrl: &StreamControl, f: F) -> R
where
    F: FnOnce() -> R,
{
    let mut slot: (Option<F>, Option<std::thread::Result<R>>) = (Some(f), None);
    let mut ctx = StreamUbfCtx {
        ctrl: ctrl as *const StreamControl,
    };
    unsafe {
        rb_sys::rb_thread_call_without_gvl(
            Some(trampoline::<F, R>),
            (&mut slot as *mut (Option<F>, Option<std::thread::Result<R>>)).cast::<c_void>(),
            Some(stream_ubf),
            (&mut ctx as *mut StreamUbfCtx).cast::<c_void>(),
        );
    }
    match slot.1.expect("nogvl closure did not run") {
        Ok(val) => val,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

struct BodyStreamUbfCtx {
    stream: *const BodyStream,
}

unsafe extern "C" fn body_stream_ubf(arg: *mut c_void) {
    if !arg.is_null() {
        let ctx = unsafe { &*(arg as *const BodyStreamUbfCtx) };
        let stream = unsafe { &*ctx.stream };
        stream.notify_interrupt();
    }
}

/// Releases the per-Ractor GVL while waiting for inbound request body bytes to arrive.
pub fn without_gvl_body_stream<F, R>(stream: &BodyStream, f: F) -> R
where
    F: FnOnce() -> R,
{
    let mut slot: (Option<F>, Option<std::thread::Result<R>>) = (Some(f), None);
    let mut ctx = BodyStreamUbfCtx {
        stream: stream as *const BodyStream,
    };
    unsafe {
        rb_sys::rb_thread_call_without_gvl(
            Some(trampoline::<F, R>),
            (&mut slot as *mut (Option<F>, Option<std::thread::Result<R>>)).cast::<c_void>(),
            Some(body_stream_ubf),
            (&mut ctx as *mut BodyStreamUbfCtx).cast::<c_void>(),
        );
    }
    match slot.1.expect("nogvl closure did not run") {
        Ok(val) => val,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Yields the GVL so other Ruby threads in `:threaded` mode can run.
#[inline]
pub fn thread_schedule() {
    unsafe { rb_sys::rb_thread_schedule() };
}
