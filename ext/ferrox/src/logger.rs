use ferrox_core::async_log::{AsyncLogger, LogTarget};
use magnus::{prelude::*, Error, RHash, RString, Ruby, Value};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

static LOGGER_REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<AsyncLogger>>>> = OnceLock::new();
static NEXT_LOGGER_ID: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<AsyncLogger>>> {
    LOGGER_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_logger(id: u64) -> Option<Arc<AsyncLogger>> {
    registry().lock().get(&id).cloned()
}

pub fn logger_create(ruby: &Ruby, target: String, max_queue_bytes: usize) -> Result<u64, Error> {
    let log_target = match target.as_str() {
        "stdout" => LogTarget::Stdout,
        "stderr" => LogTarget::Stderr,
        path => {
            if path.is_empty() {
                return Err(Error::new(
                    ruby.exception_arg_error(),
                    "logger target path cannot be empty",
                ));
            }
            LogTarget::File(PathBuf::from(path))
        }
    };

    let logger = AsyncLogger::new(log_target, max_queue_bytes).map_err(|e| {
        Error::new(
            ruby.exception_runtime_error(),
            format!("failed to initialize Ferrox::Logger ({target}): {e}"),
        )
    })?;

    let id = NEXT_LOGGER_ID.fetch_add(1, Ordering::Relaxed);
    registry().lock().insert(id, Arc::new(logger));
    Ok(id)
}

pub fn logger_write(id: u64, msg: RString) -> bool {
    let Some(logger) = get_logger(id) else {
        return false;
    };
    let bytes = unsafe { msg.as_slice() };
    logger.write(bytes)
}

pub fn logger_flush(id: u64) -> Value {
    if let Some(logger) = get_logger(id) {
        crate::gvl::without_gvl(|| logger.flush());
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn logger_reopen(id: u64) -> Value {
    if let Some(logger) = get_logger(id) {
        crate::gvl::without_gvl(|| logger.reopen());
    }
    Ruby::get().unwrap().qnil().as_value()
}

pub fn logger_stats(ruby: &Ruby, id: u64) -> Result<RHash, Error> {
    let h = ruby.hash_new();
    let Some(logger) = get_logger(id) else {
        h.aset(ruby.to_symbol("written_lines"), 0u64)?;
        h.aset(ruby.to_symbol("written_bytes"), 0u64)?;
        h.aset(ruby.to_symbol("dropped_lines"), 0u64)?;
        h.aset(ruby.to_symbol("dropped_bytes"), 0u64)?;
        h.aset(ruby.to_symbol("queued_bytes"), 0usize)?;
        h.aset(ruby.to_symbol("flushes"), 0u64)?;
        h.aset(ruby.to_symbol("closed"), true)?;
        return Ok(h);
    };
    let st = logger.stats();
    h.aset(ruby.to_symbol("written_lines"), st.written_lines)?;
    h.aset(ruby.to_symbol("written_bytes"), st.written_bytes)?;
    h.aset(ruby.to_symbol("dropped_lines"), st.dropped_lines)?;
    h.aset(ruby.to_symbol("dropped_bytes"), st.dropped_bytes)?;
    h.aset(ruby.to_symbol("queued_bytes"), st.queued_bytes)?;
    h.aset(ruby.to_symbol("flushes"), st.flushes)?;
    h.aset(ruby.to_symbol("closed"), st.closed)?;
    Ok(h)
}

pub fn logger_close(id: u64) -> Value {
    if let Some(logger) = registry().lock().remove(&id) {
        crate::gvl::without_gvl(|| logger.close());
    }
    Ruby::get().unwrap().qnil().as_value()
}
