use ferrox_core::cache::ShardedCache;
use magnus::{Error, RString, Ruby};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

static CACHE_REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<ShardedCache>>>> = OnceLock::new();
static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<ShardedCache>>> {
    CACHE_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_cache(cache_id: u64) -> Option<Arc<ShardedCache>> {
    registry().lock().get(&cache_id).cloned()
}

pub fn cache_create(max_entries: usize) -> u64 {
    let id = NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed);
    registry()
        .lock()
        .insert(id, Arc::new(ShardedCache::new(max_entries)));
    id
}

pub fn cache_read(ruby: &Ruby, cache_id: u64, key: RString) -> Result<Option<RString>, Error> {
    let Some(cache) = get_cache(cache_id) else {
        return Ok(None);
    };
    let key_bytes = unsafe { key.as_slice() };
    let val = cache.read(key_bytes);
    Ok(val.map(|bytes| ruby.str_from_slice(&bytes)))
}

pub fn cache_write(cache_id: u64, key: RString, val: RString, ttl_ms: Option<u64>) -> bool {
    let Some(cache) = get_cache(cache_id) else {
        return false;
    };
    let key_bytes = unsafe { key.as_slice() }.to_vec();
    let val_bytes = unsafe { val.as_slice() }.to_vec();
    cache.write(key_bytes, val_bytes, ttl_ms)
}

pub fn cache_delete(cache_id: u64, key: RString) -> bool {
    let Some(cache) = get_cache(cache_id) else {
        return false;
    };
    let key_bytes = unsafe { key.as_slice() };
    cache.delete(key_bytes)
}

pub fn cache_exist(cache_id: u64, key: RString) -> bool {
    let Some(cache) = get_cache(cache_id) else {
        return false;
    };
    let key_bytes = unsafe { key.as_slice() };
    cache.exist(key_bytes)
}

pub fn cache_clear(cache_id: u64) -> bool {
    let Some(cache) = get_cache(cache_id) else {
        return false;
    };
    cache.clear();
    true
}

pub fn cache_size(cache_id: u64) -> usize {
    get_cache(cache_id).map_or(0, |c| c.size())
}

pub fn cache_destroy(cache_id: u64) -> bool {
    registry().lock().remove(&cache_id).is_some()
}
