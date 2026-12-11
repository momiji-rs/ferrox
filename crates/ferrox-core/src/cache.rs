use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const SHARDS: usize = 32;

struct CacheEntry {
    value: Vec<u8>,
    expires_at: Option<Instant>,
}

pub struct ShardedCache {
    shards: [RwLock<HashMap<Vec<u8>, CacheEntry>>; SHARDS],
    max_entries: usize,
    count: AtomicUsize,
}

impl ShardedCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            max_entries,
            count: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn shard_idx(key: &[u8]) -> usize {
        // FNV-1a 64-bit hash
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in key {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        (h as usize) & (SHARDS - 1)
    }

    pub fn read(&self, key: &[u8]) -> Option<Vec<u8>> {
        let idx = Self::shard_idx(key);
        let now = Instant::now();
        {
            let guard = self.shards[idx].read();
            let entry = guard.get(key)?;
            if let Some(exp) = entry.expires_at {
                if now < exp {
                    return Some(entry.value.clone());
                }
            } else {
                return Some(entry.value.clone());
            }
        }

        // Expired: take write lock and remove if still expired
        let mut guard = self.shards[idx].write();
        if let Some(entry) = guard.get(key) {
            if entry.expires_at.is_some_and(|exp| Instant::now() >= exp) {
                guard.remove(key);
                self.count.fetch_sub(1, Ordering::Relaxed);
                return None;
            }
            return Some(entry.value.clone());
        }
        None
    }

    pub fn exist(&self, key: &[u8]) -> bool {
        let idx = Self::shard_idx(key);
        let now = Instant::now();
        {
            let guard = self.shards[idx].read();
            match guard.get(key) {
                None => return false,
                Some(entry) => {
                    if !entry.expires_at.is_some_and(|exp| now >= exp) {
                        return true;
                    }
                }
            }
        }

        let mut guard = self.shards[idx].write();
        if let Some(entry) = guard.get(key) {
            if entry.expires_at.is_some_and(|exp| Instant::now() >= exp) {
                guard.remove(key);
                self.count.fetch_sub(1, Ordering::Relaxed);
                return false;
            }
            return true;
        }
        false
    }

    pub fn write(&self, key: Vec<u8>, value: Vec<u8>, ttl_ms: Option<u64>) -> bool {
        let idx = Self::shard_idx(&key);
        let expires_at = ttl_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        let mut guard = self.shards[idx].write();

        let is_new = !guard.contains_key(&key);
        if is_new && self.max_entries > 0 && self.count.load(Ordering::Relaxed) >= self.max_entries
        {
            let now = Instant::now();
            let before = guard.len();
            guard.retain(|_, v| !v.expires_at.is_some_and(|exp| now >= exp));
            let evicted = before - guard.len();
            if evicted > 0 {
                self.count.fetch_sub(evicted, Ordering::Relaxed);
            } else if let Some(evict_key) = guard.keys().next().cloned() {
                guard.remove(&evict_key);
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
        }

        guard.insert(key, CacheEntry { value, expires_at });
        if is_new {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    pub fn delete(&self, key: &[u8]) -> bool {
        let idx = Self::shard_idx(key);
        let mut guard = self.shards[idx].write();
        if guard.remove(key).is_some() {
            self.count.fetch_sub(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let mut guard = shard.write();
            let n = guard.len();
            if n > 0 {
                guard.clear();
                self.count.fetch_sub(n, Ordering::Relaxed);
            }
        }
    }

    pub fn size(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
}
