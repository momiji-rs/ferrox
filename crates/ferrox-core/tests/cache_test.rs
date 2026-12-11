use ferrox_core::cache::ShardedCache;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn shard_idx(key: &[u8]) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h as usize) & 31
}

fn find_same_shard_keys(count: usize) -> Vec<Vec<u8>> {
    let target_shard = 0usize;
    let mut keys = Vec::with_capacity(count);
    let mut i = 0u64;
    while keys.len() < count {
        let candidate = format!("shard_key_{i}").into_bytes();
        if shard_idx(&candidate) == target_shard {
            keys.push(candidate);
        }
        i += 1;
    }
    keys
}

#[test]
fn cache_crud_and_overwrite() {
    let cache = ShardedCache::new(100);
    assert_eq!(cache.size(), 0);
    assert!(!cache.exist(b"missing"));
    assert_eq!(cache.read(b"missing"), None);
    assert!(!cache.delete(b"missing"));

    // Write & read
    assert!(cache.write(b"k1".to_vec(), b"v1".to_vec(), None));
    assert_eq!(cache.size(), 1);
    assert!(cache.exist(b"k1"));
    assert_eq!(cache.read(b"k1"), Some(b"v1".to_vec()));

    // Overwrite existing key does not grow size
    assert!(cache.write(b"k1".to_vec(), b"v2".to_vec(), None));
    assert_eq!(cache.size(), 1);
    assert_eq!(cache.read(b"k1"), Some(b"v2".to_vec()));

    // Second key
    assert!(cache.write(b"k2".to_vec(), b"v2".to_vec(), Some(10_000)));
    assert_eq!(cache.size(), 2);

    // Delete
    assert!(cache.delete(b"k1"));
    assert!(!cache.delete(b"k1"));
    assert_eq!(cache.size(), 1);
    assert!(!cache.exist(b"k1"));
    assert_eq!(cache.read(b"k1"), None);

    // Clear
    cache.clear();
    assert_eq!(cache.size(), 0);
    assert!(!cache.exist(b"k2"));
    assert_eq!(cache.read(b"k2"), None);
}

#[test]
fn cache_ttl_expiration_read_and_exist() {
    let cache = ShardedCache::new(100);

    // Expiration triggered by read()
    cache.write(b"exp_read".to_vec(), b"val1".to_vec(), Some(15));
    assert_eq!(cache.size(), 1);
    assert!(cache.exist(b"exp_read"));

    thread::sleep(Duration::from_millis(30));
    assert_eq!(cache.read(b"exp_read"), None);
    assert_eq!(cache.size(), 0);

    // Expiration triggered by exist()
    cache.write(b"exp_exist".to_vec(), b"val2".to_vec(), Some(15));
    assert_eq!(cache.size(), 1);

    thread::sleep(Duration::from_millis(30));
    assert!(!cache.exist(b"exp_exist"));
    assert_eq!(cache.size(), 0);
}

#[test]
fn cache_max_entries_expired_first_and_capacity_eviction() {
    let keys = find_same_shard_keys(3);

    // 1. Expired-first reclamation when full on same shard
    let cache = ShardedCache::new(2);
    cache.write(keys[0].clone(), b"expired".to_vec(), Some(15));
    cache.write(keys[1].clone(), b"live".to_vec(), None);
    assert_eq!(cache.size(), 2);

    thread::sleep(Duration::from_millis(30));

    // Inserting keys[2] into the same shard should reclaim expired keys[0] while keeping live keys[1]
    cache.write(keys[2].clone(), b"new".to_vec(), None);
    assert_eq!(cache.size(), 2);
    assert_eq!(cache.read(&keys[0]), None);
    assert_eq!(cache.read(&keys[1]), Some(b"live".to_vec()));
    assert_eq!(cache.read(&keys[2]), Some(b"new".to_vec()));

    // 2. Capacity eviction when full with no expired entries
    let cache2 = ShardedCache::new(2);
    cache2.write(keys[0].clone(), b"v0".to_vec(), None);
    cache2.write(keys[1].clone(), b"v1".to_vec(), None);
    assert_eq!(cache2.size(), 2);

    cache2.write(keys[2].clone(), b"v2".to_vec(), None);
    assert_eq!(cache2.size(), 2);
    assert_eq!(cache2.read(&keys[2]), Some(b"v2".to_vec()));
    let remaining_old = [cache2.exist(&keys[0]), cache2.exist(&keys[1])]
        .into_iter()
        .filter(|&b| b)
        .count();
    assert_eq!(remaining_old, 1);

    // 3. Unbounded when max_entries == 0
    let unbounded = ShardedCache::new(0);
    for i in 0..200usize {
        unbounded.write(format!("u_{i}").into_bytes(), vec![i as u8], None);
    }
    assert_eq!(unbounded.size(), 200);
    for i in 0..200usize {
        assert_eq!(
            unbounded.read(format!("u_{i}").as_bytes()),
            Some(vec![i as u8])
        );
    }
}

#[test]
fn cache_empty_and_binary_keys_and_values() {
    let cache = ShardedCache::new(64);

    // Empty key and empty value
    cache.write(Vec::new(), Vec::new(), None);
    assert_eq!(cache.size(), 1);
    assert!(cache.exist(b""));
    assert_eq!(cache.read(b""), Some(Vec::new()));

    // Arbitrary binary bytes (including NUL and invalid UTF-8)
    let bin_key: Vec<u8> = (0..=255).collect();
    let bin_val: Vec<u8> = vec![0x00, 0xff, 0xfe, 0x80, 0x01, 0x7f];
    cache.write(bin_key.clone(), bin_val.clone(), None);
    assert_eq!(cache.size(), 2);
    assert!(cache.exist(&bin_key));
    assert_eq!(cache.read(&bin_key), Some(bin_val));
}

#[test]
fn cache_16_thread_concurrent_stress_and_clear() {
    let cache = Arc::new(ShardedCache::new(512));
    let mut handles = Vec::with_capacity(16);

    for tid in 0..16usize {
        let c = Arc::clone(&cache);
        handles.push(thread::spawn(move || {
            for iter in 0..500usize {
                let key = format!("t{tid}_k{}", iter % 64).into_bytes();
                let val = format!("v_{tid}_{iter}").into_bytes();
                let ttl = if iter % 5 == 0 { Some(5) } else { None };
                c.write(key.clone(), val, ttl);
                let _ = c.exist(&key);
                let _ = c.read(&key);
                if iter % 7 == 0 {
                    c.delete(&key);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    cache.clear();
    assert_eq!(cache.size(), 0);
    for tid in 0..16usize {
        for k in 0..64usize {
            let key = format!("t{tid}_k{k}").into_bytes();
            assert!(!cache.exist(&key));
            assert_eq!(cache.read(&key), None);
        }
    }
}
