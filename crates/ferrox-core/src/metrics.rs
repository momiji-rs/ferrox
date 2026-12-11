use std::sync::atomic::{AtomicU64, Ordering};

pub const QUEUE_WAIT_BUCKETS_US: [u64; 15] = [
    50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000, 5_000_000,
];

pub const QUEUE_WAIT_BUCKET_LABELS: [&str; 15] = [
    "0.00005", "0.0001", "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05",
    "0.1", "0.25", "0.5", "1", "5",
];

#[derive(Clone, Debug, PartialEq)]
pub struct QueueWaitSnapshot {
    pub buckets: [u64; 15],
    pub count: u64,
    pub sum_seconds: f64,
}

/// Lock-free Prometheus histogram tracking queue wait duration in nanoseconds.
pub struct QueueWaitHistogram {
    bucket_counts: [AtomicU64; 15],
    count: AtomicU64,
    sum_ns: AtomicU64,
}

impl Default for QueueWaitHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl QueueWaitHistogram {
    pub fn new() -> Self {
        Self {
            bucket_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn observe_ns(&self, wait_ns: u64) {
        let wait_us = wait_ns / 1_000;
        for (i, &bound) in QUEUE_WAIT_BUCKETS_US.iter().enumerate() {
            if wait_us <= bound {
                self.bucket_counts[i].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_ns.fetch_add(wait_ns, Ordering::Relaxed);
    }

    pub fn raw_buckets(&self) -> [u64; 15] {
        let mut raw = [0u64; 15];
        for (i, slot) in self.bucket_counts.iter().enumerate() {
            raw[i] = slot.load(Ordering::Relaxed);
        }
        raw
    }

    #[inline]
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sum_ns(&self) -> u64 {
        self.sum_ns.load(Ordering::Relaxed)
    }

    pub fn from_raw(raw_buckets: [u64; 15], count: u64, sum_ns: u64) -> QueueWaitSnapshot {
        let mut cumulative = [0u64; 15];
        let mut running = 0u64;
        for (i, &val) in raw_buckets.iter().enumerate() {
            running = running.saturating_add(val);
            cumulative[i] = running;
        }
        QueueWaitSnapshot {
            buckets: cumulative,
            count,
            sum_seconds: (sum_ns as f64) / 1_000_000_000.0,
        }
    }

    pub fn snapshot(&self) -> QueueWaitSnapshot {
        Self::from_raw(self.raw_buckets(), self.count(), self.sum_ns())
    }
}

/// Constant-time equality comparison for bearer tokens to avoid timing side channels.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let lhs = *a.get(i).unwrap_or(&0);
        let rhs = *b.get(i).unwrap_or(&0);
        diff |= usize::from(lhs ^ rhs);
    }
    diff == 0
}
