use ferrox_core::metrics::{constant_time_eq, QueueWaitHistogram, QUEUE_WAIT_BUCKET_LABELS};
use std::sync::Arc;
use std::thread;

#[test]
fn empty_histogram_snapshot_is_zeroed() {
    let hist = QueueWaitHistogram::new();
    let snap = hist.snapshot();
    assert_eq!(snap.buckets, [0u64; 15]);
    assert_eq!(snap.count, 0);
    assert_eq!(snap.sum_seconds, 0.0);
    assert_eq!(QUEUE_WAIT_BUCKET_LABELS.len(), 15);
}

#[test]
fn boundary_observations_and_cumulative_monotonicity() {
    let hist = QueueWaitHistogram::new();
    hist.observe_ns(0);
    hist.observe_ns(50_000);
    hist.observe_ns(51_000);
    hist.observe_ns(1_000_000_000);
    hist.observe_ns(6_000_000_000);

    let snap = hist.snapshot();
    assert_eq!(snap.count, 5);
    assert!((snap.sum_seconds - 7.000101).abs() < 1e-6);

    assert_eq!(snap.buckets[0], 2); // <= 50us
    assert_eq!(snap.buckets[1], 3); // <= 100us
    assert_eq!(snap.buckets[13], 4); // <= 1s
    assert_eq!(snap.buckets[14], 4); // <= 5s (6s overflows into +Inf only)

    for pair in snap.buckets.windows(2) {
        assert!(pair[0] <= pair[1]);
    }
    assert!(snap.buckets[14] <= snap.count);
}

#[test]
fn concurrent_8_thread_observations_preserve_totals() {
    let hist = Arc::new(QueueWaitHistogram::new());
    let handles: Vec<_> = (0..8)
        .map(|tid| {
            let h = Arc::clone(&hist);
            thread::spawn(move || {
                for i in 0..500u64 {
                    h.observe_ns((tid as u64 + 1) * (i + 1) * 1_000);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let snap = hist.snapshot();
    assert_eq!(snap.count, 4_000);
    assert!(snap.sum_seconds > 0.0);
    assert!(snap.buckets[14] <= snap.count);
    for pair in snap.buckets.windows(2) {
        assert!(pair[0] <= pair[1]);
    }
}

#[test]
fn constant_time_eq_handles_all_cases() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
    assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
    assert!(!constant_time_eq(b"short", b"shorter"));
    assert!(!constant_time_eq(b"shorter", b"short"));
    assert!(!constant_time_eq(b"", b"x"));
}
