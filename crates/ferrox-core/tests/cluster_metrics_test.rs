use ferrox_core::cluster_metrics::SharedClusterMetrics;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

#[test]
fn empty_snapshot_and_out_of_bounds_slot() {
    let cm = SharedClusterMetrics::new(3).unwrap();
    assert_eq!(cm.num_children(), 3);
    assert!(cm.slot(0).is_some());
    assert!(cm.slot(2).is_some());
    assert!(cm.slot(3).is_none());

    let snap = cm.snapshot();
    assert_eq!(snap.requests_total, 0);
    assert_eq!(snap.active_connections, 0);
    assert_eq!(snap.children.len(), 3);
    assert_eq!(snap.queue_wait.count, 0);
}

#[test]
fn multi_slot_aggregation_and_monotonic_banking() {
    let cm = SharedClusterMetrics::new(2).unwrap();

    let s0 = cm.slot(0).unwrap();
    s0.pid.store(1001, Ordering::Release);
    s0.requests_total.store(120, Ordering::Release);
    s0.requests_rejected.store(2, Ordering::Release);
    s0.requests_timed_out.store(1, Ordering::Release);
    s0.responses_aborted.store(3, Ordering::Release);
    s0.active_connections.store(8, Ordering::Release);
    s0.in_flight_requests.store(2, Ordering::Release);
    s0.queue_depth.store(1, Ordering::Release);
    s0.ready_workers.store(1, Ordering::Release);
    s0.max_worker_busy_us.store(4_500, Ordering::Release);
    s0.queue_wait_buckets[0].store(100, Ordering::Release);
    s0.queue_wait_buckets[1].store(20, Ordering::Release);
    s0.queue_wait_count.store(120, Ordering::Release);
    s0.queue_wait_sum_ns.store(2_000_000, Ordering::Release);

    let s1 = cm.slot(1).unwrap();
    s1.pid.store(1002, Ordering::Release);
    s1.requests_total.store(80, Ordering::Release);
    s1.active_connections.store(4, Ordering::Release);
    s1.ready_workers.store(1, Ordering::Release);
    s1.max_worker_busy_us.store(1_200, Ordering::Release);
    s1.queue_wait_buckets[0].store(80, Ordering::Release);
    s1.queue_wait_count.store(80, Ordering::Release);
    s1.queue_wait_sum_ns.store(1_000_000, Ordering::Release);

    let snap1 = cm.snapshot();
    assert_eq!(snap1.requests_total, 200);
    assert_eq!(snap1.requests_rejected, 2);
    assert_eq!(snap1.requests_timed_out, 1);
    assert_eq!(snap1.responses_aborted, 3);
    assert_eq!(snap1.active_connections, 12);
    assert_eq!(snap1.in_flight_requests, 2);
    assert_eq!(snap1.queue_depth, 1);
    assert_eq!(snap1.ready_workers, 2);
    assert!((snap1.max_worker_busy_ms - 4.5).abs() < 1e-6);
    assert_eq!(snap1.queue_wait.count, 200);
    assert_eq!(snap1.queue_wait.buckets[0], 180);
    assert_eq!(snap1.queue_wait.buckets[1], 200);

    // Simulate child 0 crash and respawn: bank slot 0, verify cumulative totals stay >= snap1
    cm.bank_and_reset_slot(0);
    let snap2 = cm.snapshot();
    assert_eq!(snap2.requests_total, 200);
    assert_eq!(snap2.requests_rejected, 2);
    assert_eq!(snap2.requests_timed_out, 1);
    assert_eq!(snap2.responses_aborted, 3);
    assert_eq!(snap2.active_connections, 4);
    assert_eq!(snap2.in_flight_requests, 0);
    assert_eq!(snap2.ready_workers, 1);
    assert_eq!(snap2.children[0].pid, 0);
    assert_eq!(snap2.children[0].requests_total, 0);

    // New child writes to slot 0
    s0.pid.store(2001, Ordering::Release);
    s0.requests_total.store(50, Ordering::Release);
    let snap3 = cm.snapshot();
    assert_eq!(snap3.requests_total, 250);
    assert_eq!(snap3.children[0].pid, 2001);
    assert_eq!(snap3.children[0].requests_total, 50);
}

#[test]
fn multi_thread_updates_preserve_consistency() {
    let cm = Arc::new(SharedClusterMetrics::new(4).unwrap());
    let handles: Vec<_> = (0..4)
        .map(|idx| {
            let shared = Arc::clone(&cm);
            thread::spawn(move || {
                let slot = shared.slot(idx).unwrap();
                slot.pid.store(3000 + idx as i32, Ordering::Release);
                for i in 1..=250u64 {
                    slot.requests_total.store(i, Ordering::Release);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let snap = cm.snapshot();
    assert_eq!(snap.requests_total, 1_000);
}

#[cfg(unix)]
#[test]
fn fork_shares_live_counters_across_process_boundary() {
    let cm = SharedClusterMetrics::new(1).unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let slot = cm.slot(0).unwrap();
        slot.pid.store(unsafe { libc::getpid() }, Ordering::Release);
        slot.requests_total.store(42, Ordering::Release);
        slot.queue_wait_count.store(42, Ordering::Release);
        unsafe { libc::_exit(0) };
    }
    let mut status = 0i32;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    let snap = cm.snapshot();
    assert_eq!(snap.children[0].pid, pid);
    assert_eq!(snap.requests_total, 42);
    assert_eq!(snap.queue_wait.count, 42);
}

#[test]
fn shadow_slot_overlap_preserves_monotonicity_across_phased_swap() {
    let cm = SharedClusterMetrics::new(2).unwrap();
    let orig_raw = cm.active_raw_slot(0).unwrap();
    let shadow_raw = cm.shadow_raw_slot(0).unwrap();
    assert_ne!(orig_raw, shadow_raw);

    let old_slot = cm.raw_slot(orig_raw).unwrap();
    old_slot.pid.store(101, Ordering::Release);
    old_slot.requests_total.store(50, Ordering::Release);
    old_slot.in_flight_requests.store(3, Ordering::Release);

    // New child boots into shadow slot while old child is still finishing requests.
    let new_slot = cm.raw_slot(shadow_raw).unwrap();
    new_slot.pid.store(202, Ordering::Release);
    new_slot.requests_total.store(10, Ordering::Release);
    new_slot.in_flight_requests.store(1, Ordering::Release);

    let overlap_snap = cm.snapshot();
    assert_eq!(overlap_snap.requests_total, 60);
    assert_eq!(overlap_snap.in_flight_requests, 4);
    assert_eq!(overlap_snap.children[0].pid, 101);

    // Promote shadow slot atomically -> returns old_raw, children[0] now reflects 202.
    let retired_raw = cm.promote_shadow_slot(0).unwrap();
    assert_eq!(retired_raw, orig_raw);

    let promoted_snap = cm.snapshot();
    assert_eq!(promoted_snap.requests_total, 60);
    assert_eq!(promoted_snap.children[0].pid, 202);
    assert_eq!(cm.shadow_raw_slot(0).unwrap(), retired_raw);

    // Old child drains remaining 2 requests and exits; bank old raw slot.
    old_slot.requests_total.store(55, Ordering::Release);
    old_slot.in_flight_requests.store(0, Ordering::Release);
    cm.bank_and_reset_raw_slot(retired_raw);

    let final_snap = cm.snapshot();
    assert_eq!(final_snap.requests_total, 65);
    assert_eq!(final_snap.in_flight_requests, 1);
    assert_eq!(final_snap.children[0].pid, 202);
    assert_eq!(old_slot.pid.load(Ordering::Acquire), 0);
    assert_eq!(old_slot.requests_total.load(Ordering::Acquire), 0);
}

#[test]
fn dynamic_capacity_scales_up_and_down_monotonically() {
    let cm = SharedClusterMetrics::with_capacity(1, 4).unwrap();
    assert_eq!(cm.active_children(), 1);
    assert_eq!(cm.max_children(), 4);
    assert!(cm.slot(1).is_none());

    cm.slot(0)
        .unwrap()
        .requests_total
        .store(25, Ordering::Release);

    // Scale up 1 -> 3
    cm.set_active_children(3);
    assert_eq!(cm.active_children(), 3);
    cm.slot(1)
        .unwrap()
        .requests_total
        .store(30, Ordering::Release);
    cm.slot(2)
        .unwrap()
        .requests_total
        .store(45, Ordering::Release);
    let up_snap = cm.snapshot();
    assert_eq!(up_snap.children.len(), 3);
    assert_eq!(up_snap.requests_total, 100);

    // Scale down 3 -> 1, banking retired slots 1 and 2
    let r1 = cm.active_raw_slot(1).unwrap();
    let r2 = cm.active_raw_slot(2).unwrap();
    cm.set_active_children(1);
    cm.bank_and_reset_raw_slot(r1);
    cm.bank_and_reset_raw_slot(r2);

    let down_snap = cm.snapshot();
    assert_eq!(down_snap.children.len(), 1);
    assert_eq!(down_snap.requests_total, 100);
}

#[test]
fn rss_and_heartbeat_propagate_and_reset_on_bank() {
    let cm = SharedClusterMetrics::new(2).unwrap();
    let slot = cm.slot(0).unwrap();
    slot.pid.store(777, Ordering::Release);
    slot.rss_bytes.store(64 * 1024 * 1024, Ordering::Relaxed);
    slot.heartbeat_seq.fetch_add(5, Ordering::Release);

    let snap = cm.snapshot();
    assert_eq!(snap.children[0].pid, 777);
    assert_eq!(snap.children[0].rss_bytes, 64 * 1024 * 1024);
    assert_eq!(snap.children[0].heartbeat_seq, 5);

    cm.bank_and_reset_slot(0);
    let after = cm.snapshot();
    assert_eq!(after.children[0].pid, 0);
    assert_eq!(after.children[0].rss_bytes, 0);
    assert_eq!(after.children[0].heartbeat_seq, 0);
}
