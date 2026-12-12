use ferrox_core::dispatch::{
    pack_req_id, unpack_req_id, BufferPool, Dispatcher, MethodKind, ParsedHeaders, ParsedRequest,
    Span, StreamControl, INLINE_HEADERS, STREAM_LOW_WATER,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn dummy_req(req_id: u64) -> ParsedRequest {
    ParsedRequest {
        req_id,
        h2_stream_id: 0,
        enqueued_at_ns: 0,
        raw_buf: Vec::new(),
        method: MethodKind::Get,
        path_info: Span::empty(),
        query_string: Span::empty(),
        headers: ParsedHeaders::Inline {
            buf: [(ferrox_core::dispatch::HeaderKeyKind::Host, Span::empty()); INLINE_HEADERS],
            len: 0,
        },
        body: Span::empty(),
        decoded_body: None,
        body_file: None,
        body_stream: None,
        http11: true,
        keep_alive: true,
        is_head: false,
        is_tls: false,
        is_h3: false,
        h3_alt_svc_port: 0,
        client_cert_verified: false,
        remote_addr: None,
        pending_cors: None,
        trailers: Vec::new(),
    }
}

#[test]
fn pack_and_unpack_req_id_round_trips() {
    let cases = [
        (0usize, 0u16, 0usize),
        (1, 1, 1),
        (0xffff, u16::MAX, 0xffff_ffff),
        (7, u16::MAX.wrapping_add(1), 0xdead_beef),
        (42, 0x1234, 0x00ff_00aa),
    ];

    for (shard_id, gen, conn_id) in cases {
        let packed = pack_req_id(shard_id, gen, conn_id);
        let (s, g, c) = unpack_req_id(packed);
        assert_eq!((s, g, c), (shard_id, gen, conn_id));
    }

    // Verify wrapping generation transitions across u16::MAX -> 0
    let mut gen = u16::MAX - 2;
    for expected in [u16::MAX - 2, u16::MAX - 1, u16::MAX, 0, 1] {
        let id = pack_req_id(3, gen, 999_999);
        assert_eq!(unpack_req_id(id), (3, expected, 999_999));
        gen = gen.wrapping_add(1);
    }
}

#[test]
fn buffer_pool_take_put_limits_and_clearing() {
    let pool = BufferPool::default();

    // Empty pool allocates default capacity (4096)
    let b0 = pool.take();
    assert!(b0.is_empty());
    assert_eq!(b0.capacity(), 4096);

    // Put clears buffer contents while retaining capacity
    let mut dirty = Vec::with_capacity(8192);
    dirty.extend_from_slice(b"sensitive request payload");
    pool.put(dirty);
    let reused = pool.take();
    assert!(reused.is_empty());
    assert_eq!(reused.capacity(), 8192);

    // Zero-capacity buffer is rejected
    pool.put(Vec::new());
    let after_zero = pool.take();
    assert_eq!(after_zero.capacity(), 4096);

    // >64KB buffer is rejected, ==64KB buffer is accepted
    pool.put(Vec::with_capacity(64 * 1024 + 1));
    let after_oversized = pool.take();
    assert_eq!(after_oversized.capacity(), 4096);

    pool.put(Vec::with_capacity(64 * 1024));
    let exact_64k = pool.take();
    assert_eq!(exact_64k.capacity(), 64 * 1024);

    // Max pool size (256) respected:
    // Push 256 buffers of cap 8192, then 32 buffers of cap 16384.
    // The extra 32 must be dropped, and taking 256 returns only 8192-cap buffers,
    // after which take() allocates fresh 4096-cap buffers.
    for _ in 0..256 {
        pool.put(Vec::with_capacity(8192));
    }
    for _ in 0..32 {
        pool.put(Vec::with_capacity(16384));
    }
    for i in 0..256 {
        let buf = pool.take();
        assert_eq!(buf.capacity(), 8192, "mismatch at pooled index {i}");
    }
    let fresh = pool.take();
    assert_eq!(fresh.capacity(), 4096);
}

#[test]
fn dispatcher_strict_fifo_and_try_take_empty() {
    let disp = Dispatcher::new(2);
    assert!(disp.try_take().is_none());

    for id in 100..150u64 {
        disp.dispatch(dummy_req(id));
    }

    for expected in 100..150u64 {
        let req = disp.try_take().expect("expected queued request");
        assert_eq!(req.req_id, expected);
    }

    assert!(disp.try_take().is_none());
}

#[test]
fn dispatcher_lifo_idle_wakeup_order() {
    let disp = Arc::new(Dispatcher::new(3));
    let shutdown = Arc::new(AtomicBool::new(false));
    let wake_order = Arc::new(Mutex::new(Vec::new()));

    let mut handles = Vec::new();
    for wid in 0..3usize {
        let d = Arc::clone(&disp);
        let sd = Arc::clone(&shutdown);
        let order = Arc::clone(&wake_order);
        let entering = Arc::new(AtomicBool::new(false));
        let entering_clone = Arc::clone(&entering);

        let h = thread::spawn(move || {
            entering_clone.store(true, Ordering::Release);
            let req = d.wait_take(wid, None, &sd);
            if let Some(r) = req {
                order.lock().unwrap().push((wid, r.req_id));
            }
        });
        handles.push(h);

        // Wait until worker signals it is entering wait_take, plus brief settle so it parks on condvar
        while !entering.load(Ordering::Acquire) {
            thread::yield_now();
        }
        thread::sleep(Duration::from_millis(25));
    }

    // Idle stack is [0, 1, 2], so dispatches must wake 2, then 1, then 0 (LIFO)
    for req_id in [1u64, 2, 3] {
        disp.dispatch(dummy_req(req_id));
        thread::sleep(Duration::from_millis(15));
    }

    for h in handles {
        h.join().unwrap();
    }

    let recorded = wake_order.lock().unwrap().clone();
    assert_eq!(recorded, vec![(2, 1), (1, 2), (0, 3)]);
}

#[test]
fn dispatcher_wait_take_timeout_expires_returning_none() {
    let disp = Dispatcher::new(1);
    let shutdown = AtomicBool::new(false);

    let start = Instant::now();
    let res = disp.wait_take(0, Some(Duration::from_millis(20)), &shutdown);
    let elapsed = start.elapsed();

    assert!(res.is_none());
    assert!(elapsed >= Duration::from_millis(15));
}

#[test]
fn dispatcher_wake_worker_interrupt_stress_loop() {
    let disp = Arc::new(Dispatcher::new(1));
    let shutdown = Arc::new(AtomicBool::new(false));
    let completed_iters = Arc::new(AtomicUsize::new(0));

    let d_worker = Arc::clone(&disp);
    let sd_worker = Arc::clone(&shutdown);
    let done_worker = Arc::clone(&completed_iters);

    const ITERS: usize = 600;
    let worker = thread::spawn(move || {
        for _ in 0..ITERS {
            let res = d_worker.wait_take(0, None, &sd_worker);
            assert!(res.is_none());
            done_worker.fetch_add(1, Ordering::Release);
        }
    });

    for i in 0..ITERS {
        disp.wake_worker(0);
        while completed_iters.load(Ordering::Acquire) <= i {
            thread::yield_now();
        }
    }

    worker.join().unwrap();
    assert_eq!(completed_iters.load(Ordering::Acquire), ITERS);
}

#[test]
fn dispatcher_wake_all_with_shutdown_unblocks_all_workers() {
    const WORKERS: usize = 8;
    let disp = Arc::new(Dispatcher::new(WORKERS));
    let shutdown = Arc::new(AtomicBool::new(false));

    let mut handles = Vec::with_capacity(WORKERS);
    for wid in 0..WORKERS {
        let d = Arc::clone(&disp);
        let sd = Arc::clone(&shutdown);
        handles.push(thread::spawn(move || {
            assert!(d.wait_take(wid, None, &sd).is_none());
        }));
    }

    thread::sleep(Duration::from_millis(25));
    shutdown.store(true, Ordering::Release);
    disp.wake_all();

    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn dispatcher_mpmc_stress_no_drops_no_duplicates() {
    const PRODUCERS: usize = 4;
    const CONSUMERS: usize = 8;
    const PER_PRODUCER: usize = 2000;
    const TOTAL: usize = PRODUCERS * PER_PRODUCER;

    let disp = Arc::new(Dispatcher::new(CONSUMERS));
    let shutdown = Arc::new(AtomicBool::new(false));
    let consumed_count = Arc::new(AtomicUsize::new(0));

    let mut consumer_handles = Vec::with_capacity(CONSUMERS);
    for wid in 0..CONSUMERS {
        let d = Arc::clone(&disp);
        let sd = Arc::clone(&shutdown);
        let cnt = Arc::clone(&consumed_count);
        consumer_handles.push(thread::spawn(move || {
            let mut local_ids = Vec::new();
            loop {
                if let Some(req) = d.wait_take(wid, None, &sd) {
                    local_ids.push(req.req_id);
                    if cnt.fetch_add(1, Ordering::AcqRel) + 1 == TOTAL {
                        sd.store(true, Ordering::Release);
                        d.wake_all();
                    }
                } else if sd.load(Ordering::Acquire) && cnt.load(Ordering::Acquire) >= TOTAL {
                    // Drain any residual items just in case, though TOTAL was reached
                    while let Some(req) = d.try_take() {
                        local_ids.push(req.req_id);
                        cnt.fetch_add(1, Ordering::AcqRel);
                    }
                    break;
                }
            }
            local_ids
        }));
    }

    let mut producer_handles = Vec::with_capacity(PRODUCERS);
    for pid in 0..PRODUCERS {
        let d = Arc::clone(&disp);
        producer_handles.push(thread::spawn(move || {
            for seq in 0..PER_PRODUCER {
                let req_id = pack_req_id(pid, 0, seq);
                d.dispatch(dummy_req(req_id));
            }
        }));
    }

    for h in producer_handles {
        h.join().unwrap();
    }

    let mut seen = HashSet::with_capacity(TOTAL);
    for h in consumer_handles {
        for id in h.join().unwrap() {
            assert!(seen.insert(id), "duplicate req_id observed: {id}");
        }
    }

    assert_eq!(seen.len(), TOTAL);
    assert_eq!(consumed_count.load(Ordering::Acquire), TOTAL);
    assert!(disp.try_take().is_none());
}

#[test]
fn retire_worker_wakes_targeted_worker_while_siblings_keep_draining() {
    let disp = Arc::new(Dispatcher::new(3));
    let shutdown = Arc::new(AtomicBool::new(false));
    let served_by_zero = Arc::new(AtomicUsize::new(0));

    let d1 = Arc::clone(&disp);
    let sd1 = Arc::clone(&shutdown);
    let w1 = thread::spawn(move || {
        while !sd1.load(Ordering::Acquire) {
            if d1.is_retired(1) {
                break;
            }
            if d1
                .wait_take(1, Some(Duration::from_millis(50)), &sd1)
                .is_none()
                && d1.is_retired(1)
            {
                break;
            }
        }
    });

    let d0 = Arc::clone(&disp);
    let sd0 = Arc::clone(&shutdown);
    let s0 = Arc::clone(&served_by_zero);
    let w0 = thread::spawn(move || {
        while !sd0.load(Ordering::Acquire) {
            if let Some(_req) = d0.wait_take(0, Some(Duration::from_millis(20)), &sd0) {
                s0.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    thread::sleep(Duration::from_millis(20));
    disp.retire_worker(1);
    w1.join().unwrap();
    assert!(disp.is_retired(1));
    assert!(!disp.is_retired(0));

    disp.dispatch(dummy_req(42));
    disp.dispatch(dummy_req(43));
    thread::sleep(Duration::from_millis(30));

    assert_eq!(served_by_zero.load(Ordering::Relaxed), 2);

    disp.unretire_worker(1);
    assert!(!disp.is_retired(1));
    shutdown.store(true, Ordering::Release);
    disp.wake_all();
    w0.join().unwrap();
}

#[test]
fn stream_control_tracks_watermarks_wake_fd_and_close() {
    use ferrox_core::dispatch::StreamWaitResult;
    use std::sync::atomic::AtomicBool;

    let ctrl = Arc::new(StreamControl::new());
    let shutdown = AtomicBool::new(false);
    assert!(!ctrl.is_closed());
    assert_eq!(ctrl.queued_bytes(), 0);

    ctrl.add_queued(STREAM_LOW_WATER + 100);
    assert_eq!(ctrl.queued_bytes(), STREAM_LOW_WATER + 100);

    let ctrl2 = Arc::clone(&ctrl);
    let sleeper = thread::spawn(move || ctrl2.wait_until_writable(&shutdown));
    thread::sleep(Duration::from_millis(20));

    // Flushing 50 bytes stays above STREAM_LOW_WATER, does not wake yet
    ctrl.on_bytes_flushed(50);
    assert_eq!(ctrl.queued_bytes(), STREAM_LOW_WATER + 50);

    // Flushing 50 more reaches STREAM_LOW_WATER and wakes sleeper
    ctrl.on_bytes_flushed(50);
    assert_eq!(ctrl.queued_bytes(), STREAM_LOW_WATER);
    assert_eq!(sleeper.join().unwrap(), StreamWaitResult::Writable);

    // Close wakes with StreamWaitResult::Closed
    ctrl.mark_closed();
    assert!(ctrl.is_closed());
    assert_eq!(
        ctrl.wait_until_writable(&AtomicBool::new(false)),
        StreamWaitResult::Closed
    );
}
