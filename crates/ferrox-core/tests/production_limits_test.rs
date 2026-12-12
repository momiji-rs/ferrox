use ferrox_core::dispatch::{
    pack_req_id, unpack_req_id, Dispatcher, HeaderKeyKind, MethodKind, ParsedHeaders,
    ParsedRequest, Span, INLINE_HEADERS,
};
use ferrox_core::http::{write_error_response, ParseError};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn dummy_req_with_buf(req_id: u64, raw_buf: Vec<u8>) -> ParsedRequest {
    ParsedRequest {
        req_id,
        h2_stream_id: 0,
        enqueued_at_ns: 0,
        raw_buf,
        method: MethodKind::Get,
        path_info: Span::empty(),
        query_string: Span::empty(),
        headers: ParsedHeaders::Inline {
            buf: [(HeaderKeyKind::Host, Span::empty()); INLINE_HEADERS],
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

fn dummy_req(req_id: u64) -> ParsedRequest {
    dummy_req_with_buf(req_id, Vec::new())
}

#[test]
fn write_error_response_request_timeout_408() {
    let mut out = Vec::new();
    write_error_response(ParseError::RequestTimeout, &mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 408 Request Timeout\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
    let text = std::str::from_utf8(&out).unwrap();
    assert!(text.starts_with("HTTP/1.1 408 Request Timeout\r\n"));
    assert!(text.contains("connection: close\r\n"));
    assert!(text.contains("content-length: 0\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn write_error_response_service_unavailable_503() {
    let mut out = Vec::new();
    write_error_response(ParseError::ServiceUnavailable, &mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
    let text = std::str::from_utf8(&out).unwrap();
    assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
    assert!(text.contains("connection: close\r\n"));
    assert!(text.contains("content-length: 0\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn write_error_response_gateway_timeout_504() {
    let mut out = Vec::new();
    write_error_response(ParseError::GatewayTimeout, &mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 504 Gateway Timeout\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
    let text = std::str::from_utf8(&out).unwrap();
    assert!(text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"));
    assert!(text.contains("connection: close\r\n"));
    assert!(text.contains("content-length: 0\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn bounded_dispatcher_enforces_max_depth_and_fifo_recovery() {
    let disp = Dispatcher::with_max_depth(2, 3);
    assert_eq!(disp.max_queue_depth(), 3);
    assert_eq!(disp.queue_len(), 0);

    assert!(disp
        .try_dispatch(dummy_req_with_buf(1, b"GET /1 HTTP/1.1\r\n\r\n".to_vec()))
        .is_ok());
    assert_eq!(disp.queue_len(), 1);

    assert!(disp
        .try_dispatch(dummy_req_with_buf(2, b"GET /2 HTTP/1.1\r\n\r\n".to_vec()))
        .is_ok());
    assert_eq!(disp.queue_len(), 2);

    assert!(disp
        .try_dispatch(dummy_req_with_buf(3, b"GET /3 HTTP/1.1\r\n\r\n".to_vec()))
        .is_ok());
    assert_eq!(disp.queue_len(), 3);

    // 4th dispatch must fail and return the exact ParsedRequest intact.
    let fourth_buf = b"POST /4 HTTP/1.1\r\ncontent-length: 4\r\n\r\nbody".to_vec();
    let rejected = disp
        .try_dispatch(dummy_req_with_buf(4, fourth_buf.clone()))
        .expect_err("4th dispatch should be rejected when queue is at max depth 3");
    assert_eq!(rejected.req_id, 4);
    assert_eq!(rejected.raw_buf, fourth_buf);
    assert_eq!(disp.queue_len(), 3);

    // Draining one item lowers queue_len to 2 and allows one more dispatch in FIFO order.
    let first = disp.try_take().expect("expected first queued request");
    assert_eq!(first.req_id, 1);
    assert_eq!(first.raw_buf, b"GET /1 HTTP/1.1\r\n\r\n");
    assert_eq!(disp.queue_len(), 2);

    assert!(disp
        .try_dispatch(dummy_req_with_buf(5, b"GET /5 HTTP/1.1\r\n\r\n".to_vec()))
        .is_ok());
    assert_eq!(disp.queue_len(), 3);

    // Next dispatch at depth 3 is rejected again.
    let rejected_sixth = disp
        .try_dispatch(dummy_req_with_buf(6, b"GET /6".to_vec()))
        .expect_err("dispatch should be rejected when queue is full again");
    assert_eq!(rejected_sixth.req_id, 6);
    assert_eq!(rejected_sixth.raw_buf, b"GET /6");

    // Remaining items drain in strict FIFO order: 2, 3, 5.
    let second = disp.try_take().expect("expected req 2");
    let third = disp.try_take().expect("expected req 3");
    let fifth = disp.try_take().expect("expected req 5");
    assert_eq!(second.req_id, 2);
    assert_eq!(third.req_id, 3);
    assert_eq!(fifth.req_id, 5);
    assert_eq!(disp.queue_len(), 0);
    assert!(disp.try_take().is_none());
}

#[test]
fn unbounded_dispatchers_accept_512_dispatches() {
    const COUNT: usize = 512;

    for disp in [Dispatcher::new(2), Dispatcher::with_max_depth(2, 0)] {
        assert_eq!(disp.max_queue_depth(), 0);
        assert_eq!(disp.queue_len(), 0);

        for id in 0..COUNT as u64 {
            assert!(
                disp.try_dispatch(dummy_req(id)).is_ok(),
                "unbounded dispatcher rejected req {id}"
            );
        }
        assert_eq!(disp.queue_len(), COUNT);

        for expected in 0..COUNT as u64 {
            let req = disp.try_take().expect("expected queued request");
            assert_eq!(req.req_id, expected);
        }
        assert_eq!(disp.queue_len(), 0);
        assert!(disp.try_take().is_none());
    }
}

#[test]
fn bounded_dispatcher_mpmc_stress_respects_depth_and_preserves_rejected_bufs() {
    const PRODUCERS: usize = 4;
    const WORKERS: usize = 4;
    const MAX_DEPTH: usize = 16;
    const PER_PRODUCER: usize = 1500;

    let disp = Arc::new(Dispatcher::with_max_depth(WORKERS, MAX_DEPTH));
    assert_eq!(disp.max_queue_depth(), MAX_DEPTH);

    let shutdown = Arc::new(AtomicBool::new(false));
    let producers_done = Arc::new(AtomicBool::new(false));
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let rejected_count = Arc::new(AtomicUsize::new(0));

    let mut worker_handles = Vec::with_capacity(WORKERS);
    for wid in 0..WORKERS {
        let d = Arc::clone(&disp);
        let sd = Arc::clone(&shutdown);
        worker_handles.push(thread::spawn(move || {
            let mut drained = Vec::new();
            loop {
                assert!(d.queue_len() <= MAX_DEPTH);
                if let Some(req) = d.wait_take(wid, Some(Duration::from_millis(2)), &sd) {
                    drained.push((req.req_id, req.raw_buf));
                    // Yield occasionally so producers saturate the bounded queue and trigger rejections.
                    if drained.len().is_multiple_of(8) {
                        thread::yield_now();
                    }
                } else if sd.load(Ordering::Acquire) {
                    while let Some(req) = d.try_take() {
                        drained.push((req.req_id, req.raw_buf));
                    }
                    break;
                }
            }
            drained
        }));
    }

    // Observer thread continuously verifies queue_len never exceeds MAX_DEPTH and exercises mid-run wake_all.
    let d_obs = Arc::clone(&disp);
    let pd_obs = Arc::clone(&producers_done);
    let observer = thread::spawn(move || {
        let mut ticks = 0usize;
        while !pd_obs.load(Ordering::Acquire) {
            assert!(d_obs.queue_len() <= MAX_DEPTH);
            if ticks.is_multiple_of(20) {
                d_obs.wake_all();
            }
            ticks += 1;
            thread::yield_now();
        }
        assert!(d_obs.queue_len() <= MAX_DEPTH);
    });

    let mut producer_handles = Vec::with_capacity(PRODUCERS);
    for pid in 0..PRODUCERS {
        let d = Arc::clone(&disp);
        let acc = Arc::clone(&accepted_count);
        let rej = Arc::clone(&rejected_count);
        producer_handles.push(thread::spawn(move || {
            let mut accepted_ids = Vec::new();
            for seq in 0..PER_PRODUCER {
                let req_id = pack_req_id(pid, 0, seq);
                let payload = format!("GET /item/{pid}/{seq} HTTP/1.1\r\n\r\n").into_bytes();
                match d.try_dispatch(dummy_req_with_buf(req_id, payload.clone())) {
                    Ok(()) => {
                        acc.fetch_add(1, Ordering::Relaxed);
                        accepted_ids.push((req_id, payload));
                    }
                    Err(rejected) => {
                        assert_eq!(rejected.req_id, req_id);
                        assert_eq!(rejected.raw_buf, payload);
                        rej.fetch_add(1, Ordering::Relaxed);
                        thread::yield_now();
                    }
                }
                assert!(d.queue_len() <= MAX_DEPTH);
            }
            accepted_ids
        }));
    }

    let mut expected_items = HashSet::new();
    for h in producer_handles {
        for (req_id, payload) in h.join().unwrap() {
            assert!(expected_items.insert((req_id, payload)));
        }
    }
    producers_done.store(true, Ordering::Release);
    observer.join().unwrap();

    // Wait for workers to drain remaining queued items, then signal shutdown and wake_all.
    while disp.queue_len() > 0 {
        assert!(disp.queue_len() <= MAX_DEPTH);
        thread::yield_now();
    }
    shutdown.store(true, Ordering::Release);
    disp.wake_all();

    let mut drained_items = HashSet::new();
    let mut total_drained = 0usize;
    for h in worker_handles {
        for (req_id, raw_buf) in h.join().unwrap() {
            let (pid, gen, seq) = unpack_req_id(req_id);
            let expected_buf = format!("GET /item/{pid}/{seq} HTTP/1.1\r\n\r\n").into_bytes();
            assert_eq!(gen, 0);
            assert_eq!(raw_buf, expected_buf);
            assert!(
                drained_items.insert((req_id, raw_buf)),
                "duplicate req_id drained: {req_id}"
            );
            total_drained += 1;
        }
    }

    let total_accepted = accepted_count.load(Ordering::Acquire);
    let total_rejected = rejected_count.load(Ordering::Acquire);
    assert_eq!(total_accepted + total_rejected, PRODUCERS * PER_PRODUCER);
    assert_eq!(total_accepted, expected_items.len());
    assert_eq!(total_drained, total_accepted);
    assert_eq!(drained_items, expected_items);
    assert_eq!(disp.queue_len(), 0);
    assert!(disp.try_take().is_none());
}
