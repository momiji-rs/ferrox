use ferrox_core::cors::CorsEngine;
use ferrox_core::dispatch::{
    BodyReadResult, BodyStream, BodyWaitResult, InputStreamError, INPUT_STREAM_HIGH_WATER,
    INPUT_STREAM_LOW_WATER,
};
use ferrox_core::h2::{
    h2_request_to_parsed, H2Conn, H2Event, CLIENT_PREFACE, FLAG_END_HEADERS, FLAG_END_STREAM,
    FRAME_DATA, FRAME_HEADERS, FRAME_RST_STREAM, FRAME_WINDOW_UPDATE,
};
use fluke_hpack::{Decoder, Encoder};
use std::io::Read;
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawFrame {
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

fn push_frame(dst: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    dst.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ]);
    dst.extend_from_slice(payload);
}

fn parse_frames(bytes: &[u8]) -> Vec<RawFrame> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos + 9 <= bytes.len() {
        let len = ((bytes[pos] as usize) << 16)
            | ((bytes[pos + 1] as usize) << 8)
            | (bytes[pos + 2] as usize);
        let ftype = bytes[pos + 3];
        let flags = bytes[pos + 4];
        let stream_id = u32::from_be_bytes([
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
        ]) & 0x7fff_ffff;
        let end = pos + 9 + len;
        assert!(end <= bytes.len(), "truncated frame");
        frames.push(RawFrame {
            ftype,
            flags,
            stream_id,
            payload: bytes[pos + 9..end].to_vec(),
        });
        pos = end;
    }
    assert_eq!(pos, bytes.len());
    frames
}

fn take_frames(conn: &mut H2Conn) -> Vec<RawFrame> {
    let mut out = Vec::new();
    conn.take_outbound_into(&mut out);
    parse_frames(&out)
}

fn establish_streaming_conn(max_body_size: usize) -> H2Conn {
    let mut conn = H2Conn::with_limits(max_body_size, true);
    let mut discard = Vec::new();
    conn.take_outbound_into(&mut discard);
    let mut buf = CLIENT_PREFACE.to_vec();
    let mut events = Vec::new();
    conn.feed(&mut buf, &mut events).unwrap();
    conn
}

fn encode_hpack(encoder: &mut Encoder<'_>, headers: &[(&str, &str)]) -> Vec<u8> {
    let pairs: Vec<(&[u8], &[u8])> = headers
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    let mut out = Vec::new();
    encoder.encode_into(pairs, &mut out).unwrap();
    out
}

#[test]
fn body_stream_partial_reads_watermarks_eof_and_trailers() {
    let bs = BodyStream::new();
    let mut dst = Vec::new();

    assert_eq!(
        bs.read_nonblock(16, &mut dst),
        (BodyReadResult::WouldBlock, false)
    );
    assert!(!bs.push_chunk(&[]));
    assert!(!bs.push_chunk(b"hello-world"));
    assert_eq!(bs.buffered_bytes(), 11);

    // Partial read across first chunk
    assert_eq!(
        bs.read_nonblock(5, &mut dst),
        (BodyReadResult::Data(5), false)
    );
    assert_eq!(&dst, b"hello");
    dst.clear();

    assert_eq!(
        bs.read_nonblock(0, &mut dst),
        (BodyReadResult::Data(0), false)
    );
    assert_eq!(
        bs.read_nonblock(16, &mut dst),
        (BodyReadResult::Data(6), false)
    );
    assert_eq!(&dst, b"-world");
    dst.clear();

    // High-water / low-water hysteresis
    let half = INPUT_STREAM_HIGH_WATER / 2;
    assert!(!bs.push_chunk(&vec![b'a'; half]));
    assert!(bs.push_chunk(&vec![b'b'; half + 16]));
    assert!(bs.is_paused());

    // Drain less than drop to low water: stays paused
    let stay_paused_drain = bs.buffered_bytes() - INPUT_STREAM_LOW_WATER - 1;
    let (res1, resume1) = bs.read_nonblock(stay_paused_drain, &mut dst);
    assert_eq!(res1, BodyReadResult::Data(stay_paused_drain));
    assert!(!resume1);
    assert!(bs.is_paused());
    dst.clear();

    // Drain down to <= low water: emits resume trigger once
    let (res2, resume2) = bs.read_nonblock(8, &mut dst);
    assert_eq!(res2, BodyReadResult::Data(8));
    assert!(resume2);
    assert!(!bs.is_paused());
    dst.clear();

    // Drain remainder
    while matches!(
        bs.read_nonblock(65_536, &mut dst),
        (BodyReadResult::Data(_), _)
    ) {
        dst.clear();
    }

    bs.finish(vec![("x-checksum".to_string(), "sha256=ok".to_string())]);
    assert!(bs.is_eof());
    assert_eq!(bs.read_nonblock(16, &mut dst), (BodyReadResult::Eof, false));
    assert_eq!(
        bs.trailers_snapshot(),
        Some(vec![("x-checksum".to_string(), "sha256=ok".to_string())])
    );
}

#[test]
fn body_stream_errors_close_reader_and_wake_fd() {
    for err in [
        InputStreamError::Aborted,
        InputStreamError::Malformed,
        InputStreamError::TooLarge,
        InputStreamError::Timeout,
    ] {
        let bs = BodyStream::new();
        bs.push_chunk(b"buffered");
        bs.fail(err);

        let mut dst = Vec::new();
        assert_eq!(
            bs.read_nonblock(16, &mut dst),
            (BodyReadResult::Data(8), false)
        );
        assert_eq!(&dst, b"buffered");
        dst.clear();
        assert_eq!(
            bs.read_nonblock(16, &mut dst),
            (BodyReadResult::Error(err), false)
        );
    }

    // close_reader unpauses producer and flips EOF
    let paused_bs = BodyStream::new();
    paused_bs.push_chunk(&vec![b'x'; INPUT_STREAM_HIGH_WATER + 64]);
    assert!(paused_bs.is_paused());
    assert!(paused_bs.close_reader());
    assert!(!paused_bs.is_paused());
    assert!(paused_bs.is_closed_by_reader());
    assert!(paused_bs.is_eof());
    assert_eq!(
        paused_bs.read_nonblock(16, &mut Vec::new()),
        (BodyReadResult::Eof, false)
    );

    // arm_read_wake_fd writes wake byte cleanly
    #[cfg(unix)]
    {
        let (mut pipe_r, pipe_w) = UnixStream::pair().unwrap();
        let wake_bs = Arc::new(BodyStream::new());
        wake_bs.arm_read_wake_fd(pipe_w.as_raw_fd());
        let wake_bs2 = Arc::clone(&wake_bs);
        let prod = thread::spawn(move || {
            wake_bs2.push_chunk(b"wakeup");
        });
        let mut byte = [0u8; 1];
        pipe_r.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], 1);
        prod.join().unwrap();
        wake_bs.disarm_read_wake_fd();
        drop(pipe_w);
    }

    // Concurrent producer + wait_readable consumer
    let conc_bs = Arc::new(BodyStream::new());
    let shutdown = Arc::new(AtomicBool::new(false));
    let conc_p = Arc::clone(&conc_bs);
    let t = thread::spawn(move || {
        for i in 0..10u8 {
            conc_p.push_chunk(&[b'0' + i; 1024]);
        }
        conc_p.finish(Vec::new());
    });

    let mut total = 0usize;
    let mut tmp = Vec::new();
    loop {
        match conc_bs.read_nonblock(4096, &mut tmp) {
            (BodyReadResult::Data(n), _) => {
                total += n;
                tmp.clear();
            }
            (BodyReadResult::WouldBlock, _) => {
                assert_eq!(conc_bs.wait_readable(&shutdown), BodyWaitResult::Readable);
            }
            (BodyReadResult::Eof, _) => break,
            (BodyReadResult::Error(e), _) => panic!("unexpected error: {e:?}"),
        }
    }
    assert_eq!(total, 10 * 1024);
    t.join().unwrap();
}

#[test]
fn h2_stream_input_dispatches_early_withholds_stream_window_and_delivers_trailers() {
    let mut conn = establish_streaming_conn(0);
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    // Client sends HEADERS without END_STREAM
    let h1 = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/duplex"),
            (":scheme", "https"),
            ("expect", "100-continue"),
        ],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &h1);
    conn.feed(&mut buf, &mut events).unwrap();

    // Request event fires immediately BEFORE any DATA frames!
    assert_eq!(events.len(), 1);
    let H2Event::Request(req) = events.remove(0) else {
        panic!("expected immediate H2Event::Request");
    };
    let bs = req.body_stream.clone().expect("expected body_stream");
    let parsed = h2_request_to_parsed(req, 55, &CorsEngine::default(), Vec::new());
    assert!(parsed.body_stream.is_some());

    // 100 Continue HEADERS sent automatically
    let cont_frames = take_frames(&mut conn);
    assert_eq!(cont_frames.len(), 1);
    assert_eq!(cont_frames[0].ftype, FRAME_HEADERS);
    let mut dec = Decoder::new();
    let h100 = dec.decode(&cont_frames[0].payload).unwrap();
    assert!(h100.contains(&(b":status".to_vec(), b"100".to_vec())));

    // Client sends 40 KiB of DATA (> 32 KiB replenish threshold) without END_STREAM
    let chunk = vec![b'd'; 40 * 1024];
    push_frame(&mut buf, FRAME_DATA, 0, 1, &chunk[..16_384]);
    push_frame(&mut buf, FRAME_DATA, 0, 1, &chunk[16_384..32_768]);
    push_frame(&mut buf, FRAME_DATA, 0, 1, &chunk[32_768..]);
    conn.feed(&mut buf, &mut events).unwrap();

    // Connection-level WINDOW_UPDATE fires, but stream-level WINDOW_UPDATE is WITHHELD until replenish_stream_input!
    let data_reply_frames = take_frames(&mut conn);
    assert!(data_reply_frames
        .iter()
        .any(|f| f.ftype == FRAME_WINDOW_UPDATE && f.stream_id == 0));
    assert!(!data_reply_frames
        .iter()
        .any(|f| f.ftype == FRAME_WINDOW_UPDATE && f.stream_id == 1));

    // Read streamed bytes and trigger stream replenish
    let mut read_buf = Vec::new();
    assert_eq!(
        bs.read_nonblock(65_536, &mut read_buf),
        (BodyReadResult::Data(40 * 1024), false)
    );
    assert_eq!(read_buf, chunk);
    conn.replenish_stream_input(1, 40 * 1024);
    let win_frames = take_frames(&mut conn);
    assert_eq!(win_frames.len(), 1);
    assert_eq!(win_frames[0].ftype, FRAME_WINDOW_UPDATE);
    assert_eq!(win_frames[0].stream_id, 1);
    assert_eq!(
        u32::from_be_bytes(win_frames[0].payload.clone().try_into().unwrap()),
        40 * 1024
    );

    // Trailing HEADERS completes the stream and attaches trailers
    let t1 = encode_hpack(&mut encoder, &[("x-h2-sig", "verified")]);
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &t1,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());
    assert!(bs.is_eof());
    assert_eq!(
        bs.trailers_snapshot(),
        Some(vec![("x-h2-sig".to_string(), "verified".to_string())])
    );
}

#[test]
fn h2_stream_input_handles_max_body_size_rst_and_close() {
    let mut conn = establish_streaming_conn(10);
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    // Stream 1 exceeds max_body_size before response started -> 413 + TooLarge
    let h1 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/1"), (":scheme", "http")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &h1);
    conn.feed(&mut buf, &mut events).unwrap();
    let H2Event::Request(r1) = events.remove(0) else {
        panic!("expected Request");
    };
    let bs1 = r1.body_stream.unwrap();
    let _ = take_frames(&mut conn);

    push_frame(&mut buf, FRAME_DATA, 0, 1, b"12345678901");
    conn.feed(&mut buf, &mut events).unwrap();
    let f1 = take_frames(&mut conn);
    assert!(f1
        .iter()
        .any(|f| f.ftype == FRAME_HEADERS && f.stream_id == 1));
    assert_eq!(
        bs1.read_nonblock(32, &mut Vec::new()),
        (BodyReadResult::Error(InputStreamError::TooLarge), false)
    );

    // Stream 3 reset by peer -> Aborted
    let h3 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/3"), (":scheme", "http")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 3, &h3);
    conn.feed(&mut buf, &mut events).unwrap();
    let H2Event::Request(r3) = events.remove(0) else {
        panic!("expected Request");
    };
    let bs3 = r3.body_stream.unwrap();
    push_frame(&mut buf, FRAME_RST_STREAM, 0, 3, &8u32.to_be_bytes());
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(
        bs3.read_nonblock(32, &mut Vec::new()),
        (BodyReadResult::Error(InputStreamError::Aborted), false)
    );

    // Stream 5 connection closed -> Aborted
    let h5 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/5"), (":scheme", "http")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 5, &h5);
    conn.feed(&mut buf, &mut events).unwrap();
    let H2Event::Request(r5) = events.remove(0) else {
        panic!("expected Request");
    };
    let bs5 = r5.body_stream.unwrap();
    conn.signal_all_closed();
    assert_eq!(
        bs5.read_nonblock(32, &mut Vec::new()),
        (BodyReadResult::Error(InputStreamError::Aborted), false)
    );
}
