use ferrox_core::cors::{CorsEngine, CorsRuleConfig};
use ferrox_core::dispatch::{HeaderKeyKind, MethodKind, ParsedHeaders, StreamControl};
use ferrox_core::h2::{
    h2_request_to_parsed, H2Conn, H2Event, H2Request, CLIENT_PREFACE, ERR_PROTOCOL_ERROR, FLAG_ACK,
    FLAG_END_HEADERS, FLAG_END_STREAM, FRAME_CONTINUATION, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS,
    FRAME_PING, FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE,
};
use fluke_hpack::{Decoder, Encoder};
use proptest::prelude::*;
use std::sync::Arc;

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
        assert!(end <= bytes.len(), "truncated frame in outbound buffer");
        frames.push(RawFrame {
            ftype,
            flags,
            stream_id,
            payload: bytes[pos + 9..end].to_vec(),
        });
        pos = end;
    }
    assert_eq!(pos, bytes.len(), "trailing bytes after parsed frames");
    frames
}

fn take_frames(conn: &mut H2Conn) -> Vec<RawFrame> {
    let mut out = Vec::new();
    conn.take_outbound_into(&mut out);
    parse_frames(&out)
}

fn establish_conn() -> H2Conn {
    let mut conn = H2Conn::new();
    // Drain initial server SETTINGS + WINDOW_UPDATE
    let mut discard = Vec::new();
    conn.take_outbound_into(&mut discard);

    let mut buf = CLIENT_PREFACE.to_vec();
    let mut events = Vec::new();
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(buf.is_empty());
    assert!(events.is_empty());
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

// ============================================================================
// 1. Initial server SETTINGS + connection WINDOW_UPDATE
// ============================================================================

#[test]
fn initial_outbound_queues_settings_and_window_update() {
    let mut conn = H2Conn::new();
    assert!(!conn.is_closed());
    assert!(conn.has_outbound());

    let mut out = Vec::new();
    assert!(conn.take_outbound_into(&mut out));
    assert!(!conn.has_outbound());
    assert!(!conn.take_outbound_into(&mut out));

    let frames = parse_frames(&out);
    assert_eq!(frames.len(), 2);

    // Server SETTINGS frame on stream 0
    let settings = &frames[0];
    assert_eq!(settings.ftype, FRAME_SETTINGS);
    assert_eq!(settings.flags, 0);
    assert_eq!(settings.stream_id, 0);
    assert_eq!(settings.payload.len(), 18);

    let mut pairs = Vec::new();
    for chunk in settings.payload.as_chunks::<6>().0 {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
        pairs.push((id, val));
    }
    assert_eq!(pairs, vec![(3, 128), (4, 262_144), (5, 16_384)]);

    // Connection WINDOW_UPDATE on stream 0: 262_144 - 65_535 = 196_609
    let wu = &frames[1];
    assert_eq!(wu.ftype, FRAME_WINDOW_UPDATE);
    assert_eq!(wu.flags, 0);
    assert_eq!(wu.stream_id, 0);
    assert_eq!(wu.payload.len(), 4);
    let inc = u32::from_be_bytes(wu.payload.as_slice().try_into().unwrap());
    assert_eq!(inc, 262_144 - 65_535);
}

// ============================================================================
// 2. Partial and mismatched CLIENT_PREFACE handling
// ============================================================================

#[test]
fn client_preface_partial_and_mismatch() {
    let mut conn = H2Conn::new();
    let mut events = Vec::new();

    // Partial preface buffers without error
    let mut buf = b"PRI * ".to_vec();
    assert_eq!(conn.feed(&mut buf, &mut events), Ok(()));
    assert_eq!(buf, b"PRI * ");
    assert!(events.is_empty());

    // Completing the preface consumes it cleanly
    buf.extend_from_slice(&CLIENT_PREFACE[6..]);
    assert_eq!(conn.feed(&mut buf, &mut events), Ok(()));
    assert!(buf.is_empty());
    assert!(events.is_empty());

    // Short mismatched prefix returns ERR_PROTOCOL_ERROR
    let mut conn_short = H2Conn::new();
    let mut bad_short = b"GET / HTTP/1.1\r\n".to_vec();
    assert_eq!(
        conn_short.feed(&mut bad_short, &mut events),
        Err(ERR_PROTOCOL_ERROR)
    );

    // Full-length mismatched preface returns ERR_PROTOCOL_ERROR
    let mut conn_full = H2Conn::new();
    let mut bad_full = b"PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n".to_vec();
    assert_eq!(bad_full.len(), CLIENT_PREFACE.len());
    assert_eq!(
        conn_full.feed(&mut bad_full, &mut events),
        Err(ERR_PROTOCOL_ERROR)
    );
}

// ============================================================================
// 3. Client SETTINGS + PING handling
// ============================================================================

#[test]
fn client_settings_ack_adjusts_windows_and_frame_size_and_ping_ack() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();

    // Send SETTINGS: INITIAL_WINDOW_SIZE = 40_000, MAX_FRAME_SIZE = 32_768
    let mut settings_payload = Vec::new();
    settings_payload.extend_from_slice(&4u16.to_be_bytes());
    settings_payload.extend_from_slice(&40_000u32.to_be_bytes());
    settings_payload.extend_from_slice(&5u16.to_be_bytes());
    settings_payload.extend_from_slice(&32_768u32.to_be_bytes());

    let mut buf = Vec::new();
    push_frame(&mut buf, FRAME_SETTINGS, 0, 0, &settings_payload);
    // Also send non-ACK PING with 8-byte payload
    let ping_payload = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    push_frame(&mut buf, FRAME_PING, 0, 0, &ping_payload);
    // And an ACK PING (should NOT trigger another PING ACK)
    push_frame(&mut buf, FRAME_PING, FLAG_ACK, 0, &ping_payload);

    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    let out_frames = take_frames(&mut conn);
    assert_eq!(out_frames.len(), 2);

    assert_eq!(out_frames[0].ftype, FRAME_SETTINGS);
    assert_eq!(out_frames[0].flags, FLAG_ACK);
    assert_eq!(out_frames[0].stream_id, 0);
    assert!(out_frames[0].payload.is_empty());

    assert_eq!(out_frames[1].ftype, FRAME_PING);
    assert_eq!(out_frames[1].flags, FLAG_ACK);
    assert_eq!(out_frames[1].stream_id, 0);
    assert_eq!(out_frames[1].payload, ping_payload);

    // Verify peer_initial_window = 40_000 and peer_max_frame_size = 32_768 took effect:
    // Open stream 1, send a 50_000-byte body. Because peer_initial_window is 40_000
    // (smaller than default conn window 65_535) and peer_max_frame_size is 32_768
    // (larger than default 16_384), we expect DATA frames of 32_768 + 7_232 = 40_000
    // without END_STREAM.
    let hdr_block = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/"), (":scheme", "https")],
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &hdr_block,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);

    let body = vec![b'x'; 50_000];
    conn.send_response(1, 200, &[], &body, true, None);
    let resp_frames = take_frames(&mut conn);
    let data_frames: Vec<&RawFrame> = resp_frames
        .iter()
        .filter(|f| f.ftype == FRAME_DATA)
        .collect();
    assert_eq!(data_frames.len(), 2);
    assert_eq!(data_frames[0].payload.len(), 32_768);
    assert_eq!(data_frames[0].flags, 0);
    assert_eq!(data_frames[1].payload.len(), 7_232);
    assert_eq!(data_frames[1].flags, 0);
}

// ============================================================================
// 4. HEADERS + CONTINUATION HPACK decoding and validation
// ============================================================================

#[test]
fn headers_and_continuation_decoding_and_cookie_merge() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();

    let hpack_block = encode_hpack(
        &mut encoder,
        &[
            (":method", "GET"),
            (":path", "/items?q=rust"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            ("cookie", "sid=abc"),
            ("cookie", "theme=dark"),
            ("x-trace", "42"),
        ],
    );
    assert!(hpack_block.len() >= 6);

    let split1 = hpack_block.len() / 3;
    let split2 = (hpack_block.len() * 2) / 3;

    let mut buf = Vec::new();
    // HEADERS with END_STREAM, without END_HEADERS
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_STREAM,
        1,
        &hpack_block[..split1],
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    // First CONTINUATION without END_HEADERS
    push_frame(
        &mut buf,
        FRAME_CONTINUATION,
        0,
        1,
        &hpack_block[split1..split2],
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    // Final CONTINUATION with END_HEADERS -> emits H2Event::Request
    push_frame(
        &mut buf,
        FRAME_CONTINUATION,
        FLAG_END_HEADERS,
        1,
        &hpack_block[split2..],
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);

    match events.pop().unwrap() {
        H2Event::Request(req) => {
            assert_eq!(req.stream_id, 1);
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/items?q=rust");
            assert_eq!(req.scheme, "https");
            assert_eq!(req.authority, "api.example.com");
            assert!(req.body.is_empty());
            assert!(req
                .headers
                .contains(&("host".to_string(), "api.example.com".to_string())));
            assert!(req
                .headers
                .contains(&("cookie".to_string(), "sid=abc; theme=dark".to_string())));
            assert!(req
                .headers
                .contains(&("x-trace".to_string(), "42".to_string())));
        }
        other => panic!("expected H2Event::Request, got {other:?}"),
    }
}

#[test]
fn headers_reject_uppercase_name_and_missing_pseudo_headers() {
    // Uppercase header name -> Err(ERR_PROTOCOL_ERROR)
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let bad_upper = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/"), ("X-Upper-Case", "bad")],
    );
    let mut buf = Vec::new();
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &bad_upper,
    );
    assert_eq!(conn.feed(&mut buf, &mut events), Err(ERR_PROTOCOL_ERROR));

    // Missing :path -> Err(ERR_PROTOCOL_ERROR)
    let mut conn2 = establish_conn();
    let mut encoder2 = Encoder::new();
    let missing_path = encode_hpack(&mut encoder2, &[(":method", "GET"), (":scheme", "https")]);
    buf.clear();
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &missing_path,
    );
    assert_eq!(conn2.feed(&mut buf, &mut events), Err(ERR_PROTOCOL_ERROR));

    // Missing :method -> Err(ERR_PROTOCOL_ERROR)
    let mut conn3 = establish_conn();
    let mut encoder3 = Encoder::new();
    let missing_method = encode_hpack(&mut encoder3, &[(":path", "/only"), (":scheme", "https")]);
    buf.clear();
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &missing_method,
    );
    assert_eq!(conn3.feed(&mut buf, &mut events), Err(ERR_PROTOCOL_ERROR));
}

// ============================================================================
// 5. DATA frames (>64 KiB POST body + automatic WINDOW_UPDATE frames)
// ============================================================================

#[test]
fn data_frames_large_post_body_and_auto_window_updates() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();

    let hdrs = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            (":authority", "upload.example.com"),
        ],
    );

    let mut buf = Vec::new();
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs);
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    // 5 * 16_384 = 81_920 bytes (> 64 KiB)
    let full_body: Vec<u8> = (0..81_920).map(|i| (i % 251) as u8).collect();
    let chunks: Vec<&[u8]> = full_body.chunks(16_384).collect();
    assert_eq!(chunks.len(), 5);

    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let flags = if is_last { FLAG_END_STREAM } else { 0 };
        push_frame(&mut buf, FRAME_DATA, flags, 1, chunk);
        conn.feed(&mut buf, &mut events).unwrap();
        if !is_last {
            assert!(events.is_empty());
        }
    }

    assert_eq!(events.len(), 1);
    match events.pop().unwrap() {
        H2Event::Request(req) => {
            assert_eq!(req.stream_id, 1);
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/upload");
            assert_eq!(req.body.len(), 81_920);
            assert_eq!(req.body, full_body);
        }
        other => panic!("expected H2Event::Request, got {other:?}"),
    }

    // Threshold is 32_768: chunks 1+2 trigger conn+stream WINDOW_UPDATE(32_768),
    // and chunks 3+4 trigger another conn+stream WINDOW_UPDATE(32_768).
    let out_frames = take_frames(&mut conn);
    let conn_updates: Vec<u32> = out_frames
        .iter()
        .filter(|f| f.ftype == FRAME_WINDOW_UPDATE && f.stream_id == 0)
        .map(|f| u32::from_be_bytes(f.payload.as_slice().try_into().unwrap()))
        .collect();
    let stream_updates: Vec<u32> = out_frames
        .iter()
        .filter(|f| f.ftype == FRAME_WINDOW_UPDATE && f.stream_id == 1)
        .map(|f| u32::from_be_bytes(f.payload.as_slice().try_into().unwrap()))
        .collect();

    assert_eq!(conn_updates, vec![32_768, 32_768]);
    assert_eq!(stream_updates, vec![32_768, 32_768]);
}

// ============================================================================
// 6. Multiplexed streams (1, 3, 5) + response flow control
// ============================================================================

#[test]
fn multiplexed_streams_and_response_flow_control() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    for &(sid, path) in &[(1, "/one"), (3, "/three"), (5, "/five")] {
        let hdrs = encode_hpack(
            &mut encoder,
            &[(":method", "GET"), (":path", path), (":scheme", "https")],
        );
        push_frame(
            &mut buf,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            sid,
            &hdrs,
        );
    }
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(
        events
            .iter()
            .map(|e| match e {
                H2Event::Request(r) => r.stream_id,
                other => panic!("unexpected event {other:?}"),
            })
            .collect::<Vec<_>>(),
        vec![1, 3, 5]
    );

    conn.mark_stream_in_flight(1);
    conn.mark_stream_in_flight(3);
    conn.mark_stream_in_flight(5);
    assert_eq!(conn.in_flight_count(), 3);

    // Send >65,535 byte response on stream 1 (80,000 bytes, end_stream: true)
    let large_body: Vec<u8> = (0..80_000).map(|i| (i % 239) as u8).collect();
    conn.send_response(
        1,
        200,
        &[(
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        )],
        &large_body,
        true,
        None,
    );

    let first_frames = take_frames(&mut conn);
    let mut first_data = Vec::new();
    let mut saw_headers_1 = false;
    let mut decoder = Decoder::new();
    for f in &first_frames {
        assert_eq!(f.stream_id, 1);
        if f.ftype == FRAME_HEADERS {
            saw_headers_1 = true;
            assert_eq!(f.flags & FLAG_END_STREAM, 0);
            let decoded = decoder.decode(&f.payload).unwrap();
            assert!(decoded.iter().any(|(k, v)| k == b":status" && v == b"200"));
        } else if f.ftype == FRAME_DATA {
            assert_eq!(f.flags & FLAG_END_STREAM, 0);
            first_data.extend_from_slice(&f.payload);
        }
    }
    assert!(saw_headers_1);
    assert_eq!(first_data.len(), 65_535);
    assert_eq!(&first_data[..], &large_body[..65_535]);

    // Feed client WINDOW_UPDATE on stream 1 and connection (stream 0)
    let increment = 32_768u32.to_be_bytes();
    push_frame(&mut buf, FRAME_WINDOW_UPDATE, 0, 1, &increment);
    push_frame(&mut buf, FRAME_WINDOW_UPDATE, 0, 0, &increment);
    events.clear();
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    let flushed_frames = take_frames(&mut conn);
    let mut tail_data = Vec::new();
    let mut saw_end_stream = false;
    for f in &flushed_frames {
        assert_eq!(f.stream_id, 1);
        assert_eq!(f.ftype, FRAME_DATA);
        tail_data.extend_from_slice(&f.payload);
        if (f.flags & FLAG_END_STREAM) != 0 {
            saw_end_stream = true;
        }
    }
    assert!(saw_end_stream);
    assert_eq!(tail_data.len(), 80_000 - 65_535);
    assert_eq!(&tail_data[..], &large_body[65_535..]);

    // Finish multiplexed streams 3 and 5 cleanly
    conn.send_response(3, 200, &[], b"resp-3", true, None);
    conn.send_response(5, 204, &[], &[], true, None);
    assert!(conn.mark_stream_done(1));
    assert!(conn.mark_stream_done(3));
    assert!(conn.mark_stream_done(5));
    assert!(!conn.mark_stream_done(1));
    assert_eq!(conn.in_flight_count(), 0);

    let rest = take_frames(&mut conn);
    assert!(rest.iter().any(|f| f.stream_id == 3
        && f.ftype == FRAME_DATA
        && (f.flags & FLAG_END_STREAM) != 0
        && f.payload == b"resp-3"));
    assert!(rest
        .iter()
        .any(|f| f.stream_id == 5 && f.ftype == FRAME_HEADERS && (f.flags & FLAG_END_STREAM) != 0));
}

// ============================================================================
// 7. RST_STREAM and GOAWAY handling
// ============================================================================

#[test]
fn rst_stream_and_goaway() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    let hdrs = encode_hpack(
        &mut encoder,
        &[
            (":method", "GET"),
            (":path", "/stream"),
            (":scheme", "https"),
        ],
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &hdrs,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    events.clear();

    conn.mark_stream_in_flight(1);
    assert_eq!(conn.in_flight_count(), 1);

    let stream_ctrl = Arc::new(StreamControl::new());
    conn.send_response(1, 200, &[], b"chunk1", false, Some(stream_ctrl.clone()));
    let _ = take_frames(&mut conn);
    assert!(!stream_ctrl.is_closed());

    // Client sends RST_STREAM on stream 1
    push_frame(&mut buf, FRAME_RST_STREAM, 0, 1, &0u32.to_be_bytes());
    conn.feed(&mut buf, &mut events).unwrap();

    assert!(stream_ctrl.is_closed());
    assert_eq!(conn.in_flight_count(), 0);
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], H2Event::StreamReset(1)));

    // Active stream was removed, so send_data on stream 1 emits nothing
    conn.send_data(1, b"ignored", true);
    assert!(!conn.has_outbound());

    // Client sends GOAWAY on stream 0
    events.clear();
    let mut goaway_payload = [0u8; 8];
    goaway_payload[0..4].copy_from_slice(&1u32.to_be_bytes());
    goaway_payload[4..8].copy_from_slice(&0u32.to_be_bytes());
    push_frame(&mut buf, FRAME_GOAWAY, 0, 0, &goaway_payload);
    conn.feed(&mut buf, &mut events).unwrap();

    assert!(conn.is_closed());
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], H2Event::GoAway));
}

// ============================================================================
// 8. h2_request_to_parsed conversion + CorsEngine integration
// ============================================================================

#[test]
fn h2_request_to_parsed_populates_fields_and_cors() {
    let cors = CorsEngine::from_configs(vec![CorsRuleConfig {
        origins: vec!["https://app.example.com".to_string()],
        paths: vec!["/api/*".to_string()],
        methods: Some(vec!["GET".to_string(), "POST".to_string()]),
        headers_any: false,
        headers_list: vec![],
        expose: vec!["X-Request-Id".to_string()],
        max_age: Some(600),
        credentials: true,
        allow_private_network: false,
        vary: vec!["Accept-Language".to_string()],
        preflight_status: 204,
    }])
    .unwrap();

    let req = H2Request {
        stream_id: 7,
        method: "POST".to_string(),
        path: "/api/orders?limit=20&offset=5".to_string(),
        authority: "api.example.com".to_string(),
        scheme: "https".to_string(),
        headers: vec![
            ("host".to_string(), "api.example.com".to_string()),
            ("origin".to_string(), "https://app.example.com".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
            ("x-custom".to_string(), "abc".to_string()),
        ],
        body: b"{\"item\":1}".to_vec(),
        body_file: None,
        body_stream: None,
        trailers: Vec::new(),
    };

    let parsed = h2_request_to_parsed(req, 99, &cors, Vec::with_capacity(256));
    assert_eq!(parsed.req_id, 99);
    assert_eq!(parsed.h2_stream_id, 7);
    assert_eq!(parsed.method, MethodKind::Post);
    assert!(!parsed.is_head);
    assert!(parsed.http11);
    assert!(parsed.keep_alive);
    assert_eq!(parsed.path_info.slice(&parsed.raw_buf), b"/api/orders");
    assert_eq!(
        parsed.query_string.slice(&parsed.raw_buf),
        b"limit=20&offset=5"
    );
    assert_eq!(
        parsed.decoded_body.as_deref(),
        Some(b"{\"item\":1}".as_slice())
    );

    let hdrs = parsed.headers.as_slice();
    assert_eq!(hdrs.len(), 4);
    assert_eq!(hdrs[0].0, HeaderKeyKind::Host);
    assert_eq!(hdrs[0].1.slice(&parsed.raw_buf), b"api.example.com");
    assert_eq!(hdrs[1].0, HeaderKeyKind::Origin);
    assert_eq!(hdrs[1].1.slice(&parsed.raw_buf), b"https://app.example.com");
    assert_eq!(hdrs[2].0, HeaderKeyKind::ContentType);
    assert_eq!(hdrs[2].1.slice(&parsed.raw_buf), b"application/json");
    match hdrs[3].0 {
        HeaderKeyKind::Other(span) => assert_eq!(span.slice(&parsed.raw_buf), b"x-custom"),
        other => panic!("expected HeaderKeyKind::Other, got {other:?}"),
    }
    assert_eq!(hdrs[3].1.slice(&parsed.raw_buf), b"abc");

    let pending = parsed.pending_cors.expect("expected pending_cors");
    assert_eq!(
        pending.allow_origin.as_deref(),
        Some("https://app.example.com")
    );
    assert!(pending.credentials);
    assert_eq!(pending.expose_header.as_deref(), Some("X-Request-Id"));
    assert_eq!(pending.vary, "Origin, Accept-Language");

    // Empty body, HEAD method, custom method, and >16 headers spilling to Heap
    let many_headers: Vec<(String, String)> = (0..18)
        .map(|i| (format!("x-h-{i}"), format!("v-{i}")))
        .collect();
    let head_req = H2Request {
        stream_id: 9,
        method: "HEAD".to_string(),
        path: "/health".to_string(),
        authority: String::new(),
        scheme: "https".to_string(),
        headers: many_headers,
        body: Vec::new(),
        body_file: None,
        body_stream: None,
        trailers: Vec::new(),
    };
    let mut parsed_head = h2_request_to_parsed(head_req, 100, &cors, Vec::new());
    assert_eq!(parsed_head.method, MethodKind::Head);
    assert!(parsed_head.is_head);
    assert!(parsed_head.decoded_body.is_none());
    assert!(parsed_head.pending_cors.is_none());
    assert!(parsed_head.remote_addr.is_none());
    parsed_head.remote_addr = Some(std::sync::Arc::from("203.0.113.5"));
    assert_eq!(parsed_head.remote_addr.as_deref(), Some("203.0.113.5"));
    assert_eq!(parsed_head.query_string.slice(&parsed_head.raw_buf), b"");
    assert!(matches!(parsed_head.headers, ParsedHeaders::Heap(ref v) if v.len() == 18));

    let custom_req = H2Request {
        stream_id: 11,
        method: "PURGE".to_string(),
        path: "/cache".to_string(),
        authority: String::new(),
        scheme: "https".to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        body_file: None,
        body_stream: None,
        trailers: Vec::new(),
    };
    let parsed_custom = h2_request_to_parsed(custom_req, 101, &cors, Vec::new());
    match parsed_custom.method {
        MethodKind::Other(span) => assert_eq!(span.slice(&parsed_custom.raw_buf), b"PURGE"),
        other => panic!("expected MethodKind::Other, got {other:?}"),
    }
}

// ============================================================================
// 9. Property tests (proptest)
// ============================================================================

proptest! {
    #[test]
    fn prop_h2_feed_arbitrary_bytes_after_preface_never_panics(
        tail in proptest::collection::vec(any::<u8>(), 0..512),
        split in 0usize..512,
    ) {
        let mut conn = H2Conn::new();
        let mut buf = CLIENT_PREFACE.to_vec();
        buf.extend_from_slice(&tail);
        let mut events = Vec::new();
        let _ = conn.feed(&mut buf, &mut events);

        // Also test feeding in two incremental chunks
        let mut conn_chunked = H2Conn::new();
        let mut full = CLIENT_PREFACE.to_vec();
        full.extend_from_slice(&tail);
        let cut = split.min(full.len());
        let mut inc_buf = full[..cut].to_vec();
        let mut inc_events = Vec::new();
        if conn_chunked.feed(&mut inc_buf, &mut inc_events).is_ok() {
            inc_buf.extend_from_slice(&full[cut..]);
            let _ = conn_chunked.feed(&mut inc_buf, &mut inc_events);
        }
    }
}

#[test]
fn early_hints_103_precedes_final_200_headers_and_data() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let hdr_block = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/app"), (":scheme", "https")],
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &hdr_block,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    let _ = take_frames(&mut conn);

    conn.send_response(
        1,
        103,
        &[(
            "link".to_string(),
            "</app.css>; rel=preload; as=style".to_string(),
        )],
        &[],
        false,
        None,
    );
    conn.send_response(
        1,
        200,
        &[("content-type".to_string(), "text/plain".to_string())],
        b"ok",
        true,
        None,
    );

    let frames = take_frames(&mut conn);
    let header_frames: Vec<&RawFrame> =
        frames.iter().filter(|f| f.ftype == FRAME_HEADERS).collect();
    let data_frames: Vec<&RawFrame> = frames.iter().filter(|f| f.ftype == FRAME_DATA).collect();
    assert_eq!(header_frames.len(), 2);
    assert_eq!(header_frames[0].flags & FLAG_END_STREAM, 0);
    assert_eq!(header_frames[1].flags & FLAG_END_STREAM, 0);
    assert_eq!(data_frames.len(), 1);
    assert_eq!(data_frames[0].payload, b"ok");
    assert_ne!(data_frames[0].flags & FLAG_END_STREAM, 0);

    let mut dec = fluke_hpack::Decoder::new();
    let h103 = dec.decode(&header_frames[0].payload).unwrap();
    assert!(h103.contains(&(b":status".to_vec(), b"103".to_vec())));
    assert!(h103.contains(&(
        b"link".to_vec(),
        b"</app.css>; rel=preload; as=style".to_vec()
    )));
    let h200 = dec.decode(&header_frames[1].payload).unwrap();
    assert!(h200.contains(&(b":status".to_vec(), b"200".to_vec())));
}

#[test]
fn expect_100_continue_and_413_417_in_h2() {
    let mut conn = H2Conn::with_max_body_size(1024 * 1024);
    let mut discard = Vec::new();
    conn.take_outbound_into(&mut discard);
    let mut pre = CLIENT_PREFACE.to_vec();
    let mut ev0 = Vec::new();
    conn.feed(&mut pre, &mut ev0).unwrap();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    // Stream 1: Expect: 100-continue without END_STREAM -> emits :status 100, then completes on DATA
    let hdr_100 = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            ("expect", "100-continue"),
            ("content-length", "5"),
        ],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdr_100);
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    let out_100 = take_frames(&mut conn);
    assert_eq!(out_100.len(), 1);
    assert_eq!(out_100[0].ftype, FRAME_HEADERS);
    assert_eq!(out_100[0].flags & FLAG_END_STREAM, 0);
    let mut dec = Decoder::new();
    let h100 = dec.decode(&out_100[0].payload).unwrap();
    assert!(h100.contains(&(b":status".to_vec(), b"100".to_vec())));

    push_frame(&mut buf, FRAME_DATA, FLAG_END_STREAM, 1, b"hello");
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    if let H2Event::Request(ref req) = events[0] {
        assert_eq!(req.body, b"hello");
    } else {
        panic!("expected H2Event::Request");
    }
    events.clear();

    // Stream 3: Oversized content-length with Expect: 100-continue -> immediate 413, no 100
    let hdr_413 = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            ("expect", "100-continue"),
            ("content-length", "2097152"),
        ],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 3, &hdr_413);
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());
    let out_413 = take_frames(&mut conn);
    assert_eq!(out_413.len(), 1);
    assert_eq!(out_413[0].ftype, FRAME_HEADERS);
    assert_ne!(out_413[0].flags & FLAG_END_STREAM, 0);
    let h413 = dec.decode(&out_413[0].payload).unwrap();
    assert!(h413.contains(&(b":status".to_vec(), b"413".to_vec())));

    // Trailing DATA on rejected stream 3 is ignored cleanly
    push_frame(&mut buf, FRAME_DATA, FLAG_END_STREAM, 3, b"ignored");
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());

    // Stream 5: Unsupported Expect token -> immediate 417
    let hdr_417 = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            ("expect", "something-else"),
            ("content-length", "5"),
        ],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 5, &hdr_417);
    conn.feed(&mut buf, &mut events).unwrap();
    let out_417 = take_frames(&mut conn);
    assert_eq!(out_417.len(), 1);
    let h417 = dec.decode(&out_417[0].payload).unwrap();
    assert!(h417.contains(&(b":status".to_vec(), b"417".to_vec())));
}

#[test]
fn h2_large_body_spills_to_tempfile_and_oversized_data_returns_413() {
    use std::io::Read;

    // Unlimited conn spills 150 KiB DATA into body_file
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    let hdrs = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/big"), (":scheme", "https")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs);
    let payload_len = 150 * 1024usize;
    let payload = vec![0x5a; payload_len];
    for (idx, chunk) in payload.chunks(16_384).enumerate() {
        let is_last = (idx + 1) * 16_384 >= payload_len;
        let flags = if is_last { FLAG_END_STREAM } else { 0 };
        push_frame(&mut buf, FRAME_DATA, flags, 1, chunk);
    }
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    match events.remove(0) {
        H2Event::Request(req) => {
            assert!(req.body.is_empty());
            let (mut f, len) = req.body_file.expect("expected body_file spill");
            assert_eq!(len, payload_len as u64);
            let mut actual = Vec::new();
            f.read_to_end(&mut actual).unwrap();
            assert_eq!(actual.len(), payload_len);
            assert!(actual.iter().all(|&b| b == 0x5a));
        }
        other => panic!("expected Request, got {other:?}"),
    }

    // Bounded conn without content-length rejects DATA over max_body_size with 413
    let mut bounded = H2Conn::with_max_body_size(32_768);
    let mut discard = Vec::new();
    bounded.take_outbound_into(&mut discard);
    let mut pre = CLIENT_PREFACE.to_vec();
    bounded.feed(&mut pre, &mut events).unwrap();
    let hdr_small = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/cap"), (":scheme", "https")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdr_small);
    push_frame(&mut buf, FRAME_DATA, 0, 1, &vec![b'a'; 16_384]);
    push_frame(&mut buf, FRAME_DATA, 0, 1, &vec![b'b'; 16_384]);
    push_frame(&mut buf, FRAME_DATA, FLAG_END_STREAM, 1, b"overflow");
    bounded.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());
    let out = take_frames(&mut bounded);
    let mut dec = Decoder::new();
    let hdr_frame = out
        .iter()
        .find(|f| f.stream_id == 1 && f.ftype == FRAME_HEADERS)
        .expect("expected 413 HEADERS");
    let decoded = dec.decode(&hdr_frame.payload).unwrap();
    assert!(decoded.contains(&(b":status".to_vec(), b"413".to_vec())));
}

#[test]
fn h2_streaming_outbound_credits_respect_window_and_cap() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    let hdrs = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/bp"), (":scheme", "https")],
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &hdrs,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    let _ = take_frames(&mut conn);

    let ctrl = Arc::new(StreamControl::new());
    let payload = vec![b's'; 40_000];
    ctrl.add_queued(payload.len());
    conn.send_response(1, 200, &[], &payload, false, Some(Arc::clone(&ctrl)));

    let mut out = Vec::new();
    let credits = conn.take_outbound_with_credits(&mut out);
    assert_eq!(credits.len(), 1);
    assert_eq!(credits[0].1, 40_000);
    ctrl.on_bytes_flushed(credits[0].1);
    assert_eq!(ctrl.queued_bytes(), 0);
}

// ============================================================================
// 8. Per-stream H2 header, body, and request timeouts
// ============================================================================

#[test]
fn h2_sweep_timeouts_enforces_preface_and_continuation_header_timeouts() {
    use ferrox_core::h2::H2TimeoutOutcome;
    use std::time::{Duration, Instant};

    // Unfinished preface times out with header_timeout
    let mut pre_conn = H2Conn::new();
    let mut discard = Vec::new();
    pre_conn.take_outbound_into(&mut discard);
    let mut partial = b"PRI * HTTP/2.0\r\n".to_vec();
    let mut ev = Vec::new();
    pre_conn.feed(&mut partial, &mut ev).unwrap();

    let t0 = Instant::now();
    assert_eq!(
        pre_conn.sweep_timeouts(t0 + Duration::from_millis(200), 500, 1000, 1000),
        H2TimeoutOutcome::default()
    );
    let out = pre_conn.sweep_timeouts(t0 + Duration::from_millis(600), 500, 1000, 1000);
    assert_eq!(
        out,
        H2TimeoutOutcome {
            close_conn: true,
            header_timed_out: true,
            body_timeouts: 0,
            request_timeouts: 0,
        }
    );

    // Incomplete HEADERS (no END_HEADERS -> awaiting CONTINUATION) emits GOAWAY(PROTOCOL_ERROR)
    let mut cont_conn = establish_conn();
    let mut encoder = Encoder::new();
    let hdrs = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/slow"), (":scheme", "https")],
    );
    let mut buf = Vec::new();
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_STREAM, 1, &hdrs);
    cont_conn.feed(&mut buf, &mut ev).unwrap();
    assert!(cont_conn.has_continuing());

    let t1 = Instant::now();
    let cont_out = cont_conn.sweep_timeouts(t1 + Duration::from_millis(600), 500, 1000, 1000);
    assert_eq!(
        cont_out,
        H2TimeoutOutcome {
            close_conn: true,
            header_timed_out: true,
            body_timeouts: 0,
            request_timeouts: 0,
        }
    );
    assert!(cont_conn.is_closed());
    let frames = take_frames(&mut cont_conn);
    assert!(frames.iter().any(|f| {
        f.ftype == FRAME_GOAWAY
            && f.payload.len() >= 8
            && u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]])
                == ERR_PROTOCOL_ERROR
    }));
}

#[test]
fn h2_sweep_timeouts_enforces_per_stream_body_timeout_and_resets_on_non_empty_data() {
    use std::time::{Duration, Instant};

    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    // Stream 1: incomplete POST
    let hdr1 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/s1"), (":scheme", "https")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdr1);
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(conn.has_pending_body());

    // Stream 3: complete GET (idle in-flight not marked yet, or completed)
    let hdr3 = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/s3"), (":scheme", "https")],
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        3,
        &hdr3,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    events.clear();
    conn.mark_stream_in_flight(3);

    // 0-byte DATA frame must NOT reset body_timeout activity clock
    std::thread::sleep(Duration::from_millis(30));
    push_frame(&mut buf, FRAME_DATA, 0, 1, b"");
    conn.feed(&mut buf, &mut events).unwrap();

    // Sweeping with body_ms = 25ms right after 0-byte DATA still times out stream 1!
    let now = Instant::now();
    let out = conn.sweep_timeouts(now, 5_000, 25, 5_000);
    assert_eq!(out.body_timeouts, 1);
    assert_eq!(out.request_timeouts, 0);

    let frames = take_frames(&mut conn);
    let mut dec = Decoder::new();
    let h408 = frames
        .iter()
        .find(|f| f.stream_id == 1 && f.ftype == FRAME_HEADERS)
        .expect("expected 408 HEADERS on stream 1");
    let decoded = dec.decode(&h408.payload).unwrap();
    assert!(decoded.contains(&(b":status".to_vec(), b"408".to_vec())));

    // Stray DATA on timed-out stream 1 replenishes connection window cleanly and sibling stream 3 responds
    for i in 0..3 {
        let flags = if i == 2 { FLAG_END_STREAM } else { 0 };
        push_frame(&mut buf, FRAME_DATA, flags, 1, &vec![b'x'; 14_000]);
    }
    conn.feed(&mut buf, &mut events).unwrap();
    assert!(events.is_empty());
    let wu_frames = take_frames(&mut conn);
    assert!(wu_frames
        .iter()
        .any(|f| f.stream_id == 0 && f.ftype == FRAME_WINDOW_UPDATE));

    conn.send_response(3, 200, &[], b"ok3", true, None);
    assert!(conn.mark_stream_done(3));
    let s3_frames = take_frames(&mut conn);
    assert!(s3_frames.iter().any(|f| f.stream_id == 3));

    // Non-empty DATA resets activity_since: verify fresh stream does not time out at old clock
    let hdr5 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/s5"), (":scheme", "https")],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 5, &hdr5);
    conn.feed(&mut buf, &mut events).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    push_frame(&mut buf, FRAME_DATA, 0, 5, b"hello");
    conn.feed(&mut buf, &mut events).unwrap();
    let out2 = conn.sweep_timeouts(Instant::now(), 5_000, 50, 5_000);
    assert_eq!(out2.body_timeouts, 0);
}

#[test]
fn h2_sweep_timeouts_enforces_per_stream_request_timeout_pre_and_mid_stream() {
    use ferrox_core::h2::ERR_CANCEL;
    use std::time::{Duration, Instant};

    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    for (sid, path) in [(1, "/slow-pre"), (3, "/slow-stream"), (5, "/fast")] {
        let hdr = encode_hpack(
            &mut encoder,
            &[(":method", "GET"), (":path", path), (":scheme", "https")],
        );
        push_frame(
            &mut buf,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            sid,
            &hdr,
        );
    }
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 3);
    events.clear();

    conn.mark_stream_in_flight(1);
    conn.mark_stream_in_flight(3);
    conn.mark_stream_in_flight(5);

    // Stream 3 starts streaming headers + chunk 1
    let ctrl3 = Arc::new(StreamControl::new());
    conn.send_response(3, 200, &[], b"part1", false, Some(Arc::clone(&ctrl3)));
    let _ = take_frames(&mut conn);

    // Finish stream 5 cleanly before timeout
    conn.send_response(5, 200, &[], b"done5", true, None);
    assert!(conn.mark_stream_done(5));
    let _ = take_frames(&mut conn);

    // Timeout streams 1 (pre-header -> 504) and 3 (mid-stream -> RST_STREAM(CANCEL))
    let out = conn.sweep_timeouts(
        Instant::now() + Duration::from_millis(500),
        5_000,
        5_000,
        200,
    );
    assert_eq!(out.request_timeouts, 2);
    assert_eq!(conn.in_flight_count(), 0);
    assert!(ctrl3.is_closed());

    let frames = take_frames(&mut conn);
    let mut dec = Decoder::new();
    let h504 = frames
        .iter()
        .find(|f| f.stream_id == 1 && f.ftype == FRAME_HEADERS)
        .expect("expected 504 on stream 1");
    assert!(dec
        .decode(&h504.payload)
        .unwrap()
        .contains(&(b":status".to_vec(), b"504".to_vec())));

    assert!(frames.iter().any(|f| {
        f.stream_id == 3
            && f.ftype == FRAME_RST_STREAM
            && u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]])
                == ERR_CANCEL
    }));

    // Late Ruby responses on timed-out streams 1 & 3 are dropped cleanly without panics or extra frames
    let late_ctrl = Arc::new(StreamControl::new());
    conn.send_response(1, 200, &[], b"late1", true, Some(Arc::clone(&late_ctrl)));
    assert!(late_ctrl.is_closed());
    conn.send_data(3, b"late3", true);
    assert!(!conn.has_outbound());
    assert!(!conn.mark_stream_done(1));
    assert!(!conn.mark_stream_done(3));
}
