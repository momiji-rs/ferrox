use ferrox_core::cors::CorsEngine;
use ferrox_core::h2::{
    h2_request_to_parsed, H2Conn, H2Event, CLIENT_PREFACE, ERR_PROTOCOL_ERROR, FLAG_END_HEADERS,
    FLAG_END_STREAM, FRAME_CONTINUATION, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS,
    FRAME_WINDOW_UPDATE,
};
use ferrox_core::http::{
    is_forbidden_trailer_name, is_valid_token, write_final_chunk_with_trailers, ChunkedDecoder,
    ChunkedFeedResult, MAX_HEADERS, MAX_HEADER_BYTES,
};
use fluke_hpack::{Decoder, Encoder};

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
fn token_validation_and_forbidden_trailer_names() {
    assert!(is_valid_token(b"x-checksum"));
    assert!(is_valid_token(b"Server-Timing"));
    assert!(is_valid_token(b"grpc-status_1"));
    assert!(!is_valid_token(b""));
    assert!(!is_valid_token(b"bad name"));
    assert!(!is_valid_token(b"bad:name"));
    assert!(!is_valid_token(b":status"));

    for valid in ["x-checksum", "server-timing", "grpc-status", "x-trace-id"] {
        assert!(!is_forbidden_trailer_name(valid));
    }
    for forbidden in [
        "",
        ":status",
        "transfer-encoding",
        "content-length",
        "host",
        "te",
        "trailer",
        "connection",
        "authorization",
        "cookie",
        "set-cookie",
        "cache-control",
        "content-type",
        "vary",
    ] {
        assert!(is_forbidden_trailer_name(forbidden));
    }
}

#[test]
fn chunked_decoder_collects_and_filters_request_trailers() {
    let wire = b"5\r\nhello\r\n0\r\nX-Checksum:   sha256=abc  \r\nHost: evil.example\r\nCookie: a=1\r\nX-Trace: t1\r\nX-Trace: t2\r\n\r\nrest";
    let mut dec = ChunkedDecoder::new(1024);
    let mut body = Vec::new();
    let mut consumed_total = 0;

    for (idx, byte) in wire.iter().enumerate() {
        match dec.feed(std::slice::from_ref(byte), |d| {
            body.extend_from_slice(d);
            Ok(())
        }) {
            ChunkedFeedResult::NeedMore { .. } => {}
            ChunkedFeedResult::Complete { consumed } => {
                assert_eq!(consumed, 1);
                consumed_total = idx + 1;
                break;
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    assert_eq!(&body, b"hello");
    assert_eq!(&wire[consumed_total..], b"rest");
    assert_eq!(
        dec.take_trailers(),
        vec![
            ("x-checksum".to_string(), "sha256=abc".to_string()),
            ("x-trace".to_string(), "t1".to_string()),
            ("x-trace".to_string(), "t2".to_string()),
        ]
    );
    assert!(dec.take_trailers().is_empty());
}

#[test]
fn chunked_decoder_rejects_malformed_or_excessive_trailers() {
    // Missing colon
    let mut dec = ChunkedDecoder::new(1024);
    assert_eq!(
        dec.feed(b"0\r\nX-NoColon\r\n\r\n", |_| Ok(())),
        ChunkedFeedResult::Invalid
    );

    // Space before colon (RFC 9112 §5.1)
    let mut dec = ChunkedDecoder::new(1024);
    assert_eq!(
        dec.feed(b"0\r\nX-Bad : val\r\n\r\n", |_| Ok(())),
        ChunkedFeedResult::Invalid
    );

    // Invalid token char
    let mut dec = ChunkedDecoder::new(1024);
    assert_eq!(
        dec.feed(b"0\r\nX(Bad): val\r\n\r\n", |_| Ok(())),
        ChunkedFeedResult::Invalid
    );

    // Too many trailer fields (> MAX_HEADERS)
    let mut too_many = b"0\r\n".to_vec();
    for i in 0..=MAX_HEADERS {
        too_many.extend_from_slice(format!("X-T-{i}: v\r\n").as_bytes());
    }
    too_many.extend_from_slice(b"\r\n");
    let mut dec = ChunkedDecoder::new(1024);
    assert_eq!(dec.feed(&too_many, |_| Ok(())), ChunkedFeedResult::Invalid);

    // Total trailer bytes > MAX_HEADER_BYTES
    let mut too_big = b"0\r\n".to_vec();
    for i in 0..10 {
        too_big.extend_from_slice(
            format!("X-Big-{i}: {}\r\n", "a".repeat(MAX_HEADER_BYTES / 8)).as_bytes(),
        );
    }
    too_big.extend_from_slice(b"\r\n");
    let mut dec = ChunkedDecoder::new(1024);
    assert_eq!(dec.feed(&too_big, |_| Ok(())), ChunkedFeedResult::Invalid);
}

#[test]
fn write_final_chunk_with_trailers_filters_and_formats() {
    let trailers = vec![
        ("X-Checksum".to_string(), "  sha256=deadbeef \t".to_string()),
        ("Host".to_string(), "evil".to_string()),
        ("Content-Length".to_string(), "999".to_string()),
        ("X-Bad\r\nInjected".to_string(), "1".to_string()),
        ("X-Val-Inject".to_string(), "a\r\nb".to_string()),
        ("Server-Timing".to_string(), "db;dur=12.4".to_string()),
    ];
    let mut out = Vec::new();
    write_final_chunk_with_trailers(&trailers, &mut out);
    assert_eq!(
        std::str::from_utf8(&out).unwrap(),
        "0\r\nx-checksum: sha256=deadbeef\r\nserver-timing: db;dur=12.4\r\n\r\n"
    );

    let mut empty_out = Vec::new();
    write_final_chunk_with_trailers(&[], &mut empty_out);
    assert_eq!(empty_out, b"0\r\n\r\n");
}

#[test]
fn h2_incoming_request_trailers_after_data_and_continuation() {
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();

    // Stream 1: HEADERS (no END_STREAM) -> DATA (no END_STREAM) -> trailing HEADERS (END_STREAM)
    let h1 = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            (":authority", "example.com"),
            ("trailer", "x-checksum, x-trace"),
        ],
    );
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &h1);
    push_frame(&mut buf, FRAME_DATA, 0, 1, b"payload-123");
    let t1 = encode_hpack(
        &mut encoder,
        &[
            ("x-checksum", "sha256=ok"),
            ("host", "forbidden.example"),
            ("x-trace", "trace-99"),
        ],
    );
    // Split trailing HEADERS into HEADERS + CONTINUATION
    let split = t1.len() / 2;
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_STREAM, 1, &t1[..split]);
    push_frame(
        &mut buf,
        FRAME_CONTINUATION,
        FLAG_END_HEADERS,
        1,
        &t1[split..],
    );

    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    let H2Event::Request(req) = events.remove(0) else {
        panic!("expected H2Event::Request");
    };
    assert_eq!(req.stream_id, 1);
    assert_eq!(req.body, b"payload-123");
    assert_eq!(
        req.trailers,
        vec![
            ("x-checksum".to_string(), "sha256=ok".to_string()),
            ("x-trace".to_string(), "trace-99".to_string()),
        ]
    );

    let parsed = h2_request_to_parsed(req, 77, &CorsEngine::default(), Vec::new());
    assert_eq!(
        parsed.trailers,
        vec![
            ("x-checksum".to_string(), "sha256=ok".to_string()),
            ("x-trace".to_string(), "trace-99".to_string()),
        ]
    );

    // Stream 3: HEADERS (no END_STREAM) -> immediate trailing HEADERS (empty body)
    let h3 = encode_hpack(
        &mut encoder,
        &[
            (":method", "POST"),
            (":path", "/empty"),
            (":scheme", "http"),
        ],
    );
    let t3 = encode_hpack(&mut encoder, &[("x-empty-trailer", "yes")]);
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 3, &h3);
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        3,
        &t3,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    assert_eq!(events.len(), 1);
    let H2Event::Request(req3) = events.remove(0) else {
        panic!("expected H2Event::Request");
    };
    assert!(req3.body.is_empty());
    assert_eq!(
        req3.trailers,
        vec![("x-empty-trailer".to_string(), "yes".to_string())]
    );
}

#[test]
fn h2_incoming_invalid_trailers_trigger_protocol_error() {
    // 1. Trailing HEADERS missing FLAG_END_STREAM
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let h1 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/"), (":scheme", "http")],
    );
    let t1 = encode_hpack(&mut encoder, &[("x-k", "v")]);
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &h1);
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &t1);
    assert_eq!(conn.feed(&mut buf, &mut events), Err(ERR_PROTOCOL_ERROR));

    // 2. Pseudo-header inside trailers
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let h1 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/"), (":scheme", "http")],
    );
    let t1 = encode_hpack(&mut encoder, &[(":status", "200")]);
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &h1);
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &t1,
    );
    assert_eq!(conn.feed(&mut buf, &mut events), Err(ERR_PROTOCOL_ERROR));

    // 3. Uppercase header name in trailers
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let h1 = encode_hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/"), (":scheme", "http")],
    );
    let t1 = encode_hpack(&mut encoder, &[("X-Upper", "1")]);
    push_frame(&mut buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &h1);
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &t1,
    );
    assert_eq!(conn.feed(&mut buf, &mut events), Err(ERR_PROTOCOL_ERROR));
}

#[test]
fn h2_outgoing_response_trailers_buffered_empty_and_flow_controlled() {
    // 1. Buffered response with body + trailers
    let mut conn = establish_conn();
    let mut encoder = Encoder::new();
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let req1 = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/buf"), (":scheme", "https")],
    );
    let req3 = encode_hpack(
        &mut encoder,
        &[
            (":method", "GET"),
            (":path", "/empty"),
            (":scheme", "https"),
        ],
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &req1,
    );
    push_frame(
        &mut buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        3,
        &req3,
    );
    conn.feed(&mut buf, &mut events).unwrap();
    let _ = take_frames(&mut conn);

    conn.send_response_with_trailers(
        1,
        200,
        &[("content-type".to_string(), "text/plain".to_string())],
        b"hello h2",
        true,
        None,
        Some(vec![
            ("X-Digest".to_string(), "sha256=xyz".to_string()),
            ("Host".to_string(), "ignored".to_string()),
        ]),
    );
    let frames = take_frames(&mut conn);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].ftype, FRAME_HEADERS);
    assert_eq!(frames[0].flags & FLAG_END_STREAM, 0);
    assert_eq!(frames[1].ftype, FRAME_DATA);
    assert_eq!(frames[1].payload, b"hello h2");
    assert_eq!(frames[1].flags & FLAG_END_STREAM, 0);
    assert_eq!(frames[2].ftype, FRAME_HEADERS);
    assert_ne!(frames[2].flags & FLAG_END_STREAM, 0);
    assert_ne!(frames[2].flags & FLAG_END_HEADERS, 0);

    let mut client_dec = Decoder::new();
    let _h1 = client_dec.decode(&frames[0].payload).unwrap();
    let t1 = client_dec.decode(&frames[2].payload).unwrap();
    assert_eq!(t1, vec![(b"x-digest".to_vec(), b"sha256=xyz".to_vec())]);

    // 2. Empty body response with trailers -> initial HEADERS (no END_STREAM) + trailing HEADERS (END_STREAM)
    conn.send_response_with_trailers(
        3,
        200,
        &[],
        b"",
        true,
        None,
        Some(vec![("grpc-status".to_string(), "0".to_string())]),
    );
    let frames3 = take_frames(&mut conn);
    assert_eq!(frames3.len(), 2);
    assert_eq!(frames3[0].ftype, FRAME_HEADERS);
    assert_eq!(frames3[0].flags & FLAG_END_STREAM, 0);
    assert_eq!(frames3[1].ftype, FRAME_HEADERS);
    assert_ne!(frames3[1].flags & FLAG_END_STREAM, 0);
    let _h3 = client_dec.decode(&frames3[0].payload).unwrap();
    let t3 = client_dec.decode(&frames3[1].payload).unwrap();
    assert_eq!(t3, vec![(b"grpc-status".to_vec(), b"0".to_vec())]);

    // 3. Flow-controlled streaming: tiny initial window (5 bytes) holds trailing HEADERS until WINDOW_UPDATE
    let mut fc_conn = establish_conn();
    let mut fc_events = Vec::new();
    let mut fc_buf = Vec::new();
    let settings_payload = [0, 4, 0, 0, 0, 5]; // SETTINGS_INITIAL_WINDOW_SIZE = 5
    push_frame(&mut fc_buf, FRAME_SETTINGS, 0, 0, &settings_payload);
    let req5 = encode_hpack(
        &mut encoder,
        &[(":method", "GET"), (":path", "/fc"), (":scheme", "https")],
    );
    push_frame(
        &mut fc_buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        1,
        &req5,
    );
    fc_conn.feed(&mut fc_buf, &mut fc_events).unwrap();
    let _ = take_frames(&mut fc_conn);

    fc_conn.send_response(1, 200, &[], b"1234", false, None);
    fc_conn.send_data(1, b"5678", false);
    fc_conn.send_trailers(
        1,
        vec![("server-timing".to_string(), "app;dur=5".to_string())],
    );

    let first_batch = take_frames(&mut fc_conn);
    // Should emit initial HEADERS + 5 bytes of DATA (window exhausted), NOT trailing HEADERS yet
    assert!(first_batch.iter().all(|f| f.flags & FLAG_END_STREAM == 0));
    let first_data: Vec<u8> = first_batch
        .iter()
        .filter(|f| f.ftype == FRAME_DATA)
        .flat_map(|f| f.payload.iter().copied())
        .collect();
    assert_eq!(first_data, b"12345");

    // Grant 10 more bytes on stream 1
    push_frame(&mut fc_buf, FRAME_WINDOW_UPDATE, 0, 1, &10u32.to_be_bytes());
    fc_conn.feed(&mut fc_buf, &mut fc_events).unwrap();
    let second_batch = take_frames(&mut fc_conn);
    assert_eq!(second_batch.len(), 2);
    assert_eq!(second_batch[0].ftype, FRAME_DATA);
    assert_eq!(second_batch[0].payload, b"678");
    assert_eq!(second_batch[0].flags & FLAG_END_STREAM, 0);
    assert_eq!(second_batch[1].ftype, FRAME_HEADERS);
    assert_ne!(second_batch[1].flags & FLAG_END_STREAM, 0);
}
