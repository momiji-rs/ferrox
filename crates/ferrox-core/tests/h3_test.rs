use ferrox_core::cors::CorsEngine;
use ferrox_core::dispatch::{unpack_req_id, BodyReadResult, InputStreamError};
use ferrox_core::h3::{
    decode_varint, encode_client_trailers_frame, encode_control_stream_init, encode_data_frame,
    encode_frame, encode_goaway_frame, encode_headers_frame, encode_request_headers_frame,
    encode_varint, h3_request_to_parsed, qpack_decode_headers, qpack_encode_headers, varint_len,
    H3ClientFrame, H3ClientStreamParser, H3Conn, H3Event, FRAME_DATA, FRAME_HEADERS,
    FRAME_SETTINGS, H3_CLOSED_CRITICAL_STREAM, H3_FRAME_UNEXPECTED, H3_MESSAGE_ERROR,
    H3_MISSING_SETTINGS, H3_STREAM_CREATION_ERROR, QPACK_DECOMPRESSION_FAILED, UNI_CONTROL,
    UNI_PUSH, UNI_QPACK_ENCODER,
};

#[test]
fn varint_round_trips_all_widths_and_handles_truncation() {
    let vals = [
        0u64,
        1,
        63,
        64,
        16_383,
        16_384,
        1_073_741_823,
        1_073_741_824,
        (1u64 << 62) - 1,
    ];
    for &v in &vals {
        let mut buf = Vec::new();
        encode_varint(v, &mut buf);
        assert_eq!(buf.len(), varint_len(v));
        let decoded = decode_varint(&buf);
        assert_eq!(decoded, Some((v, buf.len())));
        for cut in 0..buf.len() {
            assert_eq!(decode_varint(&buf[..cut]), None);
        }
    }
}

#[test]
fn qpack_round_trips_and_decodes_huffman_and_rejects_dynamic_tables() {
    let pairs: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"POST"),
        (b":path", b"/v1/items?a=1"),
        (b":scheme", b"https"),
        (b":authority", b"example.com:8443"),
        (b"content-type", b"application/json"),
        (b"x-custom-token", b"alpha-beta-gamma"),
    ];
    let mut encoded = Vec::new();
    qpack_encode_headers(&pairs, &mut encoded);
    let decoded = qpack_decode_headers(&encoded).expect("decode valid qpack");
    assert_eq!(
        decoded,
        vec![
            (":method".into(), "POST".into()),
            (":path".into(), "/v1/items?a=1".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), "example.com:8443".into()),
            ("content-type".into(), "application/json".into()),
            ("x-custom-token".into(), "alpha-beta-gamma".into()),
        ]
    );

    // Manually construct a QPACK block with Huffman-encoded value for `:path` ("www.example.com" -> H=1):
    // In HPACK Huffman, 'o' (0x6f) = code 0x3f (6 bits), so single byte 0x3f + 2 bits padding '11' -> 0x3f.
    // Encode: RIC=0 (0x00), DeltaBase=0 (0x00), Literal Name Ref static index 1 (:path): 0x51,
    // H=1 len=1 (0x81), Huffman byte 0x3f ("o") -> ":path" => "o".
    let huff_block = [0x00, 0x00, 0x51, 0x81, 0x3f];
    let huff_decoded = qpack_decode_headers(&huff_block).expect("decode huffman qpack");
    assert_eq!(huff_decoded, vec![(":path".into(), "o".into())]);

    // Non-zero Required Insert Count (RIC = 1) must fail with QPACK_DECOMPRESSION_FAILED
    let dynamic_block = [0x01, 0x00, 0xd1];
    assert_eq!(
        qpack_decode_headers(&dynamic_block),
        Err(QPACK_DECOMPRESSION_FAILED)
    );
}

#[test]
fn h3_control_and_uni_stream_validation_and_grease() {
    let mut conn = H3Conn::new(0, false);

    // Valid control stream with SETTINGS + unknown/GREASE frame
    let mut ctrl = encode_control_stream_init();
    encode_frame(0x21, b"grease", &mut ctrl);
    assert_eq!(conn.feed_uni_stream(2, &ctrl, false), Ok(()));

    // Duplicate control stream -> H3_STREAM_CREATION_ERROR
    let mut dup = Vec::new();
    encode_varint(UNI_CONTROL, &mut dup);
    assert_eq!(
        conn.feed_uni_stream(6, &dup, false),
        Err(H3_STREAM_CREATION_ERROR)
    );

    // Push uni stream from client -> H3_STREAM_CREATION_ERROR
    let mut push = Vec::new();
    encode_varint(UNI_PUSH, &mut push);
    assert_eq!(
        conn.feed_uni_stream(10, &push, false),
        Err(H3_STREAM_CREATION_ERROR)
    );

    // Closing critical control stream -> H3_CLOSED_CRITICAL_STREAM
    assert_eq!(
        conn.feed_uni_stream(2, &[], true),
        Err(H3_CLOSED_CRITICAL_STREAM)
    );

    // Non-SETTINGS first frame on fresh conn -> H3_MISSING_SETTINGS
    let mut conn2 = H3Conn::new(0, false);
    let mut bad_ctrl = Vec::new();
    encode_varint(UNI_CONTROL, &mut bad_ctrl);
    bad_ctrl.extend_from_slice(&encode_goaway_frame(0));
    assert_eq!(
        conn2.feed_uni_stream(2, &bad_ctrl, false),
        Err(H3_MISSING_SETTINGS)
    );

    // Duplicate SETTINGS on control stream -> H3_FRAME_UNEXPECTED
    let mut conn3 = H3Conn::new(0, false);
    assert_eq!(
        conn3.feed_uni_stream(6, &encode_control_stream_init(), false),
        Ok(())
    );
    let mut dup_settings = Vec::new();
    encode_frame(FRAME_SETTINGS, &[], &mut dup_settings);
    assert_eq!(
        conn3.feed_uni_stream(6, &dup_settings, false),
        Err(H3_FRAME_UNEXPECTED)
    );

    // QPACK encoder stream accepted & unknown uni stream skipped
    let mut qpack_enc = Vec::new();
    encode_varint(UNI_QPACK_ENCODER, &mut qpack_enc);
    assert_eq!(conn3.feed_uni_stream(14, &qpack_enc, false), Ok(()));
    let mut unknown_uni = Vec::new();
    encode_varint(0x41, &mut unknown_uni);
    encode_frame(0x21, b"ignored", &mut unknown_uni);
    assert_eq!(conn3.feed_uni_stream(18, &unknown_uni, true), Ok(()));
}

#[test]
fn h3_bidi_buffered_request_trailers_and_response_parser() {
    let mut conn = H3Conn::new(1024, false);
    let mut req_wire = Vec::new();
    encode_request_headers_frame(
        "POST",
        "/upload?x=1",
        "https",
        "h3.example.test",
        &[
            ("cookie".into(), "a=1".into()),
            ("cookie".into(), "b=2".into()),
            ("origin".into(), "https://app.example".into()),
        ],
        &mut req_wire,
    );
    encode_data_frame(b"hello-", &mut req_wire);
    encode_data_frame(b"world", &mut req_wire);
    encode_client_trailers_frame(
        &[
            ("x-sig".into(), "sig-123".into()),
            ("host".into(), "forbidden.example".into()),
        ],
        &mut req_wire,
    );

    let mut events = Vec::new();
    // Feed byte-by-byte to stress incremental varint + frame parsing
    for (idx, b) in req_wire.iter().enumerate() {
        let is_fin = idx + 1 == req_wire.len();
        conn.feed_bidi_stream(0, &[*b], is_fin, &mut events)
            .expect("feed byte");
    }
    assert_eq!(events.len(), 1);
    let H3Event::Request(req) = events.pop().unwrap() else {
        panic!("expected Request");
    };
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/upload?x=1");
    assert_eq!(req.body, b"hello-world");
    assert_eq!(req.trailers, vec![("x-sig".into(), "sig-123".into())]);
    assert!(req.headers.contains(&("cookie".into(), "a=1; b=2".into())));
    assert!(req
        .headers
        .contains(&("host".into(), "h3.example.test".into())));

    let cors = CorsEngine::from_configs(Vec::new()).unwrap();
    let parsed = h3_request_to_parsed(req, 0x0001_0002_0000_0003, 1, &cors, Vec::new());
    assert!(parsed.is_h3);
    assert!(parsed.is_tls);
    assert_eq!(parsed.h2_stream_id, 1);
    assert_eq!(unpack_req_id(parsed.req_id), (1, 2, 3));

    // Verify response encoding + client stream parser (103 Early Hints + 200 + DATA + trailers)
    let mut resp_wire = Vec::new();
    encode_headers_frame(
        Some(103),
        &[("link".into(), "</style.css>; rel=preload".into())],
        &mut resp_wire,
    );
    encode_headers_frame(
        Some(200),
        &[
            ("content-type".into(), "text/plain".into()),
            ("connection".into(), "keep-alive".into()),
        ],
        &mut resp_wire,
    );
    encode_data_frame(b"resp-body", &mut resp_wire);
    encode_headers_frame(
        None,
        &[
            ("x-digest".into(), "sha256=abc".into()),
            ("transfer-encoding".into(), "chunked".into()),
        ],
        &mut resp_wire,
    );

    let mut parser = H3ClientStreamParser::new();
    let mut frames = Vec::new();
    parser
        .feed(&resp_wire, true, &mut frames)
        .expect("parse resp");
    assert_eq!(
        frames,
        vec![
            H3ClientFrame::EarlyHints(vec![("link".into(), "</style.css>; rel=preload".into())]),
            H3ClientFrame::Headers {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
            },
            H3ClientFrame::Data(b"resp-body".to_vec()),
            H3ClientFrame::Trailers(vec![("x-digest".into(), "sha256=abc".into())]),
        ]
    );
}

#[test]
fn h3_rejects_reserved_h2_frames_oversized_body_and_invalid_frames() {
    let mut conn = H3Conn::new(8, false);
    let mut events = Vec::new();

    // DATA before HEADERS -> H3_FRAME_UNEXPECTED
    let mut data_first = Vec::new();
    encode_data_frame(b"bad", &mut data_first);
    assert_eq!(
        conn.feed_bidi_stream(0, &data_first, false, &mut events),
        Err(H3_FRAME_UNEXPECTED)
    );

    // Reserved H2 PRIORITY (0x02) -> H3_FRAME_UNEXPECTED
    let mut h2_reserved = Vec::new();
    encode_frame(0x02, b"\x00\x00\x00\x00\x00", &mut h2_reserved);
    assert_eq!(
        conn.feed_bidi_stream(4, &h2_reserved, false, &mut events),
        Err(H3_FRAME_UNEXPECTED)
    );

    // Oversized body -> H3Event::Reject { status: 413 }
    let mut big = Vec::new();
    encode_request_headers_frame("POST", "/up", "https", "example.com", &[], &mut big);
    encode_data_frame(b"0123456789", &mut big);
    conn.feed_bidi_stream(8, &big, true, &mut events)
        .expect("413 reject");
    assert!(matches!(
        events.as_slice(),
        [H3Event::Reject {
            stream_id: 8,
            status: 413
        }]
    ));

    // Missing :method -> H3_MESSAGE_ERROR
    let mut bad_hdrs = Vec::new();
    let mut qpack = Vec::new();
    qpack_encode_headers(&[(b":path", b"/")], &mut qpack);
    encode_frame(FRAME_HEADERS, &qpack, &mut bad_hdrs);
    assert_eq!(
        conn.feed_bidi_stream(12, &bad_hdrs, true, &mut events),
        Err(H3_MESSAGE_ERROR)
    );
}

#[test]
fn h3_stream_input_dispatches_early_and_delivers_chunks_and_trailers() {
    let mut conn = H3Conn::new(16, true);
    let mut events = Vec::new();

    let mut hdr_wire = Vec::new();
    encode_request_headers_frame("POST", "/duplex", "https", "localhost", &[], &mut hdr_wire);
    conn.feed_bidi_stream(0, &hdr_wire, false, &mut events)
        .expect("early header dispatch");
    assert_eq!(events.len(), 1);
    let H3Event::Request(req) = events.pop().unwrap() else {
        panic!("expected Request");
    };
    let bs = req.body_stream.expect("BodyStream present");

    // Push first chunk without FIN
    let mut chunk1 = Vec::new();
    encode_data_frame(b"ping-1", &mut chunk1);
    conn.feed_bidi_stream(0, &chunk1, false, &mut events)
        .expect("chunk1");
    let mut dst = Vec::new();
    assert_eq!(
        bs.read_nonblock(64, &mut dst),
        (BodyReadResult::Data(6), false)
    );
    assert_eq!(&dst, b"ping-1");
    assert_eq!(
        bs.read_nonblock(64, &mut dst),
        (BodyReadResult::WouldBlock, false)
    );

    // Push chunk 2 + trailers + FIN
    let mut tail = Vec::new();
    encode_frame(FRAME_DATA, b"pong-2", &mut tail);
    encode_client_trailers_frame(&[("x-done".into(), "ok".into())], &mut tail);
    conn.feed_bidi_stream(0, &tail, true, &mut events)
        .expect("tail+fin");
    dst.clear();
    assert_eq!(
        bs.read_nonblock(64, &mut dst),
        (BodyReadResult::Data(6), false)
    );
    assert_eq!(&dst, b"pong-2");
    assert_eq!(bs.read_nonblock(64, &mut dst), (BodyReadResult::Eof, false));
    assert_eq!(
        bs.trailers_snapshot(),
        Some(vec![("x-done".into(), "ok".into())])
    );

    // Stream exceeding max_body_size mid-stream fails BodyStream with TooLarge
    let mut hdr2 = Vec::new();
    encode_request_headers_frame("POST", "/big", "https", "localhost", &[], &mut hdr2);
    conn.feed_bidi_stream(4, &hdr2, false, &mut events)
        .expect("stream 4");
    let H3Event::Request(req2) = events.pop().unwrap() else {
        panic!("expected Request 2");
    };
    let bs2 = req2.body_stream.expect("BodyStream 2");
    let mut over = Vec::new();
    encode_data_frame(b"012345678901234567", &mut over);
    conn.feed_bidi_stream(4, &over, false, &mut events)
        .expect("too large handled via stream error");
    assert_eq!(
        bs2.read_nonblock(64, &mut dst),
        (BodyReadResult::Error(InputStreamError::TooLarge), false)
    );
}
