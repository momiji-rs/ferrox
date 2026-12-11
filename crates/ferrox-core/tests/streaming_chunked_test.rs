use ferrox_core::dispatch::ReadyResponse;
use ferrox_core::http::{
    decode_chunked, write_chunk_frame, ChunkedStatus, FINAL_CHUNK, MAX_REQUEST_BYTES,
};
use proptest::prelude::*;

#[test]
fn write_chunk_frame_empty_leaves_output_unchanged() {
    let mut out = Vec::new();
    write_chunk_frame(b"", &mut out);
    assert!(out.is_empty());

    let mut prefixed = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    let expected = prefixed.clone();
    write_chunk_frame(b"", &mut prefixed);
    assert_eq!(prefixed, expected);
}

#[test]
fn write_chunk_frame_small_and_multibyte_hex_sizes() {
    let mut one = Vec::new();
    write_chunk_frame(b"x", &mut one);
    assert_eq!(one, b"1\r\nx\r\n");

    let mut hello = Vec::new();
    write_chunk_frame(b"hello", &mut hello);
    assert_eq!(hello, b"5\r\nhello\r\n");

    let mut fifteen = Vec::new();
    let payload_15 = [b'a'; 15];
    write_chunk_frame(&payload_15, &mut fifteen);
    assert_eq!(&fifteen[..3], b"f\r\n");
    assert_eq!(&fifteen[3..18], &payload_15);
    assert_eq!(&fifteen[18..], b"\r\n");

    let mut sixteen = Vec::new();
    let payload_16 = [b'b'; 16];
    write_chunk_frame(&payload_16, &mut sixteen);
    assert_eq!(&sixteen[..4], b"10\r\n");
    assert_eq!(&sixteen[4..20], &payload_16);
    assert_eq!(&sixteen[20..], b"\r\n");

    let mut twenty_six = Vec::new();
    let payload_1a = vec![b'c'; 0x1a];
    write_chunk_frame(&payload_1a, &mut twenty_six);
    assert_eq!(&twenty_six[..4], b"1a\r\n");
    assert_eq!(&twenty_six[4..4 + 0x1a], payload_1a.as_slice());
    assert_eq!(&twenty_six[4 + 0x1a..], b"\r\n");

    let mut four_kib = Vec::new();
    let payload_1000 = vec![0x5a; 0x1000];
    write_chunk_frame(&payload_1000, &mut four_kib);
    assert_eq!(&four_kib[..6], b"1000\r\n");
    assert_eq!(&four_kib[6..6 + 0x1000], payload_1000.as_slice());
    assert_eq!(&four_kib[6 + 0x1000..], b"\r\n");
}

#[test]
fn write_chunk_frame_preserves_binary_data_and_crlf() {
    let binary = b"\x00\xff\r\n0\r\n\r\n\xfe\x01\r\n";
    let mut out = Vec::new();
    write_chunk_frame(binary, &mut out);

    let expected_prefix = format!("{:x}\r\n", binary.len());
    assert_eq!(&out[..expected_prefix.len()], expected_prefix.as_bytes());
    assert_eq!(
        &out[expected_prefix.len()..expected_prefix.len() + binary.len()],
        binary
    );
    assert_eq!(&out[expected_prefix.len() + binary.len()..], b"\r\n");

    let all_bytes: Vec<u8> = (u8::MIN..=u8::MAX).collect();
    let mut all_out = Vec::new();
    write_chunk_frame(&all_bytes, &mut all_out);
    assert_eq!(&all_out[..5], b"100\r\n");
    assert_eq!(&all_out[5..5 + 256], all_bytes.as_slice());
    assert_eq!(&all_out[5 + 256..], b"\r\n");
}

#[test]
fn final_chunk_constant_is_valid_terminator() {
    assert_eq!(FINAL_CHUNK, b"0\r\n\r\n");
    assert_eq!(
        decode_chunked(FINAL_CHUNK, MAX_REQUEST_BYTES),
        ChunkedStatus::Complete {
            consumed: FINAL_CHUNK.len(),
            body: Vec::new(),
        }
    );
}

#[test]
fn chunk_sequence_and_final_chunk_round_trip_through_decode_chunked() {
    let large = vec![0xab; 0x1000];
    let chunks: [&[u8]; 6] = [
        b"",
        b"hello",
        b"\x00\xff\r\n0\r\n\r\n",
        &[b'z'; 0x1a],
        b"",
        &large,
    ];

    let mut encoded = Vec::new();
    let mut expected = Vec::new();
    for chunk in chunks {
        write_chunk_frame(chunk, &mut encoded);
        expected.extend_from_slice(chunk);
    }
    encoded.extend_from_slice(FINAL_CHUNK);

    match decode_chunked(&encoded, expected.len()) {
        ChunkedStatus::Complete { consumed, body } => {
            assert_eq!(consumed, encoded.len());
            assert_eq!(body, expected);
        }
        other => panic!("expected Complete, got {other:?}"),
    }

    // Trailing data after FINAL_CHUNK does not alter consumed length or body.
    let mut with_trailing = encoded.clone();
    with_trailing.extend_from_slice(b"GET /next HTTP/1.1\r\n\r\n");
    match decode_chunked(&with_trailing, expected.len()) {
        ChunkedStatus::Complete { consumed, body } => {
            assert_eq!(consumed, encoded.len());
            assert_eq!(body, expected);
        }
        other => panic!("expected Complete with trailing bytes, got {other:?}"),
    }
}

#[test]
fn ready_response_single_sets_expected_fields() {
    let cases = [
        (0usize, 0u16, false, Vec::new()),
        (42usize, 7u16, true, b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
        (usize::MAX, u16::MAX, false, vec![0x00, 0xff, b'\r', b'\n']),
    ];

    for (conn_id, gen, keep_alive, buf) in cases {
        let resp = ReadyResponse::single(conn_id, gen, keep_alive, buf.clone());
        assert_eq!(resp.conn_id, conn_id);
        assert_eq!(resp.gen, gen);
        assert_eq!(resp.keep_alive, keep_alive);
        assert!(resp.is_final);
        assert!(!resp.abort);
        assert!(resp.stream_closed.is_none());
        assert_eq!(resp.buf, buf);
    }
}

proptest! {
    #[test]
    fn proptest_write_chunk_frame_round_trips_through_decode_chunked(
        chunks in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..512),
            0..32
        )
    ) {
        let mut encoded = Vec::new();
        let mut expected = Vec::new();

        for chunk in &chunks {
            let before_len = encoded.len();
            write_chunk_frame(chunk, &mut encoded);
            if chunk.is_empty() {
                prop_assert_eq!(encoded.len(), before_len);
            } else {
                prop_assert!(encoded.len() > before_len);
            }
            expected.extend_from_slice(chunk);
        }
        encoded.extend_from_slice(FINAL_CHUNK);

        match decode_chunked(&encoded, expected.len().max(1)) {
            ChunkedStatus::Complete { consumed, body } => {
                prop_assert_eq!(consumed, encoded.len());
                prop_assert_eq!(body, expected);
            }
            other => prop_assert!(false, "expected Complete, got {other:?}"),
        }
    }
}
