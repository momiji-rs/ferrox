use ferrox_core::ws::{
    base64_encode, build_handshake_response, compute_accept_key, encode_binary, encode_close,
    encode_ping, encode_pong, encode_text, sha1_digest, WsDecoder, WsError, WsEvent,
    DEFAULT_MAX_MESSAGE_BYTES,
};
use proptest::prelude::*;

fn mask_client_frame(fin: bool, rsv: u8, opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push((if fin { 0x80 } else { 0 }) | (rsv & 0x70) | (opcode & 0x0f));
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

#[test]
fn rfc_6455_handshake_key_and_response() {
    let digest = sha1_digest(b"abc");
    assert_eq!(
        base64_encode(&digest),
        "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=".to_string()
    );

    // Exact RFC 6455 Section 1.3 vector
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let resp = build_handshake_response(
        "dGhlIHNhbXBsZSBub25jZQ==",
        Some("chat"),
        &[
            ("X-Custom".to_string(), "ferrox".to_string()),
            ("rack.upgrade".to_string(), "ignored".to_string()),
        ],
    );
    let text = String::from_utf8(resp).unwrap();
    assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(text.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    assert!(text.contains("sec-websocket-protocol: chat\r\n"));
    assert!(text.contains("X-Custom: ferrox\r\n"));
    assert!(!text.contains("rack.upgrade"));
}

#[test]
fn decodes_small_medium_large_and_byte_by_byte_frames() {
    let mut dec = WsDecoder::new(DEFAULT_MAX_MESSAGE_BYTES);

    let small = mask_client_frame(true, 0, 0x1, b"hello ferrox", [1, 2, 3, 4]);
    let mut events = Vec::new();
    for b in &small {
        events.extend(dec.feed(&[*b]).unwrap());
    }
    assert_eq!(events, vec![WsEvent::Text("hello ferrox".to_string())]);

    let medium_data = vec![0xABu8; 300];
    let medium = mask_client_frame(true, 0, 0x2, &medium_data, [9, 8, 7, 6]);
    assert_eq!(
        dec.feed(&medium).unwrap(),
        vec![WsEvent::Binary(medium_data)]
    );

    let large_data = "z".repeat(70_000);
    let large = mask_client_frame(
        true,
        0,
        0x1,
        large_data.as_bytes(),
        [0x11, 0x22, 0x33, 0x44],
    );
    assert_eq!(dec.feed(&large).unwrap(), vec![WsEvent::Text(large_data)]);
}

#[test]
fn handles_fragmentation_with_interleaved_ping_and_close() {
    let mut dec = WsDecoder::new(DEFAULT_MAX_MESSAGE_BYTES);
    let mut wire = Vec::new();
    wire.extend_from_slice(&mask_client_frame(false, 0, 0x1, b"hel", [1, 2, 3, 4]));
    wire.extend_from_slice(&mask_client_frame(true, 0, 0x9, b"hb", [5, 6, 7, 8]));
    wire.extend_from_slice(&mask_client_frame(true, 0, 0x0, b"lo!", [9, 10, 11, 12]));

    let mut close_payload = 1000u16.to_be_bytes().to_vec();
    close_payload.extend_from_slice(b"bye");
    wire.extend_from_slice(&mask_client_frame(
        true,
        0,
        0x8,
        &close_payload,
        [4, 3, 2, 1],
    ));

    let ev = dec.feed(&wire).unwrap();
    assert_eq!(
        ev,
        vec![
            WsEvent::Ping(b"hb".to_vec()),
            WsEvent::Text("hello!".to_string()),
            WsEvent::Close {
                code: 1000,
                reason: "bye".to_string(),
            }
        ]
    );
}

#[test]
fn enforces_protocol_utf8_and_size_errors() {
    let mut dec = WsDecoder::new(16);

    // Unmasked frame -> 1002
    assert_eq!(
        dec.feed(&[0x81, 0x02, b'h', b'i']),
        Err(WsError {
            code: 1002,
            reason: "client frames must be masked"
        })
    );

    // Non-zero RSV -> 1002
    let mut dec = WsDecoder::new(16);
    assert_eq!(
        dec.feed(&mask_client_frame(true, 0x40, 0x1, b"hi", [1, 2, 3, 4])),
        Err(WsError {
            code: 1002,
            reason: "reserved bits must be zero"
        })
    );

    // Oversized message -> 1009
    let mut dec = WsDecoder::new(16);
    assert_eq!(
        dec.feed(&mask_client_frame(true, 0, 0x2, &[1u8; 17], [1, 2, 3, 4])),
        Err(WsError {
            code: 1009,
            reason: "message exceeds maximum size"
        })
    );

    // Invalid UTF-8 in text frame -> 1007
    let mut dec = WsDecoder::new(64);
    assert_eq!(
        dec.feed(&mask_client_frame(
            true,
            0,
            0x1,
            &[0xff, 0xfe],
            [1, 2, 3, 4]
        )),
        Err(WsError {
            code: 1007,
            reason: "invalid UTF-8 text frame"
        })
    );

    // 1-byte Close payload -> 1002
    let mut dec = WsDecoder::new(64);
    assert_eq!(
        dec.feed(&mask_client_frame(true, 0, 0x8, &[0x03], [1, 2, 3, 4])),
        Err(WsError {
            code: 1002,
            reason: "invalid close payload length"
        })
    );
}

#[test]
fn server_encoders_produce_valid_unmasked_frames() {
    assert_eq!(encode_text("ok"), vec![0x81, 0x02, b'o', b'k']);
    assert_eq!(encode_binary(&[1, 2]), vec![0x82, 0x02, 1, 2]);
    assert_eq!(encode_ping(b"p"), vec![0x89, 0x01, b'p']);
    assert_eq!(encode_pong(b"q"), vec![0x8A, 0x01, b'q']);
    assert_eq!(
        encode_close(1001, "bye"),
        vec![0x88, 0x05, 0x03, 0xE9, b'b', b'y', b'e']
    );
}

proptest! {
    #[test]
    fn prop_arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut dec = WsDecoder::new(4096);
        let _ = dec.feed(&data);
    }

    #[test]
    fn prop_masked_binary_round_trips(
        payload in prop::collection::vec(any::<u8>(), 0..1024),
        mask in any::<[u8; 4]>()
    ) {
        let frame = mask_client_frame(true, 0, 0x2, &payload, mask);
        let mut dec = WsDecoder::new(4096);
        let events = dec.feed(&frame).unwrap();
        prop_assert_eq!(events, vec![WsEvent::Binary(payload)]);
    }
}
