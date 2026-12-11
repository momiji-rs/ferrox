use ferrox_core::body::{BodyBuffer, FinishedBody, BODY_SPILL_THRESHOLD};
use ferrox_core::dispatch::{HeaderKeyKind, MethodKind, ParsedHeaders, Span};
use ferrox_core::http::{
    classify_header, decode_chunked, find_header_end, header_expects_continue, parse_http_frame,
    parse_http_head, write_error_response, write_merged_vary, write_status_line, BodyFraming,
    ChunkedDecoder, ChunkedFeedResult, ChunkedStatus, FrameParseResult, HeadParseResult,
    ParseError, MAX_HEADERS, MAX_HEADER_BYTES, MAX_REQUEST_BYTES,
};
use proptest::prelude::*;
use std::io::Read;

fn unwrap_complete(res: FrameParseResult) -> ferrox_core::http::ParsedFrame {
    match res {
        FrameParseResult::Complete(f) => f,
        FrameParseResult::Partial => panic!("expected Complete, got Partial"),
        FrameParseResult::Error(e) => panic!("expected Complete, got Error({e:?})"),
    }
}

fn unwrap_error(res: FrameParseResult) -> ParseError {
    match res {
        FrameParseResult::Error(e) => e,
        FrameParseResult::Partial => panic!("expected Error, got Partial"),
        FrameParseResult::Complete(_) => panic!("expected Error, got Complete"),
    }
}

#[test]
fn parses_standard_and_custom_methods_and_paths() {
    type MethodCheck = fn(&[u8], MethodKind);
    let cases: &[(&str, MethodCheck)] = &[
        ("GET", |_, m| assert_eq!(m, MethodKind::Get)),
        ("POST", |_, m| assert_eq!(m, MethodKind::Post)),
        ("PUT", |_, m| assert_eq!(m, MethodKind::Put)),
        ("PATCH", |_, m| assert_eq!(m, MethodKind::Patch)),
        ("DELETE", |_, m| assert_eq!(m, MethodKind::Delete)),
        ("OPTIONS", |_, m| assert_eq!(m, MethodKind::Options)),
        ("HEAD", |_, m| assert_eq!(m, MethodKind::Head)),
        ("QUERY", |_, m| assert_eq!(m, MethodKind::Query)),
        ("PURGE", |raw, m| match m {
            MethodKind::Other(span) => assert_eq!(span.slice(raw), b"PURGE"),
            other => panic!("expected MethodKind::Other, got {other:?}"),
        }),
    ];

    for &(method_str, check) in cases {
        let raw = format!(
            "{method_str} /api/v1/items?page=2&sort=asc HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
        let bytes = raw.as_bytes();
        let frame = unwrap_complete(parse_http_frame(bytes, MAX_REQUEST_BYTES));
        check(bytes, frame.method);
        assert_eq!(frame.total_req_len, bytes.len());
        assert_eq!(frame.path_info.slice(bytes), b"/api/v1/items");
        assert_eq!(frame.query_string.slice(bytes), b"page=2&sort=asc");
        assert_eq!(frame.is_head, method_str == "HEAD");
        assert!(!frame.is_preflight);
    }

    // Path without query string
    let no_q = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(no_q, MAX_REQUEST_BYTES));
    assert_eq!(frame.path_info.slice(no_q), b"/healthz");
    assert_eq!(frame.query_string, Span::empty());

    // Path with trailing '?' and empty query string
    let empty_q = b"GET /search? HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(empty_q, MAX_REQUEST_BYTES));
    assert_eq!(frame.path_info.slice(empty_q), b"/search");
    assert_eq!(frame.query_string, Span::empty());
}

#[test]
fn preflight_detection_flags_and_spans() {
    // Valid CORS preflight with ACRM, ACRH, and PNA
    let raw = b"OPTIONS /users HTTP/1.1\r\n\
Host: api.example.com\r\n\
Origin: https://app.example.com\r\n\
Access-Control-Request-Method: PATCH\r\n\
Access-Control-Request-Headers: authorization, x-custom\r\n\
Access-Control-Request-Private-Network: true\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(raw, MAX_REQUEST_BYTES));
    assert!(frame.is_preflight);
    assert!(!frame.is_head);
    assert!(frame.req_pna);
    assert_eq!(
        frame.origin_span.unwrap().slice(raw),
        b"https://app.example.com"
    );
    assert_eq!(
        frame.preflight_origin.unwrap().slice(raw),
        b"https://app.example.com"
    );
    assert_eq!(frame.preflight_acrm.unwrap().slice(raw), b"PATCH");
    assert_eq!(
        frame.preflight_acrh.unwrap().slice(raw),
        b"authorization, x-custom"
    );

    // OPTIONS without Origin -> not preflight
    let no_origin = b"OPTIONS /users HTTP/1.1\r\nHost: api.example.com\r\nAccess-Control-Request-Method: GET\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(no_origin, MAX_REQUEST_BYTES));
    assert!(!frame.is_preflight);

    // OPTIONS with Origin but empty ACRM -> not preflight
    let empty_acrm = b"OPTIONS /users HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://a.test\r\nAccess-Control-Request-Method:\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(empty_acrm, MAX_REQUEST_BYTES));
    assert!(!frame.is_preflight);

    // Non-OPTIONS with Origin + ACRM -> not preflight
    let post_req = b"POST /users HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://a.test\r\nAccess-Control-Request-Method: POST\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(post_req, MAX_REQUEST_BYTES));
    assert!(!frame.is_preflight);
}

#[test]
fn http_version_and_connection_keep_alive_semantics() {
    // HTTP/1.0 default: keep_alive = false
    let req_10 = b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
    let f = unwrap_complete(parse_http_frame(req_10, MAX_REQUEST_BYTES));
    assert!(!f.http11);
    assert!(!f.keep_alive);

    // HTTP/1.0 explicit keep-alive (mixed case + OWS)
    let req_10_ka = b"GET / HTTP/1.0\r\nHost: example.com\r\nConnection: \t Keep-Alive \t\r\n\r\n";
    let f = unwrap_complete(parse_http_frame(req_10_ka, MAX_REQUEST_BYTES));
    assert!(!f.http11);
    assert!(f.keep_alive);

    // HTTP/1.1 default: keep_alive = true
    let req_11 = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let f = unwrap_complete(parse_http_frame(req_11, MAX_REQUEST_BYTES));
    assert!(f.http11);
    assert!(f.keep_alive);

    // HTTP/1.1 explicit close (case-insensitive + OWS)
    let req_11_close = b"GET / HTTP/1.1\r\nHost: example.com\r\nCONNECTION:   cLoSe  \r\n\r\n";
    let f = unwrap_complete(parse_http_frame(req_11_close, MAX_REQUEST_BYTES));
    assert!(f.http11);
    assert!(!f.keep_alive);
}

#[test]
fn inline_vs_heap_headers_and_all_header_key_kinds() {
    // All 17 known HeaderKeyKind variants + 1 Other = 18 headers (tests Heap storage too)
    // First test <= 16 inline headers with 16 headers
    let inline_raw = b"GET / HTTP/1.1\r\n\
Host: example.com\r\n\
User-Agent: ferrox-test/1.0\r\n\
Accept: */*\r\n\
Accept-Encoding: gzip, br\r\n\
Accept-Language: en-US\r\n\
Connection: keep-alive\r\n\
Origin: https://example.org\r\n\
Cookie: sid=abc\r\n\
Content-Type: application/json\r\n\
Content-Length: 0\r\n\
Authorization: Bearer tok\r\n\
Cache-Control: no-cache\r\n\
Access-Control-Request-Method: POST\r\n\
Access-Control-Request-Headers: x-a\r\n\
X-Forwarded-For: 1.2.3.4\r\n\
X-Forwarded-Proto: https\r\n\r\n";

    let f_inline = unwrap_complete(parse_http_frame(inline_raw, MAX_REQUEST_BYTES));
    match &f_inline.headers {
        ParsedHeaders::Inline { len, .. } => assert_eq!(*len, 16),
        ParsedHeaders::Heap(_) => panic!("expected Inline headers for 16 headers"),
    }
    let expected_16 = [
        HeaderKeyKind::Host,
        HeaderKeyKind::UserAgent,
        HeaderKeyKind::Accept,
        HeaderKeyKind::AcceptEncoding,
        HeaderKeyKind::AcceptLanguage,
        HeaderKeyKind::Connection,
        HeaderKeyKind::Origin,
        HeaderKeyKind::Cookie,
        HeaderKeyKind::ContentType,
        HeaderKeyKind::ContentLength,
        HeaderKeyKind::Authorization,
        HeaderKeyKind::CacheControl,
        HeaderKeyKind::Acrm,
        HeaderKeyKind::Acrh,
        HeaderKeyKind::XForwardedFor,
        HeaderKeyKind::XForwardedProto,
    ];
    for (idx, expected) in expected_16.iter().enumerate() {
        assert_eq!(f_inline.headers.as_slice()[idx].0, *expected);
    }

    // Now test 20 headers (> 16 -> Heap), including all 17 HeaderKeyKind variants + Other
    let mut raw_20 = String::from(
        "GET / HTTP/1.1\r\n\
hOsT: example.com\r\n\
user-agent: ua\r\n\
accept: */*\r\n\
accept-encoding: br\r\n\
accept-language: en\r\n\
connection: keep-alive\r\n\
origin: https://a.test\r\n\
cookie: a=1\r\n\
content-type: text/plain\r\n\
content-length: 0\r\n\
authorization: Basic x\r\n\
cache-control: max-age=0\r\n\
access-control-request-method: PUT\r\n\
access-control-request-headers: x-h\r\n\
x-forwarded-for: 127.0.0.1\r\n\
x-forwarded-proto: http\r\n\
X-Request-Id: req-42\r\n\
X-Custom-One: val1\r\n\
X-Custom-Two: val2\r\n\
X-Custom-Three: val3\r\n\r\n",
    );
    let b20 = raw_20.as_bytes();
    let f_20 = unwrap_complete(parse_http_frame(b20, MAX_REQUEST_BYTES));
    match &f_20.headers {
        ParsedHeaders::Heap(v) => assert_eq!(v.len(), 20),
        ParsedHeaders::Inline { .. } => panic!("expected Heap headers for 20 headers"),
    }
    let slice20 = f_20.headers.as_slice();
    assert_eq!(slice20[16].0, HeaderKeyKind::XRequestId);
    assert_eq!(slice20[16].1.slice(b20), b"req-42");
    match slice20[17].0 {
        HeaderKeyKind::Other(name_span) => assert_eq!(name_span.slice(b20), b"X-Custom-One"),
        other => panic!("expected Other, got {other:?}"),
    }
    assert_eq!(slice20[17].1.slice(b20), b"val1");

    // 64 headers (exact MAX_HEADERS boundary -> Heap)
    raw_20.clear();
    raw_20.push_str("GET / HTTP/1.1\r\n");
    for i in 0..MAX_HEADERS {
        raw_20.push_str(&format!("X-H-{i}: v{i}\r\n"));
    }
    raw_20.push_str("\r\n");
    let f_64 = unwrap_complete(parse_http_frame(raw_20.as_bytes(), MAX_REQUEST_BYTES));
    match &f_64.headers {
        ParsedHeaders::Heap(v) => assert_eq!(v.len(), 64),
        ParsedHeaders::Inline { .. } => panic!("expected Heap headers for 64 headers"),
    }

    // Direct classify_header sanity check
    assert_eq!(
        classify_header("X-REQUEST-ID", Span::empty()),
        HeaderKeyKind::XRequestId
    );
}

#[test]
fn partial_frames_and_pipelined_requests() {
    // Partial headers
    assert!(matches!(
        parse_http_frame(b"GET / HTTP/1.1\r\nHost: ex", MAX_REQUEST_BYTES),
        FrameParseResult::Partial
    ));

    // Partial Content-Length body
    assert!(matches!(
        parse_http_frame(
            b"POST /data HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nhello",
            MAX_REQUEST_BYTES
        ),
        FrameParseResult::Partial
    ));

    // Pipelined two requests in one buffer
    let req1 = b"POST /one HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
    let req2 = b"GET /two HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut pipelined = Vec::with_capacity(req1.len() + req2.len());
    pipelined.extend_from_slice(req1);
    pipelined.extend_from_slice(req2);

    let f1 = unwrap_complete(parse_http_frame(&pipelined, MAX_REQUEST_BYTES));
    assert_eq!(f1.total_req_len, req1.len());
    assert_eq!(f1.method, MethodKind::Post);
    assert_eq!(f1.path_info.slice(&pipelined), b"/one");
    assert_eq!(f1.body.slice(&pipelined), b"hello");

    let rest = &pipelined[f1.total_req_len..];
    let f2 = unwrap_complete(parse_http_frame(rest, MAX_REQUEST_BYTES));
    assert_eq!(f2.total_req_len, req2.len());
    assert_eq!(f2.method, MethodKind::Get);
    assert_eq!(f2.path_info.slice(rest), b"/two");
    assert_eq!(f2.body, Span::empty());
}

#[test]
fn chunked_decoding_valid_and_edge_cases() {
    // Single chunk
    let single = b"5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(
        decode_chunked(single, 1024),
        ChunkedStatus::Complete {
            consumed: single.len(),
            body: b"hello".to_vec(),
        }
    );

    // Multi-chunk
    let multi = b"5\r\nhello\r\n1\r\n \r\n5\r\nworld\r\n0\r\n\r\n";
    assert_eq!(
        decode_chunked(multi, 1024),
        ChunkedStatus::Complete {
            consumed: multi.len(),
            body: b"hello world".to_vec(),
        }
    );

    // Chunk extensions and BWS before ';'
    let ext = b"5;foo=bar\r\nhello\r\n5 ;baz=1\r\nworld\r\n0;last=true\r\n\r\n";
    assert_eq!(
        decode_chunked(ext, 1024),
        ChunkedStatus::Complete {
            consumed: ext.len(),
            body: b"helloworld".to_vec(),
        }
    );

    // Trailers
    let with_trailers = b"5\r\nhello\r\n0\r\nX-Checksum: abc\r\nX-Trace: 123\r\n\r\n";
    assert_eq!(
        decode_chunked(with_trailers, 1024),
        ChunkedStatus::Complete {
            consumed: with_trailers.len(),
            body: b"hello".to_vec(),
        }
    );

    // Empty chunked body
    let empty = b"0\r\n\r\n";
    assert_eq!(
        decode_chunked(empty, 1024),
        ChunkedStatus::Complete {
            consumed: empty.len(),
            body: Vec::new(),
        }
    );

    // Partial chunk / partial trailer
    assert_eq!(decode_chunked(b"5\r\nhel", 1024), ChunkedStatus::Partial);
    assert_eq!(decode_chunked(b"5\r\nhello", 1024), ChunkedStatus::Partial);
    assert_eq!(
        decode_chunked(b"5\r\nhello\r\n0\r\n", 1024),
        ChunkedStatus::Partial
    );
    assert_eq!(
        decode_chunked(b"0\r\nX-Checksum: abc\r\n", 1024),
        ChunkedStatus::Partial
    );

    // Invalid hex / missing CRLF / invalid trailer
    assert_eq!(
        decode_chunked(b"zz\r\nhello\r\n0\r\n\r\n", 1024),
        ChunkedStatus::Invalid
    );
    assert_eq!(
        decode_chunked(b";ext\r\n0\r\n\r\n", 1024),
        ChunkedStatus::Invalid
    );
    assert_eq!(
        decode_chunked(b"5\r\nhelloXX0\r\n\r\n", 1024),
        ChunkedStatus::Invalid
    );
    assert_eq!(
        decode_chunked(b"0\r\nInvalidTrailerWithoutColon\r\n\r\n", 1024),
        ChunkedStatus::Invalid
    );
    assert_eq!(
        decode_chunked(b"0\r\nX-A: b\n\r\n", 1024),
        ChunkedStatus::Invalid
    );

    // Oversized chunk (exceeds max_body_bytes and usize overflow)
    assert_eq!(
        decode_chunked(b"6\r\n123456\r\n0\r\n\r\n", 5),
        ChunkedStatus::TooLarge
    );
    assert_eq!(
        decode_chunked(b"ffffffffffffffff\r\n", 1024),
        ChunkedStatus::TooLarge
    );

    // Full HTTP frame with Transfer-Encoding: chunked
    let frame_bytes = b"POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n";
    let frame = unwrap_complete(parse_http_frame(frame_bytes, MAX_REQUEST_BYTES));
    assert_eq!(frame.decoded_body.as_deref(), Some(b"hello".as_slice()));
    assert_eq!(frame.body, Span::empty());
    let expected_len = frame_bytes.len() - b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n".len();
    assert_eq!(frame.total_req_len, expected_len);

    // Chunked HTTP frame: partial, invalid, and too-large mapping
    let partial_http = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe";
    assert!(matches!(
        parse_http_frame(partial_http, MAX_REQUEST_BYTES),
        FrameParseResult::Partial
    ));

    let bad_http = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nnot_hex\r\n";
    assert_eq!(
        unwrap_error(parse_http_frame(bad_http, MAX_REQUEST_BYTES)),
        ParseError::BadRequest
    );

    let hdr_only = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    let oversized_chunk_http =
        b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";
    assert_eq!(
        unwrap_error(parse_http_frame(oversized_chunk_http, hdr_only.len() + 5)),
        ParseError::ContentTooLarge
    );
}

#[test]
fn request_smuggling_and_malformed_input_defenses() {
    // Both Content-Length and Transfer-Encoding: chunked -> BadRequest
    let cl_and_te = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert_eq!(
        unwrap_error(parse_http_frame(cl_and_te, MAX_REQUEST_BYTES)),
        ParseError::BadRequest
    );

    let te_and_cl = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n";
    assert_eq!(
        unwrap_error(parse_http_frame(te_and_cl, MAX_REQUEST_BYTES)),
        ParseError::BadRequest
    );

    // Conflicting dual Content-Length -> BadRequest
    let conflict_cl =
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n123456";
    assert_eq!(
        unwrap_error(parse_http_frame(conflict_cl, MAX_REQUEST_BYTES)),
        ParseError::BadRequest
    );

    // Identical dual Content-Length -> allowed
    let same_cl =
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length:  5 \r\n\r\nhello";
    let f = unwrap_complete(parse_http_frame(same_cl, MAX_REQUEST_BYTES));
    assert_eq!(f.body.slice(same_cl), b"hello");

    // Non-digit / negative / empty / overflowing Content-Length -> BadRequest
    for bad_val in ["abc", "-5", "+5", "", "999999999999999999999999999999"] {
        let req = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {bad_val}\r\n\r\n");
        assert_eq!(
            unwrap_error(parse_http_frame(req.as_bytes(), MAX_REQUEST_BYTES)),
            ParseError::BadRequest,
            "expected BadRequest for Content-Length: {bad_val}"
        );
    }

    // Unsupported Transfer-Encoding -> BadRequest
    for te in ["gzip", "chunked, gzip", "deflate"] {
        let req = format!("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: {te}\r\n\r\n");
        assert_eq!(
            unwrap_error(parse_http_frame(req.as_bytes(), MAX_REQUEST_BYTES)),
            ParseError::BadRequest,
            "expected BadRequest for Transfer-Encoding: {te}"
        );
    }

    // >64 headers -> TooManyHeaders (431)
    let mut too_many = String::from("GET / HTTP/1.1\r\n");
    for i in 0..=MAX_HEADERS {
        too_many.push_str(&format!("X-H-{i}: 1\r\n"));
    }
    too_many.push_str("\r\n");
    assert_eq!(
        unwrap_error(parse_http_frame(too_many.as_bytes(), MAX_REQUEST_BYTES)),
        ParseError::TooManyHeaders
    );

    // Body/request exceeding max_request_bytes -> ContentTooLarge (413)
    let big_body = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n";
    assert_eq!(
        unwrap_error(parse_http_frame(big_body, 80)),
        ParseError::ContentTooLarge
    );

    // Oversized partial header > max_request_bytes -> ContentTooLarge (413)
    let partial_oversized =
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef";
    assert_eq!(
        unwrap_error(parse_http_frame(partial_oversized, 32)),
        ParseError::ContentTooLarge
    );

    // Malformed request line -> BadRequest
    assert_eq!(
        unwrap_error(parse_http_frame(
            b"BAD REQUEST LINE\r\n\r\n",
            MAX_REQUEST_BYTES
        )),
        ParseError::BadRequest
    );
}

#[test]
fn serialization_helpers() {
    let status_cases = [
        (200, "HTTP/1.1 200 OK\r\n"),
        (201, "HTTP/1.1 201 Created\r\n"),
        (204, "HTTP/1.1 204 No Content\r\n"),
        (304, "HTTP/1.1 304 Not Modified\r\n"),
        (400, "HTTP/1.1 400 Bad Request\r\n"),
        (403, "HTTP/1.1 403 Forbidden\r\n"),
        (404, "HTTP/1.1 404 Not Found\r\n"),
        (500, "HTTP/1.1 500 Internal Server Error\r\n"),
        (301, "HTTP/1.1 301 Moved Permanently\r\n"),
        (302, "HTTP/1.1 302 Found\r\n"),
        (307, "HTTP/1.1 307 Temporary Redirect\r\n"),
        (308, "HTTP/1.1 308 Permanent Redirect\r\n"),
        (401, "HTTP/1.1 401 Unauthorized\r\n"),
        (405, "HTTP/1.1 405 Method Not Allowed\r\n"),
        (413, "HTTP/1.1 413 Content Too Large\r\n"),
        (418, "HTTP/1.1 418 I'm a Teapot\r\n"),
        (422, "HTTP/1.1 422 Unprocessable Content\r\n"),
        (429, "HTTP/1.1 429 Too Many Requests\r\n"),
        (431, "HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        (502, "HTTP/1.1 502 Bad Gateway\r\n"),
        (503, "HTTP/1.1 503 Service Unavailable\r\n"),
        (504, "HTTP/1.1 504 Gateway Timeout\r\n"),
        (599, "HTTP/1.1 599 \r\n"),
    ];
    for (code, expected) in status_cases {
        let mut out = Vec::new();
        write_status_line(code, &mut out);
        assert_eq!(out, expected.as_bytes());
    }

    // write_merged_vary: case-insensitive dedup + empty items
    let mut vary = Vec::new();
    write_merged_vary(
        "Origin, , Accept-Encoding, origin",
        " , accept-encoding, Access-Control-Request-Method, , ORIGIN ",
        &mut vary,
    );
    assert_eq!(
        vary,
        b"Origin, Accept-Encoding, Access-Control-Request-Method"
    );

    let mut empty_vary = Vec::new();
    write_merged_vary(" , , ", "", &mut empty_vary);
    assert!(empty_vary.is_empty());

    // write_error_response
    let err_cases = [
        (
            ParseError::BadRequest,
            b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".as_slice(),
        ),
        (
            ParseError::ContentTooLarge,
            b"HTTP/1.1 413 Content Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".as_slice(),
        ),
        (
            ParseError::TooManyHeaders,
            b"HTTP/1.1 431 Request Header Fields Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".as_slice(),
        ),
        (
            ParseError::NotImplemented,
            b"HTTP/1.1 501 Not Implemented\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".as_slice(),
        ),
    ];
    for (err, expected) in err_cases {
        let mut out = Vec::new();
        write_error_response(err, &mut out);
        assert_eq!(out.as_slice(), expected);
    }
}

#[test]
fn find_header_end_locates_first_crlf_crlf() {
    assert_eq!(find_header_end(b""), None);
    assert_eq!(find_header_end(b"POST / HTTP/1.1\r\nHost: a\r\n"), None);
    let req = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody\r\n\r\n";
    let end = find_header_end(req).expect("header end");
    assert_eq!(
        &req[..end],
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n"
    );
    assert_eq!(&req[end..], b"body\r\n\r\n");
}

#[test]
fn expect_100_continue_and_417_handling() {
    assert!(header_expects_continue(
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
    ));
    assert!(header_expects_continue(
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: \t100-CONTINUE \r\n\r\n"
    ));
    assert!(!header_expects_continue(
        b"POST / HTTP/1.0\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
    ));
    assert!(!header_expects_continue(
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: \r\nContent-Length: 5\r\n\r\n"
    ));
    assert!(!header_expects_continue(
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
    ));

    let bad_expect = b"POST / HTTP/1.1\r\nHost: a\r\nExpect: foo\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(
        unwrap_error(parse_http_frame(bad_expect, MAX_REQUEST_BYTES)),
        ParseError::ExpectationFailed
    );

    // Oversized Content-Length takes precedence (413 over 417)
    assert_eq!(
        unwrap_error(parse_http_frame(bad_expect, 40)),
        ParseError::ContentTooLarge
    );

    let mut out = Vec::new();
    write_error_response(ParseError::ExpectationFailed, &mut out);
    assert_eq!(
        out.as_slice(),
        b"HTTP/1.1 417 Expectation Failed\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
}

#[test]
fn parse_http_head_and_incremental_chunked_and_tempfile_spill() {
    // Unlimited max_body_size (0) accepts Content-Length > 1 MiB
    let req_2m =
        b"POST /up HTTP/1.1\r\nHost: ex\r\nExpect: 100-continue\r\nContent-Length: 2097152\r\n\r\n";
    let head = match parse_http_head(req_2m, MAX_HEADER_BYTES, 0) {
        HeadParseResult::Complete(h) => h,
        _ => panic!("expected Complete head"),
    };
    assert_eq!(head.header_len, req_2m.len());
    assert_eq!(head.framing, BodyFraming::ContentLength(2_097_152));
    assert!(head.expect_continue);

    // Bounded max_body_size rejects 2 MiB with 413
    assert!(matches!(
        parse_http_head(req_2m, MAX_HEADER_BYTES, 1_048_576),
        HeadParseResult::Error(ParseError::ContentTooLarge)
    ));

    // Headers > max_header_bytes return TooManyHeaders (431)
    let big_hdr = format!(
        "GET / HTTP/1.1\r\nHost: ex\r\nX-Big: {}\r\n",
        "a".repeat(256)
    );
    assert!(matches!(
        parse_http_head(big_hdr.as_bytes(), 128, 0),
        HeadParseResult::Error(ParseError::TooManyHeaders)
    ));

    // ChunkedDecoder fed 1 byte at a time across extensions and trailers
    let wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\npipelined";
    let mut dec = ChunkedDecoder::new(100);
    let mut out = Vec::new();
    let mut done_at = None;
    for (i, b) in wire.iter().enumerate() {
        match dec.feed(std::slice::from_ref(b), |d| {
            out.extend_from_slice(d);
            Ok(())
        }) {
            ChunkedFeedResult::NeedMore { .. } => {}
            ChunkedFeedResult::Complete { consumed } => {
                assert_eq!(consumed, 1);
                done_at = Some(i + 1);
                break;
            }
            other => panic!("unexpected result at byte {i}: {other:?}"),
        }
    }
    assert_eq!(&out, b"hello world");
    assert_eq!(&wire[done_at.unwrap()..], b"pipelined");

    // ChunkedDecoder enforces max_body_bytes
    let mut capped_dec = ChunkedDecoder::new(8);
    assert_eq!(
        capped_dec.feed(wire, |_| Ok(())),
        ChunkedFeedResult::TooLarge
    );

    // BodyBuffer stays in memory below threshold and spills to unlinked tempfile above
    let mut small = BodyBuffer::new();
    small.write_all(&vec![b'a'; 1024]).unwrap();
    match small.finish().unwrap() {
        FinishedBody::Memory(v) => assert_eq!(v.len(), 1024),
        other => panic!("expected Memory, got {other:?}"),
    }

    let mut large = BodyBuffer::new();
    let half = BODY_SPILL_THRESHOLD;
    large.write_all(&vec![b'x'; half]).unwrap();
    assert!(matches!(large, BodyBuffer::Memory(_)));
    large.write_all(&vec![b'y'; 4096]).unwrap();
    assert!(matches!(large, BodyBuffer::File { .. }));
    match large.finish().unwrap() {
        FinishedBody::File { mut file, len } => {
            assert_eq!(len, (half + 4096) as u64);
            let mut read_back = Vec::new();
            file.read_to_end(&mut read_back).unwrap();
            assert_eq!(read_back.len(), half + 4096);
            assert!(read_back[..half].iter().all(|&b| b == b'x'));
            assert!(read_back[half..].iter().all(|&b| b == b'y'));
        }
        other => panic!("expected File, got {other:?}"),
    }
}

proptest! {
    #[test]
    fn proptest_arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_http_frame(&data, MAX_REQUEST_BYTES);
        let _ = decode_chunked(&data, MAX_REQUEST_BYTES);
    }

    #[test]
    fn proptest_valid_request_split_at_arbitrary_offsets(
        method in prop_oneof![
            Just("GET"),
            Just("POST"),
            Just("PUT"),
            Just("PATCH"),
            Just("DELETE"),
            Just("OPTIONS"),
            Just("HEAD"),
            Just("QUERY"),
        ],
        path in "[a-z0-9/_-]{1,24}",
        query in prop_oneof![Just(String::new()), "[a-z0-9=&_-]{1,20}"],
        body in proptest::collection::vec(any::<u8>(), 0..128),
        use_chunked in any::<bool>(),
    ) {
        let target = if query.is_empty() {
            format!("/{path}")
        } else {
            format!("/{path}?{query}")
        };

        let mut req = Vec::new();
        if use_chunked {
            req.extend_from_slice(
                format!("{method} {target} HTTP/1.1\r\nHost: prop.test\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .as_bytes(),
            );
            if !body.is_empty() {
                req.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                req.extend_from_slice(&body);
                req.extend_from_slice(b"\r\n");
            }
            req.extend_from_slice(b"0\r\n\r\n");
        } else {
            req.extend_from_slice(
                format!(
                    "{method} {target} HTTP/1.1\r\nHost: prop.test\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            req.extend_from_slice(&body);
        }

        for split in 0..req.len() {
            prop_assert!(matches!(
                parse_http_frame(&req[..split], MAX_REQUEST_BYTES),
                FrameParseResult::Partial
            ));
        }

        let parsed = parse_http_frame(&req, MAX_REQUEST_BYTES);
        match parsed {
            FrameParseResult::Complete(f) => {
                prop_assert_eq!(f.total_req_len, req.len());
                if use_chunked {
                    prop_assert_eq!(f.decoded_body.as_deref(), Some(body.as_slice()));
                } else {
                    prop_assert_eq!(f.body.slice(&req), body.as_slice());
                }
            }
            FrameParseResult::Partial => prop_assert!(false, "expected Complete, got Partial"),
            FrameParseResult::Error(e) => prop_assert!(false, "expected Complete, got Error({e:?})"),
        }
    }
}
