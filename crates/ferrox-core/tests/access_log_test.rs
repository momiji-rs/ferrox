use ferrox_core::access_log::{format_access_log_at, AccessLogFormat, AccessLogRecord};
use proptest::prelude::*;

fn sample_record<'a>() -> AccessLogRecord<'a> {
    AccessLogRecord {
        remote_addr: "203.0.113.10",
        method: "GET",
        path: "/api/items",
        query: "page=2&sort=asc",
        protocol: "HTTP/1.1",
        scheme: "https",
        status: 200,
        bytes: 4096,
        duration_us: 12_345,
        queue_wait_us: 67,
        request_id: Some("req-abc-123"),
        user_agent: Some("FerroxTest/1.0"),
        referer: Some("https://app.example.com/"),
    }
}

#[test]
fn parses_format_names() {
    assert_eq!(
        AccessLogFormat::from_str_name("json"),
        Some(AccessLogFormat::Json)
    );
    assert_eq!(
        AccessLogFormat::from_str_name("JSON"),
        Some(AccessLogFormat::Json)
    );
    assert_eq!(
        AccessLogFormat::from_str_name(""),
        Some(AccessLogFormat::Json)
    );
    assert_eq!(
        AccessLogFormat::from_str_name("clf"),
        Some(AccessLogFormat::Clf)
    );
    assert_eq!(
        AccessLogFormat::from_str_name("combined"),
        Some(AccessLogFormat::Combined)
    );
    assert_eq!(
        AccessLogFormat::from_str_name("text"),
        Some(AccessLogFormat::Text)
    );
    assert_eq!(AccessLogFormat::from_str_name("unknown"), None);
}

#[test]
fn formats_utc_timestamps_across_epoch_and_leap_day() {
    let rec = sample_record();
    let mut out = Vec::new();
    // 1970-01-01T00:00:00.005Z
    format_access_log_at(&rec, AccessLogFormat::Clf, 0, 5, &mut out);
    let s0 = String::from_utf8(out).unwrap();
    assert!(s0.contains("[01/Jan/1970:00:00:00 +0000]"), "got {s0}");

    // 2024-02-29T23:59:59.987Z => 1709251199s
    let mut out2 = Vec::new();
    format_access_log_at(&rec, AccessLogFormat::Json, 1_709_251_199, 987, &mut out2);
    let s1 = String::from_utf8(out2).unwrap();
    assert!(
        s1.contains("\"ts\":\"2024-02-29T23:59:59.987Z\""),
        "got {s1}"
    );
}

#[test]
fn formats_all_four_styles_accurately() {
    let rec = sample_record();
    // 2026-12-12T00:00:00.042Z = 1797033600s
    let ts = 1_797_033_600u64;

    let mut json_buf = Vec::new();
    format_access_log_at(&rec, AccessLogFormat::Json, ts, 42, &mut json_buf);
    let json_line = String::from_utf8(json_buf).unwrap();
    assert_eq!(
        json_line,
        "{\"ts\":\"2026-12-12T00:00:00.042Z\",\"remote_addr\":\"203.0.113.10\",\"method\":\"GET\",\"path\":\"/api/items\",\"query\":\"page=2&sort=asc\",\"protocol\":\"HTTP/1.1\",\"scheme\":\"https\",\"status\":200,\"bytes\":4096,\"duration_ms\":12.345,\"queue_wait_ms\":0.067,\"request_id\":\"req-abc-123\",\"user_agent\":\"FerroxTest/1.0\"}\n"
    );

    let mut clf_buf = Vec::new();
    format_access_log_at(&rec, AccessLogFormat::Clf, ts, 0, &mut clf_buf);
    assert_eq!(
        String::from_utf8(clf_buf).unwrap(),
        "203.0.113.10 - - [12/Dec/2026:00:00:00 +0000] \"GET /api/items?page=2&sort=asc HTTP/1.1\" 200 4096\n"
    );

    let mut comb_buf = Vec::new();
    format_access_log_at(&rec, AccessLogFormat::Combined, ts, 0, &mut comb_buf);
    assert_eq!(
        String::from_utf8(comb_buf).unwrap(),
        "203.0.113.10 - - [12/Dec/2026:00:00:00 +0000] \"GET /api/items?page=2&sort=asc HTTP/1.1\" 200 4096 \"https://app.example.com/\" \"FerroxTest/1.0\"\n"
    );

    let mut text_buf = Vec::new();
    format_access_log_at(&rec, AccessLogFormat::Text, ts, 42, &mut text_buf);
    assert_eq!(
        String::from_utf8(text_buf).unwrap(),
        "2026-12-12T00:00:00.042Z 203.0.113.10 GET /api/items?page=2&sort=asc HTTP/1.1 200 4096B 12.345ms (q=0.067ms) req_id=req-abc-123\n"
    );
}

#[test]
fn escapes_json_and_sanitizes_log_injection_in_text_formats() {
    let rec = AccessLogRecord {
        remote_addr: "127.0.0.1\r\nFAKE",
        method: "GET",
        path: "/bad\"path\\here\n",
        query: "q=1\x01",
        protocol: "HTTP/1.1",
        scheme: "http",
        status: 400,
        bytes: 0,
        duration_us: 5,
        queue_wait_us: 0,
        request_id: None,
        user_agent: Some("Bad\"Agent\r\nX"),
        referer: None,
    };

    let mut json_buf = Vec::new();
    format_access_log_at(&rec, AccessLogFormat::Json, 0, 0, &mut json_buf);
    let json_line = String::from_utf8(json_buf).unwrap();
    assert_eq!(json_line.lines().count(), 1);
    assert!(json_line.contains("\\\"path\\\\here\\n"));
    assert!(json_line.contains("\\u0001"));
    assert!(json_line.contains("\"request_id\":null"));
    assert!(json_line.contains("\"user_agent\":\"Bad\\\"Agent\\r\\nX\""));

    for fmt in [
        AccessLogFormat::Clf,
        AccessLogFormat::Combined,
        AccessLogFormat::Text,
    ] {
        let mut buf = Vec::new();
        format_access_log_at(&rec, fmt, 0, 0, &mut buf);
        let s = String::from_utf8(buf).unwrap();
        assert_eq!(
            s.matches('\n').count(),
            1,
            "format {fmt:?} leaked newline: {s}"
        );
        assert!(!s.contains('\r'), "format {fmt:?} leaked CR: {s}");
    }
}

fn valid_json_single_line(bytes: &[u8]) -> bool {
    if !bytes.ends_with(b"\n") {
        return false;
    }
    let body = &bytes[..bytes.len() - 1];
    if body.contains(&b'\n') || body.contains(&b'\r') {
        return false;
    }
    let Ok(s) = std::str::from_utf8(body) else {
        return false;
    };
    let mut chars = s.chars().peekable();
    fn skip_ws(c: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        while matches!(c.peek(), Some(' ' | '\t')) {
            c.next();
        }
    }
    fn parse_str(c: &mut std::iter::Peekable<std::str::Chars<'_>>) -> bool {
        if c.next() != Some('"') {
            return false;
        }
        while let Some(ch) = c.next() {
            match ch {
                '"' => return true,
                '\\' => match c.next() {
                    Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => {}
                    Some('u') => {
                        for _ in 0..4 {
                            if !matches!(c.next(), Some(d) if d.is_ascii_hexdigit()) {
                                return false;
                            }
                        }
                    }
                    _ => return false,
                },
                ch if (ch as u32) < 0x20 || ch == '\x7f' => return false,
                _ => {}
            }
        }
        false
    }
    fn parse_num(c: &mut std::iter::Peekable<std::str::Chars<'_>>) -> bool {
        let mut saw = false;
        while matches!(c.peek(), Some('0'..='9')) {
            c.next();
            saw = true;
        }
        if !saw {
            return false;
        }
        if c.peek() == Some(&'.') {
            c.next();
            let mut frac = false;
            while matches!(c.peek(), Some('0'..='9')) {
                c.next();
                frac = true;
            }
            if !frac {
                return false;
            }
        }
        true
    }
    fn parse_null(c: &mut std::iter::Peekable<std::str::Chars<'_>>) -> bool {
        c.next() == Some('n')
            && c.next() == Some('u')
            && c.next() == Some('l')
            && c.next() == Some('l')
    }
    skip_ws(&mut chars);
    if chars.next() != Some('{') {
        return false;
    }
    loop {
        skip_ws(&mut chars);
        if !parse_str(&mut chars) {
            return false;
        }
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            return false;
        }
        skip_ws(&mut chars);
        let ok = match chars.peek() {
            Some('"') => parse_str(&mut chars),
            Some('0'..='9') => parse_num(&mut chars),
            Some('n') => parse_null(&mut chars),
            _ => false,
        };
        if !ok {
            return false;
        }
        skip_ws(&mut chars);
        match chars.next() {
            Some(',') => continue,
            Some('}') => break,
            _ => return false,
        }
    }
    chars.next().is_none()
}

proptest! {
    #[test]
    fn prop_json_access_log_is_always_valid_single_line_json(
        remote in ".*",
        method in "[A-Z]{1,8}",
        path in ".*",
        query in ".*",
        status in 100u16..600u16,
        bytes in any::<u64>(),
        duration_us in 0u64..100_000_000u64,
        queue_wait_us in 0u64..10_000_000u64,
        req_id in proptest::option::of(".*"),
        ua in proptest::option::of(".*"),
    ) {
        let rec = AccessLogRecord {
            remote_addr: &remote,
            method: &method,
            path: &path,
            query: &query,
            protocol: "HTTP/1.1",
            scheme: "http",
            status,
            bytes,
            duration_us,
            queue_wait_us,
            request_id: req_id.as_deref(),
            user_agent: ua.as_deref(),
            referer: None,
        };
        let mut out = Vec::new();
        format_access_log_at(&rec, AccessLogFormat::Json, 1_700_000_000, 123, &mut out);
        prop_assert!(valid_json_single_line(&out));
    }
}
