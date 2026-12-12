use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessLogFormat {
    Json,
    Clf,
    Combined,
    Text,
}

impl AccessLogFormat {
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "" => Some(Self::Json),
            "clf" => Some(Self::Clf),
            "combined" => Some(Self::Combined),
            "text" => Some(Self::Text),
            _ => None,
        }
    }
}

pub struct AccessLogRecord<'a> {
    pub remote_addr: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub protocol: &'a str,
    pub scheme: &'a str,
    pub status: u16,
    pub bytes: u64,
    pub duration_us: u64,
    pub queue_wait_us: u64,
    pub request_id: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub referer: Option<&'a str>,
}

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

#[inline]
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

#[inline]
fn push_2digits(v: u32, out: &mut Vec<u8>) {
    out.push(b'0' + ((v / 10) % 10) as u8);
    out.push(b'0' + (v % 10) as u8);
}

#[inline]
fn push_3digits(v: u32, out: &mut Vec<u8>) {
    out.push(b'0' + ((v / 100) % 10) as u8);
    out.push(b'0' + ((v / 10) % 10) as u8);
    out.push(b'0' + (v % 10) as u8);
}

#[inline]
fn push_4digits(v: i64, out: &mut Vec<u8>) {
    let clamped = v.clamp(0, 9999) as u32;
    out.push(b'0' + (clamped / 1000) as u8);
    out.push(b'0' + ((clamped / 100) % 10) as u8);
    out.push(b'0' + ((clamped / 10) % 10) as u8);
    out.push(b'0' + (clamped % 10) as u8);
}

#[inline]
fn utc_parts(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, min, sec)
}

#[inline]
fn write_rfc3339_utc(unix_secs: u64, millis: u16, out: &mut Vec<u8>) {
    let (year, month, day, hour, min, sec) = utc_parts(unix_secs);
    push_4digits(year, out);
    out.push(b'-');
    push_2digits(month, out);
    out.push(b'-');
    push_2digits(day, out);
    out.push(b'T');
    push_2digits(hour, out);
    out.push(b':');
    push_2digits(min, out);
    out.push(b':');
    push_2digits(sec, out);
    out.push(b'.');
    push_3digits(u32::from(millis.min(999)), out);
    out.push(b'Z');
}

#[inline]
fn write_clf_utc(unix_secs: u64, out: &mut Vec<u8>) {
    let (year, month, day, hour, min, sec) = utc_parts(unix_secs);
    push_2digits(day, out);
    out.push(b'/');
    out.extend_from_slice(MONTHS[(month.saturating_sub(1) as usize).min(11)]);
    out.push(b'/');
    push_4digits(year, out);
    out.push(b':');
    push_2digits(hour, out);
    out.push(b':');
    push_2digits(min, out);
    out.push(b':');
    push_2digits(sec, out);
    out.extend_from_slice(b" +0000");
}

#[inline]
fn write_ms_from_us(us: u64, out: &mut Vec<u8>) {
    let whole = us / 1_000;
    let frac = (us % 1_000) as u32;
    let mut ibuf = itoa::Buffer::new();
    out.extend_from_slice(ibuf.format(whole).as_bytes());
    out.push(b'.');
    push_3digits(frac, out);
}

fn write_json_escaped(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            b'\x08' => Some(b"\\b"),
            b'\x0c' => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            c if c < 0x20 || c == 0x7f => None,
            _ => continue,
        };
        if last < i {
            out.extend_from_slice(&bytes[last..i]);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(b"\\u00");
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
        last = i + 1;
    }
    if last < bytes.len() {
        out.extend_from_slice(&bytes[last..]);
    }
}

fn write_sanitized_quoted(s: &str, out: &mut Vec<u8>) {
    for &b in s.as_bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            c if c < 0x20 || c == 0x7f => out.push(b' '),
            c => out.push(c),
        }
    }
}

fn write_sanitized_token(s: &str, out: &mut Vec<u8>) {
    for &b in s.as_bytes() {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => out.push(b'_'),
            c if c < 0x20 || c == 0x7f => out.push(b'_'),
            c => out.push(c),
        }
    }
}

pub fn format_access_log(rec: &AccessLogRecord<'_>, fmt: AccessLogFormat, out: &mut Vec<u8>) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_access_log_at(rec, fmt, dur.as_secs(), dur.subsec_millis() as u16, out);
}

pub fn format_access_log_at(
    rec: &AccessLogRecord<'_>,
    fmt: AccessLogFormat,
    unix_secs: u64,
    millis: u16,
    out: &mut Vec<u8>,
) {
    let mut ibuf = itoa::Buffer::new();
    let remote = if rec.remote_addr.is_empty() {
        "-"
    } else {
        rec.remote_addr
    };

    match fmt {
        AccessLogFormat::Json => {
            out.extend_from_slice(b"{\"ts\":\"");
            write_rfc3339_utc(unix_secs, millis, out);
            out.extend_from_slice(b"\",\"remote_addr\":\"");
            write_json_escaped(remote, out);
            out.extend_from_slice(b"\",\"method\":\"");
            write_json_escaped(rec.method, out);
            out.extend_from_slice(b"\",\"path\":\"");
            write_json_escaped(rec.path, out);
            out.extend_from_slice(b"\",\"query\":\"");
            write_json_escaped(rec.query, out);
            out.extend_from_slice(b"\",\"protocol\":\"");
            write_json_escaped(rec.protocol, out);
            out.extend_from_slice(b"\",\"scheme\":\"");
            write_json_escaped(rec.scheme, out);
            out.extend_from_slice(b"\",\"status\":");
            out.extend_from_slice(ibuf.format(rec.status).as_bytes());
            out.extend_from_slice(b",\"bytes\":");
            out.extend_from_slice(ibuf.format(rec.bytes).as_bytes());
            out.extend_from_slice(b",\"duration_ms\":");
            write_ms_from_us(rec.duration_us, out);
            out.extend_from_slice(b",\"queue_wait_ms\":");
            write_ms_from_us(rec.queue_wait_us, out);
            out.extend_from_slice(b",\"request_id\":");
            match rec.request_id {
                Some(id) if !id.is_empty() => {
                    out.push(b'"');
                    write_json_escaped(id, out);
                    out.push(b'"');
                }
                _ => out.extend_from_slice(b"null"),
            }
            out.extend_from_slice(b",\"user_agent\":");
            match rec.user_agent {
                Some(ua) if !ua.is_empty() => {
                    out.push(b'"');
                    write_json_escaped(ua, out);
                    out.push(b'"');
                }
                _ => out.extend_from_slice(b"null"),
            }
            out.extend_from_slice(b"}\n");
        }
        AccessLogFormat::Clf => {
            write_sanitized_token(remote, out);
            out.extend_from_slice(b" - - [");
            write_clf_utc(unix_secs, out);
            out.extend_from_slice(b"] \"");
            write_sanitized_quoted(rec.method, out);
            out.push(b' ');
            write_sanitized_quoted(rec.path, out);
            if !rec.query.is_empty() {
                out.push(b'?');
                write_sanitized_quoted(rec.query, out);
            }
            out.push(b' ');
            write_sanitized_quoted(rec.protocol, out);
            out.extend_from_slice(b"\" ");
            out.extend_from_slice(ibuf.format(rec.status).as_bytes());
            out.push(b' ');
            out.extend_from_slice(ibuf.format(rec.bytes).as_bytes());
            out.push(b'\n');
        }
        AccessLogFormat::Combined => {
            write_sanitized_token(remote, out);
            out.extend_from_slice(b" - - [");
            write_clf_utc(unix_secs, out);
            out.extend_from_slice(b"] \"");
            write_sanitized_quoted(rec.method, out);
            out.push(b' ');
            write_sanitized_quoted(rec.path, out);
            if !rec.query.is_empty() {
                out.push(b'?');
                write_sanitized_quoted(rec.query, out);
            }
            out.push(b' ');
            write_sanitized_quoted(rec.protocol, out);
            out.extend_from_slice(b"\" ");
            out.extend_from_slice(ibuf.format(rec.status).as_bytes());
            out.push(b' ');
            out.extend_from_slice(ibuf.format(rec.bytes).as_bytes());
            out.extend_from_slice(b" \"");
            match rec.referer {
                Some(r) if !r.is_empty() => write_sanitized_quoted(r, out),
                _ => out.push(b'-'),
            }
            out.extend_from_slice(b"\" \"");
            match rec.user_agent {
                Some(ua) if !ua.is_empty() => write_sanitized_quoted(ua, out),
                _ => out.push(b'-'),
            }
            out.extend_from_slice(b"\"\n");
        }
        AccessLogFormat::Text => {
            write_rfc3339_utc(unix_secs, millis, out);
            out.push(b' ');
            write_sanitized_token(remote, out);
            out.push(b' ');
            write_sanitized_token(rec.method, out);
            out.push(b' ');
            write_sanitized_token(rec.path, out);
            if !rec.query.is_empty() {
                out.push(b'?');
                write_sanitized_token(rec.query, out);
            }
            out.push(b' ');
            write_sanitized_token(rec.protocol, out);
            out.push(b' ');
            out.extend_from_slice(ibuf.format(rec.status).as_bytes());
            out.push(b' ');
            out.extend_from_slice(ibuf.format(rec.bytes).as_bytes());
            out.extend_from_slice(b"B ");
            write_ms_from_us(rec.duration_us, out);
            out.extend_from_slice(b"ms (q=");
            write_ms_from_us(rec.queue_wait_us, out);
            out.extend_from_slice(b"ms)");
            if let Some(id) = rec.request_id {
                if !id.is_empty() {
                    out.extend_from_slice(b" req_id=");
                    write_sanitized_token(id, out);
                }
            }
            out.push(b'\n');
        }
    }
}
