use crate::body::{BodyBuffer, FinishedBody};
use crate::cors::CorsEngine;
use crate::dispatch::{
    BodyStream, HeaderKeyKind, InputStreamError, MethodKind, ParsedHeaders, ParsedRequest, Span,
    INLINE_HEADERS,
};
use crate::http::{
    classify_header, is_forbidden_trailer_name, is_valid_token, MAX_HEADERS, MAX_HEADER_BYTES,
};
use fluke_hpack::huffman::HuffmanDecoder;
use std::collections::HashMap;
use std::sync::Arc;

// RFC 9114 Frame Types
pub const FRAME_DATA: u64 = 0x00;
pub const FRAME_HEADERS: u64 = 0x01;
pub const FRAME_CANCEL_PUSH: u64 = 0x03;
pub const FRAME_SETTINGS: u64 = 0x04;
pub const FRAME_PUSH_PROMISE: u64 = 0x05;
pub const FRAME_GOAWAY: u64 = 0x07;
pub const FRAME_MAX_PUSH_ID: u64 = 0x0d;

// RFC 9114 Unidirectional Stream Types
pub const UNI_CONTROL: u64 = 0x00;
pub const UNI_PUSH: u64 = 0x01;
pub const UNI_QPACK_ENCODER: u64 = 0x02;
pub const UNI_QPACK_DECODER: u64 = 0x03;

// RFC 9114 Settings Identifiers
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

// RFC 9114 & RFC 9204 Error Codes
pub const H3_NO_ERROR: u64 = 0x0100;
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
pub const H3_INTERNAL_ERROR: u64 = 0x0102;
pub const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
pub const H3_FRAME_ERROR: u64 = 0x0106;
pub const H3_EXCESSIVE_LOAD: u64 = 0x0107;
pub const H3_ID_ERROR: u64 = 0x0108;
pub const H3_SETTINGS_ERROR: u64 = 0x0109;
pub const H3_MISSING_SETTINGS: u64 = 0x010a;
pub const H3_REQUEST_REJECTED: u64 = 0x010b;
pub const H3_REQUEST_CANCELLED: u64 = 0x010c;
pub const H3_REQUEST_INCOMPLETE: u64 = 0x010d;
pub const H3_MESSAGE_ERROR: u64 = 0x010e;
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;

const MAX_VARINT: u64 = (1 << 62) - 1;
const MAX_FRAME_HEADER_BUF: usize = 32;
const MAX_SETTINGS_FRAME_BYTES: usize = 64 * 1024;
const MAX_UNI_PREAMBLE_BYTES: usize = 64 * 1024;

// RFC 9204 Appendix A: Static Table (99 entries, 0..=98)
pub static QPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

// =========================================================================
// QUIC Variable-Length Integers (RFC 9000 Section 16)
// =========================================================================

#[inline]
pub fn varint_len(v: u64) -> usize {
    if v < 64 {
        1
    } else if v < 16_384 {
        2
    } else if v < 1_073_741_824 {
        4
    } else {
        8
    }
}

#[inline]
pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    debug_assert!(v <= MAX_VARINT);
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        let val = (v as u16) | 0x4000;
        out.extend_from_slice(&val.to_be_bytes());
    } else if v < 1_073_741_824 {
        let val = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&val.to_be_bytes());
    } else {
        let val = (v & MAX_VARINT) | 0xc000_0000_0000_0000;
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Decodes a QUIC variable-length integer.
/// Returns `Ok(Some((value, bytes_consumed)))` if complete, `Ok(None)` if truncated.
#[inline]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let val = match len {
        1 => u64::from(first & 0x3f),
        2 => {
            let mut v = u16::from_be_bytes([first & 0x3f, buf[1]]);
            v &= 0x3fff;
            u64::from(v)
        }
        4 => {
            let mut v = u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]]);
            v &= 0x3fff_ffff;
            u64::from(v)
        }
        8 => {
            let mut v = u64::from_be_bytes([
                first & 0x3f,
                buf[1],
                buf[2],
                buf[3],
                buf[4],
                buf[5],
                buf[6],
                buf[7],
            ]);
            v &= MAX_VARINT;
            v
        }
        _ => unreachable!(),
    };
    Some((val, len))
}

// =========================================================================
// RFC 9204 QPACK Static-Only Encoder & Decoder (Huffman decode supported)
// =========================================================================

#[inline]
fn encode_qpack_int(value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        let mut rem = value - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

#[inline]
fn decode_qpack_int(buf: &[u8], mut pos: usize, prefix_bits: u8) -> Result<(usize, usize), u64> {
    if pos >= buf.len() {
        return Err(QPACK_DECOMPRESSION_FAILED);
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let first = buf[pos];
    pos += 1;
    let mut val = (first as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, pos));
    }

    let mut shift = 0u32;
    loop {
        if pos >= buf.len() || shift >= 28 {
            return Err(QPACK_DECOMPRESSION_FAILED);
        }
        let b = buf[pos];
        pos += 1;
        let add = ((b & 0x7f) as usize)
            .checked_shl(shift)
            .ok_or(QPACK_DECOMPRESSION_FAILED)?;
        val = val.checked_add(add).ok_or(QPACK_DECOMPRESSION_FAILED)?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

#[inline]
fn encode_qpack_str_7(raw: &[u8], out: &mut Vec<u8>) {
    encode_qpack_int(raw.len(), 7, 0x00, out);
    out.extend_from_slice(raw);
}

fn decode_qpack_str(
    buf: &[u8],
    pos: usize,
    prefix_bits: u8,
    huffman_bit_mask: u8,
) -> Result<(Vec<u8>, usize), u64> {
    if pos >= buf.len() {
        return Err(QPACK_DECOMPRESSION_FAILED);
    }
    let is_huff = (buf[pos] & huffman_bit_mask) != 0;
    let (len, next_pos) = decode_qpack_int(buf, pos, prefix_bits)?;
    let end = next_pos
        .checked_add(len)
        .ok_or(QPACK_DECOMPRESSION_FAILED)?;
    if end > buf.len() || len > MAX_HEADER_BYTES {
        return Err(QPACK_DECOMPRESSION_FAILED);
    }
    let raw = &buf[next_pos..end];
    if is_huff {
        let mut hdec = HuffmanDecoder::new();
        let decoded = hdec.decode(raw).map_err(|_| QPACK_DECOMPRESSION_FAILED)?;
        Ok((decoded, end))
    } else {
        Ok((raw.to_vec(), end))
    }
}

fn find_static_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|(n, v)| n.as_bytes() == name && v.as_bytes() == value)
}

fn find_static_name(name: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|(n, _)| n.as_bytes() == name)
}

/// Encodes a header block using RFC 9204 QPACK static-only representations (RIC = 0, DeltaBase = 0).
pub fn qpack_encode_headers(pairs: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
    // Field Section Prefix: Required Insert Count = 0, S=0 + DeltaBase = 0
    out.push(0x00);
    out.push(0x00);

    for &(name, value) in pairs {
        if let Some(idx) = find_static_exact(name, value) {
            // Indexed Field Line: 1 T(=1) Index(6-bit)
            encode_qpack_int(idx, 6, 0xc0, out);
        } else if let Some(name_idx) = find_static_name(name) {
            // Literal Field Line With Name Reference: 0 1 N(=0) T(=1) NameIndex(4-bit)
            encode_qpack_int(name_idx, 4, 0x50, out);
            encode_qpack_str_7(value, out);
        } else {
            // Literal Field Line With Literal Name: 0 0 1 N(=0) H(=0) NameLen(3-bit)
            encode_qpack_int(name.len(), 3, 0x20, out);
            out.extend_from_slice(name);
            encode_qpack_str_7(value, out);
        }
    }
}

/// Decodes a QPACK field section (with static table; dynamic table references require RIC=0 and reject non-static).
pub fn qpack_decode_headers(block: &[u8]) -> Result<Vec<(String, String)>, u64> {
    if block.len() < 2 {
        return Err(QPACK_DECOMPRESSION_FAILED);
    }
    let (ric, pos) = decode_qpack_int(block, 0, 8)?;
    let (delta_base, mut pos) = decode_qpack_int(block, pos, 7)?;
    if ric != 0 || delta_base != 0 {
        return Err(QPACK_DECOMPRESSION_FAILED);
    }

    let mut headers = Vec::with_capacity(16);
    let mut total_bytes = 0usize;

    while pos < block.len() {
        if headers.len() >= MAX_HEADERS {
            return Err(QPACK_DECOMPRESSION_FAILED);
        }
        let b = block[pos];
        let (name, value) = if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6-bit)
            let is_static = (b & 0x40) != 0;
            if !is_static {
                return Err(QPACK_DECOMPRESSION_FAILED);
            }
            let (idx, next_pos) = decode_qpack_int(block, pos, 6)?;
            pos = next_pos;
            let &(n, v) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or(QPACK_DECOMPRESSION_FAILED)?;
            (n.to_string(), v.to_string())
        } else if (b & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4-bit)
            let is_static = (b & 0x10) != 0;
            if !is_static {
                return Err(QPACK_DECOMPRESSION_FAILED);
            }
            let (name_idx, next_pos) = decode_qpack_int(block, pos, 4)?;
            let &(n, _) = QPACK_STATIC_TABLE
                .get(name_idx)
                .ok_or(QPACK_DECOMPRESSION_FAILED)?;
            let (val_bytes, end_pos) = decode_qpack_str(block, next_pos, 7, 0x80)?;
            pos = end_pos;
            let val_str = String::from_utf8(val_bytes).map_err(|_| QPACK_DECOMPRESSION_FAILED)?;
            (n.to_string(), val_str)
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3-bit)
            let (name_bytes, val_start) = decode_qpack_str(block, pos, 3, 0x08)?;
            let (val_bytes, end_pos) = decode_qpack_str(block, val_start, 7, 0x80)?;
            pos = end_pos;
            let name_str = String::from_utf8(name_bytes).map_err(|_| QPACK_DECOMPRESSION_FAILED)?;
            let val_str = String::from_utf8(val_bytes).map_err(|_| QPACK_DECOMPRESSION_FAILED)?;
            (name_str, val_str)
        } else {
            // Post-base representations (0x10.. or 0x00..) always address the dynamic table.
            return Err(QPACK_DECOMPRESSION_FAILED);
        };

        total_bytes = total_bytes.saturating_add(name.len() + value.len());
        if total_bytes > MAX_HEADER_BYTES {
            return Err(QPACK_DECOMPRESSION_FAILED);
        }
        headers.push((name, value));
    }

    Ok(headers)
}

// =========================================================================
// RFC 9114 Frame Helpers
// =========================================================================

#[inline]
fn is_hop_by_hop_lower(name_lower: &[u8]) -> bool {
    matches!(
        name_lower,
        b"connection"
            | b"proxy-connection"
            | b"keep-alive"
            | b"transfer-encoding"
            | b"upgrade"
            | b"te"
    )
}

#[inline]
fn is_reserved_h2_frame(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

pub fn encode_frame(frame_type: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(frame_type, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

pub fn encode_control_stream_init() -> Vec<u8> {
    let mut settings_payload = Vec::with_capacity(8);
    encode_varint(SETTINGS_QPACK_MAX_TABLE_CAPACITY, &mut settings_payload);
    encode_varint(0, &mut settings_payload);
    encode_varint(SETTINGS_QPACK_BLOCKED_STREAMS, &mut settings_payload);
    encode_varint(0, &mut settings_payload);

    let mut out = Vec::with_capacity(16);
    encode_varint(UNI_CONTROL, &mut out);
    encode_frame(FRAME_SETTINGS, &settings_payload, &mut out);
    out
}

pub fn encode_goaway_frame(last_stream_id: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8);
    encode_varint(last_stream_id, &mut payload);
    let mut out = Vec::with_capacity(12);
    encode_frame(FRAME_GOAWAY, &payload, &mut out);
    out
}

pub fn encode_data_frame(data: &[u8], out: &mut Vec<u8>) {
    if data.is_empty() {
        return;
    }
    encode_frame(FRAME_DATA, data, out);
}

/// Encodes an HTTP/3 response `HEADERS` frame (when `status` is `Some`) or trailing `HEADERS` frame (`None`).
pub fn encode_headers_frame(status: Option<u16>, headers: &[(String, String)], out: &mut Vec<u8>) {
    let mut qpack_block = Vec::with_capacity(256);
    if let Some(st) = status {
        let mut status_buf = itoa::Buffer::new();
        let status_str = status_buf.format(st);
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(headers.len() + 1);
        pairs.push((b":status", status_str.as_bytes()));
        for (k, v) in headers {
            if is_hop_by_hop_lower(k.as_bytes()) {
                continue;
            }
            pairs.push((k.as_bytes(), v.as_bytes()));
        }
        qpack_encode_headers(&pairs, &mut qpack_block);
    } else {
        let filtered = filter_h3_trailers(headers.to_vec());
        if filtered.is_empty() {
            return;
        }
        let pairs: Vec<(&[u8], &[u8])> = filtered
            .iter()
            .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
            .collect();
        qpack_encode_headers(&pairs, &mut qpack_block);
    }
    encode_frame(FRAME_HEADERS, &qpack_block, out);
}

/// Encodes a client HTTP/3 request `HEADERS` frame.
pub fn encode_request_headers_frame(
    method: &str,
    path: &str,
    scheme: &str,
    authority: &str,
    headers: &[(String, String)],
    out: &mut Vec<u8>,
) {
    let mut qpack_block = Vec::with_capacity(256);
    let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(headers.len() + 4);
    pairs.push((b":method", method.as_bytes()));
    pairs.push((b":path", path.as_bytes()));
    pairs.push((b":scheme", scheme.as_bytes()));
    if !authority.is_empty() {
        pairs.push((b":authority", authority.as_bytes()));
    }
    for (k, v) in headers {
        pairs.push((k.as_bytes(), v.as_bytes()));
    }
    qpack_encode_headers(&pairs, &mut qpack_block);
    encode_frame(FRAME_HEADERS, &qpack_block, out);
}

/// Encodes a client HTTP/3 request trailing `HEADERS` frame.
pub fn encode_client_trailers_frame(trailers: &[(String, String)], out: &mut Vec<u8>) {
    if trailers.is_empty() {
        return;
    }
    let mut qpack_block = Vec::with_capacity(128);
    let pairs: Vec<(&[u8], &[u8])> = trailers
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    qpack_encode_headers(&pairs, &mut qpack_block);
    encode_frame(FRAME_HEADERS, &qpack_block, out);
}

#[inline]
pub fn filter_h3_trailers(trailers: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(trailers.len());
    for (k, v) in trailers {
        let trimmed_k = k.trim();
        if !is_valid_token(trimmed_k.as_bytes()) {
            continue;
        }
        let k_lower = trimmed_k.to_ascii_lowercase();
        if is_forbidden_trailer_name(&k_lower) || v.contains('\r') || v.contains('\n') {
            continue;
        }
        let val_trimmed = v.trim_matches(|c| c == ' ' || c == '\t').to_string();
        out.push((k_lower, val_trimmed));
    }
    out
}

// =========================================================================
// Client-Side Response Frame Parser (used by NativeH3Client & Rust tests)
// =========================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum H3ClientFrame {
    EarlyHints(Vec<(String, String)>),
    Headers {
        status: u16,
        headers: Vec<(String, String)>,
    },
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
}

enum ClientParseState {
    Header,
    Payload { frame_type: u64, remaining: usize },
}

pub struct H3ClientStreamParser {
    buf: Vec<u8>,
    state: ClientParseState,
    saw_final_headers: bool,
    saw_trailers: bool,
}

impl Default for H3ClientStreamParser {
    fn default() -> Self {
        Self::new()
    }
}

impl H3ClientStreamParser {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            state: ClientParseState::Header,
            saw_final_headers: false,
            saw_trailers: false,
        }
    }

    pub fn feed(
        &mut self,
        data: &[u8],
        fin: bool,
        out: &mut Vec<H3ClientFrame>,
    ) -> Result<(), u64> {
        self.buf.extend_from_slice(data);
        loop {
            match self.state {
                ClientParseState::Header => {
                    let Some((ft, ft_len)) = decode_varint(&self.buf) else {
                        break;
                    };
                    let Some((len_u64, len_len)) = decode_varint(&self.buf[ft_len..]) else {
                        break;
                    };
                    let hdr_len = ft_len + len_len;
                    self.buf.drain(..hdr_len);
                    let len = usize::try_from(len_u64).map_err(|_| H3_FRAME_ERROR)?;
                    if len == 0 {
                        self.handle_complete_frame(ft, &[], out)?;
                    } else {
                        self.state = ClientParseState::Payload {
                            frame_type: ft,
                            remaining: len,
                        };
                    }
                }
                ClientParseState::Payload {
                    frame_type,
                    remaining,
                } => {
                    if frame_type == FRAME_DATA {
                        if self.buf.is_empty() {
                            break;
                        }
                        if !self.saw_final_headers || self.saw_trailers {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                        let take = self.buf.len().min(remaining);
                        let chunk = self.buf.drain(..take).collect();
                        out.push(H3ClientFrame::Data(chunk));
                        let left = remaining - take;
                        if left == 0 {
                            self.state = ClientParseState::Header;
                        } else {
                            self.state = ClientParseState::Payload {
                                frame_type,
                                remaining: left,
                            };
                        }
                    } else {
                        if self.buf.len() < remaining {
                            break;
                        }
                        let payload: Vec<u8> = self.buf.drain(..remaining).collect();
                        self.state = ClientParseState::Header;
                        self.handle_complete_frame(frame_type, &payload, out)?;
                    }
                }
            }
        }
        if fin && (!self.buf.is_empty() || !matches!(self.state, ClientParseState::Header)) {
            return Err(H3_FRAME_ERROR);
        }
        Ok(())
    }

    fn handle_complete_frame(
        &mut self,
        frame_type: u64,
        payload: &[u8],
        out: &mut Vec<H3ClientFrame>,
    ) -> Result<(), u64> {
        if is_reserved_h2_frame(frame_type) {
            return Err(H3_FRAME_UNEXPECTED);
        }
        match frame_type {
            FRAME_DATA => {
                if !self.saw_final_headers || self.saw_trailers {
                    return Err(H3_FRAME_UNEXPECTED);
                }
            }
            FRAME_HEADERS => {
                let decoded = qpack_decode_headers(payload)?;
                if !self.saw_final_headers {
                    let mut status: Option<u16> = None;
                    let mut regular = Vec::with_capacity(decoded.len());
                    for (k, v) in decoded {
                        if k == ":status" {
                            status = v.parse::<u16>().ok();
                        } else if !k.starts_with(':') {
                            regular.push((k, v));
                        }
                    }
                    let st = status.ok_or(H3_MESSAGE_ERROR)?;
                    if (100..200).contains(&st) {
                        out.push(H3ClientFrame::EarlyHints(regular));
                    } else {
                        self.saw_final_headers = true;
                        out.push(H3ClientFrame::Headers {
                            status: st,
                            headers: regular,
                        });
                    }
                } else {
                    if self.saw_trailers {
                        return Err(H3_FRAME_UNEXPECTED);
                    }
                    self.saw_trailers = true;
                    out.push(H3ClientFrame::Trailers(decoded));
                }
            }
            FRAME_SETTINGS | FRAME_CANCEL_PUSH | FRAME_GOAWAY | FRAME_MAX_PUSH_ID
            | FRAME_PUSH_PROMISE => return Err(H3_FRAME_UNEXPECTED),
            _ => {}
        }
        Ok(())
    }
}

// =========================================================================
// Sans-I/O Server State Machine (RFC 9114)
// =========================================================================

#[derive(Debug)]
pub struct H3Request {
    pub stream_id: u64,
    pub method: String,
    pub path: String,
    pub authority: String,
    pub scheme: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_file: Option<(std::fs::File, u64)>,
    pub body_stream: Option<Arc<BodyStream>>,
    pub trailers: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum H3Event {
    Request(H3Request),
    Reject { stream_id: u64, status: u16 },
}

enum UniStreamRole {
    WaitingType,
    Control {
        in_payload: bool,
        frame_type: u64,
        remaining: usize,
        payload_buf: Vec<u8>,
    },
    Qpack,
    UnknownSkip {
        remaining: usize,
        in_payload: bool,
    },
}

struct H3UniStream {
    buf: Vec<u8>,
    role: UniStreamRole,
}

enum BidiFrameState {
    Header,
    Payload { frame_type: u64, remaining: usize },
}

struct H3BidiStream {
    frame_buf: Vec<u8>,
    frame_state: BidiFrameState,
    headers_received: bool,
    trailers_received: bool,
    fin_received: bool,
    request_dispatched: bool,
    rejected: bool,
    declared_content_length: Option<usize>,
    pending_req: Option<H3Request>,
    input_stream: Option<Arc<BodyStream>>,
    recv_body: BodyBuffer,
    recv_bytes: u64,
    trailers: Vec<(String, String)>,
}

pub struct H3Conn {
    max_body_size: usize,
    stream_input: bool,
    control_stream_id: Option<u64>,
    qpack_encoder_id: Option<u64>,
    qpack_decoder_id: Option<u64>,
    peer_settings_received: bool,
    last_accepted_stream_id: u64,
    uni_streams: HashMap<u64, H3UniStream>,
    bidi_streams: HashMap<u64, H3BidiStream>,
}

impl H3Conn {
    pub fn new(max_body_size: usize, stream_input: bool) -> Self {
        Self {
            max_body_size,
            stream_input,
            control_stream_id: None,
            qpack_encoder_id: None,
            qpack_decoder_id: None,
            peer_settings_received: false,
            last_accepted_stream_id: 0,
            uni_streams: HashMap::new(),
            bidi_streams: HashMap::new(),
        }
    }

    #[inline]
    pub fn last_accepted_stream_id(&self) -> u64 {
        self.last_accepted_stream_id
    }

    #[inline]
    pub fn has_stream(&self, stream_id: u64) -> bool {
        self.bidi_streams.contains_key(&stream_id)
    }

    pub fn feed_uni_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), u64> {
        let entry = self
            .uni_streams
            .entry(stream_id)
            .or_insert_with(|| H3UniStream {
                buf: Vec::new(),
                role: UniStreamRole::WaitingType,
            });
        entry.buf.extend_from_slice(data);

        loop {
            match &mut entry.role {
                UniStreamRole::WaitingType => {
                    let Some((stype, consumed)) = decode_varint(&entry.buf) else {
                        if entry.buf.len() > MAX_FRAME_HEADER_BUF {
                            return Err(H3_GENERAL_PROTOCOL_ERROR);
                        }
                        break;
                    };
                    entry.buf.drain(..consumed);
                    match stype {
                        UNI_CONTROL => {
                            if self.control_stream_id.is_some() {
                                return Err(H3_STREAM_CREATION_ERROR);
                            }
                            self.control_stream_id = Some(stream_id);
                            entry.role = UniStreamRole::Control {
                                in_payload: false,
                                frame_type: 0,
                                remaining: 0,
                                payload_buf: Vec::new(),
                            };
                        }
                        UNI_PUSH => {
                            return Err(H3_STREAM_CREATION_ERROR);
                        }
                        UNI_QPACK_ENCODER => {
                            if self.qpack_encoder_id.is_some() {
                                return Err(H3_STREAM_CREATION_ERROR);
                            }
                            self.qpack_encoder_id = Some(stream_id);
                            entry.role = UniStreamRole::Qpack;
                        }
                        UNI_QPACK_DECODER => {
                            if self.qpack_decoder_id.is_some() {
                                return Err(H3_STREAM_CREATION_ERROR);
                            }
                            self.qpack_decoder_id = Some(stream_id);
                            entry.role = UniStreamRole::Qpack;
                        }
                        _ => {
                            entry.role = UniStreamRole::UnknownSkip {
                                remaining: 0,
                                in_payload: false,
                            };
                        }
                    }
                }
                UniStreamRole::Control {
                    in_payload,
                    frame_type,
                    remaining,
                    payload_buf,
                } => {
                    if !*in_payload {
                        let Some((ft, ft_len)) = decode_varint(&entry.buf) else {
                            if entry.buf.len() > MAX_FRAME_HEADER_BUF {
                                return Err(H3_FRAME_ERROR);
                            }
                            break;
                        };
                        let Some((len_u64, len_len)) = decode_varint(&entry.buf[ft_len..]) else {
                            if entry.buf.len() > MAX_FRAME_HEADER_BUF {
                                return Err(H3_FRAME_ERROR);
                            }
                            break;
                        };
                        entry.buf.drain(..(ft_len + len_len));
                        if is_reserved_h2_frame(ft) {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                        if matches!(ft, FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE) {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                        if !self.peer_settings_received && ft != FRAME_SETTINGS {
                            return Err(H3_MISSING_SETTINGS);
                        }
                        if self.peer_settings_received && ft == FRAME_SETTINGS {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                        let len = usize::try_from(len_u64).map_err(|_| H3_FRAME_ERROR)?;
                        if len > MAX_SETTINGS_FRAME_BYTES && ft == FRAME_SETTINGS {
                            return Err(H3_EXCESSIVE_LOAD);
                        }
                        if len == 0 {
                            if ft == FRAME_SETTINGS {
                                self.peer_settings_received = true;
                            }
                        } else {
                            *frame_type = ft;
                            *remaining = len;
                            *in_payload = true;
                            payload_buf.clear();
                        }
                    } else {
                        let take = entry.buf.len().min(*remaining);
                        if take == 0 {
                            break;
                        }
                        if *frame_type == FRAME_SETTINGS {
                            payload_buf.extend_from_slice(&entry.buf[..take]);
                        }
                        entry.buf.drain(..take);
                        *remaining -= take;
                        if *remaining == 0 {
                            *in_payload = false;
                            if *frame_type == FRAME_SETTINGS {
                                validate_h3_settings(payload_buf)?;
                                payload_buf.clear();
                                self.peer_settings_received = true;
                            }
                        }
                    }
                }
                UniStreamRole::Qpack => {
                    if entry.buf.len() > MAX_UNI_PREAMBLE_BYTES {
                        return Err(H3_EXCESSIVE_LOAD);
                    }
                    entry.buf.clear();
                    break;
                }
                UniStreamRole::UnknownSkip {
                    remaining,
                    in_payload,
                } => {
                    if !*in_payload {
                        let Some((_ft, ft_len)) = decode_varint(&entry.buf) else {
                            break;
                        };
                        let Some((len_u64, len_len)) = decode_varint(&entry.buf[ft_len..]) else {
                            break;
                        };
                        entry.buf.drain(..(ft_len + len_len));
                        let len = usize::try_from(len_u64).unwrap_or(usize::MAX);
                        if len > 0 {
                            *remaining = len;
                            *in_payload = true;
                        }
                    } else {
                        let take = entry.buf.len().min(*remaining);
                        if take == 0 {
                            break;
                        }
                        entry.buf.drain(..take);
                        *remaining -= take;
                        if *remaining == 0 {
                            *in_payload = false;
                        }
                    }
                }
            }
        }

        if fin {
            let is_critical = self.control_stream_id == Some(stream_id)
                || self.qpack_encoder_id == Some(stream_id)
                || self.qpack_decoder_id == Some(stream_id);
            if is_critical {
                return Err(H3_CLOSED_CRITICAL_STREAM);
            }
            self.uni_streams.remove(&stream_id);
        }

        Ok(())
    }

    pub fn feed_bidi_stream(
        &mut self,
        stream_id: u64,
        data: &[u8],
        fin: bool,
        events: &mut Vec<H3Event>,
    ) -> Result<(), u64> {
        let st = self
            .bidi_streams
            .entry(stream_id)
            .or_insert_with(|| H3BidiStream {
                frame_buf: Vec::new(),
                frame_state: BidiFrameState::Header,
                headers_received: false,
                trailers_received: false,
                fin_received: false,
                request_dispatched: false,
                rejected: false,
                declared_content_length: None,
                pending_req: None,
                input_stream: None,
                recv_body: BodyBuffer::new(),
                recv_bytes: 0,
                trailers: Vec::new(),
            });

        if st.fin_received {
            return Err(H3_FRAME_UNEXPECTED);
        }
        st.frame_buf.extend_from_slice(data);

        let max_body_size = self.max_body_size;
        let stream_input = self.stream_input;

        loop {
            match st.frame_state {
                BidiFrameState::Header => {
                    let Some((ft, ft_len)) = decode_varint(&st.frame_buf) else {
                        if st.frame_buf.len() > MAX_FRAME_HEADER_BUF {
                            return Err(H3_FRAME_ERROR);
                        }
                        break;
                    };
                    let Some((len_u64, len_len)) = decode_varint(&st.frame_buf[ft_len..]) else {
                        if st.frame_buf.len() > MAX_FRAME_HEADER_BUF {
                            return Err(H3_FRAME_ERROR);
                        }
                        break;
                    };
                    st.frame_buf.drain(..(ft_len + len_len));

                    if is_reserved_h2_frame(ft) {
                        return Err(H3_FRAME_UNEXPECTED);
                    }
                    if matches!(
                        ft,
                        FRAME_SETTINGS | FRAME_CANCEL_PUSH | FRAME_GOAWAY | FRAME_MAX_PUSH_ID
                    ) {
                        return Err(H3_FRAME_UNEXPECTED);
                    }
                    if ft == FRAME_HEADERS
                        && !st.headers_received
                        && len_u64 > MAX_HEADER_BYTES as u64
                    {
                        return Err(H3_EXCESSIVE_LOAD);
                    }
                    if ft == FRAME_HEADERS
                        && st.headers_received
                        && len_u64 > MAX_HEADER_BYTES as u64
                    {
                        return Err(H3_EXCESSIVE_LOAD);
                    }
                    let len = usize::try_from(len_u64).map_err(|_| H3_FRAME_ERROR)?;
                    if ft == FRAME_DATA && (!st.headers_received || st.trailers_received) {
                        return Err(H3_FRAME_UNEXPECTED);
                    }

                    if len == 0 {
                        Self::process_complete_frame(
                            stream_id,
                            ft,
                            &[],
                            st,
                            fin && st.frame_buf.is_empty(),
                            max_body_size,
                            stream_input,
                            &mut self.last_accepted_stream_id,
                            events,
                        )?;
                    } else {
                        st.frame_state = BidiFrameState::Payload {
                            frame_type: ft,
                            remaining: len,
                        };
                    }
                }
                BidiFrameState::Payload {
                    frame_type,
                    remaining,
                } => {
                    if frame_type == FRAME_DATA {
                        if st.frame_buf.is_empty() {
                            break;
                        }
                        let take = st.frame_buf.len().min(remaining);
                        let chunk: Vec<u8> = st.frame_buf.drain(..take).collect();
                        let left = remaining - take;
                        if left == 0 {
                            st.frame_state = BidiFrameState::Header;
                        } else {
                            st.frame_state = BidiFrameState::Payload {
                                frame_type,
                                remaining: left,
                            };
                        }
                        Self::handle_data_bytes(stream_id, &chunk, st, max_body_size, events)?;
                    } else {
                        if st.frame_buf.len() < remaining {
                            break;
                        }
                        let payload: Vec<u8> = st.frame_buf.drain(..remaining).collect();
                        st.frame_state = BidiFrameState::Header;
                        Self::process_complete_frame(
                            stream_id,
                            frame_type,
                            &payload,
                            st,
                            fin && st.frame_buf.is_empty(),
                            max_body_size,
                            stream_input,
                            &mut self.last_accepted_stream_id,
                            events,
                        )?;
                    }
                }
            }
        }

        if fin {
            if !st.frame_buf.is_empty() || !matches!(st.frame_state, BidiFrameState::Header) {
                if let Some(bs) = st.input_stream.take() {
                    bs.fail(InputStreamError::Aborted);
                }
                return Err(H3_FRAME_ERROR);
            }
            if !st.headers_received {
                return Err(H3_REQUEST_INCOMPLETE);
            }
            st.fin_received = true;

            if !st.rejected {
                if let Some(cl) = st.declared_content_length {
                    if st.recv_bytes != cl as u64 {
                        if let Some(bs) = st.input_stream.take() {
                            bs.fail(InputStreamError::Aborted);
                        }
                        return Err(H3_MESSAGE_ERROR);
                    }
                }

                if let Some(bs) = st.input_stream.take() {
                    bs.finish(std::mem::take(&mut st.trailers));
                } else if !st.request_dispatched {
                    if let Some(mut req) = st.pending_req.take() {
                        match std::mem::take(&mut st.recv_body).finish() {
                            Ok(FinishedBody::Empty) => {}
                            Ok(FinishedBody::Memory(bytes)) => req.body = bytes,
                            Ok(FinishedBody::File { file, len }) => {
                                req.body_file = Some((file, len));
                            }
                            Err(_) => return Err(H3_INTERNAL_ERROR),
                        }
                        req.trailers = std::mem::take(&mut st.trailers);
                        st.request_dispatched = true;
                        self.last_accepted_stream_id = self.last_accepted_stream_id.max(stream_id);
                        events.push(H3Event::Request(req));
                    }
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn process_complete_frame(
        stream_id: u64,
        frame_type: u64,
        payload: &[u8],
        st: &mut H3BidiStream,
        at_fin: bool,
        max_body_size: usize,
        stream_input: bool,
        last_accepted_stream_id: &mut u64,
        events: &mut Vec<H3Event>,
    ) -> Result<(), u64> {
        match frame_type {
            FRAME_HEADERS => {
                if !st.headers_received {
                    st.headers_received = true;
                    let decoded = qpack_decode_headers(payload)?;
                    let mut method = String::new();
                    let mut path = String::new();
                    let mut authority = String::new();
                    let mut scheme = String::from("https");
                    let mut saw_regular = false;
                    let mut saw_host = false;
                    let mut cookie_parts: Vec<String> = Vec::new();
                    let mut headers: Vec<(String, String)> = Vec::with_capacity(decoded.len());

                    for (name, val) in decoded {
                        if let Some(pseudo) = name.strip_prefix(':') {
                            if saw_regular {
                                return Err(H3_MESSAGE_ERROR);
                            }
                            match pseudo {
                                "method" => {
                                    if !method.is_empty() {
                                        return Err(H3_MESSAGE_ERROR);
                                    }
                                    method = val;
                                }
                                "path" => {
                                    if !path.is_empty() {
                                        return Err(H3_MESSAGE_ERROR);
                                    }
                                    path = val;
                                }
                                "authority" => authority = val,
                                "scheme" => scheme = val,
                                _ => return Err(H3_MESSAGE_ERROR),
                            }
                        } else {
                            saw_regular = true;
                            if name.bytes().any(|b| b.is_ascii_uppercase())
                                || !is_valid_token(name.as_bytes())
                            {
                                return Err(H3_MESSAGE_ERROR);
                            }
                            if is_hop_by_hop_lower(name.as_bytes()) {
                                if name == "te" && val.eq_ignore_ascii_case("trailers") {
                                    headers.push((name, val));
                                    continue;
                                }
                                return Err(H3_MESSAGE_ERROR);
                            }
                            if name == "cookie" {
                                cookie_parts.push(val);
                            } else {
                                if name == "host" {
                                    saw_host = true;
                                } else if name == "content-length" {
                                    let parsed_cl = val
                                        .trim()
                                        .parse::<usize>()
                                        .map_err(|_| H3_MESSAGE_ERROR)?;
                                    if let Some(prev) = st.declared_content_length {
                                        if prev != parsed_cl {
                                            return Err(H3_MESSAGE_ERROR);
                                        }
                                    } else {
                                        st.declared_content_length = Some(parsed_cl);
                                    }
                                }
                                headers.push((name, val));
                            }
                        }
                    }

                    if method.is_empty() || path.is_empty() {
                        return Err(H3_MESSAGE_ERROR);
                    }
                    if !saw_host && !authority.is_empty() {
                        headers.push(("host".to_string(), authority.clone()));
                    }
                    if !cookie_parts.is_empty() {
                        headers.push(("cookie".to_string(), cookie_parts.join("; ")));
                    }

                    let oversized = max_body_size > 0
                        && st
                            .declared_content_length
                            .is_some_and(|cl| cl > max_body_size);
                    if oversized {
                        st.rejected = true;
                        events.push(H3Event::Reject {
                            stream_id,
                            status: 413,
                        });
                        return Ok(());
                    }

                    let mut req = H3Request {
                        stream_id,
                        method,
                        path,
                        authority,
                        scheme,
                        headers,
                        body: Vec::new(),
                        body_file: None,
                        body_stream: None,
                        trailers: Vec::new(),
                    };

                    if at_fin {
                        // Buffered / bodyless request finalized immediately in `fin` block unless
                        // at_fin happens inside `process_complete_frame`; leave dispatch to `fin` check
                        // unless we dispatch below cleanly without duplicating.
                        st.pending_req = Some(req);
                    } else if stream_input {
                        let bs = Arc::new(BodyStream::new());
                        req.body_stream = Some(Arc::clone(&bs));
                        st.input_stream = Some(bs);
                        st.request_dispatched = true;
                        *last_accepted_stream_id = (*last_accepted_stream_id).max(stream_id);
                        events.push(H3Event::Request(req));
                    } else {
                        st.pending_req = Some(req);
                    }
                } else {
                    if st.trailers_received {
                        return Err(H3_FRAME_UNEXPECTED);
                    }
                    st.trailers_received = true;
                    let decoded = qpack_decode_headers(payload)?;
                    for (name, _) in &decoded {
                        if name.starts_with(':')
                            || name.bytes().any(|b| b.is_ascii_uppercase())
                            || !is_valid_token(name.as_bytes())
                        {
                            return Err(H3_MESSAGE_ERROR);
                        }
                    }
                    if !st.rejected {
                        st.trailers = filter_h3_trailers(decoded);
                    }
                }
            }
            FRAME_DATA => {
                if !st.headers_received || st.trailers_received {
                    return Err(H3_FRAME_UNEXPECTED);
                }
            }
            FRAME_PUSH_PROMISE => return Err(H3_FRAME_UNEXPECTED),
            _ => {
                // Unknown / extension / GREASE frames on request streams are ignored per RFC 9114 §9
            }
        }
        Ok(())
    }

    fn handle_data_bytes(
        stream_id: u64,
        chunk: &[u8],
        st: &mut H3BidiStream,
        max_body_size: usize,
        events: &mut Vec<H3Event>,
    ) -> Result<(), u64> {
        if st.rejected || chunk.is_empty() {
            return Ok(());
        }
        st.recv_bytes = st.recv_bytes.saturating_add(chunk.len() as u64);
        if let Some(cl) = st.declared_content_length {
            if st.recv_bytes > cl as u64 {
                if let Some(bs) = st.input_stream.take() {
                    bs.fail(InputStreamError::Aborted);
                }
                return Err(H3_MESSAGE_ERROR);
            }
        }
        if max_body_size > 0 && st.recv_bytes > max_body_size as u64 {
            st.rejected = true;
            st.pending_req = None;
            st.recv_body = BodyBuffer::new();
            if let Some(bs) = st.input_stream.take() {
                bs.fail(InputStreamError::TooLarge);
            }
            if !st.request_dispatched {
                events.push(H3Event::Reject {
                    stream_id,
                    status: 413,
                });
            }
            return Ok(());
        }

        if let Some(ref bs) = st.input_stream {
            if !bs.is_closed_by_reader() {
                bs.push_chunk(chunk);
            }
        } else if st.recv_body.write_all(chunk).is_err() {
            return Err(H3_INTERNAL_ERROR);
        }

        Ok(())
    }

    pub fn is_input_paused(&self, stream_id: u64) -> bool {
        self.bidi_streams
            .get(&stream_id)
            .and_then(|st| st.input_stream.as_ref())
            .is_some_and(|bs| bs.is_paused())
    }

    pub fn on_stream_reset(&mut self, stream_id: u64) {
        if let Some(mut st) = self.bidi_streams.remove(&stream_id) {
            if let Some(bs) = st.input_stream.take() {
                bs.fail(InputStreamError::Aborted);
            }
        }
    }

    pub fn finish_stream(&mut self, stream_id: u64) {
        self.bidi_streams.remove(&stream_id);
    }

    pub fn signal_all_closed(&mut self) {
        for st in self.bidi_streams.values_mut() {
            if let Some(bs) = st.input_stream.take() {
                bs.fail(InputStreamError::Aborted);
            }
        }
        self.bidi_streams.clear();
        self.uni_streams.clear();
    }
}

fn validate_h3_settings(payload: &[u8]) -> Result<(), u64> {
    let mut pos = 0usize;
    let mut seen_ids = Vec::new();
    while pos < payload.len() {
        let Some((id, id_len)) = decode_varint(&payload[pos..]) else {
            return Err(H3_SETTINGS_ERROR);
        };
        pos += id_len;
        let Some((_val, val_len)) = decode_varint(&payload[pos..]) else {
            return Err(H3_SETTINGS_ERROR);
        };
        pos += val_len;
        // H2-specific SETTINGS identifiers reserved in H3 (0x02..=0x05)
        if matches!(id, 0x02..=0x05) {
            return Err(H3_SETTINGS_ERROR);
        }
        if seen_ids.contains(&id) {
            return Err(H3_SETTINGS_ERROR);
        }
        seen_ids.push(id);
    }
    Ok(())
}

/// Converts a completed/dispatched `H3Request` into a `ParsedRequest` for the dispatcher + workers.
pub fn h3_request_to_parsed(
    req: H3Request,
    req_id: u64,
    wire_stream_id: u32,
    cors: &CorsEngine,
    mut buf: Vec<u8>,
) -> ParsedRequest {
    buf.clear();

    let method = match req.method.as_bytes() {
        b"GET" => MethodKind::Get,
        b"POST" => MethodKind::Post,
        b"PUT" => MethodKind::Put,
        b"PATCH" => MethodKind::Patch,
        b"DELETE" => MethodKind::Delete,
        b"OPTIONS" => MethodKind::Options,
        b"HEAD" => MethodKind::Head,
        b"QUERY" => MethodKind::Query,
        other => {
            let start = buf.len() as u32;
            buf.extend_from_slice(other);
            MethodKind::Other(Span {
                start,
                len: other.len() as u32,
            })
        }
    };
    let is_head = matches!(method, MethodKind::Head);

    let (raw_path, raw_query) = match req.path.split_once('?') {
        Some((p, q)) => (p.as_bytes(), q.as_bytes()),
        None => (req.path.as_bytes(), &[][..]),
    };

    let p_start = buf.len() as u32;
    buf.extend_from_slice(raw_path);
    let path_info = Span {
        start: p_start,
        len: raw_path.len() as u32,
    };

    let q_start = buf.len() as u32;
    buf.extend_from_slice(raw_query);
    let query_string = Span {
        start: q_start,
        len: raw_query.len() as u32,
    };

    let mut header_count = 0usize;
    let mut inline_buf = [(HeaderKeyKind::Host, Span::empty()); INLINE_HEADERS];
    let mut heap_hdrs: Option<Vec<(HeaderKeyKind, Span)>> = None;
    let mut origin_span: Option<Span> = None;

    for (k, v) in &req.headers {
        let k_bytes = k.as_bytes();
        let v_bytes = v.as_bytes();

        let ks = buf.len() as u32;
        buf.extend_from_slice(k_bytes);
        let k_span = Span {
            start: ks,
            len: k_bytes.len() as u32,
        };
        let key_kind = classify_header(k, k_span);

        let vs = buf.len() as u32;
        buf.extend_from_slice(v_bytes);
        let val_span = Span {
            start: vs,
            len: v_bytes.len() as u32,
        };

        if matches!(key_kind, HeaderKeyKind::Origin) && origin_span.is_none() {
            origin_span = Some(val_span);
        }

        if let Some(ref mut heap) = heap_hdrs {
            heap.push((key_kind, val_span));
        } else if header_count < INLINE_HEADERS {
            inline_buf[header_count] = (key_kind, val_span);
        } else {
            let mut v_heap = Vec::with_capacity(INLINE_HEADERS * 2);
            v_heap.extend_from_slice(&inline_buf);
            v_heap.push((key_kind, val_span));
            heap_hdrs = Some(v_heap);
        }
        header_count += 1;
    }

    let pending_cors = if cors.has_rules() {
        origin_span.and_then(|os| cors.evaluate_actual(raw_path, os.slice(&buf)))
    } else {
        None
    };

    let headers = match heap_hdrs {
        Some(v) => ParsedHeaders::Heap(v),
        None => ParsedHeaders::Inline {
            buf: inline_buf,
            len: header_count,
        },
    };

    let decoded_body = if req.body.is_empty() {
        None
    } else {
        Some(req.body)
    };

    ParsedRequest {
        req_id,
        h2_stream_id: wire_stream_id,
        enqueued_at_ns: 0,
        raw_buf: buf,
        method,
        path_info,
        query_string,
        headers,
        body: Span::empty(),
        decoded_body,
        body_file: req.body_file,
        body_stream: req.body_stream,
        http11: true,
        keep_alive: true,
        is_head,
        is_tls: true,
        is_h3: true,
        h3_alt_svc_port: 0,
        client_cert_verified: false,
        remote_addr: None,
        pending_cors,
        trailers: req.trailers,
    }
}
