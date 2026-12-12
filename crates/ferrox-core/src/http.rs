use crate::dispatch::{HeaderKeyKind, MethodKind, ParsedHeaders, Span, INLINE_HEADERS};

pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    BadRequest,
    TooManyHeaders,
    ContentTooLarge,
    ExpectationFailed,
    NotImplemented,
    RequestTimeout,
    ServiceUnavailable,
    GatewayTimeout,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChunkedStatus {
    Complete { consumed: usize, body: Vec<u8> },
    Partial,
    Invalid,
    TooLarge,
}

pub struct ParsedFrame {
    pub total_req_len: usize,
    pub method: MethodKind,
    pub path_info: Span,
    pub query_string: Span,
    pub headers: ParsedHeaders,
    pub body: Span,
    pub decoded_body: Option<Vec<u8>>,
    pub http11: bool,
    pub keep_alive: bool,
    pub is_head: bool,
    pub is_preflight: bool,
    pub preflight_origin: Option<Span>,
    pub preflight_acrm: Option<Span>,
    pub preflight_acrh: Option<Span>,
    pub req_pna: bool,
    pub origin_span: Option<Span>,
}

// Kept unboxed so the hot parse path never heap-allocates ParsedFrame.
#[allow(clippy::large_enum_variant)]
pub enum FrameParseResult {
    Complete(ParsedFrame),
    Partial,
    Error(ParseError),
}

#[inline]
fn find_crlf(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\r' && bytes[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Returns the byte offset immediately after the first `\r\n\r\n` header terminator.
#[inline]
pub fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body (including extensions and trailers).
pub fn decode_chunked(input: &[u8], max_body_bytes: usize) -> ChunkedStatus {
    let mut pos = 0usize;
    let mut body = Vec::new();

    loop {
        let rest = &input[pos..];
        let Some(line_end) = find_crlf(rest) else {
            return ChunkedStatus::Partial;
        };

        let line = &rest[..line_end];
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return ChunkedStatus::Invalid;
        }

        let size_bytes = match line.iter().position(|&b| b == b';') {
            Some(semi) => &line[..semi],
            None => line,
        };

        // RFC 9112: trim optional BWS before ';' only
        let size_trimmed = trim_ows(size_bytes);
        if size_trimmed.is_empty() {
            return ChunkedStatus::Invalid;
        }
        let Ok(size_str) = std::str::from_utf8(size_trimmed) else {
            return ChunkedStatus::Invalid;
        };
        let Ok(chunk_size) = usize::from_str_radix(size_str, 16) else {
            return ChunkedStatus::Invalid;
        };

        pos += line_end + 2;

        if chunk_size == 0 {
            // Parse zero or more trailer field lines until empty CRLF line
            loop {
                let trailer_rest = &input[pos..];
                if trailer_rest.starts_with(b"\r\n") {
                    pos += 2;
                    return ChunkedStatus::Complete {
                        consumed: pos,
                        body,
                    };
                }
                if trailer_rest.len() < 2 {
                    return ChunkedStatus::Partial;
                }
                let Some(t_end) = find_crlf(trailer_rest) else {
                    if trailer_rest.contains(&b'\n') {
                        return ChunkedStatus::Invalid;
                    }
                    return ChunkedStatus::Partial;
                };
                let t_line = &trailer_rest[..t_end];
                if !t_line.contains(&b':') || t_line.contains(&b'\r') || t_line.contains(&b'\n') {
                    return ChunkedStatus::Invalid;
                }
                pos += t_end + 2;
            }
        }

        let Some(new_len) = body.len().checked_add(chunk_size) else {
            return ChunkedStatus::TooLarge;
        };
        if new_len > max_body_bytes {
            return ChunkedStatus::TooLarge;
        }

        let Some(needed) = pos.checked_add(chunk_size).and_then(|v| v.checked_add(2)) else {
            return ChunkedStatus::TooLarge;
        };
        if input.len() < needed {
            return ChunkedStatus::Partial;
        }

        body.extend_from_slice(&input[pos..pos + chunk_size]);
        pos += chunk_size;
        if &input[pos..pos + 2] != b"\r\n" {
            return ChunkedStatus::Invalid;
        }
        pos += 2;
    }
}

#[inline]
fn trim_ows(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first == b' ' || first == b'\t' {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[inline]
fn parse_content_length_value(val: &[u8]) -> Option<usize> {
    let trimmed = trim_ows(val);
    if trimmed.is_empty() || !trimmed.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(trimmed).ok()?.parse::<usize>().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

pub struct ParsedHead {
    pub header_len: usize,
    pub framing: BodyFraming,
    pub expect_continue: bool,
    pub method: MethodKind,
    pub path_info: Span,
    pub query_string: Span,
    pub headers: ParsedHeaders,
    pub http11: bool,
    pub keep_alive: bool,
    pub is_head: bool,
    pub is_preflight: bool,
    pub preflight_origin: Option<Span>,
    pub preflight_acrm: Option<Span>,
    pub preflight_acrh: Option<Span>,
    pub req_pna: bool,
    pub origin_span: Option<Span>,
}

#[allow(clippy::large_enum_variant)]
pub enum HeadParseResult {
    Complete(ParsedHead),
    Partial,
    Error(ParseError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkDecoderState {
    SizeLine,
    Data { remaining: usize },
    DataCrlf0,
    DataCrlf1,
    TrailerLine,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkedFeedResult {
    NeedMore { consumed: usize },
    Complete { consumed: usize },
    Invalid,
    TooLarge,
    IoError,
}

#[derive(Debug)]
pub struct ChunkedDecoder {
    state: ChunkDecoderState,
    line_buf: Vec<u8>,
    max_body_bytes: usize,
    body_bytes: usize,
    trailers: Vec<(String, String)>,
    trailer_bytes: usize,
}

impl ChunkedDecoder {
    const MAX_LINE_BYTES: usize = 8192;

    pub fn new(max_body_bytes: usize) -> Self {
        Self {
            state: ChunkDecoderState::SizeLine,
            line_buf: Vec::new(),
            max_body_bytes,
            body_bytes: 0,
            trailers: Vec::new(),
            trailer_bytes: 0,
        }
    }

    #[inline]
    pub fn take_trailers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.trailers)
    }

    pub fn feed<F>(&mut self, input: &[u8], mut on_data: F) -> ChunkedFeedResult
    where
        F: FnMut(&[u8]) -> std::io::Result<()>,
    {
        let mut pos = 0usize;
        loop {
            match self.state {
                ChunkDecoderState::SizeLine => {
                    let rest = &input[pos..];
                    let Some(lf_idx) = rest.iter().position(|&b| b == b'\n') else {
                        if self.line_buf.len() + rest.len() > Self::MAX_LINE_BYTES {
                            return ChunkedFeedResult::Invalid;
                        }
                        self.line_buf.extend_from_slice(rest);
                        return ChunkedFeedResult::NeedMore {
                            consumed: input.len(),
                        };
                    };
                    if self.line_buf.len() + lf_idx > Self::MAX_LINE_BYTES {
                        return ChunkedFeedResult::Invalid;
                    }
                    self.line_buf.extend_from_slice(&rest[..lf_idx]);
                    pos += lf_idx + 1;
                    if self.line_buf.pop() != Some(b'\r') || self.line_buf.contains(&b'\r') {
                        return ChunkedFeedResult::Invalid;
                    }
                    let size_part = match self.line_buf.iter().position(|&b| b == b';') {
                        Some(semi) => &self.line_buf[..semi],
                        None => &self.line_buf[..],
                    };
                    let size_trimmed = trim_ows(size_part);
                    if size_trimmed.is_empty() {
                        return ChunkedFeedResult::Invalid;
                    }
                    let Ok(size_str) = std::str::from_utf8(size_trimmed) else {
                        return ChunkedFeedResult::Invalid;
                    };
                    let Ok(chunk_size) = usize::from_str_radix(size_str, 16) else {
                        return ChunkedFeedResult::Invalid;
                    };
                    self.line_buf.clear();
                    if chunk_size == 0 {
                        self.state = ChunkDecoderState::TrailerLine;
                    } else {
                        let Some(new_len) = self.body_bytes.checked_add(chunk_size) else {
                            return ChunkedFeedResult::TooLarge;
                        };
                        if self.max_body_bytes > 0 && new_len > self.max_body_bytes {
                            return ChunkedFeedResult::TooLarge;
                        }
                        self.body_bytes = new_len;
                        self.state = ChunkDecoderState::Data {
                            remaining: chunk_size,
                        };
                    }
                }
                ChunkDecoderState::Data { remaining } => {
                    if pos >= input.len() {
                        return ChunkedFeedResult::NeedMore { consumed: pos };
                    }
                    let take = (input.len() - pos).min(remaining);
                    if on_data(&input[pos..pos + take]).is_err() {
                        return ChunkedFeedResult::IoError;
                    }
                    pos += take;
                    if take == remaining {
                        self.state = ChunkDecoderState::DataCrlf0;
                    } else {
                        self.state = ChunkDecoderState::Data {
                            remaining: remaining - take,
                        };
                    }
                }
                ChunkDecoderState::DataCrlf0 => {
                    if pos >= input.len() {
                        return ChunkedFeedResult::NeedMore { consumed: pos };
                    }
                    if input[pos] != b'\r' {
                        return ChunkedFeedResult::Invalid;
                    }
                    pos += 1;
                    self.state = ChunkDecoderState::DataCrlf1;
                }
                ChunkDecoderState::DataCrlf1 => {
                    if pos >= input.len() {
                        return ChunkedFeedResult::NeedMore { consumed: pos };
                    }
                    if input[pos] != b'\n' {
                        return ChunkedFeedResult::Invalid;
                    }
                    pos += 1;
                    self.state = ChunkDecoderState::SizeLine;
                }
                ChunkDecoderState::TrailerLine => {
                    let rest = &input[pos..];
                    let Some(lf_idx) = rest.iter().position(|&b| b == b'\n') else {
                        if self.line_buf.len() + rest.len() > Self::MAX_LINE_BYTES {
                            return ChunkedFeedResult::Invalid;
                        }
                        self.line_buf.extend_from_slice(rest);
                        return ChunkedFeedResult::NeedMore {
                            consumed: input.len(),
                        };
                    };
                    if self.line_buf.len() + lf_idx > Self::MAX_LINE_BYTES {
                        return ChunkedFeedResult::Invalid;
                    }
                    self.line_buf.extend_from_slice(&rest[..lf_idx]);
                    pos += lf_idx + 1;
                    if self.line_buf.pop() != Some(b'\r') {
                        return ChunkedFeedResult::Invalid;
                    }
                    if self.line_buf.is_empty() {
                        self.state = ChunkDecoderState::Done;
                        return ChunkedFeedResult::Complete { consumed: pos };
                    }
                    if self.line_buf.contains(&b'\r') {
                        return ChunkedFeedResult::Invalid;
                    }
                    let Some(colon) = self.line_buf.iter().position(|&b| b == b':') else {
                        return ChunkedFeedResult::Invalid;
                    };
                    let raw_name = &self.line_buf[..colon];
                    if !is_valid_token(raw_name) {
                        return ChunkedFeedResult::Invalid;
                    }
                    let raw_val = trim_ows(&self.line_buf[colon + 1..]);
                    if raw_val.contains(&b'\r') || raw_val.contains(&b'\n') {
                        return ChunkedFeedResult::Invalid;
                    }
                    let next_trailer_bytes = self.trailer_bytes + self.line_buf.len() + 2;
                    if next_trailer_bytes > MAX_HEADER_BYTES || self.trailers.len() >= MAX_HEADERS {
                        return ChunkedFeedResult::Invalid;
                    }
                    self.trailer_bytes = next_trailer_bytes;
                    let name_lower = String::from_utf8_lossy(raw_name).to_ascii_lowercase();
                    if !is_forbidden_trailer_name(&name_lower) {
                        let val_str = String::from_utf8_lossy(raw_val).into_owned();
                        self.trailers.push((name_lower, val_str));
                    }
                    self.line_buf.clear();
                }
                ChunkDecoderState::Done => {
                    return ChunkedFeedResult::Complete { consumed: pos };
                }
            }
        }
    }
}

/// Parses HTTP/1.x request line and headers without bounding or copying the message body.
/// `max_body_bytes == 0` disables the body size cap.
pub fn parse_http_head(
    slice: &[u8],
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> HeadParseResult {
    let slice_ptr = slice.as_ptr() as usize;
    let rel = |bytes: &[u8]| -> Span {
        if bytes.is_empty() {
            Span::empty()
        } else {
            Span {
                start: (bytes.as_ptr() as usize - slice_ptr) as u32,
                len: bytes.len() as u32,
            }
        }
    };

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);

    let header_len = match req.parse(slice) {
        Ok(httparse::Status::Complete(len)) => {
            if len > max_header_bytes {
                return HeadParseResult::Error(ParseError::TooManyHeaders);
            }
            len
        }
        Ok(httparse::Status::Partial) => {
            if slice.len() > max_header_bytes {
                return HeadParseResult::Error(ParseError::TooManyHeaders);
            }
            return HeadParseResult::Partial;
        }
        Err(httparse::Error::TooManyHeaders) => {
            return HeadParseResult::Error(ParseError::TooManyHeaders);
        }
        Err(_) => {
            return HeadParseResult::Error(ParseError::BadRequest);
        }
    };

    let method_str = req.method.unwrap_or("GET");
    let raw_target = req.path.unwrap_or("/");
    let version = req.version.unwrap_or(1);

    let mut content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;
    let mut is_chunked = false;
    let mut keep_alive = version == 1;
    let mut origin_span: Option<Span> = None;
    let mut acrm_span: Option<Span> = None;
    let mut acrh_span: Option<Span> = None;
    let mut req_pna = false;
    let mut expect_continue = false;
    let mut bad_expect = false;

    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            let Some(len) = parse_content_length_value(h.value) else {
                return HeadParseResult::Error(ParseError::BadRequest);
            };
            if let Some(prev) = content_length {
                if prev != len {
                    return HeadParseResult::Error(ParseError::BadRequest);
                }
            }
            content_length = Some(len);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            saw_transfer_encoding = true;
            let trimmed = trim_ows(h.value);
            if trimmed.eq_ignore_ascii_case(b"chunked") {
                is_chunked = true;
            } else {
                return HeadParseResult::Error(ParseError::BadRequest);
            }
        } else if h.name.eq_ignore_ascii_case("connection") {
            let trimmed = trim_ows(h.value);
            if trimmed.eq_ignore_ascii_case(b"close") {
                keep_alive = false;
            } else if trimmed.eq_ignore_ascii_case(b"keep-alive") {
                keep_alive = true;
            }
        } else if h.name.eq_ignore_ascii_case("origin") {
            origin_span = Some(rel(h.value));
        } else if h.name.eq_ignore_ascii_case("access-control-request-method") {
            acrm_span = Some(rel(h.value));
        } else if h
            .name
            .eq_ignore_ascii_case("access-control-request-headers")
        {
            acrh_span = Some(rel(h.value));
        } else if h
            .name
            .eq_ignore_ascii_case("access-control-request-private-network")
        {
            req_pna = trim_ows(h.value) == b"true";
        } else if h.name.eq_ignore_ascii_case("expect") && version == 1 {
            let trimmed = trim_ows(h.value);
            if trimmed.eq_ignore_ascii_case(b"100-continue") {
                expect_continue = true;
            } else if !trimmed.is_empty() {
                bad_expect = true;
            }
        }
    }

    // RFC 9112: Reject requests carrying both Content-Length and Transfer-Encoding (smuggling defense)
    if saw_transfer_encoding && content_length.is_some() {
        return HeadParseResult::Error(ParseError::BadRequest);
    }

    if let Some(cl) = content_length {
        if max_body_bytes > 0 && cl > max_body_bytes {
            return HeadParseResult::Error(ParseError::ContentTooLarge);
        }
    }

    if bad_expect {
        return HeadParseResult::Error(ParseError::ExpectationFailed);
    }

    let framing = if is_chunked {
        BodyFraming::Chunked
    } else if let Some(cl) = content_length {
        if cl > 0 {
            BodyFraming::ContentLength(cl)
        } else {
            BodyFraming::None
        }
    } else {
        BodyFraming::None
    };

    let (path_str, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };

    let method = match method_str {
        "GET" => MethodKind::Get,
        "POST" => MethodKind::Post,
        "PUT" => MethodKind::Put,
        "PATCH" => MethodKind::Patch,
        "DELETE" => MethodKind::Delete,
        "OPTIONS" => MethodKind::Options,
        "HEAD" => MethodKind::Head,
        "QUERY" => MethodKind::Query,
        other => MethodKind::Other(rel(other.as_bytes())),
    };

    let parsed_headers = if req.headers.len() <= INLINE_HEADERS {
        let mut buf = [(HeaderKeyKind::Host, Span::empty()); INLINE_HEADERS];
        for (i, h) in req.headers.iter().enumerate() {
            let kind = classify_header(h.name, rel(h.name.as_bytes()));
            buf[i] = (kind, rel(h.value));
        }
        ParsedHeaders::Inline {
            buf,
            len: req.headers.len(),
        }
    } else {
        let mut v = Vec::with_capacity(req.headers.len());
        for h in req.headers.iter() {
            let kind = classify_header(h.name, rel(h.name.as_bytes()));
            v.push((kind, rel(h.value)));
        }
        ParsedHeaders::Heap(v)
    };

    let is_head = method_str == "HEAD";
    let is_preflight =
        method_str == "OPTIONS" && origin_span.is_some() && acrm_span.is_some_and(|s| s.len > 0);

    HeadParseResult::Complete(ParsedHead {
        header_len,
        framing,
        expect_continue,
        method,
        path_info: rel(path_str.as_bytes()),
        query_string: rel(query_str.as_bytes()),
        headers: parsed_headers,
        http11: version == 1,
        keep_alive,
        is_head,
        is_preflight,
        preflight_origin: origin_span,
        preflight_acrm: acrm_span,
        preflight_acrh: acrh_span,
        req_pna,
        origin_span,
    })
}

pub fn parse_http_frame(slice: &[u8], max_request_bytes: usize) -> FrameParseResult {
    let slice_ptr = slice.as_ptr() as usize;
    let rel = |bytes: &[u8]| -> Span {
        if bytes.is_empty() {
            Span::empty()
        } else {
            Span {
                start: (bytes.as_ptr() as usize - slice_ptr) as u32,
                len: bytes.len() as u32,
            }
        }
    };

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);

    let hdr_len = match req.parse(slice) {
        Ok(httparse::Status::Complete(len)) => len,
        Ok(httparse::Status::Partial) => {
            if slice.len() > max_request_bytes {
                return FrameParseResult::Error(ParseError::ContentTooLarge);
            }
            return FrameParseResult::Partial;
        }
        Err(httparse::Error::TooManyHeaders) => {
            return FrameParseResult::Error(ParseError::TooManyHeaders);
        }
        Err(_) => {
            return FrameParseResult::Error(ParseError::BadRequest);
        }
    };

    let method_str = req.method.unwrap_or("GET");
    let raw_target = req.path.unwrap_or("/");
    let version = req.version.unwrap_or(1);

    let mut content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;
    let mut is_chunked = false;
    let mut keep_alive = version == 1;
    let mut origin_span: Option<Span> = None;
    let mut acrm_span: Option<Span> = None;
    let mut acrh_span: Option<Span> = None;
    let mut req_pna = false;
    let mut bad_expect = false;

    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            let Some(len) = parse_content_length_value(h.value) else {
                return FrameParseResult::Error(ParseError::BadRequest);
            };
            if let Some(prev) = content_length {
                if prev != len {
                    return FrameParseResult::Error(ParseError::BadRequest);
                }
            }
            content_length = Some(len);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            saw_transfer_encoding = true;
            let trimmed = trim_ows(h.value);
            if trimmed.eq_ignore_ascii_case(b"chunked") {
                is_chunked = true;
            } else {
                return FrameParseResult::Error(ParseError::BadRequest);
            }
        } else if h.name.eq_ignore_ascii_case("connection") {
            let trimmed = trim_ows(h.value);
            if trimmed.eq_ignore_ascii_case(b"close") {
                keep_alive = false;
            } else if trimmed.eq_ignore_ascii_case(b"keep-alive") {
                keep_alive = true;
            }
        } else if h.name.eq_ignore_ascii_case("origin") {
            origin_span = Some(rel(h.value));
        } else if h.name.eq_ignore_ascii_case("access-control-request-method") {
            acrm_span = Some(rel(h.value));
        } else if h
            .name
            .eq_ignore_ascii_case("access-control-request-headers")
        {
            acrh_span = Some(rel(h.value));
        } else if h
            .name
            .eq_ignore_ascii_case("access-control-request-private-network")
        {
            req_pna = trim_ows(h.value) == b"true";
        } else if h.name.eq_ignore_ascii_case("expect") && version == 1 {
            let trimmed = trim_ows(h.value);
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(b"100-continue") {
                bad_expect = true;
            }
        }
    }

    // RFC 9112: Reject requests carrying both Content-Length and Transfer-Encoding (smuggling defense)
    if saw_transfer_encoding && content_length.is_some() {
        return FrameParseResult::Error(ParseError::BadRequest);
    }

    if let Some(cl) = content_length {
        let Some(total) = hdr_len.checked_add(cl) else {
            return FrameParseResult::Error(ParseError::ContentTooLarge);
        };
        if total > max_request_bytes {
            return FrameParseResult::Error(ParseError::ContentTooLarge);
        }
    }

    if bad_expect {
        return FrameParseResult::Error(ParseError::ExpectationFailed);
    }

    let (total_req_len, body_span, decoded_body) = if is_chunked {
        let max_body = max_request_bytes.saturating_sub(hdr_len);
        match decode_chunked(&slice[hdr_len..], max_body) {
            ChunkedStatus::Partial => return FrameParseResult::Partial,
            ChunkedStatus::Invalid => return FrameParseResult::Error(ParseError::BadRequest),
            ChunkedStatus::TooLarge => return FrameParseResult::Error(ParseError::ContentTooLarge),
            ChunkedStatus::Complete { consumed, body } => {
                (hdr_len + consumed, Span::empty(), Some(body))
            }
        }
    } else {
        let cl = content_length.unwrap_or(0);
        let Some(total) = hdr_len.checked_add(cl) else {
            return FrameParseResult::Error(ParseError::ContentTooLarge);
        };
        if total > max_request_bytes {
            return FrameParseResult::Error(ParseError::ContentTooLarge);
        }
        if slice.len() < total {
            return FrameParseResult::Partial;
        }
        let body = if cl > 0 {
            Span {
                start: hdr_len as u32,
                len: cl as u32,
            }
        } else {
            Span::empty()
        };
        (total, body, None)
    };

    let (path_str, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };

    let method = match method_str {
        "GET" => MethodKind::Get,
        "POST" => MethodKind::Post,
        "PUT" => MethodKind::Put,
        "PATCH" => MethodKind::Patch,
        "DELETE" => MethodKind::Delete,
        "OPTIONS" => MethodKind::Options,
        "HEAD" => MethodKind::Head,
        "QUERY" => MethodKind::Query,
        other => MethodKind::Other(rel(other.as_bytes())),
    };

    let parsed_headers = if req.headers.len() <= INLINE_HEADERS {
        let mut buf = [(HeaderKeyKind::Host, Span::empty()); INLINE_HEADERS];
        for (i, h) in req.headers.iter().enumerate() {
            let kind = classify_header(h.name, rel(h.name.as_bytes()));
            buf[i] = (kind, rel(h.value));
        }
        ParsedHeaders::Inline {
            buf,
            len: req.headers.len(),
        }
    } else {
        let mut v = Vec::with_capacity(req.headers.len());
        for h in req.headers.iter() {
            let kind = classify_header(h.name, rel(h.name.as_bytes()));
            v.push((kind, rel(h.value)));
        }
        ParsedHeaders::Heap(v)
    };

    let is_head = method_str == "HEAD";
    let is_preflight =
        method_str == "OPTIONS" && origin_span.is_some() && acrm_span.is_some_and(|s| s.len > 0);

    FrameParseResult::Complete(ParsedFrame {
        total_req_len,
        method,
        path_info: rel(path_str.as_bytes()),
        query_string: rel(query_str.as_bytes()),
        headers: parsed_headers,
        body: body_span,
        decoded_body,
        http11: version == 1,
        keep_alive,
        is_head,
        is_preflight,
        preflight_origin: origin_span,
        preflight_acrm: acrm_span,
        preflight_acrh: acrh_span,
        req_pna,
        origin_span,
    })
}

/// Returns `true` when complete HTTP/1.1 headers in `slice` include `Expect: 100-continue`.
pub fn header_expects_continue(slice: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(slice) else {
        return false;
    };
    if req.version.unwrap_or(1) != 1 {
        return false;
    }
    req.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("expect")
            && trim_ows(h.value).eq_ignore_ascii_case(b"100-continue")
    })
}

#[inline]
pub fn classify_header(name: &str, span: Span) -> HeaderKeyKind {
    if name.eq_ignore_ascii_case("host") {
        HeaderKeyKind::Host
    } else if name.eq_ignore_ascii_case("user-agent") {
        HeaderKeyKind::UserAgent
    } else if name.eq_ignore_ascii_case("accept") {
        HeaderKeyKind::Accept
    } else if name.eq_ignore_ascii_case("accept-encoding") {
        HeaderKeyKind::AcceptEncoding
    } else if name.eq_ignore_ascii_case("accept-language") {
        HeaderKeyKind::AcceptLanguage
    } else if name.eq_ignore_ascii_case("connection") {
        HeaderKeyKind::Connection
    } else if name.eq_ignore_ascii_case("origin") {
        HeaderKeyKind::Origin
    } else if name.eq_ignore_ascii_case("cookie") {
        HeaderKeyKind::Cookie
    } else if name.eq_ignore_ascii_case("content-type") {
        HeaderKeyKind::ContentType
    } else if name.eq_ignore_ascii_case("content-length") {
        HeaderKeyKind::ContentLength
    } else if name.eq_ignore_ascii_case("authorization") {
        HeaderKeyKind::Authorization
    } else if name.eq_ignore_ascii_case("cache-control") {
        HeaderKeyKind::CacheControl
    } else if name.eq_ignore_ascii_case("access-control-request-method") {
        HeaderKeyKind::Acrm
    } else if name.eq_ignore_ascii_case("access-control-request-headers") {
        HeaderKeyKind::Acrh
    } else if name.eq_ignore_ascii_case("x-forwarded-for") {
        HeaderKeyKind::XForwardedFor
    } else if name.eq_ignore_ascii_case("x-forwarded-proto") {
        HeaderKeyKind::XForwardedProto
    } else if name.eq_ignore_ascii_case("x-request-id") {
        HeaderKeyKind::XRequestId
    } else {
        HeaderKeyKind::Other(span)
    }
}

#[inline]
pub fn status_reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a Teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}

#[inline]
pub fn write_status_line(status: u16, out: &mut Vec<u8>) {
    match status {
        200 => out.extend_from_slice(b"HTTP/1.1 200 OK\r\n"),
        201 => out.extend_from_slice(b"HTTP/1.1 201 Created\r\n"),
        204 => out.extend_from_slice(b"HTTP/1.1 204 No Content\r\n"),
        302 => out.extend_from_slice(b"HTTP/1.1 302 Found\r\n"),
        304 => out.extend_from_slice(b"HTTP/1.1 304 Not Modified\r\n"),
        400 => out.extend_from_slice(b"HTTP/1.1 400 Bad Request\r\n"),
        403 => out.extend_from_slice(b"HTTP/1.1 403 Forbidden\r\n"),
        404 => out.extend_from_slice(b"HTTP/1.1 404 Not Found\r\n"),
        500 => out.extend_from_slice(b"HTTP/1.1 500 Internal Server Error\r\n"),
        _ => {
            out.extend_from_slice(b"HTTP/1.1 ");
            let mut buf = itoa::Buffer::new();
            out.extend_from_slice(buf.format(status).as_bytes());
            out.push(b' ');
            out.extend_from_slice(status_reason_phrase(status).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
}

pub fn write_merged_vary(existing: &str, extra: &str, out: &mut Vec<u8>) {
    let mut parts: Vec<&str> = Vec::new();
    for raw in existing.split(',') {
        let t = raw.trim();
        if !t.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(t)) {
            parts.push(t);
        }
    }
    for raw in extra.split(',') {
        let t = raw.trim();
        if !t.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(t)) {
            parts.push(t);
        }
    }
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(p.as_bytes());
    }
}

#[inline]
pub fn write_error_response(err: ParseError, out: &mut Vec<u8>) {
    let head: &[u8] = match err {
        ParseError::BadRequest => {
            b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::TooManyHeaders => {
            b"HTTP/1.1 431 Request Header Fields Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::ContentTooLarge => {
            b"HTTP/1.1 413 Content Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::ExpectationFailed => {
            b"HTTP/1.1 417 Expectation Failed\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::NotImplemented => {
            b"HTTP/1.1 501 Not Implemented\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::RequestTimeout => {
            b"HTTP/1.1 408 Request Timeout\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::ServiceUnavailable => {
            b"HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
        ParseError::GatewayTimeout => {
            b"HTTP/1.1 504 Gateway Timeout\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        }
    };
    out.extend_from_slice(head);
}

pub const FINAL_CHUNK: &[u8] = b"0\r\n\r\n";

/// Returns `true` when `bytes` is a non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn is_valid_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Returns `true` for RFC 9110 §6.5.1 forbidden trailer field names (lowercase),
/// pseudo-headers, empty names, and security-sensitive auth/cookie fields.
#[inline]
pub fn is_forbidden_trailer_name(name_lower: &str) -> bool {
    if name_lower.is_empty() || name_lower.starts_with(':') {
        return true;
    }
    matches!(
        name_lower,
        "transfer-encoding"
            | "content-length"
            | "host"
            | "te"
            | "trailer"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "proxy-connection"
            | "authorization"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "www-authenticate"
            | "cookie"
            | "set-cookie"
            | "cache-control"
            | "expect"
            | "max-forwards"
            | "pragma"
            | "range"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "if-unmodified-since"
            | "if-range"
            | "age"
            | "expires"
            | "date"
            | "location"
            | "retry-after"
            | "vary"
            | "warning"
            | "content-encoding"
            | "content-type"
            | "content-range"
    )
}

/// Writes the HTTP/1.1 zero-length final chunk followed by any valid non-forbidden trailer fields.
#[inline]
pub fn write_final_chunk_with_trailers(trailers: &[(String, String)], out: &mut Vec<u8>) {
    out.extend_from_slice(b"0\r\n");
    for (k, v) in trailers {
        let trimmed_k = k.trim();
        if !is_valid_token(trimmed_k.as_bytes()) {
            continue;
        }
        let k_lower = trimmed_k.to_ascii_lowercase();
        if is_forbidden_trailer_name(&k_lower) {
            continue;
        }
        if v.contains('\r') || v.contains('\n') {
            continue;
        }
        let val_trimmed = v.trim_matches(|c| c == ' ' || c == '\t');
        out.extend_from_slice(k_lower.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val_trimmed.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

/// Encodes a non-empty HTTP/1.1 Transfer-Encoding chunk frame using a stack buffer.
#[inline]
pub fn write_chunk_frame(chunk: &[u8], out: &mut Vec<u8>) {
    if chunk.is_empty() {
        return;
    }
    let mut hex = [0u8; 16];
    let mut pos = hex.len();
    let mut n = chunk.len();
    while n > 0 {
        pos -= 1;
        let digit = (n & 0xf) as u8;
        hex[pos] = if digit < 10 {
            b'0' + digit
        } else {
            b'a' + (digit - 10)
        };
        n >>= 4;
    }
    let len_bytes = &hex[pos..];
    out.reserve(len_bytes.len() + 2 + chunk.len() + 2);
    out.extend_from_slice(len_bytes);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(chunk);
    out.extend_from_slice(b"\r\n");
}
