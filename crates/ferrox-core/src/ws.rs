use std::fmt::Write as _;

pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsEvent {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsError {
    pub code: u16,
    pub reason: &'static str,
}

/// Pure-Rust RFC 3174 SHA-1 digest used for RFC 6455 Sec-WebSocket-Accept handshake.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w[..16].iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if i + 1 < bytes.len() {
            TBL[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < bytes.len() {
            TBL[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

pub fn compute_accept_key(sec_websocket_key: &str) -> String {
    let trimmed = sec_websocket_key.trim();
    let mut combined = Vec::with_capacity(trimmed.len() + WS_GUID.len());
    combined.extend_from_slice(trimmed.as_bytes());
    combined.extend_from_slice(WS_GUID);
    base64_encode(&sha1_digest(&combined))
}

pub fn build_handshake_response(
    sec_websocket_key: &str,
    protocol: Option<&str>,
    extra_headers: &[(String, String)],
) -> Vec<u8> {
    let accept = compute_accept_key(sec_websocket_key);
    let mut head = String::with_capacity(256);
    head.push_str(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ",
    );
    head.push_str(&accept);
    head.push_str("\r\n");
    if let Some(proto) = protocol {
        if !proto.is_empty() {
            let _ = write!(head, "sec-websocket-protocol: {proto}\r\n");
        }
    }
    for (k, v) in extra_headers {
        let low = k.trim();
        if low.eq_ignore_ascii_case("upgrade")
            || low.eq_ignore_ascii_case("connection")
            || low.eq_ignore_ascii_case("sec-websocket-accept")
            || low.eq_ignore_ascii_case("sec-websocket-protocol")
            || low.eq_ignore_ascii_case("rack.upgrade")
        {
            continue;
        }
        let _ = write!(head, "{low}: {v}\r\n");
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// Encodes an unmasked RFC 6455 server-to-client frame.
pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let hdr_len = if len <= 125 {
        2
    } else if len <= 65_535 {
        4
    } else {
        10
    };
    let mut out = Vec::with_capacity(hdr_len + len);
    out.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        out.push(len as u8);
    } else if len <= 65_535 {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

#[inline]
pub fn encode_text(text: &str) -> Vec<u8> {
    encode_frame(0x1, text.as_bytes())
}

#[inline]
pub fn encode_binary(data: &[u8]) -> Vec<u8> {
    encode_frame(0x2, data)
}

#[inline]
pub fn encode_ping(data: &[u8]) -> Vec<u8> {
    encode_frame(0x9, &data[..data.len().min(125)])
}

#[inline]
pub fn encode_pong(data: &[u8]) -> Vec<u8> {
    encode_frame(0xA, &data[..data.len().min(125)])
}

pub fn encode_close(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len().min(123));
    payload.extend_from_slice(&code.to_be_bytes());
    let mut max_reason = reason.len().min(123);
    while max_reason > 0 && !reason.is_char_boundary(max_reason) {
        max_reason -= 1;
    }
    payload.extend_from_slice(&reason.as_bytes()[..max_reason]);
    encode_frame(0x8, &payload)
}

#[inline]
fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

pub struct WsDecoder {
    buf: Vec<u8>,
    pos: usize,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
    max_message_bytes: usize,
}

impl WsDecoder {
    pub fn new(max_message_bytes: usize) -> Self {
        let cap = if max_message_bytes == 0 {
            DEFAULT_MAX_MESSAGE_BYTES
        } else {
            max_message_bytes
        };
        Self {
            buf: Vec::with_capacity(4096),
            pos: 0,
            frag_opcode: None,
            frag_buf: Vec::new(),
            max_message_bytes: cap,
        }
    }

    #[inline]
    pub fn buffer_capacity(&self) -> usize {
        self.buf.capacity() + self.frag_buf.capacity()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<WsEvent>, WsError> {
        if self.pos > 0 && (self.pos >= 4096 || self.pos * 2 >= self.buf.len()) {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);

        let mut events = Vec::new();
        loop {
            let avail = &self.buf[self.pos..];
            if avail.len() < 2 {
                break;
            }
            let b0 = avail[0];
            let b1 = avail[1];
            let fin = (b0 & 0x80) != 0;
            let rsv = b0 & 0x70;
            let opcode = b0 & 0x0f;

            if rsv != 0 {
                return Err(WsError {
                    code: 1002,
                    reason: "reserved bits must be zero",
                });
            }
            if (b1 & 0x80) == 0 {
                return Err(WsError {
                    code: 1002,
                    reason: "client frames must be masked",
                });
            }

            let len7 = (b1 & 0x7f) as u64;
            let (hdr_len, payload_len) = match len7 {
                0..=125 => (2usize, len7),
                126 => {
                    if avail.len() < 4 {
                        break;
                    }
                    let l = u16::from_be_bytes([avail[2], avail[3]]) as u64;
                    (4usize, l)
                }
                _ => {
                    if avail.len() < 10 {
                        break;
                    }
                    let l = u64::from_be_bytes([
                        avail[2], avail[3], avail[4], avail[5], avail[6], avail[7], avail[8],
                        avail[9],
                    ]);
                    if (l >> 63) != 0 {
                        return Err(WsError {
                            code: 1002,
                            reason: "invalid 64-bit payload length",
                        });
                    }
                    (10usize, l)
                }
            };

            if opcode >= 0x8 {
                if opcode > 0xA {
                    return Err(WsError {
                        code: 1002,
                        reason: "unknown control opcode",
                    });
                }
                if !fin || payload_len > 125 {
                    return Err(WsError {
                        code: 1002,
                        reason: "invalid control frame",
                    });
                }
            } else {
                match opcode {
                    0x0 => {
                        if self.frag_opcode.is_none() {
                            return Err(WsError {
                                code: 1002,
                                reason: "unexpected continuation frame",
                            });
                        }
                    }
                    0x1 | 0x2 => {
                        if self.frag_opcode.is_some() {
                            return Err(WsError {
                                code: 1002,
                                reason: "interleaved data frame",
                            });
                        }
                    }
                    _ => {
                        return Err(WsError {
                            code: 1002,
                            reason: "unknown data opcode",
                        });
                    }
                }
            }

            if payload_len > self.max_message_bytes as u64
                || (opcode == 0x0
                    && (self.frag_buf.len() as u64).saturating_add(payload_len)
                        > self.max_message_bytes as u64)
            {
                return Err(WsError {
                    code: 1009,
                    reason: "message exceeds maximum size",
                });
            }

            let plen = payload_len as usize;
            let total_len = hdr_len + 4 + plen;
            if avail.len() < total_len {
                break;
            }

            let mask = [
                avail[hdr_len],
                avail[hdr_len + 1],
                avail[hdr_len + 2],
                avail[hdr_len + 3],
            ];
            let masked_slice = &avail[hdr_len + 4..total_len];
            let mut unmasked = vec![0u8; plen];
            for (i, (&b, dst)) in masked_slice.iter().zip(unmasked.iter_mut()).enumerate() {
                *dst = b ^ mask[i & 3];
            }
            self.pos += total_len;

            match opcode {
                0x8 => {
                    if unmasked.len() == 1 {
                        return Err(WsError {
                            code: 1002,
                            reason: "invalid close payload length",
                        });
                    }
                    let (code, reason) = if unmasked.is_empty() {
                        (1005u16, String::new())
                    } else {
                        let code = u16::from_be_bytes([unmasked[0], unmasked[1]]);
                        if !is_valid_close_code(code) {
                            return Err(WsError {
                                code: 1002,
                                reason: "invalid close status code",
                            });
                        }
                        let reason = std::str::from_utf8(&unmasked[2..])
                            .map_err(|_| WsError {
                                code: 1007,
                                reason: "invalid UTF-8 in close reason",
                            })?
                            .to_string();
                        (code, reason)
                    };
                    events.push(WsEvent::Close { code, reason });
                    break;
                }
                0x9 => events.push(WsEvent::Ping(unmasked)),
                0xA => events.push(WsEvent::Pong(unmasked)),
                0x1 => {
                    if fin {
                        let s = String::from_utf8(unmasked).map_err(|_| WsError {
                            code: 1007,
                            reason: "invalid UTF-8 text frame",
                        })?;
                        events.push(WsEvent::Text(s));
                    } else {
                        self.frag_opcode = Some(0x1);
                        self.frag_buf = unmasked;
                    }
                }
                0x2 => {
                    if fin {
                        events.push(WsEvent::Binary(unmasked));
                    } else {
                        self.frag_opcode = Some(0x2);
                        self.frag_buf = unmasked;
                    }
                }
                0x0 => {
                    self.frag_buf.extend_from_slice(&unmasked);
                    if fin {
                        let op = self.frag_opcode.take().unwrap();
                        let full = std::mem::take(&mut self.frag_buf);
                        if op == 0x1 {
                            let s = String::from_utf8(full).map_err(|_| WsError {
                                code: 1007,
                                reason: "invalid UTF-8 fragmented text",
                            })?;
                            events.push(WsEvent::Text(s));
                        } else {
                            events.push(WsEvent::Binary(full));
                        }
                    }
                }
                _ => unreachable!(),
            }
        }

        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(events)
    }
}
