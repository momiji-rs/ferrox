use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub const V1_PREFIX: &[u8] = b"PROXY ";
pub const V1_MAX_LEN: usize = 107;
pub const V2_SIG: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
pub const V2_MIN_LEN: usize = 16;
pub const V2_MAX_PAYLOAD: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyProtocolMode {
    #[default]
    Off,
    V1,
    V2,
    Auto,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyHeader {
    Proxied {
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    },
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyParseResult {
    Complete {
        header: ProxyHeader,
        consumed: usize,
    },
    NeedMore,
    Invalid,
}

pub fn parse_proxy_protocol(buf: &[u8], mode: ProxyProtocolMode) -> ProxyParseResult {
    match mode {
        ProxyProtocolMode::Off => ProxyParseResult::Invalid,
        ProxyProtocolMode::V1 => {
            if buf.len() < V1_PREFIX.len() {
                if V1_PREFIX.starts_with(buf) {
                    ProxyParseResult::NeedMore
                } else {
                    ProxyParseResult::Invalid
                }
            } else if buf.starts_with(V1_PREFIX) {
                parse_v1(buf)
            } else {
                ProxyParseResult::Invalid
            }
        }
        ProxyProtocolMode::V2 => {
            if buf.len() < V2_SIG.len() {
                if V2_SIG.starts_with(buf) {
                    ProxyParseResult::NeedMore
                } else {
                    ProxyParseResult::Invalid
                }
            } else if buf.starts_with(V2_SIG) {
                parse_v2(buf)
            } else {
                ProxyParseResult::Invalid
            }
        }
        ProxyProtocolMode::Auto => {
            if buf.is_empty() {
                return ProxyParseResult::NeedMore;
            }
            if buf.len() >= V2_SIG.len() && buf.starts_with(V2_SIG) {
                return parse_v2(buf);
            }
            if buf.len() >= V1_PREFIX.len() && buf.starts_with(V1_PREFIX) {
                return parse_v1(buf);
            }
            if (buf.len() < V2_SIG.len() && V2_SIG.starts_with(buf))
                || (buf.len() < V1_PREFIX.len() && V1_PREFIX.starts_with(buf))
            {
                return ProxyParseResult::NeedMore;
            }
            ProxyParseResult::Invalid
        }
    }
}

fn parse_strict_port(s: &str) -> Option<u16> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse::<u16>().ok()
}

fn parse_v1(buf: &[u8]) -> ProxyParseResult {
    let scan_end = buf.len().min(V1_MAX_LEN);
    let Some(nl) = buf[..scan_end].iter().position(|&b| b == b'\n') else {
        return if buf.len() >= V1_MAX_LEN {
            ProxyParseResult::Invalid
        } else {
            ProxyParseResult::NeedMore
        };
    };

    if nl < V1_PREFIX.len() + 1 || buf[nl - 1] != b'\r' {
        return ProxyParseResult::Invalid;
    }
    let body = &buf[V1_PREFIX.len()..nl - 1];
    if body.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
        return ProxyParseResult::Invalid;
    }
    let Ok(rest) = std::str::from_utf8(body) else {
        return ProxyParseResult::Invalid;
    };

    if rest == "UNKNOWN" || rest.starts_with("UNKNOWN ") {
        return ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: nl + 1,
        };
    }

    let mut parts = rest.split(' ');
    let (Some(proto), Some(src_ip_s), Some(dst_ip_s), Some(src_port_s), Some(dst_port_s)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return ProxyParseResult::Invalid;
    };
    if parts.next().is_some() {
        return ProxyParseResult::Invalid;
    }

    let (Some(src_port), Some(dst_port)) =
        (parse_strict_port(src_port_s), parse_strict_port(dst_port_s))
    else {
        return ProxyParseResult::Invalid;
    };

    let (src_ip, dst_ip) = match proto {
        "TCP4" => {
            let (Ok(s4), Ok(d4)) = (Ipv4Addr::from_str(src_ip_s), Ipv4Addr::from_str(dst_ip_s))
            else {
                return ProxyParseResult::Invalid;
            };
            (IpAddr::V4(s4), IpAddr::V4(d4))
        }
        "TCP6" => {
            let (Ok(s6), Ok(d6)) = (Ipv6Addr::from_str(src_ip_s), Ipv6Addr::from_str(dst_ip_s))
            else {
                return ProxyParseResult::Invalid;
            };
            (IpAddr::V6(s6), IpAddr::V6(d6))
        }
        _ => return ProxyParseResult::Invalid,
    };

    ProxyParseResult::Complete {
        header: ProxyHeader::Proxied {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        consumed: nl + 1,
    }
}

fn parse_v2(buf: &[u8]) -> ProxyParseResult {
    if buf.len() < V2_MIN_LEN {
        return ProxyParseResult::NeedMore;
    }
    let ver_cmd = buf[12];
    let fam_proto = buf[13];
    let addr_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;

    if (ver_cmd >> 4) != 0x2 || addr_len > V2_MAX_PAYLOAD {
        return ProxyParseResult::Invalid;
    }

    let total = V2_MIN_LEN + addr_len;
    if buf.len() < total {
        return ProxyParseResult::NeedMore;
    }

    let cmd = ver_cmd & 0x0f;
    match cmd {
        0x0 => ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: total,
        },
        0x1 => {
            let fam = fam_proto >> 4;
            let proto = fam_proto & 0x0f;
            if fam == 0x0 && proto == 0x0 {
                return ProxyParseResult::Complete {
                    header: ProxyHeader::Local,
                    consumed: total,
                };
            }
            if proto != 0x1 && proto != 0x2 {
                return ProxyParseResult::Invalid;
            }
            let payload = &buf[V2_MIN_LEN..total];
            match fam {
                0x1 => {
                    if payload.len() < 12 {
                        return ProxyParseResult::Invalid;
                    }
                    let src_ip = IpAddr::V4(Ipv4Addr::new(
                        payload[0], payload[1], payload[2], payload[3],
                    ));
                    let dst_ip = IpAddr::V4(Ipv4Addr::new(
                        payload[4], payload[5], payload[6], payload[7],
                    ));
                    let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                    let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
                    ProxyParseResult::Complete {
                        header: ProxyHeader::Proxied {
                            src_ip,
                            src_port,
                            dst_ip,
                            dst_port,
                        },
                        consumed: total,
                    }
                }
                0x2 => {
                    if payload.len() < 36 {
                        return ProxyParseResult::Invalid;
                    }
                    let mut s_bytes = [0u8; 16];
                    let mut d_bytes = [0u8; 16];
                    s_bytes.copy_from_slice(&payload[..16]);
                    d_bytes.copy_from_slice(&payload[16..32]);
                    let src_ip = IpAddr::V6(Ipv6Addr::from(s_bytes));
                    let dst_ip = IpAddr::V6(Ipv6Addr::from(d_bytes));
                    let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                    let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
                    ProxyParseResult::Complete {
                        header: ProxyHeader::Proxied {
                            src_ip,
                            src_port,
                            dst_ip,
                            dst_port,
                        },
                        consumed: total,
                    }
                }
                0x3 => {
                    if payload.len() < 216 {
                        return ProxyParseResult::Invalid;
                    }
                    ProxyParseResult::Complete {
                        header: ProxyHeader::Local,
                        consumed: total,
                    }
                }
                _ => ProxyParseResult::Invalid,
            }
        }
        _ => ProxyParseResult::Invalid,
    }
}
