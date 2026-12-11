use ferrox_core::proxy_protocol::{
    parse_proxy_protocol, ProxyHeader, ProxyParseResult, ProxyProtocolMode, V1_MAX_LEN, V2_SIG,
};
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn encode_v2_v4(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    tlvs: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + tlvs.len());
    out.extend_from_slice(V2_SIG);
    out.push(0x21); // v2 + PROXY
    out.push(0x11); // AF_INET + STREAM
    out.extend_from_slice(&((12 + tlvs.len()) as u16).to_be_bytes());
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(tlvs);
    out
}

fn encode_v2_v6(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    tlvs: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(52 + tlvs.len());
    out.extend_from_slice(V2_SIG);
    out.push(0x21); // v2 + PROXY
    out.push(0x21); // AF_INET6 + STREAM
    out.extend_from_slice(&((36 + tlvs.len()) as u16).to_be_bytes());
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(tlvs);
    out
}

#[test]
fn v1_valid_headers_and_trailing_http_payload() {
    let raw = b"PROXY TCP4 203.0.113.42 198.51.100.1 54321 443\r\nGET / HTTP/1.1\r\n";
    assert_eq!(
        parse_proxy_protocol(raw, ProxyProtocolMode::V1),
        ProxyParseResult::Complete {
            header: ProxyHeader::Proxied {
                src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
                src_port: 54321,
                dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                dst_port: 443,
            },
            consumed: 48,
        }
    );
    assert_eq!(&raw[48..], b"GET / HTTP/1.1\r\n");

    let v6 = b"PROXY TCP6 2001:db8::1 fe80::1 0 8080\r\n";
    assert_eq!(
        parse_proxy_protocol(v6, ProxyProtocolMode::V1),
        ProxyParseResult::Complete {
            header: ProxyHeader::Proxied {
                src_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
                src_port: 0,
                dst_ip: IpAddr::V6("fe80::1".parse().unwrap()),
                dst_port: 8080,
            },
            consumed: v6.len(),
        }
    );

    let unk = b"PROXY UNKNOWN\r\n";
    assert_eq!(
        parse_proxy_protocol(unk, ProxyProtocolMode::V1),
        ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: unk.len(),
        }
    );

    let unk_extra = b"PROXY UNKNOWN 1.2.3.4 5.6.7.8 111 222\r\n";
    assert_eq!(
        parse_proxy_protocol(unk_extra, ProxyProtocolMode::V1),
        ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: unk_extra.len(),
        }
    );
}

#[test]
fn v1_partial_and_rejections() {
    let raw = b"PROXY TCP4 10.0.0.5 10.0.0.1 1234 80\r\n";
    for i in 0..raw.len() {
        assert_eq!(
            parse_proxy_protocol(&raw[..i], ProxyProtocolMode::V1),
            ProxyParseResult::NeedMore,
            "byte prefix {i}"
        );
        assert_eq!(
            parse_proxy_protocol(&raw[..i], ProxyProtocolMode::Auto),
            ProxyParseResult::NeedMore,
            "auto byte prefix {i}"
        );
    }

    assert_eq!(
        parse_proxy_protocol(b"GET / HTTP/1.1\r\n", ProxyProtocolMode::V1),
        ProxyParseResult::Invalid
    );
    assert_eq!(
        parse_proxy_protocol(
            b"PROXY TCP4 1.2.3.4 5.6.7.8 0123 80\r\n",
            ProxyProtocolMode::V1
        ),
        ProxyParseResult::Invalid
    );
    assert_eq!(
        parse_proxy_protocol(
            b"PROXY TCP4 1.2.3.4 5.6.7.8 123 80\n",
            ProxyProtocolMode::V1
        ),
        ProxyParseResult::Invalid
    );
    assert_eq!(
        parse_proxy_protocol(
            b"PROXY TCP4 1.2.3.4  5.6.7.8 123 80\r\n",
            ProxyProtocolMode::V1
        ),
        ProxyParseResult::Invalid
    );
    assert_eq!(
        parse_proxy_protocol(
            b"PROXY TCP4 1.2.3.4\r 5.6.7.8 123 80\r\n",
            ProxyProtocolMode::V1
        ),
        ProxyParseResult::Invalid
    );

    let mut oversized = b"PROXY UNKNOWN ".to_vec();
    oversized.resize(V1_MAX_LEN, b'a');
    assert_eq!(
        parse_proxy_protocol(&oversized, ProxyProtocolMode::V1),
        ProxyParseResult::Invalid
    );
}

#[test]
fn v2_valid_headers_tlvs_local_and_rejections() {
    let mut frame = encode_v2_v4(
        Ipv4Addr::new(192, 0, 2, 77),
        50001,
        Ipv4Addr::new(10, 0, 0, 2),
        8443,
        &[0x20, 0x00, 0x02, 0xaa, 0xbb],
    );
    frame.extend_from_slice(b"\x16\x03\x01");
    let frame_len = frame.len() - 3;

    for i in 0..frame_len {
        assert_eq!(
            parse_proxy_protocol(&frame[..i], ProxyProtocolMode::V2),
            ProxyParseResult::NeedMore,
            "v2 prefix {i}"
        );
        assert_eq!(
            parse_proxy_protocol(&frame[..i], ProxyProtocolMode::Auto),
            ProxyParseResult::NeedMore,
            "v2 auto prefix {i}"
        );
    }

    assert_eq!(
        parse_proxy_protocol(&frame, ProxyProtocolMode::V2),
        ProxyParseResult::Complete {
            header: ProxyHeader::Proxied {
                src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)),
                src_port: 50001,
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                dst_port: 8443,
            },
            consumed: frame_len,
        }
    );

    let v6_frame = encode_v2_v6(
        "2001:db8:cafe::10".parse().unwrap(),
        44444,
        "2001:db8:cafe::1".parse().unwrap(),
        443,
        &[],
    );
    assert_eq!(
        parse_proxy_protocol(&v6_frame, ProxyProtocolMode::Auto),
        ProxyParseResult::Complete {
            header: ProxyHeader::Proxied {
                src_ip: IpAddr::V6("2001:db8:cafe::10".parse().unwrap()),
                src_port: 44444,
                dst_ip: IpAddr::V6("2001:db8:cafe::1".parse().unwrap()),
                dst_port: 443,
            },
            consumed: v6_frame.len(),
        }
    );

    // LOCAL command
    let mut local_frame = V2_SIG.to_vec();
    local_frame.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    assert_eq!(
        parse_proxy_protocol(&local_frame, ProxyProtocolMode::Auto),
        ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: 16,
        }
    );

    // UNSPEC family with PROXY cmd
    let mut unspec = V2_SIG.to_vec();
    unspec.extend_from_slice(&[0x21, 0x00, 0x00, 0x00]);
    assert_eq!(
        parse_proxy_protocol(&unspec, ProxyProtocolMode::V2),
        ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: 16,
        }
    );

    // UNIX family with PROXY cmd (216 payload bytes)
    let mut unix = V2_SIG.to_vec();
    unix.push(0x21);
    unix.push(0x31);
    unix.extend_from_slice(&216u16.to_be_bytes());
    unix.extend(std::iter::repeat_n(0u8, 216));
    assert_eq!(
        parse_proxy_protocol(&unix, ProxyProtocolMode::V2),
        ProxyParseResult::Complete {
            header: ProxyHeader::Local,
            consumed: 16 + 216,
        }
    );

    // Bad version
    let mut bad_ver = local_frame.clone();
    bad_ver[12] = 0x30;
    assert_eq!(
        parse_proxy_protocol(&bad_ver, ProxyProtocolMode::V2),
        ProxyParseResult::Invalid
    );

    // Bad INET length (< 12)
    let mut short_v4 = encode_v2_v4(Ipv4Addr::LOCALHOST, 1, Ipv4Addr::LOCALHOST, 2, &[]);
    short_v4[14] = 0;
    short_v4[15] = 8;
    assert_eq!(
        parse_proxy_protocol(&short_v4, ProxyProtocolMode::V2),
        ProxyParseResult::Invalid
    );

    // Oversized payload len > 4096
    let mut huge = V2_SIG.to_vec();
    huge.extend_from_slice(&[0x21, 0x11, 0x1f, 0xff]);
    assert_eq!(
        parse_proxy_protocol(&huge, ProxyProtocolMode::V2),
        ProxyParseResult::Invalid
    );

    // Mode mismatch
    assert_eq!(
        parse_proxy_protocol(&v6_frame, ProxyProtocolMode::V1),
        ProxyParseResult::Invalid
    );
    assert_eq!(
        parse_proxy_protocol(b"PROXY UNKNOWN\r\n", ProxyProtocolMode::V2),
        ProxyParseResult::Invalid
    );
    assert_eq!(
        parse_proxy_protocol(b"HTTP/1.1", ProxyProtocolMode::Auto),
        ProxyParseResult::Invalid
    );
}

proptest! {
    #[test]
    fn prop_arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        for mode in [ProxyProtocolMode::Off, ProxyProtocolMode::V1, ProxyProtocolMode::V2, ProxyProtocolMode::Auto] {
            let res = parse_proxy_protocol(&data, mode);
            if let ProxyParseResult::Complete { consumed, .. } = res {
                prop_assert!(consumed <= data.len());
            }
        }
    }

    #[test]
    fn prop_v1_and_v2_roundtrip(
        s0 in any::<u8>(), s1 in any::<u8>(), s2 in any::<u8>(), s3 in any::<u8>(),
        d0 in any::<u8>(), d1 in any::<u8>(), d2 in any::<u8>(), d3 in any::<u8>(),
        sp in any::<u16>(), dp in any::<u16>(),
        tail in proptest::collection::vec(any::<u8>(), 0..32)
    ) {
        let src = Ipv4Addr::new(s0, s1, s2, s3);
        let dst = Ipv4Addr::new(d0, d1, d2, d3);

        let mut v1 = format!("PROXY TCP4 {src} {dst} {sp} {dp}\r\n").into_bytes();
        let v1_len = v1.len();
        v1.extend_from_slice(&tail);
        prop_assert_eq!(
            parse_proxy_protocol(&v1, ProxyProtocolMode::Auto),
            ProxyParseResult::Complete {
                header: ProxyHeader::Proxied {
                    src_ip: IpAddr::V4(src),
                    src_port: sp,
                    dst_ip: IpAddr::V4(dst),
                    dst_port: dp,
                },
                consumed: v1_len,
            }
        );

        let mut v2 = encode_v2_v4(src, sp, dst, dp, &[]);
        let v2_len = v2.len();
        v2.extend_from_slice(&tail);
        prop_assert_eq!(
            parse_proxy_protocol(&v2, ProxyProtocolMode::Auto),
            ProxyParseResult::Complete {
                header: ProxyHeader::Proxied {
                    src_ip: IpAddr::V4(src),
                    src_port: sp,
                    dst_ip: IpAddr::V4(dst),
                    dst_port: dp,
                },
                consumed: v2_len,
            }
        );
    }
}
