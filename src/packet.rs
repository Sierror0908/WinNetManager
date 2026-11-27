use std::net::{Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy)]
pub struct ParsedIpv6Packet {
    #[allow(dead_code)]
    pub total_len: usize,
    pub proto: u8,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
}

impl ParsedIpv6Packet {
    #[inline]
    pub fn is_tcp_syn_only(&self) -> bool {
        self.proto == PROTO_TCP && (self.tcp_flags & 0x12) == 0x02
    }
}

/// Parse a base IPv6 packet (40-byte header) carrying TCP or UDP.
pub fn parse_ipv6_packet(data: &[u8]) -> Option<ParsedIpv6Packet> {
    if data.len() < 40 || (data[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let total_len = if payload_len == 0 {
        data.len()
    } else {
        (40 + payload_len).min(data.len())
    };
    let proto = data[6];
    let src_bytes: [u8; 16] = data[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = data[24..40].try_into().ok()?;
    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);

    match proto {
        PROTO_TCP => {
            if total_len < 60 {
                return None;
            }
            let src_port = u16::from_be_bytes([data[40], data[41]]);
            let dst_port = u16::from_be_bytes([data[42], data[43]]);
            let tcp_flags = data[53];
            Some(ParsedIpv6Packet {
                total_len,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
            })
        }
        PROTO_UDP => {
            if total_len < 48 {
                return None;
            }
            let src_port = u16::from_be_bytes([data[40], data[41]]);
            let dst_port = u16::from_be_bytes([data[42], data[43]]);
            Some(ParsedIpv6Packet {
                total_len,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags: 0,
            })
        }
        _ => None,
    }
}

/// Build an inbound IPv6 TCP RST+ACK packet in response to a blocked outbound IPv6 SYN
/// so dual-stack apps immediately fall back to IPv4 instead of waiting for SYN timeout.
pub fn build_tcp_rst_for_outbound_v6(
    syn_data: &[u8],
    parsed: &ParsedIpv6Packet,
) -> Option<Vec<u8>> {
    if parsed.proto != PROTO_TCP || syn_data.len() < 60 {
        return None;
    }
    let seq = u32::from_be_bytes([syn_data[44], syn_data[45], syn_data[46], syn_data[47]]);
    let ack_num = seq.wrapping_add(1);

    let mut buf = vec![0u8; 60];
    // IPv6 header (40 bytes)
    buf[0] = 0x60; // version 6
    buf[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload length = 20-byte TCP header
    buf[6] = PROTO_TCP;
    buf[7] = 64; // hop limit
    buf[8..24].copy_from_slice(&parsed.dst_ip.octets());
    buf[24..40].copy_from_slice(&parsed.src_ip.octets());

    // TCP header (20 bytes, RST | ACK)
    buf[40..42].copy_from_slice(&parsed.dst_port.to_be_bytes());
    buf[42..44].copy_from_slice(&parsed.src_port.to_be_bytes());
    buf[44..48].copy_from_slice(&0u32.to_be_bytes());
    buf[48..52].copy_from_slice(&ack_num.to_be_bytes());
    buf[52] = 0x50; // data offset = 5 (20 bytes)
    buf[53] = 0x14; // RST | ACK
    Some(buf)
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedIpv4Packet {
    pub ihl: usize,
    pub total_len: usize,
    pub is_lso: bool,
    pub proto: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub l4_hdr_len: usize,
}

impl ParsedIpv4Packet {
    #[inline]
    pub fn is_tcp_syn_only(&self) -> bool {
        self.proto == PROTO_TCP && (self.tcp_flags & 0x12) == 0x02
    }

    #[inline]
    pub fn payload_offset(&self) -> usize {
        self.ihl + self.l4_hdr_len
    }
}

pub fn parse_ipv4_packet(data: &[u8]) -> Option<ParsedIpv4Packet> {
    if data.len() < 20 {
        return None;
    }
    let version = data[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }

    let proto = data[9];
    let raw_total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    // Outbound TCP Large Send Offload (LSO/TSO) packets on Windows can have ip.Length == 0.
    let (total_len, is_lso) = if raw_total_len == 0 && proto == PROTO_TCP {
        (data.len(), true)
    } else if raw_total_len < ihl || raw_total_len > data.len() {
        return None;
    } else {
        (raw_total_len, false)
    };

    // Ignore IP fragments (MF bit or fragment offset != 0)
    let frag = u16::from_be_bytes([data[6], data[7]]);
    if (frag & 0x3fff) != 0 {
        return None;
    }

    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

    match proto {
        PROTO_TCP => {
            if total_len < ihl + 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
            let dst_port = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);
            let data_offset = ((data[ihl + 12] >> 4) as usize) * 4;
            if data_offset < 20 || total_len < ihl + data_offset {
                return None;
            }
            let tcp_flags = data[ihl + 13];
            Some(ParsedIpv4Packet {
                ihl,
                total_len,
                is_lso,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
                l4_hdr_len: data_offset,
            })
        }
        PROTO_UDP => {
            if total_len < ihl + 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
            let dst_port = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);
            Some(ParsedIpv4Packet {
                ihl,
                total_len,
                is_lso: false,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags: 0,
                l4_hdr_len: 8,
            })
        }
        _ => None,
    }
}

#[inline]
pub fn set_src_ipv4_port(data: &mut [u8], ihl: usize, ip: Ipv4Addr, port: u16) {
    data[12..16].copy_from_slice(&ip.octets());
    data[ihl..ihl + 2].copy_from_slice(&port.to_be_bytes());
}

#[inline]
pub fn set_dst_ipv4_port(data: &mut [u8], ihl: usize, ip: Ipv4Addr, port: u16) {
    data[16..20].copy_from_slice(&ip.octets());
    data[ihl + 2..ihl + 4].copy_from_slice(&port.to_be_bytes());
}

#[inline]
pub fn ensure_ipv4_total_len(data: &mut [u8]) {
    let len = data.len();
    if len >= 20 && len <= u16::MAX as usize && data[2] == 0 && data[3] == 0 {
        let bytes = (len as u16).to_be_bytes();
        data[2..4].copy_from_slice(&bytes);
    }
}

/// Build an inbound IPv4 + UDP packet (checksums left 0 for WinDivertHelperCalcChecksums)
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut buf = vec![0u8; total_len];
    // IPv4 header
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[6] = 0x00; // Allow fragmentation if needed on synthesized inbound UDP
    buf[8] = 64; // TTL
    buf[9] = PROTO_UDP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());

    // UDP header
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    buf[28..].copy_from_slice(payload);

    Some(buf)
}

/// Build an inbound TCP RST+ACK packet in response to a blocked outbound SYN
pub fn build_tcp_rst_for_outbound(syn_data: &[u8], parsed: &ParsedIpv4Packet) -> Option<Vec<u8>> {
    if parsed.proto != PROTO_TCP || syn_data.len() < parsed.ihl + 20 {
        return None;
    }
    let seq = u32::from_be_bytes([
        syn_data[parsed.ihl + 4],
        syn_data[parsed.ihl + 5],
        syn_data[parsed.ihl + 6],
        syn_data[parsed.ihl + 7],
    ]);
    let ack_num = seq.wrapping_add(1);

    let mut buf = vec![0u8; 40];
    // IPv4 header
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&40u16.to_be_bytes());
    buf[8] = 64;
    buf[9] = PROTO_TCP;
    buf[12..16].copy_from_slice(&parsed.dst_ip.octets());
    buf[16..20].copy_from_slice(&parsed.src_ip.octets());

    // TCP header (RST + ACK)
    buf[20..22].copy_from_slice(&parsed.dst_port.to_be_bytes());
    buf[22..24].copy_from_slice(&parsed.src_port.to_be_bytes());
    buf[24..28].copy_from_slice(&0u32.to_be_bytes());
    buf[28..32].copy_from_slice(&ack_num.to_be_bytes());
    buf[32] = 0x50; // data offset = 5 (20 bytes)
    buf[33] = 0x14; // RST | ACK
    buf[34..36].copy_from_slice(&0u16.to_be_bytes());

    Some(buf)
}

#[inline]
pub fn is_non_routable_or_lan(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        // 100.64.0.0/10 CGNAT / Tailscale
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 198.18.0.0/15 Clash Fake-IP / benchmark
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_mutate_udp_packet() {
        let mut pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            50000,
            Ipv4Addr::new(129, 226, 3, 47),
            80,
            b"hello",
        )
        .unwrap();
        let p = parse_ipv4_packet(&pkt).unwrap();
        assert_eq!(p.proto, PROTO_UDP);
        assert_eq!(p.src_port, 50000);
        assert_eq!(p.dst_port, 80);
        assert!(!p.is_lso);
        assert_eq!(&pkt[p.payload_offset()..p.total_len], b"hello");

        set_dst_ipv4_port(&mut pkt, p.ihl, Ipv4Addr::new(127, 0, 0, 1), 34121);
        let p2 = parse_ipv4_packet(&pkt).unwrap();
        assert_eq!(p2.dst_ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(p2.dst_port, 34121);
    }

    #[test]
    fn parse_lso_tcp_packet() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        // total_len = 0 (LSO)
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
        pkt[16..20].copy_from_slice(&[129, 226, 3, 47]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18; // PSH+ACK
        let p = parse_ipv4_packet(&pkt).unwrap();
        assert!(p.is_lso);
        assert_eq!(p.total_len, 40);
        ensure_ipv4_total_len(&mut pkt);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 40);
    }

    #[test]
    fn lan_and_fake_ip_detection() {
        assert!(is_non_routable_or_lan(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_non_routable_or_lan(Ipv4Addr::new(198, 18, 0, 6)));
        assert!(is_non_routable_or_lan(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_non_routable_or_lan(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_non_routable_or_lan(Ipv4Addr::new(0, 0, 0, 1)));
        assert!(!is_non_routable_or_lan(Ipv4Addr::new(129, 226, 3, 47)));
        assert!(!is_non_routable_or_lan(Ipv4Addr::new(101, 32, 104, 41)));
    }

    #[test]
    fn parse_ipv6_tcp_syn_and_build_rst() {
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60; // IPv6
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = PROTO_TCP;
        pkt[7] = 64;
        let src = Ipv6Addr::new(0x240e, 0x390, 1, 2, 3, 4, 5, 6);
        let dst = Ipv6Addr::new(0x2402, 0x4e00, 0x1013, 0xe500, 0, 0, 0, 1);
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&55000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&1000u32.to_be_bytes()); // seq
        pkt[52] = 0x50;
        pkt[53] = 0x02; // SYN

        let parsed = parse_ipv6_packet(&pkt).unwrap();
        assert!(parsed.is_tcp_syn_only());
        assert_eq!(parsed.src_port, 55000);
        assert_eq!(parsed.dst_port, 443);

        let rst = build_tcp_rst_for_outbound_v6(&pkt, &parsed).unwrap();
        let p_rst = parse_ipv6_packet(&rst).unwrap();
        assert_eq!(p_rst.src_ip, dst);
        assert_eq!(p_rst.dst_ip, src);
        assert_eq!(p_rst.src_port, 443);
        assert_eq!(p_rst.dst_port, 55000);
        assert_eq!(p_rst.tcp_flags, 0x14);
        assert_eq!(u32::from_be_bytes([rst[48], rst[49], rst[50], rst[51]]), 1001);
    }
}
