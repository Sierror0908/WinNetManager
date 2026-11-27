use crate::net_if::{bind_socket_to_interface, AdapterInfo};
use dashmap::{DashMap, DashSet};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

static DNS_TX_ID: AtomicU16 = AtomicU16::new(1);

#[derive(Debug, Clone)]
pub struct DnsCacheEntry {
    pub ips: Vec<Ipv4Addr>,
    pub expires_at: Instant,
}

#[inline]
pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

/// If `data` looks like the start of a TLS Handshake record, returns total expected record length
/// (5-byte TLS record header + record payload length), capped at 16 KB.
pub fn tls_expected_record_len(data: &[u8]) -> Option<usize> {
    if data.len() >= 5 && data[0] == 0x16 && data[1] == 0x03 {
        let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        Some((5 + rec_len).min(16 * 1024))
    } else {
        None
    }
}

/// Returns true if `data` starts like a plaintext HTTP/1.x request.
pub fn looks_like_http_request(data: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| data.starts_with(m))
}

/// Extract hostname from a TLS ClientHello (SNI extension 0x0000) or plaintext HTTP `Host:` header.
pub fn extract_hostname_from_initial_payload(data: &[u8]) -> Option<String> {
    extract_tls_sni(data).or_else(|| extract_http_host(data))
}

/// Parse TLS ClientHello SNI extension without external dependencies.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + rec_len).min(data.len());
    let mut pos = 5usize;

    // Handshake header: msg_type=0x01 (ClientHello), len(3)
    if pos + 4 > end || data[pos] != 0x01 {
        return None;
    }
    pos += 4;

    // Client version (2) + Random (32)
    if pos + 34 > end {
        return None;
    }
    pos += 34;

    // Session ID
    if pos + 1 > end {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }

    // Cipher suites
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > end {
        return None;
    }

    // Compression methods
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }

    // Extensions total length
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            if ext_len < 5 {
                return None;
            }
            let mut p = pos + 2; // skip server_name_list_length
            let sni_end = pos + ext_len;
            while p + 3 <= sni_end {
                let name_type = data[p];
                let name_len = u16::from_be_bytes([data[p + 1], data[p + 2]]) as usize;
                p += 3;
                if p + name_len > sni_end {
                    break;
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&data[p..p + name_len]).ok()?;
                    let host = s.trim().trim_end_matches('.');
                    if !host.is_empty() && host.parse::<Ipv4Addr>().is_err() {
                        return Some(host.to_ascii_lowercase());
                    }
                }
                p += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}

/// Extract hostname from a plaintext HTTP/1.x request's `Host:` header.
/// Slices strictly up to `\r\n\r\n` first so binary POST bodies never break UTF-8 parsing.
pub fn extract_http_host(data: &[u8]) -> Option<String> {
    if !looks_like_http_request(data) {
        return None;
    }
    let scan_limit = data.len().min(8192);
    let header_end = if let Some(pos) = data[..scan_limit].windows(4).position(|w| w == b"\r\n\r\n") {
        pos
    } else if let Some(last_crlf) = data[..scan_limit].windows(2).rposition(|w| w == b"\r\n") {
        // Only inspect complete CRLF-terminated lines so segmented `Host:` headers are never truncated
        last_crlf
    } else {
        return None;
    };
    let header_slice = &data[..header_end];
    let text = String::from_utf8_lossy(header_slice);
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = raw
                    .split(':')
                    .next()
                    .unwrap_or(raw)
                    .trim()
                    .trim_end_matches('.');
                if !host.is_empty() && host.parse::<Ipv4Addr>().is_err() {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Resolve a domain to one or more real public IPv4 addresses using UDP DNS strictly bound
/// to the physical NIC, honoring response TTL (clamped 30s..=600s).
pub async fn resolve_ipv4_direct_all(
    domain: &str,
    primary_dns: Ipv4Addr,
    adapter: &AdapterInfo,
    relay_udp_ports: &DashSet<u16>,
    cache: &DashMap<String, DnsCacheEntry>,
) -> Result<Vec<Ipv4Addr>, String> {
    let domain_lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = domain_lower.parse::<Ipv4Addr>() {
        return Ok(vec![ip]);
    }
    let now = Instant::now();
    if let Some(entry) = cache.get(&domain_lower) {
        if now < entry.expires_at && !entry.ips.is_empty() {
            return Ok(entry.ips.clone());
        }
    }

    let servers = if primary_dns == Ipv4Addr::new(119, 29, 29, 29) {
        vec![primary_dns, Ipv4Addr::new(223, 5, 5, 5)]
    } else {
        vec![primary_dns, Ipv4Addr::new(119, 29, 29, 29)]
    };

    let mut last_err = String::from("DNS 查询失败");
    for dns_ip in servers {
        match query_dns_a_over_adapter(&domain_lower, dns_ip, adapter, relay_udp_ports).await {
            Ok((ips, ttl_secs)) => {
                if cache.len() > 1024 {
                    cache.retain(|_, entry| now < entry.expires_at);
                }
                let ttl = ttl_secs.clamp(30, 600) as u64;
                cache.insert(
                    domain_lower,
                    DnsCacheEntry {
                        ips: ips.clone(),
                        expires_at: now + Duration::from_secs(ttl),
                    },
                );
                return Ok(ips);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Measure direct physical-NIC DNS resolution latency for diagnostics / Settings DNS test button.
pub async fn test_direct_dns_over_adapter(
    domain: &str,
    dns_ip: Ipv4Addr,
    adapter: &AdapterInfo,
) -> Result<(Ipv4Addr, u64), String> {
    let temp_ports = DashSet::new();
    let t0 = Instant::now();
    let (ips, _) = query_dns_a_over_adapter(domain, dns_ip, adapter, &temp_ports).await?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok((ips[0], elapsed_ms))
}

async fn query_dns_a_over_adapter(
    domain: &str,
    dns_ip: Ipv4Addr,
    adapter: &AdapterInfo,
    relay_udp_ports: &DashSet<u16>,
) -> Result<(Vec<Ipv4Addr>, u32), String> {
    let tx_id = DNS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let query = build_dns_a_query(tx_id, domain)?;

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("创建直连 DNS socket 失败: {e}"))?;
    bind_socket_to_interface(&sock, adapter)?;
    let bound_port = sock
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket_ipv4())
        .map(|a| a.port())
        .ok_or_else(|| "无法获取直连 DNS 本地端口".to_string())?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("设置直连 DNS 非阻塞失败: {e}"))?;

    relay_udp_ports.insert(bound_port);
    let std_udp: std::net::UdpSocket = sock.into();
    let udp = match UdpSocket::from_std(std_udp) {
        Ok(u) => u,
        Err(e) => {
            relay_udp_ports.remove(&bound_port);
            return Err(format!("转换直连 DNS UdpSocket 失败: {e}"));
        }
    };

    let target = SocketAddr::V4(SocketAddrV4::new(dns_ip, 53));
    let res = async {
        udp.send_to(&query, target)
            .await
            .map_err(|e| format!("发送 DNS 查询失败: {e}"))?;
        let mut resp = [0u8; 1500];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut resp))
            .await
            .map_err(|_| format!("DNS {dns_ip} 解析 {domain} 超时"))?
            .map_err(|e| format!("接收 DNS 响应失败: {e}"))?;
        parse_dns_a_response_all(&resp[..n], tx_id)
            .ok_or_else(|| format!("DNS {dns_ip} 未返回有效 IPv4 记录: {domain}"))
    }
    .await;

    relay_udp_ports.remove(&bound_port);
    res
}

pub fn build_dns_a_query(tx_id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("域名格式无效: {domain}"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

/// Parse all non-fake IPv4 A records and the minimum TTL from a DNS response.
pub fn parse_dns_a_response_all(data: &[u8], expected_tx_id: u16) -> Option<(Vec<Ipv4Addr>, u32)> {
    if data.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([data[0], data[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos)?;
        pos = pos.checked_add(4)?;
        if pos > data.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = skip_dns_name(data, pos)?;
        if pos + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        let rdlength = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > data.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(data[pos], data[pos + 1], data[pos + 2], data[pos + 3]);
            if !ip.is_unspecified() && !is_fake_ip(ip) && !ips.contains(&ip) {
                ips.push(ip);
                min_ttl = min_ttl.min(ttl);
            }
        }
        pos += rdlength;
    }

    if ips.is_empty() {
        None
    } else {
        Some((ips, if min_ttl == u32::MAX { 60 } else { min_ttl }))
    }
}

fn skip_dns_name(data: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < data.len() {
        let len = data[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if pos + 2 <= data.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_host_extraction_works_with_binary_body() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: pan.baidu.com:80\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(extract_http_host(req).as_deref(), Some("pan.baidu.com"));

        // Binary POST body after \r\n\r\n must NOT break Host extraction
        let mut post = b"POST /upload HTTP/1.1\r\nHost: up.weixin.qq.com\r\nContent-Length: 4\r\n\r\n".to_vec();
        post.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]);
        assert_eq!(extract_http_host(&post).as_deref(), Some("up.weixin.qq.com"));

        let req_ip = b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n";
        assert_eq!(extract_http_host(req_ip), None);
    }

    #[test]
    fn tls_sni_extraction_works() {
        let host = b"dldir1.qq.com";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1);
        hello.push(0);
        hello.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hl = hello.len();
        hs.extend_from_slice(&[((hl >> 16) & 0xff) as u8, ((hl >> 8) & 0xff) as u8, (hl & 0xff) as u8]);
        hs.extend_from_slice(&hello);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(tls_expected_record_len(&rec), Some(rec.len()));
        assert_eq!(extract_tls_sni(&rec).as_deref(), Some("dldir1.qq.com"));
    }

    #[test]
    fn dns_query_and_multi_record_response_parse_works() {
        let q = build_dns_a_query(0x1234, "example.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        // Record 1: 93.184.216.34, TTL 120
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);
        // Record 2: 93.184.216.35, TTL 45
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&45u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 35]);

        let (ips, ttl) = parse_dns_a_response_all(&resp, 0x1234).unwrap();
        assert_eq!(
            ips,
            vec![Ipv4Addr::new(93, 184, 216, 34), Ipv4Addr::new(93, 184, 216, 35)]
        );
        assert_eq!(ttl, 45);
    }

    #[test]
    fn http_host_does_not_truncate_segmented_host_header() {
        let partial = b"GET /file.zip HTTP/1.1\r\nHost: dldir1.q";
        assert_eq!(extract_http_host(partial), None);
        let complete = b"GET /file.zip HTTP/1.1\r\nHost: dldir1.qq.com\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(extract_http_host(complete).as_deref(), Some("dldir1.qq.com"));
    }
}
