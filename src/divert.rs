use crate::{
    config::{CompiledRules, RuleAction},
    packet::{
        build_tcp_rst_for_outbound, build_tcp_rst_for_outbound_v6, ensure_ipv4_total_len,
        is_non_routable_or_lan, parse_ipv4_packet, parse_ipv6_packet, set_dst_ipv4_port,
        set_src_ipv4_port, PROTO_TCP, PROTO_UDP,
    },
    proc_map::ProcessMapper,
    relay::{RelayContext, TcpNatEntry, TcpNatKey, UdpOutboundPacket},
};
use std::{
    ffi::CString,
    sync::{
        atomic::{AtomicBool, AtomicIsize, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use windivert::prelude::*;
use windivert_sys::{address::WINDIVERT_ADDRESS, ChecksumFlags};
use windows::Win32::Foundation::HANDLE;

// Single-packet recv avoids WinDivertRecvEx multi-packet LSO (ip.Length == 0) boundary ambiguity.
const BATCH_MAX: usize = 1;
const BATCH_BUF_BYTES: usize = 65536;
const CONSECUTIVE_ERR_FAILSAFE: u64 = 120;

pub type LogSink = Arc<dyn Fn(String) + Send + Sync>;

pub struct DiverterHandle {
    stop: Arc<AtomicBool>,
    raw_handle: Arc<AtomicIsize>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl DiverterHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let h = self.raw_handle.load(Ordering::SeqCst);
        if h != 0 {
            unsafe {
                let _ = windivert_sys::WinDivertShutdown(HANDLE(h), WinDivertShutdownMode::Both);
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Translate raw WinDivert OS error codes into actionable Chinese diagnostics (including HVCI & Error 1072).
pub fn translate_windivert_os_error(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(5) => "权限不足 (Error 5)：请以管理员身份运行 WinNet Manager".into(),
        Some(2) | Some(3) => {
            "找不到驱动文件 (Error 2/3)：请确认 WinDivert.dll 与 WinDivert64.sys 位于 WinNetManager.exe 同目录"
                .into()
        }
        Some(577) | Some(1275) => {
            "WinDivert 内核驱动被系统拦截 (Error 577/1275)：可能与 Windows 安全中心「内存完整性 (HVCI)」或杀毒软件/反作弊驱动冲突"
                .into()
        }
        Some(1072) => {
            "WinDivert 服务处于「待删除」状态 (Error 1072)：通常由其他工具强制删除驱动引起，重启电脑即可恢复"
                .into()
        }
        _ => format!("WinDivert 驱动打开失败: {err}"),
    }
}

/// Build the WinDivert NETWORK-layer kernel filter.
///
/// - When `tun_if_indices` is `Some(indices)` (safe TUN-only mode), IPv4 outbound capture is
///   strictly restricted to `ifIdx == ...` of TUN virtual adapters.
/// - When `allow_fake_ip_tcp` is `true`, TCP traffic to `198.18.0.0/15` is allowed through for SNI/Host bypass.
/// - When `block_bypassed_ipv6` is `true`, outbound global IPv6 TCP SYN & UDP are inspected so
///   `bypass_tun` processes immediately fall back to IPv4 bypass while all other apps pass untouched.
pub fn build_kernel_filter(
    relay_tcp_port: u16,
    tun_if_indices: Option<&[u32]>,
    allow_fake_ip_tcp: bool,
    block_bypassed_ipv6: bool,
) -> String {
    let iface_clause = match tun_if_indices {
        Some(list) if !list.is_empty() => {
            let parts: Vec<String> = list.iter().map(|idx| format!("ifIdx == {idx}")).collect();
            format!(" and ({})", parts.join(" or "))
        }
        _ => String::new(),
    };

    let fake_ip_clause = if allow_fake_ip_tcp {
        "and (tcp or ip.DstAddr < 198.18.0.0 or ip.DstAddr > 198.19.255.255)"
    } else {
        "and (ip.DstAddr < 198.18.0.0 or ip.DstAddr > 198.19.255.255)"
    };

    let ipv6_clause = if block_bypassed_ipv6 {
        format!(
            " or (outbound and !impostor and !loopback and ipv6 and ((tcp and tcp.Syn and !tcp.Ack) or udp){iface_clause} \
              and ipv6.DstAddr >= 2000:: and ipv6.DstAddr <= 3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)"
        )
    } else {
        String::new()
    };

    format!(
        "(outbound and !impostor and !loopback and !fragment and ip and (tcp or udp){iface_clause} \
          and ip.DstAddr >= 1.0.0.0 \
          and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) \
          and (ip.DstAddr < 100.64.0.0 or ip.DstAddr > 100.127.255.255) \
          and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) \
          and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) \
          and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) \
          and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) \
          {fake_ip_clause} \
          and ip.DstAddr < 224.0.0.0) \
         or (loopback and !impostor and ip and tcp and tcp.SrcPort == {relay_tcp_port}){ipv6_clause}"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_network_diverter(
    relay_tcp_port: u16,
    tun_if_indices: Option<Vec<u32>>,
    allow_fake_ip_tcp: bool,
    block_bypassed_ipv6: bool,
    ctx: RelayContext,
    proc_map: Arc<ProcessMapper>,
    rules: Arc<RwLock<CompiledRules>>,
    udp_tx: mpsc::Sender<UdpOutboundPacket>,
    log_sink: LogSink,
    failsafe_triggered: Arc<AtomicBool>,
) -> Result<DiverterHandle, String> {
    let filter_str = build_kernel_filter(
        relay_tcp_port,
        tun_if_indices.as_deref(),
        allow_fake_ip_tcp,
        block_bypassed_ipv6,
    );
    let c_filter = CString::new(filter_str.clone()).map_err(|e| e.to_string())?;

    let raw_h = unsafe {
        windivert_sys::WinDivertOpen(
            c_filter.as_ptr(),
            WinDivertLayer::Network,
            0,
            WinDivertFlags::new(),
        )
    };
    if raw_h.is_invalid() {
        return Err(translate_windivert_os_error(&std::io::Error::last_os_error()));
    }

    unsafe {
        let _ = windivert_sys::WinDivertSetParam(raw_h, WinDivertParam::QueueLength, 16384);
        let _ =
            windivert_sys::WinDivertSetParam(raw_h, WinDivertParam::QueueSize, 32 * 1024 * 1024);
        let _ = windivert_sys::WinDivertSetParam(raw_h, WinDivertParam::QueueTime, 4000);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let raw_handle = Arc::new(AtomicIsize::new(raw_h.0));

    let stop_c = Arc::clone(&stop);
    let raw_c = Arc::clone(&raw_handle);

    let join = std::thread::Builder::new()
        .name("windivert-network".into())
        .spawn(move || {
            let handle = HANDLE(raw_h.0);
            let self_pid = proc_map.self_pid();
            let mut buf = vec![0u8; BATCH_BUF_BYTES];
            let mut addrs = vec![WINDIVERT_ADDRESS::default(); BATCH_MAX];
            let mut send_err_count = 0u64;
            let mut consecutive_send_errs = 0u64;
            let mut last_prune = Instant::now();

            while !stop_c.load(Ordering::Relaxed) {
                let mut recv_len = 0u32;
                let mut addr_len = (BATCH_MAX * std::mem::size_of::<WINDIVERT_ADDRESS>()) as u32;

                let ok = unsafe {
                    windivert_sys::WinDivertRecvEx(
                        handle,
                        buf.as_mut_ptr() as *mut _,
                        buf.len() as u32,
                        &mut recv_len,
                        0,
                        addrs.as_mut_ptr(),
                        &mut addr_len,
                        std::ptr::null_mut(),
                    )
                };
                if !ok.as_bool() {
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }

                let total_bytes = recv_len as usize;
                let pkt_count = (addr_len as usize) / std::mem::size_of::<WINDIVERT_ADDRESS>();
                if total_bytes == 0 || pkt_count == 0 {
                    continue;
                }

                if last_prune.elapsed() >= Duration::from_secs(15) {
                    proc_map.prune_caches();
                    last_prune = Instant::now();
                }

                let mut offset = 0usize;
                for i in 0..pkt_count {
                    if offset >= total_bytes {
                        break;
                    }
                    let pkt_len = if i + 1 == pkt_count {
                        total_bytes - offset
                    } else {
                        packet_len_in_batch(&buf[offset..total_bytes])
                    };
                    if pkt_len == 0 || offset + pkt_len > total_bytes {
                        // Safety fallback: re-inject remainder verbatim and stop parsing this batch
                        let rem = &mut buf[offset..total_bytes];
                        let mut a = addrs[i];
                        reinject_passthrough(
                            handle,
                            rem,
                            &mut a,
                            false,
                            0,
                            &ctx,
                            &mut send_err_count,
                            &mut consecutive_send_errs,
                            &log_sink,
                        );
                        break;
                    }

                    let pkt_slice = &mut buf[offset..offset + pkt_len];
                    offset += pkt_len;
                    let mut addr = addrs[i];

                    ctx.stats.packets_diverted.fetch_add(1, Ordering::Relaxed);

                    process_single_packet(
                        handle,
                        pkt_slice,
                        &mut addr,
                        relay_tcp_port,
                        allow_fake_ip_tcp,
                        block_bypassed_ipv6,
                        self_pid,
                        &ctx,
                        &proc_map,
                        &rules,
                        &udp_tx,
                        &mut send_err_count,
                        &mut consecutive_send_errs,
                        &log_sink,
                    );

                    if consecutive_send_errs >= CONSECUTIVE_ERR_FAILSAFE {
                        log_sink(format!(
                            "ERROR: 连续 {consecutive_send_errs} 次 WinDivertSend 失败，疑似与其他安全软件/WFP 驱动冲突，已触发断网保护自动暂停！"
                        ));
                        failsafe_triggered.store(true, Ordering::SeqCst);
                        stop_c.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }

            unsafe {
                let _ = windivert_sys::WinDivertClose(handle);
            }
            raw_c.store(0, Ordering::SeqCst);
        })
        .map_err(|e| format!("启动网络分流线程失败: {e}"))?;

    Ok(DiverterHandle {
        stop,
        raw_handle,
        join: Some(join),
    })
}

/// Extract the exact length of the first packet in a contiguous WinDivertRecvEx batch.
#[inline]
fn packet_len_in_batch(slice: &[u8]) -> usize {
    if slice.len() < 20 {
        return 0;
    }
    let version = slice[0] >> 4;
    if version == 4 {
        let len = u16::from_be_bytes([slice[2], slice[3]]) as usize;
        if len >= 20 && len <= slice.len() {
            len
        } else {
            // LSO packet (ip.Length == 0) cannot be split safely inside a multi-packet batch;
            // return 0 so caller uses the passthrough safety fallback without concatenating peers.
            0
        }
    } else if version == 6 && slice.len() >= 40 {
        let payload_len = u16::from_be_bytes([slice[4], slice[5]]) as usize;
        let len = 40 + payload_len;
        if len <= slice.len() {
            len
        } else {
            slice.len()
        }
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn process_single_packet(
    handle: HANDLE,
    pkt_slice: &mut [u8],
    addr: &mut WINDIVERT_ADDRESS,
    relay_tcp_port: u16,
    allow_fake_ip_tcp: bool,
    block_bypassed_ipv6: bool,
    self_pid: u32,
    ctx: &RelayContext,
    proc_map: &ProcessMapper,
    rules: &RwLock<CompiledRules>,
    udp_tx: &mpsc::Sender<UdpOutboundPacket>,
    send_err_count: &mut u64,
    consecutive_send_errs: &mut u64,
    log_sink: &LogSink,
) {
    // Handle IPv6 fallback-to-IPv4 for bypassed processes when enabled
    if block_bypassed_ipv6 && !pkt_slice.is_empty() && (pkt_slice[0] >> 4) == 6 {
        if let Some(p6) = parse_ipv6_packet(pkt_slice) {
            let pid_opt = if p6.proto == PROTO_TCP {
                proc_map.lookup_tcp_pid(std::net::Ipv4Addr::UNSPECIFIED, p6.src_port)
            } else {
                proc_map.lookup_udp_pid(std::net::Ipv4Addr::UNSPECIFIED, p6.src_port)
            };
            if let Some(pid) = pid_opt {
                if pid != self_pid {
                    let (proc_name, proc_path_lower) = proc_map.get_process_info_fast(pid);
                    let action = rules.read().ok().and_then(|r| {
                        r.match_ipv6_packet_lower(
                            &proc_name,
                            &proc_path_lower,
                            p6.proto,
                            p6.dst_port,
                        )
                    });
                    if matches!(action, Some(RuleAction::BypassTun) | Some(RuleAction::Block)) {
                        ctx.stats
                            .ipv6_fallback_blocked
                            .fetch_add(1, Ordering::Relaxed);
                        if p6.is_tcp_syn_only() {
                            if let Some(mut rst_raw) = build_tcp_rst_for_outbound_v6(pkt_slice, &p6) {
                                let mut rst_addr = *addr;
                                rst_addr.set_outbound(false);
                                rst_addr.set_loopback(false);
                                rst_addr.set_impostor(false);
                                let _ = calc_checksums(&mut rst_raw, &mut rst_addr);
                                raw_send(
                                    handle,
                                    &rst_raw,
                                    &rst_addr,
                                    ctx,
                                    send_err_count,
                                    consecutive_send_errs,
                                    log_sink,
                                );
                            }
                        }
                        // Drop outbound IPv6 packet so app immediately falls back to IPv4 bypass
                        return;
                    }
                }
            }
        }
        let v6_proto = if pkt_slice.len() >= 7 { pkt_slice[6] } else { 0 };
        reinject_passthrough(
            handle,
            pkt_slice,
            addr,
            false,
            v6_proto,
            ctx,
            send_err_count,
            consecutive_send_errs,
            log_sink,
        );
        return;
    }

    let Some(parsed) = parse_ipv4_packet(pkt_slice) else {
        reinject_passthrough(
            handle,
            pkt_slice,
            addr,
            false,
            0,
            ctx,
            send_err_count,
            consecutive_send_errs,
            log_sink,
        );
        return;
    };

    // 1. O(1) pass-through for relay's own outbound connections (defense-in-depth for AllInterfaces mode)
    if parsed.proto == PROTO_TCP && ctx.relay_outbound_tcp_ports.contains(&parsed.src_port) {
        reinject_passthrough(
            handle,
            pkt_slice,
            addr,
            parsed.is_lso,
            PROTO_TCP,
            ctx,
            send_err_count,
            consecutive_send_errs,
            log_sink,
        );
        return;
    }
    if parsed.proto == PROTO_UDP && ctx.relay_outbound_udp_ports.contains(&parsed.src_port) {
        reinject_passthrough(
            handle,
            pkt_slice,
            addr,
            false,
            PROTO_UDP,
            ctx,
            send_err_count,
            consecutive_send_errs,
            log_sink,
        );
        return;
    }

    // 2. Relay -> App (reverse NAT from local relay_tcp_port back to original server IP:port)
    if parsed.proto == PROTO_TCP && parsed.src_port == relay_tcp_port {
        let key = TcpNatKey {
            client_ip: parsed.dst_ip,
            client_port: parsed.dst_port,
        };
        if let Some(nat) = ctx.tcp_nat.get(&key) {
            set_src_ipv4_port(pkt_slice, parsed.ihl, nat.orig_dst_ip, nat.orig_dst_port);
            if parsed.is_lso {
                ensure_ipv4_total_len(pkt_slice);
            }
            addr.set_outbound(false);
            addr.set_loopback(false);
            addr.set_impostor(false);
            addr.union_field.Network.interface_id = nat.orig_if_idx;
            addr.union_field.Network.subinterface_id = nat.orig_sub_if_idx;
            let _ = calc_checksums(pkt_slice, addr);
            ctx.stats.packets_redirected.fetch_add(1, Ordering::Relaxed);
            raw_send(
                handle,
                pkt_slice,
                addr,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
        } else {
            reinject_passthrough(
                handle,
                pkt_slice,
                addr,
                parsed.is_lso,
                PROTO_TCP,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
        }
        return;
    }

    // 3. Defense-in-depth skip for relay target or non-routable destinations
    let skip_non_routable = if allow_fake_ip_tcp
        && parsed.proto == PROTO_TCP
        && crate::sni_dns::is_fake_ip(parsed.dst_ip)
    {
        false
    } else {
        is_non_routable_or_lan(parsed.dst_ip)
    };
    if parsed.dst_port == relay_tcp_port || skip_non_routable {
        reinject_passthrough(
            handle,
            pkt_slice,
            addr,
            parsed.is_lso,
            parsed.proto,
            ctx,
            send_err_count,
            consecutive_send_errs,
            log_sink,
        );
        return;
    }

    // 4. App -> Remote handling
    if parsed.proto == PROTO_TCP {
        let key = TcpNatKey {
            client_ip: parsed.src_ip,
            client_port: parsed.src_port,
        };

        // Existing redirected TCP flow — verify destination matches to prevent port-reuse hijack!
        if let Some(nat) = ctx.tcp_nat.get(&key) {
            let same_dest =
                nat.orig_dst_ip == parsed.dst_ip && nat.orig_dst_port == parsed.dst_port;
            if same_dest && !(parsed.is_tcp_syn_only() && nat.closed_at.is_some()) {
                set_dst_ipv4_port(pkt_slice, parsed.ihl, parsed.src_ip, relay_tcp_port);
                if parsed.is_lso {
                    ensure_ipv4_total_len(pkt_slice);
                }
                addr.set_outbound(false);
                addr.set_loopback(false);
                addr.set_impostor(false);
                let _ = calc_checksums(pkt_slice, addr);
                ctx.stats.packets_redirected.fetch_add(1, Ordering::Relaxed);
                raw_send(
                    handle,
                    pkt_slice,
                    addr,
                    ctx,
                    send_err_count,
                    consecutive_send_errs,
                    log_sink,
                );
                return;
            }
        }

        // Only classify brand new TCP SYN packets
        if !parsed.is_tcp_syn_only() {
            reinject_passthrough(
                handle,
                pkt_slice,
                addr,
                parsed.is_lso,
                PROTO_TCP,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
            return;
        }

        // Note: Do NOT use pass_port_cache for TCP SYN packets.
        // TCP SYN only happens once per connection, so caching ephemeral src_port for 30s
        // gives near-zero benefit while risking misclassification on rapid port reuse.

        let Some(pid) = proc_map.lookup_tcp_pid(parsed.src_ip, parsed.src_port) else {
            reinject_passthrough(
                handle,
                pkt_slice,
                addr,
                parsed.is_lso,
                PROTO_TCP,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
            return;
        };

        if pid == self_pid {
            reinject_passthrough(
                handle,
                pkt_slice,
                addr,
                parsed.is_lso,
                PROTO_TCP,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
            return;
        }

        let (proc_name, proc_path_lower) = proc_map.get_process_info_fast(pid);
        let (action, rule_name) = match rules.read() {
            Ok(r) => {
                let (a, rn) = r.match_packet_lower(
                    &proc_name,
                    &proc_path_lower,
                    PROTO_TCP,
                    parsed.dst_ip,
                    parsed.dst_port,
                );
                (a, rn.map(|s| s.to_string()))
            }
            Err(_) => (RuleAction::Pass, None),
        };

        match action {
            RuleAction::Pass => {
                if rule_name.is_some() {
                    ctx.stats.total_passed.fetch_add(1, Ordering::Relaxed);
                    ctx.stats.record_rule_hit(rule_name.as_deref());
                }
                reinject_passthrough(
                    handle,
                    pkt_slice,
                    addr,
                    parsed.is_lso,
                    PROTO_TCP,
                    ctx,
                    send_err_count,
                    consecutive_send_errs,
                    log_sink,
                );
            }
            RuleAction::Block => {
                ctx.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                ctx.stats.record_rule_hit(rule_name.as_deref());
                ctx.stats.record_event_only(
                    pid,
                    proc_name,
                    "TCP",
                    parsed.src_ip,
                    parsed.src_port,
                    parsed.dst_ip,
                    parsed.dst_port,
                    "block",
                    rule_name.as_deref(),
                    "blocked_rst",
                );
                if let Some(mut rst_raw) = build_tcp_rst_for_outbound(pkt_slice, &parsed) {
                    let mut rst_addr = *addr;
                    rst_addr.set_outbound(false);
                    rst_addr.set_loopback(false);
                    rst_addr.set_impostor(false);
                    let _ = calc_checksums(&mut rst_raw, &mut rst_addr);
                    raw_send(
                        handle,
                        &rst_raw,
                        &rst_addr,
                        ctx,
                        send_err_count,
                        consecutive_send_errs,
                        log_sink,
                    );
                }
            }
            RuleAction::BypassTun => {
                ctx.stats.record_rule_hit(rule_name.as_deref());
                let conn_id = ctx.stats.open_conn(
                    pid,
                    proc_name,
                    "TCP",
                    parsed.src_ip,
                    parsed.src_port,
                    parsed.dst_ip,
                    parsed.dst_port,
                    "bypass_tun",
                    rule_name.as_deref(),
                );
                ctx.stats
                    .total_bypassed_tcp
                    .fetch_add(1, Ordering::Relaxed);

                let (orig_if, orig_sub_if) = unsafe {
                    (
                        addr.union_field.Network.interface_id,
                        addr.union_field.Network.subinterface_id,
                    )
                };

                ctx.tcp_nat.insert(
                    key,
                    TcpNatEntry {
                        orig_dst_ip: parsed.dst_ip,
                        orig_dst_port: parsed.dst_port,
                        orig_if_idx: orig_if,
                        orig_sub_if_idx: orig_sub_if,
                        conn_id,
                        created_at: Instant::now(),
                        accepted: false,
                        closed_at: None,
                    },
                );

                set_dst_ipv4_port(pkt_slice, parsed.ihl, parsed.src_ip, relay_tcp_port);
                if parsed.is_lso {
                    ensure_ipv4_total_len(pkt_slice);
                }
                addr.set_outbound(false);
                addr.set_loopback(false);
                addr.set_impostor(false);
                let _ = calc_checksums(pkt_slice, addr);
                ctx.stats.packets_redirected.fetch_add(1, Ordering::Relaxed);
                raw_send(
                    handle,
                    pkt_slice,
                    addr,
                    ctx,
                    send_err_count,
                    consecutive_send_errs,
                    log_sink,
                );
            }
        }
    } else if parsed.proto == PROTO_UDP {
        // Short-TTL fast pass cache (5s) for non-targeted processes (DNS, QUIC, proxy core)
        // while keeping the UDP ephemeral port-reuse misclassification window tiny.
        if let Some(ts) = proc_map.pass_port_cache.get(&(PROTO_UDP, parsed.src_port)) {
            if ts.elapsed() < Duration::from_secs(5) {
                reinject_passthrough(
                    handle,
                    pkt_slice,
                    addr,
                    false,
                    PROTO_UDP,
                    ctx,
                    send_err_count,
                    consecutive_send_errs,
                    log_sink,
                );
                return;
            }
        }

        let Some(pid) = proc_map.lookup_udp_pid(parsed.src_ip, parsed.src_port) else {
            reinject_passthrough(
                handle,
                pkt_slice,
                addr,
                false,
                PROTO_UDP,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
            return;
        };
        if pid == self_pid {
            reinject_passthrough(
                handle,
                pkt_slice,
                addr,
                false,
                PROTO_UDP,
                ctx,
                send_err_count,
                consecutive_send_errs,
                log_sink,
            );
            return;
        }

        let (proc_name, proc_path_lower) = proc_map.get_process_info_fast(pid);
        let (action, rule_name, can_cache_pass) = match rules.read() {
            Ok(r) => {
                let has_special = r.has_non_pass_rule_lower(&proc_name, &proc_path_lower);
                let (a, rn) = r.match_packet_lower(
                    &proc_name,
                    &proc_path_lower,
                    PROTO_UDP,
                    parsed.dst_ip,
                    parsed.dst_port,
                );
                (a, rn.map(|s| s.to_string()), !has_special)
            }
            Err(_) => (RuleAction::Pass, None, false),
        };

        if can_cache_pass {
            proc_map
                .pass_port_cache
                .insert((PROTO_UDP, parsed.src_port), Instant::now());
        }

        match action {
            RuleAction::Pass => {
                reinject_passthrough(
                    handle,
                    pkt_slice,
                    addr,
                    false,
                    PROTO_UDP,
                    ctx,
                    send_err_count,
                    consecutive_send_errs,
                    log_sink,
                );
            }
            RuleAction::Block => {
                ctx.stats.total_blocked.fetch_add(1, Ordering::Relaxed);
                ctx.stats.record_rule_hit(rule_name.as_deref());
                ctx.stats.record_event_only(
                    pid,
                    proc_name,
                    "UDP",
                    parsed.src_ip,
                    parsed.src_port,
                    parsed.dst_ip,
                    parsed.dst_port,
                    "block",
                    rule_name.as_deref(),
                    "dropped",
                );
            }
            RuleAction::BypassTun => {
                ctx.stats.record_rule_hit(rule_name.as_deref());
                let (if_idx, sub_if_idx) = unsafe {
                    (
                        addr.union_field.Network.interface_id,
                        addr.union_field.Network.subinterface_id,
                    )
                };
                let payload = pkt_slice[parsed.payload_offset()..parsed.total_len].to_vec();
                let msg = UdpOutboundPacket {
                    client_ip: parsed.src_ip,
                    client_port: parsed.src_port,
                    dst_ip: parsed.dst_ip,
                    dst_port: parsed.dst_port,
                    if_idx,
                    sub_if_idx,
                    pid,
                    process: proc_name,
                    rule_name: rule_name.unwrap_or_else(|| "-".into()),
                    payload,
                };
                if udp_tx.try_send(msg).is_ok() {
                    ctx.stats.packets_redirected.fetch_add(1, Ordering::Relaxed);
                } else {
                    // Fail-open if UDP channel is momentarily full
                    reinject_passthrough(
                        handle,
                        pkt_slice,
                        addr,
                        false,
                        PROTO_UDP,
                        ctx,
                        send_err_count,
                        consecutive_send_errs,
                        log_sink,
                    );
                }
            }
        }
    } else {
        reinject_passthrough(
            handle,
            pkt_slice,
            addr,
            false,
            parsed.proto,
            ctx,
            send_err_count,
            consecutive_send_errs,
            log_sink,
        );
    }
}

/// Re-inject a pass-through packet safely, recalculating offloaded/partial checksums when needed
/// so Wintun / gVisor / NIC drivers never silently drop re-injected packets.
#[inline]
#[allow(clippy::too_many_arguments)]
fn reinject_passthrough(
    handle: HANDLE,
    pkt: &mut [u8],
    addr: &mut WINDIVERT_ADDRESS,
    is_lso: bool,
    proto: u8,
    ctx: &RelayContext,
    err_count: &mut u64,
    consecutive_errs: &mut u64,
    log_sink: &LogSink,
) {
    let needs_checksum = !is_lso
        && ((!addr.ipv6() && !addr.ipchecksum())
            || (proto == PROTO_TCP && !addr.tcpchecksum())
            || (proto == PROTO_UDP && !addr.udpchecksum()));
    if needs_checksum && calc_checksums(pkt, addr) {
        ctx.stats.checksums_fixed.fetch_add(1, Ordering::Relaxed);
    }
    ctx.stats.packets_passthrough.fetch_add(1, Ordering::Relaxed);
    raw_send(
        handle,
        pkt,
        addr,
        ctx,
        err_count,
        consecutive_errs,
        log_sink,
    );
}

#[inline]
fn calc_checksums(pkt: &mut [u8], addr: &mut WINDIVERT_ADDRESS) -> bool {
    unsafe {
        windivert_sys::WinDivertHelperCalcChecksums(
            pkt.as_mut_ptr() as *mut _,
            pkt.len() as u32,
            addr,
            ChecksumFlags::new(),
        )
        .as_bool()
    }
}

#[inline]
fn raw_send(
    handle: HANDLE,
    pkt: &[u8],
    addr: &WINDIVERT_ADDRESS,
    ctx: &RelayContext,
    err_count: &mut u64,
    consecutive_errs: &mut u64,
    log_sink: &LogSink,
) {
    let mut sent = 0u32;
    let ok = unsafe {
        windivert_sys::WinDivertSend(
            handle,
            pkt.as_ptr() as *const _,
            pkt.len() as u32,
            &mut sent,
            addr,
        )
    };
    if ok.as_bool() {
        *consecutive_errs = 0;
    } else {
        *err_count += 1;
        *consecutive_errs += 1;
        ctx.stats.send_errors.fetch_add(1, Ordering::Relaxed);
        if *err_count <= 5 || (*err_count % 200 == 0) {
            let os_err = std::io::Error::last_os_error();
            log_sink(format!(
                "WARN: WinDivertSend 失败 (累计 {} 次): {os_err}",
                *err_count
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build_ipv4_udp_packet;
    use std::net::Ipv4Addr;

    fn assert_filter_compiles(filter: &str) {
        let f = CString::new(filter).unwrap();
        let mut obj = vec![0i8; 4096];
        let mut err_str: *const i8 = std::ptr::null();
        let mut err_pos: u32 = 0;
        let ok = unsafe {
            windivert_sys::WinDivertHelperCompileFilter(
                f.as_ptr(),
                WinDivertLayer::Network,
                obj.as_mut_ptr(),
                obj.len() as u32,
                &mut err_str,
                &mut err_pos,
            )
        };
        assert!(ok.as_bool(), "WinDivert filter syntax error at pos {err_pos}: {filter}");
    }

    fn eval_filter(filter: &str, pkt: &[u8], addr: &WINDIVERT_ADDRESS) -> bool {
        let f = CString::new(filter).unwrap();
        unsafe {
            windivert_sys::WinDivertHelperEvalFilter(
                f.as_ptr(),
                pkt.as_ptr() as *const _,
                pkt.len() as u32,
                addr,
            )
            .as_bool()
        }
    }

    #[test]
    fn kernel_filters_compile_cleanly() {
        assert_filter_compiles(&build_kernel_filter(34120, None, false, false));
        assert_filter_compiles(&build_kernel_filter(34120, Some(&[42]), false, false));
        assert_filter_compiles(&build_kernel_filter(34120, Some(&[12, 42]), true, true));
        assert_filter_compiles(&build_kernel_filter(34120, None, true, true));
    }

    #[test]
    fn tun_scoped_filter_protects_physical_nic_and_excludes_special_ips() {
        let filter = build_kernel_filter(34120, Some(&[42]), false, false);

        let public_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            51000,
            Ipv4Addr::new(129, 226, 3, 47),
            443,
            b"hi",
        )
        .unwrap();

        // Outbound on TUN ifIdx 42 -> MUST match
        let mut tun_addr = WINDIVERT_ADDRESS::default();
        tun_addr.set_layer(WinDivertLayer::Network);
        tun_addr.set_outbound(true);
        tun_addr.union_field.Network.interface_id = 42;
        assert!(eval_filter(&filter, &public_pkt, &tun_addr));

        // Outbound on physical NIC ifIdx 7 -> MUST NOT match (protects Clash core & PC internet!)
        let mut phys_addr = tun_addr;
        phys_addr.union_field.Network.interface_id = 7;
        assert!(!eval_filter(&filter, &public_pkt, &phys_addr));

        // Fake-IP 198.18.x.x on TUN -> MUST NOT match
        let fake_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            51000,
            Ipv4Addr::new(198, 18, 0, 99),
            443,
            b"hi",
        )
        .unwrap();
        assert!(!eval_filter(&filter, &fake_pkt, &tun_addr));

        // CGNAT 100.64.x.x on TUN -> MUST NOT match
        let cgnat_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            51000,
            Ipv4Addr::new(100, 100, 0, 1),
            443,
            b"hi",
        )
        .unwrap();
        assert!(!eval_filter(&filter, &cgnat_pkt, &tun_addr));
    }
}
