use crate::{
    net_if::{bind_socket_to_interface, AdapterInfo},
    packet::build_ipv4_udp_packet,
    sni_dns::{extract_hostname_from_initial_payload, is_fake_ip, resolve_ipv4_direct},
    stats::TrafficStats,
};
use dashmap::{DashMap, DashSet};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::windows::io::{FromRawSocket, IntoRawSocket},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{mpsc, watch},
};
use windivert::prelude::*;
use windivert_sys::ChecksumFlags;

const MAX_UDP_SESSIONS: usize = 512;
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpNatKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
}

#[derive(Debug, Clone)]
pub struct TcpNatEntry {
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
    pub orig_if_idx: u32,
    pub orig_sub_if_idx: u32,
    pub conn_id: u64,
    pub created_at: Instant,
    pub accepted: bool,
    pub closed_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSessionKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

#[derive(Debug)]
pub struct UdpOutboundPacket {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub pid: u32,
    pub process: String,
    pub rule_name: String,
    pub payload: Vec<u8>,
}

#[derive(Clone)]
pub struct RelayContext {
    pub physical_adapter: AdapterInfo,
    pub direct_dns: Ipv4Addr,
    pub dns_cache: Arc<DashMap<String, (Ipv4Addr, Instant)>>,
    pub tcp_nat: Arc<DashMap<TcpNatKey, TcpNatEntry>>,
    pub relay_outbound_tcp_ports: Arc<DashSet<u16>>,
    pub relay_outbound_udp_ports: Arc<DashSet<u16>>,
    pub stats: Arc<TrafficStats>,
    pub idle_tcp_timeout: Duration,
    pub idle_udp_timeout: Duration,
}

impl RelayContext {
    pub fn new(
        physical_adapter: AdapterInfo,
        direct_dns: Ipv4Addr,
        stats: Arc<TrafficStats>,
        idle_tcp_timeout_secs: u64,
        idle_udp_timeout_secs: u64,
    ) -> Self {
        Self {
            physical_adapter,
            direct_dns,
            dns_cache: Arc::new(DashMap::new()),
            tcp_nat: Arc::new(DashMap::new()),
            relay_outbound_tcp_ports: Arc::new(DashSet::new()),
            relay_outbound_udp_ports: Arc::new(DashSet::new()),
            stats,
            idle_tcp_timeout: Duration::from_secs(idle_tcp_timeout_secs.max(10)),
            idle_udp_timeout: Duration::from_secs(idle_udp_timeout_secs.max(10)),
        }
    }
}

/// Bind the local transparent TCP relay listener upfront so port conflicts fail immediately.
pub fn bind_tcp_relay_listener(listen_port: u16) -> Result<std::net::TcpListener, String> {
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen_port);
    let std_listener = std::net::TcpListener::bind(addr)
        .map_err(|e| format!("绑定本地转发端口 0.0.0.0:{listen_port} 失败 (可能已被占用): {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("设置 TCP 监听非阻塞失败: {e}"))?;
    Ok(std_listener)
}

/// Open the UDP send-only WinDivert handle upfront so driver errors fail immediately.
pub fn open_udp_injector() -> Result<Arc<WinDivert<NetworkLayer>>, String> {
    WinDivert::network("false", -100, WinDivertFlags::new().set_send_only())
        .map(Arc::new)
        .map_err(|e| format!("打开 UDP 注入句柄失败: {e}"))
}

pub async fn run_tcp_relay(
    std_listener: std::net::TcpListener,
    ctx: RelayContext,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let listener = TcpListener::from_std(std_listener)
        .map_err(|e| format!("转换 Tokio TcpListener 失败: {e}"))?;

    // Periodic sweeper for closed or orphaned (never-accepted) NAT entries
    let nat_sweep = Arc::clone(&ctx.tcp_nat);
    let stats_sweep = Arc::clone(&ctx.stats);
    let mut sweep_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = sweep_shutdown.changed() => {
                    if *sweep_shutdown.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    let mut orphaned_ids = Vec::new();
                    nat_sweep.retain(|_, v| {
                        if let Some(t) = v.closed_at {
                            t.elapsed() < Duration::from_secs(15)
                        } else if !v.accepted && v.created_at.elapsed() >= Duration::from_secs(20) {
                            orphaned_ids.push(v.conn_id);
                            false
                        } else {
                            true
                        }
                    });
                    for id in orphaned_ids {
                        stats_sweep.close_conn(id, "handshake_timeout");
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let (client_stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("TCP relay accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let ctx_c = ctx.clone();
                let client_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    if let SocketAddr::V4(peer_v4) = peer {
                        handle_tcp_client(
                            client_stream,
                            *peer_v4.ip(),
                            peer_v4.port(),
                            ctx_c,
                            client_shutdown,
                        )
                        .await;
                    }
                });
            }
        }
    }

    Ok(())
}

async fn handle_tcp_client(
    mut client_stream: TcpStream,
    client_ip: Ipv4Addr,
    client_port: u16,
    ctx: RelayContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let key = TcpNatKey {
        client_ip,
        client_port,
    };
    let entry = {
        let Some(mut e) = ctx.tcp_nat.get_mut(&key) else {
            tracing::debug!("TCP relay missing NAT entry for {client_ip}:{client_port}");
            return;
        };
        e.accepted = true;
        e.clone()
    };

    let _ = client_stream.set_nodelay(true);

    // If destination is a Fake-IP (198.18.0.0/15), sniff the initial TLS ClientHello (SNI)
    // or HTTP Host header and resolve the real IP via direct physical-NIC DNS.
    let mut initial_payload: Option<Vec<u8>> = None;
    let target_ip = if is_fake_ip(entry.orig_dst_ip) {
        let mut peek_buf = vec![0u8; 4096];
        let n = match tokio::time::timeout(Duration::from_secs(3), client_stream.read(&mut peek_buf))
            .await
        {
            Ok(Ok(n)) if n > 0 => n,
            _ => {
                ctx.stats.close_conn(entry.conn_id, "fake_ip_eof");
                mark_nat_closed(&ctx.tcp_nat, key);
                return;
            }
        };
        peek_buf.truncate(n);
        let Some(hostname) = extract_hostname_from_initial_payload(&peek_buf) else {
            ctx.stats.close_conn(entry.conn_id, "fake_ip_no_sni");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        };
        let real_ip = match resolve_ipv4_direct(
            &hostname,
            ctx.direct_dns,
            &ctx.physical_adapter,
            &ctx.relay_outbound_udp_ports,
            &ctx.dns_cache,
        )
        .await
        {
            Ok(ip) => ip,
            Err(e) => {
                tracing::debug!("Fake-IP direct DNS resolve {hostname} failed: {e}");
                ctx.stats.close_conn(entry.conn_id, "dns_err");
                mark_nat_closed(&ctx.tcp_nat, key);
                return;
            }
        };
        ctx.stats
            .update_remote_ip(entry.conn_id, format!("{hostname} ({real_ip})"));
        initial_payload = Some(peek_buf);
        real_ip
    } else {
        entry.orig_dst_ip
    };

    let target = SocketAddr::V4(SocketAddrV4::new(target_ip, entry.orig_dst_port));

    let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("create outbound socket failed: {e}");
            ctx.stats.close_conn(entry.conn_id, "socket_err");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        }
    };

    if let Err(e) = bind_socket_to_interface(&sock, &ctx.physical_adapter) {
        tracing::warn!("bind outbound socket failed: {e}");
        ctx.stats.close_conn(entry.conn_id, "bind_err");
        mark_nat_closed(&ctx.tcp_nat, key);
        return;
    }

    let bound_port = match sock.local_addr().ok().and_then(|a| a.as_socket_ipv4()) {
        Some(a) => a.port(),
        None => {
            ctx.stats.close_conn(entry.conn_id, "addr_err");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        }
    };

    if let Err(e) = sock.set_nonblocking(true) {
        tracing::warn!("set_nonblocking failed: {e}");
        ctx.stats.close_conn(entry.conn_id, "nonblock_err");
        mark_nat_closed(&ctx.tcp_nat, key);
        return;
    }

    ctx.relay_outbound_tcp_ports.insert(bound_port);
    let tokio_sock = unsafe { TcpSocket::from_raw_socket(sock.into_raw_socket()) };

    let connect_res = tokio::select! {
        _ = shutdown.changed() => {
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            ctx.stats.close_conn(entry.conn_id, "stopped");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        }
        r = tokio::time::timeout(Duration::from_secs(15), tokio_sock.connect(target)) => r,
    };

    let mut remote_stream = match connect_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::debug!("outbound TCP connect {target} failed: {e}");
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            ctx.stats.close_conn(entry.conn_id, "connect_err");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        }
        Err(_) => {
            tracing::debug!("outbound TCP connect {target} timed out");
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            ctx.stats.close_conn(entry.conn_id, "connect_timeout");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        }
    };

    let _ = remote_stream.set_nodelay(true);

    if let Some(first_chunk) = initial_payload {
        if remote_stream.write_all(&first_chunk).await.is_err() {
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            ctx.stats.close_conn(entry.conn_id, "write_err");
            mark_nat_closed(&ctx.tcp_nat, key);
            return;
        }
        ctx.stats
            .add_bytes(entry.conn_id, first_chunk.len() as u64, 0);
    }

    let (mut c_read, mut c_write) = client_stream.split();
    let (mut r_read, mut r_write) = remote_stream.split();

    let stats_tx = Arc::clone(&ctx.stats);
    let stats_rx = Arc::clone(&ctx.stats);
    let timeout = ctx.idle_tcp_timeout;

    // Proper TCP bidirectional half-close:
    // When one direction finishes (EOF), we shut down its write side and allow the opposite
    // direction up to HALF_CLOSE_DRAIN_TIMEOUT to finish delivering any remaining response data
    // (critical for HTTP/1.0 and Connection: close), while preventing CLOSE_WAIT leaks.
    let (half_done_tx, half_done_rx) = watch::channel(false);

    let c2r = pump_half(
        &mut c_read,
        &mut r_write,
        stats_tx,
        entry.conn_id,
        true,
        timeout,
        half_done_tx.clone(),
        half_done_rx.clone(),
        shutdown.clone(),
    );
    let r2c = pump_half(
        &mut r_read,
        &mut c_write,
        stats_rx,
        entry.conn_id,
        false,
        timeout,
        half_done_tx,
        half_done_rx,
        shutdown.clone(),
    );

    let (res_c2r, res_r2c) = tokio::join!(c2r, r2c);

    let status = if *shutdown.borrow() {
        "stopped"
    } else {
        match (res_c2r, res_r2c) {
            (Ok(()), Ok(())) => "closed",
            (Err("timeout"), _) | (_, Err("timeout")) => "idle_timeout",
            _ => "reset",
        }
    };

    // Drop streams before removing bound_port so kernel FIN/RST exits cleanly
    drop(remote_stream);
    drop(client_stream);

    ctx.stats.close_conn(entry.conn_id, status);
    mark_nat_closed(&ctx.tcp_nat, key);

    // Brief grace delay before removing bound_port to cover trailing TCP ACK/FIN
    let ports_c = Arc::clone(&ctx.relay_outbound_tcp_ports);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        ports_c.remove(&bound_port);
    });
}

#[allow(clippy::too_many_arguments)]
async fn pump_half<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    stats: Arc<TrafficStats>,
    conn_id: u64,
    is_tx: bool,
    idle_timeout: Duration,
    half_done_tx: watch::Sender<bool>,
    half_done_rx: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let mut buf = vec![0u8; 32 * 1024];
    let res = loop {
        let effective_timeout = if *half_done_rx.borrow() {
            idle_timeout.min(HALF_CLOSE_DRAIN_TIMEOUT)
        } else {
            idle_timeout
        };
        let n = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break Ok(());
                }
                continue;
            }
            r = tokio::time::timeout(effective_timeout, reader.read(&mut buf)) => {
                match r {
                    Ok(Ok(0)) => break Ok(()),
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => break Err("io"),
                    Err(_) => break Err("timeout"),
                }
            }
        };
        if writer.write_all(&buf[..n]).await.is_err() {
            break Err("io");
        }
        if is_tx {
            stats.add_bytes(conn_id, n as u64, 0);
        } else {
            stats.add_bytes(conn_id, 0, n as u64);
        }
    };
    let _ = writer.shutdown().await;
    let _ = half_done_tx.send(true);
    res
}

fn mark_nat_closed(nat: &DashMap<TcpNatKey, TcpNatEntry>, key: TcpNatKey) {
    if let Some(mut entry) = nat.get_mut(&key) {
        entry.closed_at = Some(Instant::now());
    }
}

pub async fn run_udp_relay(
    injector: Arc<WinDivert<NetworkLayer>>,
    mut rx: mpsc::Receiver<UdpOutboundPacket>,
    ctx: RelayContext,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let sessions: Arc<DashMap<UdpSessionKey, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());

    loop {
        let pkt = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
            maybe = rx.recv() => {
                match maybe {
                    Some(p) => p,
                    None => break,
                }
            }
        };

        let key = UdpSessionKey {
            client_ip: pkt.client_ip,
            client_port: pkt.client_port,
            dst_ip: pkt.dst_ip,
            dst_port: pkt.dst_port,
        };

        let mut payload = pkt.payload;
        if let Some(tx) = sessions.get(&key) {
            match tx.try_send(payload) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    payload = returned;
                    drop(tx);
                    sessions.remove(&key);
                }
            }
        }

        if sessions.len() >= MAX_UDP_SESSIONS {
            continue;
        }

        let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("create outbound UDP socket failed: {e}");
                continue;
            }
        };
        if let Err(e) = bind_socket_to_interface(&sock, &ctx.physical_adapter) {
            tracing::debug!("bind outbound UDP socket failed: {e}");
            continue;
        }
        let Some(bound_port) = sock
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket_ipv4())
            .map(|a| a.port())
        else {
            continue;
        };
        if sock.set_nonblocking(true).is_err() {
            continue;
        }

        ctx.relay_outbound_udp_ports.insert(bound_port);
        let std_udp: std::net::UdpSocket = sock.into();
        let Ok(udp_sock) = UdpSocket::from_std(std_udp) else {
            ctx.relay_outbound_udp_ports.remove(&bound_port);
            continue;
        };

        let remote = SocketAddr::V4(SocketAddrV4::new(pkt.dst_ip, pkt.dst_port));
        if udp_sock.connect(remote).await.is_err() {
            ctx.relay_outbound_udp_ports.remove(&bound_port);
            continue;
        }

        let conn_id = ctx.stats.open_conn(
            pkt.pid,
            pkt.process.clone(),
            "UDP",
            pkt.client_ip,
            pkt.client_port,
            pkt.dst_ip,
            pkt.dst_port,
            "bypass_tun",
            Some(&pkt.rule_name),
        );
        ctx.stats
            .total_bypassed_udp
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let (sess_tx, mut sess_rx) = mpsc::channel::<Vec<u8>>(128);
        let _ = sess_tx.try_send(payload);
        sessions.insert(key, sess_tx);

        let sessions_c = Arc::clone(&sessions);
        let ctx_c = ctx.clone();
        let inj_c = Arc::clone(&injector);
        let mut sess_shutdown = shutdown.clone();
        let if_idx = pkt.if_idx;
        let sub_if_idx = pkt.sub_if_idx;

        tokio::spawn(async move {
            let mut recv_buf = vec![0u8; 65535];
            let idle = ctx_c.idle_udp_timeout;
            let sleep = tokio::time::sleep(idle);
            tokio::pin!(sleep);

            let mut end_status = "idle_timeout";
            loop {
                tokio::select! {
                    _ = sess_shutdown.changed() => {
                        if *sess_shutdown.borrow() {
                            end_status = "stopped";
                            break;
                        }
                    }
                    _ = &mut sleep => {
                        break;
                    }
                    maybe_out = sess_rx.recv() => {
                        match maybe_out {
                            Some(data) => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                                if let Ok(n) = udp_sock.send(&data).await {
                                    ctx_c.stats.add_bytes(conn_id, n as u64, 0);
                                }
                            }
                            None => {
                                end_status = "closed";
                                break;
                            }
                        }
                    }
                    res = udp_sock.recv(&mut recv_buf) => {
                        match res {
                            Ok(n) if n > 0 => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                                ctx_c.stats.add_bytes(conn_id, 0, n as u64);
                                if let Some(raw) = build_ipv4_udp_packet(
                                    key.dst_ip,
                                    key.dst_port,
                                    key.client_ip,
                                    key.client_port,
                                    &recv_buf[..n],
                                ) {
                                    let mut wd_pkt = unsafe { WinDivertPacket::<NetworkLayer>::new(raw) };
                                    wd_pkt.address.set_outbound(false);
                                    wd_pkt.address.set_interface_index(if_idx);
                                    wd_pkt.address.set_subinterface_index(sub_if_idx);
                                    if wd_pkt.recalculate_checksums(ChecksumFlags::new()).is_ok() {
                                        let _ = inj_c.send(&wd_pkt);
                                    }
                                }
                            }
                            _ => {
                                end_status = "closed";
                                break;
                            }
                        }
                    }
                }
            }

            sessions_c.remove(&key);
            ctx_c.relay_outbound_udp_ports.remove(&bound_port);
            ctx_c.stats.close_conn(conn_id, end_status);
        });
    }

    sessions.clear();
    Ok(())
}
