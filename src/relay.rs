use crate::{
    net_if::{bind_socket_to_interface, disable_udp_connreset, AdapterInfo},
    packet::build_ipv4_udp_packet,
    sni_dns::{
        extract_hostname_from_initial_payload, is_fake_ip, looks_like_http_request,
        resolve_ipv4_direct_all, tls_expected_record_len, DnsCacheEntry,
    },
    stats::TrafficStats,
};
use dashmap::{DashMap, DashSet};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::windows::io::{FromRawSocket, IntoRawSocket},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{mpsc, watch},
};
use windivert::prelude::*;
use windivert_sys::ChecksumFlags;

/// Maximum concurrent local UDP endpoints (Endpoint-Independent / Full-Cone NAT).
/// Each local app UDP port uses ONE socket regardless of how many remote peers it talks to.
const MAX_UDP_ENDPOINTS: usize = 1024;
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const FAKE_IP_PEEK_MAX_BYTES: usize = 16 * 1024;
const FAKE_IP_PEEK_TIMEOUT: Duration = Duration::from_millis(2500);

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

/// Endpoint-Independent Mapping (Full-Cone friendly): keyed strictly by local `(client_ip, client_port)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpEndpointKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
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

struct UdpDatagramOut {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: Vec<u8>,
}

#[derive(Clone)]
pub struct RelayContext {
    pub physical_adapter: AdapterInfo,
    pub direct_dns: Ipv4Addr,
    pub dns_cache: Arc<DashMap<String, DnsCacheEntry>>,
    pub tcp_nat: Arc<DashMap<TcpNatKey, TcpNatEntry>>,
    pub relay_outbound_tcp_ports: Arc<DashSet<u16>>,
    pub relay_outbound_udp_ports: Arc<DashSet<u16>>,
    pub stats: Arc<TrafficStats>,
    pub idle_tcp_timeout: Duration,
    pub idle_udp_timeout: Duration,
    pub log_sink: crate::divert::LogSink,
    pub on_egress_blocked: Arc<dyn Fn(String) + Send + Sync>,
    pub wfp_block_notified: Arc<AtomicBool>,
    pub connect_err_logged: Arc<AtomicU64>,
}

impl RelayContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        physical_adapter: AdapterInfo,
        direct_dns: Ipv4Addr,
        stats: Arc<TrafficStats>,
        idle_tcp_timeout_secs: u64,
        idle_udp_timeout_secs: u64,
        log_sink: crate::divert::LogSink,
        on_egress_blocked: Arc<dyn Fn(String) + Send + Sync>,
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
            log_sink,
            on_egress_blocked,
            wfp_block_notified: Arc::new(AtomicBool::new(false)),
            connect_err_logged: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn notify_wfp_egress_block(&self, proto: &str, target: SocketAddr) {
        if !self.wfp_block_notified.swap(true, Ordering::SeqCst) {
            let msg = format!(
                "物理网卡直连出口被系统 WFP 规则拦截 (WSAEACCES 10013，{proto} -> {target})：通常是因为代理客户端（如 MonoCloud / Clash / Mihomo / sing-box）在 TUN 设置中开启了「严格路由 (strict-route) / 防泄漏锁死」，或第三方出站防火墙拦截了 WinNetManager.exe。请在代理软件中关闭「严格路由 (strict-route)」或放行 WinNetManager.exe 物理网卡出站后重试。"
            );
            (self.log_sink)(format!("ERROR: {msg}"));
            (self.on_egress_blocked)(msg);
        }
    }
}

fn classify_connect_os_error(err: &std::io::Error) -> &'static str {
    match err.raw_os_error() {
        Some(10013) => "wfp_blocked",
        Some(10061) => "conn_refused",
        Some(10051) | Some(10065) => "net_unreachable",
        Some(10049) => "addr_not_avail",
        Some(10060) => "connect_timeout",
        _ => "connect_err",
    }
}

/// Abort a locally accepted TCP client stream with an immediate TCP RST (`SO_LINGER=0`)
/// when upstream direct connect fails, so apps like WeChat fail over immediately instead of stalling on FIN.
fn abort_client_with_rst(stream: TcpStream) {
    let _ = SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    drop(stream);
}

/// Bind the local transparent TCP relay listener upfront so port conflicts fail immediately.
/// Retries briefly on `AddrInUse` to gracefully tolerate asynchronous socket teardown during hot-rebind.
pub fn bind_tcp_relay_listener(listen_port: u16) -> Result<std::net::TcpListener, String> {
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen_port);
    let mut last_err = None;
    for attempt in 0..6 {
        match std::net::TcpListener::bind(addr) {
            Ok(std_listener) => {
                std_listener
                    .set_nonblocking(true)
                    .map_err(|e| format!("设置 TCP 监听非阻塞失败: {e}"))?;
                return Ok(std_listener);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < 5 => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(60));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    Err(format!(
        "绑定本地转发端口 0.0.0.0:{listen_port} 失败 (可能已被占用): {}",
        last_err.unwrap()
    ))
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

/// Read initial client bytes (handling segmented or large Post-Quantum TLS ClientHello and HTTP headers)
/// until a hostname is extracted or the record/header completes.
async fn read_initial_hostname_payload(
    client_stream: &mut TcpStream,
) -> Result<(Vec<u8>, Option<String>), &'static str> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + FAKE_IP_PEEK_TIMEOUT;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remain = deadline - now;
        let read_res = tokio::time::timeout(remain, client_stream.read(&mut chunk)).await;
        match read_res {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Err("fake_ip_eof");
                }
                break;
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(host) = extract_hostname_from_initial_payload(&buf) {
                    return Ok((buf, Some(host)));
                }
                if buf.len() >= FAKE_IP_PEEK_MAX_BYTES {
                    break;
                }
                // If it's a TLS record and we haven't received the full record yet, keep reading!
                if let Some(expected_len) = tls_expected_record_len(&buf) {
                    if buf.len() < expected_len {
                        continue;
                    }
                    break;
                }
                // If it looks like HTTP and we haven't seen `\r\n\r\n` yet, keep reading!
                if looks_like_http_request(&buf) {
                    if !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        continue;
                    }
                    break;
                }
                // Unknown binary protocol: don't stall waiting for more bytes
                if buf.len() >= 5 {
                    break;
                }
            }
            Ok(Err(_)) => return Err("fake_ip_eof"),
            Err(_) => {
                if buf.is_empty() {
                    return Err("fake_ip_eof");
                }
                break;
            }
        }
    }

    let host = extract_hostname_from_initial_payload(&buf);
    Ok((buf, host))
}

async fn connect_via_physical_nic(
    target: SocketAddr,
    ctx: &RelayContext,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(TcpStream, u16), &'static str> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .map_err(|_| "socket_err")?;
    bind_socket_to_interface(&sock, &ctx.physical_adapter).map_err(|_| "bind_err")?;
    let bound_port = sock
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket_ipv4())
        .map(|a| a.port())
        .ok_or("addr_err")?;
    sock.set_nonblocking(true).map_err(|_| "nonblock_err")?;

    ctx.relay_outbound_tcp_ports.insert(bound_port);
    let tokio_sock = unsafe { TcpSocket::from_raw_socket(sock.into_raw_socket()) };

    let connect_res = tokio::select! {
        _ = shutdown.changed() => {
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            return Err("stopped");
        }
        r = tokio::time::timeout(Duration::from_secs(12), tokio_sock.connect(target)) => r,
    };

    match connect_res {
        Ok(Ok(s)) => Ok((s, bound_port)),
        Ok(Err(e)) => {
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            let status = classify_connect_os_error(&e);
            if status == "wfp_blocked" {
                ctx.notify_wfp_egress_block("TCP", target);
            } else {
                let n = ctx.connect_err_logged.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 5 || n % 50 == 0 {
                    (ctx.log_sink)(format!(
                        "WARN: 物理网卡直连 {target} 失败 (os={:?}, 累计 {n} 次): {e}",
                        e.raw_os_error()
                    ));
                }
            }
            Err(status)
        }
        Err(_) => {
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            Err("connect_timeout")
        }
    }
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

    let mut initial_payload: Option<Vec<u8>> = None;
    let mut resolved_hostname: Option<String> = None;
    let target_ips: Vec<Ipv4Addr> = if is_fake_ip(entry.orig_dst_ip) {
        let (peek_buf, maybe_host) = match read_initial_hostname_payload(&mut client_stream).await {
            Ok(v) => v,
            Err(status) => {
                ctx.stats.close_conn(entry.conn_id, status);
                mark_nat_closed(&ctx.tcp_nat, key, entry.conn_id);
                abort_client_with_rst(client_stream);
                return;
            }
        };
        let Some(hostname) = maybe_host else {
            ctx.stats.close_conn(entry.conn_id, "fake_ip_no_sni");
            mark_nat_closed(&ctx.tcp_nat, key, entry.conn_id);
            abort_client_with_rst(client_stream);
            return;
        };
        let ips = match resolve_ipv4_direct_all(
            &hostname,
            ctx.direct_dns,
            &ctx.physical_adapter,
            &ctx.relay_outbound_udp_ports,
            &ctx.dns_cache,
        )
        .await
        {
            Ok(ips) => ips,
            Err(e) => {
                tracing::debug!("Fake-IP direct DNS resolve {hostname} failed: {e}");
                ctx.stats.close_conn(entry.conn_id, "dns_err");
                mark_nat_closed(&ctx.tcp_nat, key, entry.conn_id);
                abort_client_with_rst(client_stream);
                return;
            }
        };
        resolved_hostname = Some(hostname);
        initial_payload = Some(peek_buf);
        ips
    } else {
        vec![entry.orig_dst_ip]
    };

    // Try up to 2 resolved A records for automatic fallback if the first IP refuses/fails
    let mut connected: Option<(TcpStream, u16, Ipv4Addr)> = None;
    let mut last_err = "connect_err";
    for &cand_ip in target_ips.iter().take(2) {
        let target = SocketAddr::V4(SocketAddrV4::new(cand_ip, entry.orig_dst_port));
        match connect_via_physical_nic(target, &ctx, &mut shutdown).await {
            Ok((s, bp)) => {
                connected = Some((s, bp, cand_ip));
                break;
            }
            Err(e) => {
                last_err = e;
                if matches!(
                    e,
                    "stopped" | "bind_err" | "socket_err" | "wfp_blocked" | "addr_not_avail"
                ) {
                    break;
                }
            }
        }
    }

    let Some((mut remote_stream, bound_port, chosen_ip)) = connected else {
        ctx.stats.close_conn(entry.conn_id, last_err);
        mark_nat_closed(&ctx.tcp_nat, key, entry.conn_id);
        abort_client_with_rst(client_stream);
        return;
    };

    if let Some(hostname) = resolved_hostname {
        ctx.stats
            .update_remote_ip(entry.conn_id, format!("{hostname} ({chosen_ip})"));
    }

    let _ = remote_stream.set_nodelay(true);

    if let Some(first_chunk) = initial_payload {
        if remote_stream.write_all(&first_chunk).await.is_err() {
            ctx.relay_outbound_tcp_ports.remove(&bound_port);
            ctx.stats.close_conn(entry.conn_id, "write_err");
            mark_nat_closed(&ctx.tcp_nat, key, entry.conn_id);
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

    drop(remote_stream);
    drop(client_stream);

    ctx.stats.close_conn(entry.conn_id, status);
    mark_nat_closed(&ctx.tcp_nat, key, entry.conn_id);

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
    mut half_done_rx: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let mut buf = vec![0u8; 32 * 1024];
    let mut half_closed = *half_done_rx.borrow();
    let sleep = tokio::time::sleep(if half_closed {
        idle_timeout.min(HALF_CLOSE_DRAIN_TIMEOUT)
    } else {
        idle_timeout
    });
    tokio::pin!(sleep);

    let res = loop {
        let n = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break Ok(());
                }
                continue;
            }
            _ = half_done_rx.changed(), if !half_closed => {
                if *half_done_rx.borrow() {
                    half_closed = true;
                    let drain = idle_timeout.min(HALF_CLOSE_DRAIN_TIMEOUT);
                    sleep.as_mut().reset(tokio::time::Instant::now() + drain);
                }
                continue;
            }
            _ = &mut sleep => {
                break Err("timeout");
            }
            r = reader.read(&mut buf) => {
                match r {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        let next = if half_closed {
                            idle_timeout.min(HALF_CLOSE_DRAIN_TIMEOUT)
                        } else {
                            idle_timeout
                        };
                        sleep.as_mut().reset(tokio::time::Instant::now() + next);
                        n
                    }
                    Err(_) => break Err("io"),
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

fn mark_nat_closed(nat: &DashMap<TcpNatKey, TcpNatEntry>, key: TcpNatKey, conn_id: u64) {
    if let Some(mut entry) = nat.get_mut(&key) {
        if entry.conn_id == conn_id {
            entry.closed_at = Some(Instant::now());
        }
    }
}

/// Endpoint-Independent Mapping (Full-Cone friendly) UDP relay.
/// One unconnected `UdpSocket` per local `(client_ip, client_port)` handles unlimited remote peers,
/// enabling STUN / P2P hole-punching (RustDesk, ToDesk, games, WeChat voice) and high-peer BT clients.
pub async fn run_udp_relay(
    injector: Arc<WinDivert<NetworkLayer>>,
    mut rx: mpsc::Receiver<UdpOutboundPacket>,
    ctx: RelayContext,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let endpoints: Arc<DashMap<UdpEndpointKey, mpsc::Sender<UdpDatagramOut>>> =
        Arc::new(DashMap::new());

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

        let key = UdpEndpointKey {
            client_ip: pkt.client_ip,
            client_port: pkt.client_port,
        };

        let mut out_msg = UdpDatagramOut {
            dst_ip: pkt.dst_ip,
            dst_port: pkt.dst_port,
            payload: pkt.payload,
        };

        if let Some(tx) = endpoints.get(&key) {
            match tx.try_send(out_msg) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    out_msg = returned;
                    drop(tx);
                    endpoints.remove(&key);
                }
            }
        }

        if endpoints.len() >= MAX_UDP_ENDPOINTS {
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
        disable_udp_connreset(&sock);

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

        let first_dst_ip = out_msg.dst_ip;
        let first_dst_port = out_msg.dst_port;
        let conn_id = ctx.stats.open_conn(
            pkt.pid,
            pkt.process.clone(),
            "UDP",
            pkt.client_ip,
            pkt.client_port,
            first_dst_ip,
            first_dst_port,
            "bypass_tun",
            Some(&pkt.rule_name),
        );
        ctx.stats
            .total_bypassed_udp
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let (sess_tx, mut sess_rx) = mpsc::channel::<UdpDatagramOut>(256);
        let _ = sess_tx.try_send(out_msg);
        endpoints.insert(key, sess_tx);

        let endpoints_c = Arc::clone(&endpoints);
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

            let mut seen_peers: HashSet<SocketAddrV4> = HashSet::new();
            seen_peers.insert(SocketAddrV4::new(first_dst_ip, first_dst_port));
            let mut last_display_peers = 1usize;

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
                            Some(msg) => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                                let remote_v4 = SocketAddrV4::new(msg.dst_ip, msg.dst_port);
                                if seen_peers.len() < 256 && seen_peers.insert(remote_v4) {
                                    let cnt = seen_peers.len();
                                    if cnt != last_display_peers && (cnt == 2 || cnt % 5 == 0) {
                                        last_display_peers = cnt;
                                        ctx_c.stats.update_remote_ip(
                                            conn_id,
                                            format!("{first_dst_ip} (+{} peers)", cnt - 1),
                                        );
                                    }
                                }
                                let target = SocketAddr::V4(remote_v4);
                                match udp_sock.send_to(&msg.payload, target).await {
                                    Ok(n) => {
                                        ctx_c.stats.add_bytes(conn_id, n as u64, 0);
                                    }
                                    Err(e) => {
                                        if e.raw_os_error() == Some(10013) {
                                            ctx_c.notify_wfp_egress_block("UDP", target);
                                            end_status = "wfp_blocked";
                                            break;
                                        }
                                        let n = ctx_c.connect_err_logged.fetch_add(1, Ordering::Relaxed) + 1;
                                        if n <= 5 || n % 50 == 0 {
                                            (ctx_c.log_sink)(format!(
                                                "WARN: 物理网卡 UDP 直连发送至 {target} 失败 (os={:?}): {e}",
                                                e.raw_os_error()
                                            ));
                                        }
                                    }
                                }
                            }
                            None => {
                                end_status = "closed";
                                break;
                            }
                        }
                    }
                    res = udp_sock.recv_from(&mut recv_buf) => {
                        match res {
                            Ok((n, SocketAddr::V4(peer_v4))) if n > 0 => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                                ctx_c.stats.add_bytes(conn_id, 0, n as u64);
                                if let Some(raw) = build_ipv4_udp_packet(
                                    *peer_v4.ip(),
                                    peer_v4.port(),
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
                            Ok(_) => {}
                            Err(e) => {
                                // Ignore transient ICMP unreachable (WSAECONNRESET 10054) on Full-Cone socket
                                if e.raw_os_error() == Some(10054) {
                                    continue;
                                }
                                end_status = "closed";
                                break;
                            }
                        }
                    }
                }
            }

            sess_rx.close();
            endpoints_c.remove_if(&key, |_, tx| tx.is_closed());
            ctx_c.relay_outbound_udp_ports.remove(&bound_port);
            ctx_c.stats.close_conn(conn_id, end_status);
        });
    }

    endpoints.clear();
    Ok(())
}
