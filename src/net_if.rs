use serde::Serialize;
use socket2::Socket;
use std::{
    ffi::c_void,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::windows::io::AsRawSocket,
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE},
    NetworkManagement::{
        IpHelper::{
            CancelMibChangeNotify2, FreeMibTable, GetAdaptersAddresses, GetBestInterface,
            GetIfTable2, NotifyIpInterfaceChange, GAA_FLAG_INCLUDE_GATEWAYS,
            IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        setsockopt, WSAIoctl, AF_INET, AF_INET6, AF_UNSPEC, IPPROTO_IP, IP_UNICAST_IF,
        SIO_UDP_CONNRESET, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR,
    },
};

/// Disable Windows `WSAECONNRESET` (10054) errors on unconnected UDP sockets when a remote
/// peer replies with ICMP Port Unreachable (critical for Full-Cone UDP relay).
pub fn disable_udp_connreset(sock: &Socket) {
    let raw_sock = sock.as_raw_socket() as SOCKET;
    let mut disable: u32 = 0;
    let mut bytes_ret: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            raw_sock,
            SIO_UDP_CONNRESET,
            &mut disable as *mut u32 as *mut _,
            std::mem::size_of::<u32>() as u32,
            ptr::null_mut(),
            0,
            &mut bytes_ret,
            ptr::null_mut(),
            None,
        );
    }
}

pub struct InterfaceWatcherHandle {
    handle: HANDLE,
    // Keep Box<Arc<...>> alive until Drop cancels the callback cleanly.
    ctx_ptr: *mut Arc<dyn Fn() + Send + Sync>,
}

// SAFETY: Notification handle is only cancelled once on Drop.
unsafe impl Send for InterfaceWatcherHandle {}
unsafe impl Sync for InterfaceWatcherHandle {}

impl Drop for InterfaceWatcherHandle {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                let _ = CancelMibChangeNotify2(self.handle);
                self.handle = ptr::null_mut();
            }
            if !self.ctx_ptr.is_null() {
                let _ = Box::from_raw(self.ctx_ptr);
                self.ctx_ptr = ptr::null_mut();
            }
        }
    }
}

unsafe extern "system" fn ip_interface_changed_cb(
    caller_context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    let cb = &*(caller_context as *const Arc<dyn Fn() + Send + Sync>);
    cb();
}

/// Subscribe to OS-level IPv4 interface changes (Wi-Fi/Ethernet switch, DHCP renewal,
/// TUN up/down, and Sleep/Resume network re-initialization).
pub fn start_interface_change_watcher(
    on_change: Arc<dyn Fn() + Send + Sync>,
) -> Option<InterfaceWatcherHandle> {
    let boxed = Box::new(on_change);
    let ctx_ptr = Box::into_raw(boxed);
    let mut handle: HANDLE = ptr::null_mut();
    let ret = unsafe {
        NotifyIpInterfaceChange(
            AF_INET,
            Some(ip_interface_changed_cb),
            ctx_ptr as *const c_void,
            0,
            &mut handle,
        )
    };
    if ret == 0 && !handle.is_null() {
        Some(InterfaceWatcherHandle { handle, ctx_ptr })
    } else {
        unsafe {
            let _ = Box::from_raw(ctx_ptr);
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AdapterInfo {
    pub if_index: u32,
    pub friendly_name: String,
    pub description: String,
    pub ipv4: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub has_gateway: bool,
    pub is_virtual_or_tun: bool,
    pub is_tun: bool,
    pub is_default_route: bool,
    pub if_type: u32,
    pub metric: u32,
    pub has_ipv6: bool,
    pub ipv6_addrs: Vec<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceTrafficCounter {
    pub if_index: u32,
    pub in_octets: u64,
    pub out_octets: u64,
    pub link_speed_mbps: u64,
}

/// Zero-driver native 64-bit interface byte counters via Win32 `GetIfTable2`.
pub fn query_interface_counters() -> Vec<InterfaceTrafficCounter> {
    let mut table_ptr: *mut MIB_IF_TABLE2 = ptr::null_mut();
    let ret = unsafe { GetIfTable2(&mut table_ptr) };
    if ret != 0 || table_ptr.is_null() {
        return Vec::new();
    }
    let mut by_idx: std::collections::HashMap<u32, InterfaceTrafficCounter> =
        std::collections::HashMap::new();
    unsafe {
        let count = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
        for row in rows {
            // Skip NDIS Lightweight Filter (LWF) rows (bit 1 = FilterInterface) which share
            // the same InterfaceIndex as the real NIC and often report 0 octets.
            let is_filter = (row.InterfaceAndOperStatusFlags._bitfield & 0x02) != 0;
            if is_filter || row.OperStatus != IfOperStatusUp || row.Type == 24 {
                continue;
            }
            // Guard against NDIS_LINK_SPEED_UNKNOWN (u64::MAX)
            let link_speed_mbps = if row.TransmitLinkSpeed == u64::MAX
                || row.TransmitLinkSpeed > 1_000_000_000_000_000
            {
                0
            } else {
                row.TransmitLinkSpeed / 1_000_000
            };
            let candidate = InterfaceTrafficCounter {
                if_index: row.InterfaceIndex,
                in_octets: row.InOctets,
                out_octets: row.OutOctets,
                link_speed_mbps,
            };
            by_idx
                .entry(row.InterfaceIndex)
                .and_modify(|cur| {
                    let cur_sum = cur.in_octets.saturating_add(cur.out_octets);
                    let cand_sum = candidate.in_octets.saturating_add(candidate.out_octets);
                    if cand_sum > cur_sum || (cur.link_speed_mbps == 0 && candidate.link_speed_mbps > 0) {
                        *cur = candidate.clone();
                    }
                })
                .or_insert(candidate);
        }
        FreeMibTable(table_ptr as *const c_void);
    }
    by_idx.into_values().collect()
}

fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn looks_non_tun_virtual(lower_n: &str, lower_d: &str, ipv4: Ipv4Addr, if_type: u32) -> bool {
    if if_type == 24 || ipv4.is_loopback() || ipv4.is_link_local() {
        return true;
    }
    let non_tun_keywords = [
        "hyper-v",
        "vethernet",
        "vmware",
        "vbox",
        "virtualbox",
        "docker",
        "wsl",
        "loopback",
        "bluetooth",
        "wi-fi direct",
        "npcap",
        "teredo",
        "isatap",
        "microsoft wi-fi direct",
        "host-only",
        "tailscale",
        "zerotier",
        "easytier",
        "radmin",
        "hamachi",
    ];
    non_tun_keywords
        .iter()
        .any(|k| lower_n.contains(k) || lower_d.contains(k))
}

fn looks_proxy_tun(
    lower_n: &str,
    lower_d: &str,
    ipv4: Ipv4Addr,
    if_type: u32,
    is_default_route: bool,
) -> bool {
    if looks_non_tun_virtual(lower_n, lower_d, ipv4, if_type) {
        return false;
    }
    let oct = ipv4.octets();
    // Clash/Mihomo/Sing-box Fake-IP or TUN subnet 198.18.0.0/15
    if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
        return true;
    }
    let tun_keywords = [
        "wintun",
        "meta tunnel",
        "clash-meta",
        "clash",
        "mihomo",
        "monocloud",
        "sing-box",
        "singbox",
        "flclash",
        "verge",
        "nekobox",
        "nekoray",
        "v2ray",
        "hiddify",
        "tunnel",
        "tap-",
        "utun",
        "tun0",
        "tun ",
        " tun",
    ];
    if lower_n == "meta"
        || tun_keywords
            .iter()
            .any(|k| lower_n.contains(k) || lower_d.contains(k))
    {
        return true;
    }
    // Proprietary virtual / tunnel adapter holding the system default route
    // (covers WireGuard / VPN / custom TUN adapters only when they actually take the default route)
    if (if_type == 53 || if_type == 131) && is_default_route {
        return true;
    }
    false
}

fn looks_virtual_or_tun(
    name: &str,
    desc: &str,
    ipv4: Ipv4Addr,
    if_type: u32,
    is_default_route: bool,
) -> (bool, bool) {
    let lower_n = name.to_ascii_lowercase();
    let lower_d = desc.to_ascii_lowercase();

    let is_tun = looks_proxy_tun(&lower_n, &lower_d, ipv4, if_type, is_default_route);
    if is_tun {
        return (true, true);
    }
    if looks_non_tun_virtual(&lower_n, &lower_d, ipv4, if_type) {
        return (true, false);
    }
    // IF_TYPE_PROP_VIRTUAL (53) or IF_TYPE_TUNNEL (131)
    if if_type == 53 || if_type == 131 {
        return (true, false);
    }
    let generic_virtual = [
        "virtual",
        "tailscale",
        "zerotier",
        "easytier",
        "radmin",
        "hamachi",
        "openvpn",
        "nordlynx",
        "proton",
        "vpn",
        "tun",
    ];
    let is_virt = generic_virtual
        .iter()
        .any(|k| lower_n.contains(k) || lower_d.contains(k));
    (is_virt, false)
}

/// Query Windows routing table for the interface index currently serving global public internet.
/// Uses `1.1.1.1` (instead of a China IP) so `bypass-cn` split-route tables don't mask a proxy TUN default route.
fn query_default_route_if_index() -> Option<u32> {
    let dst = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut best_if: u32 = 0;
    let ret = unsafe { GetBestInterface(dst, &mut best_if) };
    if ret == 0 && best_if != 0 {
        Some(best_if)
    } else {
        None
    }
}

pub fn enumerate_ipv4_adapters() -> Result<Vec<AdapterInfo>, String> {
    let default_if = query_default_route_if_index();

    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    let mut ok = false;
    for _ in 0..4 {
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if ret == 0 {
            ok = true;
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses 失败 (错误码 {ret})"));
    }
    if !ok {
        return Err("GetAdaptersAddresses 缓冲区重试次数耗尽".into());
    }

    let mut adapters = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        unsafe {
            let item = &*cur;
            let if_index = item.Anonymous1.Anonymous.IfIndex;
            let if_type = item.IfType;
            let metric = item.Ipv4Metric;
            let oper_up = item.OperStatus == IfOperStatusUp;
            let friendly_name = wide_ptr_to_string(item.FriendlyName);
            let description = wide_ptr_to_string(item.Description);
            let is_default_route = default_if == Some(if_index);

            let mut gateway: Option<Ipv4Addr> = None;
            let mut gw = item.FirstGatewayAddress;
            while !gw.is_null() {
                let sa = (*gw).Address.lpSockaddr;
                if !sa.is_null() && (*sa).sa_family == AF_INET {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    let raw = u32::from_be(sin.sin_addr.S_un.S_addr);
                    let ip = Ipv4Addr::from(raw);
                    if !ip.is_unspecified() {
                        gateway = Some(ip);
                        break;
                    }
                }
                gw = (*gw).Next;
            }
            let has_gateway = gateway.is_some();

            // Collect configured DNS servers (IPv4 + IPv6)
            let mut dns_servers: Vec<String> = Vec::new();
            let mut dns = item.FirstDnsServerAddress;
            while !dns.is_null() {
                let sa = (*dns).Address.lpSockaddr;
                if !sa.is_null() {
                    if (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                        let s = ip.to_string();
                        if !dns_servers.contains(&s) {
                            dns_servers.push(s);
                        }
                    } else if (*sa).sa_family == AF_INET6 {
                        let sin6 = &*(sa as *const SOCKADDR_IN6);
                        let ip6 = std::net::Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                        // Skip Windows site-local default dummy fec0:0:0:ffff::* DNS placeholders
                        if (ip6.segments()[0] & 0xffc0) != 0xfec0 {
                            let s = ip6.to_string();
                            if !dns_servers.contains(&s) {
                                dns_servers.push(s);
                            }
                        }
                    }
                }
                dns = (*dns).Next;
            }

            if oper_up {
                let mut best_ip: Option<(Ipv4Addr, u8)> = None;
                let mut ipv6_addrs: Vec<String> = Vec::new();
                let mut has_global_ipv6 = false;
                let mut uni = item.FirstUnicastAddress;
                while !uni.is_null() {
                    let sa = (*uni).Address.lpSockaddr;
                    if !sa.is_null() {
                        if (*sa).sa_family == AF_INET {
                            let sin = &*(sa as *const SOCKADDR_IN);
                            let raw = u32::from_be(sin.sin_addr.S_un.S_addr);
                            let candidate = Ipv4Addr::from(raw);
                            let plen = (*uni).OnLinkPrefixLength;
                            let replace = match best_ip {
                                None => true,
                                Some((prev, _)) => {
                                    (prev.is_link_local() || prev.is_unspecified())
                                        && !candidate.is_link_local()
                                        && !candidate.is_unspecified()
                                }
                            };
                            if replace {
                                best_ip = Some((candidate, plen));
                            }
                        } else if (*sa).sa_family == AF_INET6 {
                            let sin6 = &*(sa as *const SOCKADDR_IN6);
                            let ip6 = std::net::Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                            // Count only global/ULA IPv6 (exclude fe80::/10 link-local which every adapter has)
                            if !ip6.is_loopback()
                                && !ip6.is_unspecified()
                                && (ip6.segments()[0] & 0xffc0) != 0xfe80
                            {
                                has_global_ipv6 = true;
                                if ipv6_addrs.len() < 3 {
                                    ipv6_addrs.push(ip6.to_string());
                                }
                            }
                        }
                    }
                    uni = (*uni).Next;
                }
                if let Some((ipv4, prefix_len)) = best_ip {
                    let (is_virtual, is_tun) = looks_virtual_or_tun(
                        &friendly_name,
                        &description,
                        ipv4,
                        if_type,
                        is_default_route,
                    );
                    adapters.push(AdapterInfo {
                        if_index,
                        friendly_name: friendly_name.clone(),
                        description: description.clone(),
                        ipv4,
                        prefix_len,
                        gateway,
                        has_gateway,
                        is_virtual_or_tun: is_virtual,
                        is_tun,
                        is_default_route,
                        if_type,
                        metric,
                        has_ipv6: has_global_ipv6,
                        ipv6_addrs,
                        dns_servers,
                    });
                }
            }
            cur = item.Next;
        }
    }

    // Sort: physical with gateway first, then TUN, then other virtual
    adapters.sort_by_key(|a| {
        let group = if !a.is_virtual_or_tun {
            0
        } else if a.is_tun {
            1
        } else {
            2
        };
        (group, !a.has_gateway, a.if_index)
    });

    Ok(adapters)
}

pub fn select_physical_adapter(preferred: &str) -> Result<(AdapterInfo, Vec<AdapterInfo>), String> {
    let all = enumerate_ipv4_adapters()?;
    let pref = preferred.trim();

    if !pref.is_empty() {
        if let Ok(idx) = pref.parse::<u32>() {
            if let Some(a) = all.iter().find(|a| a.if_index == idx) {
                return Ok((a.clone(), all));
            }
        }
        let pref_lower = pref.to_ascii_lowercase();
        // Exact friendly name match first
        if let Some(a) = all
            .iter()
            .find(|a| a.friendly_name.to_ascii_lowercase() == pref_lower)
        {
            return Ok((a.clone(), all));
        }
        // Substring match fallback
        if let Some(a) = all.iter().find(|a| {
            a.friendly_name.to_ascii_lowercase().contains(&pref_lower)
                || a.description.to_ascii_lowercase().contains(&pref_lower)
        }) {
            return Ok((a.clone(), all));
        }
        return Err(format!("未找到指定的物理网卡 '{pref}'"));
    }

    // Score candidates: physical, default route, has gateway, routable IP, lowest Windows metric, Ethernet > Wi-Fi
    let best = all
        .iter()
        .filter(|a| !a.is_virtual_or_tun)
        .max_by_key(|a| {
            let def = if a.is_default_route { 1 } else { 0 };
            let gw = if a.has_gateway { 1 } else { 0 };
            let routable = if !a.ipv4.is_link_local() && !a.ipv4.is_unspecified() {
                1
            } else {
                0
            };
            let eth = match a.if_type {
                6 => 2,  // IF_TYPE_ETHERNET_CSMACD
                71 => 1, // IF_TYPE_IEEE80211
                _ => 0,
            };
            (def, gw, routable, std::cmp::Reverse(a.metric), eth)
        })
        .cloned()
        .ok_or_else(|| {
            "未检测到可用的物理 IPv4 网卡，请在设置中手动指定 outbound_interface".to_string()
        })?;

    Ok((best, all))
}

pub fn extract_tun_if_indices(adapters: &[AdapterInfo], physical_if_index: u32) -> Vec<u32> {
    let mut indices: Vec<u32> = adapters
        .iter()
        .filter(|a| a.is_tun && a.if_index != physical_if_index)
        .map(|a| a.if_index)
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

/// Verify WinDivert.dll and WinDivert64.sys are present beside the executable (or CWD).
pub fn check_windivert_files_present() -> Result<(), String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let cwd = std::env::current_dir().ok();

    for file in ["WinDivert.dll", "WinDivert64.sys"] {
        let in_exe = exe_dir.as_ref().map(|d| d.join(file).exists()).unwrap_or(false);
        let in_cwd = cwd.as_ref().map(|d| d.join(file).exists()).unwrap_or(false);
        if !in_exe && !in_cwd {
            return Err(format!(
                "缺少驱动文件 {file}：请确保 {file} 与 WinNetManager.exe 位于同一目录"
            ));
        }
    }
    Ok(())
}

/// Bind a socket2::Socket to force egress via `IP_UNICAST_IF` AND bind to the physical adapter's IPv4 address.
/// Order follows Microsoft Winsock / sing-box convention: set `IP_UNICAST_IF` (network byte order) BEFORE `bind()`.
pub fn bind_socket_to_interface(sock: &Socket, adapter: &AdapterInfo) -> Result<(), String> {
    // Windows IP_UNICAST_IF expects the interface index in network byte order (big-endian)
    let if_be = adapter.if_index.to_be();
    let raw_sock = sock.as_raw_socket() as SOCKET;
    let ret = unsafe {
        setsockopt(
            raw_sock,
            IPPROTO_IP as i32,
            IP_UNICAST_IF as i32,
            (&if_be as *const u32) as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret == SOCKET_ERROR {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "setsockopt(IP_UNICAST_IF={}) 失败: {err}",
            adapter.if_index
        ));
    }

    let local = SocketAddr::V4(SocketAddrV4::new(adapter.ipv4, 0));
    sock.bind(&local.into())
        .map_err(|e| format!("bind({}) 失败: {e}", adapter.ipv4))?;

    Ok(())
}

/// Fast non-blocking probe to detect whether Windows WFP / proxy `strict-route` / outbound firewall
/// blocks direct sockets bound to the physical NIC (`WSAEACCES` 10013).
/// Returns `Some(os_err_code)` when an immediate local OS rejection occurs (e.g. 10013 / 10051 / 10065 / 10049),
/// or `None` when the physical NIC accepts outbound connects cleanly.
pub fn probe_physical_egress_block(adapter: &AdapterInfo, target_ip: Ipv4Addr) -> Option<i32> {
    use socket2::{Domain, Protocol, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).ok()?;
    if bind_socket_to_interface(&sock, adapter).is_err() {
        return None;
    }
    let _ = sock.set_nonblocking(true);
    let dst = SocketAddr::V4(SocketAddrV4::new(target_ip, 53));
    match sock.connect(&dst.into()) {
        Ok(()) => None,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                // Non-blocking SYN was accepted by Windows WFP/routing stack!
                // Wait briefly (up to 250ms) for an immediate async error (e.g. WFP/ICMP reject).
                let start = std::time::Instant::now();
                while start.elapsed() < std::time::Duration::from_millis(250) {
                    if let Ok(Some(so_err)) = sock.take_error() {
                        if let Some(code) = so_err.raw_os_error() {
                            if matches!(code, 10013 | 10049 | 10051 | 10065) {
                                return Some(code);
                            }
                        }
                        break;
                    }
                    if sock.peer_addr().is_ok() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                None
            } else {
                let code = e.raw_os_error()?;
                if matches!(code, 10013 | 10049 | 10051 | 10065) {
                    Some(code)
                } else {
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_vs_virtual_classification() {
        assert_eq!(
            looks_virtual_or_tun("Meta", "Wintun Userspace Tunnel", Ipv4Addr::new(198, 18, 0, 1), 53, true),
            (true, true)
        );
        assert_eq!(
            looks_virtual_or_tun("Mihomo", "Wintun Tunnel", Ipv4Addr::new(172, 19, 0, 1), 53, true),
            (true, true)
        );
        assert_eq!(
            looks_virtual_or_tun("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", Ipv4Addr::new(172, 24, 16, 1), 6, false),
            (true, false)
        );
        assert_eq!(
            looks_virtual_or_tun("Tailscale", "Tailscale Tunnel", Ipv4Addr::new(100, 64, 0, 12), 53, false),
            (true, false)
        );
        assert_eq!(
            looks_virtual_or_tun("以太网", "Realtek PCIe GbE Family Controller", Ipv4Addr::new(192, 168, 1, 100), 6, false),
            (false, false)
        );
    }
}
