use serde::Serialize;
use socket2::Socket;
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::windows::io::AsRawSocket,
    ptr,
};
use windows_sys::Win32::{
    Foundation::ERROR_BUFFER_OVERFLOW,
    NetworkManagement::{
        IpHelper::{
            GetAdaptersAddresses, GetBestInterface, GAA_FLAG_INCLUDE_GATEWAYS,
            IP_ADAPTER_ADDRESSES_LH,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        setsockopt, AF_INET, IPPROTO_IP, IP_UNICAST_IF, SOCKADDR_IN, SOCKET, SOCKET_ERROR,
    },
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AdapterInfo {
    pub if_index: u32,
    pub friendly_name: String,
    pub description: String,
    pub ipv4: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub has_gateway: bool,
    pub is_virtual_or_tun: bool,
    pub is_tun: bool,
    pub is_default_route: bool,
    pub if_type: u32,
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
        "meta",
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
        "wireguard",
        "tunnel",
        "tap-",
        "utun",
        "tun0",
        "tun ",
        " tun",
    ];
    if tun_keywords
        .iter()
        .any(|k| lower_n.contains(k) || lower_d.contains(k))
    {
        return true;
    }
    // Proprietary virtual / tunnel adapter holding the system default route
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

/// Query Windows routing table for the interface index currently serving public internet (default route).
fn query_default_route_if_index() -> Option<u32> {
    // 114.114.114.114 in network byte order (IPAddr is u32 in network byte order)
    let dst = u32::from_ne_bytes([114, 114, 114, 114]);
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

    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..4 {
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if ret == 0 {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses 失败 (错误码 {ret})"));
    }

    let mut adapters = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        unsafe {
            let item = &*cur;
            let if_index = item.Anonymous1.Anonymous.IfIndex;
            let if_type = item.IfType;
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

            if oper_up {
                // Pick the best primary IPv4 unicast address per adapter so multi-IP adapters
                // don't appear as duplicate cards in the UI.
                let mut best_ip: Option<Ipv4Addr> = None;
                let mut uni = item.FirstUnicastAddress;
                while !uni.is_null() {
                    let sa = (*uni).Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let raw = u32::from_be(sin.sin_addr.S_un.S_addr);
                        let candidate = Ipv4Addr::from(raw);
                        let replace = match best_ip {
                            None => true,
                            Some(prev) => {
                                (prev.is_link_local() || prev.is_unspecified())
                                    && !candidate.is_link_local()
                                    && !candidate.is_unspecified()
                            }
                        };
                        if replace {
                            best_ip = Some(candidate);
                        }
                    }
                    uni = (*uni).Next;
                }
                if let Some(ipv4) = best_ip {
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
                        gateway,
                        has_gateway,
                        is_virtual_or_tun: is_virtual,
                        is_tun,
                        is_default_route,
                        if_type,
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

    // Score candidates: physical, default route, has gateway, Ethernet (6) > Wi-Fi (71) > others
    let best = all
        .iter()
        .filter(|a| !a.is_virtual_or_tun)
        .max_by_key(|a| {
            let def = if a.is_default_route { 500 } else { 0 };
            let gw = if a.has_gateway { 100 } else { 0 };
            let eth = match a.if_type {
                6 => 20,  // IF_TYPE_ETHERNET_CSMACD
                71 => 10, // IF_TYPE_IEEE80211
                _ => 0,
            };
            let routable = if !a.ipv4.is_link_local() && !a.ipv4.is_unspecified() {
                5
            } else {
                0
            };
            def + gw + eth + routable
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
                "缺少驱动文件 {file}：请确保 {file} 与 TunBridge.exe 位于同一目录"
            ));
        }
    }
    Ok(())
}

/// Bind a socket2::Socket to the physical adapter's IPv4 address AND force egress via IP_UNICAST_IF
pub fn bind_socket_to_interface(sock: &Socket, adapter: &AdapterInfo) -> Result<(), String> {
    let local = SocketAddr::V4(SocketAddrV4::new(adapter.ipv4, 0));
    sock.bind(&local.into())
        .map_err(|e| format!("bind({}) 失败: {e}", adapter.ipv4))?;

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
    Ok(())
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
            looks_virtual_or_tun("以太网", "Realtek PCIe GbE Family Controller", Ipv4Addr::new(192, 168, 1, 100), 6, false),
            (false, false)
        );
    }
}
