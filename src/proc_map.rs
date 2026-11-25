use crate::config::{CompiledRules, RuleAction};
use dashmap::DashMap;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    ffi::CString,
    net::Ipv4Addr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicIsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use windivert::prelude::*;
use windows::Win32::Foundation::HANDLE;
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::AF_INET,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION},
    },
};

#[derive(Debug, Clone)]
struct PidEntry {
    name: String,
    full_path: String,
    updated_at: Instant,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessSocketSummary {
    pub process_name: String,
    pub established: usize,
    pub close_wait: usize,
    pub other_active: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunningProcessInfo {
    pub exe_name: String,
    pub full_path: String,
    pub instance_count: usize,
    pub tcp_established: usize,
    pub tcp_close_wait: usize,
    pub udp_sockets: usize,
    pub matched_action: Option<RuleAction>,
}

pub struct ProcessMonitorHandle {
    stop: Arc<AtomicBool>,
    handles: Vec<Arc<AtomicIsize>>,
    joins: Vec<std::thread::JoinHandle<()>>,
}

impl ProcessMonitorHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h_atom in &self.handles {
            let h = h_atom.load(Ordering::SeqCst);
            if h != 0 {
                unsafe {
                    let _ =
                        windivert_sys::WinDivertShutdown(HANDLE(h), WinDivertShutdownMode::Both);
                }
            }
        }
        for j in self.joins.drain(..) {
            let _ = j.join();
        }
    }
}

pub struct ProcessMapper {
    // (protocol, local_port) -> pid (updated from WinDivert SOCKET + FLOW layers)
    flow_port_pid: DashMap<(u8, u16), u32>,
    // Fast-path cache for sockets belonging to processes that never match BypassTun/Block
    pub pass_port_cache: DashMap<(u8, u16), Instant>,
    pid_name_cache: DashMap<u32, PidEntry>,
    last_tcp_refresh: Mutex<Instant>,
    last_udp_refresh: Mutex<Instant>,
    self_pid: u32,
}

impl ProcessMapper {
    pub fn new() -> Arc<Self> {
        let past = Instant::now() - Duration::from_secs(10);
        let mapper = Arc::new(Self {
            flow_port_pid: DashMap::new(),
            pass_port_cache: DashMap::new(),
            pid_name_cache: DashMap::new(),
            last_tcp_refresh: Mutex::new(past),
            last_udp_refresh: Mutex::new(past),
            self_pid: std::process::id(),
        });
        mapper.warm_from_iphlpapi();
        mapper
    }

    pub fn self_pid(&self) -> u32 {
        self.self_pid
    }

    /// Start both SOCKET-layer (pre-SYN PID capture) and FLOW-layer (established/deleted) sniffers.
    /// Both use SNIFF | RECV_ONLY so they NEVER block any application's socket operations.
    pub fn start_monitors(self: &Arc<Self>) -> Result<ProcessMonitorHandle, String> {
        self.warm_from_iphlpapi();
        self.pass_port_cache.clear();

        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(2);
        let mut joins = Vec::with_capacity(2);

        // 1. FLOW layer (IPv4 non-loopback TCP/UDP)
        let flow_filter = CString::new("ip and !loopback and (tcp or udp)").unwrap();
        let flow_raw = unsafe {
            windivert_sys::WinDivertOpen(
                flow_filter.as_ptr(),
                WinDivertLayer::Flow,
                0,
                WinDivertFlags::new().set_recv_only().set_sniff(),
            )
        };
        if flow_raw.is_invalid() {
            return Err(format!(
                "WinDivert::flow 打开失败 (请使用管理员权限运行): {}",
                std::io::Error::last_os_error()
            ));
        }
        unsafe {
            let _ = windivert_sys::WinDivertSetParam(flow_raw, WinDivertParam::QueueLength, 8192);
        }
        let flow_atom = Arc::new(AtomicIsize::new(flow_raw.0));
        handles.push(Arc::clone(&flow_atom));

        // 2. SOCKET layer (IPv4 non-loopback CONNECT/BIND/CLOSE) — captures PID BEFORE SYN leaves!
        let sock_filter = CString::new(
            "ip and !loopback and (tcp or udp) and (event == CONNECT or event == BIND or event == CLOSE)",
        )
        .unwrap();
        let sock_raw = unsafe {
            windivert_sys::WinDivertOpen(
                sock_filter.as_ptr(),
                WinDivertLayer::Socket,
                0,
                WinDivertFlags::new().set_recv_only().set_sniff(),
            )
        };
        let sock_atom = if !sock_raw.is_invalid() {
            unsafe {
                let _ =
                    windivert_sys::WinDivertSetParam(sock_raw, WinDivertParam::QueueLength, 8192);
            }
            let a = Arc::new(AtomicIsize::new(sock_raw.0));
            handles.push(Arc::clone(&a));
            Some((sock_raw.0, a))
        } else {
            tracing::warn!(
                "WinDivert::socket 打开失败，将仅使用 FLOW 层 + IPHelper 回退: {}",
                std::io::Error::last_os_error()
            );
            None
        };

        // Spawn FLOW listener thread
        {
            let mapper = Arc::clone(self);
            let stop_c = Arc::clone(&stop);
            let atom_c = Arc::clone(&flow_atom);
            let raw_val = flow_raw.0;
            let j = std::thread::Builder::new()
                .name("windivert-flow".into())
                .spawn(move || {
                    let mut addr = windivert_sys::address::WINDIVERT_ADDRESS::default();
                    let mut recv_len = 0u32;
                    while !stop_c.load(Ordering::Relaxed) {
                        let ok = unsafe {
                            windivert_sys::WinDivertRecv(
                                HANDLE(raw_val),
                                std::ptr::null_mut(),
                                0,
                                &mut recv_len,
                                &mut addr,
                            )
                        };
                        if !ok.as_bool() {
                            if stop_c.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        let ev = addr.event();
                        let flow = unsafe { &addr.union_field.Flow };
                        let proto = flow.protocol;
                        let lport = flow.local_port;
                        let pid = flow.process_id;
                        if lport == 0 {
                            continue;
                        }
                        match ev {
                            WinDivertEvent::FlowStablished => {
                                if pid != 0 {
                                    mapper.flow_port_pid.insert((proto, lport), pid);
                                }
                            }
                            WinDivertEvent::FlowDeleted => {
                                mapper.flow_port_pid.remove(&(proto, lport));
                                mapper.pass_port_cache.remove(&(proto, lport));
                            }
                            _ => {}
                        }
                    }
                    unsafe {
                        let _ = windivert_sys::WinDivertClose(HANDLE(raw_val));
                    }
                    atom_c.store(0, Ordering::SeqCst);
                })
                .map_err(|e| format!("启动 FLOW 监听线程失败: {e}"))?;
            joins.push(j);
        }

        // Spawn SOCKET listener thread if opened
        if let Some((sock_val, atom_c)) = sock_atom {
            let mapper = Arc::clone(self);
            let stop_c = Arc::clone(&stop);
            let j = std::thread::Builder::new()
                .name("windivert-socket".into())
                .spawn(move || {
                    let mut addr = windivert_sys::address::WINDIVERT_ADDRESS::default();
                    let mut recv_len = 0u32;
                    while !stop_c.load(Ordering::Relaxed) {
                        let ok = unsafe {
                            windivert_sys::WinDivertRecv(
                                HANDLE(sock_val),
                                std::ptr::null_mut(),
                                0,
                                &mut recv_len,
                                &mut addr,
                            )
                        };
                        if !ok.as_bool() {
                            if stop_c.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        let ev = addr.event();
                        let sock = unsafe { &addr.union_field.Socket };
                        let proto = sock.protocol;
                        let lport = sock.local_port;
                        let pid = sock.process_id;
                        if lport == 0 {
                            continue;
                        }
                        match ev {
                            WinDivertEvent::SocketConnect | WinDivertEvent::SocketBind => {
                                if pid != 0 {
                                    mapper.flow_port_pid.insert((proto, lport), pid);
                                    mapper.pass_port_cache.remove(&(proto, lport));
                                }
                            }
                            WinDivertEvent::SocketClose => {
                                mapper.flow_port_pid.remove(&(proto, lport));
                                mapper.pass_port_cache.remove(&(proto, lport));
                            }
                            _ => {}
                        }
                    }
                    unsafe {
                        let _ = windivert_sys::WinDivertClose(HANDLE(sock_val));
                    }
                    atom_c.store(0, Ordering::SeqCst);
                })
                .map_err(|e| format!("启动 SOCKET 监听线程失败: {e}"))?;
            joins.push(j);
        }

        Ok(ProcessMonitorHandle {
            stop,
            handles,
            joins,
        })
    }

    pub fn prune_caches(&self) {
        if self.pass_port_cache.len() > 2048 {
            let ttl = Duration::from_secs(30);
            self.pass_port_cache.retain(|_, ts| ts.elapsed() < ttl);
        }
        if self.pid_name_cache.len() > 1024 {
            let ttl = Duration::from_secs(60);
            self.pid_name_cache
                .retain(|_, entry| entry.updated_at.elapsed() < ttl);
        }
    }

    fn warm_from_iphlpapi(&self) {
        for row in query_tcp_table() {
            let lport = u16::from_be(row.dwLocalPort as u16);
            if row.dwOwningPid != 0 && lport != 0 {
                self.flow_port_pid.insert((6, lport), row.dwOwningPid);
            }
        }
        for row in query_udp_table() {
            let lport = u16::from_be(row.dwLocalPort as u16);
            if row.dwOwningPid != 0 && lport != 0 {
                self.flow_port_pid.insert((17, lport), row.dwOwningPid);
            }
        }
    }

    fn maybe_refresh_tcp(&self) {
        if let Ok(mut last) = self.last_tcp_refresh.try_lock() {
            if last.elapsed() >= Duration::from_millis(200) {
                *last = Instant::now();
                drop(last);
                for row in query_tcp_table() {
                    let lport = u16::from_be(row.dwLocalPort as u16);
                    if row.dwOwningPid != 0 && lport != 0 {
                        self.flow_port_pid.insert((6, lport), row.dwOwningPid);
                    }
                }
            }
        }
    }

    fn maybe_refresh_udp(&self) {
        if let Ok(mut last) = self.last_udp_refresh.try_lock() {
            if last.elapsed() >= Duration::from_millis(250) {
                *last = Instant::now();
                drop(last);
                for row in query_udp_table() {
                    let lport = u16::from_be(row.dwLocalPort as u16);
                    if row.dwOwningPid != 0 && lport != 0 {
                        self.flow_port_pid.insert((17, lport), row.dwOwningPid);
                    }
                }
            }
        }
    }

    pub fn lookup_tcp_pid(&self, _local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
        if let Some(pid) = self.flow_port_pid.get(&(6, local_port)) {
            return Some(*pid);
        }
        self.maybe_refresh_tcp();
        self.flow_port_pid.get(&(6, local_port)).map(|p| *p)
    }

    pub fn lookup_udp_pid(&self, _local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
        if let Some(pid) = self.flow_port_pid.get(&(17, local_port)) {
            return Some(*pid);
        }
        self.maybe_refresh_udp();
        self.flow_port_pid.get(&(17, local_port)).map(|p| *p)
    }

    /// Return `(exe_name_lowercase, full_path)` for a PID (cached for 20s).
    pub fn get_process_info(&self, pid: u32) -> (String, String) {
        if pid == 0 {
            return ("system".into(), String::new());
        }
        if let Some(entry) = self.pid_name_cache.get(&pid) {
            if entry.updated_at.elapsed() < Duration::from_secs(20) {
                return (entry.name.clone(), entry.full_path.clone());
            }
        }
        let (name, full_path) = query_process_image(pid)
            .unwrap_or_else(|| (format!("pid-{pid}"), String::new()));
        self.pid_name_cache.insert(
            pid,
            PidEntry {
                name: name.clone(),
                full_path: full_path.clone(),
                updated_at: Instant::now(),
            },
        );
        (name, full_path)
    }

    pub fn query_socket_summary(&self, process_names: &[String]) -> Vec<ProcessSocketSummary> {
        let mut map: BTreeMap<String, ProcessSocketSummary> = BTreeMap::new();
        for name in process_names {
            let lower = name.to_ascii_lowercase();
            map.entry(lower.clone())
                .or_insert_with(|| ProcessSocketSummary {
                    process_name: lower,
                    established: 0,
                    close_wait: 0,
                    other_active: 0,
                });
        }

        for row in query_tcp_table() {
            let rip = u32::from_be(row.dwRemoteAddr);
            if rip == 0 {
                continue;
            }
            let (pname, _) = self.get_process_info(row.dwOwningPid);
            if let Some(summary) = map.get_mut(&pname) {
                if row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                    summary.established += 1;
                } else if row.dwState == MIB_TCP_STATE_CLOSE_WAIT as u32 {
                    summary.close_wait += 1;
                } else {
                    summary.other_active += 1;
                }
            }
        }

        map.into_values().collect()
    }

    /// Enumerate all running Windows processes enriched with active TCP/UDP socket counts
    /// and current rule match status — powers the general-purpose process picker & discovery view.
    pub fn enumerate_running_processes(&self, rules: &CompiledRules) -> Vec<RunningProcessInfo> {
        let mut tcp_estab: HashMap<u32, usize> = HashMap::new();
        let mut tcp_cw: HashMap<u32, usize> = HashMap::new();
        for row in query_tcp_table() {
            let rip = u32::from_be(row.dwRemoteAddr);
            if rip == 0 || row.dwOwningPid == 0 {
                continue;
            }
            if row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                *tcp_estab.entry(row.dwOwningPid).or_insert(0) += 1;
            } else if row.dwState == MIB_TCP_STATE_CLOSE_WAIT as u32 {
                *tcp_cw.entry(row.dwOwningPid).or_insert(0) += 1;
            }
        }

        let mut udp_cnt: HashMap<u32, usize> = HashMap::new();
        for row in query_udp_table() {
            if row.dwOwningPid != 0 {
                *udp_cnt.entry(row.dwOwningPid).or_insert(0) += 1;
            }
        }

        let mut by_exe: HashMap<String, RunningProcessInfo> = HashMap::new();

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
                let mut pe: PROCESSENTRY32W = std::mem::zeroed();
                pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if Process32FirstW(snap, &mut pe) != 0 {
                    loop {
                        let pid = pe.th32ProcessID;
                        if pid > 4 && pid != self.self_pid {
                            let nul = pe
                                .szExeFile
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(pe.szExeFile.len());
                            let raw_exe = String::from_utf16_lossy(&pe.szExeFile[..nul]);
                            let exe_lower = raw_exe.to_ascii_lowercase();

                            let full_path = self
                                .pid_name_cache
                                .get(&pid)
                                .map(|e| e.full_path.clone())
                                .or_else(|| query_process_image(pid).map(|(_, p)| p))
                                .unwrap_or_default();

                            let est = *tcp_estab.get(&pid).unwrap_or(&0);
                            let cw = *tcp_cw.get(&pid).unwrap_or(&0);
                            let udp = *udp_cnt.get(&pid).unwrap_or(&0);

                            let entry = by_exe.entry(exe_lower.clone()).or_insert_with(|| {
                                RunningProcessInfo {
                                    exe_name: raw_exe,
                                    full_path: full_path.clone(),
                                    instance_count: 0,
                                    tcp_established: 0,
                                    tcp_close_wait: 0,
                                    udp_sockets: 0,
                                    matched_action: None,
                                }
                            });
                            entry.instance_count += 1;
                            entry.tcp_established += est;
                            entry.tcp_close_wait += cw;
                            entry.udp_sockets += udp;
                            if entry.full_path.is_empty() && !full_path.is_empty() {
                                entry.full_path = full_path;
                            }
                        }
                        if Process32NextW(snap, &mut pe) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snap);
            }
        }

        let mut list: Vec<RunningProcessInfo> = by_exe
            .into_values()
            .map(|mut info| {
                info.matched_action =
                    rules.match_process_default_action(&info.exe_name, &info.full_path);
                info
            })
            .collect();

        // Sort: processes with active sockets first (by total sockets desc), then matched rules, then name
        list.sort_by(|a, b| {
            let a_net = a.tcp_established + a.tcp_close_wait + a.udp_sockets;
            let b_net = b.tcp_established + b.tcp_close_wait + b.udp_sockets;
            b_net
                .cmp(&a_net)
                .then_with(|| b.matched_action.is_some().cmp(&a.matched_action.is_some()))
                .then_with(|| {
                    a.exe_name
                        .to_ascii_lowercase()
                        .cmp(&b.exe_name.to_ascii_lowercase())
                })
        });

        list
    }
}

fn query_process_image(pid: u32) -> Option<(String, String)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let name = Path::new(&full)
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())?;
        Some((name, full))
    }
}

fn query_tcp_table() -> Vec<MIB_TCPROW_OWNER_PID> {
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..4 {
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == NO_ERROR {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows_ptr = table.table.as_ptr();
                return std::slice::from_raw_parts(rows_ptr, count).to_vec();
            }
        }
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            continue;
        }
        break;
    }
    Vec::new()
}

fn query_udp_table() -> Vec<MIB_UDPROW_OWNER_PID> {
    let mut size: u32 = 8 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..4 {
        let ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ret == NO_ERROR {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows_ptr = table.table.as_ptr();
                return std::slice::from_raw_parts(rows_ptr, count).to_vec();
            }
        }
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            continue;
        }
        break;
    }
    Vec::new()
}
