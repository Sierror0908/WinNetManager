use crate::{
    config::{Ipv6Policy, NetworkProfile},
    net_if::AdapterInfo,
    proc_map::ProcessMapper,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
    System::{
        Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegGetValueW,
            RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
            REG_SZ, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        },
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
            SERVICE_STOPPED,
        },
    },
    UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    },
};

#[link(name = "kernel32")]
extern "system" {
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
}

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut std::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut std::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

const CP_OEMCP: u32 = 1;
const CP_ACP: u32 = 0;
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

static SNAPSHOT_LOCK: Mutex<()> = Mutex::new(());
static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const AUTOSTART_TASK_NAME: &str = "WinNetManagerAutoStart";
const FIREWALL_RULE_IN_NAME: &str = "WinNetManager Local Relay";
const FIREWALL_RULE_OUT_NAME: &str = "WinNetManager Direct Outbound";

#[derive(Debug, Clone, Serialize)]
pub struct AdapterExtraInfo {
    pub if_index: u32,
    pub friendly_name: String,
    pub ipv6_bound: Option<bool>,
    pub profile_category: String,
    pub automatic_metric: Option<bool>,
    pub interface_metric: Option<u32>,
    pub dns_is_dhcp: Option<bool>,
    pub dhcp_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisabledAdapterInfo {
    pub friendly_name: String,
    pub description: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvProxyVar {
    pub scope: String, // "user" | "system"
    pub name: String,
    pub value: String,
    pub port_alive: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyLayersStatus {
    pub wininet_enabled: bool,
    pub wininet_server: String,
    pub wininet_override: String,
    pub wininet_pac_url: String,
    pub wininet_wpad_auto: bool,
    pub wininet_port_alive: Option<bool>,
    pub winhttp_proxy: String,
    pub env_proxies: Vec<EnvProxyVar>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagItem {
    pub id: String,
    pub severity: &'static str, // "ok" | "warn" | "error"
    pub title: String,
    pub detail: String,
    pub fix_action: Option<String>,
    pub fix_label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkPanorama {
    pub autostart_enabled: bool,
    pub windivert_service_state: String,
    pub smhnr_disabled: bool,
    pub ncsi_active_probing: bool,
    pub wsl_mirrored_mode: Option<bool>,
    pub uwp_exempt_count: usize,
    pub has_snapshot: bool,
    pub snapshot_count: usize,
    pub proxy_layers: ProxyLayersStatus,
    pub adapter_extras: Vec<AdapterExtraInfo>,
    pub disabled_adapters: Vec<DisabledAdapterInfo>,
    pub diagnostics: Vec<DiagItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotItemView {
    pub id: String,
    pub category: &'static str,
    pub target: String,
    pub original: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsEntry {
    pub ip: String,
    pub host: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default = "default_true_b")]
    pub enabled: bool,
}

fn default_true_b() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiProfileInfo {
    pub ssid: String,
    pub auth: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteEntry {
    pub destination: String,
    pub next_hop: String,
    pub if_index: u32,
    pub interface_alias: String,
    pub route_metric: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct TcpTestResult {
    pub ok: bool,
    pub resolved_ip: String,
    pub latency_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterIpBackup {
    pub if_index: u32,
    pub dhcp: bool,
    pub ipv4: String,
    pub prefix_len: u8,
    pub gateway: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortOwnerInfo {
    pub proto: &'static str,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub pid: u32,
    pub process_name: String,
    pub full_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    #[serde(default)]
    pub wininet_proxy: Option<WinInetBackup>,
    #[serde(default)]
    pub winhttp_was_set: Option<String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>, // key = "user:HTTP_PROXY" -> original value
    #[serde(default)]
    pub adapter_ipv6: BTreeMap<String, bool>, // key = friendly_name -> original ipv6 bound
    #[serde(default)]
    pub adapter_dns: BTreeMap<u32, Vec<String>>, // key = if_index -> original dns (empty = DHCP)
    #[serde(default)]
    pub adapter_metric: BTreeMap<u32, Option<u32>>, // key = if_index -> None = auto, Some(m) = manual
    #[serde(default)]
    pub adapter_profile: BTreeMap<u32, String>, // key = if_index -> "Public" | "Private"
    #[serde(default)]
    pub adapter_ip: BTreeMap<String, AdapterIpBackup>, // key = adapter_name -> original IP/DHCP config
    #[serde(default)]
    pub smhnr_disabled: Option<bool>,
    #[serde(default)]
    pub ncsi_active_probing: Option<u32>,
    #[serde(default)]
    pub wslconfig_backup: Option<String>,
    #[serde(default)]
    pub hosts_backup: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinInetBackup {
    pub enabled: bool,
    pub server: String,
    pub pac_url: String,
}

impl NetworkSnapshot {
    pub fn count(&self) -> usize {
        let mut n = 0;
        if self.wininet_proxy.is_some() {
            n += 1;
        }
        if self.winhttp_was_set.is_some() {
            n += 1;
        }
        if self.smhnr_disabled.is_some() {
            n += 1;
        }
        if self.ncsi_active_probing.is_some() {
            n += 1;
        }
        if self.wslconfig_backup.is_some() {
            n += 1;
        }
        if self.hosts_backup.is_some() {
            n += 1;
        }
        n += self.env_vars.len()
            + self.adapter_ipv6.len()
            + self.adapter_dns.len()
            + self.adapter_metric.len()
            + self.adapter_profile.len()
            + self.adapter_ip.len();
        n
    }
}

pub fn snapshot_path_for(config_path: &Path) -> PathBuf {
    config_path.with_file_name("network_snapshot.json")
}

pub fn load_snapshot(config_path: &Path) -> NetworkSnapshot {
    let _g = SNAPSHOT_LOCK.lock().ok();
    load_snapshot_unlocked(config_path)
}

fn load_snapshot_unlocked(config_path: &Path) -> NetworkSnapshot {
    let p = snapshot_path_for(config_path);
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_snapshot_unlocked(config_path: &Path, snap: &NetworkSnapshot) {
    let p = snapshot_path_for(config_path);
    if snap.count() == 0 {
        let _ = fs::remove_file(&p);
        return;
    }
    if let Ok(raw) = serde_json::to_string_pretty(snap) {
        let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = p.with_extension(format!("json.{}.{seq}.tmp", std::process::id()));
        if fs::write(&tmp, &raw).is_ok() {
            if fs::rename(&tmp, &p).is_err() {
                let _ = fs::write(&p, &raw);
                let _ = fs::remove_file(&tmp);
            }
        }
    }
}

fn update_snapshot<F>(config_path: &Path, f: F)
where
    F: FnOnce(&mut NetworkSnapshot),
{
    let _g = SNAPSHOT_LOCK.lock().ok();
    let mut snap = load_snapshot_unlocked(config_path);
    f(&mut snap);
    save_snapshot_unlocked(config_path, &snap);
}

fn decode_bytes_with_codepage(bytes: &[u8], codepage: u32) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    let len = unsafe {
        MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    if len <= 0 {
        return None;
    }
    let mut wide = vec![0u16; len as usize];
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            len,
        )
    };
    if written <= 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&wide[..written as usize]))
}

fn decode_oem_or_utf8(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.strip_prefix('\u{FEFF}').unwrap_or(s).to_string();
    }
    decode_bytes_with_codepage(bytes, CP_OEMCP)
        .or_else(|| decode_bytes_with_codepage(bytes, CP_ACP))
        .unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
}

fn read_text_auto_encoding(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if let Ok(s) = std::str::from_utf8(&bytes) {
        return Ok(s.strip_prefix('\u{FEFF}').unwrap_or(s).to_string());
    }
    decode_bytes_with_codepage(&bytes, CP_ACP)
        .or_else(|| decode_bytes_with_codepage(&bytes, CP_OEMCP))
        .ok_or_else(|| "无法识别文件文本编码".to_string())
}

fn run_hidden(prog: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(prog)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 {prog} 失败: {e}"))?;
    let stdout = decode_oem_or_utf8(&output.stdout).trim().to_string();
    let stderr = decode_oem_or_utf8(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else {
        Err(if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("{prog} 退出码 {:?}", output.status.code())
        })
    }
}

fn run_ps(script: &str) -> Result<String, String> {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; {script}"
    );
    run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &wrapped],
    )
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn ps_wildcard_escaped(s: &str) -> String {
    format!("[System.Management.Automation.WildcardPattern]::Escape({})", ps_quote(s))
}

fn notify_wininet_settings_changed() {
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

// ---------- Windows Defender Firewall Auto-Allow for Local Relay & P2P ----------

fn is_public_firewall_enabled() -> bool {
    reg_read_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile",
        "EnableFirewall",
    )
    .unwrap_or(0)
        != 0
}

/// Inspect HKLM FirewallRules natively to check whether `exe_path` already has active
/// all-protocol Allow rules for both Inbound (`dir=in`) and Outbound (`dir=out`) covering Public/Any profile.
pub fn has_firewall_allow_for_exe(exe_path: &Path) -> bool {
    let (has_in, has_out) = check_firewall_rules_for_exe(exe_path);
    has_in && has_out
}

fn check_firewall_rules_for_exe(exe_path: &Path) -> (bool, bool) {
    let target_app_tok = format!("|app={}|", exe_path.to_string_lossy().to_ascii_lowercase());
    let sk: Vec<u16> =
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules\0"
            .encode_utf16()
            .collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let st = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sk.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) };
    if st != ERROR_SUCCESS {
        return (false, false);
    }

    let mut has_in = false;
    let mut has_out = false;
    let mut idx: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u16; 2048];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = (data_buf.len() * 2) as u32;
        let mut val_type: u32 = 0;
        let ret = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr() as *mut u8,
                &mut data_len,
            )
        };
        if ret == ERROR_MORE_DATA {
            if (name_len as usize) + 1 > name_buf.len() {
                name_buf.resize(((name_len as usize) + 64).min(4096), 0);
            }
            let needed_u16 = ((data_len as usize) + 1) / 2 + 16;
            if needed_u16 > data_buf.len() && needed_u16 <= 128 * 1024 {
                data_buf.resize(needed_u16, 0);
                continue;
            }
            // Rule unusually large (>256 KB); skip instead of aborting entire enumeration
            idx += 1;
            continue;
        }
        if ret == ERROR_NO_MORE_ITEMS || ret != ERROR_SUCCESS {
            break;
        }
        idx += 1;
        if val_type == REG_SZ && data_len >= 2 {
            let word_count = ((data_len as usize) / 2).min(data_buf.len());
            let slice = &data_buf[..word_count];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let val_lower = format!("|{}|", String::from_utf16_lossy(&slice[..end]).to_ascii_lowercase());
            // Require all-protocol, unrestricted port/IP allow rule covering Public/Any profile
            if val_lower.contains(&target_app_tok)
                && val_lower.contains("|action=allow|")
                && val_lower.contains("|active=true|")
                && !val_lower.contains("|protocol=")
                && !val_lower.contains("|lport=")
                && !val_lower.contains("|rport=")
                && !val_lower.contains("|ra4=")
            {
                let has_profile_filter = val_lower.contains("|profile=");
                let covers_all = !has_profile_filter
                    || (val_lower.contains("|profile=public|")
                        && val_lower.contains("|profile=private|"));
                if covers_all {
                    if val_lower.contains("|dir=in|") {
                        has_in = true;
                    } else if val_lower.contains("|dir=out|") {
                        has_out = true;
                    }
                    if has_in && has_out {
                        break;
                    }
                }
            }
        }
    }
    unsafe { RegCloseKey(hkey) };
    (has_in, has_out)
}

/// Ensure Windows Defender Firewall permits both inbound local relay + outbound physical-NIC direct
/// traffic (all protocols, all profiles) for the current `WinNetManager.exe`.
/// Returns `Ok(true)` if new/updated rules were created, `Ok(false)` if already present.
pub fn ensure_self_firewall_rule() -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
    let (has_in, has_out) = check_firewall_rules_for_exe(&exe);
    if has_in && has_out {
        return Ok(false);
    }
    let exe_str = exe.to_string_lossy().to_string();
    let prog_arg = format!("program={exe_str}");

    if !has_in {
        let name_arg = format!("name={FIREWALL_RULE_IN_NAME}");
        let _ = run_hidden("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &name_arg]);
        run_hidden(
            "netsh.exe",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &name_arg,
                "dir=in",
                "action=allow",
                &prog_arg,
                "profile=any",
                "enable=yes",
            ],
        )
        .map_err(|e| format!("添加 Windows 防火墙入站放行规则失败: {e}"))?;
    }

    if !has_out {
        let name_arg = format!("name={FIREWALL_RULE_OUT_NAME}");
        let _ = run_hidden("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &name_arg]);
        run_hidden(
            "netsh.exe",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &name_arg,
                "dir=out",
                "action=allow",
                &prog_arg,
                "profile=any",
                "enable=yes",
            ],
        )
        .map_err(|e| format!("添加 Windows 防火墙出站放行规则失败: {e}"))?;
    }

    Ok(true)
}

// ---------- Task Scheduler Autostart (No-UAC Silent Admin Launch) ----------

pub fn is_autostart_enabled() -> bool {
    run_hidden("schtasks.exe", &["/Query", "/TN", AUTOSTART_TASK_NAME]).is_ok()
}

pub fn set_autostart_enabled(enable: bool) -> Result<String, String> {
    if enable {
        let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
        let tr = format!("\"{}\" --minimized", exe.display());
        run_hidden(
            "schtasks.exe",
            &[
                "/Create",
                "/F",
                "/TN",
                AUTOSTART_TASK_NAME,
                "/TR",
                &tr,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
            ],
        )
        .map_err(|e| format!("创建开机计划任务失败（需管理员权限）: {e}"))?;
        Ok("已开启开机管理员静默自启（免 UAC 弹窗，登录自动最小化至托盘）".into())
    } else {
        if !is_autostart_enabled() {
            return Ok("开机自启动已处于关闭状态".into());
        }
        run_hidden("schtasks.exe", &["/Delete", "/F", "/TN", AUTOSTART_TASK_NAME])
            .map_err(|e| format!("关闭开机自启失败（需管理员权限）: {e}"))?;
        Ok("已关闭开机自启动".into())
    }
}

// ---------- Registry Helpers ----------

fn reg_read_string(root: HKEY, subkey: &str, name: &str) -> Option<String> {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut size: u32 = 0;
    let st = unsafe {
        RegGetValueW(
            root,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if st != ERROR_SUCCESS || size < 2 || size > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize + 1) / 2];
    let st2 = unsafe {
        RegGetValueW(
            root,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    if st2 != ERROR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn reg_read_dword(root: HKEY, subkey: &str, name: &str) -> Option<u32> {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut val: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let st = unsafe {
        RegGetValueW(
            root,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut val as *mut u32 as *mut _,
            &mut size,
        )
    };
    if st == ERROR_SUCCESS {
        Some(val)
    } else {
        None
    }
}

fn reg_read_binary(root: HKEY, subkey: &str, name: &str) -> Option<Vec<u8>> {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut size: u32 = 0;
    let st = unsafe {
        RegGetValueW(
            root,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if st != ERROR_SUCCESS || size == 0 || size > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let st2 = unsafe {
        RegGetValueW(
            root,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    if st2 == ERROR_SUCCESS {
        Some(buf)
    } else {
        None
    }
}

fn reg_write_dword(root: HKEY, subkey: &str, name: &str, value: u32) -> Result<(), String> {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disp: u32 = 0;
    let st = unsafe {
        RegCreateKeyExW(
            root,
            sk.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if st != ERROR_SUCCESS {
        return Err(format!("打开注册表键失败 (code={st})"));
    }
    let st2 = unsafe {
        RegSetValueExW(
            hkey,
            vn.as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if st2 != ERROR_SUCCESS {
        return Err(format!("写入注册表值失败 (code={st2})"));
    }
    Ok(())
}

fn reg_write_string(root: HKEY, subkey: &str, name: &str, value: &str) -> Result<(), String> {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disp: u32 = 0;
    let st = unsafe {
        RegCreateKeyExW(
            root,
            sk.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if st != ERROR_SUCCESS {
        return Err(format!("打开注册表键失败 (code={st})"));
    }
    let st2 = unsafe {
        RegSetValueExW(
            hkey,
            vn.as_ptr(),
            0,
            windows_sys::Win32::System::Registry::REG_SZ,
            val_w.as_ptr() as *const u8,
            (val_w.len() * 2) as u32,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if st2 != ERROR_SUCCESS {
        return Err(format!("写入注册表值失败 (code={st2})"));
    }
    Ok(())
}

fn reg_delete_value(root: HKEY, subkey: &str, name: &str) -> Result<(), String> {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let st = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if st != ERROR_SUCCESS {
        return Ok(());
    }
    let _ = unsafe { RegDeleteValueW(hkey, vn.as_ptr()) };
    unsafe { RegCloseKey(hkey) };
    Ok(())
}

fn broadcast_env_change() {
    let env_w: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut result: usize = 0;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        );
    }
}

// ---------- Diagnostics & Panorama Scanning ----------

fn probe_single_proxy_entry(raw: &str) -> Option<bool> {
    let after_eq = raw.split('=').last().unwrap_or(raw).trim();
    if after_eq.is_empty() {
        return None;
    }
    // Strip scheme case-insensitively (e.g. HTTP://, socks5h://)
    let without_scheme = if let Some(idx) = after_eq.find("://") {
        &after_eq[idx + 3..]
    } else {
        after_eq
    };
    let authority = without_scheme.split('/').next().unwrap_or("");
    // Strip optional user:pass@ credentials
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority).trim();
    let (host, port_s) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let p = tail.strip_prefix(':')?;
        (h, p)
    } else {
        host_port.rsplit_once(':')?
    };
    let port: u16 = port_s.trim().parse().ok()?;
    let host_l = host.trim().to_ascii_lowercase();
    if host_l == "127.0.0.1" || host_l == "localhost" {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
            return Some(true);
        }
        if host_l == "localhost" {
            let addr6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
            return Some(TcpStream::connect_timeout(&addr6, Duration::from_millis(120)).is_ok());
        }
        return Some(false);
    }
    if host_l == "::1" {
        let addr6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        return Some(TcpStream::connect_timeout(&addr6, Duration::from_millis(120)).is_ok());
    }
    None
}

fn probe_local_proxy_alive(server_str: &str) -> Option<bool> {
    let s = server_str.trim();
    if s.is_empty() {
        return None;
    }
    let mut saw_local = false;
    for part in s.split(';').map(|x| x.trim()).filter(|x| !x.is_empty()) {
        if let Some(alive) = probe_single_proxy_entry(part) {
            saw_local = true;
            if !alive {
                return Some(false);
            }
        }
    }
    if saw_local {
        Some(true)
    } else {
        None
    }
}

fn enumerate_env_proxy_vars(root: HKEY, subkey: &str, scope: &str, out: &mut Vec<EnvProxyVar>) {
    let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } != ERROR_SUCCESS {
        return;
    }
    let mut idx: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u16; 1024];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = (data_buf.len() * 2) as u32;
        let mut val_type: u32 = 0;
        let ret = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr() as *mut u8,
                &mut data_len,
            )
        };
        if ret == ERROR_MORE_DATA {
            let need_u16 = ((data_len as usize) + 1) / 2 + 16;
            if need_u16 > data_buf.len() && need_u16 <= 32768 {
                data_buf.resize(need_u16, 0);
                continue;
            }
            idx += 1;
            continue;
        }
        if ret == ERROR_NO_MORE_ITEMS || ret != ERROR_SUCCESS {
            break;
        }
        idx += 1;
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            continue;
        }
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if !name.eq_ignore_ascii_case("HTTP_PROXY")
            && !name.eq_ignore_ascii_case("HTTPS_PROXY")
            && !name.eq_ignore_ascii_case("ALL_PROXY")
        {
            continue;
        }
        let wlen = ((data_len as usize) / 2).min(data_buf.len());
        let end = data_buf[..wlen].iter().position(|&c| c == 0).unwrap_or(wlen);
        let val = String::from_utf16_lossy(&data_buf[..end]).trim().to_string();
        if !val.is_empty() {
            out.push(EnvProxyVar {
                scope: scope.into(),
                name,
                port_alive: probe_local_proxy_alive(&val),
                value: val,
            });
        }
    }
    unsafe { RegCloseKey(hkey) };
}

pub fn query_windivert_service_state() -> String {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "unknown".into();
        }
        let name: Vec<u16> = "WinDivert\0".encode_utf16().collect();
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return "not_installed".into();
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut st) != 0;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if !ok {
            return "unknown".into();
        }
        match st.dwCurrentState {
            SERVICE_RUNNING => "running".into(),
            SERVICE_STOPPED => "stopped".into(),
            _ => "transitioning".into(),
        }
    }
}

fn read_proxy_layers() -> ProxyLayersStatus {
    const INET_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    let wininet_enabled = reg_read_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable").unwrap_or(0) != 0;
    let wininet_server =
        reg_read_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer").unwrap_or_default();
    let wininet_override =
        reg_read_string(HKEY_CURRENT_USER, INET_KEY, "ProxyOverride").unwrap_or_default();
    let wininet_pac_url =
        reg_read_string(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL").unwrap_or_default();
    let wininet_wpad_auto = reg_read_binary(
        HKEY_CURRENT_USER,
        &format!("{INET_KEY}\\Connections"),
        "DefaultConnectionSettings",
    )
    .and_then(|b| b.get(8).copied())
    .map(|flags| (flags & 0x08) != 0)
    .unwrap_or(false);
    let wininet_port_alive = if wininet_enabled {
        probe_local_proxy_alive(&wininet_server)
    } else if !wininet_pac_url.trim().is_empty() {
        probe_local_proxy_alive(&wininet_pac_url)
    } else {
        None
    };

    // WinHTTP proxy (run_hidden now decodes OEM/GBK properly on Chinese Windows)
    let winhttp_proxy = run_hidden("netsh.exe", &["winhttp", "show", "proxy"])
        .ok()
        .and_then(|out| {
            for line in out.lines() {
                let l = line.trim();
                if l.contains("Proxy Server") || l.contains("代理服务器") {
                    if let Some((_, rhs)) = l.split_once(':') {
                        let val = rhs.trim();
                        if !val.is_empty() && !val.contains("Direct") && !val.contains("直接访问") {
                            return Some(val.to_string());
                        }
                    }
                }
            }
            None
        })
        .unwrap_or_default();

    // Environment variables (User + System) via exact RegEnumValueW (avoids case-insensitive 2x duplicates)
    let mut env_proxies = Vec::new();
    enumerate_env_proxy_vars(HKEY_CURRENT_USER, "Environment", "user", &mut env_proxies);
    enumerate_env_proxy_vars(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
        "system",
        &mut env_proxies,
    );

    ProxyLayersStatus {
        wininet_enabled,
        wininet_server,
        wininet_override,
        wininet_pac_url,
        wininet_wpad_auto,
        wininet_port_alive,
        winhttp_proxy,
        env_proxies,
    }
}

fn read_smhnr_disabled() -> bool {
    reg_read_dword(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
        "DisableSmartNameResolution",
    )
    .unwrap_or(0)
        != 0
}

fn read_ncsi_active_probing() -> bool {
    reg_read_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
        "EnableActiveProbing",
    )
    .unwrap_or(1)
        != 0
}

fn windows_build_number() -> u32 {
    reg_read_string(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        "CurrentBuildNumber",
    )
    .and_then(|s| s.trim().parse::<u32>().ok())
    .unwrap_or(0)
}

fn read_wsl_mirrored_mode(adapters: &[AdapterInfo]) -> Option<bool> {
    let has_wsl = adapters.iter().any(|a| {
        let n = a.friendly_name.to_ascii_lowercase();
        let d = a.description.to_ascii_lowercase();
        n.contains("wsl") || d.contains("wsl")
    });
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from)?;
    let cfg_path = home.join(".wslconfig");
    let cfg = read_text_auto_encoding(&cfg_path).unwrap_or_default();
    let mirrored = cfg.lines().any(|l| {
        let no_comment = l.split('#').next().unwrap_or("").split(';').next().unwrap_or("");
        let norm: String = no_comment
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        norm == "networkingmode=mirrored"
    });
    if mirrored {
        Some(true)
    } else if has_wsl {
        Some(false)
    } else {
        None
    }
}

fn count_uwp_loopback_exemptions() -> usize {
    run_hidden("CheckNetIsolation.exe", &["LoopbackExempt", "-s"])
        .map(|out| {
            out.lines()
                .filter(|l| l.trim().starts_with('[') && l.contains(']'))
                .count()
        })
        .unwrap_or(0)
}

#[derive(Deserialize)]
struct PsAdapterExtra {
    #[serde(rename = "IfIndex")]
    if_index: u32,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Ipv6Bound")]
    ipv6_bound: Option<bool>,
    #[serde(rename = "Category")]
    category: Option<String>,
    #[serde(rename = "AutoMetric")]
    auto_metric: Option<bool>,
    #[serde(rename = "Metric")]
    metric: Option<u32>,
    #[serde(rename = "DnsDhcp")]
    dns_dhcp: Option<bool>,
    #[serde(rename = "DhcpEnabled")]
    dhcp_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct PsDisabledAdapter {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Desc")]
    desc: Option<String>,
    #[serde(rename = "Status")]
    status: Option<String>,
}

#[derive(Deserialize)]
struct PsAdapterBundle {
    #[serde(default)]
    extras: Vec<PsAdapterExtra>,
    #[serde(default)]
    disabled: Vec<PsDisabledAdapter>,
}

fn query_adapter_extras(adapters: &[AdapterInfo]) -> (Vec<AdapterExtraInfo>, Vec<DisabledAdapterInfo>) {
    let script = r#"
$profiles = @{}
try { Get-NetConnectionProfile | ForEach-Object { $profiles[$_.InterfaceIndex] = $_.NetworkCategory.ToString() } } catch {}
$v6 = @{}
try { Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | ForEach-Object { $v6[$_.Name] = [bool]$_.Enabled } } catch {}
$ipif = @{}
try { Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $ipif[$_.InterfaceIndex] = $_ } } catch {}
$out = @()
$dis = @()
try {
  Get-NetAdapter | ForEach-Object {
    if ($_.Status -eq 'Up') {
      $idx = [int]$_.ifIndex
      $nm = $_.Name
      $ii = $ipif[$idx]
      $dnsDhcp = $null
      try {
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($_.InterfaceGuid)"
        $ns = (Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction SilentlyContinue).NameServer
        $dnsDhcp = [string]::IsNullOrWhiteSpace($ns)
      } catch {}
      $out += [PSCustomObject]@{
        IfIndex = $idx
        Name = $nm
        Ipv6Bound = if ($v6.ContainsKey($nm)) { $v6[$nm] } else { $null }
        Category = if ($profiles.ContainsKey($idx)) { $profiles[$idx] } else { '' }
        AutoMetric = if ($ii) { $ii.AutomaticMetric -eq 'Enabled' } else { $null }
        Metric = if ($ii) { [int]$ii.InterfaceMetric } else { $null }
        DnsDhcp = $dnsDhcp
        DhcpEnabled = if ($ii) { $ii.Dhcp -eq 'Enabled' } else { $null }
      }
    } elseif ($_.Status -eq 'Disabled') {
      $dis += [PSCustomObject]@{
        Name = $_.Name
        Desc = $_.InterfaceDescription
        Status = $_.Status.ToString()
      }
    }
  }
} catch {}
[PSCustomObject]@{ extras = @($out); disabled = @($dis) } | ConvertTo-Json -Depth 4 -Compress
"#;

    if let Ok(json) = run_ps(script) {
        if let Ok(bundle) = serde_json::from_str::<PsAdapterBundle>(&json) {
            let extras = bundle
                .extras
                .into_iter()
                .map(|r| AdapterExtraInfo {
                    if_index: r.if_index,
                    friendly_name: r.name,
                    ipv6_bound: r.ipv6_bound,
                    profile_category: r.category.unwrap_or_default(),
                    automatic_metric: r.auto_metric,
                    interface_metric: r.metric,
                    dns_is_dhcp: r.dns_dhcp,
                    dhcp_enabled: r.dhcp_enabled,
                })
                .collect();
            let disabled = bundle
                .disabled
                .into_iter()
                .map(|d| DisabledAdapterInfo {
                    friendly_name: d.name,
                    description: d.desc.unwrap_or_default(),
                    status: d.status.unwrap_or_else(|| "Disabled".into()),
                })
                .collect();
            return (extras, disabled);
        }
    }

    // Graceful fallback if PowerShell is unavailable
    let extras = adapters
        .iter()
        .map(|a| AdapterExtraInfo {
            if_index: a.if_index,
            friendly_name: a.friendly_name.clone(),
            ipv6_bound: Some(a.has_ipv6),
            profile_category: String::new(),
            automatic_metric: None,
            interface_metric: Some(a.metric),
            dns_is_dhcp: None,
            dhcp_enabled: None,
        })
        .collect();
    (extras, Vec::new())
}

pub fn scan_network_panorama(
    config_path: &Path,
    adapters: &[AdapterInfo],
    physical: Option<&AdapterInfo>,
    ipv6_policy: Ipv6Policy,
    bypass_fake_ip: bool,
    bypass_module_enabled: bool,
) -> NetworkPanorama {
    let (autostart_enabled, uwp_exempt_count, proxy_layers, (adapter_extras, disabled_adapters)) =
        std::thread::scope(|s| {
            let t_auto = s.spawn(is_autostart_enabled);
            let t_uwp = s.spawn(count_uwp_loopback_exemptions);
            let t_proxy = s.spawn(read_proxy_layers);
            let t_extras = s.spawn(|| query_adapter_extras(adapters));
            (
                t_auto.join().unwrap_or(false),
                t_uwp.join().unwrap_or(0),
                t_proxy.join().unwrap_or_else(|_| read_proxy_layers()),
                t_extras.join().unwrap_or_else(|_| (Vec::new(), Vec::new())),
            )
        });
    let windivert_service_state = query_windivert_service_state();
    let smhnr_disabled = read_smhnr_disabled();
    let ncsi_active_probing = read_ncsi_active_probing();
    let wsl_mirrored_mode = read_wsl_mirrored_mode(adapters);
    let snap = load_snapshot(config_path);
    let snapshot_count = snap.count();

    let mut diagnostics: Vec<DiagItem> = Vec::new();

    // 0. Firewall self-allow check (only relevant when optional Process Bypass module is enabled)
    if bypass_module_enabled && is_public_firewall_enabled() {
        if let Ok(exe) = std::env::current_exe() {
            if !has_firewall_allow_for_exe(&exe) {
                diagnostics.push(DiagItem {
                    id: "firewall_block_self".into(),
                    severity: "error",
                    title: "Windows 防火墙未完整放行进程旁路入站/出站".into(),
                    detail: "代理 TUN 虚拟网卡默认属于「公用网络」，开启进程旁路模块时需要放行当前程序入站与出站。".into(),
                    fix_action: Some("allow_self_firewall".into()),
                    fix_label: Some("一键放行防火墙".into()),
                });
            }
        }
    }

    // 0b. Live probe physical NIC direct egress for WFP / proxy Network Lock / strict-route (WSAEACCES 10013)
    if let Some(phys) = physical {
        if let Some(code) = crate::net_if::probe_physical_egress_block(
            phys,
            std::net::Ipv4Addr::new(223, 5, 5, 5),
        ) {
            if code == 10013 {
                diagnostics.push(DiagItem {
                    id: "wfp_egress_blocked".into(),
                    severity: if bypass_module_enabled { "error" } else { "warn" },
                    title: format!(
                        "检测到物理网卡「{}」存在 WFP 出站锁定 (10013)",
                        phys.friendly_name
                    ),
                    detail: if bypass_module_enabled {
                        "代理客户端开启了 Network Lock / 严格路由，拦截了进程旁路直连。请在代理软件中关闭 Network Lock 后重试。".into()
                    } else {
                        "当前代理客户端可能开启了 Network Lock / 严格路由（零驱动网络管理完全不受影响；若后续需要启用「进程旁路」模块则需先关闭该锁）。".into()
                    },
                    fix_action: None,
                    fix_label: None,
                });
            } else {
                diagnostics.push(DiagItem {
                    id: "phys_egress_unreachable".into(),
                    severity: "warn",
                    title: format!(
                        "物理网卡「{}」直连探测异常 (Winsock {code})",
                        phys.friendly_name
                    ),
                    detail: "绑定物理网卡出站时收到系统网络/路由错误，请检查网关连通性。".into(),
                    fix_action: None,
                    fix_label: None,
                });
            }
        }
    }

    // 0c. NCSI active probing disabled -> Windows false "No Internet" globe icon
    if !ncsi_active_probing {
        diagnostics.push(DiagItem {
            id: "ncsi_disabled".into(),
            severity: "warn",
            title: "Windows NCSI 网络连通性探测已被关闭".into(),
            detail: "可能导致任务栏显示「无 Internet」小地球，进而影响微软商店、Office 与 Teams 联网。".into(),
            fix_action: Some("fix_ncsi".into()),
            fix_label: Some("恢复 NCSI 探测".into()),
        });
    }

    // 1. Dead system proxy / PAC port check
    let has_active_wininet = proxy_layers.wininet_enabled || !proxy_layers.wininet_pac_url.trim().is_empty();
    if has_active_wininet && proxy_layers.wininet_port_alive == Some(false) {
        let target_label = if proxy_layers.wininet_enabled && !proxy_layers.wininet_server.is_empty() {
            proxy_layers.wininet_server.as_str()
        } else {
            proxy_layers.wininet_pac_url.as_str()
        };
        diagnostics.push(DiagItem {
            id: "dead_wininet_proxy".into(),
            severity: "error",
            title: "检测到失效的系统代理残留".into(),
            detail: format!(
                "WinINet 系统代理/PAC 仍指向 {target_label}，但该本地端口未监听，可能导致浏览器或软件断网。"
            ),
            fix_action: Some("clean_wininet_proxy".into()),
            fix_label: Some("一键清理系统代理".into()),
        });
    }

    // 2. Dead env proxy check
    let dead_envs: Vec<&EnvProxyVar> = proxy_layers
        .env_proxies
        .iter()
        .filter(|v| v.port_alive == Some(false))
        .collect();
    if !dead_envs.is_empty() {
        let names: Vec<&str> = dead_envs.iter().map(|v| v.name.as_str()).collect();
        diagnostics.push(DiagItem {
            id: "dead_env_proxy".into(),
            severity: "error",
            title: "环境变量存在死链代理残留".into(),
            detail: format!(
                "{} 指向未监听的本地端口，会导致 Git / npm / 终端报 Connection refused。",
                names.join(", ")
            ),
            fix_action: Some("clean_dead_env_proxies".into()),
            fix_label: Some("清理失效环境变量".into()),
        });
    }

    // 3. WinHTTP proxy residue check
    if !proxy_layers.winhttp_proxy.is_empty()
        && probe_local_proxy_alive(&proxy_layers.winhttp_proxy) == Some(false)
    {
        diagnostics.push(DiagItem {
            id: "dead_winhttp_proxy".into(),
            severity: "warn",
            title: "WinHTTP 存在失效代理配置".into(),
            detail: format!(
                "WinHTTP 当前指向 {} 但端口未监听，可能影响系统更新或后台服务。",
                proxy_layers.winhttp_proxy
            ),
            fix_action: Some("reset_winhttp_proxy".into()),
            fix_label: Some("重置 WinHTTP".into()),
        });
    }

    // 4. Physical adapter Public profile warning
    if let Some(phys) = physical {
        if let Some(extra) = adapter_extras.iter().find(|e| e.if_index == phys.if_index) {
            if extra.profile_category.eq_ignore_ascii_case("Public") && phys.ipv4.is_private() {
                diagnostics.push(DiagItem {
                    id: format!("public_profile_{}", phys.if_index),
                    severity: "warn",
                    title: format!("主网卡「{}」当前为「公用网络」", phys.friendly_name),
                    detail: "Windows 公用配置会静默拦截局域网共享、NAS、SMB 与本地开发端口入站。若在家庭/办公网，建议切回「专用」。".into(),
                    fix_action: Some(format!("set_profile_private:{}", phys.if_index)),
                    fix_label: Some("切换为专用网络".into()),
                });
            }
        }
        // Check router link-local fe80:: IPv6 DNS competing with IPv4 DNS
        let has_ll_v6_dns = phys
            .dns_servers
            .iter()
            .any(|d| d.to_ascii_lowercase().starts_with("fe80:"));
        if has_ll_v6_dns && (!bypass_module_enabled || ipv6_policy == Ipv6Policy::Allow) {
            diagnostics.push(DiagItem {
                id: "ipv6_dns_hijack".into(),
                severity: "warn",
                title: "检测到路由器 IPv6 DNS (fe80::) 优先抢占".into(),
                detail: if bypass_module_enabled {
                    "Windows 11 会优先使用 IPv6 DNS，可能绕过自定义 IPv4 DNS 或导致直连应用撞上 IPv6 黑洞。".into()
                } else {
                    "Windows 11 会优先使用路由器下发的 IPv6 DNS (fe80::)，若你自定义了 IPv4 DNS，可能会被此项绕过。可在「网卡与场景」关闭该网卡 IPv6。".into()
                },
                fix_action: if bypass_module_enabled {
                    Some("enable_ipv6_fallback".into())
                } else {
                    Some("goto_adapters".into())
                },
                fix_label: if bypass_module_enabled {
                    Some("开启旁路 IPv6 回退".into())
                } else {
                    Some("前往网卡管理".into())
                },
            });
        }
    }

    // 5. TUN Fake-IP + IPv6 + SMHNR check
    let tuns: Vec<&AdapterInfo> = adapters.iter().filter(|a| a.is_tun).collect();
    if !tuns.is_empty() {
        if bypass_module_enabled {
            let has_fake = tuns
                .iter()
                .any(|t| t.ipv4.octets()[0] == 198 && (t.ipv4.octets()[1] == 18 || t.ipv4.octets()[1] == 19));
            if has_fake && !bypass_fake_ip {
                diagnostics.push(DiagItem {
                    id: "fake_ip_tip".into(),
                    severity: "warn",
                    title: "代理 TUN 正在使用 Fake-IP (198.18.x.x)".into(),
                    detail: "走域名的直连软件（网盘、QQ 等）若无法被旁路，可开启「Fake-IP 智能直连」自动嗅探 SNI/Host。".into(),
                    fix_action: Some("goto_settings".into()),
                    fix_label: Some("前往设置".into()),
                });
            }
            let any_ipv6 = adapters.iter().any(|a| a.has_ipv6);
            if any_ipv6 && ipv6_policy == Ipv6Policy::Allow {
                diagnostics.push(DiagItem {
                    id: "tun_ipv6_leak".into(),
                    severity: "warn",
                    title: "系统存在公网 IPv6，旁路进程可能经 IPv6 绕过分流".into(),
                    detail: "开启「旁路进程回退 IPv4」后，仅对直连规则应用拦截 IPv6 使其秒级回退 IPv4 直出，不影响其他软件使用 IPv6。".into(),
                    fix_action: Some("enable_ipv6_fallback".into()),
                    fix_label: Some("开启引擎 IPv6 回退".into()),
                });
            }
        }
        if !smhnr_disabled {
            diagnostics.push(DiagItem {
                id: "smhnr_enabled".into(),
                severity: "warn",
                title: "Windows 多宿主 DNS 并发解析 (SMHNR) 处于开启状态".into(),
                detail: "系统会同时向物理网卡和 TUN 并发发 DNS 请求，可能引发 DNS 泄漏或解析结果飘忽。".into(),
                fix_action: Some("disable_smhnr".into()),
                fix_label: Some("关闭 SMHNR".into()),
            });
        }
    }

    // 6. WSL2 NAT + TUN warning (mirrored mode requires Windows 11 22H2+ Build 22621+)
    if wsl_mirrored_mode == Some(false) && !tuns.is_empty() && windows_build_number() >= 22621 {
        diagnostics.push(DiagItem {
            id: "wsl_nat_tun".into(),
            severity: "warn",
            title: "检测到 WSL2 (NAT 模式) 与代理 TUN 共存".into(),
            detail: "NAT 模式下 WSL2 常与 TUN/VPN 路由冲突导致 Linux 断网。可一键写入 .wslconfig 启用镜像网络模式（自动保留原配置备份）。".into(),
            fix_action: Some("fix_wsl_mirrored".into()),
            fix_label: Some("一键配置镜像模式".into()),
        });
    }

    if diagnostics.is_empty() {
        diagnostics.push(DiagItem {
            id: "all_good".into(),
            severity: "ok",
            title: "本机网络状态健康".into(),
            detail: "未检测到代理端口死链残留、公用网络误切换、NCSI 异常或明显路由冲突。".into(),
            fix_action: None,
            fix_label: None,
        });
    }

    NetworkPanorama {
        autostart_enabled,
        windivert_service_state,
        smhnr_disabled,
        ncsi_active_probing,
        wsl_mirrored_mode,
        uwp_exempt_count,
        has_snapshot: snapshot_count > 0,
        snapshot_count,
        proxy_layers,
        adapter_extras,
        disabled_adapters,
        diagnostics,
    }
}

// ---------- Snapshot-Backed Safe System Network Actions ----------

pub fn toggle_adapter_ipv6(
    config_path: &Path,
    adapter_name: &str,
    enable: bool,
) -> Result<String, String> {
    let esc_name = ps_wildcard_escaped(adapter_name);
    let orig_opt = if !load_snapshot(config_path).adapter_ipv6.contains_key(adapter_name) {
        let check_script = format!(
            "(Get-NetAdapterBinding -Name ({esc_name}) -ComponentID ms_tcpip6).Enabled"
        );
        run_ps(&check_script)
            .ok()
            .map(|out| out.trim().eq_ignore_ascii_case("True"))
    } else {
        None
    };

    let verb = if enable {
        "Enable-NetAdapterBinding"
    } else {
        "Disable-NetAdapterBinding"
    };
    let script = format!("{verb} -Name ({esc_name}) -ComponentID ms_tcpip6");
    run_ps(&script).map_err(|e| format!("修改网卡 IPv6 失败: {e}"))?;

    if let Some(orig) = orig_opt {
        update_snapshot(config_path, |snap| {
            snap.adapter_ipv6
                .entry(adapter_name.to_string())
                .or_insert(orig);
        });
    }
    Ok(format!(
        "已{}网卡「{adapter_name}」的 IPv6（已保留原值快照）",
        if enable { "开启" } else { "关闭" }
    ))
}

pub fn set_adapter_dns(
    config_path: &Path,
    if_index: u32,
    dns_servers: Vec<String>,
) -> Result<String, String> {
    let cleaned: Vec<String> = dns_servers
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for ip in &cleaned {
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(format!("无效的 IPv4 DNS 地址: {ip}"));
        }
    }

    let orig_opt = if !load_snapshot(config_path).adapter_dns.contains_key(&if_index) {
        let cur_script = format!(
            "$g=(Get-NetAdapter -InterfaceIndex {if_index}).InterfaceGuid; \
             $ns=(Get-ItemProperty -Path \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\$g\" -Name NameServer -ErrorAction SilentlyContinue).NameServer; \
             if ($ns) {{ $ns }} else {{ '' }}"
        );
        run_ps(&cur_script).ok().map(|s| {
            s.split([',', ' '])
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect::<Vec<String>>()
        })
    } else {
        None
    };

    let msg = if cleaned.is_empty() {
        run_ps(&format!(
            "Set-DnsClientServerAddress -InterfaceIndex {if_index} -ResetServerAddresses"
        ))
        .map_err(|e| format!("恢复自动获取 DNS 失败: {e}"))?;
        "已恢复为自动获取 DNS (DHCP)".to_string()
    } else {
        let joined = cleaned
            .iter()
            .map(|s| ps_quote(s))
            .collect::<Vec<_>>()
            .join(",");
        run_ps(&format!(
            "Set-DnsClientServerAddress -InterfaceIndex {if_index} -ServerAddresses @({joined})"
        ))
        .map_err(|e| format!("设置网卡 DNS 失败: {e}"))?;
        format!("已将 DNS 设为 {}（已保留原值快照）", cleaned.join(", "))
    };

    if let Some(orig) = orig_opt {
        update_snapshot(config_path, |snap| {
            snap.adapter_dns.entry(if_index).or_insert(orig);
        });
    }
    Ok(msg)
}

pub fn set_adapter_metric(
    config_path: &Path,
    if_index: u32,
    metric: Option<u32>,
) -> Result<String, String> {
    if let Some(m) = metric {
        if !(1..=9999).contains(&m) {
            return Err("跃点数必须在 1 ~ 9999 之间".into());
        }
    }

    let orig_opt = if !load_snapshot(config_path).adapter_metric.contains_key(&if_index) {
        let cur_res = run_ps(&format!(
            "$i=Get-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4; \
             if ($i.AutomaticMetric -eq 'Enabled') {{ 'AUTO' }} else {{ $i.InterfaceMetric }}"
        ));
        cur_res.ok().map(|cur| {
            if cur.trim() == "AUTO" {
                None
            } else {
                cur.trim().parse::<u32>().ok()
            }
        })
    } else {
        None
    };

    let msg = match metric {
        None => {
            run_ps(&format!(
                "Set-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -AutomaticMetric Enabled"
            ))
            .map_err(|e| format!("恢复自动跃点数失败: {e}"))?;
            "已恢复自动跃点数 (Metric)".to_string()
        }
        Some(m) => {
            run_ps(&format!(
                "Set-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric {m}"
            ))
            .map_err(|e| format!("设置跃点数失败: {e}"))?;
            format!("已将跃点数 (Metric) 设为 {m}（已保留原值快照）")
        }
    };

    if let Some(orig) = orig_opt {
        update_snapshot(config_path, |snap| {
            snap.adapter_metric.entry(if_index).or_insert(orig);
        });
    }
    Ok(msg)
}

pub fn set_adapter_profile(
    config_path: &Path,
    if_index: u32,
    private: bool,
) -> Result<String, String> {
    let orig_opt = if !load_snapshot(config_path).adapter_profile.contains_key(&if_index) {
        run_ps(&format!(
            "(Get-NetConnectionProfile -InterfaceIndex {if_index}).NetworkCategory.ToString()"
        ))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s == "Public" || s == "Private")
    } else {
        None
    };
    let cat = if private { "Private" } else { "Public" };
    run_ps(&format!(
        "Set-NetConnectionProfile -InterfaceIndex {if_index} -NetworkCategory {cat}"
    ))
    .map_err(|e| format!("切换网络配置类别失败: {e}"))?;
    if let Some(orig) = orig_opt {
        update_snapshot(config_path, |snap| {
            snap.adapter_profile.entry(if_index).or_insert(orig);
        });
    }
    Ok(format!(
        "已切换为「{}网络」（已保留原值快照）",
        if private { "专用" } else { "公用" }
    ))
}

pub fn clean_wininet_proxy(config_path: &Path) -> Result<String, String> {
    const INET_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    let backup = {
        let enabled = reg_read_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable").unwrap_or(0) != 0;
        let server = reg_read_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer").unwrap_or_default();
        let pac_url =
            reg_read_string(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL").unwrap_or_default();
        WinInetBackup {
            enabled,
            server,
            pac_url,
        }
    };
    reg_write_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable", 0)?;
    let _ = reg_delete_value(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL");
    notify_wininet_settings_changed();
    broadcast_env_change();
    update_snapshot(config_path, |snap| {
        if snap.wininet_proxy.is_none() {
            snap.wininet_proxy = Some(backup);
        }
    });
    Ok("已关闭并清理 WinINet 系统代理残留（已保留原值快照）".into())
}

pub fn reset_winhttp_proxy(config_path: &Path) -> Result<String, String> {
    let cur = read_proxy_layers().winhttp_proxy;
    run_hidden("netsh.exe", &["winhttp", "reset", "proxy"])
        .map_err(|e| format!("重置 WinHTTP 代理失败: {e}"))?;
    if !cur.is_empty() {
        update_snapshot(config_path, |snap| {
            if snap.winhttp_was_set.is_none() {
                snap.winhttp_was_set = Some(cur);
            }
        });
    }
    Ok("已将 WinHTTP 重置为直接访问".into())
}

pub fn clean_env_proxies(config_path: &Path, only_dead: bool) -> Result<String, String> {
    let cur: Vec<EnvProxyVar> = read_proxy_layers()
        .env_proxies
        .into_iter()
        .filter(|v| !only_dead || v.port_alive == Some(false))
        .collect();
    if cur.is_empty() {
        return Ok(if only_dead {
            "当前未检测到失效的环境变量代理".into()
        } else {
            "当前未检测到环境变量代理".into()
        });
    }
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for v in cur {
        let res = if v.scope == "user" {
            reg_delete_value(HKEY_CURRENT_USER, "Environment", &v.name)
        } else {
            reg_delete_value(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                &v.name,
            )
        };
        if res.is_ok() {
            removed.push(v);
        } else {
            failed.push(format!("{}:{}", v.scope, v.name));
        }
    }
    if removed.is_empty() {
        return Err(format!("清理环境变量代理失败（可能需要管理员权限）: {}", failed.join(", ")));
    }
    update_snapshot(config_path, |snap| {
        for v in &removed {
            let key = format!("{}:{}", v.scope, v.name);
            snap.env_vars.entry(key).or_insert_with(|| v.value.clone());
        }
    });
    broadcast_env_change();
    if failed.is_empty() {
        Ok(format!(
            "已清理 {} 项{}环境变量代理（新开终端生效，已保留快照）",
            removed.len(),
            if only_dead { "失效" } else { "" }
        ))
    } else {
        Ok(format!(
            "已清理 {} 项环境变量代理，以下系统级变量需管理员权限: {}",
            removed.len(),
            failed.join(", ")
        ))
    }
}

pub fn set_smhnr_disabled(config_path: &Path, disable: bool) -> Result<String, String> {
    let orig = read_smhnr_disabled();
    reg_write_dword(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
        "DisableSmartNameResolution",
        if disable { 1 } else { 0 },
    )?;
    update_snapshot(config_path, |snap| {
        if snap.smhnr_disabled.is_none() {
            snap.smhnr_disabled = Some(orig);
        }
    });
    Ok(if disable {
        "已关闭 Windows 多宿主 DNS 并发解析 (SMHNR)，减少 DNS 泄漏（已保留快照）".into()
    } else {
        "已恢复开启 Windows 默认 SMHNR 解析".into()
    })
}

pub fn flush_dns_cache() -> Result<String, String> {
    run_hidden("ipconfig.exe", &["/flushdns"])
        .map_err(|e| format!("刷新 DNS 缓存失败: {e}"))?;
    Ok("已成功刷新 Windows DNS 解析缓存".into())
}

pub fn exempt_common_uwp_loopback() -> Result<String, String> {
    let script = r#"
$added = 0
$failed = 0
Get-AppxPackage | Where-Object { $_.PackageFamilyName -match 'WindowsStore|Xbox|BingWeather|Windows.Photos|OutlookForWindows|Copilot|Winget|DesktopAppInstaller' } | ForEach-Object {
  $pfn = $_.PackageFamilyName
  if ($pfn) {
    & CheckNetIsolation.exe LoopbackExempt -a "-n=$pfn" *> $null
    if ($LASTEXITCODE -eq 0) { $added++ } else { $failed++ }
  }
}
"$added,$failed"
"#;
    let out = run_ps(script).map_err(|e| format!("配置 UWP 环回豁免失败: {e}"))?;
    let mut parts = out.trim().split(',');
    let added: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let failed: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    if added == 0 && failed > 0 {
        return Err("配置 UWP 环回豁免失败（需要管理员权限）".into());
    }
    Ok(format!("已为 {added} 个常用微软商店/UWP 应用添加本地环回豁免"))
}

pub fn restore_all_snapshots(config_path: &Path) -> Result<String, String> {
    let _g = SNAPSHOT_LOCK.lock().ok();
    let mut snap = load_snapshot_unlocked(config_path);
    if snap.count() == 0 {
        return Ok("当前没有待还原的系统修改快照".into());
    }
    let mut restored = 0usize;
    let mut errors = Vec::new();
    let mut touched_wininet = false;
    let mut touched_env = false;

    if let Some(inet) = snap.wininet_proxy.clone() {
        const INET_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        let mut ok = reg_write_dword(
            HKEY_CURRENT_USER,
            INET_KEY,
            "ProxyEnable",
            if inet.enabled { 1 } else { 0 },
        )
        .is_ok();
        if ok {
            if !inet.server.is_empty() {
                ok = reg_write_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer", &inet.server).is_ok();
            } else {
                let _ = reg_delete_value(HKEY_CURRENT_USER, INET_KEY, "ProxyServer");
            }
        }
        if ok {
            if !inet.pac_url.is_empty() {
                ok = reg_write_string(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL", &inet.pac_url).is_ok();
            } else {
                let _ = reg_delete_value(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL");
            }
        }
        if ok {
            snap.wininet_proxy = None;
            touched_wininet = true;
            restored += 1;
        } else {
            errors.push("WinINet 代理".into());
        }
    }

    if let Some(wh) = snap.winhttp_was_set.clone() {
        if run_hidden("netsh.exe", &["winhttp", "set", "proxy", &wh]).is_ok() {
            snap.winhttp_was_set = None;
            restored += 1;
        } else {
            errors.push("WinHTTP 代理".into());
        }
    }

    let env_keys: Vec<(String, String)> = snap
        .env_vars
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in env_keys {
        if let Some((scope, name)) = k.split_once(':') {
            let r = if scope == "user" {
                reg_write_string(HKEY_CURRENT_USER, "Environment", name, &v)
            } else {
                reg_write_string(
                    HKEY_LOCAL_MACHINE,
                    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                    name,
                    &v,
                )
            };
            if r.is_ok() {
                snap.env_vars.remove(&k);
                touched_env = true;
                restored += 1;
            } else {
                errors.push(format!("环境变量({k})"));
            }
        }
    }

    let v6_keys: Vec<(String, bool)> = snap
        .adapter_ipv6
        .iter()
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    for (name, orig_v6) in v6_keys {
        let verb = if orig_v6 {
            "Enable-NetAdapterBinding"
        } else {
            "Disable-NetAdapterBinding"
        };
        if run_ps(&format!(
            "{verb} -Name ({}) -ComponentID ms_tcpip6",
            ps_wildcard_escaped(&name)
        ))
        .is_ok()
        {
            snap.adapter_ipv6.remove(&name);
            restored += 1;
        } else {
            errors.push(format!("IPv6({name})"));
        }
    }

    let dns_keys: Vec<(u32, Vec<String>)> = snap
        .adapter_dns
        .iter()
        .map(|(&k, v)| (k, v.clone()))
        .collect();
    for (if_idx, orig_dns) in dns_keys {
        let res = if orig_dns.is_empty() {
            run_ps(&format!(
                "Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ResetServerAddresses"
            ))
        } else {
            let joined = orig_dns.iter().map(|s| ps_quote(s)).collect::<Vec<_>>().join(",");
            run_ps(&format!(
                "Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ServerAddresses @({joined})"
            ))
        };
        if res.is_ok() {
            snap.adapter_dns.remove(&if_idx);
            restored += 1;
        } else {
            errors.push(format!("DNS(IfIdx={if_idx})"));
        }
    }

    let metric_keys: Vec<(u32, Option<u32>)> = snap
        .adapter_metric
        .iter()
        .map(|(&k, &v)| (k, v))
        .collect();
    for (if_idx, orig_m) in metric_keys {
        let res = match orig_m {
            None => run_ps(&format!(
                "Set-NetIPInterface -InterfaceIndex {if_idx} -AddressFamily IPv4 -AutomaticMetric Enabled"
            )),
            Some(m) => run_ps(&format!(
                "Set-NetIPInterface -InterfaceIndex {if_idx} -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric {m}"
            )),
        };
        if res.is_ok() {
            snap.adapter_metric.remove(&if_idx);
            restored += 1;
        } else {
            errors.push(format!("Metric(IfIdx={if_idx})"));
        }
    }

    let prof_keys: Vec<(u32, String)> = snap
        .adapter_profile
        .iter()
        .map(|(&k, v)| (k, v.clone()))
        .collect();
    for (if_idx, orig_cat) in prof_keys {
        if (orig_cat == "Public" || orig_cat == "Private")
            && run_ps(&format!(
                "Set-NetConnectionProfile -InterfaceIndex {if_idx} -NetworkCategory {orig_cat}"
            ))
            .is_ok()
        {
            snap.adapter_profile.remove(&if_idx);
            restored += 1;
        } else {
            errors.push(format!("网络类别(IfIdx={if_idx})"));
        }
    }

    if let Some(orig_smhnr) = snap.smhnr_disabled {
        if reg_write_dword(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
            "DisableSmartNameResolution",
            if orig_smhnr { 1 } else { 0 },
        )
        .is_ok()
        {
            snap.smhnr_disabled = None;
            restored += 1;
        } else {
            errors.push("SMHNR".into());
        }
    }

    if let Some(orig_ncsi) = snap.ncsi_active_probing {
        if reg_write_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
            "EnableActiveProbing",
            orig_ncsi,
        )
        .is_ok()
        {
            snap.ncsi_active_probing = None;
            restored += 1;
        } else {
            errors.push("NCSI".into());
        }
    }

    if let Some(orig_wsl) = snap.wslconfig_backup.clone() {
        let ok = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .map(|home| {
                let p = home.join(".wslconfig");
                if orig_wsl.is_empty() {
                    !p.exists() || fs::remove_file(&p).is_ok()
                } else {
                    fs::write(&p, &orig_wsl).is_ok()
                }
            })
            .unwrap_or(false);
        if ok {
            snap.wslconfig_backup = None;
            restored += 1;
        } else {
            errors.push(".wslconfig".into());
        }
    }

    if let Some(orig_hosts) = snap.hosts_backup.clone() {
        if fs::write(hosts_file_path(), &orig_hosts).is_ok() {
            let _ = flush_dns_cache();
            snap.hosts_backup = None;
            restored += 1;
        } else {
            errors.push("Hosts 文件".into());
        }
    }

    let ip_keys: Vec<(String, AdapterIpBackup)> = snap
        .adapter_ip
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (name, ip_bk) in ip_keys {
        if restore_adapter_ip_backup(&name, &ip_bk).is_ok() {
            snap.adapter_ip.remove(&name);
            restored += 1;
        } else {
            errors.push(format!("IP({name})"));
        }
    }

    if touched_wininet {
        notify_wininet_settings_changed();
    }
    if touched_wininet || touched_env {
        broadcast_env_change();
    }
    // Persist remaining un-restored items so failed backups are NEVER permanently destroyed
    save_snapshot_unlocked(config_path, &snap);

    if errors.is_empty() {
        Ok(format!("已成功还原全部 {restored} 项系统网络原值快照"))
    } else if restored == 0 {
        Err(format!(
            "还原失败（请确认已使用管理员权限且目标网卡在线），已保留快照: {}",
            errors.join(", ")
        ))
    } else {
        Ok(format!(
            "已还原 {restored} 项快照，以下项未恢复（已保留快照待重试）: {}",
            errors.join(", ")
        ))
    }
}

fn restore_adapter_ip_backup(adapter_name: &str, bk: &AdapterIpBackup) -> Result<(), String> {
    let idx = bk.if_index;
    let esc_name = ps_wildcard_escaped(adapter_name);
    if bk.dhcp {
        let script = format!(
            "$ii = Get-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
             if (-not $ii) {{ $ii = Get-NetIPInterface -InterfaceAlias ({esc_name}) -AddressFamily IPv4 }}; \
             if ($ii.Dhcp -ne 'Enabled') {{ \
               Remove-NetRoute -InterfaceIndex $ii.InterfaceIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue; \
               Set-NetIPInterface -InterfaceIndex $ii.InterfaceIndex -AddressFamily IPv4 -Dhcp Enabled; \
             }}"
        );
        run_ps(&script).map_err(|e| format!("恢复 DHCP 失败: {e}"))?;
        let _ = run_hidden("ipconfig.exe", &["/renew"]);
    } else if !bk.ipv4.is_empty() {
        if bk.ipv4.trim().parse::<Ipv4Addr>().is_err() {
            return Err(format!("快照静态 IP 无效: {}", bk.ipv4));
        }
        let gw_part = if !bk.gateway.is_empty() {
            if bk.gateway.trim().parse::<Ipv4Addr>().is_err() {
                return Err(format!("快照网关无效: {}", bk.gateway));
            }
            format!(" -DefaultGateway {}", ps_quote(bk.gateway.trim()))
        } else {
            String::new()
        };
        let script = format!(
            "$ii = Get-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
             if (-not $ii) {{ $ii = Get-NetIPInterface -InterfaceAlias ({esc_name}) -AddressFamily IPv4 }}; \
             $i = $ii.InterfaceIndex; \
             Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -Dhcp Disabled -ErrorAction SilentlyContinue; \
             Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; \
             Remove-NetRoute -InterfaceIndex $i -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue; \
             New-NetIPAddress -InterfaceIndex $i -IPAddress {} -PrefixLength {}{gw_part}",
            ps_quote(bk.ipv4.trim()),
            bk.prefix_len.clamp(8, 30)
        );
        run_ps(&script).map_err(|e| format!("恢复静态 IP 失败: {e}"))?;
    }
    Ok(())
}

/// Enumerate every individual snapshot entry so the UI can show exact original values
/// and support single-item precision rollback.
pub fn list_snapshot_items(config_path: &Path) -> Vec<SnapshotItemView> {
    let snap = load_snapshot(config_path);
    snapshot_items_from(&snap)
}

fn snapshot_items_from(snap: &NetworkSnapshot) -> Vec<SnapshotItemView> {
    let mut items = Vec::new();
    if let Some(ref inet) = snap.wininet_proxy {
        items.push(SnapshotItemView {
            id: "wininet".into(),
            category: "系统代理",
            target: "WinINet 系统代理".into(),
            original: if inet.enabled {
                format!("已启用 ({})", if inet.server.is_empty() { &inet.pac_url } else { &inet.server })
            } else if !inet.pac_url.is_empty() {
                format!("PAC 自动脚本 ({})", inet.pac_url)
            } else {
                "已关闭".into()
            },
        });
    }
    if let Some(ref wh) = snap.winhttp_was_set {
        items.push(SnapshotItemView {
            id: "winhttp".into(),
            category: "系统代理",
            target: "WinHTTP 底层代理".into(),
            original: wh.clone(),
        });
    }
    for (k, v) in &snap.env_vars {
        items.push(SnapshotItemView {
            id: format!("env:{k}"),
            category: "环境变量",
            target: k.clone(),
            original: v.clone(),
        });
    }
    for (name, orig_v6) in &snap.adapter_ipv6 {
        items.push(SnapshotItemView {
            id: format!("ipv6:{name}"),
            category: "网卡 IPv6",
            target: name.clone(),
            original: if *orig_v6 { "启用".into() } else { "禁用".into() },
        });
    }
    for (name, ip_bk) in &snap.adapter_ip {
        items.push(SnapshotItemView {
            id: format!("ip:{name}"),
            category: "网卡 IP",
            target: name.clone(),
            original: if ip_bk.dhcp {
                "自动获取 (DHCP)".into()
            } else {
                format!("{}/{} (GW {})", ip_bk.ipv4, ip_bk.prefix_len, ip_bk.gateway)
            },
        });
    }
    for (&if_idx, orig_dns) in &snap.adapter_dns {
        items.push(SnapshotItemView {
            id: format!("dns:{if_idx}"),
            category: "网卡 DNS",
            target: format!("IfIdx {if_idx}"),
            original: if orig_dns.is_empty() {
                "自动获取 (DHCP)".into()
            } else {
                orig_dns.join(", ")
            },
        });
    }
    for (&if_idx, orig_m) in &snap.adapter_metric {
        items.push(SnapshotItemView {
            id: format!("metric:{if_idx}"),
            category: "跃点数",
            target: format!("IfIdx {if_idx}"),
            original: match orig_m {
                None => "自动".into(),
                Some(m) => m.to_string(),
            },
        });
    }
    for (&if_idx, orig_cat) in &snap.adapter_profile {
        items.push(SnapshotItemView {
            id: format!("profile:{if_idx}"),
            category: "网络配置",
            target: format!("IfIdx {if_idx}"),
            original: orig_cat.clone(),
        });
    }
    if let Some(orig_smhnr) = snap.smhnr_disabled {
        items.push(SnapshotItemView {
            id: "smhnr".into(),
            category: "DNS 策略",
            target: "SMHNR 多宿主并发解析".into(),
            original: if orig_smhnr { "已禁用".into() } else { "系统默认(启用)".into() },
        });
    }
    if let Some(orig_ncsi) = snap.ncsi_active_probing {
        items.push(SnapshotItemView {
            id: "ncsi".into(),
            category: "系统探测",
            target: "NCSI 连通性探测".into(),
            original: if orig_ncsi != 0 { "启用".into() } else { "禁用".into() },
        });
    }
    if snap.wslconfig_backup.is_some() {
        items.push(SnapshotItemView {
            id: "wslconfig".into(),
            category: "WSL2 网络",
            target: ".wslconfig".into(),
            original: "修改前原配置".into(),
        });
    }
    if snap.hosts_backup.is_some() {
        items.push(SnapshotItemView {
            id: "hosts".into(),
            category: "Hosts 文件",
            target: r"etc\hosts".into(),
            original: "修改前原文件".into(),
        });
    }
    items
}

/// Restore a single snapshot entry by ID and remove it from `network_snapshot.json`.
pub fn restore_snapshot_item(config_path: &Path, item_id: &str) -> Result<String, String> {
    let _g = SNAPSHOT_LOCK.lock().ok();
    let mut snap = load_snapshot_unlocked(config_path);
    if item_id == "wininet" {
        let Some(inet) = snap.wininet_proxy.take() else {
            return Err("未找到该快照项".into());
        };
        const INET_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        reg_write_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable", if inet.enabled { 1 } else { 0 })?;
        if !inet.server.is_empty() {
            reg_write_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer", &inet.server)?;
        } else {
            let _ = reg_delete_value(HKEY_CURRENT_USER, INET_KEY, "ProxyServer");
        }
        if !inet.pac_url.is_empty() {
            reg_write_string(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL", &inet.pac_url)?;
        } else {
            let _ = reg_delete_value(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL");
        }
        notify_wininet_settings_changed();
        broadcast_env_change();
    } else if item_id == "winhttp" {
        let Some(wh) = snap.winhttp_was_set.take() else {
            return Err("未找到该快照项".into());
        };
        run_hidden("netsh.exe", &["winhttp", "set", "proxy", &wh])
            .map_err(|e| format!("还原 WinHTTP 失败: {e}"))?;
    } else if let Some(rest) = item_id.strip_prefix("env:") {
        let Some(val) = snap.env_vars.remove(rest) else {
            return Err("未找到该环境变量快照".into());
        };
        if let Some((scope, name)) = rest.split_once(':') {
            if scope == "user" {
                reg_write_string(HKEY_CURRENT_USER, "Environment", name, &val)?;
            } else {
                reg_write_string(
                    HKEY_LOCAL_MACHINE,
                    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                    name,
                    &val,
                )?;
            }
            broadcast_env_change();
        }
    } else if let Some(name) = item_id.strip_prefix("ipv6:") {
        let Some(orig_v6) = snap.adapter_ipv6.remove(name) else {
            return Err("未找到该网卡 IPv6 快照".into());
        };
        let verb = if orig_v6 { "Enable-NetAdapterBinding" } else { "Disable-NetAdapterBinding" };
        run_ps(&format!(
            "{verb} -Name ({}) -ComponentID ms_tcpip6",
            ps_wildcard_escaped(name)
        ))
        .map_err(|e| format!("还原 IPv6 失败: {e}"))?;
    } else if let Some(name) = item_id.strip_prefix("ip:") {
        let Some(bk) = snap.adapter_ip.remove(name) else {
            return Err("未找到该网卡 IP 快照".into());
        };
        restore_adapter_ip_backup(name, &bk)?;
    } else if let Some(idx_s) = item_id.strip_prefix("dns:") {
        let idx: u32 = idx_s.parse().map_err(|_| "无效快照 ID".to_string())?;
        let Some(orig_dns) = snap.adapter_dns.remove(&idx) else {
            return Err("未找到该 DNS 快照".into());
        };
        if orig_dns.is_empty() {
            run_ps(&format!("Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses"))
                .map_err(|e| format!("还原 DNS 失败: {e}"))?;
        } else {
            let joined = orig_dns.iter().map(|s| ps_quote(s)).collect::<Vec<_>>().join(",");
            run_ps(&format!("Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({joined})"))
                .map_err(|e| format!("还原 DNS 失败: {e}"))?;
        }
    } else if let Some(idx_s) = item_id.strip_prefix("metric:") {
        let idx: u32 = idx_s.parse().map_err(|_| "无效快照 ID".to_string())?;
        let Some(orig_m) = snap.adapter_metric.remove(&idx) else {
            return Err("未找到该跃点数快照".into());
        };
        match orig_m {
            None => run_ps(&format!("Set-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -AutomaticMetric Enabled")),
            Some(m) => run_ps(&format!("Set-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric {m}")),
        }
        .map_err(|e| format!("还原跃点数失败: {e}"))?;
    } else if let Some(idx_s) = item_id.strip_prefix("profile:") {
        let idx: u32 = idx_s.parse().map_err(|_| "无效快照 ID".to_string())?;
        let Some(orig_cat) = snap.adapter_profile.remove(&idx) else {
            return Err("未找到该网络配置快照".into());
        };
        if orig_cat != "Public" && orig_cat != "Private" {
            return Err(format!("不支持还原的网络配置类别: {orig_cat}"));
        }
        run_ps(&format!("Set-NetConnectionProfile -InterfaceIndex {idx} -NetworkCategory {orig_cat}"))
            .map_err(|e| format!("还原网络配置类别失败: {e}"))?;
    } else if item_id == "smhnr" {
        let Some(orig) = snap.smhnr_disabled.take() else {
            return Err("未找到 SMHNR 快照".into());
        };
        reg_write_dword(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
            "DisableSmartNameResolution",
            if orig { 1 } else { 0 },
        )?;
    } else if item_id == "ncsi" {
        let Some(orig) = snap.ncsi_active_probing.take() else {
            return Err("未找到 NCSI 快照".into());
        };
        reg_write_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
            "EnableActiveProbing",
            orig,
        )?;
    } else if item_id == "wslconfig" {
        let Some(orig) = snap.wslconfig_backup.take() else {
            return Err("未找到 .wslconfig 快照".into());
        };
        let home = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .ok_or_else(|| "无法定位用户目录".to_string())?;
        let p = home.join(".wslconfig");
        if orig.is_empty() {
            let _ = fs::remove_file(&p);
        } else {
            fs::write(&p, orig).map_err(|e| format!("还原 .wslconfig 失败: {e}"))?;
        }
    } else if item_id == "hosts" {
        let Some(orig) = snap.hosts_backup.take() else {
            return Err("未找到 Hosts 快照".into());
        };
        fs::write(hosts_file_path(), orig)
            .map_err(|e| format!("还原 Hosts 失败: {e}"))?;
        let _ = flush_dns_cache();
    } else {
        return Err(format!("未知快照项: {item_id}"));
    }

    save_snapshot_unlocked(config_path, &snap);
    Ok("已精准还原该项原始配置".into())
}

// ---------- Adapter Power, Static IP / DHCP & Network Profiles ----------

pub fn set_adapter_enabled(adapter_name: &str, enable: bool) -> Result<String, String> {
    let verb = if enable { "Enable-NetAdapter" } else { "Disable-NetAdapter" };
    run_ps(&format!(
        "{verb} -Name ({}) -Confirm:$false",
        ps_wildcard_escaped(adapter_name)
    ))
    .map_err(|e| format!("{}网卡失败: {e}", if enable { "启用" } else { "禁用" }))?;
    Ok(format!("已{}网卡「{adapter_name}」", if enable { "启用" } else { "禁用" }))
}

pub fn set_adapter_ip(
    config_path: &Path,
    if_index: u32,
    adapter_name: &str,
    dhcp: bool,
    ipv4: &str,
    prefix_len: u8,
    gateway: &str,
) -> Result<String, String> {
    if !dhcp {
        if ipv4.trim().parse::<Ipv4Addr>().is_err() {
            return Err(format!("无效的静态 IPv4 地址: {ipv4}"));
        }
        if !gateway.trim().is_empty() && gateway.trim().parse::<Ipv4Addr>().is_err() {
            return Err(format!("无效的默认网关地址: {gateway}"));
        }
    }

    let backup_opt = if !load_snapshot(config_path).adapter_ip.contains_key(adapter_name) {
        let probe = format!(
            "$ii=Get-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
             $ip=Get-NetIPAddress -InterfaceIndex {if_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; \
             $gw=(Get-NetRoute -InterfaceIndex {if_index} -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop; \
             [PSCustomObject]@{{ Dhcp=($ii.Dhcp -eq 'Enabled'); Ip=if($ip){{$ip.IPAddress}}else{{''}}; Prefix=if($ip){{[int]$ip.PrefixLength}}else{{24}}; Gw=if($gw){{$gw}}else{{''}} }} | ConvertTo-Json -Compress"
        );
        run_ps(&probe).ok().and_then(|json| {
            serde_json::from_str::<serde_json::Value>(&json).ok().map(|v| AdapterIpBackup {
                if_index,
                dhcp: v.get("Dhcp").and_then(|x| x.as_bool()).unwrap_or(true),
                ipv4: v.get("Ip").and_then(|x| x.as_str()).unwrap_or("").into(),
                prefix_len: v.get("Prefix").and_then(|x| x.as_u64()).unwrap_or(24) as u8,
                gateway: v.get("Gw").and_then(|x| x.as_str()).unwrap_or("").into(),
            })
        })
    } else {
        None
    };

    let msg = if dhcp {
        // Avoid deleting the active DHCP default route when DHCP is already enabled
        let script = format!(
            "$ii = Get-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4; \
             if ($ii.Dhcp -ne 'Enabled') {{ \
               Remove-NetRoute -InterfaceIndex {if_index} -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue; \
               Set-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -Dhcp Enabled; \
             }}"
        );
        run_ps(&script).map_err(|e| format!("切换为 DHCP 失败: {e}"))?;
        let _ = run_hidden("ipconfig.exe", &["/renew"]);
        format!("已将「{adapter_name}」切换为自动获取 IP (DHCP)")
    } else {
        let plen = prefix_len.clamp(8, 30);
        let gw_arg = if !gateway.trim().is_empty() {
            format!(" -DefaultGateway {}", ps_quote(gateway.trim()))
        } else {
            String::new()
        };
        let script = format!(
            "Set-NetIPInterface -InterfaceIndex {if_index} -AddressFamily IPv4 -Dhcp Disabled -ErrorAction SilentlyContinue; \
             Get-NetIPAddress -InterfaceIndex {if_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; \
             Remove-NetRoute -InterfaceIndex {if_index} -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue; \
             New-NetIPAddress -InterfaceIndex {if_index} -IPAddress {} -PrefixLength {plen}{gw_arg}",
            ps_quote(ipv4.trim())
        );
        run_ps(&script).map_err(|e| format!("设置静态 IP 失败: {e}"))?;
        format!("已将「{adapter_name}」设为静态 IP {}/{plen}（已保留快照）", ipv4.trim())
    };

    if let Some(bk) = backup_opt {
        update_snapshot(config_path, |snap| {
            snap.adapter_ip
                .entry(adapter_name.to_string())
                .or_insert(bk);
        });
    }
    Ok(msg)
}

pub fn apply_network_profile(
    config_path: &Path,
    profile: &NetworkProfile,
    adapters: &[AdapterInfo],
) -> Result<String, String> {
    profile.validate()?;
    let target = if !profile.adapter_name.trim().is_empty() {
        adapters
            .iter()
            .find(|a| a.friendly_name.eq_ignore_ascii_case(profile.adapter_name.trim()))
    } else {
        adapters.iter().find(|a| !a.is_virtual_or_tun && a.has_gateway)
    }
    .ok_or_else(|| format!("未找到目标活动网卡「{}」", profile.adapter_name))?;

    set_adapter_ip(
        config_path,
        target.if_index,
        &target.friendly_name,
        profile.dhcp,
        &profile.ipv4,
        profile.prefix_len,
        &profile.gateway,
    )?;
    set_adapter_dns(config_path, target.if_index, profile.dns_servers.clone())?;

    if let Some(proxy_en) = profile.proxy_enabled {
        const INET_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        let backup = WinInetBackup {
            enabled: reg_read_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable").unwrap_or(0) != 0,
            server: reg_read_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer").unwrap_or_default(),
            pac_url: reg_read_string(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL").unwrap_or_default(),
        };
        reg_write_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable", if proxy_en { 1 } else { 0 })?;
        if proxy_en && !profile.proxy_server.trim().is_empty() {
            reg_write_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer", profile.proxy_server.trim())?;
        }
        // Clear PAC AutoConfigURL when explicitly turning proxy on or off so PAC doesn't override it
        let _ = reg_delete_value(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL");
        notify_wininet_settings_changed();
        broadcast_env_change();
        update_snapshot(config_path, |snap| {
            if snap.wininet_proxy.is_none() {
                snap.wininet_proxy = Some(backup);
            }
        });
    }

    let _ = flush_dns_cache();
    Ok(format!("已切换至网络场景「{}」（已保留原值快照）", profile.name))
}

// ---------- Hosts File Visual Manager ----------

fn hosts_file_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

pub fn parse_hosts_text(raw: &str) -> Vec<HostsEntry> {
    let mut out = Vec::new();
    let cleaned = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (enabled, body) = if let Some(rest) = trimmed.strip_prefix('#') {
            (false, rest.trim())
        } else {
            (true, trimmed)
        };
        // Split inline comment
        let (main_part, comment) = match body.split_once('#') {
            Some((m, c)) => (m.trim(), c.trim().to_string()),
            None => (body, String::new()),
        };
        let mut parts = main_part.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let is_ip = ip_str.parse::<std::net::IpAddr>().is_ok();
        if !is_ip {
            continue;
        }
        for host in parts {
            if !host.is_empty() {
                out.push(HostsEntry {
                    ip: ip_str.to_string(),
                    host: host.to_string(),
                    comment: comment.clone(),
                    enabled,
                });
            }
        }
    }
    out
}

fn is_hosts_entry_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let body = trimmed.strip_prefix('#').map(str::trim).unwrap_or(trimmed);
    let main_part = body.split_once('#').map(|(m, _)| m.trim()).unwrap_or(body);
    let mut parts = main_part.split_whitespace();
    let Some(ip_str) = parts.next() else {
        return false;
    };
    ip_str.parse::<std::net::IpAddr>().is_ok() && parts.next().is_some()
}

pub fn format_hosts_entries(entries: &[HostsEntry]) -> String {
    let mut out = String::from(
        "# Managed by WinNet Manager (original file backed up in snapshot)\r\n\
         # Format: <IP> <Hostname> [# Comment]\r\n\r\n",
    );
    for e in entries {
        let ip = e.ip.trim();
        let host = e.host.trim();
        if ip.is_empty() || host.is_empty() {
            continue;
        }
        if !e.enabled {
            out.push_str("# ");
        }
        out.push_str(ip);
        out.push('\t');
        out.push_str(host);
        let c = e.comment.replace(['\r', '\n'], " ");
        let c_trim = c.trim();
        if !c_trim.is_empty() {
            out.push_str("  # ");
            out.push_str(c_trim);
        }
        out.push_str("\r\n");
    }
    out
}

fn format_hosts_preserving_comments(orig_raw: &str, entries: &[HostsEntry]) -> String {
    let preserved_comments: Vec<&str> = orig_raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(orig_raw)
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty()
                && !is_hosts_entry_line(l)
                && !t.starts_with("# Managed by WinNet Manager")
                && !t.starts_with("# Format: <IP> <Hostname>")
        })
        .collect();
    let mut out = String::new();
    if !preserved_comments.is_empty() {
        for c in preserved_comments {
            out.push_str(c);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
    }
    out.push_str(&format_hosts_entries(entries));
    out
}

pub fn query_hosts_entries() -> Result<Vec<HostsEntry>, String> {
    let raw = read_text_auto_encoding(&hosts_file_path())
        .map_err(|e| format!("读取 hosts 文件失败: {e}"))?;
    Ok(parse_hosts_text(&raw))
}

pub fn save_hosts_entries(config_path: &Path, entries: &[HostsEntry]) -> Result<String, String> {
    for e in entries {
        if e.ip.trim().parse::<std::net::IpAddr>().is_err() {
            return Err(format!("无效的 IP 地址: {}", e.ip));
        }
        let h = e.host.trim();
        if h.is_empty() || h.contains(char::is_whitespace) || h.contains('#') {
            return Err(format!("无效的主机名: {}", e.host));
        }
    }
    let hosts_path = hosts_file_path();
    let orig = read_text_auto_encoding(&hosts_path)
        .map_err(|e| format!("备份原 hosts 文件失败，已中止写入: {e}"))?;
    let formatted = format_hosts_preserving_comments(&orig, entries);
    fs::write(&hosts_path, formatted)
        .map_err(|e| format!("写入 hosts 文件失败（需管理员权限）: {e}"))?;
    update_snapshot(config_path, |snap| {
        if snap.hosts_backup.is_none() {
            snap.hosts_backup = Some(orig);
        }
    });
    let _ = flush_dns_cache();
    Ok(format!("已保存 {} 条 Hosts 规则并刷新 DNS 缓存（已保留原文件快照）", entries.len()))
}

// ---------- WSL2 Mirrored Mode, NCSI Fix, Wi-Fi Passwords, Routes, TCP Probe, Port Killer ----------

pub fn configure_wsl_mirrored(config_path: &Path) -> Result<String, String> {
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .ok_or_else(|| "无法定位用户目录".to_string())?;
    let path = home.join(".wslconfig");
    let orig = if path.exists() {
        read_text_auto_encoding(&path)
            .map_err(|e| format!("读取原 .wslconfig 失败，已中止写入以防覆盖: {e}"))?
    } else {
        String::new()
    };

    let mut lines: Vec<String> = orig
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&orig)
        .lines()
        .filter(|l| {
            let no_comment = l.split('#').next().unwrap_or("").split(';').next().unwrap_or("");
            let norm: String = no_comment
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            !norm.starts_with("networkingmode=")
                && !norm.starts_with("dnstunneling=")
                && !norm.starts_with("autoproxy=")
        })
        .map(|s| s.to_string())
        .collect();

    if let Some(pos) = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("[wsl2]"))
    {
        lines.insert(pos + 1, "autoProxy=true".into());
        lines.insert(pos + 1, "dnsTunneling=true".into());
        lines.insert(pos + 1, "networkingMode=mirrored".into());
    } else {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("[wsl2]".into());
        lines.push("networkingMode=mirrored".into());
        lines.push("dnsTunneling=true".into());
        lines.push("autoProxy=true".into());
    }
    let body = lines.join("\r\n") + "\r\n";
    fs::write(&path, body).map_err(|e| format!("写入 .wslconfig 失败: {e}"))?;
    update_snapshot(config_path, |snap| {
        if snap.wslconfig_backup.is_none() {
            snap.wslconfig_backup = Some(orig);
        }
    });
    Ok("已启用 WSL2 镜像网络模式（已备份原 .wslconfig；执行 wsl --shutdown 后生效）".into())
}

pub fn fix_ncsi_probing(config_path: &Path) -> Result<String, String> {
    let orig = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
        "EnableActiveProbing",
    )
    .unwrap_or(1);
    reg_write_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
        "EnableActiveProbing",
        1,
    )?;
    update_snapshot(config_path, |snap| {
        if snap.ncsi_active_probing.is_none() {
            snap.ncsi_active_probing = Some(orig);
        }
    });
    Ok("已恢复 Windows NCSI 主动连通性探测（已保留快照）".into())
}

pub fn query_wifi_profiles() -> Vec<WifiProfileInfo> {
    let Ok(out) = run_hidden("netsh.exe", &["wlan", "show", "profiles"]) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for line in out.lines() {
        if let Some((lhs, rhs)) = line.split_once(':') {
            let l = lhs.trim();
            if l.contains("Profile") || l.contains("配置文件") {
                let ssid = rhs.trim();
                if !ssid.is_empty() && !list.iter().any(|x: &WifiProfileInfo| x.ssid == ssid) {
                    list.push(WifiProfileInfo {
                        ssid: ssid.to_string(),
                        auth: String::new(),
                    });
                }
            }
        }
    }
    list
}

pub fn query_wifi_key(ssid: &str) -> Result<String, String> {
    let s = ssid.trim();
    if s.is_empty() {
        return Err("SSID 不能为空".into());
    }
    let arg = format!("name={s}");
    let out = run_hidden("netsh.exe", &["wlan", "show", "profile", &arg, "key=clear"])
        .map_err(|e| format!("读取 Wi-Fi 配置失败: {e}"))?;
    for line in out.lines() {
        if let Some((lhs, rhs)) = line.split_once(':') {
            let l = lhs.trim();
            if l.contains("Key Content") || l.contains("关键内容") {
                return Ok(rhs.trim().to_string());
            }
        }
    }
    Err("该 Wi-Fi 无保存密码或为开放/企业认证网络".into())
}

pub fn query_route_summary() -> Vec<RouteEntry> {
    let script = r#"
$out = @()
try {
  Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
      $p = $_.DestinationPrefix
      $p -eq '0.0.0.0/0' -or $p -eq '0.0.0.0/1' -or $p -eq '128.0.0.0/1' -or $p -like '198.18.*' -or
      ($_.NextHop -ne '0.0.0.0' -and $p -notlike '224.*' -and $p -notlike '255.*')
    } |
    Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric }, RouteMetric |
    Select-Object -First 50 |
    ForEach-Object {
      $out += [PSCustomObject]@{
        destination = $_.DestinationPrefix
        next_hop = $_.NextHop
        if_index = [int]$_.InterfaceIndex
        interface_alias = $_.InterfaceAlias
        route_metric = [int]$_.RouteMetric + [int]$_.InterfaceMetric
      }
    }
} catch {}
if ($out.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($out) -Compress }
"#;
    #[derive(Deserialize)]
    struct RawRoute {
        destination: String,
        next_hop: String,
        if_index: u32,
        interface_alias: String,
        route_metric: u32,
    }
    if let Ok(json) = run_ps(script) {
        if let Ok(rows) = serde_json::from_str::<Vec<RawRoute>>(&json) {
            return rows
                .into_iter()
                .map(|r| RouteEntry {
                    destination: r.destination,
                    next_hop: r.next_hop,
                    if_index: r.if_index,
                    interface_alias: r.interface_alias,
                    route_metric: r.route_metric,
                })
                .collect();
        }
    }
    Vec::new()
}

pub fn test_tcp_connectivity(host: &str, port: u16) -> TcpTestResult {
    let h = host.trim();
    if h.is_empty() || port == 0 {
        return TcpTestResult {
            ok: false,
            resolved_ip: String::new(),
            latency_ms: 0,
            message: "请输入有效的主机/IP 和端口".into(),
        };
    }
    let t0 = Instant::now();
    let mut addrs: Vec<SocketAddr> = match (h, port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            return TcpTestResult {
                ok: false,
                resolved_ip: String::new(),
                latency_ms: t0.elapsed().as_millis() as u64,
                message: format!("域名解析失败: {e}"),
            };
        }
    };
    if addrs.is_empty() {
        return TcpTestResult {
            ok: false,
            resolved_ip: String::new(),
            latency_ms: t0.elapsed().as_millis() as u64,
            message: "未解析出可用 IP 地址".into(),
        };
    }
    // Prefer IPv4 first so broken IPv6 doesn't falsely fail reachable dual-stack hosts
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });

    let mut last_err: Option<(SocketAddr, std::io::Error, u64)> = None;
    for cand in addrs.iter().take(3) {
        let t_conn = Instant::now();
        match TcpStream::connect_timeout(cand, Duration::from_secs(2)) {
            Ok(_) => {
                let ms = t_conn.elapsed().as_millis() as u64;
                return TcpTestResult {
                    ok: true,
                    resolved_ip: cand.ip().to_string(),
                    latency_ms: ms,
                    message: format!("TCP 握手成功 -> {} ({ms} ms)", cand),
                };
            }
            Err(e) => {
                last_err = Some((*cand, e, t_conn.elapsed().as_millis() as u64));
            }
        }
    }
    let (addr, e, ms) = last_err.unwrap();
    let hint = match e.raw_os_error() {
        Some(10013) => "访问被系统防火墙/WFP 拒绝 (10013)",
        Some(10061) => "目标端口未开放或拒绝连接 (10061)",
        Some(10060) => "连接超时 (10060)",
        Some(10051) | Some(10065) => "网络或路由不可达",
        _ => "连接失败",
    };
    TcpTestResult {
        ok: false,
        resolved_ip: addr.ip().to_string(),
        latency_ms: ms,
        message: format!("{hint} ({addr}): {e}"),
    }
}

pub fn renew_dhcp_lease() -> Result<String, String> {
    run_hidden("ipconfig.exe", &["/renew"])
        .map_err(|e| format!("续租 DHCP 失败: {e}"))?;
    Ok("已重新向路由器请求 DHCP 租约".into())
}

pub fn open_file_in_explorer(path: &str) -> Result<String, String> {
    let p = path.trim();
    if p.is_empty() || p.contains('"') || !Path::new(p).exists() {
        return Err("找不到对应的文件路径".into());
    }
    // Use raw_arg so explorer.exe parses `/select,"C:\Program Files\..."` properly with spaces
    Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{p}\""))
        .spawn()
        .map_err(|e| format!("打开资源管理器失败: {e}"))?;
    Ok("已在资源管理器中定位文件".into())
}

pub fn kill_process_safely(
    proc_map: &ProcessMapper,
    pid: u32,
    expected_name: Option<&str>,
) -> Result<String, String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("禁止结束系统关键进程或自身进程".into());
    }
    let Some((pname, _)) = proc_map.query_process_info_live(pid) else {
        return Err(format!("进程 PID {pid} 已退出或无法识别"));
    };
    if let Some(exp) = expected_name.map(str::trim).filter(|s| !s.is_empty()) {
        if !pname.eq_ignore_ascii_case(exp) {
            return Err(format!(
                "安全保护：PID {pid} 当前对应进程已变为 {pname}（与预期 {exp} 不符），已取消结束操作"
            ));
        }
    }
    let protected = [
        "system",
        "registry",
        "ntoskrnl.exe",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dwm.exe",
        "explorer.exe",
        "sihost.exe",
        "fontdrvhost.exe",
        "conhost.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
        "logonui.exe",
        "spoolsv.exe",
    ];
    if protected.contains(&pname.as_str()) {
        return Err(format!("安全保护：拒绝结束 Windows 核心系统进程 ({pname})"));
    }
    run_hidden("taskkill.exe", &["/PID", &pid.to_string(), "/F"])
        .map_err(|e| format!("结束进程失败: {e}"))?;
    Ok(format!("已结束进程 {pname} (PID {pid})"))
}

pub fn open_system_tool(tool: &str, config_path: &Path) -> Result<String, String> {
    match tool {
        "ncpa" => {
            Command::new("control.exe")
                .arg("ncpa.cpl")
                .spawn()
                .map_err(|e| format!("打开网络连接失败: {e}"))?;
            Ok("已打开 Windows 网络连接 (ncpa.cpl)".into())
        }
        "inetcpl" => {
            Command::new("control.exe")
                .arg("inetcpl.cpl")
                .spawn()
                .map_err(|e| format!("打开 Internet 选项失败: {e}"))?;
            Ok("已打开 Internet 选项 (inetcpl.cpl)".into())
        }
        "firewall" => {
            Command::new("mmc.exe")
                .arg("wf.msc")
                .spawn()
                .map_err(|e| format!("打开高级防火墙失败: {e}"))?;
            Ok("已打开高级安全 Windows 防火墙 (wf.msc)".into())
        }
        "hosts" => {
            let hosts = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
            Command::new("notepad.exe")
                .arg(&hosts)
                .spawn()
                .map_err(|e| format!("打开 hosts 失败: {e}"))?;
            Ok("已用记事本打开 hosts 文件".into())
        }
        "config_dir" => {
            if let Some(dir) = config_path.parent() {
                crate::gui::open_path_in_shell(dir);
                Ok("已打开配置文件所在文件夹".into())
            } else {
                Err("无法定位配置目录".into())
            }
        }
        _ => Err(format!("未知工具入口: {tool}")),
    }
}

/// Instant native Win32 lookup for processes occupying TCP/UDP ports (zero-driver TCPView / PortKiller).
pub fn query_port_owners(
    proc_map: &ProcessMapper,
    filter_port: Option<u16>,
    include_active: bool,
) -> Vec<PortOwnerInfo> {
    proc_map.query_port_owners(filter_port, include_active)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_parse_and_format_roundtrip() {
        let raw = "\
# comment line
127.0.0.1   localhost api.local # dev
# 10.0.0.5  staging.internal # disabled entry
::1         ip6-localhost
";
        let entries = parse_hosts_text(raw);
        assert_eq!(entries.len(), 4);
        assert!(entries[0].enabled);
        assert_eq!(entries[0].ip, "127.0.0.1");
        assert_eq!(entries[0].host, "localhost");
        assert_eq!(entries[1].host, "api.local");
        assert!(!entries[2].enabled);
        assert_eq!(entries[2].ip, "10.0.0.5");
        assert_eq!(entries[2].host, "staging.internal");
        assert_eq!(entries[2].comment, "disabled entry");

        let rendered = format_hosts_entries(&entries);
        let reparsed = parse_hosts_text(&rendered);
        assert_eq!(reparsed.len(), 4);
        assert!(!reparsed[2].enabled);
        assert_eq!(reparsed[3].ip, "::1");
    }

    #[test]
    fn snapshot_item_view_counts_match() {
        let mut snap = NetworkSnapshot::default();
        snap.smhnr_disabled = Some(false);
        snap.ncsi_active_probing = Some(0);
        snap.adapter_ipv6.insert("以太网".into(), true);
        snap.hosts_backup = Some("127.0.0.1 localhost".into());
        assert_eq!(snap.count(), 4);
        let items = snapshot_items_from(&snap);
        assert_eq!(items.len(), 4);
        assert!(items.iter().any(|i| i.id == "smhnr"));
        assert!(items.iter().any(|i| i.id == "ipv6:以太网"));
    }

    #[test]
    fn hosts_bom_and_docker_comments_preserved() {
        let orig = "\u{FEFF}127.0.0.1 first.local\r\n# Added by Docker Desktop\r\n192.168.1.5 host.docker.internal\r\n# End of section\r\n";
        let entries = parse_hosts_text(orig);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].host, "first.local");
        let rendered = format_hosts_preserving_comments(orig, &entries);
        assert!(rendered.contains("# Added by Docker Desktop"));
        assert!(rendered.contains("# End of section"));
    }
}
