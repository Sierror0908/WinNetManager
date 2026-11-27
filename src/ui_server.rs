use crate::{
    app_meta::get_exe_icon_png,
    config::{
        builtin_presets, CloseBehavior, InterceptScope, Ipv6Policy, NetworkProfile, RuleAction,
        RuleConfig, ThemeMode,
    },
    engine::{BridgeEngine, EngineStatus},
    net_if::{query_interface_counters, InterfaceTrafficCounter},
    sni_dns::test_direct_dns_over_adapter,
    win_net,
};
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Debug, Clone)]
pub enum UiWindowCmd {
    HideWindow,
    Quit,
    RelaunchAdmin,
    ApplyTheme(bool),
}

pub type WindowCmdSender = Arc<dyn Fn(UiWindowCmd) + Send + Sync>;

#[derive(Serialize)]
struct StateResponse {
    version: &'static str,
    elevated: bool,
    status: &'static str,
    status_label: &'static str,
    tun_if_indices: Vec<u32>,
    last_error: Option<String>,
    config_path: String,
    config: crate::config::AppConfig,
    physical_adapter: Option<crate::net_if::AdapterInfo>,
    all_adapters: Vec<crate::net_if::AdapterInfo>,
    filter_preview: String,
    stats: crate::stats::StatsSnapshot,
    sockets: Vec<crate::proc_map::ProcessSocketSummary>,
    logs: Vec<String>,
    windivert_service: String,
    snapshot_count: usize,
    sample_ms: u64,
    net_counters: Vec<InterfaceTrafficCounter>,
}

#[derive(Serialize)]
struct ApiOk {
    ok: bool,
    message: String,
}

#[derive(Serialize)]
struct DeleteRuleResp {
    ok: bool,
    message: String,
    idx: usize,
    deleted: RuleConfig,
}

#[derive(Serialize)]
struct RuleTestResp {
    ok: bool,
    action: RuleAction,
    rule_name: Option<String>,
}

#[derive(Serialize)]
struct DnsTestResp {
    ok: bool,
    ip: String,
    latency_ms: u64,
    message: String,
}

#[derive(Serialize)]
struct AutostartResp {
    ok: bool,
    enabled: bool,
}

#[derive(Serialize)]
struct DiagReportResp {
    ok: bool,
    report: String,
}

#[derive(Deserialize)]
struct SettingsPayload {
    outbound_interface: String,
    intercept_scope: InterceptScope,
    #[serde(default)]
    ipv6_policy: Ipv6Policy,
    #[serde(default)]
    close_behavior: CloseBehavior,
    relay_tcp_port: u16,
    idle_tcp_timeout_secs: u64,
    idle_udp_timeout_secs: u64,
    auto_start: bool,
    #[serde(default)]
    bypass_fake_ip: bool,
    #[serde(default = "default_dns")]
    direct_dns: String,
}

fn default_dns() -> String {
    "223.5.5.5".to_string()
}

#[derive(Deserialize)]
struct Ipv6PolicyPayload {
    ipv6_policy: Ipv6Policy,
}

#[derive(Deserialize)]
struct OnboardingPayload {
    done: bool,
}

#[derive(Deserialize)]
struct ThemePayload {
    theme: ThemeMode,
    resolved_dark: bool,
}

#[derive(Deserialize)]
struct IfacePayload {
    outbound_interface: String,
}

#[derive(Deserialize)]
struct ScopePayload {
    intercept_scope: InterceptScope,
}

#[derive(Deserialize)]
struct RuleActionPayload {
    idx: usize,
    action: RuleAction,
}

#[derive(Deserialize)]
struct RuleUpdatePayload {
    idx: usize,
    rule: RuleConfig,
}

#[derive(Deserialize)]
struct RuleTogglePayload {
    idx: usize,
    enabled: bool,
}

#[derive(Deserialize)]
struct RuleMovePayload {
    idx: usize,
    delta: isize,
}

#[derive(Deserialize)]
struct RuleReorderPayload {
    from_idx: usize,
    to_idx: usize,
}

#[derive(Deserialize)]
struct RuleDeletePayload {
    idx: usize,
}

#[derive(Deserialize)]
struct RuleRestorePayload {
    idx: usize,
    rule: RuleConfig,
}

#[derive(Deserialize)]
struct PresetPayload {
    preset_id: String,
}

#[derive(Deserialize)]
struct PresetBatchPayload {
    preset_ids: Vec<String>,
    #[serde(default)]
    clear_existing: bool,
}

#[derive(Deserialize)]
struct QuickRulePayload {
    process: String,
    name: Option<String>,
    action: RuleAction,
}

#[derive(Deserialize)]
struct RuleTestPayload {
    process: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    dst_ip: String,
    #[serde(default = "default_443")]
    dst_port: u16,
}

fn default_443() -> u16 {
    443
}

#[derive(Deserialize)]
struct RuleImportPayload {
    rules: Vec<RuleConfig>,
    #[serde(default)]
    replace_all: bool,
}

#[derive(Deserialize)]
struct DnsTestPayload {
    dns_ip: String,
    #[serde(default = "default_test_domain")]
    domain: String,
}

fn default_test_domain() -> String {
    "www.qq.com".to_string()
}

#[derive(Deserialize)]
struct AutostartPayload {
    enabled: bool,
}

#[derive(Deserialize)]
struct AdapterIpv6Payload {
    adapter_name: String,
    enable: bool,
}

#[derive(Deserialize)]
struct AdapterDnsPayload {
    if_index: u32,
    dns_servers: Vec<String>,
}

#[derive(Deserialize)]
struct AdapterMetricPayload {
    if_index: u32,
    metric: Option<u32>,
}

#[derive(Deserialize)]
struct AdapterProfilePayload {
    if_index: u32,
    private: bool,
}

#[derive(Deserialize)]
struct CleanProxyPayload {
    kind: String, // "wininet" | "winhttp" | "env"
}

#[derive(Deserialize)]
struct SmhnrPayload {
    disable: bool,
}

#[derive(Deserialize)]
struct OpenToolPayload {
    tool: String,
}

#[derive(Deserialize)]
struct BypassEnablePayload {
    enabled: bool,
}

#[derive(Deserialize)]
struct AdapterStatePayload {
    adapter_name: String,
    enable: bool,
}

#[derive(Deserialize)]
struct AdapterIpPayload {
    if_index: u32,
    adapter_name: String,
    dhcp: bool,
    #[serde(default)]
    ipv4: String,
    #[serde(default = "default_plen_24")]
    prefix_len: u8,
    #[serde(default)]
    gateway: String,
}

fn default_plen_24() -> u8 {
    24
}

#[derive(Deserialize)]
struct ProfileNamePayload {
    name: String,
}

#[derive(Deserialize)]
struct HostsSavePayload {
    entries: Vec<win_net::HostsEntry>,
}

#[derive(Deserialize)]
struct WifiKeyPayload {
    ssid: String,
}

#[derive(Deserialize)]
struct RestoreItemPayload {
    id: String,
}

#[derive(Deserialize)]
struct TcpTestPayload {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct OpenPathPayload {
    path: String,
}

#[derive(Deserialize)]
struct KillPidPayload {
    pid: u32,
    #[serde(default)]
    process_name: Option<String>,
}

pub fn start_ui_server(
    engine: Arc<BridgeEngine>,
    rt: &tokio::runtime::Handle,
    elevated: bool,
    initial_dark: bool,
    cmd_tx: WindowCmdSender,
) -> Result<(String, String), String> {
    let std_listener = std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("绑定本地 UI 服务失败: {e}"))?;
    let port = std_listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    std_listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;

    let token = generate_token();
    let token_ret = token.clone();
    let token_arc = Arc::new(token);
    let server_started = Instant::now();

    rt.spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                continue;
            };
            let eng = Arc::clone(&engine);
            let tok = Arc::clone(&token_arc);
            let cmd = Arc::clone(&cmd_tx);
            tokio::spawn(async move {
                handle_conn(
                    stream,
                    eng,
                    tok,
                    elevated,
                    initial_dark,
                    port,
                    server_started,
                    cmd,
                )
                .await;
            });
        }
    });

    Ok((format!("http://127.0.0.1:{port}/"), token_ret))
}

fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        let mut out = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        return out;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("{:032x}", nanos ^ (pid.wrapping_mul(0x9E3779B97F4A7C15u128)))
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(s, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_conn(
    mut stream: TcpStream,
    engine: Arc<BridgeEngine>,
    token: Arc<String>,
    elevated: bool,
    initial_dark: bool,
    listen_port: u16,
    server_started: Instant,
    cmd_tx: WindowCmdSender,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read(&mut tmp),
        )
        .await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    };

    let mut content_len: usize = 0;
    let mut bad_content_len = false;
    let mut chunked_req = false;
    let mut req_token = String::new();
    let mut host_header = String::new();
    let mut origin_header = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "content-length" {
                match v_trim.parse::<usize>() {
                    Ok(n) => content_len = n,
                    Err(_) => bad_content_len = true,
                }
            } else if k_lower == "transfer-encoding" {
                if v_trim.to_ascii_lowercase().contains("chunked") {
                    chunked_req = true;
                }
            } else if k_lower == "x-bridge-token" {
                req_token = v_trim.to_string();
            } else if k_lower == "host" {
                host_header = v_trim.to_ascii_lowercase();
            } else if k_lower == "origin" {
                origin_header = v_trim.to_ascii_lowercase();
            }
        }
    }

    if bad_content_len || chunked_req {
        let _ = write_json(
            &mut stream,
            400,
            &ApiOk {
                ok: false,
                message: "invalid request framing".into(),
            },
        )
        .await;
        return;
    }

    let expected_ip_host = format!("127.0.0.1:{listen_port}");
    let expected_name_host = format!("localhost:{listen_port}");
    if host_header.is_empty()
        || (host_header != expected_ip_host && host_header != expected_name_host)
    {
        let _ = write_json(
            &mut stream,
            403,
            &ApiOk {
                ok: false,
                message: "invalid host".into(),
            },
        )
        .await;
        return;
    }
    if !origin_header.is_empty()
        && origin_header != format!("http://{expected_ip_host}")
        && origin_header != format!("http://{expected_name_host}")
    {
        let _ = write_json(
            &mut stream,
            403,
            &ApiOk {
                ok: false,
                message: "invalid origin".into(),
            },
        )
        .await;
        return;
    }

    if content_len > 1024 * 1024 {
        let _ = write_json(
            &mut stream,
            413,
            &ApiOk {
                ok: false,
                message: "payload too large".into(),
            },
        )
        .await;
        return;
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read(&mut tmp),
        )
        .await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = &buf[body_start..body_start + content_len];

    if method == "GET" && (path == "/" || path == "/index.html") {
        // Dynamically resolve theme on each load, and ONLY replace the <html ...> attribute
        // (never replace CSS `[data-theme="dark"]`!). Token is injected privately by WebView2.
        let use_dark = engine
            .config
            .read()
            .map(|c| match c.theme {
                ThemeMode::Dark => true,
                ThemeMode::Light => false,
                ThemeMode::System => initial_dark,
            })
            .unwrap_or(initial_dark);
        let html = render_index_html(use_dark);
        let _ =
            write_response(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes()).await;
        return;
    }

    // Allow `GET /api/icon` to pass token via query param so `<img src=...>` works natively
    if method == "GET" && path == "/api/icon" {
        let qtok = query_param(query, "token").unwrap_or_default();
        if qtok != *token && req_token != *token {
            let _ = write_response(&mut stream, 403, "text/plain", b"forbidden").await;
            return;
        }
        let exe_path = query_param(query, "path").unwrap_or_default();
        let png = tokio::task::spawn_blocking(move || get_exe_icon_png(&exe_path))
            .await
            .ok()
            .flatten();
        if let Some(bytes) = png {
            let _ = write_cached_response(&mut stream, 200, "image/png", &bytes).await;
        } else {
            let _ = write_response(&mut stream, 404, "text/plain", b"no icon").await;
        }
        return;
    }

    if path.starts_with("/api/") && req_token != *token {
        let _ = write_json(
            &mut stream,
            403,
            &ApiOk {
                ok: false,
                message: "forbidden".into(),
            },
        )
        .await;
        return;
    }

    match (method, path) {
        ("GET", "/api/state") => {
            let status = engine.status();
            let (status_code, status_label, tun_if_indices) = match &status {
                EngineStatus::Running {
                    scope: InterceptScope::TunOnly,
                    tun_if_indices,
                } => ("running_tun", "运行中 · 仅 TUN 模式", tun_if_indices.clone()),
                EngineStatus::Running {
                    scope: InterceptScope::AllInterfaces,
                    ..
                } => ("running_all", "运行中 · 全网卡模式", Vec::new()),
                EngineStatus::StandbyWaitingForTun => {
                    ("standby_tun", "安全待命 · 等待 TUN", Vec::new())
                }
                EngineStatus::GameSleep => ("game_sleep", "游戏休眠 · 驱动已释放", Vec::new()),
                EngineStatus::Stopped => ("stopped", "已暂停", Vec::new()),
                EngineStatus::FailsafePaused => ("failsafe_paused", "保护性暂停", Vec::new()),
                EngineStatus::RebindError => ("rebind_error", "网卡重绑异常", Vec::new()),
            };

            let eng_sock = Arc::clone(&engine);
            let cfg_path_snap = engine.config_path.clone();
            let (sockets, wd_state, snap_cnt, sample_ms, net_counters) =
                tokio::task::spawn_blocking(move || {
                    let s = eng_sock.socket_summary();
                    let w = win_net::query_windivert_service_state();
                    let c = win_net::load_snapshot(&cfg_path_snap).count();
                    let ts = server_started.elapsed().as_millis() as u64;
                    let nc = query_interface_counters();
                    (s, w, c, ts, nc)
                })
                .await
                .unwrap_or_else(|_| (Vec::new(), "unknown".into(), 0, 0, Vec::new()));

            let resp = StateResponse {
                version: env!("CARGO_PKG_VERSION"),
                elevated,
                status: status_code,
                status_label,
                tun_if_indices,
                last_error: engine.last_error.lock().ok().and_then(|g| g.clone()),
                config_path: engine.config_path.display().to_string(),
                config: engine
                    .config
                    .read()
                    .map(|c| c.clone())
                    .unwrap_or_default(),
                physical_adapter: engine
                    .physical_adapter
                    .read()
                    .ok()
                    .and_then(|g| g.clone()),
                all_adapters: engine
                    .all_adapters
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default(),
                filter_preview: engine.current_filter_preview(),
                stats: engine.snapshot(),
                sockets,
                logs: engine
                    .logs
                    .lock()
                    .map(|q| q.iter().cloned().collect())
                    .unwrap_or_default(),
                windivert_service: wd_state,
                snapshot_count: snap_cnt,
                sample_ms,
                net_counters,
            };
            let _ = write_json(&mut stream, 200, &resp).await;
        }
        ("GET", "/api/processes") => {
            let list = tokio::task::spawn_blocking(move || engine.running_processes())
                .await
                .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &list).await;
        }
        ("GET", "/api/presets") => {
            let _ = write_json(&mut stream, 200, &builtin_presets()).await;
        }
        ("GET", "/api/autostart") => {
            let enabled = tokio::task::spawn_blocking(win_net::is_autostart_enabled)
                .await
                .unwrap_or(false);
            let _ = write_json(&mut stream, 200, &AutostartResp { ok: true, enabled }).await;
        }
        ("POST", "/api/autostart") => {
            let res = match serde_json::from_slice::<AutostartPayload>(body) {
                Ok(p) => {
                    let en = p.enabled;
                    tokio::task::spawn_blocking(move || win_net::set_autostart_enabled(en))
                        .await
                        .unwrap_or_else(|e| Err(format!("任务执行失败: {e}")))
                }
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/dns/test") => match serde_json::from_slice::<DnsTestPayload>(body) {
            Ok(p) => {
                let dns_ip: Result<Ipv4Addr, _> = p.dns_ip.trim().parse();
                let phys = engine.physical_adapter.read().ok().and_then(|g| g.clone());
                match (dns_ip, phys) {
                    (Ok(ip), Some(adapter)) => {
                        match test_direct_dns_over_adapter(&p.domain, ip, &adapter).await {
                            Ok((resolved, ms)) => {
                                let _ = write_json(
                                    &mut stream,
                                    200,
                                    &DnsTestResp {
                                        ok: true,
                                        ip: resolved.to_string(),
                                        latency_ms: ms,
                                        message: format!(
                                            "经物理网卡「{}」解析 {} -> {} ({ms} ms)",
                                            adapter.friendly_name, p.domain, resolved
                                        ),
                                    },
                                )
                                .await;
                            }
                            Err(e) => reply_result(&mut stream, Err(e)).await,
                        }
                    }
                    (Err(_), _) => {
                        reply_result(&mut stream, Err("请输入有效的 IPv4 DNS 地址".into())).await
                    }
                    (_, None) => {
                        reply_result(&mut stream, Err("未检测到可用物理出口网卡".into())).await
                    }
                }
            }
            Err(e) => reply_result(&mut stream, Err(format!("参数解析失败: {e}"))).await,
        },
        ("GET", "/api/diagnostics/report") => {
            let eng = Arc::clone(&engine);
            let report = tokio::task::spawn_blocking(move || eng.build_diagnostic_report())
                .await
                .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &DiagReportResp { ok: true, report }).await;
        }
        ("GET", "/api/network/panorama") => {
            let eng = Arc::clone(&engine);
            let panorama = tokio::task::spawn_blocking(move || {
                let _ = eng.refresh_adapters();
                let cfg = eng.config.read().map(|c| c.clone()).unwrap_or_default();
                let adapters = eng.all_adapters.read().map(|a| a.clone()).unwrap_or_default();
                let phys = eng.physical_adapter.read().ok().and_then(|p| p.clone());
                win_net::scan_network_panorama(
                    &eng.config_path,
                    &adapters,
                    phys.as_ref(),
                    cfg.ipv6_policy,
                    cfg.bypass_fake_ip,
                    cfg.bypass_module_enabled,
                )
            })
            .await;
            match panorama {
                Ok(p) => {
                    let _ = write_json(&mut stream, 200, &p).await;
                }
                Err(e) => reply_result(&mut stream, Err(format!("体检扫描异常: {e}"))).await,
            }
        }
        ("GET", "/api/network/ports") => {
            let filter_port = query_param(query, "port").and_then(|s| s.trim().parse::<u16>().ok());
            let include_active = query_param(query, "mode").as_deref() == Some("active");
            let eng = Arc::clone(&engine);
            let list = tokio::task::spawn_blocking(move || {
                win_net::query_port_owners(&eng.proc_map, filter_port, include_active)
            })
            .await
            .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &list).await;
        }
        ("POST", "/api/bypass/enable") => {
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<BypassEnablePayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || eng.set_bypass_module_enabled(p.enabled))
                    .await
                    .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/adapter-state") => {
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<AdapterStatePayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    let r = win_net::set_adapter_enabled(&p.adapter_name, p.enable);
                    let _ = eng.refresh_adapters();
                    r
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/adapter-ip") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<AdapterIpPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    let r = win_net::set_adapter_ip(
                        &cfg_p,
                        p.if_index,
                        &p.adapter_name,
                        p.dhcp,
                        &p.ipv4,
                        p.prefix_len,
                        &p.gateway,
                    );
                    let _ = eng.refresh_adapters();
                    r
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/profiles/save") => {
            let res = match serde_json::from_slice::<NetworkProfile>(body) {
                Ok(p) => engine.save_network_profile(p),
                Err(e) => Err(format!("场景格式无效: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/profiles/delete") => {
            let res = match serde_json::from_slice::<ProfileNamePayload>(body) {
                Ok(p) => engine.delete_network_profile(&p.name),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/profiles/apply") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<ProfileNamePayload>(body) {
                Ok(p) => {
                    let profile = eng
                        .config
                        .read()
                        .ok()
                        .and_then(|c| {
                            c.profiles
                                .iter()
                                .find(|x| x.name.eq_ignore_ascii_case(&p.name))
                                .cloned()
                        });
                    match profile {
                        Some(prof) => tokio::task::spawn_blocking(move || {
                            let _ = eng.refresh_adapters();
                            let adapters =
                                eng.all_adapters.read().map(|a| a.clone()).unwrap_or_default();
                            let r = win_net::apply_network_profile(&cfg_p, &prof, &adapters);
                            let _ = eng.refresh_adapters();
                            r
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                        None => Err(format!("未找到场景「{}」", p.name)),
                    }
                }
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("GET", "/api/network/hosts") => {
            let res = tokio::task::spawn_blocking(win_net::query_hosts_entries)
                .await
                .unwrap_or_else(|e| Err(format!("读取失败: {e}")));
            match res {
                Ok(entries) => {
                    let _ = write_json(&mut stream, 200, &entries).await;
                }
                Err(e) => reply_result(&mut stream, Err(e)).await,
            }
        }
        ("POST", "/api/network/hosts") => {
            let cfg_p = engine.config_path.clone();
            let res = match serde_json::from_slice::<HostsSavePayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    win_net::save_hosts_entries(&cfg_p, &p.entries)
                })
                .await
                .unwrap_or_else(|e| Err(format!("保存失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("GET", "/api/network/wifi") => {
            let list = tokio::task::spawn_blocking(win_net::query_wifi_profiles)
                .await
                .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &list).await;
        }
        ("POST", "/api/network/wifi/key") => {
            let res = match serde_json::from_slice::<WifiKeyPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || win_net::query_wifi_key(&p.ssid))
                    .await
                    .unwrap_or_else(|e| Err(format!("读取失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("GET", "/api/network/routes") => {
            let list = tokio::task::spawn_blocking(win_net::query_route_summary)
                .await
                .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &list).await;
        }
        ("GET", "/api/network/snapshot") => {
            let cfg_p = engine.config_path.clone();
            let items = tokio::task::spawn_blocking(move || win_net::list_snapshot_items(&cfg_p))
                .await
                .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &items).await;
        }
        ("POST", "/api/network/restore-item") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<RestoreItemPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    let r = win_net::restore_snapshot_item(&cfg_p, &p.id);
                    let _ = eng.refresh_adapters();
                    r
                })
                .await
                .unwrap_or_else(|e| Err(format!("还原失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/fix-wsl") => {
            let cfg_p = engine.config_path.clone();
            let res = tokio::task::spawn_blocking(move || win_net::configure_wsl_mirrored(&cfg_p))
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/fix-ncsi") => {
            let cfg_p = engine.config_path.clone();
            let res = tokio::task::spawn_blocking(move || win_net::fix_ncsi_probing(&cfg_p))
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/renew-dhcp") => {
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || {
                let r = win_net::renew_dhcp_lease();
                let _ = eng.refresh_adapters();
                r
            })
            .await
            .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/tcp-test") => match serde_json::from_slice::<TcpTestPayload>(body) {
            Ok(p) => {
                let res = tokio::task::spawn_blocking(move || {
                    win_net::test_tcp_connectivity(&p.host, p.port)
                })
                .await
                .unwrap_or_else(|e| win_net::TcpTestResult {
                    ok: false,
                    resolved_ip: String::new(),
                    latency_ms: 0,
                    message: format!("探测异常: {e}"),
                });
                let _ = write_json(&mut stream, 200, &res).await;
            }
            Err(e) => reply_result(&mut stream, Err(format!("参数解析失败: {e}"))).await,
        },
        ("POST", "/api/network/open-path") => {
            let res = match serde_json::from_slice::<OpenPathPayload>(body) {
                Ok(p) => win_net::open_file_in_explorer(&p.path),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/kill-pid") => {
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<KillPidPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    win_net::kill_process_safely(&eng.proc_map, p.pid, p.process_name.as_deref())
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/adapter-ipv6") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<AdapterIpv6Payload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    let r = win_net::toggle_adapter_ipv6(&cfg_p, &p.adapter_name, p.enable);
                    let _ = eng.refresh_adapters();
                    r
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/adapter-dns") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<AdapterDnsPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    let r = win_net::set_adapter_dns(&cfg_p, p.if_index, p.dns_servers);
                    let _ = eng.refresh_adapters();
                    r
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/adapter-metric") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<AdapterMetricPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    let r = win_net::set_adapter_metric(&cfg_p, p.if_index, p.metric);
                    let _ = eng.refresh_adapters();
                    r
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/adapter-profile") => {
            let cfg_p = engine.config_path.clone();
            let res = match serde_json::from_slice::<AdapterProfilePayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    win_net::set_adapter_profile(&cfg_p, p.if_index, p.private)
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/clean-proxy") => {
            let cfg_p = engine.config_path.clone();
            let res = match serde_json::from_slice::<CleanProxyPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || match p.kind.as_str() {
                    "wininet" => win_net::clean_wininet_proxy(&cfg_p),
                    "winhttp" => win_net::reset_winhttp_proxy(&cfg_p),
                    "env" => win_net::clean_env_proxies(&cfg_p, false),
                    "env_dead" => win_net::clean_env_proxies(&cfg_p, true),
                    other => Err(format!("未知代理清理类型: {other}")),
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/smhnr") => {
            let cfg_p = engine.config_path.clone();
            let res = match serde_json::from_slice::<SmhnrPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    win_net::set_smhnr_disabled(&cfg_p, p.disable)
                })
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/allow-firewall") => {
            let res = tokio::task::spawn_blocking(|| {
                win_net::ensure_self_firewall_rule().map(|created| {
                    if created {
                        "已添加 Windows 防火墙入站与出站放行规则 (WinNetManager)".to_string()
                    } else {
                        "Windows 防火墙已放行当前 WinNetManager.exe".to_string()
                    }
                })
            })
            .await
            .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/flush-dns") => {
            let res = tokio::task::spawn_blocking(win_net::flush_dns_cache)
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/uwp-exempt") => {
            let res = tokio::task::spawn_blocking(win_net::exempt_common_uwp_loopback)
                .await
                .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/restore-snapshot") => {
            let cfg_p = engine.config_path.clone();
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || {
                let r = win_net::restore_all_snapshots(&cfg_p);
                let _ = eng.refresh_adapters();
                r
            })
            .await
            .unwrap_or_else(|e| Err(format!("还原失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/network/open-tool") => {
            let cfg_p = engine.config_path.clone();
            let res = match serde_json::from_slice::<OpenToolPayload>(body) {
                Ok(p) => win_net::open_system_tool(&p.tool, &cfg_p),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/theme") => {
            let res = match serde_json::from_slice::<ThemePayload>(body) {
                Ok(p) => {
                    let r = engine.set_theme(p.theme).map(|()| "主题已切换".to_string());
                    if r.is_ok() {
                        cmd_tx(UiWindowCmd::ApplyTheme(p.resolved_dark));
                    }
                    r
                }
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/engine/toggle") => {
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || {
                if eng.is_active() {
                    eng.stop();
                    Ok("已暂停旁路，所有系统流量已完全直放".to_string())
                } else {
                    eng.start().map(|()| match eng.status() {
                        EngineStatus::StandbyWaitingForTun => {
                            "已进入安全待命：等待代理 TUN 上线".to_string()
                        }
                        _ => "旁路引擎已启动".to_string(),
                    })
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("执行失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/engine/game-sleep") => {
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || eng.enter_game_sleep())
                .await
                .unwrap_or_else(|e| Err(format!("休眠执行异常: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/adapters/refresh") => {
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || {
                eng.refresh_adapters().map(|()| "网卡列表已刷新".to_string())
            })
            .await
            .unwrap_or_else(|e| Err(format!("刷新失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/config/reload") => {
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || {
                eng.reload_config().map(|()| "配置已重载并生效".to_string())
            })
            .await
            .unwrap_or_else(|e| Err(format!("重载失败: {e}")));
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/config/open") => {
            crate::gui::open_path_in_shell(&engine.config_path);
            let _ = write_json(
                &mut stream,
                200,
                &ApiOk {
                    ok: true,
                    message: "已打开 config.toml".into(),
                },
            )
            .await;
        }
        ("POST", "/api/settings/ipv6-policy") => {
            let res = match serde_json::from_slice::<Ipv6PolicyPayload>(body) {
                Ok(p) => engine
                    .set_ipv6_policy(p.ipv6_policy)
                    .map(|()| "引擎 IPv6 策略已更新".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/onboarding") => {
            let res = match serde_json::from_slice::<OnboardingPayload>(body) {
                Ok(p) => engine
                    .set_onboarding_done(p.done)
                    .map(|()| "引导状态已保存".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/settings") => {
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<SettingsPayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    eng.update_settings(
                        p.outbound_interface,
                        p.intercept_scope,
                        p.ipv6_policy,
                        p.close_behavior,
                        p.relay_tcp_port,
                        p.idle_tcp_timeout_secs,
                        p.idle_udp_timeout_secs,
                        p.auto_start,
                        p.bypass_fake_ip,
                        p.direct_dns,
                    )
                    .map(|()| "设置已保存并应用".to_string())
                })
                .await
                .unwrap_or_else(|e| Err(format!("保存失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/settings/interface") => {
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<IfacePayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    eng.set_outbound_interface(p.outbound_interface)
                        .map(|()| "物理出口网卡已切换".to_string())
                })
                .await
                .unwrap_or_else(|e| Err(format!("切换失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/settings/scope") => {
            let eng = Arc::clone(&engine);
            let res = match serde_json::from_slice::<ScopePayload>(body) {
                Ok(p) => tokio::task::spawn_blocking(move || {
                    eng.set_intercept_scope(p.intercept_scope)
                        .map(|()| "拦截模式已切换并保存".to_string())
                })
                .await
                .unwrap_or_else(|e| Err(format!("切换失败: {e}"))),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/add") => {
            let res = match serde_json::from_slice::<RuleConfig>(body) {
                Ok(r) => engine.add_rule(r).map(|()| "新规则已置顶添加".to_string()),
                Err(e) => Err(format!("规则格式有误: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/quick") => {
            let res = match serde_json::from_slice::<QuickRulePayload>(body) {
                Ok(p) => engine.add_quick_rule(p.process, p.action, p.name),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/update") => {
            let res = match serde_json::from_slice::<RuleUpdatePayload>(body) {
                Ok(p) => engine
                    .update_rule(p.idx, p.rule)
                    .map(|()| "规则已更新并生效".to_string()),
                Err(e) => Err(format!("规则格式有误: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/toggle") => {
            let res = match serde_json::from_slice::<RuleTogglePayload>(body) {
                Ok(p) => engine.toggle_rule(p.idx, p.enabled).map(|()| {
                    if p.enabled {
                        "规则已启用".to_string()
                    } else {
                        "规则已暂停".to_string()
                    }
                }),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/action") => {
            let res = match serde_json::from_slice::<RuleActionPayload>(body) {
                Ok(p) => engine
                    .update_rule_action(p.idx, p.action)
                    .map(|()| "规则动作已更新".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/move") => {
            let res = match serde_json::from_slice::<RuleMovePayload>(body) {
                Ok(p) => engine
                    .move_rule(p.idx, p.delta)
                    .map(|()| "规则顺序已更新".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/reorder") => {
            let res = match serde_json::from_slice::<RuleReorderPayload>(body) {
                Ok(p) => engine
                    .reorder_rule(p.from_idx, p.to_idx)
                    .map(|()| "规则顺序已调整".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/test") => match serde_json::from_slice::<RuleTestPayload>(body) {
            Ok(p) => match engine.test_rule_match(&p.process, &p.path, &p.protocol, &p.dst_ip, p.dst_port) {
                Ok((action, rule_name)) => {
                    let _ = write_json(
                        &mut stream,
                        200,
                        &RuleTestResp {
                            ok: true,
                            action,
                            rule_name,
                        },
                    )
                    .await;
                }
                Err(e) => reply_result(&mut stream, Err(e)).await,
            },
            Err(e) => reply_result(&mut stream, Err(format!("参数解析失败: {e}"))).await,
        },
        ("GET", "/api/rules/export") => {
            let rules = engine
                .config
                .read()
                .map(|c| c.rules.clone())
                .unwrap_or_default();
            let _ = write_json(&mut stream, 200, &rules).await;
        }
        ("POST", "/api/rules/import") => {
            let res = match serde_json::from_slice::<RuleImportPayload>(body) {
                Ok(p) => engine
                    .import_rules(p.rules, p.replace_all)
                    .map(|n| format!("已成功导入 {n} 条规则")),
                Err(e) => Err(format!("导入格式无效: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/delete") => match serde_json::from_slice::<RuleDeletePayload>(body) {
            Ok(p) => match engine.delete_rule(p.idx) {
                Ok(deleted) => {
                    let msg = format!("已删除规则「{}」", deleted.name);
                    let _ = write_json(
                        &mut stream,
                        200,
                        &DeleteRuleResp {
                            ok: true,
                            message: msg,
                            idx: p.idx,
                            deleted,
                        },
                    )
                    .await;
                }
                Err(e) => reply_result(&mut stream, Err(e)).await,
            },
            Err(e) => reply_result(&mut stream, Err(format!("参数解析失败: {e}"))).await,
        },
        ("POST", "/api/rules/restore") => {
            let res = match serde_json::from_slice::<RuleRestorePayload>(body) {
                Ok(p) => engine
                    .insert_rule_at(p.idx, p.rule)
                    .map(|()| "已撤销删除并恢复规则".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/apply-preset") => {
            let res = match serde_json::from_slice::<PresetPayload>(body) {
                Ok(p) => engine.apply_preset(&p.preset_id).map(|n| {
                    if n == 0 {
                        "该预设规则已全部存在，无需重复添加".to_string()
                    } else {
                        format!("已成功导入 {n} 条预设规则")
                    }
                }),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/rules/apply-presets-batch") => {
            let res = match serde_json::from_slice::<PresetBatchPayload>(body) {
                Ok(p) => engine
                    .apply_presets_batch(&p.preset_ids, p.clear_existing)
                    .map(|n| format!("已应用所选场景，共配置 {n} 条规则")),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/stats/reset") => {
            engine.reset_stats();
            let _ = write_json(
                &mut stream,
                200,
                &ApiOk {
                    ok: true,
                    message: "累计统计与历史记录已重置".into(),
                },
            )
            .await;
        }
        ("POST", "/api/logs/clear") => {
            engine.clear_logs();
            let _ = write_json(
                &mut stream,
                200,
                &ApiOk {
                    ok: true,
                    message: "运行日志已清空".into(),
                },
            )
            .await;
        }
        ("POST", "/api/window/hide") => {
            cmd_tx(UiWindowCmd::HideWindow);
            let _ = write_json(
                &mut stream,
                200,
                &ApiOk {
                    ok: true,
                    message: "已隐藏到系统托盘".into(),
                },
            )
            .await;
        }
        ("POST", "/api/window/quit") => {
            cmd_tx(UiWindowCmd::Quit);
            let _ = write_json(
                &mut stream,
                200,
                &ApiOk {
                    ok: true,
                    message: "正在退出...".into(),
                },
            )
            .await;
        }
        ("POST", "/api/window/relaunch-admin") => {
            if elevated {
                let _ = write_json(
                    &mut stream,
                    200,
                    &ApiOk {
                        ok: true,
                        message: "当前已具备管理员权限".into(),
                    },
                )
                .await;
            } else {
                cmd_tx(UiWindowCmd::RelaunchAdmin);
                let _ = write_json(
                    &mut stream,
                    200,
                    &ApiOk {
                        ok: true,
                        message: "正在请求管理员权限重启...".into(),
                    },
                )
                .await;
            }
        }
        _ => {
            let _ = write_json(
                &mut stream,
                404,
                &ApiOk {
                    ok: false,
                    message: "not found".into(),
                },
            )
            .await;
        }
    }
}

async fn reply_result(stream: &mut TcpStream, res: Result<String, String>) {
    match res {
        Ok(msg) => {
            let _ = write_json(stream, 200, &ApiOk { ok: true, message: msg }).await;
        }
        Err(msg) => {
            let _ = write_json(stream, 400, &ApiOk { ok: false, message: msg }).await;
        }
    }
}

async fn write_json<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    value: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, status, "application/json; charset=utf-8", &body).await
}

async fn write_cached_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} OK\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: private, max-age=3600\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn render_index_html(use_dark: bool) -> String {
    let init_theme_attr = if use_dark { "dark" } else { "light" };
    INDEX_HTML.replacen(
        "<html lang=\"zh-CN\" data-theme=\"dark\">",
        &format!("<html lang=\"zh-CN\" data-theme=\"{init_theme_attr}\">"),
        1,
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_html_preserves_css_and_token_accessor() {
        let light = render_index_html(false);
        assert!(light.contains("<html lang=\"zh-CN\" data-theme=\"light\">"));
        assert!(light.contains("[data-theme=\"dark\"]"));
        assert!(light.contains("window.__WNM_TOKEN__"));
        assert!(!light.contains("window. ||"));
        assert!(!light.contains("__BRIDGE_TOKEN__"));

        let dark = render_index_html(true);
        assert!(dark.contains("<html lang=\"zh-CN\" data-theme=\"dark\">"));
        assert!(dark.contains("window.__WNM_TOKEN__"));
    }
}
