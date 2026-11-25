use crate::{
    config::{builtin_presets, InterceptScope, RuleAction, RuleConfig, ThemeMode},
    engine::{BridgeEngine, EngineStatus},
};
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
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

#[derive(Deserialize)]
struct SettingsPayload {
    outbound_interface: String,
    intercept_scope: InterceptScope,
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
struct QuickRulePayload {
    process: String,
    name: Option<String>,
    action: RuleAction,
}

pub fn start_ui_server(
    engine: Arc<BridgeEngine>,
    rt: &tokio::runtime::Handle,
    elevated: bool,
    cmd_tx: WindowCmdSender,
) -> Result<String, String> {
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
    let token_arc = Arc::new(token);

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
                handle_conn(stream, eng, tok, elevated, cmd).await;
            });
        }
    });

    Ok(format!("http://127.0.0.1:{port}/"))
}

fn generate_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("{:032x}", nanos ^ (pid.wrapping_mul(0x9E3779B97F4A7C15u128)))
}

async fn handle_conn(
    mut stream: TcpStream,
    engine: Arc<BridgeEngine>,
    token: Arc<String>,
    elevated: bool,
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
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len: usize = 0;
    let mut req_token = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "content-length" {
                content_len = v_trim.parse().unwrap_or(0);
            } else if k_lower == "x-bridge-token" {
                req_token = v_trim.to_string();
            }
        }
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
        let html = INDEX_HTML.replace("__BRIDGE_TOKEN__", &token);
        let _ = write_response(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes()).await;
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
                } => ("running_tun", "运行中 · 安全 TUN 模式", tun_if_indices.clone()),
                EngineStatus::Running {
                    scope: InterceptScope::AllInterfaces,
                    ..
                } => ("running_all", "运行中 · 全网卡模式", Vec::new()),
                EngineStatus::StandbyWaitingForTun => {
                    ("standby_tun", "安全待命 · 等待 TUN", Vec::new())
                }
                EngineStatus::Stopped => ("stopped", "已暂停", Vec::new()),
                EngineStatus::FailsafePaused => ("failsafe_paused", "保护性暂停", Vec::new()),
            };

            let resp = StateResponse {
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
                sockets: engine.socket_summary(),
                logs: engine
                    .logs
                    .lock()
                    .map(|q| q.iter().cloned().collect())
                    .unwrap_or_default(),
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
        ("POST", "/api/theme") => {
            let res = match serde_json::from_slice::<ThemePayload>(body) {
                Ok(p) => {
                    cmd_tx(UiWindowCmd::ApplyTheme(p.resolved_dark));
                    engine.set_theme(p.theme).map(|()| "主题已切换".to_string())
                }
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/engine/toggle") => {
            let res = if engine.is_active() {
                engine.stop();
                Ok("已暂停旁路，所有系统流量已完全直放".to_string())
            } else {
                engine.start().map(|()| match engine.status() {
                    EngineStatus::StandbyWaitingForTun => {
                        "已进入安全待命：等待代理 TUN 上线".to_string()
                    }
                    _ => "旁路引擎已启动".to_string(),
                })
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/adapters/refresh") => {
            let res = engine
                .refresh_adapters()
                .map(|()| "网卡列表已刷新".to_string());
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/config/reload") => {
            let res = engine
                .reload_config()
                .map(|()| "配置已重载并生效".to_string());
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
        ("POST", "/api/settings") => {
            let res = match serde_json::from_slice::<SettingsPayload>(body) {
                Ok(p) => engine
                    .update_settings(
                        p.outbound_interface,
                        p.intercept_scope,
                        p.relay_tcp_port,
                        p.idle_tcp_timeout_secs,
                        p.idle_udp_timeout_secs,
                        p.auto_start,
                        p.bypass_fake_ip,
                        p.direct_dns,
                    )
                    .map(|()| "设置已保存并应用".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/settings/interface") => {
            let res = match serde_json::from_slice::<IfacePayload>(body) {
                Ok(p) => engine
                    .set_outbound_interface(p.outbound_interface)
                    .map(|()| "物理出口网卡已切换".to_string()),
                Err(e) => Err(format!("参数解析失败: {e}")),
            };
            reply_result(&mut stream, res).await;
        }
        ("POST", "/api/settings/scope") => {
            let res = match serde_json::from_slice::<ScopePayload>(body) {
                Ok(p) => engine
                    .set_intercept_scope(p.intercept_scope)
                    .map(|()| "拦截模式已切换并保存".to_string()),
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
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
