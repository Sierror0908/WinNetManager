use crate::{
    config::{
        builtin_presets, load_or_create_config, save_config, AppConfig, CompiledRules,
        InterceptScope, RuleAction, RuleConfig, ThemeMode,
    },
    divert::{build_kernel_filter, start_network_diverter, DiverterHandle, LogSink},
    net_if::{
        check_windivert_files_present, enumerate_ipv4_adapters, extract_tun_if_indices,
        select_physical_adapter, AdapterInfo,
    },
    proc_map::{ProcessMapper, ProcessMonitorHandle, ProcessSocketSummary, RunningProcessInfo},
    relay::{
        bind_tcp_relay_listener, open_udp_injector, run_tcp_relay, run_udp_relay, RelayContext,
    },
    stats::{StatsSnapshot, TrafficStats},
};
use std::{
    collections::VecDeque,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use windows_sys::Win32::{
    Foundation::SYSTEMTIME, System::SystemInformation::GetLocalTime,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineStatus {
    Stopped,
    StandbyWaitingForTun,
    Running {
        scope: InterceptScope,
        tun_if_indices: Vec<u32>,
    },
    FailsafePaused,
}

impl EngineStatus {
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            EngineStatus::Running { .. } | EngineStatus::StandbyWaitingForTun
        )
    }
}

struct RunningState {
    scope: InterceptScope,
    tun_if_indices: Vec<u32>,
    physical_if_index: u32,
    relay_tcp_port: u16,
    bypass_fake_ip: bool,
    direct_dns: Ipv4Addr,
    failsafe_triggered: Arc<AtomicBool>,
    monitors: ProcessMonitorHandle,
    diverter: DiverterHandle,
    shutdown_tx: watch::Sender<bool>,
    tcp_task: tokio::task::JoinHandle<()>,
    udp_task: tokio::task::JoinHandle<()>,
}

impl RunningState {
    fn shutdown(self) {
        self.diverter.stop();
        self.monitors.stop();
        let _ = self.shutdown_tx.send(true);
        self.tcp_task.abort();
        self.udp_task.abort();
    }
}

pub struct BridgeEngine {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    pub rules: Arc<RwLock<CompiledRules>>,
    pub physical_adapter: Arc<RwLock<Option<AdapterInfo>>>,
    pub all_adapters: Arc<RwLock<Vec<AdapterInfo>>>,
    pub stats: Arc<TrafficStats>,
    pub proc_map: Arc<ProcessMapper>,
    pub logs: Arc<Mutex<VecDeque<String>>>,
    rt_handle: tokio::runtime::Handle,
    state: Mutex<Option<RunningState>>,
    desired_active: AtomicBool,
    failsafe_paused: AtomicBool,
    pub last_error: Mutex<Option<String>>,
    watcher_started: AtomicBool,
}

impl BridgeEngine {
    pub fn new(
        config_path: PathBuf,
        cfg: AppConfig,
        rt_handle: tokio::runtime::Handle,
    ) -> Result<Arc<Self>, String> {
        let compiled = CompiledRules::compile(&cfg)?;
        let (phys, all, init_err) = match select_physical_adapter(&cfg.outbound_interface) {
            Ok((p, a)) => (Some(p), a, None),
            Err(e) => {
                let list = enumerate_ipv4_adapters().unwrap_or_default();
                (None, list, Some(e))
            }
        };

        let engine = Arc::new(Self {
            config_path,
            config: Arc::new(RwLock::new(cfg)),
            rules: Arc::new(RwLock::new(compiled)),
            physical_adapter: Arc::new(RwLock::new(phys)),
            all_adapters: Arc::new(RwLock::new(all)),
            stats: Arc::new(TrafficStats::new()),
            proc_map: ProcessMapper::new(),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(400))),
            rt_handle,
            state: Mutex::new(None),
            desired_active: AtomicBool::new(false),
            failsafe_paused: AtomicBool::new(false),
            last_error: Mutex::new(init_err.clone()),
            watcher_started: AtomicBool::new(false),
        });

        if let Some(err) = init_err {
            engine.push_log(format!("WARN: 初始化网卡探测警告: {err}"));
        }

        engine.ensure_watcher_started();
        Ok(engine)
    }

    fn ensure_watcher_started(self: &Arc<Self>) {
        if self.watcher_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        self.rt_handle.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3));
            loop {
                tick.tick().await;
                let Some(engine) = weak.upgrade() else {
                    break;
                };
                engine.sync_background_state();
            }
        });
    }

    fn sync_background_state(&self) {
        // 1. Check failsafe trigger from divert thread
        let triggered = self
            .state
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.failsafe_triggered.load(Ordering::SeqCst)))
            .unwrap_or(false);
        if triggered {
            self.desired_active.store(false, Ordering::SeqCst);
            self.failsafe_paused.store(true, Ordering::SeqCst);
            if let Some(prev) = self.state.lock().ok().and_then(|mut g| g.take()) {
                prev.shutdown();
            }
            self.stats.close_all_active("failsafe_paused");
            if let Ok(mut e) = self.last_error.lock() {
                *e = Some(
                    "检测到连续发包失败（可能与其他安全软件/WFP 驱动冲突），已自动暂停以保护整机网络！"
                        .into(),
                );
            }
            return;
        }

        if !self.desired_active.load(Ordering::SeqCst) {
            return;
        }

        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => return,
        };

        let Ok((phys, all)) = select_physical_adapter(&cfg.outbound_interface) else {
            return;
        };

        if let Ok(mut p) = self.physical_adapter.write() {
            *p = Some(phys.clone());
        }
        if let Ok(mut a) = self.all_adapters.write() {
            *a = all.clone();
        }

        if cfg.intercept_scope == InterceptScope::AllInterfaces {
            // Rebind if active physical NIC switched (e.g. Ethernet unplugged -> Wi-Fi)
            let phys_changed = self
                .state
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|st| st.physical_if_index != phys.if_index))
                .unwrap_or(false);
            if phys_changed {
                self.push_log(format!(
                    "INFO: 检测到物理出口网卡切换为 {} ({})，正在自动重绑...",
                    phys.friendly_name, phys.ipv4
                ));
                let _ = self.engage_internal(&cfg, &phys, None);
            }
            return;
        }

        let new_tuns = extract_tun_if_indices(&all, phys.if_index);

        let need_action = match self.state.lock() {
            Ok(guard) => match guard.as_ref() {
                None if !new_tuns.is_empty() => Some(true),
                Some(_) if new_tuns.is_empty() => Some(false),
                Some(st)
                    if st.tun_if_indices != new_tuns
                        || st.physical_if_index != phys.if_index =>
                {
                    Some(true)
                }
                _ => None,
            },
            Err(_) => None,
        };

        match need_action {
            Some(true) => {
                self.push_log(format!(
                    "INFO: 检测到 TUN 或物理网卡变化 (TUN IfIdx={new_tuns:?})，正在自动切换分流过滤器..."
                ));
                let _ = self.engage_internal(&cfg, &phys, Some(new_tuns));
            }
            Some(false) => {
                if let Some(prev) = self.state.lock().ok().and_then(|mut g| g.take()) {
                    prev.shutdown();
                    self.stats.close_all_active("tun_offline");
                    self.push_log(
                        "INFO: TUN 虚拟网卡已关闭，已自动切换为安全待命状态（物理网卡完全直放）",
                    );
                }
            }
            None => {}
        }
    }

    pub fn push_log(&self, line: impl Into<String>) {
        let raw = line.into();
        tracing::info!("{raw}");
        let ts = format_local_hms();
        let entry = format!("[{ts}] {raw}");
        if let Ok(mut q) = self.logs.lock() {
            if q.len() >= 400 {
                q.pop_front();
            }
            q.push_back(entry);
        }
    }

    pub fn clear_logs(&self) {
        if let Ok(mut q) = self.logs.lock() {
            q.clear();
        }
    }

    pub fn reset_stats(&self) {
        self.stats.reset_counters();
        self.push_log("INFO: 已清空累计流量与历史连接统计");
    }

    pub fn status(&self) -> EngineStatus {
        if self.failsafe_paused.load(Ordering::Relaxed) {
            return EngineStatus::FailsafePaused;
        }
        if let Ok(guard) = self.state.lock() {
            if let Some(ref st) = *guard {
                return EngineStatus::Running {
                    scope: st.scope,
                    tun_if_indices: st.tun_if_indices.clone(),
                };
            }
        }
        if self.desired_active.load(Ordering::Relaxed) {
            EngineStatus::StandbyWaitingForTun
        } else {
            EngineStatus::Stopped
        }
    }

    pub fn is_active(&self) -> bool {
        self.status().is_active()
    }

    pub fn refresh_adapters(&self) -> Result<(), String> {
        let pref = self
            .config
            .read()
            .map(|c| c.outbound_interface.clone())
            .unwrap_or_default();
        match select_physical_adapter(&pref) {
            Ok((phys, all)) => {
                if let Ok(mut p) = self.physical_adapter.write() {
                    *p = Some(phys.clone());
                }
                if let Ok(mut a) = self.all_adapters.write() {
                    *a = all;
                }
                self.push_log(format!(
                    "INFO: 网卡列表已刷新 | 当前物理出口: {} ({}, IfIdx={})",
                    phys.friendly_name, phys.ipv4, phys.if_index
                ));
                Ok(())
            }
            Err(e) => {
                let all = enumerate_ipv4_adapters().unwrap_or_default();
                if let Ok(mut a) = self.all_adapters.write() {
                    *a = all;
                }
                if let Ok(mut p) = self.physical_adapter.write() {
                    *p = None;
                }
                Err(e)
            }
        }
    }

    pub fn start(&self) -> Result<(), String> {
        self.failsafe_paused.store(false, Ordering::SeqCst);

        if let Err(e) = check_windivert_files_present() {
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(e.clone());
            }
            self.push_log(format!("ERROR: {e}"));
            return Err(e);
        }

        let cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        cfg.validate()?;

        let (phys, all) = select_physical_adapter(&cfg.outbound_interface).map_err(|e| {
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(e.clone());
            }
            self.push_log(format!("ERROR: 启动失败: {e}"));
            e
        })?;

        if let Ok(mut p) = self.physical_adapter.write() {
            *p = Some(phys.clone());
        }
        if let Ok(mut a) = self.all_adapters.write() {
            *a = all.clone();
        }

        if cfg.intercept_scope == InterceptScope::TunOnly {
            let tuns = extract_tun_if_indices(&all, phys.if_index);
            if tuns.is_empty() {
                self.desired_active.store(true, Ordering::SeqCst);
                if let Ok(mut err) = self.last_error.lock() {
                    *err = None;
                }
                self.push_log(
                    "INFO: 安全模式（仅 TUN）已待命：当前未检测到活动 TUN 虚拟网卡，物理网卡完全直放；待代理开启 TUN 后将自动接管",
                );
                return Ok(());
            }
            self.engage_internal(&cfg, &phys, Some(tuns))?;
        } else {
            self.engage_internal(&cfg, &phys, None)?;
        }

        self.desired_active.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn engage_internal(
        &self,
        cfg: &AppConfig,
        phys: &AdapterInfo,
        tun_if_indices: Option<Vec<u32>>,
    ) -> Result<(), String> {
        let mut guard = self.state.lock().map_err(|_| "引擎状态锁异常".to_string())?;
        if let Some(prev) = guard.take() {
            prev.shutdown();
        }

        let direct_dns: Ipv4Addr = cfg
            .direct_dns
            .trim()
            .parse()
            .unwrap_or(Ipv4Addr::new(223, 5, 5, 5));

        let std_listener = bind_tcp_relay_listener(cfg.relay_tcp_port).map_err(|e| {
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(e.clone());
            }
            self.push_log(format!("ERROR: {e}"));
            e
        })?;

        let udp_injector = open_udp_injector().map_err(|e| {
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(e.clone());
            }
            self.push_log(format!("ERROR: {e}"));
            e
        })?;

        let monitors = self.proc_map.start_monitors().map_err(|e| {
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(e.clone());
            }
            self.push_log(format!("ERROR: {e}"));
            e
        })?;

        let relay_ctx = RelayContext::new(
            phys.clone(),
            direct_dns,
            Arc::clone(&self.stats),
            cfg.idle_tcp_timeout_secs,
            cfg.idle_udp_timeout_secs,
        );

        let (udp_tx, udp_rx) = mpsc::channel(2048);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let tcp_ctx = relay_ctx.clone();
        let tcp_shutdown = shutdown_rx.clone();
        let tcp_task = self.rt_handle.spawn(async move {
            if let Err(e) = run_tcp_relay(std_listener, tcp_ctx, tcp_shutdown).await {
                tracing::error!("TCP 转发器异常: {e}");
            }
        });

        let udp_ctx = relay_ctx.clone();
        let udp_shutdown = shutdown_rx;
        let udp_task = self.rt_handle.spawn(async move {
            if let Err(e) = run_udp_relay(udp_injector, udp_rx, udp_ctx, udp_shutdown).await {
                tracing::error!("UDP 转发器异常: {e}");
            }
        });

        let logs_ref = Arc::clone(&self.logs);
        let log_sink: LogSink = Arc::new(move |msg: String| {
            tracing::warn!("{msg}");
            let ts = format_local_hms();
            let entry = format!("[{ts}] {msg}");
            if let Ok(mut q) = logs_ref.lock() {
                if q.len() >= 400 {
                    q.pop_front();
                }
                q.push_back(entry);
            }
        });

        let failsafe_triggered = Arc::new(AtomicBool::new(false));
        let tun_list_for_state = tun_if_indices.clone().unwrap_or_default();

        let diverter = match start_network_diverter(
            cfg.relay_tcp_port,
            tun_if_indices,
            cfg.bypass_fake_ip,
            relay_ctx,
            Arc::clone(&self.proc_map),
            Arc::clone(&self.rules),
            udp_tx,
            log_sink,
            Arc::clone(&failsafe_triggered),
        ) {
            Ok(d) => d,
            Err(e) => {
                monitors.stop();
                let _ = shutdown_tx.send(true);
                tcp_task.abort();
                udp_task.abort();
                if let Ok(mut err) = self.last_error.lock() {
                    *err = Some(e.clone());
                }
                self.push_log(format!("ERROR: 启动失败: {e}"));
                return Err(e);
            }
        };

        if let Ok(mut err) = self.last_error.lock() {
            *err = None;
        }

        let scope_desc = match cfg.intercept_scope {
            InterceptScope::TunOnly => {
                format!("安全模式(仅 TUN IfIdx={tun_list_for_state:?})")
            }
            InterceptScope::AllInterfaces => "全网卡模式".to_string(),
        };
        let fake_desc = if cfg.bypass_fake_ip {
            format!(" | Fake-IP 直连 DNS={direct_dns}")
        } else {
            String::new()
        };
        self.push_log(format!(
            "INFO: 旁路引擎已启动 | 模式: {scope_desc}{fake_desc} | 物理出口: {} ({}) | 端口: {}",
            phys.friendly_name, phys.ipv4, cfg.relay_tcp_port
        ));

        *guard = Some(RunningState {
            scope: cfg.intercept_scope,
            tun_if_indices: tun_list_for_state,
            physical_if_index: phys.if_index,
            relay_tcp_port: cfg.relay_tcp_port,
            bypass_fake_ip: cfg.bypass_fake_ip,
            direct_dns,
            failsafe_triggered,
            monitors,
            diverter,
            shutdown_tx,
            tcp_task,
            udp_task,
        });
        Ok(())
    }

    pub fn stop(&self) {
        self.desired_active.store(false, Ordering::SeqCst);
        self.failsafe_paused.store(false, Ordering::SeqCst);
        let prev = self.state.lock().ok().and_then(|mut g| g.take());
        if let Some(st) = prev {
            st.shutdown();
            self.stats.close_all_active("stopped");
            self.push_log("INFO: 旁路引擎已暂停，所有系统网络流量已完全直放");
        } else {
            self.push_log("INFO: 已退出安全待命状态");
        }
    }

    pub fn reload_config(&self) -> Result<(), String> {
        let new_cfg = load_or_create_config(&self.config_path)?;
        let compiled = CompiledRules::compile(&new_cfg)?;
        let need_restart = self.needs_restart_for(&new_cfg);

        if let Ok(mut r) = self.rules.write() {
            *r = compiled;
        }
        if let Ok(mut c) = self.config.write() {
            *c = new_cfg;
        }
        self.proc_map.pass_port_cache.clear();
        self.push_log(format!("INFO: 已重载配置: {}", self.config_path.display()));

        if need_restart && self.is_active() {
            self.stop();
            self.start()?;
        } else {
            let _ = self.refresh_adapters();
        }
        Ok(())
    }

    fn needs_restart_for(&self, new_cfg: &AppConfig) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let Some(ref st) = *guard else {
            return self.desired_active.load(Ordering::Relaxed);
        };
        let new_dns = new_cfg
            .direct_dns
            .trim()
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::new(223, 5, 5, 5));
        let old_cfg = self.config.read().ok().map(|c| c.clone());
        st.scope != new_cfg.intercept_scope
            || st.relay_tcp_port != new_cfg.relay_tcp_port
            || st.bypass_fake_ip != new_cfg.bypass_fake_ip
            || st.direct_dns != new_dns
            || old_cfg
                .map(|o| {
                    o.outbound_interface != new_cfg.outbound_interface
                        || o.idle_tcp_timeout_secs != new_cfg.idle_tcp_timeout_secs
                        || o.idle_udp_timeout_secs != new_cfg.idle_udp_timeout_secs
                })
                .unwrap_or(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_settings(
        &self,
        outbound_interface: String,
        intercept_scope: InterceptScope,
        relay_tcp_port: u16,
        idle_tcp_timeout_secs: u64,
        idle_udp_timeout_secs: u64,
        auto_start: bool,
        bypass_fake_ip: bool,
        direct_dns: String,
    ) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        cfg.outbound_interface = outbound_interface;
        cfg.intercept_scope = intercept_scope;
        cfg.relay_tcp_port = relay_tcp_port;
        cfg.idle_tcp_timeout_secs = idle_tcp_timeout_secs;
        cfg.idle_udp_timeout_secs = idle_udp_timeout_secs;
        cfg.auto_start = auto_start;
        cfg.bypass_fake_ip = bypass_fake_ip;
        cfg.direct_dns = if direct_dns.trim().is_empty() {
            "223.5.5.5".to_string()
        } else {
            direct_dns.trim().to_string()
        };

        let need_restart = self.needs_restart_for(&cfg);
        save_config(&self.config_path, &cfg)?;

        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        self.push_log("INFO: 网络与引擎设置已保存到 config.toml");

        if need_restart && self.is_active() {
            self.stop();
            self.start()?;
        } else {
            let _ = self.refresh_adapters();
        }
        Ok(())
    }

    pub fn set_theme(&self, theme: ThemeMode) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if cfg.theme == theme {
            return Ok(());
        }
        cfg.theme = theme;
        save_config(&self.config_path, &cfg)?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        Ok(())
    }

    pub fn set_outbound_interface(&self, iface: String) -> Result<(), String> {
        let cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        self.update_settings(
            iface,
            cfg.intercept_scope,
            cfg.relay_tcp_port,
            cfg.idle_tcp_timeout_secs,
            cfg.idle_udp_timeout_secs,
            cfg.auto_start,
            cfg.bypass_fake_ip,
            cfg.direct_dns,
        )
    }

    pub fn set_intercept_scope(&self, scope: InterceptScope) -> Result<(), String> {
        let cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        self.update_settings(
            cfg.outbound_interface,
            scope,
            cfg.relay_tcp_port,
            cfg.idle_tcp_timeout_secs,
            cfg.idle_udp_timeout_secs,
            cfg.auto_start,
            cfg.bypass_fake_ip,
            cfg.direct_dns,
        )
    }

    fn commit_rules(&self, cfg: AppConfig, log_msg: &str) -> Result<(), String> {
        let compiled = CompiledRules::compile(&cfg)?;
        save_config(&self.config_path, &cfg)?;
        if let Ok(mut r) = self.rules.write() {
            *r = compiled;
        }
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        self.proc_map.pass_port_cache.clear();
        self.push_log(format!("INFO: {log_msg}"));
        Ok(())
    }

    pub fn update_rule_action(&self, idx: usize, action: RuleAction) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if let Some(r) = cfg.rules.get_mut(idx) {
            r.action = action;
        } else {
            return Err("规则索引越界".into());
        }
        self.commit_rules(cfg, "已更新规则动作并保存到 config.toml")
    }

    pub fn add_rule(&self, rule: RuleConfig) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        cfg.rules.insert(0, rule);
        self.commit_rules(cfg, "已新增置顶规则并保存到 config.toml")
    }

    /// Smart deduplicating quick-add for Process Discovery.
    pub fn add_quick_rule(
        &self,
        process: String,
        action: RuleAction,
        custom_name: Option<String>,
    ) -> Result<String, String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let proc_norm = process.trim().to_ascii_lowercase().replace('\\', "/");
        let act_desc = match action {
            RuleAction::BypassTun => "绕过 TUN 直连",
            RuleAction::Pass => "保持原路由",
            RuleAction::Block => "阻断连接",
        };

        // Check if an exact rule for this process pattern already exists
        if let Some(existing) = cfg.rules.iter_mut().find(|r| {
            r.process
                .split([',', ';'])
                .any(|p| p.trim().to_ascii_lowercase().replace('\\', "/") == proc_norm)
                && r.protocol.eq_ignore_ascii_case("any")
                && r.ports.eq_ignore_ascii_case("any")
        }) {
            if existing.action == action && existing.enabled {
                return Ok(format!("{} 已在规则「{}」中生效，无需重复添加", process, existing.name));
            }
            let existing_name = existing.name.clone();
            existing.action = action;
            existing.enabled = true;
            self.commit_rules(
                cfg,
                &format!("已更新并启用规则「{existing_name}」为{act_desc}"),
            )?;
            return Ok(format!("已将现有规则「{existing_name}」更新为{act_desc}"));
        }

        let rule = RuleConfig {
            name: custom_name.unwrap_or_else(|| format!("{process} {act_desc}")),
            process: process.clone(),
            protocol: "any".into(),
            cidr: "0.0.0.0/0".into(),
            ports: "any".into(),
            action,
            enabled: true,
        };
        cfg.rules.insert(0, rule);
        self.commit_rules(cfg, &format!("已为 {process} 新增「{act_desc}」规则"))?;
        Ok(format!("已为 {process} 添加「{act_desc}」规则"))
    }

    pub fn insert_rule_at(&self, idx: usize, rule: RuleConfig) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let pos = idx.min(cfg.rules.len());
        let rname = rule.name.clone();
        cfg.rules.insert(pos, rule);
        self.commit_rules(cfg, &format!("已撤销删除，恢复规则「{rname}」"))
    }

    pub fn update_rule(&self, idx: usize, rule: RuleConfig) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let Some(slot) = cfg.rules.get_mut(idx) else {
            return Err("规则索引越界".into());
        };
        let rname = rule.name.clone();
        *slot = rule;
        self.commit_rules(cfg, &format!("已修改规则「{rname}」并保存到 config.toml"))
    }

    pub fn toggle_rule(&self, idx: usize, enabled: bool) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let Some(slot) = cfg.rules.get_mut(idx) else {
            return Err("规则索引越界".into());
        };
        slot.enabled = enabled;
        let rname = slot.name.clone();
        let verb = if enabled { "启用" } else { "禁用" };
        self.commit_rules(cfg, &format!("已{verb}规则「{rname}」并保存到 config.toml"))
    }

    pub fn apply_preset(&self, preset_id: &str) -> Result<usize, String> {
        let preset = builtin_presets()
            .into_iter()
            .find(|p| p.id == preset_id)
            .ok_or_else(|| format!("未找到预设模板: {preset_id}"))?;

        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let mut added = 0usize;
        for r in preset.rules.into_iter().rev() {
            let proc_norm = r.process.trim().to_ascii_lowercase();
            let exists = cfg.rules.iter().any(|cur| {
                cur.process.trim().to_ascii_lowercase() == proc_norm
                    && cur.action == r.action
                    && cur.protocol.eq_ignore_ascii_case(&r.protocol)
                    && cur.ports.eq_ignore_ascii_case(&r.ports)
            });
            if !exists {
                cfg.rules.insert(0, r);
                added += 1;
            }
        }
        if added > 0 {
            self.commit_rules(
                cfg,
                &format!("已应用「{}」预设，新增 {added} 条规则", preset.title),
            )?;
        }
        Ok(added)
    }

    pub fn delete_rule(&self, idx: usize) -> Result<RuleConfig, String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if idx >= cfg.rules.len() {
            return Err("规则索引越界".into());
        }
        let removed = cfg.rules.remove(idx);
        self.commit_rules(
            cfg,
            &format!("已删除规则「{}」并保存到 config.toml", removed.name),
        )?;
        Ok(removed)
    }

    pub fn move_rule(&self, idx: usize, delta: isize) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let target = idx as isize + delta;
        if idx >= cfg.rules.len() || target < 0 || (target as usize) >= cfg.rules.len() {
            return Ok(());
        }
        cfg.rules.swap(idx, target as usize);
        self.commit_rules(cfg, "已调整规则优先级并保存到 config.toml")
    }

    pub fn current_filter_preview(&self) -> String {
        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => return String::new(),
        };
        match self.status() {
            EngineStatus::Running {
                scope: InterceptScope::TunOnly,
                tun_if_indices,
            } => build_kernel_filter(cfg.relay_tcp_port, Some(&tun_if_indices), cfg.bypass_fake_ip),
            EngineStatus::Running {
                scope: InterceptScope::AllInterfaces,
                ..
            } => build_kernel_filter(cfg.relay_tcp_port, None, cfg.bypass_fake_ip),
            EngineStatus::StandbyWaitingForTun => {
                "安全待命中（当前未打开 WinDivert NETWORK 拦截句柄，系统流量 100% 直放）".into()
            }
            EngineStatus::Stopped | EngineStatus::FailsafePaused => {
                "引擎未运行（未打开 WinDivert 句柄）".into()
            }
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    pub fn socket_summary(&self) -> Vec<ProcessSocketSummary> {
        let names = self
            .rules
            .read()
            .map(|r| r.tracked_process_names())
            .unwrap_or_default();
        self.proc_map.query_socket_summary(&names)
    }

    pub fn running_processes(&self) -> Vec<RunningProcessInfo> {
        let compiled = self
            .rules
            .read()
            .map(|r| r.clone())
            .unwrap_or(CompiledRules { rules: Vec::new() });
        self.proc_map.enumerate_running_processes(&compiled)
    }
}

impl Drop for BridgeEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn format_local_hms() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe {
        GetLocalTime(&mut st);
    }
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}
