use crate::{
    config::{
        builtin_presets, load_or_create_config, save_config, AppConfig, CloseBehavior,
        CompiledRules, InterceptScope, Ipv6Policy, NetworkProfile, RuleAction, RuleConfig,
        ThemeMode,
    },
    divert::{build_kernel_filter, start_network_diverter, DiverterHandle, LogSink},
    net_if::{
        check_windivert_files_present, enumerate_ipv4_adapters, extract_tun_if_indices,
        select_physical_adapter, start_interface_change_watcher, AdapterInfo,
        InterfaceWatcherHandle,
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
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::{mpsc, watch, Notify};
use windows_sys::Win32::{
    Foundation::SYSTEMTIME,
    System::{
        Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS,
            SERVICE_STOP, SERVICE_STOPPED,
        },
        SystemInformation::GetLocalTime,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineStatus {
    Stopped,
    GameSleep,
    StandbyWaitingForTun,
    Running {
        scope: InterceptScope,
        tun_if_indices: Vec<u32>,
    },
    FailsafePaused,
    RebindError,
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
    physical_ipv4: Ipv4Addr,
    relay_tcp_port: u16,
    bypass_fake_ip: bool,
    ipv6_policy: Ipv6Policy,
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
        // Give listener/relay tasks a brief moment to close sockets cleanly before aborting
        std::thread::sleep(Duration::from_millis(30));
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
    lifecycle_lock: Mutex<()>,
    config_tx_lock: Mutex<()>,
    state: Mutex<Option<RunningState>>,
    desired_active: AtomicBool,
    failsafe_paused: AtomicBool,
    game_sleep: AtomicBool,
    rebind_failed: AtomicBool,
    rebind_fail_count: AtomicU32,
    next_rebind_attempt: Mutex<Option<Instant>>,
    pub last_error: Arc<Mutex<Option<String>>>,
    watcher_started: AtomicBool,
    net_notify: Arc<Notify>,
    _if_watcher: Mutex<Option<InterfaceWatcherHandle>>,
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

        let net_notify = Arc::new(Notify::new());
        let notify_cb = Arc::clone(&net_notify);
        let if_watcher = start_interface_change_watcher(Arc::new(move || {
            notify_cb.notify_one();
        }));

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
            lifecycle_lock: Mutex::new(()),
            config_tx_lock: Mutex::new(()),
            state: Mutex::new(None),
            desired_active: AtomicBool::new(false),
            failsafe_paused: AtomicBool::new(false),
            game_sleep: AtomicBool::new(false),
            rebind_failed: AtomicBool::new(false),
            rebind_fail_count: AtomicU32::new(0),
            next_rebind_attempt: Mutex::new(None),
            last_error: Arc::new(Mutex::new(init_err.clone())),
            watcher_started: AtomicBool::new(false),
            net_notify,
            _if_watcher: Mutex::new(if_watcher),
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
        let notify = Arc::clone(&self.net_notify);
        self.rt_handle.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3));
            let mut last_wall = SystemTime::now();
            loop {
                let mut wake_reason_net_event = false;
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = notify.notified() => {
                        // Debounce rapid burst of OS interface notifications (e.g. wake/DHCP)
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        wake_reason_net_event = true;
                    }
                }
                let Some(engine) = weak.upgrade() else {
                    break;
                };
                // Detect system Sleep/Hibernate resume via wall-clock jump (> 12s on a 3s timer)
                let now_wall = SystemTime::now();
                let resumed_from_sleep = now_wall
                    .duration_since(last_wall)
                    .map(|d| d >= Duration::from_secs(12))
                    .unwrap_or(false);
                last_wall = now_wall;

                if resumed_from_sleep && engine.desired_active.load(Ordering::Relaxed) {
                    engine.push_log(
                        "INFO: 检测到系统休眠/睡眠唤醒，正在自动刷新网卡并重建 WinDivert 句柄...",
                    );
                }
                let eng_bg = Arc::clone(&engine);
                let _ = tokio::task::spawn_blocking(move || {
                    eng_bg.sync_background_state(resumed_from_sleep, wake_reason_net_event);
                })
                .await;
            }
        });
    }

    fn record_rebind_failure(&self, err: &str) {
        let count = self.rebind_fail_count.fetch_add(1, Ordering::SeqCst) + 1;
        let delay_secs = match count {
            1 => 3,
            2 => 6,
            3 => 15,
            _ => 30,
        };
        self.rebind_failed.store(true, Ordering::SeqCst);
        if let Ok(mut next) = self.next_rebind_attempt.lock() {
            *next = Some(Instant::now() + Duration::from_secs(delay_secs));
        }
        if let Ok(mut e) = self.last_error.lock() {
            *e = Some(format!("自动重绑失败（将于 {delay_secs}s 后重试）: {err}"));
        }
        self.push_log(format!(
            "ERROR: 自动重绑旁路失败 (第 {count} 次，{delay_secs}s 后重试): {err}"
        ));
    }

    fn clear_rebind_failure(&self) {
        self.rebind_failed.store(false, Ordering::SeqCst);
        self.rebind_fail_count.store(0, Ordering::SeqCst);
        if let Ok(mut next) = self.next_rebind_attempt.lock() {
            *next = None;
        }
    }

    fn sync_background_state(&self, force_rebuild: bool, net_event: bool) {
        let _life = match self.lifecycle_lock.try_lock() {
            Ok(g) => g,
            Err(_) => return,
        };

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
            self.clear_rebind_failure();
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
            // In default zero-driver / stopped mode, keep adapter list fresh on OS interface events
            if net_event || force_rebuild {
                let _ = self.refresh_adapters();
            }
            return;
        }

        // Respect backoff timer after failed rebind unless forced by sleep resume or net event
        if !force_rebuild && !net_event {
            if let Ok(next) = self.next_rebind_attempt.lock() {
                if let Some(deadline) = *next {
                    if Instant::now() < deadline {
                        return;
                    }
                }
            }
        }

        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => return,
        };
        if !cfg.bypass_module_enabled {
            self.stop_unlocked();
            return;
        }

        let (phys, all) = match select_physical_adapter(&cfg.outbound_interface) {
            Ok(v) => v,
            Err(e) => {
                if let Ok(list) = enumerate_ipv4_adapters() {
                    if let Ok(mut a) = self.all_adapters.write() {
                        *a = list;
                    }
                }
                if let Ok(mut p) = self.physical_adapter.write() {
                    *p = None;
                }
                if let Some(prev) = self.state.lock().ok().and_then(|mut g| g.take()) {
                    prev.shutdown();
                    self.stats.close_all_active("nic_offline");
                }
                self.record_rebind_failure(&e);
                return;
            }
        };

        if let Ok(mut p) = self.physical_adapter.write() {
            *p = Some(phys.clone());
        }
        if let Ok(mut a) = self.all_adapters.write() {
            *a = all.clone();
        }

        if cfg.intercept_scope == InterceptScope::AllInterfaces {
            let need_rebind = self
                .state
                .lock()
                .ok()
                .map(|g| match g.as_ref() {
                    None => true,
                    Some(st) => {
                        force_rebuild
                            || st.physical_if_index != phys.if_index
                            || st.physical_ipv4 != phys.ipv4
                    }
                })
                .unwrap_or(false);
            if need_rebind {
                self.push_log(format!(
                    "INFO: 检测到物理出口网卡/IP 变化 ({} · {})，正在自动重绑...",
                    phys.friendly_name, phys.ipv4
                ));
                match self.engage_internal(&cfg, &phys, None) {
                    Ok(()) => self.clear_rebind_failure(),
                    Err(e) => self.record_rebind_failure(&e),
                }
            }
            return;
        }

        let new_tuns = extract_tun_if_indices(&all, phys.if_index);

        let need_action = match self.state.lock() {
            Ok(guard) => match guard.as_ref() {
                None if !new_tuns.is_empty() => Some(true),
                Some(_) if new_tuns.is_empty() => Some(false),
                Some(st)
                    if force_rebuild
                        || st.tun_if_indices != new_tuns
                        || st.physical_if_index != phys.if_index
                        || st.physical_ipv4 != phys.ipv4 =>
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
                    "INFO: 检测到 TUN 或物理网卡/IP 变化 (出口 {} · {}, TUN IfIdx={new_tuns:?})，正在自动切换分流过滤器...",
                    phys.friendly_name, phys.ipv4
                ));
                match self.engage_internal(&cfg, &phys, Some(new_tuns)) {
                    Ok(()) => self.clear_rebind_failure(),
                    Err(e) => self.record_rebind_failure(&e),
                }
            }
            Some(false) => {
                self.clear_rebind_failure();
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
        if self.rebind_failed.load(Ordering::Relaxed) {
            return EngineStatus::RebindError;
        }
        if self.game_sleep.load(Ordering::Relaxed) {
            return EngineStatus::GameSleep;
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
        let _life = self.lifecycle_lock.lock().map_err(|_| "生命周期锁异常".to_string())?;
        self.start_unlocked()
    }

    fn start_unlocked(&self) -> Result<(), String> {
        self.failsafe_paused.store(false, Ordering::SeqCst);
        self.game_sleep.store(false, Ordering::SeqCst);
        self.clear_rebind_failure();

        if let Err(e) = check_windivert_files_present() {
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(e.clone());
            }
            self.push_log(format!("ERROR: {e}"));
            return Err(e);
        }

        // Automatically ensure Windows Firewall permits inbound local relay + outbound direct egress
        match crate::win_net::ensure_self_firewall_rule() {
            Ok(true) => self.push_log(
                "INFO: 已自动添加 Windows 防火墙入站与出站放行规则 (WinNetManager Local Relay / Direct Outbound)",
            ),
            Ok(false) => {}
            Err(e) => self.push_log(format!("WARN: 自动检查/添加防火墙放行规则失败: {e}")),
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
            self.stats.close_all_active("rebind");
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

        let last_err_ref = Arc::clone(&self.last_error);
        let on_egress_blocked: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |msg: String| {
            if let Ok(mut e) = last_err_ref.lock() {
                *e = Some(msg);
            }
        });

        let relay_ctx = RelayContext::new(
            phys.clone(),
            direct_dns,
            Arc::clone(&self.stats),
            cfg.idle_tcp_timeout_secs,
            cfg.idle_udp_timeout_secs,
            Arc::clone(&log_sink),
            Arc::clone(&on_egress_blocked),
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

        let failsafe_triggered = Arc::new(AtomicBool::new(false));
        let tun_list_for_state = tun_if_indices.clone().unwrap_or_default();

        let block_bypassed_ipv6 = cfg.ipv6_policy == Ipv6Policy::BlockBypassed;
        let diverter = match start_network_diverter(
            cfg.relay_tcp_port,
            tun_if_indices,
            cfg.bypass_fake_ip,
            block_bypassed_ipv6,
            relay_ctx.clone(),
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

        // Proactively probe physical NIC direct egress in the background right after startup
        // so WFP / proxy strict-route blocks (WSAEACCES 10013) surface immediately on the Dashboard.
        let probe_phys = phys.clone();
        let probe_ctx = relay_ctx;
        self.rt_handle.spawn_blocking(move || {
            if let Some(10013) = crate::net_if::probe_physical_egress_block(&probe_phys, direct_dns)
            {
                let target = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(direct_dns, 53));
                probe_ctx.notify_wfp_egress_block("启动自检 TCP", target);
            }
        });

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
            physical_ipv4: phys.ipv4,
            relay_tcp_port: cfg.relay_tcp_port,
            bypass_fake_ip: cfg.bypass_fake_ip,
            ipv6_policy: cfg.ipv6_policy,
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
        let _life = self.lifecycle_lock.lock().ok();
        self.stop_unlocked();
    }

    fn stop_unlocked(&self) {
        let was_desired = self.desired_active.swap(false, Ordering::SeqCst);
        self.failsafe_paused.store(false, Ordering::SeqCst);
        self.game_sleep.store(false, Ordering::SeqCst);
        self.clear_rebind_failure();
        let prev = self.state.lock().ok().and_then(|mut g| g.take());
        if let Some(st) = prev {
            st.shutdown();
            self.stats.close_all_active("stopped");
            self.push_log("INFO: 旁路引擎已暂停，所有系统网络流量已完全直放");
        } else if was_desired {
            self.push_log("INFO: 已退出安全待命状态");
        }
    }

    /// Enter anti-cheat safe Game Sleep mode:
    /// Closes all WinDivert handles and gently stops the WinDivert kernel service if no other
    /// app holds a handle (NEVER calls DeleteService so Error 1072 reboot-lock cannot happen).
    /// Note: Proxy TUN (Wintun) stays 100% running — proxied apps will NOT leak direct!
    pub fn enter_game_sleep(&self) -> Result<String, String> {
        let _life = self.lifecycle_lock.lock().map_err(|_| "生命周期锁异常".to_string())?;
        self.stop_unlocked();
        self.game_sleep.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(120));
        let msg = stop_windivert_service_safely();
        self.push_log(format!("INFO: 游戏休眠：{msg}"));
        Ok(msg)
    }

    pub fn reload_config(&self) -> Result<(), String> {
        let _tx = self.config_tx_lock.lock().map_err(|_| "配置事务锁异常".to_string())?;
        let _life = self.lifecycle_lock.lock().map_err(|_| "生命周期锁异常".to_string())?;
        let old_cfg = self.config.read().map_err(|_| "配置锁异常".to_string())?.clone();
        let old_rules = self.rules.read().map_err(|_| "规则锁异常".to_string())?.clone();
        let new_cfg = load_or_create_config(&self.config_path)?;
        let compiled = CompiledRules::compile(&new_cfg)?;
        let need_restart = self.needs_restart_for(&new_cfg);
        let was_desired = self.desired_active.load(Ordering::SeqCst);

        if let Ok(mut r) = self.rules.write() {
            *r = compiled;
        }
        if let Ok(mut c) = self.config.write() {
            *c = new_cfg.clone();
        }
        self.proc_map.pass_port_cache.clear();
        self.push_log(format!("INFO: 已重载配置: {}", self.config_path.display()));

        if !new_cfg.bypass_module_enabled {
            self.stop_unlocked();
            std::thread::sleep(Duration::from_millis(80));
            let _ = stop_windivert_service_safely();
        } else if need_restart && was_desired {
            self.stop_unlocked();
            if let Err(err) = self.start_unlocked() {
                if let Ok(mut r) = self.rules.write() {
                    *r = old_rules;
                }
                if let Ok(mut c) = self.config.write() {
                    *c = old_cfg;
                }
                let _ = self.start_unlocked();
                return Err(format!("重载后重启引擎失败，已回滚旧配置: {err}"));
            }
        } else {
            let _ = self.refresh_adapters();
        }
        Ok(())
    }

    fn needs_restart_for(&self, new_cfg: &AppConfig) -> bool {
        let old_cfg = self.config.read().ok().map(|c| c.clone());
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let Some(ref st) = *guard else {
            return self.desired_active.load(Ordering::Relaxed)
                && old_cfg
                    .map(|o| {
                        o.intercept_scope != new_cfg.intercept_scope
                            || o.relay_tcp_port != new_cfg.relay_tcp_port
                            || o.bypass_fake_ip != new_cfg.bypass_fake_ip
                            || o.ipv6_policy != new_cfg.ipv6_policy
                            || o.direct_dns.trim() != new_cfg.direct_dns.trim()
                            || o.outbound_interface != new_cfg.outbound_interface
                    })
                    .unwrap_or(false);
        };
        let new_dns = new_cfg
            .direct_dns
            .trim()
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::new(223, 5, 5, 5));
        st.scope != new_cfg.intercept_scope
            || st.relay_tcp_port != new_cfg.relay_tcp_port
            || st.bypass_fake_ip != new_cfg.bypass_fake_ip
            || st.ipv6_policy != new_cfg.ipv6_policy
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
        ipv6_policy: Ipv6Policy,
        close_behavior: CloseBehavior,
        relay_tcp_port: u16,
        idle_tcp_timeout_secs: u64,
        idle_udp_timeout_secs: u64,
        auto_start: bool,
        bypass_fake_ip: bool,
        direct_dns: String,
    ) -> Result<(), String> {
        let _tx = self.config_tx_lock.lock().map_err(|_| "配置事务锁异常".to_string())?;
        let _life = self.lifecycle_lock.lock().map_err(|_| "生命周期锁异常".to_string())?;
        let old_cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let mut cfg = old_cfg.clone();
        cfg.outbound_interface = outbound_interface;
        cfg.intercept_scope = intercept_scope;
        cfg.ipv6_policy = ipv6_policy;
        cfg.close_behavior = close_behavior;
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

        cfg.validate()?;
        let need_restart = self.needs_restart_for(&cfg);
        let was_desired = self.desired_active.load(Ordering::SeqCst);

        save_config(&self.config_path, &cfg)?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg.clone();
        }
        self.clear_rebind_failure();

        if need_restart && was_desired && cfg.bypass_module_enabled {
            self.stop_unlocked();
            if let Err(err) = self.start_unlocked() {
                // Roll back config on disk + in memory and restore previous running engine
                let _ = save_config(&self.config_path, &old_cfg);
                if let Ok(mut c) = self.config.write() {
                    *c = old_cfg;
                }
                let _ = self.start_unlocked();
                self.push_log(format!("ERROR: 新设置应用失败，已自动回滚旧配置: {err}"));
                return Err(format!("应用新设置失败，已回滚原配置: {err}"));
            }
        } else {
            let _ = self.refresh_adapters();
        }

        self.push_log("INFO: 网络与引擎设置已保存到 config.toml");
        Ok(())
    }

    pub fn set_theme(&self, theme: ThemeMode) -> Result<(), String> {
        let _tx = self.config_tx_lock.lock().map_err(|_| "配置事务锁异常".to_string())?;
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
            cfg.ipv6_policy,
            cfg.close_behavior,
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
            cfg.ipv6_policy,
            cfg.close_behavior,
            cfg.relay_tcp_port,
            cfg.idle_tcp_timeout_secs,
            cfg.idle_udp_timeout_secs,
            cfg.auto_start,
            cfg.bypass_fake_ip,
            cfg.direct_dns,
        )
    }

    pub fn set_ipv6_policy(&self, policy: Ipv6Policy) -> Result<(), String> {
        let cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        self.update_settings(
            cfg.outbound_interface,
            cfg.intercept_scope,
            policy,
            cfg.close_behavior,
            cfg.relay_tcp_port,
            cfg.idle_tcp_timeout_secs,
            cfg.idle_udp_timeout_secs,
            cfg.auto_start,
            cfg.bypass_fake_ip,
            cfg.direct_dns,
        )
    }

    pub fn set_onboarding_done(&self, done: bool) -> Result<(), String> {
        let _tx = self.config_tx_lock.lock().map_err(|_| "配置事务锁异常".to_string())?;
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if cfg.onboarding_done == done {
            return Ok(());
        }
        cfg.onboarding_done = done;
        save_config(&self.config_path, &cfg)?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        Ok(())
    }

    pub fn set_bypass_module_enabled(&self, enabled: bool) -> Result<String, String> {
        let _tx = self.config_tx_lock.lock().map_err(|_| "配置事务锁异常".to_string())?;
        let _life = self.lifecycle_lock.lock().map_err(|_| "生命周期锁异常".to_string())?;
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        cfg.bypass_module_enabled = enabled;
        save_config(&self.config_path, &cfg)?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        if !enabled {
            self.stop_unlocked();
            std::thread::sleep(Duration::from_millis(80));
            let msg = stop_windivert_service_safely();
            self.push_log(format!("INFO: 已关闭进程旁路模块（零驱动模式）：{msg}"));
            Ok("已关闭进程旁路模块并释放驱动，当前恢复零驱动安全模式".into())
        } else {
            self.push_log("INFO: 已启用进程旁路高级模块（可按需启动分流引擎）");
            Ok("已启用进程旁路模块".into())
        }
    }

    pub fn save_network_profile(&self, profile: NetworkProfile) -> Result<String, String> {
        let _tx = self.config_tx_lock.lock().map_err(|_| "配置事务锁异常".to_string())?;
        let mut p = profile;
        p.name = p.name.trim().to_string();
        p.validate()?;
        let name = p.name.clone();
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if let Some(slot) = cfg
            .profiles
            .iter_mut()
            .find(|x| x.name.eq_ignore_ascii_case(&name))
        {
            *slot = p;
        } else {
            cfg.profiles.push(p);
        }
        save_config(&self.config_path, &cfg)?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        self.push_log(format!("INFO: 已保存网络场景预设「{name}」"));
        Ok(format!("已保存网络场景「{name}」"))
    }

    pub fn delete_network_profile(&self, name: &str) -> Result<String, String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        let before = cfg.profiles.len();
        cfg.profiles.retain(|x| !x.name.eq_ignore_ascii_case(name));
        if cfg.profiles.len() == before {
            return Err(format!("未找到场景「{name}」"));
        }
        save_config(&self.config_path, &cfg)?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        self.push_log(format!("INFO: 已删除网络场景预设「{name}」"));
        Ok(format!("已删除场景「{name}」"))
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

        // Evaluate whether an earlier enabled rule currently shadows `proc_norm` with a different action
        let first_effective = CompiledRules::compile(&cfg)
            .ok()
            .and_then(|c| c.match_process_default_rule_lower(&proc_norm, "").map(|(a, n)| (a, n.to_string())));

        // Only mutate an existing rule in-place if it is a single-process catch-all rule
        // (never overwrite a multi-process rule like "qq.exe, tim.exe" or a narrow CIDR rule!).
        if let Some(idx) = cfg.rules.iter().position(|r| {
            let pats: Vec<String> = r
                .process
                .split([',', ';'])
                .map(|p| p.trim().to_ascii_lowercase().replace('\\', "/"))
                .filter(|p| !p.is_empty())
                .collect();
            let is_exact_single = pats.len() == 1 && pats[0] == proc_norm;
            let proto_any = matches!(r.protocol.trim().to_ascii_lowercase().as_str(), "" | "any" | "*");
            let ports_any = matches!(r.ports.trim().to_ascii_lowercase().as_str(), "" | "any" | "*");
            let cidr_any = matches!(
                r.cidr.trim().to_ascii_lowercase().as_str(),
                "" | "any" | "*" | "0.0.0.0/0"
            );
            is_exact_single && proto_any && ports_any && cidr_any
        }) {
            let shadowed = first_effective
                .as_ref()
                .map(|(act, _)| *act != action)
                .unwrap_or(false);
            let existing_name = cfg.rules[idx].name.clone();
            if cfg.rules[idx].action == action && cfg.rules[idx].enabled && !shadowed {
                return Ok(format!(
                    "{} 已在规则「{}」中生效，无需重复添加",
                    process, existing_name
                ));
            }
            let mut item = cfg.rules.remove(idx);
            item.action = action;
            item.enabled = true;
            if shadowed {
                cfg.rules.insert(0, item);
            } else {
                cfg.rules.insert(idx, item);
            }
            self.commit_rules(
                cfg,
                &format!("已更新并启用规则「{existing_name}」为{act_desc}"),
            )?;
            return Ok(format!("已将现有规则「{existing_name}」更新为{act_desc}"));
        }

        // If the exact same desired action is already the first effective rule, skip duplicate
        if let Some((eff_act, eff_name)) = first_effective {
            if eff_act == action {
                return Ok(format!(
                    "{} 已在规则「{}」中生效，无需重复添加",
                    process, eff_name
                ));
            }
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
        let canonical_proc = |s: &str| -> String {
            s.split([',', ';'])
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        };
        for r in preset.rules.into_iter().rev() {
            let proc_norm = canonical_proc(&r.process);
            let exists = cfg.rules.iter().any(|cur| {
                cur.enabled
                    && canonical_proc(&cur.process) == proc_norm
                    && cur.action == r.action
                    && cur.protocol.eq_ignore_ascii_case(&r.protocol)
                    && cur.cidr.eq_ignore_ascii_case(&r.cidr)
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

    pub fn reorder_rule(&self, from_idx: usize, to_idx: usize) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if from_idx >= cfg.rules.len() || to_idx >= cfg.rules.len() || from_idx == to_idx {
            return Ok(());
        }
        let item = cfg.rules.remove(from_idx);
        cfg.rules.insert(to_idx, item);
        self.commit_rules(cfg, "已拖拽调整规则顺序并保存到 config.toml")
    }

    pub fn apply_presets_batch(&self, preset_ids: &[String], clear_existing: bool) -> Result<usize, String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if clear_existing {
            cfg.rules.clear();
        }
        let all_presets = builtin_presets();
        let mut added = 0usize;
        for pid in preset_ids {
            if let Some(preset) = all_presets.iter().find(|p| p.id == pid.as_str()) {
                for r in &preset.rules {
                    let proc_norm = r.process.trim().to_ascii_lowercase();
                    let exists = cfg.rules.iter().any(|cur| {
                        cur.process.trim().to_ascii_lowercase() == proc_norm
                            && cur.action == r.action
                            && cur.protocol.eq_ignore_ascii_case(&r.protocol)
                            && cur.ports.eq_ignore_ascii_case(&r.ports)
                    });
                    if !exists {
                        cfg.rules.push(r.clone());
                        added += 1;
                    }
                }
            }
        }
        self.commit_rules(cfg, &format!("已按引导批量应用 {added} 条场景预设规则"))?;
        Ok(added)
    }

    pub fn import_rules(&self, incoming: Vec<RuleConfig>, replace_all: bool) -> Result<usize, String> {
        let mut cfg = self
            .config
            .read()
            .map_err(|_| "配置锁异常".to_string())?
            .clone();
        if replace_all {
            cfg.rules = incoming;
            let n = cfg.rules.len();
            self.commit_rules(cfg, &format!("已导入并替换全部 {n} 条规则"))?;
            return Ok(n);
        }
        let mut added = 0usize;
        for r in incoming {
            let proc_norm = r.process.trim().to_ascii_lowercase();
            let exists = cfg.rules.iter().any(|cur| {
                cur.process.trim().to_ascii_lowercase() == proc_norm
                    && cur.action == r.action
                    && cur.protocol.eq_ignore_ascii_case(&r.protocol)
                    && cur.cidr.eq_ignore_ascii_case(&r.cidr)
                    && cur.ports.eq_ignore_ascii_case(&r.ports)
            });
            if !exists {
                cfg.rules.push(r);
                added += 1;
            }
        }
        if added > 0 {
            self.commit_rules(cfg, &format!("已合并导入 {added} 条新规则"))?;
        }
        Ok(added)
    }

    pub fn test_rule_match(
        &self,
        process: &str,
        full_path: &str,
        proto_str: &str,
        dst_ip_str: &str,
        dst_port: u16,
    ) -> Result<(RuleAction, Option<String>), String> {
        let proto = match proto_str.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" => 6u8,
            "udp" => 17u8,
            other => return Err(format!("不支持的协议: {other}（仅支持 tcp / udp）")),
        };
        let dst_ip: Ipv4Addr = if dst_ip_str.trim().is_empty() {
            Ipv4Addr::new(114, 114, 114, 114)
        } else {
            dst_ip_str
                .trim()
                .parse()
                .map_err(|_| format!("目标 IP 格式无效: {dst_ip_str}"))?
        };
        let compiled = self
            .rules
            .read()
            .map_err(|_| "规则锁异常".to_string())?;
        let (act, name) = compiled.match_packet(process, full_path, proto, dst_ip, dst_port);
        Ok((act, name.map(|s| s.to_string())))
    }

    pub fn build_diagnostic_report(&self) -> String {
        let _ = self.refresh_adapters();
        let cfg = self.config.read().map(|c| c.clone()).unwrap_or_default();
        let adapters = self.all_adapters.read().map(|a| a.clone()).unwrap_or_default();
        let phys = self
            .physical_adapter
            .read()
            .ok()
            .and_then(|p| p.clone());
        let panorama = crate::win_net::scan_network_panorama(
            &self.config_path,
            &adapters,
            phys.as_ref(),
            cfg.ipv6_policy,
            cfg.bypass_fake_ip,
            cfg.bypass_module_enabled,
        );
        let logs: Vec<String> = self
            .logs
            .lock()
            .map(|q| q.iter().rev().take(60).cloned().collect())
            .unwrap_or_default();
        let mut s = String::new();
        s.push_str(&format!("# WinNet Manager 诊断报告 v{}\n", env!("CARGO_PKG_VERSION")));
        s.push_str(&format!(
            "旁路模块: {} | 状态: {:?}\n",
            if cfg.bypass_module_enabled { "已启用" } else { "关闭(零驱动)" },
            self.status()
        ));
        s.push_str(&format!(
            "模式: {:?} | IPv6策略: {:?} | Fake-IP: {} (DNS: {})\n",
            cfg.intercept_scope, cfg.ipv6_policy, cfg.bypass_fake_ip, cfg.direct_dns
        ));
        s.push_str(&format!(
            "WinDivert 服务: {} | 开机自启: {} | SMHNR禁用: {}\n",
            panorama.windivert_service_state, panorama.autostart_enabled, panorama.smhnr_disabled
        ));
        s.push_str(&format!("规则数量: {}\n", cfg.rules.len()));
        s.push_str(&format!("生效过滤器:\n{}\n\n", self.current_filter_preview()));
        s.push_str("## 活动网卡\n");
        for a in &adapters {
            s.push_str(&format!(
                "- [IfIdx={}] {} | IPv4={} | GW={:?} | Metric={} | TUN={} | Virt={} | Def={} | IPv6={} | DNS={:?}\n",
                a.if_index, a.friendly_name, a.ipv4, a.gateway, a.metric, a.is_tun, a.is_virtual_or_tun, a.is_default_route, a.has_ipv6, a.dns_servers
            ));
        }
        s.push_str("\n## 代理层状态\n");
        s.push_str(&format!(
            "- WinINet: enabled={} server={} alive={:?}\n",
            panorama.proxy_layers.wininet_enabled,
            panorama.proxy_layers.wininet_server,
            panorama.proxy_layers.wininet_port_alive
        ));
        s.push_str(&format!("- WinHTTP: {}\n", panorama.proxy_layers.winhttp_proxy));
        s.push_str(&format!("- Env Proxies: {}\n", panorama.proxy_layers.env_proxies.len()));
        s.push_str("\n## 体检发现\n");
        for d in &panorama.diagnostics {
            s.push_str(&format!("- [{}] {}: {}\n", d.severity, d.title, d.detail));
        }
        s.push_str("\n## 最近日志（最新在前）\n");
        for l in logs {
            s.push_str(&l);
            s.push('\n');
        }
        s
    }

    pub fn current_filter_preview(&self) -> String {
        let cfg = match self.config.read() {
            Ok(c) => c.clone(),
            Err(_) => return String::new(),
        };
        let block_v6 = cfg.ipv6_policy == Ipv6Policy::BlockBypassed;
        match self.status() {
            EngineStatus::Running {
                scope: InterceptScope::TunOnly,
                tun_if_indices,
            } => build_kernel_filter(
                cfg.relay_tcp_port,
                Some(&tun_if_indices),
                cfg.bypass_fake_ip,
                block_v6,
            ),
            EngineStatus::Running {
                scope: InterceptScope::AllInterfaces,
                ..
            } => build_kernel_filter(cfg.relay_tcp_port, None, cfg.bypass_fake_ip, block_v6),
            EngineStatus::StandbyWaitingForTun => {
                "安全待命中（当前未打开 WinDivert NETWORK 拦截句柄，系统流量 100% 直放）".into()
            }
            EngineStatus::GameSleep => {
                "游戏休眠中（WinDivert 句柄已释放，代理 TUN 保持正常运行）".into()
            }
            EngineStatus::Stopped | EngineStatus::FailsafePaused | EngineStatus::RebindError => {
                "引擎未运行（未打开 WinDivert 句柄）".into()
            }
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    pub fn socket_summary(&self) -> Vec<ProcessSocketSummary> {
        let compiled = self
            .rules
            .read()
            .map(|r| r.clone())
            .unwrap_or(CompiledRules { rules: Vec::new() });
        self.proc_map.query_socket_summary(&compiled)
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

/// Gently stop the WinDivert kernel driver service if running and not held by another app.
/// Never calls `DeleteService`, avoiding Windows Error 1072 ("marked for deletion").
pub fn stop_windivert_service_safely() -> String {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "已释放本软件 WinDivert 句柄（代理 TUN 保持正常运行）".into();
        }
        let name: Vec<u16> = "WinDivert\0".encode_utf16().collect();
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_STOP);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return "WinDivert 驱动未驻留，可安全启动游戏（代理 TUN 保持正常运行）".into();
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let q_ok = QueryServiceStatus(svc, &mut status) != 0;
        let msg = if q_ok && status.dwCurrentState == SERVICE_STOPPED {
            "WinDivert 驱动已自动卸载，可安全启动游戏（代理 TUN 保持正常运行）".to_string()
        } else {
            let stop_ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut status) != 0;
            if stop_ok {
                "已停止并释放 WinDivert 内核驱动，可安全启动游戏（代理 TUN 保持正常运行）".to_string()
            } else {
                "已释放本软件句柄；检测到系统其他程序仍在占用 WinDivert，未强行删服务以避免锁死".to_string()
            }
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        msg
    }
}

fn format_local_hms() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe {
        GetLocalTime(&mut st);
    }
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_rule_does_not_overwrite_multi_process_or_narrow_cidr_rule() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tmp_cfg = std::env::temp_dir().join(format!(
            "winnet_test_quick_rule_{}.toml",
            std::process::id()
        ));
        let mut cfg = AppConfig::default();
        cfg.rules = vec![
            RuleConfig {
                name: "QQ与TIM直连".into(),
                process: "qq.exe, tim.exe".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            },
            RuleConfig {
                name: "单IP阻断".into(),
                process: "foo.exe".into(),
                protocol: "any".into(),
                cidr: "1.2.3.4/32".into(),
                ports: "any".into(),
                action: RuleAction::Block,
                enabled: true,
            },
        ];
        save_config(&tmp_cfg, &cfg).unwrap();

        let engine = BridgeEngine::new(tmp_cfg.clone(), cfg, rt.handle().clone()).unwrap();

        // Blocking qq.exe must NOT mutate the shared "qq.exe, tim.exe" rule
        engine
            .add_quick_rule("qq.exe".into(), RuleAction::Block, None)
            .unwrap();
        // Bypassing foo.exe must NOT overwrite the narrow 1.2.3.4/32 rule
        engine
            .add_quick_rule("foo.exe".into(), RuleAction::BypassTun, None)
            .unwrap();

        let saved = engine.config.read().unwrap().clone();
        assert_eq!(saved.rules.len(), 4);
        assert_eq!(saved.rules[0].process, "foo.exe");
        assert_eq!(saved.rules[0].cidr, "0.0.0.0/0");
        assert_eq!(saved.rules[0].action, RuleAction::BypassTun);
        assert_eq!(saved.rules[1].process, "qq.exe");
        assert_eq!(saved.rules[1].action, RuleAction::Block);
        // Original multi-process and narrow CIDR rules remain intact
        assert_eq!(saved.rules[2].process, "qq.exe, tim.exe");
        assert_eq!(saved.rules[2].action, RuleAction::BypassTun);
        assert_eq!(saved.rules[3].cidr, "1.2.3.4/32");
        assert_eq!(saved.rules[3].action, RuleAction::Block);

        // Verify saved config file preserves header comment
        let text = std::fs::read_to_string(&tmp_cfg).unwrap();
        assert!(text.starts_with("# WinNet Manager"));

        // Verify drag-and-drop reorder & rule tester
        engine.reorder_rule(3, 0).unwrap();
        let (act, rname) = engine
            .test_rule_match("foo.exe", "", "tcp", "1.2.3.4", 443)
            .unwrap();
        assert_eq!(act, RuleAction::Block);
        assert_eq!(rname.as_deref(), Some("单IP阻断"));

        let _ = std::fs::remove_file(&tmp_cfg);
    }
}
