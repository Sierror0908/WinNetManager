use crate::{
    config::{CloseBehavior, InterceptScope, ThemeMode},
    engine::{BridgeEngine, EngineStatus},
    ui_server::{start_ui_server, UiWindowCmd},
    Cli, SingleInstanceGuard,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::windows::WindowExtWindows,
    window::{Icon as WindowIcon, WindowBuilder},
};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    Icon as TrayIconImg, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, HWND, WAIT_OBJECT_0},
    Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
    },
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::{
        Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD},
        Threading::{GetCurrentProcess, OpenProcessToken, WaitForSingleObject},
    },
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
};
use wry::{WebContext, WebViewBuilder};

#[derive(Debug, Clone)]
enum UserEvent {
    ShowWindow,
    ToggleWindow,
    HideWindow,
    FlushDns,
    CleanProxy,
    ToggleEngine,
    GameSleep,
    RelaunchAdmin,
    ApplyTheme(bool),
    SyncTray,
    Quit,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum TrayColorState {
    IdleManager,
    Running,
    Standby,
    GameSleep,
    Error,
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn detect_windows_system_dark() -> bool {
    let subkey: Vec<u16> =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
            .encode_utf16()
            .collect();
    let val_name: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut _,
            &mut size,
        )
    };
    if status == 0 {
        data == 0
    } else {
        true
    }
}

fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

pub fn relaunch_as_admin(config_path: &Path, cli: &Cli) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();

    let resolved_cfg = std::fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    let cfg_str = resolved_cfg
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    let mut args = vec![
        "--relaunch-wait".to_string(),
        "--config".to_string(),
        quote_win_arg(&cfg_str),
    ];
    if let Some(ref iface) = cli.iface {
        args.push("--iface".into());
        args.push(quote_win_arg(iface));
    }
    if cli.minimized {
        args.push("--minimized".into());
    }
    let params_str = args.join(" ");
    let params_w: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let dir_w: Option<Vec<u16>> = exe.parent().map(|p| {
        p.as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    });

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        return Err(format!("UAC 提权启动失败 (code={})", res as isize));
    }
    Ok(())
}

pub fn open_path_in_shell(path: &Path) {
    let path_w: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "open\0".encode_utf16().collect();
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn apply_windows_chrome_theme(hwnd: isize, is_dark: bool) {
    let hwnd_ptr = hwnd as HWND;
    let dark_mode: i32 = if is_dark { 1 } else { 0 };
    // COLORREF is 0x00BBGGRR
    // Dark:  caption #0C0E12 -> 0x00120E0C, border #232833 -> 0x00332823
    // Light: caption #F3F5F8 -> 0x00F8F5F3, border #D5DBE5 -> 0x00E5DBD5
    let caption_color: u32 = if is_dark { 0x0012_0E0C } else { 0x00F8_F5F3 };
    let border_color: u32 = if is_dark { 0x0033_2823 } else { 0x00E5_DBD5 };
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd_ptr,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark_mode as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd_ptr,
            DWMWA_CAPTION_COLOR as u32,
            &caption_color as *const _ as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd_ptr,
            DWMWA_BORDER_COLOR as u32,
            &border_color as *const _ as *const _,
            std::mem::size_of::<u32>() as u32,
        );
    }
}

fn make_icon_rgba(state: TrayColorState) -> Vec<u8> {
    let (r, g, b) = match state {
        TrayColorState::IdleManager => (0x25, 0x63, 0xEB),
        TrayColorState::Running => (0x10, 0xB9, 0x81),
        TrayColorState::Standby => (0x3B, 0x82, 0xF6),
        TrayColorState::GameSleep => (0x7C, 0x3A, 0xED),
        TrayColorState::Error => (0xDC, 0x26, 0x26),
    };
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            // Rounded-square app badge (modern Win11 style)
            let nx = (x as f32 - 15.5).abs();
            let ny = (y as f32 - 15.5).abs();
            let rx = (nx - 8.5).max(0.0);
            let ry = (ny - 8.5).max(0.0);
            let dist = (rx * rx + ry * ry).sqrt();
            let idx = (y * size + x) * 4;
            if dist <= 6.5 {
                let alpha = if dist > 5.5 {
                    ((6.5 - dist) * 255.0).clamp(0.0, 255.0) as u8
                } else {
                    0xFF
                };
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = alpha;

                // Clean geometric "W" glyph inside badge
                let xf = x as f32;
                let yf = y as f32;
                let in_y = (9.5..=22.5).contains(&yf);
                let d1 = ((xf - (8.0 + (yf - 9.5) * 0.24)).abs() <= 1.35) && in_y;
                let d2 = ((xf - (15.5 - (yf - 13.0) * 0.36)).abs() <= 1.35) && (13.0..=22.5).contains(&yf);
                let d3 = ((xf - (15.5 + (yf - 13.0) * 0.36)).abs() <= 1.35) && (13.0..=22.5).contains(&yf);
                let d4 = ((xf - (23.0 - (yf - 9.5) * 0.24)).abs() <= 1.35) && in_y;
                if d1 || d2 || d3 || d4 {
                    rgba[idx] = 0xFF;
                    rgba[idx + 1] = 0xFF;
                    rgba[idx + 2] = 0xFF;
                }
            }
        }
    }
    rgba
}

fn build_tray_icon(state: TrayColorState) -> TrayIconImg {
    TrayIconImg::from_rgba(make_icon_rgba(state), 32, 32).expect("tray icon rgba")
}

fn compute_tray_state(status: &EngineStatus) -> TrayColorState {
    match status {
        EngineStatus::Running { .. } => TrayColorState::Running,
        EngineStatus::StandbyWaitingForTun => TrayColorState::Standby,
        EngineStatus::GameSleep => TrayColorState::GameSleep,
        EngineStatus::Stopped => TrayColorState::IdleManager,
        EngineStatus::FailsafePaused | EngineStatus::RebindError => TrayColorState::Error,
    }
}

fn tray_tooltip(status: &EngineStatus) -> &'static str {
    match status {
        EngineStatus::Running {
            scope: InterceptScope::TunOnly,
            ..
        } => "WinNet Manager · 进程旁路运行中 (仅 TUN)",
        EngineStatus::Running {
            scope: InterceptScope::AllInterfaces,
            ..
        } => "WinNet Manager · 进程旁路运行中 (全网卡)",
        EngineStatus::StandbyWaitingForTun => "WinNet Manager · 旁路待命 (等待 TUN)",
        EngineStatus::GameSleep => "WinNet Manager · 驱动已释放 (游戏安全)",
        EngineStatus::Stopped => "WinNet Manager · 网络管理模式 (零驱动)",
        EngineStatus::FailsafePaused => "WinNet Manager · 旁路保护性暂停",
        EngineStatus::RebindError => "WinNet Manager · 网卡重绑异常",
    }
}

pub fn run_gui(
    engine: Arc<BridgeEngine>,
    rt: tokio::runtime::Handle,
    cli: Cli,
    instance_slot: Arc<Mutex<Option<SingleInstanceGuard>>>,
) -> Result<(), String> {
    let start_minimized = cli.minimized;
    let elevated = is_elevated();
    let (bypass_enabled, auto_start, initial_theme) = engine
        .config
        .read()
        .map(|c| (c.bypass_module_enabled, c.auto_start, c.theme))
        .unwrap_or((false, false, ThemeMode::System));

    if elevated {
        if bypass_enabled && auto_start {
            if let Err(e) = engine.start() {
                engine.push_log(format!("WARN: 进程旁路模块自动启动失败: {e}"));
            }
        } else {
            engine.push_log(
                "INFO: WinNet Manager 已就绪（默认零驱动安全模式，未加载 WinDivert 内核驱动）",
            );
        }
    } else {
        engine.push_log("WARN: 当前为普通用户权限，部分系统网络修改功能需要管理员权限");
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    // Background thread listening for second-instance wake events to focus this window
    let wake_stop = Arc::new(AtomicBool::new(false));
    let mut wake_thread: Option<std::thread::JoinHandle<()>> = None;
    if let Ok(guard) = instance_slot.lock() {
        if let Some(ref inst) = *guard {
            let ev_raw = inst.wake_event_raw();
            if ev_raw != 0 {
                let proxy_wake = proxy.clone();
                let stop_wake = Arc::clone(&wake_stop);
                wake_thread = std::thread::Builder::new()
                    .name("instance-wake".into())
                    .spawn(move || {
                        let ev = ev_raw as HANDLE;
                        while !stop_wake.load(Ordering::Relaxed) {
                            let res = unsafe { WaitForSingleObject(ev, 400) };
                            if stop_wake.load(Ordering::Relaxed) {
                                break;
                            }
                            if res == WAIT_OBJECT_0 {
                                if proxy_wake.send_event(UserEvent::ShowWindow).is_err() {
                                    break;
                                }
                            }
                        }
                    })
                    .ok();
            }
        }
    }

    let initial_dark = match initial_theme {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => detect_windows_system_dark(),
    };

    let proxy_ui = proxy.clone();
    let (ui_url, ui_token) = start_ui_server(
        Arc::clone(&engine),
        &rt,
        elevated,
        initial_dark,
        Arc::new(move |cmd| {
            let ev = match cmd {
                UiWindowCmd::HideWindow => UserEvent::HideWindow,
                UiWindowCmd::Quit => UserEvent::Quit,
                UiWindowCmd::RelaunchAdmin => UserEvent::RelaunchAdmin,
                UiWindowCmd::ApplyTheme(is_dark) => UserEvent::ApplyTheme(is_dark),
            };
            let _ = proxy_ui.send_event(ev);
        }),
    )?;

    let init_bg = if initial_dark {
        (12, 14, 18, 255)
    } else {
        (243, 245, 248, 255)
    };

    let win_icon = WindowIcon::from_rgba(make_icon_rgba(TrayColorState::IdleManager), 32, 32).ok();
    let window = WindowBuilder::new()
        .with_title("WinNet Manager")
        .with_inner_size(LogicalSize::new(1180.0, 750.0))
        .with_min_inner_size(LogicalSize::new(940.0, 600.0))
        .with_visible(!start_minimized)
        .with_window_icon(win_icon)
        .build(&event_loop)
        .map_err(|e| format!("创建原生窗口失败: {e}"))?;

    apply_windows_chrome_theme(window.hwnd(), initial_dark);

    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WinNetManager")
        .join("WebView2");
    let _ = std::fs::create_dir_all(&data_dir);
    let mut web_ctx = WebContext::new(Some(data_dir));

    // Inject API token directly into the embedded WebView2 JS environment rather than
    // exposing it in unauthenticated `GET /` HTML (prevents localhost LPE when elevated).
    let init_token_script = format!("window.__WNM_TOKEN__ = \"{ui_token}\";");
    let webview = WebViewBuilder::new_with_web_context(&mut web_ctx)
        .with_initialization_script(&init_token_script)
        .with_url(&ui_url)
        .with_background_color(init_bg)
        .with_devtools(cfg!(debug_assertions))
        .build(&window)
        .map_err(|e| format!("初始化 WebView2 失败 (请确认系统已安装 Edge WebView2 Runtime): {e}"))?;

    // System Tray setup centered on Windows network management + optional bypass controls
    let init_status = engine.status();
    let tray_menu = Menu::new();
    let item_status = MenuItem::new(tray_tooltip(&init_status), false, None);
    let item_show = MenuItem::new("打开 WinNet Manager", true, None);
    let item_flush_dns = MenuItem::new("刷新系统 DNS 缓存", true, None);
    let item_clean_proxy = MenuItem::new("清理系统代理 (WinINet)", true, None);
    let item_toggle = MenuItem::new(
        if init_status.is_active() {
            "停止进程旁路模块"
        } else {
            "启动进程旁路模块"
        },
        true,
        None,
    );
    let item_game_sleep = MenuItem::new("释放 WinDivert 驱动（游戏安全）", true, None);
    let item_quit = MenuItem::new("彻底退出", true, None);
    let _ = tray_menu.append(&item_status);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&item_show);
    let _ = tray_menu.append(&item_flush_dns);
    let _ = tray_menu.append(&item_clean_proxy);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&item_toggle);
    let _ = tray_menu.append(&item_game_sleep);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&item_quit);

    let id_show = item_show.id().clone();
    let id_flush_dns = item_flush_dns.id().clone();
    let id_clean_proxy = item_clean_proxy.id().clone();
    let id_toggle = item_toggle.id().clone();
    let id_game_sleep = item_game_sleep.id().clone();
    let id_quit = item_quit.id().clone();

    let mut last_tray_state = compute_tray_state(&init_status);
    let mut last_tooltip = tray_tooltip(&init_status);
    let mut last_active = init_status.is_active();
    let mut is_window_visible = !start_minimized;
    let tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip(last_tooltip)
        .with_icon(build_tray_icon(last_tray_state))
        .build()
        .map_err(|e| format!("创建系统托盘失败: {e}"))?;

    let proxy_menu = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |ev: MenuEvent| {
        let msg = if ev.id == id_show {
            Some(UserEvent::ShowWindow)
        } else if ev.id == id_flush_dns {
            Some(UserEvent::FlushDns)
        } else if ev.id == id_clean_proxy {
            Some(UserEvent::CleanProxy)
        } else if ev.id == id_toggle {
            Some(UserEvent::ToggleEngine)
        } else if ev.id == id_game_sleep {
            Some(UserEvent::GameSleep)
        } else if ev.id == id_quit {
            Some(UserEvent::Quit)
        } else {
            None
        };
        if let Some(m) = msg {
            let _ = proxy_menu.send_event(m);
        }
    })));

    // Only react to Left MouseButtonState::Up (prevents Down+Up double firing ToggleWindow!)
    let proxy_tray = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| match ev {
        TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } => {
            let _ = proxy_tray.send_event(UserEvent::ToggleWindow);
        }
        TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } => {
            let _ = proxy_tray.send_event(UserEvent::ShowWindow);
        }
        _ => {}
    }));

    let proxy_sync = proxy.clone();
    let proxy_bg = proxy.clone();
    rt.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(1200));
        loop {
            tick.tick().await;
            if proxy_sync.send_event(UserEvent::SyncTray).is_err() {
                break;
            }
        }
    });

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        let shutdown_and_release = |wake_stop: &Arc<AtomicBool>,
                                    wake_thread: &mut Option<std::thread::JoinHandle<()>>,
                                    engine: &Arc<BridgeEngine>,
                                    instance_slot: &Arc<Mutex<Option<SingleInstanceGuard>>>| {
            wake_stop.store(true, Ordering::SeqCst);
            if let Ok(guard) = instance_slot.lock() {
                if let Some(ref inst) = *guard {
                    let raw = inst.wake_event_raw();
                    if raw != 0 {
                        unsafe {
                            let _ = windows_sys::Win32::System::Threading::SetEvent(raw as HANDLE);
                        }
                    }
                }
            }
            if let Some(jh) = wake_thread.take() {
                let _ = jh.join();
            }
            engine.stop();
            if let Ok(mut slot) = instance_slot.lock() {
                let _ = slot.take();
            }
        };

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let close_behavior = engine
                    .config
                    .read()
                    .map(|c| c.close_behavior)
                    .unwrap_or(CloseBehavior::MinimizeToTray);
                if close_behavior == CloseBehavior::Quit {
                    shutdown_and_release(&wake_stop, &mut wake_thread, &engine, &instance_slot);
                    *control_flow = ControlFlow::Exit;
                } else {
                    window.set_visible(false);
                    is_window_visible = false;
                }
            }
            Event::UserEvent(user_ev) => match user_ev {
                UserEvent::ShowWindow => {
                    window.set_visible(true);
                    window.set_minimized(false);
                    window.set_always_on_top(true);
                    window.set_focus();
                    window.set_always_on_top(false);
                    is_window_visible = true;
                }
                UserEvent::ToggleWindow => {
                    if is_window_visible && !window.is_minimized() && window.is_focused() {
                        window.set_visible(false);
                        is_window_visible = false;
                    } else {
                        window.set_visible(true);
                        window.set_minimized(false);
                        window.set_always_on_top(true);
                        window.set_focus();
                        window.set_always_on_top(false);
                        is_window_visible = true;
                    }
                }
                UserEvent::HideWindow => {
                    window.set_visible(false);
                    is_window_visible = false;
                }
                UserEvent::ApplyTheme(is_dark) => {
                    apply_windows_chrome_theme(window.hwnd(), is_dark);
                    let _ = webview.set_background_color(if is_dark {
                        (12, 14, 18, 255)
                    } else {
                        (243, 245, 248, 255)
                    });
                }
                UserEvent::FlushDns => {
                    let eng = Arc::clone(&engine);
                    rt.spawn_blocking(move || match crate::win_net::flush_dns_cache() {
                        Ok(m) => eng.push_log(format!("INFO: {m}")),
                        Err(e) => eng.push_log(format!("WARN: {e}")),
                    });
                }
                UserEvent::CleanProxy => {
                    let eng = Arc::clone(&engine);
                    let cfg_p = engine.config_path.clone();
                    rt.spawn_blocking(move || match crate::win_net::clean_wininet_proxy(&cfg_p) {
                        Ok(m) => eng.push_log(format!("INFO: {m}")),
                        Err(e) => eng.push_log(format!("WARN: {e}")),
                    });
                }
                UserEvent::ToggleEngine => {
                    let eng = Arc::clone(&engine);
                    let px = proxy_bg.clone();
                    rt.spawn_blocking(move || {
                        if eng.is_active() {
                            eng.stop();
                        } else if !elevated {
                            eng.push_log("WARN: 进程旁路模块需要管理员权限，请在界面点击「管理员重启」后再启动");
                            let _ = px.send_event(UserEvent::ShowWindow);
                        } else {
                            let prev_enabled = eng
                                .config
                                .read()
                                .map(|c| c.bypass_module_enabled)
                                .unwrap_or(false);
                            if !prev_enabled {
                                let _ = eng.set_bypass_module_enabled(true);
                            }
                            if let Err(e) = eng.start() {
                                eng.push_log(format!("ERROR: 启动进程旁路失败: {e}"));
                                if !prev_enabled {
                                    let _ = eng.set_bypass_module_enabled(false);
                                }
                                let _ = px.send_event(UserEvent::ShowWindow);
                            }
                        }
                        let _ = px.send_event(UserEvent::SyncTray);
                    });
                }
                UserEvent::GameSleep => {
                    let eng = Arc::clone(&engine);
                    let px = proxy_bg.clone();
                    rt.spawn_blocking(move || {
                        let _ = eng.enter_game_sleep();
                        let _ = px.send_event(UserEvent::SyncTray);
                    });
                }
                UserEvent::RelaunchAdmin => {
                    // Launch elevated instance FIRST (with --relaunch-wait) so cancelling UAC
                    // never stops the running engine or destroys SingleInstanceGuard.
                    if let Err(e) = relaunch_as_admin(&engine.config_path, &cli) {
                        engine.push_log(format!("WARN: {e}"));
                    } else {
                        shutdown_and_release(&wake_stop, &mut wake_thread, &engine, &instance_slot);
                        *control_flow = ControlFlow::Exit;
                    }
                }
                UserEvent::SyncTray => {
                    let st = engine.status();
                    let next = compute_tray_state(&st);
                    let tip = tray_tooltip(&st);
                    let active = st.is_active();
                    if next != last_tray_state {
                        last_tray_state = next;
                        let _ = tray_icon.set_icon(Some(build_tray_icon(next)));
                    }
                    if tip != last_tooltip {
                        last_tooltip = tip;
                        let _ = tray_icon.set_tooltip(Some(tip));
                        item_status.set_text(tip);
                    }
                    if active != last_active {
                        last_active = active;
                        item_toggle.set_text(if active {
                            "停止进程旁路模块"
                        } else {
                            "启动进程旁路模块"
                        });
                    }
                }
                UserEvent::Quit => {
                    shutdown_and_release(&wake_stop, &mut wake_thread, &engine, &instance_slot);
                    *control_flow = ControlFlow::Exit;
                }
            },
            _ => {}
        }
    });
}
