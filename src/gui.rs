use crate::{
    config::{InterceptScope, ThemeMode},
    engine::{BridgeEngine, EngineStatus},
    ui_server::{start_ui_server, UiWindowCmd},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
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
    Icon as TrayIconImg, MouseButton, TrayIconBuilder, TrayIconEvent,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, HWND},
    Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
    },
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
};
use wry::{WebContext, WebViewBuilder};

#[derive(Debug, Clone)]
enum UserEvent {
    ShowWindow,
    HideWindow,
    ToggleEngine,
    ReloadConfig,
    RelaunchAdmin,
    ApplyTheme(bool),
    SyncTray,
    Quit,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum TrayColorState {
    Running,
    Standby,
    Paused,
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

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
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
            std::ptr::null(),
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
    // Dark:  caption #090B10 -> 0x00100B09, border #222836 -> 0x00362822
    // Light: caption #F4F6FA -> 0x00FAF6F4, border #CBD5E1 -> 0x00E1D5CB
    let caption_color: u32 = if is_dark { 0x0010_0B09 } else { 0x00FA_F6F4 };
    let border_color: u32 = if is_dark { 0x0036_2822 } else { 0x00E1_D5CB };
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
        TrayColorState::Running => (0x10, 0xB9, 0x81),
        TrayColorState::Standby => (0x3B, 0x82, 0xF6),
        TrayColorState::Paused => (0xD9, 0x77, 0x06),
        TrayColorState::Error => (0xEF, 0x44, 0x44),
    };
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;
            if dist <= 14.5 {
                let alpha = if dist > 13.5 {
                    ((14.5 - dist) * 255.0).clamp(0.0, 255.0) as u8
                } else {
                    0xFF
                };
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = alpha;

                let in_top = (8..=23).contains(&x) && (9..=12).contains(&y);
                let in_stem = (14..=17).contains(&x) && (12..=23).contains(&y);
                if in_top || in_stem {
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
        EngineStatus::Stopped => TrayColorState::Paused,
        EngineStatus::FailsafePaused => TrayColorState::Error,
    }
}

fn tray_tooltip(status: &EngineStatus) -> &'static str {
    match status {
        EngineStatus::Running {
            scope: InterceptScope::TunOnly,
            ..
        } => "TunBridge - 运行中 (仅 TUN 安全模式)",
        EngineStatus::Running {
            scope: InterceptScope::AllInterfaces,
            ..
        } => "TunBridge - 运行中 (全网卡模式)",
        EngineStatus::StandbyWaitingForTun => "TunBridge - 安全待命 (等待代理 TUN 上线)",
        EngineStatus::Stopped => "TunBridge - 已暂停",
        EngineStatus::FailsafePaused => "TunBridge - 保护性暂停 (点击查看日志)",
    }
}

pub fn run_gui(
    engine: Arc<BridgeEngine>,
    rt: tokio::runtime::Handle,
    start_minimized: bool,
) -> Result<(), String> {
    let elevated = is_elevated();
    let (auto_start, initial_theme) = engine
        .config
        .read()
        .map(|c| (c.auto_start, c.theme))
        .unwrap_or((true, ThemeMode::System));

    if elevated {
        if auto_start {
            if let Err(e) = engine.start() {
                engine.push_log(format!("WARN: 自动启动失败: {e}"));
            }
        } else {
            engine.push_log("INFO: 已关闭启动自动运行，点击「启动旁路」即可开始");
        }
    } else {
        engine.push_log("WARN: 当前为普通用户权限，请点击「提权并启动」以加载 WinDivert 驱动");
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let proxy_ui = proxy.clone();
    let ui_url = start_ui_server(
        Arc::clone(&engine),
        &rt,
        elevated,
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

    let initial_dark = !matches!(initial_theme, ThemeMode::Light);
    let init_bg = if initial_dark {
        (9, 11, 16, 255)
    } else {
        (244, 246, 250, 255)
    };

    let win_icon = WindowIcon::from_rgba(make_icon_rgba(TrayColorState::Running), 32, 32).ok();
    let window = WindowBuilder::new()
        .with_title("TunBridge - Windows 通用进程 TUN 旁路")
        .with_inner_size(LogicalSize::new(1160.0, 740.0))
        .with_min_inner_size(LogicalSize::new(920.0, 580.0))
        .with_visible(!start_minimized)
        .with_window_icon(win_icon)
        .build(&event_loop)
        .map_err(|e| format!("创建原生窗口失败: {e}"))?;

    apply_windows_chrome_theme(window.hwnd(), initial_dark);

    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("TunBridge")
        .join("WebView2");
    let _ = std::fs::create_dir_all(&data_dir);
    let mut web_ctx = WebContext::new(Some(data_dir));

    let webview = WebViewBuilder::new_with_web_context(&mut web_ctx)
        .with_url(&ui_url)
        .with_background_color(init_bg)
        .with_devtools(cfg!(debug_assertions))
        .build(&window)
        .map_err(|e| format!("初始化 WebView2 失败 (请确认系统已安装 Edge WebView2 Runtime): {e}"))?;

    // System Tray setup with dynamic toggle label
    let init_status = engine.status();
    let tray_menu = Menu::new();
    let item_show = MenuItem::new("打开主界面", true, None);
    let item_toggle = MenuItem::new(
        if init_status.is_active() {
            "暂停旁路"
        } else {
            "启动旁路"
        },
        true,
        None,
    );
    let item_reload = MenuItem::new("重载 config.toml", true, None);
    let item_quit = MenuItem::new("彻底退出", true, None);
    let _ = tray_menu.append(&item_show);
    let _ = tray_menu.append(&item_toggle);
    let _ = tray_menu.append(&item_reload);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&item_quit);

    let id_show = item_show.id().clone();
    let id_toggle = item_toggle.id().clone();
    let id_reload = item_reload.id().clone();
    let id_quit = item_quit.id().clone();

    let mut last_tray_state = compute_tray_state(&init_status);
    let mut last_active = init_status.is_active();
    let tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip(tray_tooltip(&init_status))
        .with_icon(build_tray_icon(last_tray_state))
        .build()
        .map_err(|e| format!("创建系统托盘失败: {e}"))?;

    let proxy_menu = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |ev: MenuEvent| {
        let msg = if ev.id == id_show {
            Some(UserEvent::ShowWindow)
        } else if ev.id == id_toggle {
            Some(UserEvent::ToggleEngine)
        } else if ev.id == id_reload {
            Some(UserEvent::ReloadConfig)
        } else if ev.id == id_quit {
            Some(UserEvent::Quit)
        } else {
            None
        };
        if let Some(m) = msg {
            let _ = proxy_menu.send_event(m);
        }
    })));

    let proxy_tray = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            ..
        }
        | TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } = ev
        {
            let _ = proxy_tray.send_event(UserEvent::ShowWindow);
        }
    }));

    let proxy_sync = proxy.clone();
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

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                window.set_visible(false);
            }
            Event::UserEvent(user_ev) => match user_ev {
                UserEvent::ShowWindow => {
                    window.set_visible(true);
                    window.set_minimized(false);
                    window.set_focus();
                }
                UserEvent::HideWindow => {
                    window.set_visible(false);
                }
                UserEvent::ApplyTheme(is_dark) => {
                    apply_windows_chrome_theme(window.hwnd(), is_dark);
                    let _ = webview.set_background_color(if is_dark {
                        (9, 11, 16, 255)
                    } else {
                        (244, 246, 250, 255)
                    });
                }
                UserEvent::ToggleEngine => {
                    if engine.is_active() {
                        engine.stop();
                    } else {
                        let _ = engine.start();
                    }
                    let st = engine.status();
                    let next = compute_tray_state(&st);
                    let active = st.is_active();
                    if next != last_tray_state {
                        last_tray_state = next;
                        let _ = tray_icon.set_icon(Some(build_tray_icon(next)));
                        let _ = tray_icon.set_tooltip(Some(tray_tooltip(&st)));
                    }
                    if active != last_active {
                        last_active = active;
                        item_toggle.set_text(if active { "暂停旁路" } else { "启动旁路" });
                    }
                }
                UserEvent::ReloadConfig => {
                    let _ = engine.reload_config();
                }
                UserEvent::RelaunchAdmin => {
                    if relaunch_as_admin().is_ok() {
                        engine.stop();
                        *control_flow = ControlFlow::Exit;
                    }
                }
                UserEvent::SyncTray => {
                    let st = engine.status();
                    let next = compute_tray_state(&st);
                    let active = st.is_active();
                    if next != last_tray_state {
                        last_tray_state = next;
                        let _ = tray_icon.set_icon(Some(build_tray_icon(next)));
                        let _ = tray_icon.set_tooltip(Some(tray_tooltip(&st)));
                    }
                    if active != last_active {
                        last_active = active;
                        item_toggle.set_text(if active { "暂停旁路" } else { "启动旁路" });
                    }
                }
                UserEvent::Quit => {
                    engine.stop();
                    *control_flow = ControlFlow::Exit;
                }
            },
            _ => {}
        }
    });
}
