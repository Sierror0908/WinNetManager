#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

mod app_meta;
mod config;
mod divert;
mod engine;
mod gui;
mod net_if;
mod packet;
mod proc_map;
mod relay;
mod sni_dns;
mod stats;
mod ui_server;
mod win_net;

use clap::Parser;
use config::load_or_create_config;
use engine::BridgeEngine;
use net_if::enumerate_ipv4_adapters;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tracing_subscriber::EnvFilter;
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE},
    Security::SECURITY_ATTRIBUTES,
    System::{
        Console::{AttachConsole, ATTACH_PARENT_PROCESS},
        Threading::{CreateEventW, CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE},
    },
    UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK},
};

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut std::ffi::c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

const INSTANCE_MUTEX_NAME: &str = "Local\\WinNetManager_SingleInstance_v1\0";
pub const WAKE_EVENT_NAME: &str = "Local\\WinNetManager_WakeWindow_v1\0";

#[derive(Parser, Debug, Clone)]
#[command(name = "WinNetManager")]
#[command(about = "WinNet Manager: Unified Windows network governance, diagnostics & optional per-process TUN bypass")]
pub struct Cli {
    /// 配置文件路径
    #[arg(short, long, default_value = "config.toml")]
    pub config: PathBuf,

    /// 列出本机所有活动 IPv4 网卡并退出
    #[arg(long)]
    pub list_adapters: bool,

    /// 覆盖指定出站物理网卡名称或索引
    #[arg(long)]
    pub iface: Option<String>,

    /// 启动后直接最小化到系统托盘
    #[arg(long)]
    pub minimized: bool,

    /// 内部参数：提权重启时短暂等待旧实例释放单实例互斥锁
    #[arg(long, hide = true)]
    pub relaunch_wait: bool,
}

pub struct SingleInstanceGuard {
    mutex_handle: HANDLE,
    wake_event: HANDLE,
}

// SAFETY: Win32 kernel HANDLEs for named mutex/event are safe to transfer and close across threads.
unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl SingleInstanceGuard {
    pub fn wake_event_raw(&self) -> isize {
        self.wake_event as isize
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.wake_event.is_null() {
                // Signal once on drop so any wake-listener thread exits cleanly
                let _ = SetEvent(self.wake_event);
                CloseHandle(self.wake_event);
                self.wake_event = std::ptr::null_mut();
            }
            if !self.mutex_handle.is_null() {
                CloseHandle(self.mutex_handle);
                self.mutex_handle = std::ptr::null_mut();
            }
        }
    }
}

fn try_acquire_single_instance_once() -> Option<SingleInstanceGuard> {
    // Allow both Administrators (BA) and Authenticated Users (AU) within this user's Local\ session
    // namespace to open the mutex/wake event so a non-elevated double-click wakes an elevated instance
    // instead of hitting ERROR_ACCESS_DENIED and spawning a duplicate instance.
    let sddl: Vec<u16> = "D:(A;;GA;;;BA)(A;;GA;;;AU)\0".encode_utf16().collect();
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let has_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
            && !sd.is_null()
    };
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let sa_ptr = if has_sd {
        &sa as *const SECURITY_ATTRIBUTES
    } else {
        std::ptr::null()
    };

    let name: Vec<u16> = INSTANCE_MUTEX_NAME.encode_utf16().collect();
    let handle = unsafe { CreateMutexW(sa_ptr, 1, name.as_ptr()) };
    let err = unsafe { GetLastError() };
    if handle.is_null() {
        if has_sd {
            unsafe { LocalFree(sd) };
        }
        if err == ERROR_ACCESS_DENIED {
            return None;
        }
        return Some(SingleInstanceGuard {
            mutex_handle: handle,
            wake_event: std::ptr::null_mut(),
        });
    }
    if err == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
            if has_sd {
                LocalFree(sd);
            }
        }
        return None;
    }

    let ev_name: Vec<u16> = WAKE_EVENT_NAME.encode_utf16().collect();
    let wake_event = unsafe { CreateEventW(sa_ptr, 0, 0, ev_name.as_ptr()) };
    if has_sd {
        unsafe { LocalFree(sd) };
    }
    Some(SingleInstanceGuard {
        mutex_handle: handle,
        wake_event,
    })
}

fn acquire_single_instance(wait_for_relaunch: bool) -> Option<SingleInstanceGuard> {
    let deadline = if wait_for_relaunch {
        Instant::now() + Duration::from_secs(4)
    } else {
        Instant::now()
    };
    loop {
        if let Some(guard) = try_acquire_single_instance_once() {
            return Some(guard);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

/// Signal an already-running WinNet Manager instance to bring its window to the foreground.
fn signal_existing_instance() -> bool {
    let ev_name: Vec<u16> = WAKE_EVENT_NAME.encode_utf16().collect();
    unsafe {
        let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr());
        if ev.is_null() {
            return false;
        }
        let ok = SetEvent(ev) != 0;
        CloseHandle(ev);
        ok
    }
}

fn show_message_box(title: &str, text: &str, is_error: bool) {
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let text_w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let flags = MB_OK | if is_error { MB_ICONERROR } else { MB_ICONINFORMATION };
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text_w.as_ptr(), title_w.as_ptr(), flags);
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    if std::env::args_os().len() > 1 {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    let cli = Cli::parse();

    if cli.list_adapters {
        match enumerate_ipv4_adapters() {
            Ok(list) => {
                println!(
                    "{:<6} {:<16} {:<16} {:<7} {:<8} {:<8} {}",
                    "IfIdx", "IPv4", "Gateway", "Default", "TUN", "Virtual", "Name / Description"
                );
                for a in list {
                    let gw = a
                        .gateway
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "-".into());
                    println!(
                        "{:<6} {:<16} {:<16} {:<7} {:<8} {:<8} {} ({})",
                        a.if_index,
                        a.ipv4,
                        gw,
                        a.is_default_route,
                        a.is_tun,
                        a.is_virtual_or_tun,
                        a.friendly_name,
                        a.description
                    );
                }
            }
            Err(e) => {
                eprintln!("枚举网卡失败: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Prevent launching two conflicting WinDivert instances simultaneously;
    // wake the already-running window seamlessly if possible.
    let Some(instance_guard) = acquire_single_instance(cli.relaunch_wait) else {
        if signal_existing_instance() {
            return;
        }
        show_message_box(
            "WinNet Manager",
            "WinNet Manager 已在运行中，请查看右下角系统托盘图标。",
            false,
        );
        return;
    };
    let instance_slot = Arc::new(Mutex::new(Some(instance_guard)));

    let config_path = resolve_config_path(&cli.config);
    let mut cfg = match load_or_create_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("{e}");
            // Recover gracefully instead of bricking startup if user manually corrupted config.toml
            if config_path.exists() {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let bak = config_path.with_extension(format!("toml.corrupt.{ts}"));
                let _ = std::fs::rename(&config_path, &bak);
                let def = config::AppConfig::default();
                let _ = config::save_config(&config_path, &def);
                show_message_box(
                    "WinNet Manager - 配置已自动恢复",
                    &format!(
                        "原配置文件格式有误，已备份至：\n{}\n\n程序已使用默认配置继续启动。\n详情：{e}",
                        bak.display()
                    ),
                    false,
                );
                def
            } else {
                show_message_box(
                    "WinNet Manager - 配置错误",
                    &format!("加载配置文件失败：\n{e}\n\n路径：{}", config_path.display()),
                    true,
                );
                std::process::exit(1);
            }
        }
    };
    if let Some(ref iface) = cli.iface {
        cfg.outbound_interface = iface.clone();
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("create tokio runtime");

    let engine = match BridgeEngine::new(config_path, cfg, rt.handle().clone()) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("初始化失败: {e}");
            show_message_box(
                "WinNet Manager - 初始化失败",
                &format!("引擎初始化失败：\n{e}"),
                true,
            );
            std::process::exit(1);
        }
    };

    if let Err(e) = gui::run_gui(engine, rt.handle().clone(), cli, instance_slot) {
        tracing::error!("GUI 退出异常: {e}");
        show_message_box("WinNet Manager - GUI 异常", &format!("{e}"), true);
        std::process::exit(1);
    }
}

fn resolve_config_path(cli_path: &PathBuf) -> PathBuf {
    if cli_path.is_absolute() || cli_path.exists() {
        return cli_path.clone();
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside_exe = dir.join(cli_path);
            if beside_exe.exists() || cli_path == &PathBuf::from("config.toml") {
                return beside_exe;
            }
        }
    }
    cli_path.clone()
}
