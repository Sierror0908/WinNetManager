#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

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

use clap::Parser;
use config::load_or_create_config;
use engine::BridgeEngine;
use net_if::enumerate_ipv4_adapters;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE},
    System::{
        Console::{AttachConsole, ATTACH_PARENT_PROCESS},
        Threading::CreateMutexW,
    },
    UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK},
};

#[derive(Parser, Debug)]
#[command(name = "TunBridge")]
#[command(about = "TunBridge: Zero-injection WinDivert general-purpose per-process TUN bypass & split-tunneling manager for Windows")]
struct Cli {
    /// 配置文件路径
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// 列出本机所有活动 IPv4 网卡并退出
    #[arg(long)]
    list_adapters: bool,

    /// 覆盖指定出站物理网卡名称或索引
    #[arg(long)]
    iface: Option<String>,

    /// 启动后直接最小化到系统托盘
    #[arg(long)]
    minimized: bool,
}

struct SingleInstanceGuard {
    handle: HANDLE,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let name: Vec<u16> = "Local\\TunBridge_SingleInstance_v1\0"
        .encode_utf16()
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        return Some(SingleInstanceGuard { handle });
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    Some(SingleInstanceGuard { handle })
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

    let cli = Cli::parse();

    if cli.list_adapters {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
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

    // Prevent launching two conflicting WinDivert instances simultaneously
    let Some(_instance_guard) = acquire_single_instance() else {
        show_message_box(
            "TunBridge",
            "TunBridge 已在运行中，请查看右下角系统托盘图标。\n\n为避免多个 WinDivert 驱动实例冲突导致断网，已阻止重复启动。",
            false,
        );
        return;
    };

    let config_path = resolve_config_path(&cli.config);
    let mut cfg = match load_or_create_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("{e}");
            show_message_box(
                "TunBridge - 配置错误",
                &format!("加载配置文件失败：\n{e}\n\n路径：{}", config_path.display()),
                true,
            );
            std::process::exit(1);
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
                "TunBridge - 初始化失败",
                &format!("引擎初始化失败：\n{e}"),
                true,
            );
            std::process::exit(1);
        }
    };

    if let Err(e) = gui::run_gui(engine, rt.handle().clone(), cli.minimized) {
        tracing::error!("GUI 退出异常: {e}");
        show_message_box("TunBridge - GUI 异常", &format!("{e}"), true);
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
