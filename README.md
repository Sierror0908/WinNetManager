<div align="center">

# WinNet Manager

**Windows 统一网络治理、冲突诊断与可选进程旁路桌面工具**

*Built with Rust + WebView2 · 默认零内核驱动 · 改前自动快照回滚*

[![Release](https://img.shields.io/github/v/release/Sierror0908/WinNetManager?style=flat-square&color=2563eb)](https://github.com/Sierror0908/WinNetManager/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0ea5e9?style=flat-square&logo=windows)](https://github.com/Sierror0908/WinNetManager/releases)
[![Rust](https://img.shields.io/badge/Rust-2021-f97316?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Zero Driver](https://img.shields.io/badge/default-Zero%20Driver-10b981?style=flat-square)](#%E5%8F%AF%E9%80%89%E9%AB%98%E7%BA%A7%E6%A8%A1%E5%9D%97%E8%BF%9B%E7%A8%8B%E7%BA%A7-tun-%E6%97%81%E8%B7%AF)
[![License](https://img.shields.io/github/license/Sierror0908/WinNetManager?style=flat-square)](LICENSE)

[立即下载](#-下载与使用) · [核心功能](#-核心功能) · [安全与零驱动设计](#-安全与零驱动设计) · [源码构建](#-从源码构建)

</div>

---

## ✨ 为什么做 WinNet Manager？

在 Windows 上排查或调整网络，往往需要在 `ncpa.cpl`、`inetcpl.cpl`、Win11 设置、注册表、PowerShell、`netsh`、`CheckNetIsolation`、`etc\hosts` 之间反复横跳——挂完代理/VPN 后更是常遇到 **系统代理死链、微软商店断网、WSL2 断网、IPv6 DNS 抢占、端口占用查不到、改乱配置回不去** 等痛点。

**WinNet Manager** 将这些高频网络管理与排障能力收拢进一个轻量的原生桌面应用中：

- **默认零内核驱动**：常规网络管理与监控完全基于 Win32 原生 API，并通过 `/DELAYLOAD:WinDivert.dll` 延迟加载，**0 游戏反作弊冲突、0 代理 Network Lock 冲突**。
- **改前自动安全快照**：修改 IP / DHCP、DNS、Metric、网络类别、三层代理、Hosts、SMHNR、NCSI、`.wslconfig` 前均自动备份原值，支持**单条精准还原**与**一键全部还原**。
- **单文件级轻量体验**：Rust 后端 + Windows 内置 WebView2，自带浅色 / 深色 / 跟随系统主题与系统托盘驻留。

---

## 🧩 核心功能

| 模块 | 主要能力 |
| :--- | :--- |
| **概览与实时监控** | 基于 Win32 `GetIfTable2` 64 位原生计数器的零驱动实时网卡吞吐曲线（自动过滤 NDIS 过滤驱动虚计数）；一键网络冲突体检；常用急救动作（刷新 DNS、清理系统代理、TCP 端口速测、UWP 环回豁免）。 |
| **网卡与网络场景** | 自动区分物理网卡、代理 TUN 与虚拟网卡（不误判 Tailscale / WSL / Docker）；可视化管理 IPv6 绑定、静态 IP / DHCP 切换、DNS（内置常用预设）、Metric 跃点数、专用 / 公用网络类别、启用 / 禁用网卡；**办公 / 家用场景（Profiles）一键切换**；按需查看已保存 Wi-Fi 密码与 IPv4 关键路由表。 |
| **系统与排查** | **Windows 三层代理透视**（`WinINet` + PAC、`WinHTTP`、`User/System 环境变量`），自动探测本地端口存活并支持仅清理死链；**IPv4/IPv6 双栈端口查杀**（轻量 TCPView + PortKiller，含进程真实图标、资源管理器定位与核心系统进程保护）；**可视化 Hosts 管理**（自动保留原注释与 Docker 区块）；一键治理 **SMHNR、NCSI、WSL2 镜像网络、UWP 环回豁免**；**安全快照单条/全部回滚**。 |
| **进程级 TUN 旁路（可选）** | 默认彻底关闭；按需开启后支持按进程名 / 逗号多进程 / 通配符 / 目录路径绕过代理 TUN 直连物理网卡，支持 Full-Cone 友好 UDP 中继、Fake-IP SNI/Host 智能直连、旁路进程 IPv6 自动回退 IPv4、内置常用场景模板与**一键释放驱动（游戏安全）**。 |

---

## 📥 下载与使用

1. 前往 [**Releases 页面**](https://github.com/Sierror0908/WinNetManager/releases/latest) 下载最新的 `WinNetManager-v*-win64.zip`。
2. 解压到任意固定目录（建议避免临时文件夹，以便持久保存 `config.toml` 与回滚快照 `network_snapshot.json`）。
3. 双击运行 `WinNetManager.exe`：
   - **运行环境**：Windows 10 / Windows 11（x64），需已安装 Microsoft Edge WebView2 Runtime（Windows 11 及新版 Windows 10 已内置）。
   - **权限说明**：Release 版本已内嵌管理员清单（UAC）与 PerMonitorV2 高分屏感知，确保修改网卡 DNS/IP/Hosts/注册表等操作顺畅完成。

> [!TIP]
> 解压目录中的 `WinDivert.dll` 与 `WinDivert64.sys` **仅在你主动启用「进程旁路」模块时**才会按需加载。如果你只使用常规网络管理功能，软件全程保持零内核驱动状态。

---

## 🛡️ 安全与零驱动设计

- **延迟加载内核 DLL**：编译期通过 `/DELAYLOAD:WinDivert.dll` 链接，默认零驱动模式下进程地址空间甚至不会映射 `WinDivert.dll`。
- **本地控制面防护**：内置 UI 服务仅绑定 `127.0.0.1` 随机端口，API Token 由 WebView2 初始化脚本私有注入（不通过 `GET /` HTML 暴露），同时校验 `Host`、`Origin` 与 `X-Bridge-Token`，避免管理员态本地提权风险。
- **失败保护型快照回滚**：所有系统配置修改先备份原值再写入，全部还原时仅清理还原成功的项，失败项自动保留在 `network_snapshot.json` 中供重试，绝不误删备份。
- **核心进程防误杀**：端口查杀结束进程前实时校验 PID 与进程名，并内置 Windows 关键系统进程保护名单。

---

## 🛠️ 从源码构建

仓库已内置构建所需的 `vendor/WinDivert-2.2.2-A/x64`（并在 `.cargo/config.toml` 自动配置 `WINDIVERT_PATH`），克隆后可直接编译：

```powershell
# 1. 克隆仓库
git clone https://github.com/Sierror0908/WinNetManager.git
cd WinNetManager

# 2. 运行单元测试（无需管理员权限）
cargo test

# 3. 构建 Release（自动嵌入管理员清单、PerMonitorV2 DPI 与延迟加载配置）
cargo build --release
```

编译完成后，输出位于 `target\release\WinNetManager.exe`（`build.rs` 会自动将 `WinDivert.dll` 与 `WinDivert64.sys` 复制到同目录）。

---

## 🚀 自动化发版说明（维护者）

本仓库已配置 GitHub Actions 自动构建与发版工作流（[.github/workflows/release.yml](.github/workflows/release.yml)）。后续发布新版本只需三步：

```powershell
# 1. 更新 Cargo.toml 中的 version 并提交代码
git add -A && git commit -m "chore: release v0.4.1"
git push

# 2. 打上语义化版本标签并推送，GitHub Actions 将自动编译、打包并发布 Release
git tag v0.4.1
git push origin v0.4.1
```

也可以在仓库页面 **Actions → Release → Run workflow** 手动触发构建。

---

## 📄 开源协议与致谢

- 本项目源码采用 [MIT License](LICENSE) 开源。
- 随包分发的 [WinDivert](https://reqrypt.org/windivert.html)（`vendor/WinDivert-2.2.2-A`）遵循其原始 LGPLv3 / GPLv2 双重许可，详见 `vendor/WinDivert-2.2.2-A/LICENSE`。
