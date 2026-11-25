# TunBridge

零注入、纯 Rust 实现的 **Windows 通用按进程 TUN 旁路与分流管理器**（原生 WebView2 现代桌面端 + 系统托盘，无命令行黑框）。

## 解决什么问题？

在 Windows 开启代理客户端的 **TUN 虚拟网卡模式**（如 Clash Verge Rev / Mihomo / MonoCloud / sing-box / Wintun）时，即使在代理规则里写了 `PROCESS-NAME,xxx.exe,DIRECT`，该进程的流量依然要先进入 TUN 虚拟网卡和代理内核协议栈（gVisor / system stack），经常导致：
- 新版微信（`Weixin.exe` 4.x）短连接堆积大量 `CLOSE_WAIT`、图片/文件发送卡顿；
- 网盘/下载器（百度网盘、迅雷、qBittorrent）满速下载拖高代理内核 CPU；
- 国服游戏、远程桌面（向日葵 / ToDesk / RustDesk）、办公通讯（钉钉 / 飞书 / 企微）延迟升高或 P2P 打洞异常。

**TunBridge** 在不修改目标软件、不注入任何 DLL 的前提下：
- **安全模式（默认 `tun_only`）**：借官方签名驱动 **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)** 按 `ifIdx` **仅接管流向代理 TUN 虚拟网卡的公网流量**，物理网卡与代理内核自身的出站流量**完全不经 WinDivert**；未开 TUN 时自动安全待命，TUN 上线后自动热挂接；
- **真正绕过 TUN 物理直出（支持可选 Fake-IP 智能直连）**：命中 `bypass_tun` 规则的进程流量通过 `IP_UNICAST_IF` 显式绑定物理网卡直连出站；开启实验性「Fake-IP 智能直连」后，连向 `198.18.0.0/15` 的 HTTP/HTTPS 连接也能自动提取 Host/SNI 并通过物理网卡直连 DNS 解析真实 IP；
- **灵活的通用规则引擎**：支持单进程、逗号多进程（`qq.exe, tim.exe`）、任意通配符（`*wechat*`）、**安装目录路径匹配**（`D:\Games\*`）、协议/CIDR/端口过滤、单条规则启用/暂停开关与删除撤销；
- **实时进程发现 + 一键场景预设**：自动扫描本机正在联网的程序，一键「绕过 TUN」或「按目录绕过」（自动去重），并内置微信、QQ/TIM、办公通讯、国内网盘/下载器、远程控制、国服游戏平台预设模板；
- **原生 WebView2 亮/暗/跟随系统三态桌面界面**：基于 `tao` + `wry`（Windows 10/11 内置 Edge WebView2）+ Windows 11 原生 DWM 标题栏实时随主题变色，单 exe 仅 ~3.8 MB，带实时速率曲线、分流拓扑与动态系统托盘。

## 运行要求

- Windows 10/11 x64（已内置 Edge WebView2 Runtime）
- **管理员权限**（WinDivert 驱动加载需要管理员权限；普通权限启动时点击主按钮即可一键 UAC 提权重启）
- 确保可执行文件同目录存在 `WinDivert.dll`、`WinDivert64.sys` 与 `config.toml`

## 编译与使用

```powershell
# 编译 Release 版本（GUI 子系统，无黑框）
cargo build --release

# 列出本机活动 IPv4 网卡
.\target\release\TunBridge.exe --list-adapters

# 启动 GUI（可直接双击 target\release\TunBridge.exe，或以管理员身份运行）
.\target\release\TunBridge.exe
```

## 常用参数

- `--config <path>`：指定配置文件路径（默认读取程序同级 `config.toml`）
- `--iface <name_or_ifidx>`：手动指定出站物理网卡名称或索引
- `--minimized`：启动后直接最小化到系统托盘
- `--list-adapters`：列举本机活动 IPv4 网卡
