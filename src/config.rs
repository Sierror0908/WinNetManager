use serde::{Deserialize, Serialize};
use std::{fs, net::Ipv4Addr, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    BypassTun,
    Pass,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptScope {
    /// Safe default: only intercept outbound traffic routed to TUN virtual adapters.
    /// Physical NIC and proxy core (Clash/Mihomo/sing-box) upstream traffic never enters WinDivert.
    TunOnly,
    /// Intercept outbound public traffic across all adapters (needed if blocking without TUN).
    AllInterfaces,
}

impl Default for InterceptScope {
    fn default() -> Self {
        Self::TunOnly
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    System,
    Dark,
    Light,
}

impl Default for ThemeMode {
    fn default() -> Self {
        Self::System
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub name: String,
    /// Process executable name, comma-separated list, glob wildcard (e.g. `wechat*.exe`),
    /// or path pattern containing `/` or `\` (e.g. `d:/games/*`, `*/tencent/*`).
    pub process: String,
    #[serde(default = "default_any")]
    pub protocol: String,
    #[serde(default = "default_cidr")]
    pub cidr: String,
    #[serde(default = "default_any")]
    pub ports: String,
    pub action: RuleAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_any() -> String {
    "any".to_string()
}

fn default_cidr() -> String {
    "0.0.0.0/0".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_relay_tcp_port")]
    pub relay_tcp_port: u16,
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    pub web_listen: String,
    #[serde(default)]
    pub outbound_interface: String,
    #[serde(default)]
    pub intercept_scope: InterceptScope,
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub bypass_fake_ip: bool,
    #[serde(default = "default_direct_dns")]
    pub direct_dns: String,
    #[serde(default = "default_true")]
    pub auto_start: bool,
    #[serde(default = "default_idle_tcp")]
    pub idle_tcp_timeout_secs: u64,
    #[serde(default = "default_idle_udp")]
    pub idle_udp_timeout_secs: u64,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
}

fn default_relay_tcp_port() -> u16 {
    34120
}
fn default_direct_dns() -> String {
    "223.5.5.5".to_string()
}
fn default_idle_tcp() -> u64 {
    180
}
fn default_idle_udp() -> u64 {
    60
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            relay_tcp_port: default_relay_tcp_port(),
            web_listen: String::new(),
            outbound_interface: String::new(),
            intercept_scope: InterceptScope::TunOnly,
            theme: ThemeMode::System,
            bypass_fake_ip: false,
            direct_dns: default_direct_dns(),
            auto_start: true,
            idle_tcp_timeout_secs: default_idle_tcp(),
            idle_udp_timeout_secs: default_idle_udp(),
            rules: vec![
                RuleConfig {
                    name: "微信主进程绕过 TUN 直连".into(),
                    process: "weixin.exe, wechat.exe".into(),
                    protocol: "any".into(),
                    cidr: "0.0.0.0/0".into(),
                    ports: "any".into(),
                    action: RuleAction::BypassTun,
                    enabled: true,
                },
                RuleConfig {
                    name: "微信 OCR 与工具子进程直连".into(),
                    process: "wechatocr.exe".into(),
                    protocol: "any".into(),
                    cidr: "0.0.0.0/0".into(),
                    ports: "any".into(),
                    action: RuleAction::BypassTun,
                    enabled: true,
                },
                RuleConfig {
                    name: "微信小程序与内置浏览器保持原代理".into(),
                    process: "wechatappex.exe".into(),
                    protocol: "any".into(),
                    cidr: "0.0.0.0/0".into(),
                    ports: "any".into(),
                    action: RuleAction::Pass,
                    enabled: true,
                },
            ],
        }
    }
}

impl AppConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.relay_tcp_port < 1024 {
            return Err(format!(
                "relay_tcp_port ({}) 必须 >= 1024",
                self.relay_tcp_port
            ));
        }
        if self.idle_tcp_timeout_secs < 10 {
            return Err("idle_tcp_timeout_secs 必须 >= 10 秒".into());
        }
        if self.idle_udp_timeout_secs < 10 {
            return Err("idle_udp_timeout_secs 必须 >= 10 秒".into());
        }
        let dns_trim = self.direct_dns.trim();
        if !dns_trim.is_empty() && dns_trim.parse::<Ipv4Addr>().is_err() {
            return Err(format!("direct_dns ({dns_trim}) 必须是有效的 IPv4 地址"));
        }
        CompiledRules::compile(self)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() || s == "any" || s == "*" {
            return Ok(Self {
                network: 0,
                mask: 0,
            });
        }
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: Ipv4Addr = ip_str
                .trim()
                .parse()
                .map_err(|_| format!("CIDR 中 IPv4 地址无效: {s}"))?;
            let prefix: u32 = prefix_str
                .trim()
                .parse()
                .map_err(|_| format!("CIDR 前缀长度无效: {s}"))?;
            if prefix > 32 {
                return Err(format!("CIDR 前缀长度不能大于 32: {s}"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let network = u32::from(ip) & mask;
            Ok(Self { network, mask })
        } else {
            let ip: Ipv4Addr = s
                .parse()
                .map_err(|_| format!("IPv4 地址无效: {s}"))?;
            Ok(Self {
                network: u32::from(ip),
                mask: !0u32,
            })
        }
    }

    #[inline]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

#[derive(Debug, Clone)]
pub enum PortMatcher {
    Any,
    List(Vec<(u16, u16)>),
}

impl PortMatcher {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim().to_ascii_lowercase();
        if s.is_empty() || s == "any" || s == "*" {
            return Ok(Self::Any);
        }
        let mut ranges = Vec::new();
        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((a, b)) = part.split_once('-') {
                let start: u16 = a
                    .trim()
                    .parse()
                    .map_err(|_| format!("起始端口无效: {part}"))?;
                let end: u16 = b
                    .trim()
                    .parse()
                    .map_err(|_| format!("结束端口无效: {part}"))?;
                if start > end {
                    return Err(format!("端口范围起始值大于结束值: {part}"));
                }
                ranges.push((start, end));
            } else {
                let p: u16 = part
                    .parse()
                    .map_err(|_| format!("端口号无效: {part}"))?;
                ranges.push((p, p));
            }
        }
        if ranges.is_empty() {
            return Ok(Self::Any);
        }
        Ok(Self::List(ranges))
    }

    #[inline]
    pub fn matches(&self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::List(ranges) => ranges.iter().any(|&(a, b)| port >= a && port <= b),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoMatcher {
    Any,
    Tcp,
    Udp,
}

impl ProtoMatcher {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "any" | "*" => Ok(Self::Any),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            other => Err(format!("不支持的协议类型: {other} (仅支持 any / tcp / udp)")),
        }
    }

    #[inline]
    pub fn matches(&self, proto: u8) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => proto == 6,
            Self::Udp => proto == 17,
        }
    }
}

#[derive(Debug, Clone)]
struct ProcessPattern {
    pattern: String,
    is_path: bool,
}

impl ProcessPattern {
    fn parse_list(raw: &str) -> Result<Vec<Self>, String> {
        let mut out = Vec::new();
        for part in raw.split([',', ';']) {
            let trimmed = part.trim().to_ascii_lowercase().replace('\\', "/");
            if trimmed.is_empty() {
                continue;
            }
            let is_path = trimmed.contains('/');
            out.push(Self {
                pattern: trimmed,
                is_path,
            });
        }
        if out.is_empty() {
            return Err("进程匹配表达式不能为空".into());
        }
        Ok(out)
    }

    #[inline]
    fn matches(&self, exe_lower: &str, full_path_lower: &str) -> bool {
        if self.is_path {
            !full_path_lower.is_empty() && wildcard_match(&self.pattern, full_path_lower)
        } else {
            wildcard_match(&self.pattern, exe_lower)
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub name: String,
    patterns: Vec<ProcessPattern>,
    pub proto: ProtoMatcher,
    pub cidr: Ipv4Cidr,
    pub ports: PortMatcher,
    pub action: RuleAction,
}

impl CompiledRule {
    #[inline]
    fn matches_process(&self, exe_lower: &str, full_path_lower: &str) -> bool {
        self.patterns
            .iter()
            .any(|p| p.matches(exe_lower, full_path_lower))
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRules {
    pub rules: Vec<CompiledRule>,
}

impl CompiledRules {
    pub fn compile(cfg: &AppConfig) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(cfg.rules.len());
        for r in &cfg.rules {
            let patterns = ProcessPattern::parse_list(&r.process)
                .map_err(|e| format!("规则「{}」: {e}", r.name))?;
            let proto = ProtoMatcher::parse(&r.protocol)?;
            let cidr = Ipv4Cidr::parse(&r.cidr)?;
            let ports = PortMatcher::parse(&r.ports)?;
            if !r.enabled {
                continue;
            }
            rules.push(CompiledRule {
                name: if r.name.trim().is_empty() {
                    r.process.trim().to_string()
                } else {
                    r.name.trim().to_string()
                },
                patterns,
                proto,
                cidr,
                ports,
                action: r.action,
            });
        }
        Ok(Self { rules })
    }

    pub fn has_non_pass_rule_for_process(&self, exe_name: &str, full_path: &str) -> bool {
        let exe_lower = exe_name.to_ascii_lowercase();
        let path_lower = full_path.to_ascii_lowercase().replace('\\', "/");
        self.rules.iter().any(|rule| {
            rule.action != RuleAction::Pass && rule.matches_process(&exe_lower, &path_lower)
        })
    }

    pub fn match_process_default_action(&self, exe_name: &str, full_path: &str) -> Option<RuleAction> {
        let exe_lower = exe_name.to_ascii_lowercase();
        let path_lower = full_path.to_ascii_lowercase().replace('\\', "/");
        for rule in &self.rules {
            if rule.matches_process(&exe_lower, &path_lower) {
                return Some(rule.action);
            }
        }
        None
    }

    pub fn match_packet(
        &self,
        exe_name: &str,
        full_path: &str,
        proto: u8,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> (RuleAction, Option<&str>) {
        let exe_lower = exe_name.to_ascii_lowercase();
        let path_lower = full_path.to_ascii_lowercase().replace('\\', "/");
        for rule in &self.rules {
            if !rule.matches_process(&exe_lower, &path_lower) {
                continue;
            }
            if !rule.proto.matches(proto) {
                continue;
            }
            if !rule.cidr.contains(dst_ip) {
                continue;
            }
            if !rule.ports.matches(dst_port) {
                continue;
            }
            return (rule.action, Some(rule.name.as_str()));
        }
        (RuleAction::Pass, None)
    }

    /// Collect explicit process names configured in enabled rules for Socket monitoring.
    pub fn tracked_process_names(&self) -> Vec<String> {
        let mut list = Vec::new();
        for r in &self.rules {
            for pat in &r.patterns {
                let p = pat.pattern.as_str();
                if !pat.is_path && p != "any" && !p.contains('*') && !list.iter().any(|x| x == p) {
                    list.push(p.to_string());
                }
            }
        }
        list
    }
}

/// Built-in general-purpose Windows scenario presets users can apply with one click.
#[derive(Debug, Clone, Serialize)]
pub struct RulePreset {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub rules: Vec<RuleConfig>,
}

pub fn builtin_presets() -> Vec<RulePreset> {
    vec![
        RulePreset {
            id: "wechat",
            title: "微信套件",
            description: "解决新版微信 4.x / 3.x 在 TUN 下图片发送卡顿与 CLOSE_WAIT 堆积",
            rules: vec![
                RuleConfig {
                    name: "微信主进程绕过 TUN 直连".into(),
                    process: "weixin.exe, wechat.exe".into(),
                    protocol: "any".into(),
                    cidr: "0.0.0.0/0".into(),
                    ports: "any".into(),
                    action: RuleAction::BypassTun,
                    enabled: true,
                },
                RuleConfig {
                    name: "微信 OCR 与工具子进程直连".into(),
                    process: "wechatocr.exe".into(),
                    protocol: "any".into(),
                    cidr: "0.0.0.0/0".into(),
                    ports: "any".into(),
                    action: RuleAction::BypassTun,
                    enabled: true,
                },
                RuleConfig {
                    name: "微信小程序与内置浏览器保持原代理".into(),
                    process: "wechatappex.exe".into(),
                    protocol: "any".into(),
                    cidr: "0.0.0.0/0".into(),
                    ports: "any".into(),
                    action: RuleAction::Pass,
                    enabled: true,
                },
            ],
        },
        RulePreset {
            id: "qq",
            title: "QQ / TIM",
            description: "腾讯 QQ (NT / 旧版) 与 TIM 文件传输、音视频直连物理网卡",
            rules: vec![RuleConfig {
                name: "QQ / TIM 绕过 TUN 直连".into(),
                process: "qq.exe, tim.exe".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            }],
        },
        RulePreset {
            id: "work_im",
            title: "办公通讯（钉钉 / 飞书 / 企微）",
            description: "避免企业通讯软件音视频会议与文件传输经过代理 TUN",
            rules: vec![RuleConfig {
                name: "钉钉 / 飞书 / 企业微信直连".into(),
                process: "dingtalk.exe, feishu.exe, lark.exe, wxwork.exe".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            }],
        },
        RulePreset {
            id: "downloaders",
            title: "国内网盘与 P2P 下载",
            description: "百度网盘、迅雷、qBittorrent、Aria2 满速直连，不消耗代理内核 CPU",
            rules: vec![RuleConfig {
                name: "网盘与下载器绕过 TUN 直连".into(),
                process: "baidunetdisk.exe, baidunetdiskhost.exe, thunder.exe, qbittorrent.exe, aria2c.exe".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            }],
        },
        RulePreset {
            id: "remote_desktop",
            title: "远程控制（向日葵 / ToDesk / RustDesk）",
            description: "远程桌面直连低延迟，防止 P2P 打洞被 TUN 干扰",
            rules: vec![RuleConfig {
                name: "远程控制软件绕过 TUN 直连".into(),
                process: "sunloginclient.exe, todesk.exe, rustdesk.exe".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            }],
        },
        RulePreset {
            id: "cn_games",
            title: "国服游戏平台（WeGame / 完美 / B5）",
            description: "国服对战平台与游戏启动器直连，降低延迟并减少反作弊误判",
            rules: vec![RuleConfig {
                name: "国服游戏平台绕过 TUN 直连".into(),
                process: "wegame.exe, tgp_daemon.exe, crossproxy.exe, perfectworldarena.exe, b5client.exe".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            }],
        },
    ]
}

/// Full glob wildcard matching supporting `*` anywhere (e.g. `*wechat*`, `d:/games/*`, `*`, `any`).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" || pattern == "any" {
        return true;
    }
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn save_config(path: &Path, cfg: &AppConfig) -> Result<(), String> {
    cfg.validate()?;
    let raw = toml::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {e}"))?;
    let tmp = path.with_extension("toml.tmp");
    fs::write(&tmp, &raw).map_err(|e| format!("写入临时配置失败: {e}"))?;
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, &raw).map_err(|e| format!("写入配置文件失败: {e}"))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub fn load_or_create_config(path: &Path) -> Result<AppConfig, String> {
    if !path.exists() {
        let def = AppConfig::default();
        save_config(path, &def)?;
        return Ok(def);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("读取配置文件 {} 失败: {e}", path.display()))?;
    let cfg: AppConfig =
        toml::from_str(&raw).map_err(|e| format!("配置文件 {} 格式无效: {e}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_ports_work() {
        let cidr = Ipv4Cidr::parse("129.226.0.0/16").unwrap();
        assert!(cidr.contains(Ipv4Addr::new(129, 226, 3, 47)));
        assert!(!cidr.contains(Ipv4Addr::new(101, 32, 104, 41)));

        let ports = PortMatcher::parse("80, 443, 8000-8080").unwrap();
        assert!(ports.matches(80));
        assert!(ports.matches(443));
        assert!(ports.matches(8080));
        assert!(!ports.matches(8443));
    }

    #[test]
    fn wildcard_glob_matching_works() {
        assert!(wildcard_match("*", "weixin.exe"));
        assert!(wildcard_match("any", "anything.exe"));
        assert!(wildcard_match("wechat*", "wechatappex.exe"));
        assert!(wildcard_match("*chat*.exe", "wechatocr.exe"));
        assert!(wildcard_match("we*in.exe", "weixin.exe"));
        assert!(wildcard_match("d:/games/*", "d:/games/valorant/client.exe"));
        assert!(!wildcard_match("*wechat*", "chrome.exe"));
    }

    #[test]
    fn rule_matching_multi_path_and_enabled_works() {
        let mut cfg = AppConfig::default();
        cfg.rules.insert(
            0,
            RuleConfig {
                name: "disabled-block".into(),
                process: "weixin.exe".into(),
                protocol: "tcp".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "80".into(),
                action: RuleAction::Block,
                enabled: false,
            },
        );
        cfg.rules.insert(
            1,
            RuleConfig {
                name: "games-dir".into(),
                process: r"D:\Games\*".into(),
                protocol: "any".into(),
                cidr: "0.0.0.0/0".into(),
                ports: "any".into(),
                action: RuleAction::BypassTun,
                enabled: true,
            },
        );
        let compiled = CompiledRules::compile(&cfg).unwrap();

        // Disabled rule must be skipped -> falls through to weixin.exe BypassTun
        let (act, _) = compiled.match_packet(
            "Weixin.exe",
            r"C:\Program Files\Tencent\Weixin\Weixin.exe",
            6,
            Ipv4Addr::new(129, 226, 3, 47),
            80,
        );
        assert_eq!(act, RuleAction::BypassTun);

        // Path-based rule matches generic client.exe inside D:\Games\
        let (act2, name2) = compiled.match_packet(
            "client.exe",
            r"D:\Games\MyRPG\Bin\client.exe",
            17,
            Ipv4Addr::new(1, 2, 3, 4),
            7777,
        );
        assert_eq!(act2, RuleAction::BypassTun);
        assert_eq!(name2, Some("games-dir"));

        // Same exe name outside D:\Games\ does not match
        let (act3, _) = compiled.match_packet(
            "client.exe",
            r"C:\Other\client.exe",
            17,
            Ipv4Addr::new(1, 2, 3, 4),
            7777,
        );
        assert_eq!(act3, RuleAction::Pass);
    }
}
