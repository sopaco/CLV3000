//! SecureNet：通过系统 DNS 预设过滤恶意网站。
//!
//! 本模块只负责「怎么读写系统 DNS 配置」与「怎么提权」，不碰 UI。配置本身
//! **不写进 CLV3000 的 config.toml**：界面状态每次从 `/etc/resolv.conf` 现读，
//! 避免出现「应用以为开着、系统其实已经被网络管理器改回去」的假象。
//!
//! 修改 DNS 需要 root。和 `freshclam` / 安装引导一样，优先用 `pkexec` 弹系统
//! 授权框；没有 polkit 认证代理时把可复制的手动命令交给界面。
//!
//! 三个预设是固定值，用户只能选其中之一或关闭，不能自定义 IP。

use crate::system_setup::{self, CommandPlan};
use std::path::{Path, PathBuf};

/// 系统 DNS 配置文件。保留成常量方便测试注入临时路径。
pub const DEFAULT_RESOLV_CONF: &str = "/etc/resolv.conf";

/// 覆盖前保存原始配置的后缀。关闭 SecureNet 时优先恢复它。
const BACKUP_SUFFIX: &str = ".clv3000.bak";

/// SecureNet 的三个固定保护级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// 阿里公共 DNS：速度优先，不做恶意站点过滤。
    Fast,
    /// 114DNS 安全版：拦截已知恶意网站。
    Daily,
    /// 114DNS 家庭/绿色版：恶意网站 + 绿色上网（成人内容等）。
    Strict,
}

impl Preset {
    pub const ALL: [Preset; 3] = [Preset::Fast, Preset::Daily, Preset::Strict];

    pub fn nameserver(self) -> &'static str {
        match self {
            Preset::Fast => "223.5.5.5",
            Preset::Daily => "114.114.114.119",
            Preset::Strict => "114.114.114.110",
        }
    }

    /// 界面上的名字。只保留短名：状态卡标题空间有限，长描述放在下方
    /// `description()` 里，避免 "SecureNet is on — Strict (…)" 这种标题被截断。
    pub fn label(self) -> &'static str {
        match self {
            Preset::Fast => "Fast",
            Preset::Daily => "Daily",
            Preset::Strict => "Strict",
        }
    }

    /// 一句话说明这个级别会做什么。界面按固定顺序展示，不随用户环境变化。
    pub fn description(self) -> &'static str {
        match self {
            Preset::Fast => "Fastest browsing. No malicious-site filtering.",
            Preset::Daily => "Blocks known malware and phishing sites.",
            Preset::Strict => "Blocks malware, phishing, and adult content.",
        }
    }

    pub fn from_nameserver(ip: &str) -> Option<Self> {
        Preset::ALL
            .into_iter()
            .find(|preset| preset.nameserver() == ip)
    }

    /// 配置/服务协议里的稳定键（`fast` / `daily` / `strict`）。
    /// 只用于我们自己的文件与 JSON，不面向用户展示。
    pub fn key(self) -> &'static str {
        match self {
            Preset::Fast => "fast",
            Preset::Daily => "daily",
            Preset::Strict => "strict",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Preset::ALL.into_iter().find(|preset| preset.key() == key)
    }
}

/// 从 `/etc/resolv.conf` 读出来的真实状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsStatus {
    /// 当前没有使用任何 SecureNet 预设。
    Disabled { nameservers: Vec<String> },
    /// 当前 nameserver 命中某个预设。
    Active {
        preset: Preset,
        nameservers: Vec<String>,
    },
    /// 只应用了一部分：仍有非 SecureNet 的 nameserver（VPN、网络管理器、
    /// 次要 DNS 等）在同时生效，过滤会被绕过。界面必须如实提示，不能显示成
    /// "已开启"。
    Mixed { nameservers: Vec<String> },
    /// 文件读不出来/解析不了：界面应如实显示错误，而不是假装关闭。
    Unknown { message: String },
}

impl DnsStatus {
    pub fn nameservers(&self) -> &[String] {
        match self {
            DnsStatus::Disabled { nameservers }
            | DnsStatus::Active { nameservers, .. }
            | DnsStatus::Mixed { nameservers } => nameservers,
            DnsStatus::Unknown { .. } => &[],
        }
    }

    pub fn active_preset(&self) -> Option<Preset> {
        match self {
            DnsStatus::Active { preset, .. } => Some(*preset),
            DnsStatus::Disabled { .. } | DnsStatus::Mixed { .. } | DnsStatus::Unknown { .. } => {
                None
            }
        }
    }

    pub fn is_disabled(&self) -> bool {
        matches!(self, DnsStatus::Disabled { .. })
    }
}

/// 一次读取的完整快照：状态 + 配置文件是不是系统托管的符号链接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub status: DnsStatus,
    /// `/etc/resolv.conf` 是符号链接时，网络管理器/`systemd-resolved` 可能在
    /// 网络变化后重写它；界面要提前说明，别让用户以为改完永久生效。
    pub symlink: bool,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            status: DnsStatus::Unknown {
                message: "DNS settings have not been read yet.".to_string(),
            },
            symlink: false,
        }
    }
}

/// 提权手段。测试可以直接构造，避免依赖测试机是否装了 pkexec。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Privilege {
    pub is_root: bool,
    pub pkexec: Option<PathBuf>,
}

impl Privilege {
    pub fn detect() -> Self {
        Self {
            is_root: system_setup::is_root(),
            pkexec: find_pkexec(),
        }
    }

    pub fn can_elevate(&self) -> bool {
        self.is_root || self.pkexec.is_some()
    }
}

fn find_pkexec() -> Option<PathBuf> {
    for candidate in ["/usr/bin/pkexec", "/bin/pkexec"] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|dir| dir.join("pkexec"))
        .find(|path| path.is_file())
}

/// 读取真实 DNS 状态。只读文件，不 spawn、不修改任何东西。
///
/// 服务已安装且存活时以服务写的状态文件为准（后端感知、能反映 Enforce 的
/// 冲突）；否则退回直接读 `/etc/resolv.conf`——老版本、非 systemd 系统以及
/// 服务刚崩溃但 DNS 仍然生效的情况都靠这条路径。
pub fn read_snapshot(path: &Path) -> Snapshot {
    if crate::dnsd::installed()
        && let Some(report) = crate::dnsd::read_status(&crate::paths::dns_status())
        && report.is_live()
    {
        return Snapshot {
            status: status_from_report(&report),
            symlink: false,
        };
    }
    read_file_snapshot(path)
}

/// 把服务状态映射成 UI 使用的 [`DnsStatus`]。
pub fn status_from_report(report: &crate::dnsd::StatusReport) -> DnsStatus {
    let nameservers = report.nameservers.clone();
    match report.state.as_str() {
        "on" => match report.desired_preset() {
            Some(preset) => DnsStatus::Active {
                preset,
                nameservers,
            },
            None => DnsStatus::Unknown {
                message: "SecureNet reported an unknown preset.".to_string(),
            },
        },
        "off" => DnsStatus::Disabled { nameservers },
        "conflict" => DnsStatus::Mixed { nameservers },
        _ => DnsStatus::Unknown {
            message: report
                .message
                .clone()
                .unwrap_or_else(|| "SecureNet could not apply the DNS change.".to_string()),
        },
    }
}

/// 直接读 `/etc/resolv.conf` 的老路径（服务不可用/未安装时使用）。
pub fn read_file_snapshot(path: &Path) -> Snapshot {
    let symlink = std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false);
    match std::fs::read_to_string(path) {
        Ok(content) => Snapshot {
            status: status_from_content(&content),
            symlink,
        },
        Err(err) => Snapshot {
            status: DnsStatus::Unknown {
                message: format!("Could not read {}: {err}", path.display()),
            },
            symlink,
        },
    }
}

/// 纯解析：从 resolv.conf 内容判断当前是不是某个预设。
///
/// 只有**所有** nameserver 都指向同一个预设时才是 `Active`。只要还混着别的
/// DNS（VPN 下发的、网络管理器追加的）就是 `Mixed`：此时部分查询会绕过
/// SecureNet，界面不能显示成"已开启"。
pub fn status_from_content(content: &str) -> DnsStatus {
    let nameservers = parse_nameservers(content);
    let presets: Vec<Preset> = nameservers
        .iter()
        .filter_map(|ip| Preset::from_nameserver(ip))
        .collect();
    if presets.is_empty() {
        return DnsStatus::Disabled { nameservers };
    }
    let Some(&first) = presets.first() else {
        return DnsStatus::Disabled { nameservers };
    };
    let all_same = presets.iter().all(|p| *p == first);
    if all_same && presets.len() == nameservers.len() {
        DnsStatus::Active {
            preset: first,
            nameservers,
        }
    } else {
        DnsStatus::Mixed { nameservers }
    }
}

pub fn parse_nameservers(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("");
            let mut parts = line.split_whitespace();
            if parts.next()? != "nameserver" {
                return None;
            }
            parts.next().map(str::to_string)
        })
        .collect()
}

/// 生成应用预设后的 resolv.conf 内容：保留 `search` / `domain` / `options` /
/// `sortlist` 等非 nameserver 指令，只替换 nameserver 行。
///
/// 不能只写一行 `nameserver`：企业/校园网常见 `search corp.example` 搜索域，
/// 丢掉会让短主机名解析失效，属于"为了安全反而把网络弄坏"。
pub fn resolv_conf_text(original: &str, preset: Preset) -> String {
    let mut out = String::from("# Managed by CLV3000 SecureNet\n");
    for line in original.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("nameserver") || trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("# Managed by CLV3000 SecureNet") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("nameserver ");
    out.push_str(preset.nameserver());
    out.push('\n');
    out
}

/// 没有提权手段时给用户复制到终端执行的命令（应用预设）。
pub fn manual_apply_command(path: &Path, original: &str, preset: Preset) -> String {
    format!(
        "sudo tee {target} >/dev/null <<'EOF'\n{content}EOF",
        target = sh_quote(&path.display().to_string()),
        content = resolv_conf_text(original, preset)
    )
}

/// 关闭 SecureNet 的手动命令。与提权脚本走同一套逻辑（见 [`disable_script`]），
/// 保证界面里复制的命令和点按钮实际执行的行为一致。
pub fn manual_disable_command(path: &Path) -> String {
    format!("sudo /bin/sh -c {}", sh_quote(&disable_script(path)))
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(BACKUP_SUFFIX);
    PathBuf::from(os)
}

/// 构建「应用某个预设」的提权命令。
///
/// `original` 是读取到的当前内容；`None` 表示读不到（文件不存在/无权限）。
pub fn apply_plan(
    path: &Path,
    original: Option<&str>,
    preset: Preset,
    privilege: &Privilege,
) -> Result<CommandPlan, String> {
    let target = sh_quote(&path.display().to_string());
    let backup = sh_quote(&backup_path(path).display().to_string());
    let current = original.unwrap_or("");
    let content = resolv_conf_text(current, preset);
    let display = manual_apply_command(path, current, preset);

    // 切换预设时不要覆盖原始备份：只有当前配置里混入了非 SecureNet 的 DNS
    // 时，才说明这可能是用户原来的系统配置，需要先备份。若全部是 SecureNet
    // 预设，则保留更早建立的原始备份。
    let backup_current = match status_from_content(current) {
        DnsStatus::Active { nameservers, .. } => nameservers
            .iter()
            .any(|ip| Preset::from_nameserver(ip).is_none()),
        // 混着非 SecureNet 的 DNS 时更要把原始配置存下来，关闭后才能恢复。
        DnsStatus::Mixed { .. } | DnsStatus::Disabled { .. } | DnsStatus::Unknown { .. } => true,
    };

    let mut script = String::from("set -e; ");
    if backup_current {
        script.push_str(&format!(
            "if [ -e {target} ] && [ ! -e {backup} ]; then cp -L {target} {backup}; fi; "
        ));
    }
    script.push_str(&format!(
        "printf %s {content} > {target}; chmod 644 {target}",
        content = sh_quote(&content)
    ));
    elevate(script, display, privilege)
}

/// 构建「关闭 SecureNet」的提权命令：优先恢复备份；没有备份时只删掉预设
/// nameserver，并回退到系统 `systemd-resolved` 的上游配置（如果存在）。
pub fn disable_plan(path: &Path, privilege: &Privilege) -> Result<CommandPlan, String> {
    let display = manual_disable_command(path);
    elevate(disable_script(path), display, privilege)
}

/// 关闭 SecureNet 的 shell 脚本（提权执行与手动命令共用）。
///
/// 所有路径都经 [`sh_quote`]，避免 `/etc/resolv.conf` 的临时文件路径里出现
/// 空格/引号时把脚本拆错（`tmp` 过去是手写引号，正是审计指出的隐患）。
fn disable_script(path: &Path) -> String {
    let target = sh_quote(&path.display().to_string());
    let backup = sh_quote(&backup_path(path).display().to_string());
    format!(
        "set -e; \
         if [ -s {backup} ]; then \
             cat {backup} > {target}; rm -f {backup}; \
         else \
             tmp={tmp}; \
             grep -v -E {pattern} {target} > \"$tmp\" || true; \
             if ! grep -q -E '^[[:space:]]*nameserver[[:space:]]+' \"$tmp\"; then \
                 if [ -s /run/systemd/resolve/resolv.conf ]; then \
                     cat /run/systemd/resolve/resolv.conf > \"$tmp\"; \
                 else \
                     printf 'nameserver 1.1.1.1\\n' >> \"$tmp\"; \
                 fi; \
             fi; \
             cat \"$tmp\" > {target}; rm -f \"$tmp\"; \
         fi",
        backup = backup,
        target = target,
        tmp = sh_quote(&format!("{}.clv3000.tmp", path.display())),
        pattern = sh_quote(
            r"^[[:space:]]*nameserver[[:space:]]+(223\.5\.5\.5|114\.114\.114\.119|114\.114\.114\.110)[[:space:]]*$"
        ),
    )
}

pub(crate) fn elevate(
    script: String,
    display: String,
    privilege: &Privilege,
) -> Result<CommandPlan, String> {
    if privilege.is_root {
        return Ok(CommandPlan::new(
            PathBuf::from("/bin/sh"),
            vec!["-c".to_string(), script],
            display,
        ));
    }
    match &privilege.pkexec {
        Some(pkexec) => Ok(CommandPlan::new(
            pkexec.clone(),
            // 用绝对路径：pkexec 会重置 PATH，传裸 `sh` 在部分发行版上会
            // "command not found"；即使能找到也等于把解释器交给 PATH 解析。
            vec!["/bin/sh".to_string(), "-c".to_string(), script],
            display,
        )),
        None => Err(format!(
            "Administrator privileges are required, but pkexec was not found.\n\
             Run this in a terminal:\n{display}"
        )),
    }
}

/// 在后台线程执行提权命令，失败时带上 stderr。
pub fn run_plan(plan: CommandPlan) -> Result<(), String> {
    let output = plan
        .command()
        .output()
        .map_err(|err| format!("Failed to start the DNS helper: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    // pkexec 的惯例退出码：126 = 用户取消授权，127 = 未获授权。直接报
    // "exit code 126" 对用户没有意义，明确告诉他配置没有改动。
    match output.status.code() {
        Some(126) => {
            return Err("Authorization was cancelled. SecureNet was not changed.".to_string());
        }
        Some(127) => {
            return Err("Authorization was denied. SecureNet was not changed.".to_string());
        }
        _ => {}
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        Err(format!(
            "Changing DNS failed with exit code {}",
            output.status
        ))
    } else {
        Err(format!("Changing DNS failed: {stderr}"))
    }
}

/// POSIX shell 单引号转义：单引号内部没有转义，只能闭合后拼 `\'` 再打开。
fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_use_the_required_nameservers() {
        assert_eq!(Preset::Fast.nameserver(), "223.5.5.5");
        assert_eq!(Preset::Daily.nameserver(), "114.114.114.119");
        assert_eq!(Preset::Strict.nameserver(), "114.114.114.110");
        assert_eq!(Preset::ALL.len(), 3);
    }

    #[test]
    fn status_detects_each_preset() {
        for preset in Preset::ALL {
            let content = format!("search lan\nnameserver {}\n", preset.nameserver());
            assert_eq!(
                status_from_content(&content),
                DnsStatus::Active {
                    preset,
                    nameservers: vec![preset.nameserver().to_string()],
                }
            );
        }
    }

    /// 只应用了一部分（或同时选了两个级别）时不能显示"已开启"：还有查询会
    /// 绕过 SecureNet，界面必须提示。
    #[test]
    fn mixed_nameservers_are_not_reported_as_active() {
        let status = status_from_content(&format!(
            "nameserver {}\nnameserver 8.8.8.8\n",
            Preset::Daily.nameserver()
        ));
        assert!(matches!(status, DnsStatus::Mixed { .. }));
        assert_eq!(status.active_preset(), None);

        let status = status_from_content(&format!(
            "nameserver {}\nnameserver {}\n",
            Preset::Daily.nameserver(),
            Preset::Fast.nameserver()
        ));
        assert!(matches!(status, DnsStatus::Mixed { .. }));

        // 重复的同一个预设仍是完整的。
        let status = status_from_content(&format!(
            "nameserver {0}\nnameserver {0}\n",
            Preset::Daily.nameserver()
        ));
        assert_eq!(status.active_preset(), Some(Preset::Daily));
    }

    #[test]
    fn service_report_maps_to_ui_status() {
        use crate::dnsd::{STATUS_SCHEMA, StatusReport};

        let report = |state: &str, desired: &str, nameservers: &[&str], message: Option<&str>| {
            StatusReport {
                schema: STATUS_SCHEMA,
                pid: 1,
                version: "test".to_string(),
                updated_unix: 0,
                desired: desired.to_string(),
                state: state.to_string(),
                backend: Some("systemd-resolved".to_string()),
                nameservers: nameservers.iter().map(|ip| ip.to_string()).collect(),
                pending: 0,
                message: message.map(str::to_string),
            }
        };

        assert_eq!(
            status_from_report(&report("on", "daily", &["114.114.114.119"], None)),
            DnsStatus::Active {
                preset: Preset::Daily,
                nameservers: vec!["114.114.114.119".to_string()],
            }
        );
        assert_eq!(
            status_from_report(&report("off", "off", &["8.8.8.8"], None)),
            DnsStatus::Disabled {
                nameservers: vec!["8.8.8.8".to_string()],
            }
        );
        // 服务报告冲突（例如 VPN 混入别的 DNS）必须是 Mixed，不能是 Active。
        assert!(matches!(
            status_from_report(&report(
                "conflict",
                "daily",
                &["114.114.114.119", "8.8.8.8"],
                None
            )),
            DnsStatus::Mixed { .. }
        ));
        assert!(matches!(
            status_from_report(&report("error", "daily", &[], Some("boom"))),
            DnsStatus::Unknown { message } if message == "boom"
        ));
    }

    #[test]
    fn status_is_disabled_for_other_dns() {
        let status = status_from_content("nameserver 8.8.8.8\nnameserver 1.1.1.1\n");
        assert_eq!(
            status,
            DnsStatus::Disabled {
                nameservers: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            }
        );
        assert!(status.is_disabled());
    }

    #[test]
    fn comments_and_extra_spaces_are_tolerated() {
        let content = "  nameserver   114.114.114.119   # secure\n# nameserver 8.8.8.8\n";
        assert_eq!(
            parse_nameservers(content),
            vec!["114.114.114.119".to_string()]
        );
    }

    #[test]
    fn apply_text_replaces_nameservers_but_keeps_search_and_options() {
        let original =
            "search corp.example\noptions edns0\nnameserver 10.0.0.1\nnameserver 10.0.0.2\n";
        let text = resolv_conf_text(original, Preset::Daily);
        assert!(text.contains("search corp.example"));
        assert!(text.contains("options edns0"));
        assert!(text.contains("nameserver 114.114.114.119"));
        assert!(!text.contains("10.0.0.1"));
        assert!(!text.contains("10.0.0.2"));
    }

    #[test]
    fn manual_commands_are_copyable_and_mention_the_target() {
        let apply =
            manual_apply_command(Path::new("/tmp/resolv.conf"), "search lan\n", Preset::Fast);
        assert!(apply.starts_with("sudo tee '/tmp/resolv.conf'"));
        assert!(apply.contains("nameserver 223.5.5.5"));

        let disable = manual_disable_command(Path::new("/tmp/resolv.conf"));
        assert!(disable.starts_with("sudo /bin/sh -c "));
        assert!(disable.contains("/tmp/resolv.conf.clv3000.bak"));
        // 没有备份时也必须给出可执行的回退逻辑，而不是一条注定失败的 `cp`。
        assert!(disable.contains("grep -v -E"));
        assert!(disable.contains("/run/systemd/resolve/resolv.conf"));
    }

    #[test]
    fn plan_requires_elevation_without_root_or_pkexec() {
        let privilege = Privilege {
            is_root: false,
            pkexec: None,
        };
        let err = apply_plan(
            Path::new("/tmp/resolv.conf"),
            Some("nameserver 8.8.8.8\n"),
            Preset::Fast,
            &privilege,
        )
        .expect_err("没有提权手段时必须报错并给出手动命令");
        assert!(err.contains("pkexec was not found"));
        assert!(err.contains("sudo tee '/tmp/resolv.conf'"));
    }

    #[test]
    fn plan_uses_pkexec_when_available() {
        let privilege = Privilege {
            is_root: false,
            pkexec: Some(PathBuf::from("/usr/bin/pkexec")),
        };
        let plan = apply_plan(
            Path::new("/tmp/resolv.conf"),
            Some("nameserver 8.8.8.8\n"),
            Preset::Fast,
            &privilege,
        )
        .expect("pkexec 可用时应构建命令");
        assert_eq!(plan.program, PathBuf::from("/usr/bin/pkexec"));
        assert_eq!(plan.args.first().map(String::as_str), Some("/bin/sh"));
        assert!(plan.args.iter().any(|arg| arg.contains("223.5.5.5")));
    }

    #[test]
    fn plan_runs_directly_when_already_root() {
        let privilege = Privilege {
            is_root: true,
            pkexec: None,
        };
        let plan = apply_plan(
            Path::new("/tmp/resolv.conf"),
            None,
            Preset::Strict,
            &privilege,
        )
        .expect("root 不需要 pkexec");
        assert_eq!(plan.program, PathBuf::from("/bin/sh"));
    }

    #[test]
    fn cancelled_authorization_is_reported_clearly() {
        let plan = CommandPlan::new(
            PathBuf::from("/bin/sh"),
            vec!["-c".to_string(), "exit 126".to_string()],
            "exit 126".to_string(),
        );
        let err = run_plan(plan).expect_err("退出码 126 应被视为取消");
        assert!(err.contains("cancelled"));
        assert!(err.contains("not changed"));
    }

    #[test]
    fn switching_presets_keeps_the_original_backup() {
        let privilege = Privilege {
            is_root: true,
            pkexec: None,
        };
        let active = format!("nameserver {}\n", Preset::Fast.nameserver());
        let plan = apply_plan(
            Path::new("/tmp/resolv.conf"),
            Some(&active),
            Preset::Daily,
            &privilege,
        )
        .expect("root 直接执行");
        let script = plan.args.last().expect("脚本参数");
        assert!(
            !script.contains("cp -L"),
            "当前已是 SecureNet 时不能再覆盖原始备份：{script}"
        );
    }

    #[test]
    fn mixed_nameservers_are_backed_up_before_overwriting() {
        let privilege = Privilege {
            is_root: true,
            pkexec: None,
        };
        let mixed = format!(
            "nameserver {}\nnameserver 8.8.8.8\n",
            Preset::Fast.nameserver()
        );
        let plan = apply_plan(
            Path::new("/tmp/resolv.conf"),
            Some(&mixed),
            Preset::Daily,
            &privilege,
        )
        .expect("root 直接执行");
        let script = plan.args.last().expect("脚本参数");
        assert!(
            script.contains("cp -L"),
            "混有非 SecureNet DNS 时应先备份当前配置：{script}"
        );
    }

    #[test]
    fn disabling_restores_backup_before_removing_preset_lines() {
        let privilege = Privilege {
            is_root: true,
            pkexec: None,
        };
        let plan = disable_plan(Path::new("/tmp/resolv.conf"), &privilege).expect("root 直接执行");
        let script = plan.args.last().expect("脚本参数");
        assert!(script.contains("if [ -s '/tmp/resolv.conf.clv3000.bak' ]"));
        assert!(script.contains("cat '/tmp/resolv.conf.clv3000.bak'"));
        assert!(script.contains("114\\.114\\.114\\.110"));
    }

    /// 真正在临时目录里跑一遍脚本（不碰系统 `/etc/resolv.conf`、不需要 root）：
    /// 应用 → 切级别 → 关闭，验证正向/反向都能把文件改对。
    #[test]
    fn apply_and_disable_scripts_round_trip_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!(
            "clv3000-securenet-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let path = dir.join("resolv.conf");
        let original = "search corp.example\noptions edns0\nnameserver 8.8.8.8\n";
        std::fs::write(&path, original).expect("写原始配置");

        let privilege = Privilege {
            is_root: true,
            pkexec: None,
        };
        let backup = dir.join("resolv.conf.clv3000.bak");

        run_plan(
            apply_plan(&path, Some(original), Preset::Fast, &privilege).expect("构建应用命令"),
        )
        .expect("应用 Fast");
        let fast_text = std::fs::read_to_string(&path).expect("读回配置");
        assert!(fast_text.contains("nameserver 223.5.5.5"));
        assert!(fast_text.contains("search corp.example"));
        assert!(fast_text.contains("options edns0"));

        // 切换级别：原始备份不能被 Fast 覆盖。
        run_plan(
            apply_plan(&path, Some(&fast_text), Preset::Daily, &privilege).expect("构建切换命令"),
        )
        .expect("切换到 Daily");
        let daily_text = std::fs::read_to_string(&path).expect("读回配置");
        assert!(daily_text.contains("nameserver 114.114.114.119"));
        assert!(!daily_text.contains("223.5.5.5"));
        assert_eq!(
            std::fs::read_to_string(&backup).expect("备份存在"),
            original,
            "切换级别时备份必须保持原始配置"
        );

        run_plan(disable_plan(&path, &privilege).expect("构建关闭命令")).expect("关闭 SecureNet");
        assert_eq!(std::fs::read_to_string(&path).expect("读回配置"), original);
        assert!(!backup.exists(), "恢复后应删掉备份，避免下次误用旧配置");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
