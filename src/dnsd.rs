//! SecureNet 的 root 小服务：用 `osdns` 事务化地保持系统 DNS 配置。
//!
//! 进程边界：
//! - GUI（普通用户）只做两件事：读 `/run/clv3000/dns-status.json` 展示实际状态，
//!   通过 `pkexec` 调 [`change_plan`] 安装/更新服务或写入用户选择的预设。
//! - `clv3000-dns serve` 由 systemd 以 root 常驻运行，持有 osdns 的 [`Lease`]。
//!   网络管理器 / systemd-resolved / DHCP / VPN 把 DNS 改掉时，`Enforce` 策略会
//!   rebase 后重新应用，用户"选了就一直在"。
//!
//! 为什么必须是常驻服务：osdns 的 `apply()` 返回 `Lease`，DNS 的所有权随 lease
//! 存活；进程退出（`Drop`）会 best-effort 还原。用 `pkexec` 起一个一次性进程写
//! DNS 会立刻被它自己还原，所以写操作必须由常驻进程持有。
//!
//! 配置与状态分离（和 `securenet.rs` 的老实现一致）：
//! - `/etc/clv3000/dns.toml` 是**用户意图**（`preset = "daily"`）；
//! - `/run/clv3000/dns-status.json` 是**实际状态**（后端、生效的 nameserver、
//!   冲突/错误）。UI 只信后者，所以不会出现"应用以为开着、系统其实没有"。
//!
//! 已知边界（如实告诉用户，而不是假装"全都被保护"）：
//! - 浏览器自己的 DoH、把 DNS 写死在程序里的应用、VPN 隧道内的解析都不经过
//!   系统 resolver，本服务控制不到；
//! - 后端的 `options` 行（例如 `options edns0 trust-ad`）不在 osdns 的配置模型
//!   里：用 systemd-resolved / NetworkManager 时由它们自己维护，只有直接改
//!   `/etc/resolv.conf` 的纯文件后端会丢掉这些行（保留 nameserver 与 search）。

use crate::paths;
use crate::securenet::{self, Preset, Privilege};
use crate::system_setup::{self, CommandPlan};
use osdns::{
    Capabilities, ConflictPolicy, DnsConfig, DnsManager, DnsScope, Error as OsDnsError,
    InterfaceSelector, Lease,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// systemd unit 名。`systemctl` 参数与文件名都用它。
pub const SERVICE_NAME: &str = "clv3000-dns.service";
/// osdns 的 owner 标识（反向域名）。两个应用不会互相认领对方的 journal。
pub const OWNER: &str = "dev.clv3000.dns";
/// 状态文件 schema。破坏性变更时递增，旧 GUI 会按"未知"处理。
pub const STATUS_SCHEMA: u32 = 1;

const STATUS_REFRESH: Duration = Duration::from_secs(2);
const CONFIG_POLL: Duration = Duration::from_millis(250);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(5);
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
/// 超过这个时间没更新，状态文件视为陈旧（服务卡死或 pid 被复用）。
const STALE_AFTER: Duration = Duration::from_secs(30);

/// 服务版本，写进状态文件。GUI 用它判断要不要重新安装 root 副本。
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

// ───────────────────────── 用户意图（/etc/clv3000/dns.toml） ─────────────────────────

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ConfigFile {
    /// `fast` / `daily` / `strict` / `off`。
    preset: String,
}

/// 把 `Option<Preset>` 序列化成配置文件里的稳定键。
pub fn preset_key(preset: Option<Preset>) -> &'static str {
    preset.map(Preset::key).unwrap_or("off")
}

/// 从稳定键解析预设。`off` 是合法的"关闭"。
pub fn parse_preset_key(key: &str) -> Result<Option<Preset>, String> {
    if key == "off" {
        return Ok(None);
    }
    Preset::from_key(key)
        .map(Some)
        .ok_or_else(|| format!("unknown SecureNet preset: {key}"))
}

fn config_text(preset: Option<Preset>) -> String {
    format!(
        "# Managed by CLV3000 SecureNet. Root-owned: only the privileged helper writes it.\n\
         preset = \"{}\"\n",
        preset_key(preset)
    )
}

/// 读用户意图。文件不存在 = 关闭；内容非法 = 错误（不能静默当成关闭）。
pub fn read_desired(path: &Path) -> Result<Option<Preset>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("Could not read {}: {err}", path.display())),
    };
    let parsed: ConfigFile =
        toml::from_str(&text).map_err(|err| format!("Invalid {}: {err}", path.display()))?;
    parse_preset_key(&parsed.preset)
}

/// 写用户意图。先写临时文件再 rename，服务轮询时不会读到半截 TOML。
pub fn write_desired(path: &Path, preset: Option<Preset>) -> Result<(), String> {
    write_atomic(path, config_text(preset).as_bytes(), 0o644)
        .map_err(|err| format!("Could not write {}: {err}", path.display()))
}

// ───────────────────────── 实际状态（/run/clv3000/dns-status.json） ─────────────────────────

/// 服务写给 GUI 的快照。字段保持扁平，方便 `serde_json` 与人工排查。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub schema: u32,
    pub pid: u32,
    pub version: String,
    pub updated_unix: u64,
    /// 用户意图（`fast`/`daily`/`strict`/`off`）。
    pub desired: String,
    /// `on` / `off` / `conflict` / `error`。
    pub state: String,
    pub backend: Option<String>,
    pub nameservers: Vec<String>,
    pub pending: usize,
    pub message: Option<String>,
}

impl StatusReport {
    pub fn desired_preset(&self) -> Option<Preset> {
        parse_preset_key(&self.desired).ok().flatten()
    }

    /// pid 还活着（Linux：`/proc/<pid>` 存在）。进程被 kill 后状态文件会残留，
    /// 不能只凭文件内容判断服务在运行。
    pub fn is_alive(&self) -> bool {
        Path::new("/proc").join(self.pid.to_string()).is_dir()
    }

    /// 状态是否可信：pid 活着**并且**文件近期更新过。服务每 2 秒重算一次、
    /// 最多 10 秒重写一次，所以 30 秒没更新只可能是进程卡死或 pid 被系统复用。
    pub fn is_live(&self) -> bool {
        self.is_alive() && unix_now().saturating_sub(self.updated_unix) <= STALE_AFTER.as_secs()
    }

    /// 服务连不上后端时写的占位状态：GUI 能显示真实原因，而不是"服务没跑"。
    fn error(desired: Option<Preset>, message: String) -> Self {
        Self {
            schema: STATUS_SCHEMA,
            pid: std::process::id(),
            version: version().to_string(),
            updated_unix: unix_now(),
            desired: preset_key(desired).to_string(),
            state: "error".to_string(),
            backend: None,
            nameservers: Vec::new(),
            pending: 0,
            message: Some(message),
        }
    }
}

/// 读状态文件。文件缺失/格式错误返回 `None`（GUI 会退回直接读 resolv.conf）。
pub fn read_status(path: &Path) -> Option<StatusReport> {
    let text = std::fs::read_to_string(path).ok()?;
    let report: StatusReport = serde_json::from_str(&text).ok()?;
    (report.schema == STATUS_SCHEMA).then_some(report)
}

fn write_status(path: &Path, report: &StatusReport) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(report).map_err(|err| err.to_string())?;
    write_atomic(path, &text, 0o644)
        .map_err(|err| format!("Could not write {}: {err}", path.display()))
}

// ───────────────────────── systemd unit 与安装脚本 ─────────────────────────

/// 生成 unit。`Restart=always`：服务崩溃/被 kill 后 systemd 会把它拉起来，
/// 从而继续持有 lease；`RuntimeDirectory` 提供 `/run/clv3000`。
pub fn unit_text(binary: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=CLV3000 SecureNet DNS manager\n\
         Documentation=man:resolv.conf(5)\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={binary} serve\n\
         Restart=always\n\
         RestartSec=2\n\
         UMask=0022\n\
         NoNewPrivileges=yes\n\
         RuntimeDirectory=clv3000\n\
         RuntimeDirectoryMode=0755\n\
         StandardOutput=null\n\
         StandardError=append:{log}\n\
         OOMScoreAdjust=-200\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        binary = binary.display(),
        log = paths::dns_log().display(),
    )
}

/// 安装/更新服务并立刻应用某个预设（`None` = 关闭）。
///
/// 安装脚本以 root 运行，所以 `binary_src` 必须先经
/// [`system_setup::verify_install_source`] 校验；这里只负责生成文本。
pub fn install_script(binary_src: &Path, preset: Option<Preset>) -> String {
    let mut script = String::from("set -e\n");
    script.push_str(
        "/usr/bin/install -d -m 0755 /etc/clv3000 /var/log/clv3000 /usr/lib/clv3000\n\
         /usr/bin/install -d -m 0700 /var/lib/clv3000\n",
    );
    // 先停旧服务（首次安装时它不存在）。不停的话，旧进程会在下面几个文件
    // 之间轮询，可能拿老版本写进 resolv.conf 的预设当作 osdns 的基线。
    script.push_str(&format!(
        "/usr/bin/systemctl stop {SERVICE_NAME} >/dev/null 2>&1 || true\n"
    ));
    // 老版本直接改 `/etc/resolv.conf` 时留下的备份：先还原，再让 osdns 以
    // 真正的系统原始配置为基线。否则 osdns 快照到的是老版本写入的预设 DNS，
    // 用户之后再关闭 SecureNet 就还原不回原来的网络 DNS 了。
    let legacy_backup = securenet::backup_path(Path::new(securenet::DEFAULT_RESOLV_CONF))
        .display()
        .to_string();
    script.push_str(&format!(
        "if [ -s {backup} ]; then cat {backup} > {target}; rm -f {backup}; fi\n",
        backup = sh_quote(&legacy_backup),
        target = sh_quote(securenet::DEFAULT_RESOLV_CONF),
    ));
    // 先写 .new 再 rename：旧服务可能正从目标路径执行，直接覆盖会 Text file busy。
    script.push_str(&format!(
        "/usr/bin/install -m 0755 -o root -g root {src} {dst}.new\n\
         /usr/bin/mv -f {dst}.new {dst}\n",
        src = sh_quote(&binary_src.display().to_string()),
        dst = sh_quote(&paths::dns_binary().display().to_string()),
    ));
    script.push_str(&format!(
        "/usr/bin/touch {log}\n\
         /usr/bin/chmod 0644 {log}\n\
         /usr/bin/chown root:root {log}\n",
        log = sh_quote(&paths::dns_log().display().to_string()),
    ));
    // 用户意图 + unit 都是 root 文件；内容来自固定枚举与常量，不含用户输入。
    script.push_str(&crate::realtime_service::write_file_script(
        &paths::dns_config(),
        config_text(preset).as_bytes(),
    ));
    script.push_str(&crate::realtime_service::write_file_script(
        &paths::dns_service_unit(),
        unit_text(&paths::dns_binary()).as_bytes(),
    ));
    script.push_str("/usr/bin/systemctl daemon-reload\n");
    script.push_str(&format!(
        "/usr/bin/systemctl enable {SERVICE_NAME} >/dev/null\n\
         /usr/bin/systemctl restart {SERVICE_NAME}\n"
    ));
    // Type=simple 的 restart 在 exec 后立刻返回；等状态文件确认真正生效，
    // 避免 GUI 的 op 完成时读到上一帧的状态。
    script.push_str(&format!(
        "{} wait {} >/dev/null 2>&1 || true\n",
        sh_quote(&paths::dns_binary().display().to_string()),
        preset_key(preset)
    ));
    script
}

/// GUI 侧判断"是否需要安装/升级服务"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicePlanKind {
    /// 服务已安装、版本一致：只需 `set`。
    Set,
    /// 首次使用或二进制版本变化：复制 root 副本 + 写 unit + 启动。
    Install,
}

/// 纯决策函数，便于单测（不碰文件系统）。
pub fn plan_kind(installed: bool, version_matches: bool) -> ServicePlanKind {
    if installed && version_matches {
        ServicePlanKind::Set
    } else {
        ServicePlanKind::Install
    }
}

/// systemd 是否可用。复用实时防护的判断：`/run/systemd/system` 是 PID 1 的
/// 标志，也比 `systemctl --version` 便宜。
pub fn supported() -> bool {
    crate::realtime_service::supported()
}

/// 服务是否已安装（运行期安装到 `/etc/systemd/system`，打包也可能放
/// `/usr/lib/systemd/system`）。
pub fn installed() -> bool {
    [
        paths::dns_service_unit(),
        PathBuf::from("/usr/lib/systemd/system").join(SERVICE_NAME),
        PathBuf::from("/lib/systemd/system").join(SERVICE_NAME),
    ]
    .iter()
    .any(|path| path.is_file())
}

/// 当前状态文件里的版本是否与 GUI 一致。服务没在跑时返回 false，GUI 会重装
/// （复制一份新的 root 副本并重启），这比继续用旧二进制更可靠。
pub fn version_matches() -> bool {
    read_status(&paths::dns_status())
        .filter(StatusReport::is_live)
        .is_some_and(|report| report.version == version())
}

/// 构建"写入预设"的提权命令（服务已安装时）。
pub fn set_plan(preset: Option<Preset>, privilege: &Privilege) -> Result<CommandPlan, String> {
    let binary = paths::dns_binary();
    if !binary.is_file() {
        return Err(format!(
            "SecureNet service binary is missing: {}",
            binary.display()
        ));
    }
    let key = preset_key(preset);
    let display = format!("sudo {} set {key}", binary.display());
    if privilege.is_root {
        return Ok(CommandPlan::new(
            binary,
            vec!["set".to_string(), key.to_string()],
            display,
        ));
    }
    match &privilege.pkexec {
        Some(pkexec) => Ok(CommandPlan::new(
            pkexec.clone(),
            vec![
                binary.display().to_string(),
                "set".to_string(),
                key.to_string(),
            ],
            display,
        )),
        None => Err(format!(
            "Administrator privileges are required, but pkexec was not found.\n\
             Run this in a terminal:\n{display}"
        )),
    }
}

/// 构建"安装/升级 + 应用预设"的提权命令。
pub fn install_plan(
    binary_src: &Path,
    preset: Option<Preset>,
    privilege: &Privilege,
) -> Result<CommandPlan, String> {
    system_setup::verify_install_source(binary_src, "DNS service")?;
    let script = install_script(binary_src, preset);
    let display = format!("sudo /bin/sh -c {}", sh_quote(&script));
    securenet::elevate(script, display, privilege)
}

/// 供 `SecureNetState` 在没有 pkexec 时展示的可复制命令。
pub fn manual_command(preset: Option<Preset>) -> String {
    let key = preset_key(preset);
    if installed() {
        format!("sudo {} set {key}", paths::dns_binary().display())
    } else {
        let src = crate::paths::exe_dir().join("clv3000-dns");
        format!(
            "sudo /bin/sh -c {}",
            sh_quote(&install_script(&src, preset))
        )
    }
}

/// GUI 的统一入口：决定用服务还是退回老的直接写文件逻辑。
///
/// 返回 `Ok(None)` 表示"当前环境没有 systemd，调用方应使用 legacy 路径"。
pub fn change_plan(
    preset: Option<Preset>,
    privilege: &Privilege,
) -> Result<Option<CommandPlan>, String> {
    if !crate::realtime_service::supported() {
        return Ok(None);
    }
    // 关闭且服务从未安装过：可能只是老版本写进 resolv.conf 的预设，
    // 交给 legacy 的 disable 逻辑处理，别为了关闭去装一个服务。
    if preset.is_none() && !installed() {
        return Ok(None);
    }
    let source = crate::paths::exe_dir().join("clv3000-dns");
    let installed = installed() && paths::dns_binary().is_file();
    match plan_kind(installed, version_matches()) {
        ServicePlanKind::Set => set_plan(preset, privilege).map(Some),
        ServicePlanKind::Install => {
            if !source.is_file() {
                return Err(format!(
                    "SecureNet service binary is missing: {} (run `cargo build --bins` first)",
                    source.display()
                ));
            }
            install_plan(&source, preset, privilege).map(Some)
        }
    }
}

// ───────────────────────── 常驻服务 ─────────────────────────

/// 持有 osdns lease 的状态机。把"读期望 / 应用 / 恢复 / 出状态"拆开，
/// 方便用 osdns 的 fake backend 做无 root 单测。
pub struct DnsService {
    manager: DnsManager,
    scope: DnsScope,
    caps: Capabilities,
    lease: Option<Lease>,
    desired: Option<Preset>,
}

impl DnsService {
    /// 用 osdns 选择当前系统真正拥有 DNS 的后端。优先 `Enforce`；后端不支持
    /// 变更通知时退回 `Cooperative`（功能仍在，只是不会自动对抗外部修改）。
    pub fn connect() -> Result<Self, String> {
        let state_dir = paths::dns_state_dir();
        let base = || {
            DnsManager::builder()
                .owner(OWNER)
                .state_dir(&state_dir)
                .lock_timeout(Duration::from_secs(3))
        };
        let cooperative = base().build().map_err(|err| err.to_string())?;
        let caps = cooperative.capabilities().map_err(|err| err.to_string())?;
        let manager = if caps.watch {
            match base().conflict_policy(ConflictPolicy::Enforce).build() {
                Ok(manager) => manager,
                Err(err) => {
                    // 不影响可用性：Cooperative 仍会应用配置，只是外部修改后
                    // 需要 UI 报冲突，而不是自动重放。
                    eprintln!("clv3000-dns: Enforce unavailable, using Cooperative: {err}");
                    cooperative
                }
            }
        } else {
            cooperative
        };
        Self::from_manager(manager)
    }

    pub fn from_manager(manager: DnsManager) -> Result<Self, String> {
        let caps = manager.capabilities().map_err(|err| err.to_string())?;
        let scope = if caps.per_interface_dns {
            DnsScope::Interface(InterfaceSelector::Default)
        } else {
            DnsScope::Global
        };
        Ok(Self {
            manager,
            scope,
            caps,
            lease: None,
            desired: None,
        })
    }

    pub fn manager(&self) -> &DnsManager {
        &self.manager
    }

    pub fn desired(&self) -> Option<Preset> {
        self.desired
    }

    pub fn nameservers(&self) -> Vec<String> {
        self.snapshot_names().unwrap_or_default()
    }

    fn snapshot_names(&self) -> Result<Vec<String>, String> {
        self.manager
            .snapshot(&self.scope)
            .map(|snapshot| {
                snapshot
                    .nameservers()
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .map_err(|err| err.to_string())
    }

    fn config_for(&self, preset: Preset) -> Result<DnsConfig, String> {
        let ip: IpAddr = preset
            .nameserver()
            .parse()
            .map_err(|err| format!("invalid preset address {}: {err}", preset.nameserver()))?;
        let mut builder = DnsConfig::builder(self.scope.clone()).nameserver(ip);
        // 保留搜索域：企业/校园网的短主机名依赖它，换 DNS 不该把网络弄坏。
        if let Ok(snapshot) = self.manager.snapshot(&self.scope) {
            for domain in snapshot.search_domains() {
                builder = builder.search_domain(domain.as_str());
            }
        }
        // 让这个链路成为默认解析路径，否则 VPN/第二个网卡可能把查询带走。
        if matches!(&self.scope, DnsScope::Interface(_)) && self.caps.default_route {
            builder = builder.default_route(true);
        }
        let config = builder.build().map_err(|err| err.to_string())?;
        self.manager
            .validate(&config)
            .map_err(|err| err.to_string())?;
        Ok(config)
    }

    /// 把服务推进到 `desired`。幂等：已经是目标状态时不做多余的系统调用。
    pub fn set_desired(&mut self, desired: Option<Preset>) -> Result<(), String> {
        if self.desired == desired && self.lease.is_some() == desired.is_some() {
            return Ok(());
        }
        self.apply(desired)
    }

    /// 重新应用当前意图。用户在界面上重新点同一个级别时用：Enforce 的观察
    /// 万一断了（D-Bus 重连、休眠唤醒），配置会停在"冲突"；重新写一遍比让
    /// 用户先切到别的级别再切回来更符合直觉。
    pub fn reapply(&mut self) -> Result<(), String> {
        self.apply(self.desired)
    }

    fn apply(&mut self, desired: Option<Preset>) -> Result<(), String> {
        match desired {
            None => self.restore_lease()?,
            Some(preset) => {
                let config = self.config_for(preset)?;
                match self.lease.take() {
                    None => {
                        self.lease = Some(self.manager.apply(&config).map_err(osdns_error)?);
                    }
                    Some(lease) => match lease.update(&config) {
                        Ok(()) => self.lease = Some(lease),
                        Err(err) if rebind_needed(&err) => {
                            // 目标资源变了（换网卡）或外部改动已无法安全更新：
                            // 恢复旧 lease（失败就放弃），再在新基线上重新 apply。
                            if let Err(failure) = lease.restore() {
                                eprintln!(
                                    "clv3000-dns: restore before rebind failed: {}",
                                    failure.error
                                );
                                let _ = failure.lease.abandon();
                            }
                            self.lease = Some(self.manager.apply(&config).map_err(osdns_error)?);
                        }
                        Err(err) => {
                            self.lease = Some(lease);
                            return Err(osdns_error(err));
                        }
                    },
                }
                if self.caps.cache_flush {
                    // 切预设后旧答案可能还在缓存里，flush 失败不影响配置。
                    let _ = self.manager.flush_cache();
                }
            }
        }
        self.desired = desired;
        Ok(())
    }

    fn restore_lease(&mut self) -> Result<(), String> {
        let Some(lease) = self.lease.take() else {
            return Ok(());
        };
        match lease.restore() {
            Ok(()) => {}
            Err(failure) if failure.error.is_external_modification() => {
                // 别人后来改过 DNS：不要用旧快照覆盖它，只清掉我们的 journal。
                failure
                    .lease
                    .abandon()
                    .map_err(|failure| osdns_error(failure.error))?;
            }
            Err(failure) => return Err(osdns_error(failure.error)),
        }
        if self.caps.cache_flush {
            let _ = self.manager.flush_cache();
        }
        Ok(())
    }

    /// 组装状态快照。`error` 为最近一次应用失败的原因（成功后清空）。
    /// 读不到系统状态本身也算错误——不能拿"读失败"冒充 `off`。
    pub fn report(&self, error: Option<&str>) -> StatusReport {
        let (nameservers, snapshot_error) = match self.snapshot_names() {
            Ok(nameservers) => (nameservers, None),
            Err(err) => (Vec::new(), Some(err)),
        };
        let message = error.map(str::to_string).or(snapshot_error);
        let state = classify(self.desired, &nameservers, message.as_deref());
        StatusReport {
            schema: STATUS_SCHEMA,
            pid: std::process::id(),
            version: version().to_string(),
            updated_unix: unix_now(),
            desired: preset_key(self.desired).to_string(),
            state: state.to_string(),
            backend: Some(self.caps.backend.to_string()),
            nameservers,
            pending: self.manager.pending_reconciliation().len(),
            message,
        }
    }
}

/// 状态分类：
/// - `on`：所有 nameserver 都恰好是目标预设；
/// - `conflict`：目标预设生效了，但还混着别的 nameserver（VPN/DHCP），部分
///   查询会绕过 SecureNet —— 不能显示成"已开启"；
/// - `error`：目标预设根本不在生效列表里（apply 没落到系统上），需要重试/报错。
fn classify(desired: Option<Preset>, nameservers: &[String], error: Option<&str>) -> &'static str {
    if error.is_some() {
        return "error";
    }
    match desired {
        None => "off",
        Some(preset) => {
            if !nameservers.iter().any(|ip| ip == preset.nameserver()) {
                "error"
            } else if nameservers.len() == 1 {
                "on"
            } else {
                "conflict"
            }
        }
    }
}

fn osdns_error(err: OsDnsError) -> String {
    err.to_string()
}

/// `lease.update` 失败后是否值得"恢复旧 lease + 重新 apply"。
fn rebind_needed(err: &OsDnsError) -> bool {
    if err.is_external_modification() {
        return true;
    }
    matches!(
        err,
        OsDnsError::UpdateRequiresRebind { .. }
            | OsDnsError::ResourceGone { .. }
            | OsDnsError::ResourceIdentity { .. }
            | OsDnsError::Conflict { .. }
            | OsDnsError::Timeout { .. }
    )
}

/// 连接 osdns 后端。失败时写一份 `error` 状态并重试，**不退出**：
/// 退出只会让 systemd 反复重启，GUI 也拿不到可诊断的原因（错误状态里带着
/// pid，进程一退 GUI 就把它当成陈旧文件了）。D-Bus 晚启动、resolv.conf 被
/// 别的组件临时接管都会自愈。
fn connect_or_wait(config_path: &Path, status_path: &Path) -> DnsService {
    let mut logged = false;
    loop {
        match DnsService::connect() {
            Ok(service) => {
                if logged {
                    eprintln!("clv3000-dns: DNS backend is available again");
                }
                return service;
            }
            Err(err) => {
                if !logged {
                    eprintln!("clv3000-dns: cannot use the system DNS backend: {err}");
                    logged = true;
                }
                let desired = read_desired(config_path).ok().flatten();
                let _ = write_status(status_path, &StatusReport::error(desired, err));
                std::thread::sleep(RETRY_AFTER_ERROR);
            }
        }
    }
}

/// systemd 入口。永远不返回（除非致命错误）；应用失败不会退出进程，
/// 而是写进状态文件、5 秒后重试——退出只会让 systemd 反复重启，掩盖问题。
pub fn serve() -> Result<(), String> {
    require_root("serve")?;
    let config_path = paths::dns_config();
    let status_path = paths::dns_status();

    let mut service = connect_or_wait(&config_path, &status_path);
    // 上次崩溃留下的 journal：能安全还原的还原，拿不准的留在原地等人工处理。
    match service.manager().recover_stale() {
        Ok(outcomes) => {
            for outcome in outcomes {
                eprintln!("clv3000-dns: recovered stale journal: {outcome:?}");
            }
        }
        Err(err) => eprintln!("clv3000-dns: stale journal recovery failed: {err}"),
    }

    let mut last_error: Option<String> = None;
    let mut retry_at = Instant::now();
    let mut next_snapshot = Instant::now();
    let mut last_status_key: Option<StatusReport> = None;
    let mut last_status_write: Option<Instant> = None;
    let mut last_config_mtime = config_mtime(&config_path);

    loop {
        let now = Instant::now();
        // `set` 每次都会重写文件（即使预设没变），mtime 变化就是用户重新点了
        // 同一个级别的信号：强制重新应用，而不是因为"意图没变"而静默跳过。
        let mtime = config_mtime(&config_path);
        let touched = mtime != last_config_mtime;
        last_config_mtime = mtime;

        match read_desired(&config_path) {
            Ok(desired) => {
                // 文件读成功且服务已在目标状态：之前"读配置失败"的错误可以清掉。
                if service.desired() == desired {
                    last_error = None;
                }
                let changed = desired != service.desired();
                let force = touched && !changed;
                if (changed || force) && (force || now >= retry_at) {
                    let result = if changed {
                        service.set_desired(desired)
                    } else {
                        service.reapply()
                    };
                    match result {
                        Ok(()) => last_error = None,
                        Err(err) => {
                            eprintln!(
                                "clv3000-dns: failed to apply {}: {err}",
                                preset_key(desired)
                            );
                            last_error = Some(err);
                            retry_at = Instant::now() + RETRY_AFTER_ERROR;
                        }
                    }
                    next_snapshot = Instant::now();
                }
            }
            Err(err) => last_error = Some(err),
        }

        if now >= next_snapshot {
            let report = service.report(last_error.as_deref());
            let mut key = report.clone();
            key.updated_unix = 0;
            // 内容没变就不再写盘；但至少每 10 秒刷新一次 `updated_unix`，
            // 否则 GUI 会把还活着的服务当成陈旧状态。
            let due = last_status_write.is_none_or(|at| at.elapsed() > STATUS_REFRESH * 5);
            if last_status_key.as_ref() != Some(&key) || due {
                if let Err(err) = write_status(&status_path, &report) {
                    eprintln!("clv3000-dns: {err}");
                } else {
                    last_status_key = Some(key);
                    last_status_write = Some(Instant::now());
                }
            }
            next_snapshot = Instant::now() + STATUS_REFRESH;
        }

        std::thread::sleep(CONFIG_POLL);
    }
}

// ───────────────────────── CLI（由 systemd / pkexec 调用） ─────────────────────────

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match command {
        "serve" => serve(),
        "set" => {
            let key = args
                .get(1)
                .ok_or_else(|| format!("missing preset\n{}", usage()))?;
            let preset = parse_preset_key(key)?;
            set_and_wait(preset)
        }
        "wait" => {
            let key = args
                .get(1)
                .ok_or_else(|| format!("missing preset\n{}", usage()))?;
            let preset = parse_preset_key(key)?;
            wait_for(preset, WAIT_TIMEOUT)
        }
        "status" => match read_status(&paths::dns_status()).filter(StatusReport::is_live) {
            Some(report) => {
                let text = serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?;
                println!("{text}");
                Ok(())
            }
            None => Err("SecureNet DNS service is not running.".to_string()),
        },
        "recover" => recover(),
        "--version" | "version" => {
            println!("clv3000-dns {}", version());
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown command: {other}\n{}", usage())),
    }
}

fn usage() -> String {
    "usage: clv3000-dns <serve|set <fast|daily|strict|off>|wait <preset>|status|recover>\n\
     \n\
     serve    run the root service (systemd)\n\
     set      persist the user's choice and wait until it is applied\n\
     wait     wait for the running service to reach a preset (used by install)\n\
     status   print the current status snapshot (not installed: exits non-zero)\n\
     recover  restore DNS left behind by a crashed service (root)"
        .to_string()
}

fn require_root(command: &str) -> Result<(), String> {
    if system_setup::is_root() {
        Ok(())
    } else {
        Err(format!("clv3000-dns {command} must run as root"))
    }
}

fn set_and_wait(preset: Option<Preset>) -> Result<(), String> {
    require_root("set")?;
    read_status(&paths::dns_status())
        .filter(StatusReport::is_live)
        .ok_or_else(|| {
            "SecureNet DNS service is not running. Re-enable SecureNet in the app to \
             reinstall it."
                .to_string()
        })?;
    write_desired(&paths::dns_config(), preset)?;
    wait_for(preset, WAIT_TIMEOUT)
}

fn wait_for(preset: Option<Preset>, timeout: Duration) -> Result<(), String> {
    wait_for_status(&paths::dns_status(), preset, timeout)
}

fn wait_for_status(
    status_path: &Path,
    preset: Option<Preset>,
    timeout: Duration,
) -> Result<(), String> {
    let expected = preset_key(preset);
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(report) = read_status(status_path) {
            if !report.is_live() {
                return Err("SecureNet DNS service stopped unexpectedly.".to_string());
            }
            if report.desired == expected {
                match report.state.as_str() {
                    "on" if preset.is_some() => return Ok(()),
                    "off" if preset.is_none() => return Ok(()),
                    // 预设已生效但混着 VPN/DHCP 的 nameserver：这是环境的
                    // 限制，不是本次写入失败。界面会用状态文件如实显示"部分
                    // 生效"，这里不该让用户等 5 秒再收到一个误导性的超时。
                    "conflict" if preset.is_some() => return Ok(()),
                    "error" => {
                        return Err(report.message.unwrap_or_else(|| {
                            "SecureNet could not apply the DNS change.".to_string()
                        }));
                    }
                    _ => {}
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for SecureNet to apply {expected}."
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn recover() -> Result<(), String> {
    require_root("recover")?;
    let manager = DnsManager::builder()
        .owner(OWNER)
        .state_dir(paths::dns_state_dir())
        .lock_timeout(Duration::from_secs(2))
        .build()
        .map_err(|err| err.to_string())?;
    let outcomes = manager.recover_stale().map_err(|err| err.to_string())?;
    if outcomes.is_empty() {
        println!("nothing to recover");
    } else {
        for outcome in outcomes {
            println!("{outcome:?}");
        }
    }
    Ok(())
}

// ───────────────────────── 小工具 ─────────────────────────

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

/// 配置文件最近一次写入时间。`set` 通过重写文件表达"重新应用"的意图。
fn config_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let dir = path.parent().unwrap_or_else(|| Path::new("/"));
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        path.extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("tmp"),
        std::process::id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use osdns::testing::{FakeDns, manager_for_testing};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "clv3000-dnsd-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        // osdns 拒绝在 group/other 可写的父目录里创建私有 journal（防止同机
        // 其他用户替换目录）。测试机的 umask 可能是 0002，显式收紧到 0700。
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("private temp dir");
        }
        dir
    }

    #[test]
    fn preset_keys_round_trip() {
        for preset in Preset::ALL {
            assert_eq!(parse_preset_key(preset.key()).unwrap(), Some(preset));
        }
        assert_eq!(parse_preset_key("off").unwrap(), None);
        assert!(parse_preset_key("bogus").is_err());
    }

    #[test]
    fn config_file_round_trip_and_rejects_garbage() {
        let dir = temp_dir("config");
        let path = dir.join("dns.toml");
        assert_eq!(read_desired(&path).unwrap(), None, "missing file = off");

        write_desired(&path, Some(Preset::Daily)).unwrap();
        assert_eq!(read_desired(&path).unwrap(), Some(Preset::Daily));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("preset = \"daily\""), "{text}");

        write_desired(&path, None).unwrap();
        assert_eq!(read_desired(&path).unwrap(), None);

        std::fs::write(&path, "preset = \"nope\"\n").unwrap();
        assert!(read_desired(&path).is_err());
        std::fs::write(&path, "not toml").unwrap();
        assert!(read_desired(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_file_round_trip() {
        let dir = temp_dir("status");
        let path = dir.join("status.json");
        let report = StatusReport {
            schema: STATUS_SCHEMA,
            pid: std::process::id(),
            version: version().to_string(),
            updated_unix: unix_now(),
            desired: "daily".to_string(),
            state: "on".to_string(),
            backend: Some("systemd-resolved".to_string()),
            nameservers: vec!["114.114.114.119".to_string()],
            pending: 0,
            message: None,
        };
        write_status(&path, &report).unwrap();
        assert_eq!(read_status(&path), Some(report));
        assert!(read_status(&path).unwrap().is_alive());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wait_for_reports_applied_conflict_and_error_states() {
        let dir = temp_dir("wait");
        let path = dir.join("status.json");
        let write = |state: &str, desired: &str, message: Option<&str>| {
            write_status(
                &path,
                &StatusReport {
                    schema: STATUS_SCHEMA,
                    pid: std::process::id(),
                    version: version().to_string(),
                    updated_unix: unix_now(),
                    desired: desired.to_string(),
                    state: state.to_string(),
                    backend: None,
                    nameservers: vec!["114.114.114.119".to_string()],
                    pending: 0,
                    message: message.map(str::to_string),
                },
            )
            .unwrap();
        };

        write("on", "daily", None);
        wait_for_status(&path, Some(Preset::Daily), Duration::from_millis(50)).expect("applied");

        // 部分生效（VPN/DHCP 混入）算写入成功：界面会单独解释绕过风险。
        write("conflict", "daily", None);
        wait_for_status(&path, Some(Preset::Daily), Duration::from_millis(50))
            .expect("partial apply must not time out");

        write("error", "daily", Some("boom"));
        let err = wait_for_status(&path, Some(Preset::Daily), Duration::from_millis(50))
            .expect_err("error state must fail");
        assert_eq!(err, "boom");

        // 旧状态（desired 不匹配）不能被当成成功。
        write("on", "strict", None);
        let err = wait_for_status(&path, Some(Preset::Daily), Duration::from_millis(10))
            .expect_err("stale intent must time out");
        assert!(err.contains("Timed out"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_status_is_not_live() {
        let report = StatusReport {
            schema: STATUS_SCHEMA,
            pid: std::process::id(),
            version: version().to_string(),
            updated_unix: unix_now() - 3600,
            desired: "off".to_string(),
            state: "off".to_string(),
            backend: None,
            nameservers: Vec::new(),
            pending: 0,
            message: None,
        };
        assert!(report.is_alive(), "pid 本身存在");
        assert!(!report.is_live(), "一小时没更新的状态文件不能当成服务在跑");
    }

    #[test]
    fn old_schema_is_ignored() {
        let dir = temp_dir("schema");
        let path = dir.join("status.json");
        let mut report = StatusReport {
            schema: STATUS_SCHEMA,
            pid: 1,
            version: version().to_string(),
            updated_unix: 0,
            desired: "off".to_string(),
            state: "off".to_string(),
            backend: None,
            nameservers: Vec::new(),
            pending: 0,
            message: None,
        };
        report.schema = STATUS_SCHEMA + 1;
        std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        assert_eq!(read_status(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_kind_installs_on_first_use_and_version_change() {
        assert_eq!(
            plan_kind(false, false),
            ServicePlanKind::Install,
            "first use must install"
        );
        assert_eq!(
            plan_kind(true, false),
            ServicePlanKind::Install,
            "version change must reinstall"
        );
        assert_eq!(plan_kind(true, true), ServicePlanKind::Set);
    }

    #[test]
    fn unit_restarts_and_uses_the_root_binary() {
        let unit = unit_text(Path::new("/usr/lib/clv3000/clv3000-dns"));
        assert!(unit.contains("ExecStart=/usr/lib/clv3000/clv3000-dns serve"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("RuntimeDirectory=clv3000"));
    }

    #[test]
    fn install_script_writes_root_owned_config_and_unit() {
        let script = install_script(Path::new("/opt/clv3000-dns"), Some(Preset::Strict));
        assert!(script.contains("install -m 0755 -o root -g root '/opt/clv3000-dns'"));
        assert!(script.contains("/usr/lib/clv3000/clv3000-dns"));
        assert!(script.contains(".new"));
        // 配置内容经 base64 嵌入（`printf | base64 -d >`），避免 shell 解释。
        assert!(
            script.contains("/etc/clv3000/dns.toml"),
            "config path missing:\n{script}"
        );
        assert!(script.contains("base64 -d > /etc/clv3000/dns.toml"));
        assert!(script.contains("/etc/systemd/system/clv3000-dns.service"));
        assert!(script.contains("systemctl enable clv3000-dns.service"));
        assert!(script.contains("systemctl restart clv3000-dns.service"));
        assert!(script.contains("wait strict"));
        // 老版本改 resolv.conf 留下的备份必须先还原，否则 osdns 会把"预设 DNS"
        // 当成用户原始配置，关闭 SecureNet 时还原不回去。
        assert!(
            script.contains("/etc/resolv.conf.clv3000.bak"),
            "必须迁移老版本的 resolv.conf 备份:\n{script}"
        );
    }

    /// 生成的安装脚本会以 root 执行，语法错误等于"开启 SecureNet 失败"。
    /// `sh -n` 只做语法检查，不执行任何命令、不需要 root。
    #[test]
    fn install_script_is_valid_posix_shell() {
        let script = install_script(Path::new("/usr/bin/clv3000-dns"), Some(Preset::Daily));
        let mut child = std::process::Command::new("sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("sh 应当存在");
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(script.as_bytes())
                .expect("写入脚本");
        }
        let status = child.wait().expect("等待 sh -n");
        assert!(
            status.success(),
            "安装脚本必须是合法的 POSIX shell:\n{script}"
        );
    }

    #[test]
    fn service_state_machine_applies_switches_and_restores() {
        let dir = temp_dir("lease");
        let fake = FakeDns::new();
        let manager = manager_for_testing(OWNER, &dir.join("state"), &fake, Duration::from_secs(2))
            .expect("fake manager");
        let mut service = DnsService::from_manager(manager).expect("service");

        assert_eq!(service.desired(), None);
        service
            .set_desired(Some(Preset::Daily))
            .expect("apply daily");
        assert_eq!(service.nameservers(), vec!["114.114.114.119"]);
        let report = service.report(None);
        assert_eq!(report.state, "on");
        assert_eq!(report.desired, "daily");

        service
            .set_desired(Some(Preset::Strict))
            .expect("switch strict");
        assert_eq!(service.nameservers(), vec!["114.114.114.110"]);

        // 同一个预设重复设置不应报错，也不应丢掉 lease。
        service.set_desired(Some(Preset::Strict)).expect("noop");

        // 用户重新点同一个级别：强制重放，不改变结果。
        service.reapply().expect("reapply");
        assert_eq!(service.nameservers(), vec!["114.114.114.110"]);
        assert_eq!(service.report(None).state, "on");

        service.set_desired(None).expect("disable");
        assert!(service.nameservers().is_empty());
        assert_eq!(service.report(None).state, "off");

        drop(service);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_nameservers_are_reported_as_conflict_not_on() {
        let daily = vec!["114.114.114.119".to_string()];
        assert_eq!(classify(Some(Preset::Daily), &daily, None), "on");
        assert_eq!(
            classify(
                Some(Preset::Daily),
                &["114.114.114.119".to_string(), "8.8.8.8".to_string()],
                None
            ),
            "conflict",
            "VPN/DHCP 混入的 nameserver 不能被显示成已开启"
        );
        assert_eq!(classify(None, &daily, None), "off");
        assert_eq!(classify(Some(Preset::Daily), &daily, Some("boom")), "error");
        // apply 声称成功但系统上根本没有目标预设：必须报错，不能当成冲突。
        assert_eq!(
            classify(Some(Preset::Daily), &["8.8.8.8".to_string()], None),
            "error"
        );
        assert_eq!(
            classify(Some(Preset::Daily), &[], None),
            "error",
            "快照为空说明没有生效"
        );
    }
}
