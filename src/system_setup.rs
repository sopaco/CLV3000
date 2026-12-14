//! Linux 系统级 ClamAV 支持：apt 安装、管理员提权与 `clamav-freshclam` 服务检测。
//!
//! 本模块只负责「怎么调系统命令」，不碰 UI。命令统一用 [`CommandPlan`] 描述，
//! 便于单测断言而不真正执行；实际执行由后台线程完成。
//!
//! 安装策略（用户 2026-12 明确要求）：
//! - Debian/Ubuntu 上通过 `apt-get` 安装发行版包：基础组件是 `clamav` 与
//!   `clamav-freshclam`；启用快速扫描或实时监控时再加上 `clamav-daemon`
//!   （提供 `clamd` / `clamdscan` / `clamonacc`）。缺什么装什么，不整包重装；
//! - GUI 里用 `pkexec` 弹出系统授权框完成提权（已是 root 时直接执行）；
//! - 更新病毒库优先走系统的 `clamav-freshclam` 服务，避免与常驻守护进程抢
//!   `/var/lib/clamav` 的锁。

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;

/// 扫描器包名。
pub const CLAMSCAN_PACKAGE: &str = "clamav";
/// 病毒库更新器包名（提供 `/usr/bin/freshclam` 与 `clamav-freshclam` 服务）。
pub const FRESHCLAM_PACKAGE: &str = "clamav-freshclam";
/// 守护进程包名：提供 `clamd` / `clamdscan`（快速扫描）与 `clamonacc`（实时监控）。
pub const DAEMON_PACKAGE: &str = "clamav-daemon";

/// 当前配置需要哪些**可选**组件。基础组件（扫描器 + 更新器）始终必需。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needs {
    /// 快速扫描优先走常驻 clamd（`scan_options.use_clamd`）。
    pub daemon: bool,
    /// 实时监控（`realtime.enabled`）。
    pub realtime: bool,
}

#[cfg(test)]
impl Needs {
    /// 只要求基础组件（不启用加速/实时监控）。
    pub const BASE: Needs = Needs {
        daemon: false,
        realtime: false,
    };
    /// 所有组件都必需。
    pub const ALL: Needs = Needs {
        daemon: true,
        realtime: true,
    };
}

impl Needs {
    /// 从用户配置推导：快速扫描是否走 clamd、实时监控是否启用。
    pub fn from_config(config: &crate::config::AppConfig) -> Self {
        Self {
            daemon: config.scan_options.use_clamd,
            realtime: config.realtime.enabled,
        }
    }
}

/// 一个 ClamAV 依赖组件的稳定身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentId {
    /// `clamscan`（apt 包 `clamav`）。
    Engine,
    /// `freshclam`（apt 包 `clamav-freshclam`）。
    Updater,
    /// `clamd` + `clamdscan`（apt 包 `clamav-daemon`）。
    Daemon,
    /// `clamonacc`（同样由 `clamav-daemon` 提供）。
    RealTime,
}

/// 自检清单里的一行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Component {
    pub id: ComponentId,
    /// 界面上的名字。
    pub label: &'static str,
    /// 提供它的 apt 包（用于安装命令与状态文案）。
    pub package: &'static str,
    /// 一句话说明它负责什么。
    pub detail: &'static str,
    pub installed: bool,
    /// 当前配置是否依赖它。未安装且必需 = 必须处理。
    pub required: bool,
}

impl Component {
    /// 必需但没装：自检/首页需要提示用户处理。
    pub fn needs_attention(&self) -> bool {
        self.required && !self.installed
    }
}

#[cfg(test)]
impl Detection {
    /// 测试用固定探测结果：不访问真实系统（本机装没装 ClamAV 与断言无关）。
    pub fn fixture(engine: bool, updater: bool, daemon: bool) -> Self {
        let bin = |name: &str| Some(PathBuf::from(format!("/usr/bin/{name}")));
        let daemon_bin = |name: &str| daemon.then(|| PathBuf::from(format!("/usr/sbin/{name}")));
        Self {
            clamscan: engine.then(|| PathBuf::from("/usr/bin/clamscan")),
            freshclam: updater.then(|| PathBuf::from("/usr/bin/freshclam")),
            clamd: daemon_bin("clamd"),
            clamdscan: daemon.then(|| PathBuf::from("/usr/bin/clamdscan")),
            clamonacc: daemon.then(|| PathBuf::from("/usr/bin/clamonacc")),
            apt_get: bin("apt-get"),
            pkexec: bin("pkexec"),
            is_root: false,
            freshclam_service: updater,
        }
    }
}

/// 一次系统探测的结果。只做文件存在性判断与 `geteuid`，不 spawn 子进程。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub clamscan: Option<PathBuf>,
    pub freshclam: Option<PathBuf>,
    pub clamd: Option<PathBuf>,
    pub clamdscan: Option<PathBuf>,
    pub clamonacc: Option<PathBuf>,
    pub apt_get: Option<PathBuf>,
    pub pkexec: Option<PathBuf>,
    pub is_root: bool,
    /// 系统里是否存在 `clamav-freshclam` 服务单元（systemd 或 init.d）。
    pub freshclam_service: bool,
}

impl Detection {
    pub fn detect() -> Self {
        Self {
            // 走 `paths` 的统一优先级：apt `/usr/bin` → 随包内置 →
            // `/usr/local/clamav/bin` → PATH。这样「是否已安装」的判断与扫描器、
            // 更新器实际使用的二进制永远一致（便携版也不会被误判为缺失）。
            clamscan: resolve_executable("clamscan", crate::paths::clamscan_path()),
            freshclam: resolve_executable("freshclam", crate::paths::freshclam_path()),
            clamd: resolve_executable("clamd", crate::paths::clamd_path()),
            clamdscan: resolve_executable("clamdscan", crate::paths::clamdscan_path()),
            clamonacc: resolve_executable("clamonacc", crate::paths::clamonacc_path()),
            apt_get: find_executable("apt-get", &["/usr/bin/apt-get", "/bin/apt-get"]),
            pkexec: find_executable("pkexec", &["/usr/bin/pkexec", "/bin/pkexec"]),
            is_root: is_root(),
            freshclam_service: freshclam_service_present(),
        }
    }

    /// 自检清单：四个组件 + 各自是否已安装、当前配置是否必需。
    ///
    /// 顺序固定（扫描器 → 更新器 → 后台扫描 → 实时监控），界面照这个顺序渲染，
    /// 用户能一眼看到"哪个环节缺东西"。
    pub fn components(&self, needs: Needs) -> Vec<Component> {
        let daemon_installed = self.clamd.is_some() && self.clamdscan.is_some();
        vec![
            Component {
                id: ComponentId::Engine,
                label: "Scan engine",
                package: CLAMSCAN_PACKAGE,
                detail: "clamscan — performs the actual virus scan",
                installed: self.clamscan.is_some(),
                required: true,
            },
            Component {
                id: ComponentId::Updater,
                label: "Virus definition updater",
                package: FRESHCLAM_PACKAGE,
                detail: "freshclam — downloads signature updates",
                installed: self.freshclam.is_some(),
                required: true,
            },
            Component {
                id: ComponentId::Daemon,
                label: "Background scanner",
                package: DAEMON_PACKAGE,
                detail: "clamd + clamdscan — keeps signatures loaded for fast rescans",
                installed: daemon_installed,
                required: needs.daemon,
            },
            Component {
                id: ComponentId::RealTime,
                label: "Real-time protection",
                package: DAEMON_PACKAGE,
                detail: "clamonacc — scans files as they are opened",
                installed: self.clamonacc.is_some(),
                required: needs.realtime,
            },
        ]
    }

    /// 还缺哪些 apt 包（按安装顺序去重：clamav → clamav-freshclam → clamav-daemon）。
    pub fn missing_packages(&self, needs: Needs) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.clamscan.is_none() {
            missing.push(CLAMSCAN_PACKAGE);
        }
        if self.freshclam.is_none() {
            missing.push(FRESHCLAM_PACKAGE);
        }
        // `clamav-daemon` 同时提供 clamd/clamdscan（快速扫描）与 clamonacc（实时监控）。
        let daemon_missing = (needs.daemon && (self.clamd.is_none() || self.clamdscan.is_none()))
            || (needs.realtime && self.clamonacc.is_none());
        if daemon_missing {
            missing.push(DAEMON_PACKAGE);
        }
        missing
    }

    /// 当前配置依赖的组件是否都已就位。
    pub fn requirements_met(&self, needs: Needs) -> bool {
        self.missing_packages(needs).is_empty()
    }

    /// 是否具备「应用内一键安装」的条件：有 apt、有提权手段、且确实缺包。
    pub fn can_install(&self, needs: Needs) -> bool {
        self.apt_get.is_some()
            && (self.is_root || self.pkexec.is_some())
            && !self.missing_packages(needs).is_empty()
    }

    /// 给用户复制/手动执行的完整命令（不带 pkexec，用常见的 sudo 形式）。
    pub fn install_display_command(&self, needs: Needs) -> String {
        let missing = self.missing_packages(needs);
        if missing.is_empty() {
            return String::new();
        }
        let prefix = if self.is_root { "" } else { "sudo " };
        format!(
            "{prefix}apt-get update && {prefix}apt-get install -y {}",
            missing.join(" ")
        )
    }

    /// 构建安装命令。提权顺序：root 直接跑 → `pkexec sh -c ...` → 报错并给出
    /// 可手动执行的命令（例如没有 polkit 认证代理的精简桌面）。
    pub fn install_plan(&self, needs: Needs) -> Result<CommandPlan, String> {
        let missing = self.missing_packages(needs);
        if missing.is_empty() {
            return Err("ClamAV is already installed.".to_string());
        }
        let apt = self.apt_get.as_ref().ok_or_else(missing_apt_message)?;
        // 先刷新包索引再安装：新装系统/长期没更新的机器上包索引常常是空的。
        // 用 `;` 而不是 `&&`：索引刷新失败时如果本地缓存还能装，就继续装。
        let script = format!(
            "{} update; DEBIAN_FRONTEND=noninteractive {} install -y {}",
            shell_quote(&apt.display().to_string()),
            shell_quote(&apt.display().to_string()),
            missing.join(" ")
        );
        self.elevated(script, self.install_display_command(needs))
    }

    /// 构建病毒库更新命令。
    ///
    /// - 非 apt 管理的 `freshclam`（随包内置 / 用户级）：直接执行，不需要提权。
    /// - apt 管理的 `freshclam`：写入 `/var/lib/clamav` 需要 root；若系统存在
    ///   `clamav-freshclam` 服务且正在运行，先停服务、执行 freshclam、再拉起，
    ///   避免守护进程持有数据库锁。
    pub fn freshclam_plan(
        &self,
        config: Option<&Path>,
        db_dir: &Path,
        service_active: bool,
    ) -> Result<CommandPlan, String> {
        let freshclam = self.freshclam.as_ref().ok_or_else(|| {
            "freshclam is not installed. Install the clamav-freshclam package first.".to_string()
        })?;

        let mut args = Vec::new();
        if let Some(cfg) = config {
            args.push("--config-file".to_string());
            args.push(cfg.display().to_string());
        }
        args.push(format!("--datadir={}", db_dir.display()));

        if !is_apt_managed(freshclam) {
            let display = format_command(freshclam, &args);
            return Ok(CommandPlan::new(freshclam.clone(), args, display));
        }

        let run = format_command(freshclam, &args);
        let prefix = if self.is_root { "" } else { "sudo " };
        let (script, display) = if self.freshclam_service {
            let mut script =
                String::from("systemctl stop clamav-freshclam.service >/dev/null 2>&1; ");
            script.push_str(&run);
            script.push_str("; rc=$?; ");
            if service_active {
                script.push_str("systemctl start clamav-freshclam.service >/dev/null 2>&1; ");
            }
            script.push_str("exit $rc");

            let mut display = format!("{prefix}systemctl stop clamav-freshclam\n{prefix}{run}\n");
            if service_active {
                display.push_str(&format!("{prefix}systemctl start clamav-freshclam"));
            } else {
                display.push_str(&format!(
                    "{prefix}systemctl restart clamav-freshclam   # 可选"
                ));
            }
            (script, display)
        } else {
            (run.clone(), format!("{prefix}{run}"))
        };
        self.elevated(script, display)
    }

    pub(crate) fn elevated(&self, script: String, display: String) -> Result<CommandPlan, String> {
        if self.is_root {
            return Ok(CommandPlan::new(
                PathBuf::from("/bin/sh"),
                vec!["-c".to_string(), script],
                display,
            ));
        }
        match &self.pkexec {
            Some(pkexec) => Ok(CommandPlan::new(
                pkexec.clone(),
                vec!["sh".to_string(), "-c".to_string(), script],
                display,
            )),
            None => Err(format!(
                "Administrator privileges are required, but pkexec was not found.\n\
                 Run this in a terminal:\n{display}"
            )),
        }
    }
}

/// 可直接 spawn 的命令描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// 给用户看/复制的人类可读命令（可能带 sudo / 多行）。
    pub display: String,
}

impl CommandPlan {
    pub fn new(program: PathBuf, args: Vec<String>, display: String) -> Self {
        Self {
            program,
            args,
            display,
        }
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }
}

/// 安装线程发给 UI 的消息。
#[derive(Debug)]
pub enum InstallMsg {
    /// 一行输出（stdout / stderr 混合）。
    Line(String),
    /// 安装结束。
    Finished(Result<(), String>),
}

/// 在后台线程里执行安装命令，逐行把输出发给 `tx`。
///
/// 调用方（UI 层）应在 `Installing` 状态下持续请求重绘，以便及时排空日志。
pub fn run_install(plan: CommandPlan, tx: Sender<InstallMsg>) {
    let mut cmd = plan.command();
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = tx.send(InstallMsg::Finished(Err(format!(
                "Failed to start the package manager: {e}"
            ))));
            return;
        }
    };

    let stdout_thread = child.stdout.take().map(|stream| {
        let tx = tx.clone();
        std::thread::spawn(move || stream_lines(stream, tx))
    });
    let stderr_thread = child.stderr.take().map(|stream| {
        let tx = tx.clone();
        std::thread::spawn(move || stream_lines(stream, tx))
    });

    let status = child.wait();
    if let Some(handle) = stdout_thread {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_thread {
        let _ = handle.join();
    }

    let result = match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!(
            "Package installation failed (exit {}). See the log above.",
            status
        )),
        Err(e) => Err(format!("Failed to wait for the package manager: {e}")),
    };
    let _ = tx.send(InstallMsg::Finished(result));
}

fn stream_lines<R: std::io::Read + Send + 'static>(stream: R, tx: Sender<InstallMsg>) {
    use std::io::BufRead;
    let reader = std::io::BufReader::new(stream);
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let line = line.trim_end().to_string();
        if !line.is_empty() {
            let _ = tx.send(InstallMsg::Line(line));
        }
    }
}

/// 系统病毒库更新是否在运行。
///
/// 发行版有两种托管方式：常驻 `clamav-freshclam.service`，或定时器
/// `clamav-freshclam.timer`（触发一次性 freshclam）。任一处于 active 都算
/// "系统负责更新"，否则应用不能继续声称由系统服务保持最新。
pub fn freshclam_service_active() -> bool {
    freshclam_service_unit_active() || unit_active("clamav-freshclam.timer")
}

/// `clamav-freshclam.service`**本身**是否在运行。
///
/// 手动更新需要先停掉这个守护进程再跑 freshclam，避免它锁住病毒库；定时器
/// 模式没有常驻进程，不能因为"定时器 active"就去启动一个本不该存在的服务。
pub fn freshclam_service_unit_active() -> bool {
    unit_active("clamav-freshclam")
}

fn unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// 路径是否落在发行版包管理器目录（`/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`）。
pub fn is_apt_managed(path: &Path) -> bool {
    let path = path.to_string_lossy();
    ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// 校验准备安装到 root 目录的可执行文件。
///
/// 脚本以 root 运行 `install`，源路径若在他人可写的目录里，攻击者可以在校验
/// 与复制之间把原件换掉，等于把任意代码装成 root 服务。
///
/// 只要求：绝对路径、常规文件（非符号链接）、属主是 root 或当前用户、父目录
/// 不可被其他人写。开发构建（`target/{debug,release}`）满足这些条件；`/tmp`
/// 之类世界可写的目录会被拒绝。
pub fn verify_install_source(src: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !src.is_absolute() {
        return Err(format!(
            "refusing to install {label} from a relative path: {}",
            src.display()
        ));
    }
    let meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("could not inspect {}: {e}", src.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} source is not a regular file: {}",
            src.display()
        ));
    }
    // SAFETY: geteuid 无参数、无副作用。
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(format!(
            "{label} source is owned by uid {}, expected root or the current user",
            meta.uid()
        ));
    }
    let parent = src
        .parent()
        .ok_or_else(|| format!("{label} source has no parent directory: {}", src.display()))?;
    let parent_meta = std::fs::metadata(parent)
        .map_err(|e| format!("could not inspect {}: {e}", parent.display()))?;
    if parent_meta.mode() & 0o002 != 0 {
        return Err(format!(
            "refusing to install {label} from a world-writable directory: {}",
            parent.display()
        ));
    }
    Ok(())
}

pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid 只读当前进程的有效 UID，无参数、无副作用。
    unsafe { libc::geteuid() == 0 }
}

/// `paths::*_path()` 给的候选可能是「相对命令名」（PATH 兜底），只有绝对路径
/// 且真实存在才直接采用；否则统一回到 PATH 查找，避免把当前目录里的同名文件
/// 误当成已安装的引擎。
fn resolve_executable(name: &str, preferred: PathBuf) -> Option<PathBuf> {
    if preferred.is_absolute() && preferred.is_file() {
        return Some(preferred);
    }
    find_in_path(name)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn find_executable(name: &str, known: &[&str]) -> Option<PathBuf> {
    for candidate in known {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    find_in_path(name)
}

fn freshclam_service_present() -> bool {
    const CANDIDATES: [&str; 5] = [
        "/lib/systemd/system/clamav-freshclam.service",
        "/usr/lib/systemd/system/clamav-freshclam.service",
        "/etc/systemd/system/clamav-freshclam.service",
        "/usr/lib/systemd/system/clamav-freshclam.timer",
        "/etc/init.d/clamav-freshclam",
    ];
    CANDIDATES.iter().any(|path| Path::new(path).exists())
}

fn missing_apt_message() -> String {
    "Automatic installation needs apt-get (Debian/Ubuntu).\n\
     Install ClamAV with your distribution's package manager, then reopen this page."
        .to_string()
}

/// 把程序 + 参数拼成 shell 片段（参数做最小化转义）。
fn format_command(program: &Path, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(shell_quote(&program.display().to_string()));
    for arg in args {
        parts.push(shell_quote(arg));
    }
    parts.join(" ")
}

fn shell_quote(value: &str) -> String {
    let safe = value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-/:=".contains(c));
    if safe {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apt_detection(
        freshclam: Option<&str>,
        service: bool,
        root: bool,
        pkexec: bool,
    ) -> Detection {
        Detection {
            clamscan: None,
            freshclam: freshclam.map(PathBuf::from),
            clamd: None,
            clamdscan: None,
            clamonacc: None,
            apt_get: Some(PathBuf::from("/usr/bin/apt-get")),
            pkexec: pkexec.then(|| PathBuf::from("/usr/bin/pkexec")),
            is_root: root,
            freshclam_service: service,
        }
    }

    #[test]
    fn missing_packages_reflects_detected_binaries() {
        let mut detection = apt_detection(None, false, false, true);
        assert_eq!(
            detection.missing_packages(Needs::BASE),
            vec![CLAMSCAN_PACKAGE, FRESHCLAM_PACKAGE]
        );

        detection.clamscan = Some(PathBuf::from("/usr/bin/clamscan"));
        assert_eq!(
            detection.missing_packages(Needs::BASE),
            vec![FRESHCLAM_PACKAGE]
        );

        detection.freshclam = Some(PathBuf::from("/usr/bin/freshclam"));
        assert!(detection.missing_packages(Needs::BASE).is_empty());
        assert!(!detection.can_install(Needs::BASE));
    }

    /// 启用快速扫描/实时监控时，缺 clamav-daemon 必须被自检识别出来；且
    /// 两个功能指向同一个包，安装清单里只能出现一次。
    #[test]
    fn daemon_is_required_once_for_fast_scans_and_realtime() {
        let mut detection = apt_detection(Some("/usr/bin/freshclam"), false, false, true);
        detection.clamscan = Some(PathBuf::from("/usr/bin/clamscan"));

        // 基础组件齐全：不启用可选组件时无需安装。
        assert!(detection.missing_packages(Needs::BASE).is_empty());

        // 启用后台扫描：clamd/clamdscan 缺失 → 需要 clamav-daemon。
        assert_eq!(
            detection.missing_packages(Needs {
                daemon: true,
                realtime: false
            }),
            vec![DAEMON_PACKAGE]
        );

        // 只启用实时监控（不用 daemon 加速）：clamonacc 缺失同样要装。
        assert_eq!(
            detection.missing_packages(Needs {
                daemon: false,
                realtime: true
            }),
            vec![DAEMON_PACKAGE]
        );

        // 两者都启用也只列一次。
        assert_eq!(detection.missing_packages(Needs::ALL), vec![DAEMON_PACKAGE]);

        // 组件清单如实反映"哪个缺"。
        let components = detection.components(Needs::ALL);
        let attention: Vec<ComponentId> = components
            .iter()
            .filter(|c| c.needs_attention())
            .map(|c| c.id)
            .collect();
        assert_eq!(
            attention,
            vec![ComponentId::Daemon, ComponentId::RealTime],
            "已安装的扫描器/更新器不应再被标记为需要处理"
        );
        detection.clamd = Some(PathBuf::from("/usr/sbin/clamd"));
        detection.clamdscan = Some(PathBuf::from("/usr/bin/clamdscan"));
        let components = detection.components(Needs::ALL);
        let daemon = components
            .iter()
            .find(|c| c.id == ComponentId::Daemon)
            .unwrap();
        assert!(daemon.installed);
        let realtime = components
            .iter()
            .find(|c| c.id == ComponentId::RealTime)
            .unwrap();
        assert!(!realtime.installed, "clamonacc 仍缺失");
    }

    #[test]
    fn install_plan_uses_pkexec_when_not_root() {
        let detection = apt_detection(None, false, false, true);
        let plan = detection.install_plan(Needs::BASE).expect("plan");
        assert_eq!(plan.program, PathBuf::from("/usr/bin/pkexec"));
        assert_eq!(plan.args[0], "sh");
        assert_eq!(plan.args[1], "-c");
        let script = &plan.args[2];
        assert!(script.contains("DEBIAN_FRONTEND=noninteractive"));
        assert!(script.contains("install -y clamav clamav-freshclam"));
        assert!(plan.display.starts_with("sudo apt-get update"));
    }

    #[test]
    fn install_plan_runs_directly_as_root() {
        let detection = apt_detection(None, false, true, false);
        let plan = detection.install_plan(Needs::BASE).expect("plan");
        assert_eq!(plan.program, PathBuf::from("/bin/sh"));
        assert!(!plan.display.starts_with("sudo"));
    }

    #[test]
    fn install_plan_requires_elevation_tool() {
        let detection = apt_detection(None, false, false, false);
        let err = detection
            .install_plan(Needs::BASE)
            .expect_err("needs elevation");
        assert!(err.contains("pkexec"), "{err}");
        assert!(
            err.contains("apt-get install -y clamav clamav-freshclam"),
            "{err}"
        );
    }

    /// 启用可选组件时，一键安装命令必须带上 clamav-daemon。
    #[test]
    fn install_plan_includes_daemon_package_when_needed() {
        let detection = apt_detection(Some("/usr/bin/freshclam"), false, false, true);
        // 用不带 clamscan 的探测来断言完整清单。
        let plan = detection.install_plan(Needs::ALL).expect("plan");
        let script = &plan.args[2];
        assert!(
            script.contains("install -y clamav clamav-daemon"),
            "{script}"
        );
        assert!(plan.display.contains("clamav-daemon"));
    }

    #[test]
    fn apt_freshclam_plan_stops_and_restarts_service() {
        let detection = apt_detection(Some("/usr/bin/freshclam"), true, false, true);
        let plan = detection
            .freshclam_plan(
                Some(Path::new("/etc/clamav/freshclam.conf")),
                Path::new("/var/lib/clamav"),
                true,
            )
            .expect("plan");
        assert_eq!(plan.program, PathBuf::from("/usr/bin/pkexec"));
        let script = &plan.args[2];
        assert!(script.contains("systemctl stop clamav-freshclam.service"));
        assert!(script.contains("freshclam --config-file /etc/clamav/freshclam.conf"));
        assert!(script.contains("--datadir=/var/lib/clamav"));
        assert!(script.contains("systemctl start clamav-freshclam.service"));
        assert!(script.contains("exit $rc"));
    }

    #[test]
    fn apt_freshclam_plan_leaves_inactive_service_stopped() {
        let detection = apt_detection(Some("/usr/bin/freshclam"), true, false, true);
        let plan = detection
            .freshclam_plan(None, Path::new("/var/lib/clamav"), false)
            .expect("plan");
        let script = &plan.args[2];
        assert!(!script.contains("systemctl start"));
        assert!(script.contains("systemctl stop"));
    }

    #[test]
    fn non_apt_freshclam_runs_without_elevation() {
        let detection = Detection {
            clamscan: None,
            freshclam: Some(PathBuf::from("/tmp/bundle/clamav/freshclam")),
            clamd: None,
            clamdscan: None,
            clamonacc: None,
            apt_get: None,
            pkexec: None,
            is_root: false,
            freshclam_service: false,
        };
        let plan = detection
            .freshclam_plan(None, Path::new("/tmp/bundle/clamav/database"), false)
            .expect("plan");
        assert_eq!(plan.program, PathBuf::from("/tmp/bundle/clamav/freshclam"));
        assert!(!plan.display.starts_with("sudo"));
    }

    #[test]
    fn is_apt_managed_matches_distro_directories() {
        assert!(is_apt_managed(Path::new("/usr/bin/clamscan")));
        assert!(is_apt_managed(Path::new("/usr/sbin/freshclam")));
        assert!(!is_apt_managed(Path::new("/tmp/clamav/clamscan")));
        assert!(!is_apt_managed(Path::new("clamscan")));
    }
}
