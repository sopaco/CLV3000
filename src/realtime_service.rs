//! 用 systemd 托管实时防护引擎：让实时监控在 CLV3000 关闭后仍然生效，并在
//! 开机时自动启动——不需要每次登录都输入 polkit 密码。
//!
//! 服务进程是**我们自己的** `clv3000-agent --rtwatch`（见 `src/rtwatch.rs`），
//! 不再复用 `clamonacc`：上游只提供 `FAN_OPEN_PERM`（拦普通打开），做不到
//! "只拦执行、不阻塞日常读写"，也不支持按目录名排除。unit 文件名沿用
//! `clv3000-clamonacc.service`，升级时不会留下一个孤儿旧服务。
//!
//! 背景：fanotify 必须以 root 运行。旧实现每次应用启动都用 `pkexec` 拉起，
//! 而 Ubuntu 默认的 `org.freedesktop.policykit.exec` 是 `auth_admin`（不带
//! keep），所以每次登录都会弹密码框；更糟的是 CLV3000 没运行时实时监控完全
//! 空窗。把引擎做成系统服务后：
//!
//! - systemd 在开机时以 root 启动它，不依赖 CLV3000 是否运行；
//! - CLV3000 只负责写配置、`enable`/`disable`、以及展示状态；
//! - 进程异常退出时 systemd 自动重启，用户/恶意软件无法用普通权限停掉它。
//!
//! 安全边界（很重要）：服务以 root 运行，所以它读的配置**不能**放在用户可写
//! 的家目录。配置、监听清单和 unit 都放在 `/etc/clv3000`（root 拥有、用户只读），
//! 日志放 `/var/log/clv3000`（避免 root 写用户可替换的 symlink）。用户可写的
//! `~/.config/CLV3000/config.toml` 只是"想要什么"的输入；只有用户在 GUI 里点
//! Enable/Apply 并通过 polkit 授权后，内容才会被写入 `/etc`，而且以 base64
//! 传递，路径里的 shell 元字符不会被 root shell 解释。
//!
//! 非 systemd 系统：`supported()` 返回 false，调用方退回旧的 `pkexec` 逐次
//! 拉起路径（见 `realtime.rs`），至少功能还在，只是仍有登录密码框。

use crate::paths;
use crate::system_setup::CommandPlan;
use std::path::{Path, PathBuf};
use std::process::Command;

/// 构建期编出的 clamonacc fts 垫片（见 `src/ftsfix.c` 与 `build.rs`）。只在
/// 编译成功时存在；没有它时 unit 不写 `LD_PRELOAD`，行为退回上游实现。
#[cfg(has_ftsfix)]
const FTSFIX_SO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/libclv3000_ftsfix.so"));
/// 构建期没有垫片（cc 缺失）时的占位：`include_bytes!` 的目标虽然存在
/// （`build.rs` 会写空文件），但把它当成"已安装垫片"没有意义。所有用到它的
/// 逻辑都另有 `fts_workaround_available()` 守卫。
#[cfg(not(has_ftsfix))]
const FTSFIX_SO: &[u8] = b"";

/// 服务名。unit 文件名和 `systemctl` 参数都用它。
pub const SERVICE_NAME: &str = "clv3000-clamonacc.service";

/// systemd 是否可用。`/run/systemd/system` 是 systemd 作为 PID 1 运行的标志，
/// 比 `systemctl --version` 更便宜，也不会被 PATH 里的假 systemctl 欺骗。
pub fn supported() -> bool {
    Path::new("/run/systemd/system").is_dir()
        && (Path::new("/usr/bin/systemctl").is_file()
            || Path::new("/bin/systemctl").is_file()
            || paths::command_exists("systemctl"))
}

/// unit 文件是否已安装（可能在 `/etc` 或发行版目录）。
pub fn installed() -> bool {
    [
        paths::realtime_service_unit(),
        PathBuf::from("/usr/lib/systemd/system").join(SERVICE_NAME),
        PathBuf::from("/lib/systemd/system").join(SERVICE_NAME),
    ]
    .iter()
    .any(|path| path.is_file())
}

/// systemd 对服务的当前看法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceState {
    Active { pid: u32 },
    Activating,
    Inactive,
    Failed { detail: String },
    Unknown(String),
}

impl ServiceState {
    pub fn pid(&self) -> Option<u32> {
        match self {
            Self::Active { pid } => Some(*pid),
            _ => None,
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    pub fn is_activating(&self) -> bool {
        matches!(self, Self::Activating)
    }
}

/// `systemctl` 的实际路径。GUI/autostart 启动的进程 PATH 可能被裁剪，优先用
/// 发行版固定位置，避免"MATE 会话里状态永远 Unknown"。
fn systemctl_program() -> PathBuf {
    for candidate in ["/usr/bin/systemctl", "/bin/systemctl"] {
        if Path::new(candidate).is_file() {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("systemctl")
}

/// 查询一次服务状态。只在状态切换/启动时调用，不要放进每帧渲染路径。
pub fn query() -> ServiceState {
    let output = Command::new(systemctl_program())
        .args([
            "show",
            "--no-pager",
            "--property=ActiveState",
            "--property=SubState",
            "--property=MainPID",
            "--property=Result",
            "--property=ExecMainStatus",
            SERVICE_NAME,
        ])
        .output();
    let Ok(output) = output else {
        return ServiceState::Unknown("systemctl could not be executed".to_string());
    };
    if !output.status.success() {
        return ServiceState::Unknown(format!("systemctl exited ({})", output.status));
    }
    parse_show(&String::from_utf8_lossy(&output.stdout))
}

/// 解析 `systemctl show --property=...` 的 `Key=Value` 输出。
fn parse_show(text: &str) -> ServiceState {
    let mut active_state = "";
    let mut sub_state = "";
    let mut main_pid = 0u32;
    let mut result = "";
    let mut exec_status = "";
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "ActiveState" => active_state = value.trim(),
            "SubState" => sub_state = value.trim(),
            "MainPID" => main_pid = value.trim().parse().unwrap_or(0),
            "Result" => result = value.trim(),
            "ExecMainStatus" => exec_status = value.trim(),
            _ => {}
        }
    }
    match active_state {
        "active" | "reloading" if main_pid > 0 => ServiceState::Active { pid: main_pid },
        "active" | "reloading" | "activating" => ServiceState::Activating,
        "inactive" | "deactivating" => ServiceState::Inactive,
        "failed" => {
            let detail = if exec_status.is_empty() || exec_status == "0" {
                format!("systemd result: {result}")
            } else {
                format!("systemd result: {result}, exit status {exec_status}")
            };
            ServiceState::Failed { detail }
        }
        other => ServiceState::Unknown(format!(
            "systemd state {other}/{sub_state} (pid {main_pid})"
        )),
    }
}

/// 生成 systemd unit 文本。服务进程是**我们自己**的实时引擎
/// （`clv3000-agent --rtwatch`），不再复用 `clamonacc`：上游只支持
/// `FAN_OPEN_PERM`，做不到"只拦执行、普通打开不阻塞"，也不支持目录名排除。
pub fn unit_text(agent: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=CLV3000 real-time on-access scanner\n\
         Documentation=file:{conf}\n\
         After=clamav-daemon.service\n\
         Wants=clamav-daemon.service\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={agent} --rtwatch --config={conf}\n\
         Restart=on-failure\n\
         RestartSec=10\n\
         UMask=0022\n\
         NoNewPrivileges=yes\n\
         LogsDirectory=clv3000\n\
         LogsDirectoryMode=0755\n\
         StandardOutput=null\n\
         StandardError=append:{log}\n\
         OOMScoreAdjust=-500\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        agent = agent.display(),
        conf = crate::rtwatch::Paths::config().display(),
        log = paths::realtime_system_log().display(),
    )
}

/// 是否是我们自己的实时引擎（而不是旧版 clamonacc unit）。升级检测用。
pub fn unit_uses_rtwatch(text: &str) -> bool {
    text.contains("--rtwatch")
}

/// 已安装的 unit 是否还是旧版 clamonacc。
///
/// 旧 unit 没有 `--rtwatch`，必须让用户 Apply 一次完成迁移；反过来，
/// 新 unit 不需要 fts 垫片（watcher 自己走目录树，不经过 glibc fts），
/// 所以不能再拿"缺 LD_PRELOAD"来反复提示升级。
pub fn installed_unit_needs_fts_workaround() -> bool {
    std::fs::read_to_string(paths::realtime_service_unit())
        .map(|text| !unit_uses_rtwatch(&text))
        .unwrap_or(false)
}

/// 当前单元是否有 fts 垫片。新引擎不需要垫片；保留函数供升级判断与测试。
pub fn fts_workaround_available() -> bool {
    cfg!(has_ftsfix)
}

/// 已安装的垫片是否落后于当前构建。watcher unit 不加载垫片，因此只对旧
/// clamonacc unit 有意义。
pub fn installed_shim_is_stale() -> bool {
    if !fts_workaround_available() {
        return false;
    }
    let old_unit = std::fs::read_to_string(paths::realtime_service_unit())
        .map(|text| !unit_uses_rtwatch(&text))
        .unwrap_or(false);
    if !old_unit {
        return false;
    }
    std::fs::read(paths::realtime_system_ftsfix())
        .map(|bytes| !shim_bytes_are_current(&bytes))
        .unwrap_or(true)
}

/// 纯函数版判断：已安装的垫片字节是否与当前构建内嵌的一致。
///
/// 垫片是构建期产出的原生共享库，同一版本二进制内嵌的内容是确定的；直接比较
/// 字节比解析 ELF/版本号可靠（也不依赖 `nm` 之类的工具）。
fn shim_bytes_are_current(installed: &[u8]) -> bool {
    installed == FTSFIX_SO
}

/// 判断一份 clamonacc 配置文本是否已经包含当前版本要求的两条关键设置：
/// 真正拦截（`OnAccessPrevention yes`）与 100M 单文件上限。
///
/// 升级上来的安装里，systemd 服务可能仍在用旧配置跑（`OnAccessPrevention no`
/// 加上 `OnAccessMaxFileSize 50M`）。配置只在安装/重启时改写，所以启动时若发现
/// 正在跑的实例配置过期，必须主动重装一次——否则用户以为有拦截，实际依旧是
/// "检出即放行"。
pub fn conf_text_is_current(text: &str) -> bool {
    let has = |directive: &str| text.lines().any(|line| line.trim() == directive);
    has("OnAccessPrevention yes")
        && has(&format!(
            "OnAccessMaxFileSize {}",
            crate::realtime::ON_ACCESS_MAX_FILE_SIZE
        ))
}

/// systemd 服务实际加载的配置是否已是最新。
///
/// 新引擎读 `/etc/clv3000/rtwatch.toml`，用文件里的 `version` 判断；旧安装
/// （clamonacc 的 `clamonacc.conf`）没有这个文件，一律视为过期，让用户 Apply
/// 一次完成迁移。文件不存在/不可读同样视为过期：宁可多一次重装，也不要继续
/// 裸奔。
pub fn installed_conf_is_current() -> bool {
    std::fs::read_to_string(crate::rtwatch::Paths::config())
        .map(|text| crate::rtwatch::config_is_current(&text))
        .unwrap_or(false)
}

/// 安装/更新服务并启动它。
///
/// `agent_src` 是本次要安装到 `/usr/lib/clv3000/clv3000-agent` 的可执行文件。
/// 使用 root 拥有目录里的副本（而不是直接执行开发目录/用户可写路径），避免
/// 普通进程替换二进制后由 systemd 以 root 执行。
///
/// `watcher_conf` 是 `rtwatch.toml` 的完整文本；`clamd_socket` 用于生成
/// `clamdscan.conf`（只含 `LocalSocket`，避免 clamdscan 去读发行版默认配置）。
///
/// `legacy_pid` 是升级前由 `pkexec` 拉起、仍在运行的 clamonacc；脚本会在确认
/// `/proc/<pid>/comm` 仍是 clamonacc 后停掉它，避免同一台机器上出现两个 root
/// 监听进程。pid 是整数，不经过 shell 解释。
///
/// `clamd_patch` 是"抬高系统 clamd 单文件上限"后的完整配置文本（见
/// [`raise_clamd_limits`]）；`None` 表示现值已经够用，脚本不会碰
/// `/etc/clamav/clamd.conf`，也不会重启 clamav-daemon。
pub fn install_script(
    agent_src: &Path,
    watcher_conf: &str,
    clamd_socket: &Path,
    legacy_pid: Option<u32>,
    clamd_patch: Option<&str>,
) -> String {
    let mut script = String::new();
    script.push_str("set -e\n");
    script.push_str(
        "/usr/bin/install -d -m 0755 /etc/clv3000 /var/log/clv3000 /usr/lib/clv3000\n\
         # 信任缓存里有用户文件的绝对路径，只允许 root 读。\n\
         /usr/bin/install -d -m 0700 /var/lib/clv3000\n",
    );
    // root 拥有的引擎副本。打包安装时源就在 `/usr/bin`，重复安装也是幂等的。
    // 先写临时文件再 rename：旧 watcher 可能正从目标路径执行，直接覆盖会得到
    // `Text file busy`，rename 则让运行中的进程继续用旧 inode。
    script.push_str(&format!(
        "/usr/bin/install -m 0755 -o root -g root {src} {dst}.new\n\
         /usr/bin/mv -f {dst}.new {dst}\n",
        src = shell_quote(&agent_src.display().to_string()),
        dst = shell_quote(&crate::rtwatch::Paths::agent_binary().display().to_string()),
    ));
    // 日志由 root 写，应用只读。旧文件可能是 0600，不修正的话 CLV3000 读不到
    // 检出（不会报错，只是永远没有告警）。
    script.push_str(
        "/usr/bin/touch /var/log/clv3000/clamonacc.log\n\
         /usr/bin/chmod 0644 /var/log/clv3000/clamonacc.log\n\
         /usr/bin/chown root:root /var/log/clv3000/clamonacc.log\n",
    );
    // P1：让 clamd 在 CPU/IO 竞争中主动让路。实时扫描是"用户操作触发的短任务"，
    // 与用户自己的编译/浏览抢 CPU 时应当优先保证前台体验；扫描本身只慢一点，
    // 但不会把整机拖卡。drop-in 幂等，重复 Apply 不会叠加。
    script.push_str(
        "/usr/bin/install -d -m 0755 /etc/systemd/system/clamav-daemon.service.d\n\
         if [ ! -e /etc/systemd/system/clamav-daemon.service.d/clv3000-priority.conf ]; then\n\
         \x20 printf '%s\\n' '[Service]' 'Nice=10' 'IOSchedulingClass=best-effort' 'IOSchedulingPriority=7' \\\n\
         \x20\x20 > /etc/systemd/system/clamav-daemon.service.d/clv3000-priority.conf\n\
         \x20 /usr/bin/systemctl daemon-reload\n\
         \x20 /usr/bin/systemctl try-restart clamav-daemon >/dev/null 2>&1 || true\n\
         fi\n",
    );
    // 必须在启动 watcher 之前改完 clamd：watcher 连上的是旧进程的话，
    // 100M 的文件照样会被 25M 上限静默跳过。
    if let Some(patched) = clamd_patch {
        script.push_str(&clamd_limit_script(
            patched,
            Some(clamd_socket.to_string_lossy().as_ref()),
        ));
    }
    if let Some(pid) = legacy_pid {
        script.push_str(&format!(
            "legacy_pid='{pid}'\n\
             if [ \"$(/usr/bin/cat /proc/$legacy_pid/comm 2>/dev/null)\" = clamonacc ]; then\n\
             \x20 kill \"$legacy_pid\" 2>/dev/null || true\n\
             \x20 n=0\n\
             \x20 while [ \"$n\" -lt 50 ]; do\n\
             \x20   kill -0 \"$legacy_pid\" 2>/dev/null || break\n\
             \x20   /usr/bin/sleep 0.1\n\
             \x20   n=$((n+1))\n\
             \x20 done\n\
             fi\n"
        ));
    }
    script.push_str(&write_file_script(
        &crate::rtwatch::Paths::config(),
        watcher_conf.as_bytes(),
    ));
    script.push_str(&write_file_script(
        &crate::rtwatch::Paths::scan_conf(),
        format!("LocalSocket {}\n", clamd_socket.display()).as_bytes(),
    ));
    script.push_str(&write_file_script(
        &paths::realtime_service_unit(),
        unit_text(&crate::rtwatch::Paths::agent_binary()).as_bytes(),
    ));
    script.push_str("/usr/bin/systemctl daemon-reload\n");
    script.push_str(&format!(
        "/usr/bin/systemctl enable {SERVICE_NAME} >/dev/null\n"
    ));
    // 已运行时也重启一次：Apply 改了清单，systemd 不会自动重读。
    script.push_str(&format!("/usr/bin/systemctl restart {SERVICE_NAME}\n"));
    script
}

/// 实时监控需要的单文件上限，必须与 `realtime::ON_ACCESS_MAX_FILE_SIZE` 一致。
const CLAMD_MAX_FILE_SIZE: &str = "100M";
/// `MaxScanSize` 是"一个文件最多解析多少数据"，必须 ≥ `MaxFileSize`，否则
/// 文件虽然被打开，内容仍只扫前 100M。留一倍余量给压缩包的递归展开。
const CLAMD_MAX_SCAN_SIZE: &str = "200M";

/// 需要抬高的 clamd 键与目标值。只抬不降：发行版如果已经配得更大（或 0 =
/// 不限制），不动它——我们只解决"默认 25M 太小"这一个问题。
const CLAMD_LIMITS: &[(&str, &str)] = &[
    ("MaxFileSize", CLAMD_MAX_FILE_SIZE),
    ("MaxScanSize", CLAMD_MAX_SCAN_SIZE),
    ("StreamMaxLength", CLAMD_MAX_FILE_SIZE),
    ("PCREMaxFileSize", CLAMD_MAX_FILE_SIZE),
];

/// 读系统 clamd 配置并算出抬高上限后的全文。`None` = 不需要改动（配置不存在、
/// 不可读，或现值已经够大）。
///
/// 在应用侧（普通用户）读取即可：`/etc/clamav/clamd.conf` 是 0644，真正写入
/// 由 [`install_script`] 里以 root 执行的 shell 完成。
pub fn plan_clamd_limits() -> Option<String> {
    let path = paths::system_clamd_conf()?;
    let text = std::fs::read_to_string(path).ok()?;
    raise_clamd_limits(&text)
}

/// 把 clamd 配置文本里的单文件/总扫描上限抬到 [`CLAMD_LIMITS`]。
///
/// 这是纯函数（不碰文件系统），方便单测覆盖"只升不降 / 补缺失键 / 不动注释"。
/// 返回 `None` 表示一行都不用改，调用方据此避免无谓地重启 clamav-daemon。
pub fn raise_clamd_limits(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len() + 128);
    let mut seen = [false; CLAMD_LIMITS.len()];
    let mut changed = false;

    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let key = parts.next().unwrap_or("");
        let Some(idx) = CLAMD_LIMITS
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case(key))
        else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        seen[idx] = true;
        let (canonical, want) = CLAMD_LIMITS[idx];
        let current = parts.next().unwrap_or("");
        let wanted = parse_size(want).unwrap_or(u64::MAX);
        let keep = match parse_size(current) {
            // 0 = 不限制；现值已经 ≥ 目标：保持原样。
            Some(cur) => cur == 0 || cur >= wanted,
            // 值写不明白（单位不认识等）：不冒险改，交给用户/发行版。
            None => true,
        };
        if keep {
            out.push_str(line);
        } else {
            // 用规范键名重写，缩进统一为顶格（clamd.conf 不要求缩进）。
            out.push_str(&format!("{canonical} {want}"));
            changed = true;
        }
        out.push('\n');
    }

    for (idx, (key, want)) in CLAMD_LIMITS.iter().enumerate() {
        if !seen[idx] {
            out.push_str(&format!("{key} {want}\n"));
            changed = true;
        }
    }

    changed.then_some(out)
}

/// 解析 clamd 的大小写法：纯字节，或带 `K`/`M`/`G`（可带 `B`）后缀，允许小数
/// （`1.5G`）。无法解析返回 `None`。
fn parse_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let value: f64 = num.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let mult = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1.0,
        "K" | "KB" => 1024.0,
        "M" | "MB" => 1024.0 * 1024.0,
        "G" | "GB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((value * mult) as u64)
}

/// 以 root 执行：备份并写入抬高上限后的 clamd.conf，重启 clamav-daemon 并等它
/// 重新打开 socket。
///
/// 为什么要等 socket：clamonacc 在同一个脚本里紧接着被启动，clamd 没起来时
/// 它会立刻连接失败并进入 10 秒退避——用户看到的是"刚启用就中断"，虽然会
/// 自动恢复。`try-restart` 语义是不在运行就不启动，所以还要先判断 active，
/// 否则会白白空等 30 秒。
fn clamd_limit_script(patched: &str, socket: Option<&str>) -> String {
    let conf =
        paths::system_clamd_conf().unwrap_or_else(|| PathBuf::from("/etc/clamav/clamd.conf"));
    // 知道确切 socket 就只等那一个；不知道时退回发行版最常见的两个位置。
    let socket_check = match socket {
        Some(sock) => format!("[ -S {} ]", shell_quote(sock)),
        None => "{ [ -S /run/clamav/clamd.ctl ] || [ -S /var/run/clamav/clamd.ctl ]; }".to_string(),
    };
    format!(
        // 只在第一次备份：多次 Apply 不能把用户原始配置一点点覆盖掉。
        "[ -e {conf}.clv3000.bak ] || /usr/bin/cp -a {conf} {conf}.clv3000.bak\n\
         printf %s '{payload}' | /usr/bin/base64 -d > {conf}\n\
         if /usr/bin/systemctl is-active --quiet clamav-daemon; then\n\
         \x20 /usr/bin/systemctl restart clamav-daemon >/dev/null 2>&1 || true\n\
         \x20 i=0\n\
         \x20 while [ \"$i\" -lt 60 ]; do\n\
         \x20   if /usr/bin/systemctl is-active --quiet clamav-daemon \\\n\
         \x20      && {socket_check}; then\n\
         \x20     break\n\
         \x20   fi\n\
         \x20   /usr/bin/sleep 0.5\n\
         \x20   i=$((i+1))\n\
         \x20 done\n\
         fi\n",
        conf = conf.display(),
        payload = base64(patched.as_bytes()),
    )
}

/// 停止并禁用服务，同时移除 unit（保留 `/etc/clv3000` 配置，下次 Enable 直接重建）。
pub fn stop_script() -> String {
    format!(
        "/usr/bin/systemctl disable --now {SERVICE_NAME} >/dev/null 2>&1 || true\n\
         /usr/bin/rm -f {unit}\n\
         {remove_shim}\
         /usr/bin/systemctl daemon-reload\n",
        unit = paths::realtime_service_unit().display(),
        remove_shim = if cfg!(has_ftsfix) {
            format!(
                "/usr/bin/rm -f {}\n",
                paths::realtime_system_ftsfix().display()
            )
        } else {
            String::new()
        },
    )
}

/// 把任意字符串安全地嵌进 POSIX shell（单引号包裹，内部 `'` 转义为 `'\''`）。
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// 用 base64 把内容嵌进 root shell 脚本：路径里的引号、换行、`$()` 都不会被
/// shell 解释。写入后固定 0644/root:root，用户可读但不可改。
fn write_file_script(path: &Path, content: &[u8]) -> String {
    format!(
        "printf %s '{payload}' | /usr/bin/base64 -d > {path}\n\
         /usr/bin/chmod 0644 {path}\n\
         /usr/bin/chown root:root {path}\n",
        payload = base64(content),
        path = path.display(),
    )
}

/// 标准 base64（`A-Za-z0-9+/`，带 `=` 填充）。只用于把配置安全地嵌进 shell
/// 脚本，不引入额外 crate。
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// 把脚本包装成可执行的提权命令（root 直接 `sh -c`，否则 `pkexec sh -c`）。
pub fn plan(script: String, display: String) -> Result<CommandPlan, String> {
    crate::system_setup::Detection::detect().elevated(script, display)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_runs_our_watcher_with_root_owned_binary() {
        let unit = unit_text(Path::new("/usr/lib/clv3000/clv3000-agent"));
        assert!(unit.contains("After=clamav-daemon.service"));
        assert!(unit.contains("Wants=clamav-daemon.service"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains(
            "ExecStart=/usr/lib/clv3000/clv3000-agent --rtwatch \
             --config=/etc/clv3000/rtwatch.toml"
        ));
        assert!(
            !unit.contains("ExecStart=/usr/sbin/clamonacc"),
            "不应再启动 clamonacc: {unit}"
        );
        assert!(
            !unit.contains("LD_PRELOAD"),
            "新引擎不需要 fts 垫片: {unit}"
        );
        assert!(unit_uses_rtwatch(&unit));
    }

    /// 安装脚本必须把引擎装进 root 拥有的 `/usr/lib/clv3000`（0755），
    /// 并且先写配置、再启动服务。用户可写路径不能成为 root 执行入口。
    #[test]
    fn install_script_installs_engine_and_configs() {
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\nwatch = [\"/home/u/Downloads\"]\n",
            Path::new("/run/clamav/clamd.ctl"),
            None,
            None,
        );
        assert!(
            script.contains(
                "/usr/bin/install -d -m 0755 /etc/clv3000 /var/log/clv3000 \
                 /usr/lib/clv3000"
            ),
            "目录必须由 root 创建: {script}"
        );
        assert!(
            script.contains(
                "/usr/bin/install -m 0755 -o root -g root '/usr/bin/clv3000-agent' \
                 '/usr/lib/clv3000/clv3000-agent'.new"
            ),
            "引擎必须复制到 root 拥有的路径: {script}"
        );
        assert!(
            script.contains(
                "/usr/bin/mv -f '/usr/lib/clv3000/clv3000-agent'.new \
                 '/usr/lib/clv3000/clv3000-agent'"
            ) || script.contains("/usr/bin/mv -f '/usr/lib/clv3000/clv3000-agent'.new"),
            "先写临时文件再 rename，避免 Text file busy: {script}"
        );
        assert!(script.contains("/etc/clv3000/rtwatch.toml"));
        assert!(script.contains("/etc/clv3000/clamdscan.conf"));
        assert!(
            script.contains(&base64(b"LocalSocket /run/clamav/clamd.ctl\n")),
            "clamdscan.conf 内容必须进脚本: {script}"
        );
        assert!(script.contains("chmod 0644"));
        assert!(script.contains("chown root:root"));
        assert!(script.contains("systemctl daemon-reload"));
        assert!(script.contains("systemctl enable clv3000-clamonacc.service"));
        assert!(script.contains("systemctl restart clv3000-clamonacc.service"));
    }

    /// P1：clamd 的 CPU/IO 调度优先级必须被主动调低，避免实时扫描和用户的
    /// 编译/浏览抢资源；drop-in 必须是幂等的固定内容。
    #[test]
    fn install_script_lowers_clamd_priority() {
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\n",
            Path::new("/run/clamav/clamd.ctl"),
            None,
            None,
        );
        assert!(script.contains("/etc/systemd/system/clamav-daemon.service.d"));
        assert!(script.contains("'Nice=10'"));
        assert!(script.contains("'IOSchedulingClass=best-effort'"));
        assert!(script.contains("'IOSchedulingPriority=7'"));
    }

    /// 构建期 embed 的必须是真正的 ELF 共享库，而不是 cc 失败后留下的空文件
    /// （空文件会让 `LD_PRELOAD` 静默不生效，却仍然写进 unit）。
    #[test]
    #[cfg(has_ftsfix)]
    fn embedded_fts_shim_is_a_shared_object() {
        assert!(FTSFIX_SO.starts_with(b"\x7fELF"), "嵌入的垫片不是 ELF 文件");
        assert!(FTSFIX_SO.len() > 4096, "垫片体积异常，构建可能失败");
    }

    /// 旧版垫片也必须被识别为"需要 Apply"：unit 里的 `LD_PRELOAD` 行没变，
    /// 但 `.so` 内容变了（例如去掉 fanotify 读访问标记），只靠 unit 文本检查
    /// 会漏掉升级。
    #[test]
    #[cfg(has_ftsfix)]
    fn detects_stale_shim_bytes() {
        assert!(shim_bytes_are_current(FTSFIX_SO));
        let mut stale = FTSFIX_SO.to_vec();
        stale.push(0);
        assert!(!shim_bytes_are_current(&stale));
        assert!(!shim_bytes_are_current(b""));
    }

    /// 垫片必须真的把 `FAN_ACCESS` / `FAN_ACCESS_PERM` 从 fanotify mark 掩码里
    /// 去掉，同时保留 `FAN_OPEN` / `FAN_OPEN_PERM`。否则 `OnAccessPrevention`
    /// 会对每一次 `read()` 都发起一次全文件扫描——复制/解压大文件时是
    /// O(读取次数 × 扫描时间)，本机实测 8MB 文件分 64 次读超过 2 分钟。
    #[test]
    #[cfg(has_ftsfix)]
    fn shim_filters_fanotify_access_events() {
        // linux/fanotify.h 里的常量；不依赖 libc crate 是否导出它们。
        const FAN_ACCESS: u64 = 0x0000_0001;
        const FAN_OPEN: u64 = 0x0000_0020;
        const FAN_ACCESS_PERM: u64 = 0x0002_0000;
        const FAN_OPEN_PERM: u64 = 0x0008_0000;

        let path = std::env::temp_dir().join(format!(
            "clv3000-shim-{}-{}.so",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&path, FTSFIX_SO).expect("write shim");
        let cpath = std::ffi::CString::new(path.to_string_lossy().as_bytes()).expect("path");
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "dlopen 垫片失败: {}", dl_error_text());
        unsafe {
            let sym = libc::dlsym(handle, c"clv3000_filter_fanotify_mask".as_ptr());
            assert!(!sym.is_null(), "垫片没有导出 clv3000_filter_fanotify_mask");
            let filter: extern "C" fn(u64) -> u64 = std::mem::transmute(sym);
            assert_eq!(filter(FAN_ACCESS | FAN_OPEN), FAN_OPEN);
            assert_eq!(filter(FAN_ACCESS_PERM | FAN_OPEN_PERM), FAN_OPEN_PERM);
            assert_eq!(
                filter(FAN_ACCESS | FAN_ACCESS_PERM | FAN_OPEN | FAN_OPEN_PERM),
                FAN_OPEN | FAN_OPEN_PERM
            );
            let mark = libc::dlsym(handle, c"fanotify_mark".as_ptr());
            assert!(!mark.is_null(), "垫片必须 interpose fanotify_mark");
            libc::dlclose(handle);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(has_ftsfix)]
    fn dl_error_text() -> String {
        unsafe {
            let err = libc::dlerror();
            if err.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(err).to_string_lossy().into_owned()
            }
        }
    }

    #[test]
    fn install_script_writes_root_owned_config_and_enables_service() {
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\nwatch = [\"/home/u/Downloads\"]\n",
            Path::new("/run/clamav/clamd.ctl"),
            Some(4321),
            None,
        );
        assert!(script.contains("/etc/clv3000/rtwatch.toml"));
        assert!(script.contains("chmod 0644"));
        assert!(script.contains("chown root:root"));
        assert!(script.contains("systemctl daemon-reload"));
        assert!(script.contains("systemctl enable clv3000-clamonacc.service"));
        assert!(script.contains("systemctl restart clv3000-clamonacc.service"));
        assert!(
            script.contains("legacy_pid='4321'"),
            "升级时要停掉旧的 pkexec 实例: {script}"
        );
        assert!(
            script.contains("/proc/$legacy_pid/comm"),
            "停旧进程前必须确认它真的是 clamonacc: {script}"
        );
    }

    #[test]
    fn stop_script_disables_and_removes_unit() {
        let script = stop_script();
        assert!(script.contains("systemctl disable --now clv3000-clamonacc.service"));
        assert!(script.contains("/etc/systemd/system/clv3000-clamonacc.service"));
        assert!(script.contains("systemctl daemon-reload"));
        if fts_workaround_available() {
            assert!(
                script.contains(&format!(
                    "rm -f {}",
                    paths::realtime_system_ftsfix().display()
                )),
                "停用服务时应清掉不再被加载的垫片: {script}"
            );
        }
    }

    /// 发行版默认 `MaxFileSize 25M`：必须抬到 100M，`MaxScanSize` 也要同步
    /// 抬高（否则文件被打开、内容仍只扫前 100M），其它行一字不动。
    #[test]
    fn raises_small_clamd_limits_and_keeps_other_lines() {
        let conf = "# comment MaxFileSize 1M\n\
                    LocalSocket /run/clamav/clamd.ctl\n\
                    MaxFileSize 25M\n\
                    MaxScanSize 100M\n\
                    ScanELF yes\n";
        let patched = raise_clamd_limits(conf).expect("25M 必须被抬高");
        assert!(patched.contains("MaxFileSize 100M"));
        assert!(patched.contains("MaxScanSize 200M"));
        assert!(
            patched.contains("# comment MaxFileSize 1M"),
            "注释行不能被改: {patched}"
        );
        assert!(patched.contains("LocalSocket /run/clamav/clamd.ctl"));
        assert!(patched.contains("ScanELF yes"));
        // 缺失的键补在末尾。
        assert!(patched.contains("StreamMaxLength 100M"));
        assert!(patched.contains("PCREMaxFileSize 100M"));
    }

    /// 已经够大、或者配成 0（不限制）时不做任何改动——无改动就不重启 clamd，
    /// 用户不会在每次 Apply 时莫名等两秒。
    #[test]
    fn leaves_large_or_unlimited_clamd_limits_alone() {
        let conf = "MaxFileSize 200M\n\
                    MaxScanSize 0\n\
                    StreamMaxLength 0\n\
                    PCREMaxFileSize 150M\n";
        assert!(
            raise_clamd_limits(conf).is_none(),
            "现值已经够宽松时不该改动配置"
        );

        // 缺键仍然要补，但只补缺的那一个。
        let partial = "MaxFileSize 500M\n";
        let patched = raise_clamd_limits(partial).expect("缺键要补");
        assert!(patched.starts_with("MaxFileSize 500M\n"));
        assert!(
            !patched.lines().any(|l| l.trim() == "MaxFileSize 100M"),
            "只升不降: {patched}"
        );
        assert!(patched.contains("MaxScanSize 200M"));
    }

    /// 判断"正在跑的配置是否已经是最新"：旧版 `no` / `50M` 必须识别为过期，
    /// 否则升级后应用会直接接管旧服务，用户以为有拦截实际没有。
    #[test]
    fn detects_outdated_on_access_conf() {
        let current = "OnAccessPrevention yes\nOnAccessMaxFileSize 100M\n";
        assert!(conf_text_is_current(current));

        let old = "OnAccessPrevention no\nOnAccessMaxFileSize 50M\n";
        assert!(!conf_text_is_current(old));
        assert!(!conf_text_is_current(
            "OnAccessPrevention yes\nOnAccessMaxFileSize 50M\n"
        ));
        // 注释里的键不能算数。
        assert!(!conf_text_is_current(
            "#OnAccessPrevention yes\nOnAccessMaxFileSize 100M\n"
        ));
        assert!(!conf_text_is_current(""));
    }

    #[test]
    fn parses_clamd_size_suffixes() {
        assert_eq!(parse_size("100"), Some(100));
        assert_eq!(parse_size("100M"), Some(100 * 1024 * 1024));
        assert_eq!(parse_size("1.5G"), Some(3 * 512 * 1024 * 1024));
        assert_eq!(parse_size("512K"), Some(512 * 1024));
        assert_eq!(parse_size("0"), Some(0));
        assert_eq!(parse_size("lots"), None);
        assert_eq!(parse_size("100X"), None);
    }

    /// 改 clamd 必须发生在启动 watcher 之前：顺序反了 watcher 会连上旧进程，
    /// 25M 以上的文件依旧被静默跳过。
    #[test]
    fn install_script_patches_clamd_before_starting_watcher() {
        let patched = raise_clamd_limits("MaxFileSize 25M\n").expect("需要抬高");
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\n",
            Path::new("/run/clamav/clamd.ctl"),
            None,
            Some(&patched),
        );
        let patch_at = script
            .find("/etc/clamav/clamd.conf.clv3000.bak")
            .expect("必须先备份再改写 clamd.conf");
        let start_at = script
            .find("systemctl restart clv3000-clamonacc.service")
            .expect("脚本要启动服务");
        assert!(
            patch_at < start_at,
            "clamd 上限必须在 watcher 启动之前生效: {script}"
        );
        assert!(script.contains(&base64(patched.as_bytes())));
        assert!(script.contains("systemctl restart clamav-daemon"));

        // 不需要改动时不出现任何 clamd 配置相关命令。
        let untouched = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\n",
            Path::new("/run/clamav/clamd.ctl"),
            None,
            None,
        );
        assert!(!untouched.contains("clamd.conf"));
        // 不需要抬上限时不备份/改写 clamd.conf；调度 priority 的 drop-in 是
        // 另一件事，只在首次安装时 try-restart 一次。
        assert!(!untouched.contains("clamd.conf.clv3000.bak"));
    }

    /// 重启 clamd 后要等它真正打开 socket 再启动 watcher；发行版 socket
    /// 位置不一定是 `/run/clamav`，必须使用实际探测到的那个。
    #[test]
    fn clamd_wait_uses_configured_socket() {
        let patched = raise_clamd_limits("MaxFileSize 25M\n").expect("需要抬高");
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\n",
            Path::new("/run/clamd.scan/clamd.sock"),
            None,
            Some(&patched),
        );
        assert!(
            script.contains("[ -S '/run/clamd.scan/clamd.sock' ]"),
            "应按实际 socket 等待 clamd: {script}"
        );
    }

    /// 生成的安装脚本会以 root 执行，语法错误等于"启用实时保护失败"。
    /// `sh -n` 只做语法检查，不执行任何命令、不需要 root。
    #[test]
    fn install_script_is_valid_posix_shell() {
        let patched = raise_clamd_limits("MaxFileSize 25M\n").expect("需要抬高");
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            "version = 2\nwatch = [\"/home/u/Downloads\"]\n",
            Path::new("/run/clamav/clamd.ctl"),
            Some(4321),
            Some(&patched),
        );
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
    fn base64_matches_reference_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn parses_systemctl_show_states() {
        assert_eq!(
            parse_show("ActiveState=active\nMainPID=1234\nResult=success\n"),
            ServiceState::Active { pid: 1234 }
        );
        assert_eq!(
            parse_show("ActiveState=activating\nMainPID=0\n"),
            ServiceState::Activating
        );
        assert_eq!(
            parse_show("ActiveState=inactive\nMainPID=0\n"),
            ServiceState::Inactive
        );
        assert_eq!(
            parse_show("ActiveState=failed\nMainPID=0\nResult=exit-code\nExecMainStatus=1\n"),
            ServiceState::Failed {
                detail: "systemd result: exit-code, exit status 1".to_string()
            }
        );
        assert!(matches!(
            parse_show("ActiveState=weird\nSubState=x\n"),
            ServiceState::Unknown(_)
        ));
    }

    /// 用户可控的监听路径不能以 shell 语法出现：base64 负载里只有 base64
    /// 字母表，脚本不会执行路径里的 `$()` 或引号。
    #[test]
    fn user_paths_are_not_interpreted_by_shell() {
        let nasty = "/home/u/$(touch /tmp/pwned)/'quote'";
        let conf = format!("version = 2\nwatch = [\"{nasty}\"]\n");
        let script = install_script(
            Path::new("/usr/bin/clv3000-agent"),
            &conf,
            Path::new("/run/clamav/clamd.ctl"),
            None,
            None,
        );
        assert!(
            !script.contains("touch /tmp/pwned"),
            "路径必须只出现在 base64 负载里: {script}"
        );
        assert!(script.contains(&base64(conf.as_bytes())));
    }
}
