//! 用 systemd 托管 `clamonacc`：让实时监控在 CLV3000 关闭后仍然生效，并在
//! 开机时自动启动——不需要每次登录都输入 polkit 密码。
//!
//! 背景：`clamonacc` 必须以 root 运行（fanotify）。旧实现每次应用启动都用
//! `pkexec` 拉起，而 Ubuntu 默认的 `org.freedesktop.policykit.exec` 是
//! `auth_admin`（不带 keep），所以每次登录都会弹密码框；更糟的是 CLV3000 没
//! 运行时实时监控完全空窗。把 `clamonacc` 做成系统服务后：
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

/// 生成 unit 文本。参数来自 `realtime::clamonacc_args`，避免和回退路径漂移。
pub fn unit_text(clamonacc: &Path) -> String {
    let args = crate::realtime::clamonacc_args(
        &paths::realtime_system_conf(),
        &paths::realtime_system_log(),
        &paths::realtime_system_watch_list(),
        &paths::realtime_system_exclude_list(),
    );
    format!(
        "[Unit]\n\
         Description=CLV3000 real-time on-access scanner (clamonacc)\n\
         Documentation=man:clamonacc(8)\n\
         After=clamav-daemon.service\n\
         Wants=clamav-daemon.service\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={clamonacc} {args}\n\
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
        clamonacc = clamonacc.display(),
        args = args.join(" "),
        log = paths::realtime_system_log().display(),
    )
}

/// 安装/更新服务并启动它。`legacy_pid` 是升级前由 `pkexec` 拉起、仍在运行的
/// clamonacc；脚本会在确认 `/proc/<pid>/comm` 仍是 clamonacc 后停掉它，避免
/// 同一台机器上出现两个 root 监听进程。pid 是整数，不经过 shell 解释。
pub fn install_script(
    clamonacc: &Path,
    conf: &str,
    watch: &[PathBuf],
    excludes: &[PathBuf],
    legacy_pid: Option<u32>,
) -> String {
    let mut script = String::new();
    script.push_str("set -e\n");
    script.push_str("/usr/bin/install -d -m 0755 /etc/clv3000 /var/log/clv3000\n");
    // 日志由 root 的 clamonacc 写，应用只读。先确保权限是 0644，否则旧文件
    // 如果是 0600，CLV3000 读不到检出（不会报错，只是永远没有告警）。
    script.push_str(
        "/usr/bin/touch /var/log/clv3000/clamonacc.log\n\
         /usr/bin/chmod 0644 /var/log/clv3000/clamonacc.log\n\
         /usr/bin/chown root:root /var/log/clv3000/clamonacc.log\n",
    );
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
        &paths::realtime_system_conf(),
        conf.as_bytes(),
    ));
    script.push_str(&write_lines_script(
        &paths::realtime_system_watch_list(),
        watch,
    ));
    script.push_str(&write_lines_script(
        &paths::realtime_system_exclude_list(),
        excludes,
    ));
    script.push_str(&write_file_script(
        &paths::realtime_service_unit(),
        unit_text(clamonacc).as_bytes(),
    ));
    script.push_str("/usr/bin/systemctl daemon-reload\n");
    script.push_str(&format!(
        "/usr/bin/systemctl enable {SERVICE_NAME} >/dev/null\n"
    ));
    // 已运行时也重启一次：Apply 改了清单，systemd 不会自动重读。
    script.push_str(&format!("/usr/bin/systemctl restart {SERVICE_NAME}\n"));
    script
}

/// 停止并禁用服务，同时移除 unit（保留 `/etc/clv3000` 配置，下次 Enable 直接重建）。
pub fn stop_script() -> String {
    format!(
        "/usr/bin/systemctl disable --now {SERVICE_NAME} >/dev/null 2>&1 || true\n\
         /usr/bin/rm -f {unit}\n\
         /usr/bin/systemctl daemon-reload\n",
        unit = paths::realtime_service_unit().display(),
    )
}

fn write_lines_script(path: &Path, lines: &[PathBuf]) -> String {
    let mut text = String::new();
    for line in lines {
        text.push_str(&line.display().to_string());
        text.push('\n');
    }
    write_file_script(path, text.as_bytes())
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
    fn unit_uses_watch_list_and_system_paths() {
        let unit = unit_text(Path::new("/usr/sbin/clamonacc"));
        assert!(unit.contains("After=clamav-daemon.service"));
        assert!(unit.contains("Wants=clamav-daemon.service"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains(
            "ExecStart=/usr/sbin/clamonacc --foreground --fdpass \
             --config-file=/etc/clv3000/clamonacc.conf \
             --log=/var/log/clv3000/clamonacc.log \
             --watch-list=/etc/clv3000/watch.txt \
             --exclude-list=/etc/clv3000/exclude.txt"
        ));
        assert!(
            !unit.contains("--include-list"),
            "clamonacc 只认 --watch-list: {unit}"
        );
    }

    #[test]
    fn install_script_writes_root_owned_config_and_enables_service() {
        let script = install_script(
            Path::new("/usr/sbin/clamonacc"),
            "LocalSocket /run/clamav/clamd.ctl\n",
            &[PathBuf::from("/home/u/Downloads")],
            &[PathBuf::from("/proc")],
            Some(4321),
        );
        assert!(script.contains("/etc/clv3000/clamonacc.conf"));
        assert!(script.contains("/etc/clv3000/watch.txt"));
        assert!(script.contains("/etc/clv3000/exclude.txt"));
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
        let nasty = PathBuf::from("/home/u/$(touch /tmp/pwned)/'quote'");
        let script = install_script(
            Path::new("/usr/sbin/clamonacc"),
            "config\n",
            std::slice::from_ref(&nasty),
            &[],
            None,
        );
        assert!(
            !script.contains("touch /tmp/pwned"),
            "路径必须只出现在 base64 负载里: {script}"
        );
        let encoded_line = format!("{}\n", nasty.display());
        assert!(script.contains(&base64(encoded_line.as_bytes())));
    }
}
