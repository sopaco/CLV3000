//! 开机自启动：设置页「General」tab 的开关。
//!
//! Linux 使用 freedesktop 的 XDG autostart：写
//! `~/.config/autostart/clv3000-agent.desktop`，GNOME/KDE/XFCE 登录时都会扫描
//! 这个目录。
//!
//! 自启动的是**后台代理** `clv3000-agent`，不是 GUI：登录后立即开始实时防护、
//! 定时扫描与自动更新，不弹出任何窗口。用户要看界面时再点应用图标；GUI 会连接
//! 已经在跑的代理，而不是再起一套 ClamAV 操作。
//!
//! 旧版本曾把 GUI 本身写进 `clv3000.desktop`。应用尚未发布，这里不做兼容：开启
//! 自启动时顺手删掉旧文件，避免登录后既弹窗口又跑代理。

/// 探测当前是否已注册为开机自启动。
pub fn is_enabled() -> bool {
    imp::is_enabled()
}

/// 自启动 desktop 文件的路径（文件可能不存在）。完整性校验用它建立基线，
/// 以便发现「恶意程序悄悄写了一个 autostart 做持久化」。
pub fn desktop_file_path() -> Option<std::path::PathBuf> {
    imp::desktop_path()
}

/// 把旧版（直接启动代理、没有 `--supervise`）的自启动条目升级为当前格式。
///
/// 只在用户已经启用自启动时改写；幂等，写文件仍走 `set_enabled` 的统一路径。
pub fn migrate_if_needed() {
    if !is_enabled() {
        return;
    }
    let Some(path) = desktop_file_path() else {
        return;
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    if !text.contains("--supervise") {
        let _ = set_enabled(true);
    }
}

/// 开启/关闭开机自启动。失败时返回可展示给用户的错误信息。
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    imp::set_enabled(enabled)
}

mod imp {
    use std::path::PathBuf;

    const FILE_NAME: &str = "clv3000-agent.desktop";
    /// 旧版 GUI 自启动文件；开启新自启动时清理掉。
    const LEGACY_FILE_NAME: &str = "clv3000.desktop";

    /// `~/.config/autostart/clv3000-agent.desktop`（`BaseDirs::config_dir()` 在
    /// Linux 上遵守 `XDG_CONFIG_HOME`，默认就是 `~/.config`）。
    pub(super) fn desktop_path() -> Option<PathBuf> {
        let base = directories::BaseDirs::new()?;
        Some(base.config_dir().join("autostart").join(FILE_NAME))
    }

    fn legacy_desktop_path() -> Option<PathBuf> {
        let base = directories::BaseDirs::new()?;
        Some(base.config_dir().join("autostart").join(LEGACY_FILE_NAME))
    }

    pub fn is_enabled() -> bool {
        desktop_path().map(|p| p.is_file()).unwrap_or(false)
    }

    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        let Some(path) = desktop_path() else {
            return Err("Failed to resolve home directory".to_string());
        };
        if enabled {
            let exe = crate::paths::agent_exe_path();
            if !exe.is_file() {
                return Err(format!("Background agent not found at {}", exe.display()));
            }
            if let Some(parent) = path.parent() {
                crate::paths::ensure_dir(parent);
            }
            // `Exec=` 里含空格的路径必须整体加双引号（exec key 的引号规则与 shell
            // 不同，但双引号包裹是规范的写法）。`X-GNOME-Autostart-enabled` 是
            // GNOME 认的开关，KDE/XFCE 忽略未知键但同样会按文件存在与否加载它。
            let contents = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=CLV3000 Protection\n\
                 Comment=CLV3000 background protection (real-time scanning, scheduled scans, updates)\n\
                 Exec=\"{}\" --supervise\n\
                 Terminal=false\n\
                 NoDisplay=true\n\
                 X-GNOME-Autostart-enabled=true\n",
                exe.display()
            );
            std::fs::write(&path, contents)
                .map_err(|e| format!("Failed to write autostart entry: {e}"))?;
            // 这是应用自己写的，同步更新完整性基线；否则会被当成外部篡改。
            crate::selfprotect::record_written(&path);
            // 旧版 GUI 自启动文件：删掉，避免登录时又弹一次窗口。
            if let Some(legacy) = legacy_desktop_path()
                && legacy.exists()
            {
                let _ = std::fs::remove_file(legacy);
            }
            Ok(())
        } else {
            // 只删文件，不动当前正在跑的代理——「关闭开机自启动」只影响以后登录。
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("Failed to remove autostart entry: {e}"))?;
                // 记录「已删除」，避免校验时把缺失当成异常。
                crate::selfprotect::record_written(&path);
            }
            if let Some(legacy) = legacy_desktop_path()
                && legacy.exists()
            {
                let _ = std::fs::remove_file(legacy);
            }
            Ok(())
        }
    }
}
