//! 开机自启动：设置页「Autostart」tab 的开关。
//!
//! Linux 使用 freedesktop 的 XDG autostart：写 `~/.config/autostart/clv3000.desktop`，
//! GNOME/KDE/XFCE 登录时都会扫描这个目录。
//!
//! 不自带任何「隐藏启动」参数——Linux 版本没有系统托盘（`--tray-only` 这类概念
//! 已随托盘移除），隐藏启动会让进程既没有窗口也没有托盘图标，用户完全找不到它。
//! 因此开机自启动 = 登录后把主窗口正常显示出来。

/// 探测当前是否已注册为开机自启动。
pub fn is_enabled() -> bool {
    imp::is_enabled()
}

/// 开启/关闭开机自启动。失败时返回可展示给用户的错误信息。
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    imp::set_enabled(enabled)
}

/// 拿当前 exe 的绝对路径；拿不到就没法写自启动项，直接报错而不是写一个空路径。
fn exe_path() -> Result<std::path::PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("Failed to resolve executable path: {e}"))
}

mod imp {
    use super::exe_path;
    use std::path::PathBuf;

    const FILE_NAME: &str = "clv3000.desktop";

    /// `~/.config/autostart/clv3000.desktop`（`BaseDirs::config_dir()` 在 Linux 上
    /// 遵守 `XDG_CONFIG_HOME`，默认就是 `~/.config`）。
    fn desktop_path() -> Option<PathBuf> {
        let base = directories::BaseDirs::new()?;
        Some(base.config_dir().join("autostart").join(FILE_NAME))
    }

    pub fn is_enabled() -> bool {
        desktop_path().map(|p| p.is_file()).unwrap_or(false)
    }

    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        let Some(path) = desktop_path() else {
            return Err("Failed to resolve home directory".to_string());
        };
        if enabled {
            let exe = exe_path()?;
            if let Some(parent) = path.parent() {
                crate::paths::ensure_dir(parent);
            }
            // `Exec=` 里含空格的路径必须整体加双引号（exec key 的引号规则与 shell
            // 不同，但双引号包裹是规范的写法）。`X-GNOME-Autostart-enabled` 是
            // GNOME 认的开关，KDE/XFCE 忽略未知键但同样会按文件存在与否加载它。
            let contents = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=CLV3000\n\
                 Comment=Lightweight antivirus scanner\n\
                 Exec=\"{}\"\n\
                 Terminal=false\n\
                 NoDisplay=false\n\
                 X-GNOME-Autostart-enabled=true\n",
                exe.display()
            );
            std::fs::write(&path, contents)
                .map_err(|e| format!("Failed to write autostart entry: {e}"))?;
            Ok(())
        } else {
            // 只删文件，不动当前正在跑的进程——「关闭开机自启动」只影响以后登录。
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("Failed to remove autostart entry: {e}"))?;
            }
            Ok(())
        }
    }
}
