//! 统一定位内置 ClamAV 目录、配置目录等路径。
//! 所有路径都以「exe 所在目录」为基准，方便便携版/发行版包共用同一套代码。

use std::path::{Path, PathBuf};

/// 可执行文件所在目录。
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 内置便携版 ClamAV 所在目录：`<exe目录>/clamav/`。
pub fn clamav_dir() -> PathBuf {
    exe_dir().join("clamav")
}

/// `clamscan` 可执行文件。
///
/// 优先级（2026-12 用户要求「发现并使用 apt 安装的 ClamAV」）：
/// 1. 发行版包管理器的 `/usr/bin/clamscan`（Debian/Ubuntu/Arch/Fedora 的
///    `clamav` 包都装在这里）；
/// 2. 随包内置的 `<exe>/clamav/clamscan`（便携/USB 应急场景）；
/// 3. 手动 `./configure --prefix=/usr/local/clamav` 编译安装的布局；
/// 4. 退回 PATH 上的 `clamscan`（从 .desktop 启动时 PATH 往往比 shell 里短，
///    所以前三条都用绝对路径优先）。
pub fn clamscan_path() -> PathBuf {
    let apt = PathBuf::from("/usr/bin/clamscan");
    if apt.is_file() {
        return apt;
    }
    let bundled = clamav_dir().join("clamscan");
    if bundled.is_file() {
        return bundled;
    }
    let manual = PathBuf::from("/usr/local/clamav/bin/clamscan");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("clamscan")
}

/// `freshclam` 可执行文件。优先级同 [`clamscan_path`]，额外覆盖发行版把
/// `freshclam` 装在 `/usr/sbin` 的布局。
pub fn freshclam_path() -> PathBuf {
    let apt = PathBuf::from("/usr/bin/freshclam");
    if apt.is_file() {
        return apt;
    }
    let apt_sbin = PathBuf::from("/usr/sbin/freshclam");
    if apt_sbin.is_file() {
        return apt_sbin;
    }
    let bundled = clamav_dir().join("freshclam");
    if bundled.is_file() {
        return bundled;
    }
    let manual = PathBuf::from("/usr/local/clamav/bin/freshclam");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("freshclam")
}

/// 在 PATH 里查找某个命令是否存在（不 spawn 子进程，纯路径判断，更轻）。
#[allow(dead_code)]
pub(crate) fn command_exists(name: &str) -> bool {
    if let Ok(paths) = std::env::var("PATH") {
        for dir in std::env::split_paths(&paths) {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

/// 病毒库目录：`<exe目录>/clamav/database/`。
pub fn clamav_database_dir() -> PathBuf {
    clamav_dir().join("database")
}

/// 解析出「真实可用」的病毒库目录，供 `engine` 调 `clamscan` 时显式传 `--database=`。
///
/// 候选顺序取决于实际选中的引擎（与 [`clamscan_path`] 的优先级保持一致）：
///
/// - **apt 安装的 `clamscan`**：`/var/lib/clamav`（发行版包默认库目录）→
///   `/usr/local/share/clamav` → 随包内置 `<exe>/clamav/database` → `~/.clamav`。
/// - **随包内置 / 手动安装**：`<exe>/clamav/database` → `/var/lib/clamav` →
///   `/usr/local/share/clamav` → `~/.clamav`。
///
/// 解析规则：优先返回「含真实签名文件（.cvd/.cld/.cud）」的目录。原因：开发机上
/// `<exe>/clamav/database` 常常是个空目录占位（打包时才有真实库），不能因为它存在就
/// 抢在用户已经下载好病毒库的 `~/.clamav` 之前；否则病毒库页会显示错误的空目录。
/// 当所有候选都不含签名文件时，才退回第一个存在的目录（便于 `freshclam` 联网拉取后写入）。
/// 都不存在时返回 `None`，此时 `engine` 不传 `--database=`，交给 clamscan 用其自身默认目录。
pub fn resolved_clamav_database_dir() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if crate::system_setup::is_apt_managed(&clamscan_path()) {
        candidates.push(PathBuf::from("/var/lib/clamav"));
        candidates.push(PathBuf::from("/usr/local/share/clamav"));
        candidates.push(clamav_database_dir());
    } else {
        candidates.push(clamav_database_dir());
        candidates.push(PathBuf::from("/var/lib/clamav"));
        candidates.push(PathBuf::from("/usr/local/share/clamav"));
    }
    // 用户级目录（免 sudo：`freshclam --datadir=~/.clamav`）
    if let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) {
        candidates.push(home.join(".clamav"));
    }
    // 优先：含签名文件的目录（开发机的空占位目录不会抢先）
    for c in &candidates {
        if has_signature_files(c) {
            return Some(c.clone());
        }
    }
    // 回退：都没有签名文件时，返回第一个存在的目录（供 freshclam 写入）
    candidates.into_iter().find(|p| p.is_dir())
}

/// 目录里是否含任意病毒库签名文件（.cvd/.cld/.cud）。
fn has_signature_files(dir: &std::path::Path) -> bool {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if let Some(ext) = e.path().extension().and_then(|e| e.to_str())
                && matches!(ext, "cvd" | "cld" | "cud")
            {
                return true;
            }
        }
    }
    false
}

/// `freshclam` 必须读一个配置文件（含 `DatabaseMirror`/`DatabaseDirectory`，
/// 且不能有官方示例的 `Example` 行），否则直接报 "Can't open/parse the config file"。
///
/// apt 安装的 `freshclam` 优先用发行版配置：Debian/Ubuntu 在 `/etc/clamav/`，
/// Arch/Fedora 在 `/etc/`。随包内置 / 用户级方案则优先与病毒库同目录的
/// `<库目录>/freshclam.conf`（免 sudo），再退回系统位置与随包配置。
pub fn freshclam_config_path() -> Option<PathBuf> {
    let apt = crate::system_setup::is_apt_managed(&freshclam_path());
    let etc_dirs = [
        PathBuf::from("/etc/clamav/freshclam.conf"),
        PathBuf::from("/etc/freshclam.conf"),
    ];
    let mut candidates: Vec<PathBuf> = Vec::new();
    if apt {
        candidates.extend(etc_dirs.iter().cloned());
    }
    if let Some(db) = resolved_clamav_database_dir() {
        candidates.push(db.join("freshclam.conf"));
    }
    if !apt {
        candidates.extend(etc_dirs.iter().cloned());
    }
    candidates.push(clamav_dir().join("freshclam.conf"));
    candidates.into_iter().find(|p| p.is_file())
}

/// 真实检查 `clamscan` 可执行文件（或 PATH 上的命令）是否存在。
/// 只有绝对路径才用 `is_file`，否则走 PATH 查找——避免把当前目录里的同名
/// 文件误判成已安装的引擎。
pub fn clamscan_available() -> bool {
    let p = clamscan_path();
    (p.is_absolute() && p.is_file()) || command_exists("clamscan")
}

/// 同 `clamscan_available`：真查文件 / PATH。
pub fn freshclam_available() -> bool {
    let p = freshclam_path();
    (p.is_absolute() && p.is_file()) || command_exists("freshclam")
}

/// 应用数据（配置）目录：`~/.config/CLV3000/`。
pub fn app_data_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.config_dir().join("CLV3000"))
        .unwrap_or_else(|| exe_dir().join("config"))
}

pub fn config_file_path() -> PathBuf {
    app_data_dir().join("config.toml")
}

/// 隔离区目录：`<配置目录>/quarantine/`。威胁文件被「隔离」时移进这里（见
/// `quarantine.rs`），不是删除——保留原文件内容，方便用户还原误报。
pub fn quarantine_dir() -> PathBuf {
    app_data_dir().join("quarantine")
}

pub fn ensure_dir(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
}

/// 用系统文件管理器打开一个目录——病毒库页「打开所在文件夹」按钮用。跟双击
/// 桌面上的文件夹图标是同一个操作，不是执行任意程序，风险可控。
///
/// `xdg-open` 是 freedesktop 标准：GNOME/KDE/XFCE 都会转到各自的文件管理器；
/// 没有桌面会话时它会失败并返回非零退出码，这里只看 spawn 是否成功。
pub fn open_in_file_explorer(dir: &Path) -> Result<(), String> {
    std::process::Command::new("xdg-open")
        .arg(dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open folder: {e}"))
}
