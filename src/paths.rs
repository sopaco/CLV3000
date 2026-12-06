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

/// 内置便携版 ClamAV 里的 `clamscan` 可执行文件。优先用随包内置的
/// `clamav/clamscan`，其次系统安装位置，最后退回 PATH 上的 `clamscan`。
#[allow(dead_code)]
pub fn clamscan_path() -> PathBuf {
    let bundled = clamav_dir().join("clamscan");
    if bundled.is_file() {
        return bundled;
    }
    // 手动 `./configure --prefix=/usr/local/clamav` 编译安装的经典布局。
    let system = PathBuf::from("/usr/local/clamav/bin/clamscan");
    if system.is_file() {
        return system;
    }
    // 发行版包管理器的位置：Debian/Ubuntu/Arch/Fedora 的 `clamav` 包都装在
    // `/usr/bin/clamscan`。识别到就用绝对路径，省得依赖启动器的 PATH
    // （从 .desktop 自启动时 PATH 往往比 shell 里短）。
    let distro = PathBuf::from("/usr/bin/clamscan");
    if distro.is_file() {
        return distro;
    }
    PathBuf::from("clamscan")
}

/// 内置便携版 ClamAV 里的 `freshclam` 可执行文件。规则同 `clamscan_path`。
#[allow(dead_code)]
pub fn freshclam_path() -> PathBuf {
    let bundled = clamav_dir().join("freshclam");
    if bundled.is_file() {
        return bundled;
    }
    let system = PathBuf::from("/usr/local/clamav/bin/freshclam");
    if system.is_file() {
        return system;
    }
    let distro = PathBuf::from("/usr/bin/freshclam");
    if distro.is_file() {
        return distro;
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
/// 候选（按顺序）：
/// 1. 随包内置的 `<exe>/clamav/database`。
/// 2. Debian/Ubuntu 的 `/var/lib/clamav`（发行版包默认库目录）。
/// 3. 源码安装的 `/usr/local/share/clamav`。
/// 4. 用户级目录 `~/.clamav` —— 开发机 / 免 sudo 方案（`freshclam --datadir` 指到那里）。
///
/// 解析规则：优先返回「含真实签名文件（.cvd/.cld/.cud）」的目录。原因：开发机上
/// `<exe>/clamav/database` 常常是个空目录占位（打包时才有真实库），不能因为它存在就
/// 抢在用户已经下载好病毒库的 `~/.clamav` 之前；否则病毒库页会显示错误的空目录。
/// 当所有候选都不含签名文件时，才退回第一个存在的目录（便于 `freshclam` 联网拉取后写入）。
/// 都不存在时返回 `None`，此时 `engine` 不传 `--database=`，交给 clamscan 用其自身默认目录。
pub fn resolved_clamav_database_dir() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.push(clamav_database_dir());
    candidates.push(PathBuf::from("/var/lib/clamav"));
    candidates.push(PathBuf::from("/usr/local/share/clamav"));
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
/// 系统默认位置在手动安装时往往不存在，所以这里优先用与病毒库同目录的
/// `<库目录>/freshclam.conf`（开发机免 sudo 方案），其次系统默认位置，再其次
/// 随包内置 `<exe>/clamav/freshclam.conf`。都没有则返回 None。
pub fn freshclam_config_path() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(db) = resolved_clamav_database_dir() {
        candidates.push(db.join("freshclam.conf"));
    }
    // Debian/Ubuntu 的 clamav 包把配置放在 /etc/clamav/，Arch/Fedora 直接放 /etc/。
    candidates.push(PathBuf::from("/etc/clamav/freshclam.conf"));
    candidates.push(PathBuf::from("/etc/freshclam.conf"));
    candidates.push(clamav_dir().join("freshclam.conf"));
    candidates.into_iter().find(|p| p.is_file())
}

/// 真实检查 `clamscan` 可执行文件（或 PATH 上的命令）是否存在。
pub fn clamscan_available() -> bool {
    let p = clamscan_path();
    p.is_file() || command_exists("clamscan")
}

/// 同 `clamscan_available`：真查文件 / PATH。
pub fn freshclam_available() -> bool {
    let p = freshclam_path();
    p.is_file() || command_exists("freshclam")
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
