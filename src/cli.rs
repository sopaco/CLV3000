//! 命令行参数解析。
//!
//! 只有两类参数与 Linux 相关：
//! - `--scan-path=<path>` / `--scan-path <path>`：冷启动时直接扫描指定文件/目录
//!   （桌面文件管理器的「打开方式」/手动调试都走这里）。
//! - `--show`：把已经在运行的实例窗口叫到前台。冷启动时等同于默认行为（显示窗口），
//!   已有实例时由 `single_instance::forward_show_request` 转发。
//!
//! 历史上 Windows/macOS 的 `--tray-only`、`--force-quarantine` 已随托盘与提权逻辑
//! 一起移除；未知参数会被忽略，保证旧的 `.desktop` 自启动文件不会因为多一个参数
//! 就启动失败。

use std::path::PathBuf;

/// 解析 `--scan-path=<path>` 和 `--scan-path <path>` 两种写法。
/// 只取第一次出现的一个，多个 `--scan-path` 没有意义。
pub fn parse_scan_path() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    for (i, arg) in args.iter().enumerate() {
        if let Some(path) = arg.strip_prefix("--scan-path=") {
            if !path.is_empty() {
                return Some(PathBuf::from(path));
            }
        } else if arg == "--scan-path"
            && let Some(next) = args.get(i + 1)
        {
            return Some(PathBuf::from(next));
        }
    }
    None
}
