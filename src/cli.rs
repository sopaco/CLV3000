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
    parse_scan_path_from(&args)
}

fn parse_scan_path_from(args: &[String]) -> Option<PathBuf> {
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

/// 解析后台代理的日志游标：`--cursor=<bytes>` / `--cursor <bytes>`。
///
/// 由 GUI 退出时传入（见 `realtime_agent::spawn`），缺失/非法时退回 0——
/// 从头读日志只会产生可被"路径已不存在"过滤掉的重复，不会漏报。
pub fn parse_agent_cursor() -> u64 {
    parse_agent_cursor_from(&std::env::args().collect::<Vec<_>>())
}

fn parse_agent_cursor_from(args: &[String]) -> u64 {
    for (i, arg) in args.iter().enumerate() {
        if let Some(value) = arg.strip_prefix("--cursor=") {
            if let Ok(cursor) = value.parse() {
                return cursor;
            }
        } else if arg == "--cursor"
            && let Some(next) = args.get(i + 1)
            && let Ok(cursor) = next.parse()
        {
            return cursor;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scan_path_both_forms() {
        let eq = vec!["clv3000".to_string(), "--scan-path=/tmp/a".to_string()];
        assert_eq!(parse_scan_path_from(&eq), Some(PathBuf::from("/tmp/a")));
        let spaced = vec![
            "clv3000".to_string(),
            "--scan-path".to_string(),
            "/tmp/b".to_string(),
        ];
        assert_eq!(parse_scan_path_from(&spaced), Some(PathBuf::from("/tmp/b")));
        assert_eq!(parse_scan_path_from(&["clv3000".to_string()]), None);
    }

    /// 代理游标缺失/非法时退回 0：宁可重复读旧行（会被路径存在性过滤），
    /// 也不能从半路开始漏掉检出。
    #[test]
    fn parses_agent_cursor_with_safe_default() {
        let eq = vec![
            "clv3000".to_string(),
            "--realtime-agent".to_string(),
            "--cursor=4096".to_string(),
        ];
        assert_eq!(parse_agent_cursor_from(&eq), 4096);
        let spaced = vec![
            "clv3000".to_string(),
            "--cursor".to_string(),
            "17".to_string(),
        ];
        assert_eq!(parse_agent_cursor_from(&spaced), 17);
        let missing = vec!["clv3000".to_string(), "--realtime-agent".to_string()];
        assert_eq!(parse_agent_cursor_from(&missing), 0);
        let bad = vec![
            "clv3000".to_string(),
            "--realtime-agent".to_string(),
            "--cursor=nope".to_string(),
        ];
        assert_eq!(parse_agent_cursor_from(&bad), 0);
    }
}
