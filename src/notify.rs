//! 桌面通知：自动扫描在后台跑完时告诉用户结果（窗口可能不可见/无焦点）。
//!
//! 用 `notify-send`（freedesktop 标准，GNOME/KDE/XFCE 都自带）而不是引入
//! zbus/notify-rust 依赖——项目定位是小体积便携扫描器，且通知只是附加反馈，
//! 失败必须完全静默（headless / 精简桌面没有通知守护进程是常态）。
//!
//! 安全约束：通知正文只包含计数，不携带文件路径/病毒名——它们来自 clamscan
//! stdout，是不可信输入；且路径属于用户隐私，不该出现在系统通知里。

/// 发一条通知。任何失败都静默忽略——通知永远不影响扫描主流程。
pub fn send(title: &str, body: &str, urgent: bool) {
    // 没有图形会话时直接跳过，省一次无谓的进程 spawn。
    let has_display =
        std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
    if !has_display {
        return;
    }

    let _ = std::process::Command::new("notify-send")
        .arg("-a")
        .arg("CLV3000")
        .arg("-u")
        .arg(if urgent { "critical" } else { "normal" })
        .arg(title)
        .arg(body)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// 通知里只显示路径尾部：正文宽度有限，一条 `/home/...` 的完整路径会把病毒名
/// 挤出可视区。实时监控的 GUI 与后台代理共用，避免两处文案长度不一致。
pub fn shorten_path(path: &str) -> String {
    const MAX: usize = 60;
    if path.chars().count() <= MAX {
        return path.to_string();
    }
    let tail: String = {
        let rev: Vec<char> = path.chars().rev().take(MAX - 1).collect();
        rev.into_iter().rev().collect()
    };
    format!("…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 没有 DISPLAY/WAYLAND_DISPLAY 时 `send` 绝不能 panic（headless 测试机）。
    #[test]
    fn send_is_silent_without_display() {
        send("title", "body", true);
    }
}
