//! 设置页跨帧状态。

use crate::config::AiOptions;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    General,
    /// AI 安全审计的推理点配置（OpenAI 兼容）。
    Ai,
    Quarantine,
    Ignored,
    /// 应用 / 引擎 / 系统信息与项目链接（只读，放在最后）。
    About,
}

/// 隔离区条目的待确认动作。还原会让文件重新变成可执行/可打开状态，永久删除
/// 不可撤销——两者都不该点一下就执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuarantineConfirm {
    Restore,
    Delete,
}

pub(crate) struct SettingsState {
    pub(crate) tab: SettingsTab,
    pub(crate) autostart_enabled: Option<bool>,
    #[allow(dead_code)] // 仅 cfg(windows) 的 context_menu_row 读取；macOS 上只写不读
    pub(crate) context_menu_enabled: Option<bool>,
    /// 隔离区待确认的 `(条目下标, 动作)`；确认弹窗关闭后清空。
    pub(crate) quarantine_confirm: Option<(usize, QuarantineConfirm)>,
    /// AI 设置的编辑草稿：`None` 表示尚未初始化，进入 tab 时从 config 复制。
    /// 文本输入不能每帧直接写 config.toml，所以要有一个显式的 Save。
    pub(crate) ai_draft: Option<AiOptions>,
    pub(crate) ai_show_key: bool,
    /// 「Test connection」的结果（异步探测完成后由后台线程回传填入）。
    pub(crate) ai_probe: Option<Result<String, String>>,
    /// 已经发出探测、还没收到结果。
    pub(crate) ai_probe_pending: bool,
}

impl SettingsState {
    pub(super) fn new() -> Self {
        Self {
            tab: SettingsTab::General,
            autostart_enabled: None,
            context_menu_enabled: None,
            quarantine_confirm: None,
            ai_draft: None,
            ai_show_key: false,
            ai_probe: None,
            ai_probe_pending: false,
        }
    }
}
