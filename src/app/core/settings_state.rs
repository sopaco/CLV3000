//! 设置页跨帧状态。

use crate::config::AiOptions;
use crate::folder_picker;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    Quarantine,
    Ignored,
    General,
    /// AI 安全审计的推理点配置（OpenAI 兼容）。
    Ai,
    Realtime,
    /// 应用 / 引擎 / 系统信息与项目链接（只读，放在最后）。
    About,
}

/// 设置页里四个路径列表：扫描包含/排除、实时监控监听/排除。
///
/// 一个枚举统一四种列表，`+` 按钮才知道选中结果该塞进哪个 `Vec`；否则要写四份
/// 几乎一样的「等 picker 结果」逻辑。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathListTarget {
    ScanInclude,
    ScanExclude,
    RealtimeWatch,
    RealtimeExclude,
}

/// 一次进行中的原生目录选择（后台线程跑 zenity/kdialog）。
pub(crate) struct PendingPick {
    pub target: PathListTarget,
    pub rx: Receiver<Result<Option<PathBuf>, String>>,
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
    /// 是否有可用的原生目录选择器（缓存，避免每帧扫 PATH）。
    pub(crate) picker_available: Option<bool>,
    pub(crate) picker: Option<PendingPick>,
    /// 没有原生选择器时的手输兜底：`(目标列表, 正在输入的路径)`。
    pub(crate) manual_entry: Option<(PathListTarget, String)>,
    /// 隔离区待确认的 `(条目下标, 动作)`；确认弹窗关闭后清空。
    pub(crate) quarantine_confirm: Option<(usize, QuarantineConfirm)>,
    /// AI 设置的编辑草稿：`None` 表示尚未初始化，进入 tab 时从 config 复制。
    /// 文本输入不能每帧直接写 config.toml，所以要有一个显式的 Save。
    pub(crate) ai_draft: Option<AiOptions>,
    pub(crate) ai_show_key: bool,
    /// 「Test connection」的结果（异步探测完成后由代理事件填入）。
    pub(crate) ai_probe: Option<Result<String, String>>,
    /// 已经发出探测、还没收到结果。
    pub(crate) ai_probe_pending: bool,
}

impl SettingsState {
    pub(super) fn new() -> Self {
        Self {
            tab: SettingsTab::General,
            autostart_enabled: None,
            picker_available: None,
            picker: None,
            manual_entry: None,
            quarantine_confirm: None,
            ai_draft: None,
            ai_show_key: false,
            ai_probe: None,
            ai_probe_pending: false,
        }
    }

    pub(crate) fn picker_available(&mut self) -> bool {
        *self
            .picker_available
            .get_or_insert_with(folder_picker::available)
    }
}
