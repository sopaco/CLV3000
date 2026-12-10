//! 设置页跨帧状态。

use crate::folder_picker;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    QuarantineIgnore,
    General,
    Realtime,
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

pub(crate) struct SettingsState {
    pub(crate) tab: SettingsTab,
    pub(crate) autostart_enabled: Option<bool>,
    /// 是否有可用的原生目录选择器（缓存，避免每帧扫 PATH）。
    pub(crate) picker_available: Option<bool>,
    pub(crate) picker: Option<PendingPick>,
    /// 没有原生选择器时的手输兜底：`(目标列表, 正在输入的路径)`。
    pub(crate) manual_entry: Option<(PathListTarget, String)>,
}

impl SettingsState {
    pub(super) fn new() -> Self {
        Self {
            tab: SettingsTab::General,
            autostart_enabled: None,
            picker_available: None,
            picker: None,
            manual_entry: None,
        }
    }

    pub(crate) fn picker_available(&mut self) -> bool {
        *self
            .picker_available
            .get_or_insert_with(folder_picker::available)
    }
}
