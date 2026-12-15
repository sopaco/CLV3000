//! 主界面编排：模块声明、`Page` 路由枚举，以及 `App` 的对外导出。

mod app_shell;
mod chrome;
mod core;
mod events;
mod pages;
mod settings;
mod util;

#[cfg(test)]
mod ui_preview;

pub use app_shell::App;

/// 关于独占窗口的尺寸（关于窗的 UI 测试要用它还原真实窗口大小）。
/// Linux 版本没有可达的关于入口，因此只在测试构建里保留。
#[cfg(test)]
pub(crate) const ABOUT_WINDOW_SIZE: [f32; 2] = [480.0, 512.0];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Dashboard,
    SecureNet,
    QuickScan,
    VirusDb,
    AiAudit,
    FullScan,
    History,
    Settings,
}
