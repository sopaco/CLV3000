//! CLV3000 共享库：GUI（`clv3000`）与后台代理（`clv3000-agent`）共用同一套
//! 配置、路径、扫描与 ClamAV 封装。
//!
//! 进程边界：
//! - `clv3000-agent`：headless 常驻进程，拥有**所有** ClamAV 操作（按需扫描、
//!   freshclam 更新、clamd / clamonacc 生命周期、实时检出处置）以及自动扫描/
//!   自动更新调度。由 XDG autostart 在登录时拉起，GUI 未运行时也在保护机器。
//! - `clv3000`：eframe GUI，只负责渲染与用户交互；扫描/更新/实时防护都通过
//!   Unix socket IPC 请求代理执行，并订阅代理事件流展示进度与结果。

pub mod agent;
pub mod agent_client;
pub mod auto_scan;
pub mod autostart;
pub mod clamav_info;
pub mod cli;
pub mod config;
pub mod dnsd;
pub mod folder_picker;
pub mod freshclam;
pub mod icon_data;
pub mod icons;
pub mod localtime;
pub mod notify;
pub mod paths;
pub mod quarantine;
pub mod realtime;
pub mod realtime_service;
pub mod realtime_view;
pub mod rtwatch;
pub mod scan;
pub mod securenet;
pub mod selfprotect;
pub mod single_instance;
pub mod supervisor;
pub mod sysmon;
pub mod system_info;
pub mod system_setup;
pub mod theme;
pub mod wakeup;
pub mod widgets;

pub mod app;

// 应用/系统信息现在由设置页的 About tab 承担；这个独占窗口的「关于」视图
// 没有可达入口（托盘菜单已被移除），只为 UI 回归测试保留，避免把一段无法
// 触达的界面编进发布二进制。
#[cfg(test)]
pub mod about_dialog;
