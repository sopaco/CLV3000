//! 病毒库页状态：freshclam 更新、版本查询、引擎探测缓存。

use crate::clamav_info::ClamAvInfo;
use crate::paths;
use crate::system_setup::{self, Detection, InstallMsg};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

use super::super::freshclam::run_freshclam;

/// 病毒库更新结果：区分"真的更新了"和"已经是最新、无需更新"。
#[derive(Debug, Clone, Copy)]
pub(crate) enum UpdateOutcome {
    Updated,
    AlreadyUpToDate,
}

/// apt 安装引导的界面阶段。`Confirm` 是用户刚点「Install with apt」、
/// 还没真正执行提权安装的状态；`Installing` 之后不能再取消。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallPhase {
    Idle,
    Confirm,
    Installing,
    Succeeded,
    Failed,
}

pub(crate) struct EngineProbe {
    pub(crate) available: bool,
    pub(crate) detail_dir: PathBuf,
}

pub(crate) struct VirusDbState {
    pub(crate) updating: bool,
    rx: Option<Receiver<Result<UpdateOutcome, String>>>,
    version_rx: Option<Receiver<String>>,
    /// 页面内容高度缓存（垂直居中用，见 `widgets::vertically_centered`）。
    pub(crate) content_height: f32,
    pub(crate) db_version: Option<String>,
    engine_probe: Option<EngineProbe>,
    /// 本次运行是否已经发起过一次自动检查。自动检查只在启动后做一次
    /// （结果与「上次检查」时间一起展示），不做高频轮询。
    auto_check_done: bool,
    /// 系统里 ClamAV / apt / pkexec / 更新服务的存在性探测（惰性缓存）。
    setup_probe: Option<Detection>,
    pub(crate) install_phase: InstallPhase,
    pub(crate) install_log: Vec<String>,
    pub(crate) install_error: Option<String>,
    install_rx: Option<Receiver<InstallMsg>>,
}

impl VirusDbState {
    pub(super) fn new() -> Self {
        Self {
            updating: false,
            rx: None,
            version_rx: None,
            content_height: 0.0,
            db_version: None,
            engine_probe: None,
            auto_check_done: false,
            setup_probe: None,
            install_phase: InstallPhase::Idle,
            install_log: Vec::new(),
            install_error: None,
            install_rx: None,
        }
    }

    /// 系统环境探测（ClamAV 可执行文件、apt、pkexec、更新服务）。
    /// 只做文件存在性判断，缓存到安装成功/手动刷新为止。
    pub(crate) fn setup(&mut self) -> &Detection {
        self.setup_probe.get_or_insert_with(Detection::detect)
    }

    pub(crate) fn invalidate_setup_probe(&mut self) {
        self.setup_probe = None;
    }

    /// 用户在应用外手动安装/卸载 ClamAV 后，重新探测引擎与版本。
    pub(crate) fn recheck_environment(&mut self, ctx: &egui::Context) {
        self.setup_probe = None;
        self.engine_probe = None;
        self.db_version = None;
        self.refresh_db_version(ctx.clone());
    }

    pub(crate) fn is_installing(&self) -> bool {
        self.install_phase == InstallPhase::Installing
    }

    /// 打开 apt 安装引导（显示确认步骤）。真正执行由 `start_install` 完成。
    pub(crate) fn open_install(&mut self) {
        self.install_phase = InstallPhase::Confirm;
        self.install_error = None;
    }

    pub(crate) fn close_install(&mut self) {
        if self.is_installing() {
            return;
        }
        self.install_phase = InstallPhase::Idle;
        self.install_log.clear();
        self.install_error = None;
        self.install_rx = None;
    }

    /// 用户确认后，在后台线程执行 apt 安装。失败（例如没有 pkexec）直接进入
    /// `Failed` 阶段，界面上仍能看到可复制的手动命令。
    pub(crate) fn start_install(&mut self) {
        if self.is_installing() {
            return;
        }
        let detection = self.setup().clone();
        let plan = match detection.install_plan() {
            Ok(plan) => plan,
            Err(e) => {
                self.install_phase = InstallPhase::Failed;
                self.install_error = Some(e);
                return;
            }
        };
        let (tx, rx) = std::sync::mpsc::channel();
        self.install_rx = Some(rx);
        self.install_log.clear();
        self.install_error = None;
        self.install_phase = InstallPhase::Installing;
        std::thread::spawn(move || system_setup::run_install(plan, tx));
    }

    /// 每帧排空安装日志；完成时刷新引擎/版本探测。返回给用户的 Toast 文案。
    pub(crate) fn poll_install(&mut self, ctx: &egui::Context) -> Option<String> {
        let rx = self.install_rx.take()?;
        let mut finished = false;
        let mut toast = None;
        loop {
            match rx.try_recv() {
                Ok(InstallMsg::Line(line)) => {
                    // 日志只保留最近 400 行：apt 输出可能很长，界面只做进度展示。
                    if self.install_log.len() >= 400 {
                        self.install_log.remove(0);
                    }
                    self.install_log.push(line);
                }
                Ok(InstallMsg::Finished(result)) => {
                    finished = true;
                    match result {
                        Ok(()) => {
                            self.install_phase = InstallPhase::Succeeded;
                            self.invalidate_setup_probe();
                            self.engine_probe = None;
                            self.db_version = None;
                            self.refresh_db_version(ctx.clone());
                            toast = Some("ClamAV installed successfully".to_string());
                        }
                        Err(e) => {
                            self.install_phase = InstallPhase::Failed;
                            self.install_error = Some(e.clone());
                            toast = Some(format!("Installation failed: {e}"));
                        }
                    }
                    break;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    finished = true;
                    self.install_phase = InstallPhase::Failed;
                    self.install_error = Some("Installer stopped unexpectedly".to_string());
                    toast = Some("Installation failed".to_string());
                    break;
                }
            }
        }
        if !finished {
            self.install_rx = Some(rx);
        }
        toast
    }

    pub(crate) fn engine_probe(&mut self) -> &EngineProbe {
        if self.engine_probe.is_none() {
            let available = paths::clamscan_available();
            let detail_dir = if available {
                paths::resolved_clamav_database_dir().unwrap_or_else(paths::clamav_database_dir)
            } else {
                paths::clamav_dir()
            };
            self.engine_probe = Some(EngineProbe {
                available,
                detail_dir,
            });
        }
        self.engine_probe.as_ref().expect("just set above")
    }

    pub(super) fn invalidate_engine_probe(&mut self) {
        self.engine_probe = None;
    }

    pub(crate) fn refresh_db_version(&mut self, ctx: egui::Context) {
        if self.version_rx.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.version_rx = Some(rx);
        std::thread::spawn(move || {
            let v = ClamAvInfo::database_version();
            let _ = tx.send(v);
            ctx.request_repaint();
        });
    }

    pub(crate) fn start_update(&mut self, ctx: egui::Context) {
        if self.updating || !paths::freshclam_available() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.rx = Some(rx);
        self.updating = true;
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run_freshclam))
                .unwrap_or_else(|payload| {
                    let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                        (*s).to_string()
                    } else if let Some(s) = payload.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "unknown panic payload".to_string()
                    };
                    Err(format!("Update thread panicked: {msg}"))
                });
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    /// 自动检查：本次运行只发起一次（`auto_check_done` 置位后不再重复）。
    /// 放在 `poll_background` 每帧调用里，返回 true 表示这一帧发起了检查。
    pub(crate) fn maybe_auto_update(&mut self, ctx: egui::Context) -> bool {
        if self.auto_check_done || self.updating {
            return false;
        }
        self.auto_check_done = true;
        if !paths::freshclam_available() {
            return false;
        }
        // apt 安装的 freshclam 写入 `/var/lib/clamav` 需要管理员授权。自动检查
        // 不应该在启动时静默弹 polkit 授权框：这种情况交给系统的
        // `clamav-freshclam` 服务，用户在界面上手动点「Update Database」时再提权。
        let needs_elevation = {
            let detection = self.setup();
            !detection.is_root
                && detection
                    .freshclam
                    .as_deref()
                    .map(system_setup::is_apt_managed)
                    .unwrap_or(false)
        };
        if needs_elevation {
            return false;
        }
        self.start_update(ctx);
        true
    }

    pub(super) fn poll(&mut self) -> Option<Result<UpdateOutcome, String>> {
        let update_result = match self.rx.as_ref().map(|rx| rx.try_recv()) {
            Some(Ok(r)) => {
                self.updating = false;
                self.rx = None;
                Some(r)
            }
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                self.updating = false;
                self.rx = None;
                Some(Err("Update thread stopped unexpectedly".to_string()))
            }
            _ => None,
        };

        match self.version_rx.as_ref().map(|rx| rx.try_recv()) {
            Some(Ok(v)) => {
                self.db_version = Some(v);
                self.version_rx = None;
            }
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                self.version_rx = None;
            }
            _ => {}
        }

        update_result
    }
}
