//! 病毒库页状态：更新请求（由代理执行）、版本展示、引擎探测缓存。
//!
//! freshclam 调用已经移到 `clv3000-agent`；这里只负责 UI 状态与 IPC。

use crate::freshclam::UpdateOutcome;
use crate::paths;
use crate::system_setup::{self, Detection, InstallMsg, Needs};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

/// `systemctl is-active` 会 spawn 子进程；病毒库页每帧都会问一次，必须节流。
const SERVICE_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// 安装线程结束后，排空日志时返回给 UI 的结果。
#[derive(Debug, Clone)]
pub(crate) enum InstallEvent {
    Succeeded,
    Failed(String),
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
    /// 页面内容高度缓存（垂直居中用，见 `widgets::vertically_centered`）。
    pub(crate) content_height: f32,
    pub(crate) db_version: Option<String>,
    /// ClamAV 引擎版本；与 `db_version` 同一次代理刷新推回。
    pub(crate) engine_version: Option<String>,
    /// 已经向代理发过版本查询、还没收到回复：避免每帧重复发 IPC。
    version_requested: bool,
    engine_probe: Option<EngineProbe>,
    /// 启动自检是否已经跑过（每次运行只探测/弹一次）。
    self_check_done: bool,
    /// 系统里 ClamAV / apt / pkexec / 更新服务的存在性探测（惰性缓存）。
    setup_probe: Option<Detection>,
    /// 系统 `clamav-freshclam` 服务是否在运行。`Detection.freshclam_service`
    /// 只说明单元文件存在；服务被停用/停掉时自动更新不会发生，不能继续声称
    /// "由系统服务负责"。带短缓存，避免每帧 spawn `systemctl`。
    service_active_probe: Option<(Instant, bool)>,
    pub(crate) install_phase: InstallPhase,
    pub(crate) install_log: Vec<String>,
    pub(crate) install_error: Option<String>,
    install_rx: Option<Receiver<InstallMsg>>,
    /// 本次引导是否由启动自检自动打开（只有这种才在用户关闭时记 "别再弹")。
    pub(crate) auto_opened: bool,
}

impl VirusDbState {
    pub(super) fn new() -> Self {
        Self {
            updating: false,
            content_height: 0.0,
            db_version: None,
            engine_version: None,
            version_requested: false,
            engine_probe: None,
            self_check_done: false,
            setup_probe: None,
            service_active_probe: None,
            install_phase: InstallPhase::Idle,
            install_log: Vec::new(),
            install_error: None,
            install_rx: None,
            auto_opened: false,
        }
    }

    /// 系统环境探测（ClamAV 可执行文件、apt、pkexec、更新服务）。
    /// 只做文件存在性判断，缓存到安装成功/手动刷新为止。
    pub(crate) fn setup(&mut self) -> &Detection {
        self.setup_probe.get_or_insert_with(Detection::detect)
    }

    pub(crate) fn invalidate_setup_probe(&mut self) {
        self.setup_probe = None;
        self.service_active_probe = None;
    }

    /// 系统 `clamav-freshclam` 服务当前是否真的在跑。
    ///
    /// 结果缓存 [`SERVICE_CHECK_INTERVAL`]：病毒库页会在每帧询问，而
    /// `systemctl is-active` 是一次进程 spawn。用户启停服务后最多 10 秒内反映。
    pub(crate) fn freshclam_service_active(&mut self) -> bool {
        // UI 测试不探测宿主机服务状态（也不 spawn systemctl）；需要时用
        // `force_service_active` 注入。
        if cfg!(test) {
            return self.service_active_probe.is_some_and(|(_, active)| active);
        }
        if let Some((at, active)) = self.service_active_probe
            && at.elapsed() < SERVICE_CHECK_INTERVAL
        {
            return active;
        }
        let active = system_setup::freshclam_service_active();
        self.service_active_probe = Some((Instant::now(), active));
        active
    }

    #[cfg(test)]
    pub(crate) fn force_service_active(&mut self, active: bool) {
        self.service_active_probe = Some((Instant::now(), active));
    }

    /// 测试注入：固定探测结果，避免 UI 测试依赖本机是否装了 ClamAV。
    #[cfg(test)]
    pub(crate) fn force_setup_probe(&mut self, detection: Detection) {
        self.setup_probe = Some(detection);
    }

    /// 用户在应用外手动安装/卸载 ClamAV 后，重新探测引擎与版本。
    pub(crate) fn recheck_environment(&mut self, ctx: &egui::Context) {
        self.setup_probe = None;
        self.service_active_probe = None;
        self.engine_probe = None;
        self.db_version = None;
        self.engine_version = None;
        self.version_requested = false;
        self.refresh_db_version(ctx.clone());
    }

    pub(crate) fn is_installing(&self) -> bool {
        self.install_phase == InstallPhase::Installing
    }

    /// 打开 apt 安装引导（显示确认步骤）。真正执行由 `start_install` 完成。
    pub(crate) fn open_install(&mut self) {
        self.install_phase = InstallPhase::Confirm;
        self.install_error = None;
        // 手动打开的不算"启动自检"，用户关掉时不该记住"别再弹"。
        self.auto_opened = false;
    }

    /// 启动自检：探测当前配置依赖的 ClamAV 组件，缺东西就打开安装引导。
    ///
    /// 只在每次运行的第一次逻辑帧执行一次；用户主动关过引导（`auto_install_dismissed`）
    /// 时不再自动弹出，但首页/病毒库页仍会持续提示。返回是否自动打开了引导。
    pub(crate) fn startup_self_check(&mut self, config: &crate::config::AppConfig) -> bool {
        if self.self_check_done {
            return false;
        }
        self.self_check_done = true;
        if self.is_installing() || self.install_phase != InstallPhase::Idle {
            return false;
        }
        let detection = self.setup().clone();
        self.apply_self_check(&detection, config)
    }

    /// 根据一次探测结果决定是否自动打开安装引导（纯状态变更，便于单测）。
    fn apply_self_check(
        &mut self,
        detection: &Detection,
        config: &crate::config::AppConfig,
    ) -> bool {
        if !should_auto_open(detection, config) {
            return false;
        }
        self.open_install();
        self.auto_opened = true;
        true
    }

    pub(crate) fn close_install(&mut self) {
        if self.is_installing() {
            return;
        }
        self.install_phase = InstallPhase::Idle;
        self.install_log.clear();
        self.install_error = None;
        self.install_rx = None;
        self.auto_opened = false;
    }

    /// 用户确认后，在后台线程执行 apt 安装。失败（例如没有 pkexec）直接进入
    /// `Failed` 阶段，界面上仍能看到可复制的手动命令。
    ///
    /// 安装软件包属于系统管理，不是 ClamAV 扫描/更新操作，仍由 GUI 发起；
    /// 安装成功后代理会在下一轮环境预检里接上。
    pub(crate) fn start_install(&mut self, needs: Needs) {
        if self.is_installing() {
            return;
        }
        let detection = self.setup().clone();
        let plan = match detection.install_plan(needs) {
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

    /// 每帧排空安装日志；完成时刷新引擎/版本探测。返回本次的安装结果。
    pub(crate) fn poll_install(&mut self, ctx: &egui::Context) -> Option<InstallEvent> {
        let rx = self.install_rx.take()?;
        let mut finished = false;
        let mut outcome = None;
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
                            self.engine_version = None;
                            self.version_requested = false;
                            self.refresh_db_version(ctx.clone());
                            outcome = Some(InstallEvent::Succeeded);
                        }
                        Err(e) => {
                            self.install_phase = InstallPhase::Failed;
                            self.install_error = Some(e.clone());
                            outcome = Some(InstallEvent::Failed(e));
                        }
                    }
                    break;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    finished = true;
                    self.install_phase = InstallPhase::Failed;
                    let msg = "Installer stopped unexpectedly".to_string();
                    self.install_error = Some(msg.clone());
                    outcome = Some(InstallEvent::Failed(msg));
                    break;
                }
            }
        }
        if !finished {
            self.install_rx = Some(rx);
        }
        outcome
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

    /// 请代理重新读取病毒库版本。代理算完会推 `AgentEvent::DbVersion`。
    pub(crate) fn refresh_db_version(&mut self, _ctx: egui::Context) {
        if self.version_requested {
            return;
        }
        self.version_requested = true;
        crate::agent_client::refresh_database_version();
    }

    /// 代理推送版本后调用。
    pub(crate) fn set_db_version(&mut self, version: String) {
        if self.db_version.as_deref() != Some(version.as_str()) {
            self.db_version = Some(version);
        }
        self.version_requested = false;
    }

    /// 代理推送引擎版本后调用。
    pub(crate) fn set_engine_version(&mut self, version: String) {
        if self.engine_version.as_deref() != Some(version.as_str()) {
            self.engine_version = Some(version);
        }
        // 引擎与病毒库同一次刷新推回；没有收到 DbVersion 时这里也要解锁重试。
        self.version_requested = false;
    }

    /// 用户点「Update Database」：转成代理请求。
    pub(crate) fn start_update(&mut self) -> Result<(), String> {
        if self.updating {
            return Ok(());
        }
        if !paths::freshclam_available() {
            return Err("freshclam is not installed".to_string());
        }
        crate::agent_client::update_database()?;
        self.updating = true;
        Ok(())
    }

    /// 代理推送更新结果后调用。
    pub(super) fn finish_update(&mut self, result: &Result<UpdateOutcome, String>) {
        self.updating = false;
        if result.is_ok() {
            // 手动更新可能刚停/起过系统 freshclam 服务，缓存作废。
            self.service_active_probe = None;
            self.version_requested = false;
            self.refresh_db_version(egui::Context::default());
        }
    }

    pub(crate) fn set_update_running(&mut self, running: bool) {
        self.updating = running;
    }
}

impl Default for VirusDbState {
    fn default() -> Self {
        Self::new()
    }
}

/// 启动时是否应该自动打开安装引导。
///
/// 两个条件同时成立才弹：配置依赖的组件确实缺失，且用户没有明确要求
/// "别再自动弹"。首页/病毒库页的常驻提示不受这个标记影响。
fn should_auto_open(detection: &Detection, config: &crate::config::AppConfig) -> bool {
    !config.setup.auto_install_dismissed && !detection.requirements_met(Needs::from_config(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system_setup::{DAEMON_PACKAGE, Detection};

    fn detection(engine: bool, updater: bool, daemon: bool) -> Detection {
        Detection::fixture(engine, updater, daemon)
    }

    /// 基础模式（不启用快速扫描/实时监控）：装好扫描器与更新器就该安静。
    #[test]
    fn no_prompt_when_required_components_are_present() {
        let mut config = crate::config::AppConfig::default();
        config.scan_options.use_clamd = false;
        config.realtime.enabled = false;
        assert!(!should_auto_open(&detection(true, true, false), &config));
        assert!(should_auto_open(&detection(true, false, false), &config));
        assert!(should_auto_open(&detection(false, false, false), &config));
    }

    /// 默认配置同时要求 clamd 与 clamonacc：缺 clamav-daemon 必须提醒。
    #[test]
    fn default_config_requires_daemon() {
        let config = crate::config::AppConfig::default();
        assert!(config.scan_options.use_clamd);
        assert!(config.realtime.enabled);
        assert!(should_auto_open(&detection(true, true, false), &config));
        assert!(!should_auto_open(&detection(true, true, true), &config));
        assert_eq!(
            detection(true, true, false).missing_packages(Needs::ALL),
            vec![DAEMON_PACKAGE]
        );
    }

    /// 用户关过一次引导后不再自动弹；重新启用（安装成功后重置标记）会再弹。
    #[test]
    fn dismissal_suppresses_auto_open_only() {
        let mut config = crate::config::AppConfig::default();
        config.setup.auto_install_dismissed = true;
        assert!(!should_auto_open(&detection(false, false, false), &config));
        config.setup.auto_install_dismissed = false;
        assert!(should_auto_open(&detection(false, false, false), &config));
    }

    /// 自动弹出的引导关闭时必须记下"别再弹"，否则每次启动都骚扰用户。
    #[test]
    fn auto_opened_modal_is_marked_and_reset_on_close() {
        let mut state = VirusDbState::new();
        let mut config = crate::config::AppConfig::default();
        config.scan_options.use_clamd = false;
        config.realtime.enabled = false;
        assert!(state.apply_self_check(&detection(false, false, false), &config));
        assert_eq!(state.install_phase, InstallPhase::Confirm);
        assert!(state.auto_opened);
        state.close_install();
        assert_eq!(state.install_phase, InstallPhase::Idle);
        assert!(!state.auto_opened, "关闭后不应残留自动弹出标记");
    }

    /// 手动打开不是"自动弹出"：关闭时不能因此把用户后续的提醒永久关掉。
    #[test]
    fn manual_open_does_not_set_auto_flag() {
        let mut state = VirusDbState::new();
        state.open_install();
        assert!(!state.auto_opened);
        assert_eq!(state.install_phase, InstallPhase::Confirm);
    }

    /// 代理推送版本后要落到界面状态，并清掉"已请求"标记（允许后续刷新）。
    #[test]
    fn agent_version_is_recorded_and_unblocks_refresh() {
        let mut state = VirusDbState::new();
        state.version_requested = true;
        state.set_db_version("28170 (Sat Oct 28 09:32:57 2026)".to_string());
        assert_eq!(
            state.db_version.as_deref(),
            Some("28170 (Sat Oct 28 09:32:57 2026)")
        );
        assert!(!state.version_requested);
    }

    /// 系统更新服务是否在跑必须能被探测/注入：它决定界面显示"由系统服务负责"
    /// 还是"自动检查已暂停"。
    #[test]
    fn service_active_probe_is_injectable() {
        let mut state = VirusDbState::new();
        state.force_service_active(true);
        assert!(state.freshclam_service_active());
        state.force_service_active(false);
        assert!(!state.freshclam_service_active());
    }
}
