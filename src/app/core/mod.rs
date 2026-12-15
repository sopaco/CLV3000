//! 跨帧保留的业务状态：页面路由、配置、扫描页、病毒库页、SecureNet 页、设置页。
//!
//! 扫描/更新/实时防护的实际执行在 `clv3000-agent`；这里只保存 UI 状态，并把
//! 代理事件流分发到对应页面。

mod ai;
mod scan_state;
mod securenet;
mod settings_state;
mod virus_db;

pub(crate) use crate::freshclam::UpdateOutcome;
pub(crate) use ai::{AiAuditState, FindingAction};
pub(crate) use scan_state::{ScanPageState, ScanPhase};
pub(crate) use securenet::{REFRESH_INTERVAL, SecureNetMessage, SecureNetState, status_headline};
pub(crate) use settings_state::{
    PathListTarget, PendingPick, QuarantineConfirm, SettingsState, SettingsTab,
};
pub(crate) use virus_db::{InstallEvent, InstallPhase, VirusDbState};

use super::Page;
use crate::agent::AgentEvent;
use crate::config::AppConfig;
use crate::realtime_view::RealtimeView;
use crate::scan::{ScanEvent, ScanKind, ScanTrigger};
use eframe::egui;
use std::sync::mpsc::Receiver;
use std::time::Duration;

/// 历史页的两个标签：扫描结果 / 实时监控检出。页面状态跨帧保留，切页不丢。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HistoryTab {
    Scans,
    Realtime,
}

pub(crate) struct AppCore {
    pub(crate) page: Page,
    pub(crate) config: AppConfig,
    pub(crate) quick: ScanPageState,
    pub(crate) full: ScanPageState,
    pub(crate) virus_db: VirusDbState,
    pub(crate) securenet: SecureNetState,
    pub(crate) settings: SettingsState,
    /// AI 审计页面状态（进行中进度 + 最近一次报告）。
    pub(crate) ai: AiAuditState,
    /// 代理侧是否已解析出可用的 AI 配置（可能来自它的环境变量）。
    pub(crate) ai_agent_configured: bool,
    /// 实时监控的只读视图：worker 在代理进程里，这里只镜像代理推送的快照。
    pub(crate) realtime: RealtimeView,
    /// 代理事件流（`Subscribe`）。GUI 退出时 receiver 被 drop，订阅线程随之结束。
    agent_events: Option<Receiver<AgentEvent>>,
    /// 历史页面当前展开的记录索引。
    pub(crate) history_expanded: Option<usize>,
    /// 历史页面当前标签（扫描结果 / 实时监控）。
    pub(crate) history_tab: HistoryTab,
    /// 等待用户确认的清理目标（`None` = 没有打开清理确认弹窗）。
    pub(crate) history_clear_confirm: Option<HistoryTab>,
}

impl AppCore {
    pub(crate) fn new() -> Self {
        // 陈旧的忽略项（30 天）在启动时清一次，避免"永久放行"绕过。放在这里
        // 而不是每帧的 `poll_background`：忽略表可能上百条，没必要每秒扫 60 遍。
        let mut config = AppConfig::load();
        if config.prune_expired_ignores() {
            config.save();
        }
        let ai_report = config.last_ai_audit.clone();
        Self {
            page: Page::Dashboard,
            config,
            quick: ScanPageState::new(ScanKind::Quick),
            full: ScanPageState::new(ScanKind::Full),
            virus_db: VirusDbState::new(),
            securenet: SecureNetState::new(),
            settings: SettingsState::new(),
            ai: AiAuditState::new(ai_report),
            ai_agent_configured: false,
            realtime: RealtimeView::new(),
            agent_events: Some(crate::agent_client::subscribe()),
            history_expanded: None,
            history_tab: HistoryTab::Scans,
            history_clear_confirm: None,
        }
    }

    pub(crate) fn any_scan_running(&self) -> bool {
        self.quick.is_running() || self.full.is_running()
    }

    pub(crate) fn poll_background(&mut self, ctx: &egui::Context) -> Vec<String> {
        let mut toasts = self.drain_agent_events();
        // SecureNet 的提权命令在后台线程里跑（可能正在等 polkit 密码），
        // 这里只收结果。忙碌时保持重绘，让页面上的进度文案及时更新。
        if let Some(toast) = self.securenet.poll() {
            toasts.push(toast);
        }
        if self.securenet.busy {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        // 初始化自检：每次运行只做一次——探测当前配置依赖的 ClamAV 组件，
        // 缺失且用户没关过引导时自动打开安装弹窗。安装软件包属于系统管理，
        // 仍由 GUI 发起；装好后代理会在下一轮环境预检里接上。
        self.virus_db.startup_self_check(&self.config);
        if let Some(event) = self.virus_db.poll_install(ctx) {
            match event {
                InstallEvent::Succeeded => {
                    // 安装成功后重置"用户已忽略"：以后组件再缺失（例如卸载了
                    // clamav-daemon）还能重新提醒。
                    if self.config.setup.auto_install_dismissed {
                        self.config.setup.auto_install_dismissed = false;
                        self.config.save();
                    }
                    // 刚装上的 clamav-daemon 可能让实时监控从"未安装"变成可用。
                    self.realtime.recheck_environment();
                    toasts.push("ClamAV installed successfully".to_string());
                }
                InstallEvent::Failed(e) => {
                    toasts.push(format!("Installation failed: {e}"));
                }
            }
        }
        // 威胁弹窗里排进来的复验 / 「Retry unscannable」：合并成一批交给代理的
        // 同一个扫描任务（每个文件单独起一次引擎 = 每次重载病毒库）。
        if !self.full.is_running() && !self.quick.is_running() {
            let quick_batch: Vec<std::path::PathBuf> = self
                .quick
                .verification_queue
                .drain(..)
                .chain(self.quick.retry_queue.drain(..))
                .collect();
            let full_batch: Vec<std::path::PathBuf> = self
                .full
                .verification_queue
                .drain(..)
                .chain(self.full.retry_queue.drain(..))
                .collect();
            let config = self.config.clone();
            if !quick_batch.is_empty() {
                self.quick
                    .start_paths(quick_batch, &config, ScanTrigger::Verify);
            } else if !full_batch.is_empty() {
                self.full
                    .start_paths(full_batch, &config, ScanTrigger::Verify);
            } else if let Some(path) = self
                .full
                .custom_scan_request
                .take()
                .or_else(|| self.quick.custom_scan_request.take())
            {
                self.page = Page::FullScan;
                self.full.start_custom(path, &config);
            }
        }
        toasts
    }

    /// 排空代理事件并分发。返回需要弹 Toast 的文本。
    fn drain_agent_events(&mut self) -> Vec<String> {
        let mut toasts = Vec::new();
        let Some(rx) = self.agent_events.take() else {
            return toasts;
        };
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        self.agent_events = Some(rx);
        for event in events {
            match event {
                AgentEvent::Hello { status, realtime } => {
                    self.realtime.apply_snapshot(realtime);
                    // 代理可能在上一次 GUI 运行期间启动/完成了 AI 审计：先按
                    // Hello 恢复"进行中"状态，再用磁盘上的报告补齐结果。
                    self.ai.apply_hello(status.ai_audit);
                    self.ai_agent_configured = status.ai_configured;
                    // Hello 之前 GUI 可能已经读过一次配置（`AppCore::new`），
                    // 而代理在此期间可能写入了隔离记录/扫描历史。以磁盘为准
                    // 再同步一次，避免 GUI 的旧副本之后覆盖代理的写入。
                    self.reload_config();
                    if !status.tamper.is_empty() {
                        toasts.push("Protection files changed outside CLV3000".to_string());
                    }
                    if let Some(version) = status.db_version {
                        self.virus_db.set_db_version(version);
                    }
                    if let Some(version) = status.engine_version {
                        self.virus_db.set_engine_version(version);
                    }
                    self.virus_db.set_update_running(status.update_running);
                    // GUI 可能在代理扫描进行中才打开：先显示"正在扫描"，
                    // 后续进度事件会继续推进界面。没有这一步，窗口刚打开
                    // 时首页会误显示"空闲"。
                    match status.scanning {
                        Some(scan) => {
                            if !self.state_mut(scan.kind).is_running() {
                                self.state_mut(scan.kind).begin_remote(scan.trigger);
                            }
                            self.state_mut(scan.kind).set_paused(scan.paused);
                            // 代理只跑一个扫描：另一个页面若还停在"进行中"，
                            // 那是代理重启后遗留的僵尸状态，清掉。
                            let other = match scan.kind {
                                ScanKind::Quick => ScanKind::Full,
                                ScanKind::Full => ScanKind::Quick,
                            };
                            self.state_mut(other).abandon_remote();
                        }
                        None => {
                            self.quick.abandon_remote();
                            self.full.abandon_remote();
                        }
                    }
                }
                AgentEvent::Scan {
                    kind,
                    trigger,
                    event,
                } => self.apply_scan_event(kind, trigger, event),
                AgentEvent::ScanFinished { kind, outcome, .. } => {
                    self.state_mut(kind).apply_outcome(&outcome);
                    // 代理已经把历史/隔离记录写进 config.toml；重新加载，
                    // 否则 GUI 的旧副本会在下一次保存时把它们覆盖掉。
                    self.reload_config();
                }
                AgentEvent::UpdateStarted => {
                    self.virus_db.updating = true;
                }
                AgentEvent::UpdateFinished { result } => {
                    self.virus_db.finish_update(&result);
                    self.reload_config();
                    match result {
                        Ok(UpdateOutcome::Updated) => {
                            toasts.push("Virus database updated".to_string());
                        }
                        Ok(UpdateOutcome::AlreadyUpToDate) => {
                            toasts.push("Virus database already up to date".to_string());
                        }
                        Err(e) => toasts.push(format!("Database update failed: {e}")),
                    }
                }
                AgentEvent::DbVersion(version) => {
                    self.virus_db.set_db_version(version);
                }
                AgentEvent::EngineVersion(version) => {
                    self.virus_db.set_engine_version(version);
                }
                AgentEvent::ScanPaused { paused } => {
                    // 代理确认的暂停状态：两个页面里正在跑的那个同步过来，
                    // 避免本地先切换后与代理真实状态分叉。
                    self.quick.set_paused(paused);
                    self.full.set_paused(paused);
                }
                AgentEvent::Realtime(snapshot) => {
                    self.realtime.apply_snapshot(snapshot);
                }
                AgentEvent::ConfigChanged => self.reload_config(),
                AgentEvent::Toast(message) => toasts.push(message),
                AgentEvent::TamperDetected { items } => {
                    if let Some(item) = items.first() {
                        toasts.push(format!("Protection file modified: {}", item.path));
                    }
                }
                AgentEvent::AiAudit { progress } => {
                    self.ai.apply_progress(progress);
                }
                AgentEvent::AiAuditFinished { report } => {
                    self.ai.apply_report(report);
                    self.reload_config();
                }
                AgentEvent::AiProbeResult { result } => {
                    self.settings.ai_probe_pending = false;
                    self.settings.ai_probe = Some(result);
                }
                AgentEvent::Disconnected => {
                    // 与代理的连接断开意味着代理进程不在了，它拥有的扫描/更新
                    // 也随之中断：不要把界面永久卡在"进行中"。重连成功后
                    // `Hello` 会带回代理的真实状态。
                    self.quick.abandon_remote();
                    self.full.abandon_remote();
                    self.virus_db.set_update_running(false);
                }
            }
        }
        toasts
    }

    fn apply_scan_event(&mut self, kind: ScanKind, trigger: ScanTrigger, event: ScanEvent) {
        let config = self.config.clone();
        let state = self.state_mut(kind);
        // 自动扫描由代理发起，GUI 可能还停在空闲态：先按触发来源重置界面。
        // `Finished` 不重置，避免代理结束时 GUI 才订阅到、把结果清空。
        if !state.is_running() && !matches!(event, ScanEvent::Finished { .. }) {
            state.begin_remote(trigger);
        }
        state.apply_event(event, &config);
    }

    fn state_mut(&mut self, kind: ScanKind) -> &mut ScanPageState {
        if kind == ScanKind::Quick {
            &mut self.quick
        } else {
            &mut self.full
        }
    }

    fn reload_config(&mut self) {
        let mut config = AppConfig::load();
        if config.prune_expired_ignores() {
            config.save();
        }
        self.ai.sync_report(config.last_ai_audit.clone());
        self.config = config;
    }

    /// 用户在 AI finding 卡片上确认的处置动作。成功后重新加载配置（隔离记录、
    /// 忽略表与报告里的 findings 都由 `AppConfig::update` 落盘）。
    pub(crate) fn run_ai_action(
        &mut self,
        index: usize,
        action: FindingAction,
    ) -> Result<String, String> {
        let result = ai::apply_action(index, action, self.ai.report.as_ref());
        if result.is_ok() {
            self.reload_config();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    //! 代理事件的 UI 分发是纯状态机，直接构造 `AppCore` 驱动即可，不触碰网络/
    //! 文件系统（`agent_events` 为 `None`）。

    use super::*;

    fn core_for_test() -> AppCore {
        AppCore {
            page: Page::Dashboard,
            config: AppConfig::default(),
            quick: ScanPageState::new(ScanKind::Quick),
            full: ScanPageState::new(ScanKind::Full),
            virus_db: VirusDbState::new(),
            securenet: SecureNetState::default(),
            settings: SettingsState::new(),
            ai: AiAuditState::new(None),
            ai_agent_configured: false,
            realtime: RealtimeView::default(),
            agent_events: None,
            history_expanded: None,
            history_tab: HistoryTab::Scans,
            history_clear_confirm: None,
        }
    }

    /// 代理在 GUI 空闲时发起的自动扫描：GUI 必须自动进入扫描态并接收进度，
    /// 而不是因为"本地没点过 Start"把事件丢掉。
    #[test]
    fn scan_events_from_agent_enter_running_state() {
        let mut core = core_for_test();
        core.apply_scan_event(
            ScanKind::Quick,
            ScanTrigger::Scheduled,
            ScanEvent::ScanStarted { total: Some(3) },
        );
        assert!(core.quick.is_running());
        assert_eq!(core.quick.trigger, ScanTrigger::Scheduled);
        core.apply_scan_event(
            ScanKind::Quick,
            ScanTrigger::Scheduled,
            ScanEvent::FileScanned {
                path: "/tmp/evil".to_string(),
                infected: Some("EICAR".to_string()),
                incomplete: None,
            },
        );
        assert_eq!(core.quick.threats.len(), 1);
    }

    /// 关键文件被外部改动：GUI 必须给出可见提示（Toast），不能静默。
    #[test]
    fn tamper_event_surfaces_a_toast() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut core = core_for_test();
        core.agent_events = Some(rx);
        tx.send(crate::agent::AgentEvent::TamperDetected {
            items: vec![crate::selfprotect::TamperInfo {
                path: "/etc/clv3000/rtwatch.toml".to_string(),
                kind: "optional".to_string(),
                reason: "changed".to_string(),
            }],
        })
        .unwrap();

        let toasts = core.drain_agent_events();
        assert!(
            toasts
                .iter()
                .any(|t| t.contains("/etc/clv3000/rtwatch.toml")),
            "expected a toast mentioning the tampered file, got {toasts:?}"
        );
    }

    /// 代理给出的最终结果（自动处置后）要覆盖 UI 列表，不能把已隔离项继续
    /// 展示成"待处理"。
    #[test]
    fn scan_outcome_replaces_threat_list() {
        let mut core = core_for_test();
        core.quick.begin_remote(ScanTrigger::Manual);
        let outcome = crate::agent::ScanOutcome {
            scanned: 10,
            elapsed_secs: 1.0,
            cancelled: false,
            threats: Vec::new(),
            found: 2,
            auto_handled: 2,
            auto_action: Some(crate::config::ScanAction::Quarantine),
            incomplete_count: 0,
            skipped_count: 0,
            target: None,
        };
        core.quick.apply_outcome(&outcome);
        assert!(core.quick.threats.is_empty());
        assert_eq!(core.quick.auto_handled, 2);
        assert_eq!(
            core.quick.auto_action,
            Some(crate::config::ScanAction::Quarantine)
        );
    }
}
