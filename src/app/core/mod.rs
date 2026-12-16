//! 跨帧保留的业务状态：页面路由、配置、扫描页、病毒库页、AI 审计、历史页与设置页。

mod ai;
mod auto_scan;
mod scan_state;
mod settings_state;
mod virus_db;

pub(crate) use ai::{AiAuditState, AiStep, FindingAction};
pub(crate) use auto_scan::{AutoScanKind, AutoScanState};
pub(crate) use scan_state::{ScanPageState, ScanPhase};
// PendingForceQuarantine 只在 Windows 扫码页强制隔离逻辑里用到（cfg(windows)），
// 在非 Windows 构建下这个重导出会报 unused import，所以按平台条件导出。
#[cfg(windows)]
pub(crate) use scan_state::PendingForceQuarantine;
pub(crate) use settings_state::{QuarantineConfirm, SettingsState, SettingsTab};
pub(crate) use virus_db::{UpdateOutcome, VirusDbState};

use super::Page;
use crate::config::{AppConfig, MAX_RECORDED_THREATS, ScanRecord, ThreatSnapshot};
use crate::localtime::Timestamp;
use crate::scan::{ScanKind, ScanTrigger};
use clv3000_security_use::{
    AiEngineConfig, AuditEnvironment, AuditOptions, AuditProgress, AuditReport, AuditUpdate,
    DEFAULT_MAX_TOOL_CALLS, ProgressFn, ScanFn,
};
use eframe::egui;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

pub(crate) struct AppCore {
    pub(crate) page: Page,
    pub(crate) config: AppConfig,
    pub(crate) quick: ScanPageState,
    pub(crate) full: ScanPageState,
    pub(crate) virus_db: VirusDbState,
    pub(crate) settings: SettingsState,
    /// 自动扫描调度（开机 / 定时 / 更新后）。
    pub(crate) auto_scan: AutoScanState,
    /// AI 审计页面状态（进行中进度 + 最近一次报告）。
    pub(crate) ai: AiAuditState,
    /// 历史页面当前展开的记录索引。
    pub(crate) history_expanded: Option<usize>,
    /// 历史页面清理确认弹窗是否打开。
    pub(crate) history_clear_confirm: bool,
    /// 进行中 AI 审计的进度/结果接收端与取消标记。
    ai_progress_rx: Option<Receiver<AuditUpdate>>,
    ai_result_rx: Option<Receiver<AuditReport>>,
    ai_cancel: Option<Arc<AtomicBool>>,
    /// 设置页「Test connection」的探测结果接收端。
    ai_probe_rx: Option<Receiver<Result<String, String>>>,
}

impl AppCore {
    pub(crate) fn new() -> Self {
        let config = AppConfig::load();
        let ai_report = config.last_ai_audit.clone();
        Self {
            page: Page::Dashboard,
            config,
            quick: ScanPageState::new(ScanKind::Quick),
            full: ScanPageState::new(ScanKind::Full),
            virus_db: VirusDbState::new(),
            settings: SettingsState::new(),
            auto_scan: AutoScanState::new(),
            ai: AiAuditState::new(ai_report),
            history_expanded: None,
            history_clear_confirm: false,
            ai_progress_rx: None,
            ai_result_rx: None,
            ai_cancel: None,
            ai_probe_rx: None,
        }
    }

    pub(crate) fn any_scan_running(&self) -> bool {
        self.quick.is_running() || self.full.is_running()
    }

    pub(crate) fn poll_background(&mut self, ctx: &egui::Context) -> Vec<String> {
        let mut toasts = Vec::new();
        // 自动更新：启动后检查一次（本次运行只做一次，见 VirusDbState）。
        // 关闭开关后完全由用户手动点「Update Database」触发。
        if self.config.auto_update_definitions && self.virus_db.maybe_auto_update(ctx.clone()) {
            // 静默进行，不打扰用户；结果通过「上次检查」时间和版本号体现。
        }
        if let Some((scanned, elapsed, cancelled)) = self.quick.poll(&self.config) {
            self.finish_scan(
                ScanKind::Quick,
                scanned,
                elapsed.as_secs_f64(),
                cancelled,
            );
        }
        if let Some((scanned, elapsed, cancelled)) = self.full.poll(&self.config) {
            self.finish_scan(ScanKind::Full, scanned, elapsed.as_secs_f64(), cancelled);
        }
        if let Some(result) = self.virus_db.poll() {
            match result {
                Ok(UpdateOutcome::Updated) => {
                    self.virus_db.refresh_db_version(ctx.clone());
                    self.virus_db.invalidate_engine_probe();
                    self.config.last_update_check = Some(Timestamp::now());
                    self.config.save();
                    toasts.push("Virus database updated".to_string());
                    // 更新完病毒库顺手扫一遍：新装的定义正是最该用的时候。
                    if self.config.auto_scan_after_update {
                        self.start_auto_scan(AutoScanKind::AfterUpdate, &mut toasts);
                    }
                }
                Ok(UpdateOutcome::AlreadyUpToDate) => {
                    self.virus_db.refresh_db_version(ctx.clone());
                    self.config.last_update_check = Some(Timestamp::now());
                    self.config.save();
                    toasts.push("Virus database already up to date".to_string());
                }
                Err(e) => toasts.push(format!("Database update failed: {e}")),
            }
        }
        // 开机扫描 / 定时扫描：到点了就发起一次（已有扫描在跑时跳过，等下一轮）。
        if let Some(kind) = self.auto_scan.poll(&self.config) {
            self.start_auto_scan(kind, &mut toasts);
        }
        self.poll_ai(ctx, &mut toasts);
        toasts
    }

    /// 一次扫描结束：写 `scan_history`（包括被取消的），非取消时同时更新
    /// 「上次扫描」状态。
    fn finish_scan(
        &mut self,
        kind: ScanKind,
        scanned: usize,
        elapsed_secs: f64,
        cancelled: bool,
    ) {
        let state = match kind {
            ScanKind::Quick => &self.quick,
            ScanKind::Full => &self.full,
        };
        let threats_found = state.threats.len();
        let record = ScanRecord {
            time: Timestamp::now(),
            threats_found,
            scanned_count: scanned,
            kind,
            trigger: state.trigger,
            elapsed_secs,
            incomplete_count: 0,
            skipped_count: 0,
            threats: state
                .threats
                .iter()
                .take(MAX_RECORDED_THREATS)
                .map(|threat| ThreatSnapshot {
                    path: threat.path.display().to_string(),
                    virus_name: threat.virus_name.clone(),
                })
                .collect(),
            target: state.target.clone(),
            unresolved: Some(threats_found),
            cancelled,
            auto_handled: 0,
        };
        if !cancelled {
            let last = ScanRecord {
                time: record.time,
                threats_found: record.threats_found,
                scanned_count: record.scanned_count,
                kind: record.kind,
                trigger: record.trigger,
                elapsed_secs: record.elapsed_secs,
                ..Default::default()
            };
            match kind {
                ScanKind::Quick => self.config.last_quick_scan = Some(last),
                ScanKind::Full => self.config.last_full_scan = Some(last),
            }
        }
        // record_scan 内部会 save()。
        self.config.record_scan(record);
    }

    /// 发起一次自动扫描。定时计划按用户选的"闪电 / 全盘"走，其余两种固定
    /// 闪电扫描（开机与更新后都是"快速确认一下"，不该占住机器几十分钟）。
    fn start_auto_scan(&mut self, kind: AutoScanKind, toasts: &mut Vec<String>) {
        if self.any_scan_running() {
            return;
        }
        let full = match kind {
            AutoScanKind::Scheduled => self
                .config
                .scheduled_scan
                .map(|s| s.scan_full)
                .unwrap_or(false),
            _ => false,
        };
        let trigger = match kind {
            AutoScanKind::Boot => ScanTrigger::Boot,
            AutoScanKind::Scheduled => ScanTrigger::Scheduled,
            AutoScanKind::AfterUpdate => ScanTrigger::AfterUpdate,
        };
        let removable = self.config.scan_removable_drives;
        if full {
            self.full.start_with_trigger(removable, trigger);
        } else {
            self.quick.start_with_trigger(removable, trigger);
        }
        toasts.push(format!("{} started", kind.label()));
    }

    /// 用户在 AI finding 卡片上确认的处置动作。成功后同步报告（隔离记录、
    /// 忽略表与报告里的 findings 都已由 `apply_action` 写入配置）。
    pub(crate) fn run_ai_action(
        &mut self,
        index: usize,
        action: FindingAction,
    ) -> Result<String, String> {
        let result = ai::apply_action(index, action, self.ai.report.as_ref(), &mut self.config);
        if result.is_ok() {
            self.ai.sync_report(self.config.last_ai_audit.clone());
        }
        result
    }

    /// 启动一次 AI 审计（后台线程跑 `clv3000_security_use::run_blocking`）。
    pub(crate) fn start_ai_audit(&mut self) -> Result<(), String> {
        if self.ai.running {
            return Err("An AI audit is already running".to_string());
        }
        if self.any_scan_running() {
            return Err(
                "Wait for the current ClamAV scan to finish before running an AI audit".to_string(),
            );
        }
        let Some(engine) = self.config.ai.resolved() else {
            return Err(
                "AI analysis is not configured yet. Open Settings → AI and fill in the \
                 endpoint, API key and model."
                    .to_string(),
            );
        };
        let environment = self.ai_environment();
        let cancelled = Arc::new(AtomicBool::new(false));
        let scan_cancel = cancelled.clone();
        let options = AuditOptions {
            // 模型可能并行调用多个工具，预算是"软上限"：超出的调用会收到错误并
            // 被要求立即 report_findings，不会无限消耗端点。`report_findings`
            // 不占预算，也不计入 `tool_calls`。
            max_tool_calls: DEFAULT_MAX_TOOL_CALLS,
            timeout_secs: self.config.ai.timeout_secs(),
            max_findings: 12,
            scan_file: Some(clamav_scan_callback(scan_cancel)),
            cancelled,
        };
        let cancel = options.cancelled.clone();
        let (progress_tx, progress_rx) = channel();
        let (result_tx, result_rx) = channel();
        let progress: ProgressFn = Arc::new(move |event| {
            let _ = progress_tx.send(event);
        });
        std::thread::Builder::new()
            .name("clv3000-ai-audit".to_string())
            .spawn(move || {
                let report =
                    clv3000_security_use::run_blocking(engine, environment, options, progress);
                let _ = result_tx.send(report);
            })
            .map_err(|e| format!("cannot start the AI audit thread: {e}"))?;
        self.ai_progress_rx = Some(progress_rx);
        self.ai_result_rx = Some(result_rx);
        self.ai_cancel = Some(cancel);
        self.ai.reset_steps();
        self.ai.last_attempt_notice = None;
        self.ai.running = true;
        self.ai.started_at = Some(std::time::Instant::now());
        self.ai.progress = AuditProgress {
            phase: "preparing".to_string(),
            message: "Starting the audit…".to_string(),
            tool_calls: 0,
        };
        Ok(())
    }

    /// 用户点 Cancel：置位取消标记，引擎会在下一轮检查时收尾并返回
    /// `Cancelled` 报告。
    pub(crate) fn cancel_ai_audit(&mut self) {
        if let Some(cancel) = &self.ai_cancel {
            cancel.store(true, Ordering::SeqCst);
        }
    }

    /// 设置页「Test connection」：起后台线程探测推理点可达性。
    pub(crate) fn start_ai_probe(&mut self, config: AiEngineConfig) {
        if self.ai_probe_rx.is_some() {
            return;
        }
        let (tx, rx) = channel();
        match std::thread::Builder::new()
            .name("clv3000-ai-probe".to_string())
            .spawn(move || {
                let _ = tx.send(clv3000_security_use::probe_blocking(config, 45));
            }) {
            Ok(_) => {
                self.ai_probe_rx = Some(rx);
                self.settings.ai_probe_pending = true;
                self.settings.ai_probe = None;
            }
            Err(e) => {
                self.settings.ai_probe_pending = false;
                self.settings.ai_probe =
                    Some(Err(format!("cannot start the probe thread: {e}")));
            }
        }
    }

    /// 排空 AI 审计进度/结果与设置页探测结果。报告落盘在这里完成。
    fn poll_ai(&mut self, ctx: &egui::Context, toasts: &mut Vec<String>) {
        if let Some(rx) = &self.ai_progress_rx {
            let mut events = Vec::new();
            while let Ok(event) = rx.try_recv() {
                events.push(event);
            }
            for event in events {
                match event {
                    AuditUpdate::Progress(progress) => self.ai.apply_progress(progress),
                    AuditUpdate::Step(step) => self.ai.apply_step(step),
                }
            }
        }
        if let Some(rx) = &self.ai_result_rx {
            match rx.try_recv() {
                Ok(report) => {
                    self.ai_result_rx = None;
                    self.ai_progress_rx = None;
                    self.ai_cancel = None;
                    if report.status == clv3000_security_use::AuditStatus::Completed {
                        // 只有完成的审计才覆盖上一份好报告。
                        self.config.last_ai_audit = Some(report.clone());
                        self.config.save();
                        self.ai.apply_report(report);
                    } else {
                        // 失败/取消保留上一份完成报告，并在页面顶部提示本次原因。
                        let notice = match report.status {
                            clv3000_security_use::AuditStatus::Cancelled => {
                                "The audit was cancelled. The previous completed report is unchanged."
                                    .to_string()
                            }
                            _ => format!(
                                "The last audit attempt failed ({}). The previous completed report is unchanged.",
                                report
                                    .error
                                    .as_deref()
                                    .unwrap_or("no error detail was returned")
                            ),
                        };
                        toasts.push(notice.clone());
                        self.ai.apply_attempt_failed(notice);
                    }
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.ai_result_rx = None;
                    self.ai_progress_rx = None;
                    self.ai_cancel = None;
                    let notice = "The AI audit thread stopped unexpectedly. The previous completed report is unchanged."
                        .to_string();
                    toasts.push(notice.clone());
                    self.ai.apply_attempt_failed(notice);
                }
            }
        }
        if self.ai.running {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        if let Some(rx) = &self.ai_probe_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.ai_probe_rx = None;
                    self.settings.ai_probe_pending = false;
                    self.settings.ai_probe = Some(result);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
                Err(TryRecvError::Disconnected) => {
                    self.ai_probe_rx = None;
                    self.settings.ai_probe_pending = false;
                    self.settings.ai_probe =
                        Some(Err("the probe thread stopped unexpectedly".to_string()));
                }
            }
        }
    }

    /// 采集注入给模型的机器上下文（ClamAV 状态、历史扫描、忽略/隔离路径）。
    fn ai_environment(&self) -> AuditEnvironment {
        let os = sysinfo::System::long_os_version().unwrap_or_else(|| "unknown".to_string());
        let kernel = sysinfo::System::kernel_version().unwrap_or_default();
        let hostname = sysinfo::System::host_name().unwrap_or_default();
        let mut ignored_paths: Vec<String> = self
            .config
            .ignored
            .iter()
            .map(|entry| entry.path.clone())
            .chain(self.config.ai_ignored.iter().map(|entry| entry.path.clone()))
            .collect();
        ignored_paths.sort();
        ignored_paths.dedup();
        let mut quarantined_paths: Vec<String> = self
            .config
            .quarantined
            .iter()
            .map(|entry| entry.original_path.clone())
            .collect();
        quarantined_paths.sort();
        quarantined_paths.dedup();
        let last_scan = self.config.scan_history.first().map(|record| {
            format!(
                "{:?} scan at {:02}/{:02} {:02}:{:02}, {} files, {} threats",
                record.kind,
                record.time.month,
                record.time.day,
                record.time.hour,
                record.time.minute,
                record.scanned_count,
                record.threats_found
            )
        });
        AuditEnvironment {
            os,
            kernel,
            hostname,
            current_user: std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "unknown".to_string()),
            clamav_engine: self.virus_db.engine_version.clone(),
            clamav_db: self.virus_db.db_version.clone(),
            clamav_db_age: self
                .config
                .last_update_check
                .map(|time| time.display_relative_to(&Timestamp::now())),
            last_scan,
            ignored_paths,
            quarantined_paths,
        }
    }
}

/// 给 AI 的 ClamAV 单文件扫描回调：复用本进程的扫描引擎，与按需扫描保持
/// 同一套错误口径。
///
/// 取消标记与审计共用：用户点 Cancel 后 watchdog 会杀掉在跑的 clamscan 子进程，
/// 回调也会尽快返回错误，避免审计线程在 `spawn_blocking` 上卡到病毒库加载完。
fn clamav_scan_callback(cancelled: Arc<AtomicBool>) -> ScanFn {
    Arc::new(move |path: &std::path::Path| {
        if cancelled.load(Ordering::SeqCst) {
            return Err("scan cancelled by the user".to_string());
        }
        let (tx, rx) = channel();
        let cancel = crate::scan::new_cancel_flag();
        // 把审计取消标记接到 scan engine 的取消标记上：扫描线程/watchdog 轮询
        // 同一个 flag，取消时 kill clamscan。
        let cancel_for_scan = cancel.clone();
        let audit_cancel = cancelled.clone();
        let done = Arc::new(AtomicBool::new(false));
        let done_for_watcher = done.clone();
        let watcher = std::thread::spawn(move || {
            while !done_for_watcher.load(Ordering::SeqCst) {
                if audit_cancel.load(Ordering::SeqCst) {
                    cancel_for_scan.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        crate::scan::engine::run(
            crate::scan::PathSource::InMemory(vec![path.to_path_buf()]),
            tx,
            cancel,
        );
        done.store(true, Ordering::SeqCst);
        let _ = watcher.join();
        if cancelled.load(Ordering::SeqCst) {
            return Err("scan cancelled by the user".to_string());
        }
        let mut infected = None;
        let mut error = None;
        let mut saw_result = false;
        while let Ok(event) = rx.try_recv() {
            match event {
                crate::scan::ScanEvent::FileScanned {
                    infected: Some(name),
                    ..
                } => {
                    infected = Some(name);
                    saw_result = true;
                }
                crate::scan::ScanEvent::FileScanned { .. } => saw_result = true,
                crate::scan::ScanEvent::Error(message) => error = Some(message),
                _ => {}
            }
        }
        if let Some(name) = infected {
            Ok(format!("INFECTED: {name}"))
        } else if let Some(message) = error {
            Err(format!("scan engine error: {message}"))
        } else if saw_result {
            Ok("clean: no signature matched".to_string())
        } else {
            Err("the scan engine produced no result".to_string())
        }
    })
}
