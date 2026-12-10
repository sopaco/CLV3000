//! 跨帧保留的业务状态：页面路由、配置、扫描页、病毒库页、设置页。

mod auto_scan;
mod scan_state;
mod settings_state;
mod virus_db;

pub(crate) use auto_scan::{AutoScanKind, AutoScanState};
pub(crate) use scan_state::{ScanPageState, ScanPhase};
pub(crate) use settings_state::{PathListTarget, PendingPick, SettingsState, SettingsTab};
pub(crate) use virus_db::{InstallEvent, InstallPhase, UpdateOutcome, VirusDbState};

use super::Page;
use crate::config::{AppConfig, MAX_RECORDED_THREATS, ScanAction, ScanRecord, ThreatSnapshot};
use crate::localtime::Timestamp;
use crate::scan::ScanKind;
use eframe::egui;

pub(crate) struct AppCore {
    pub(crate) page: Page,
    pub(crate) config: AppConfig,
    pub(crate) quick: ScanPageState,
    pub(crate) full: ScanPageState,
    pub(crate) virus_db: VirusDbState,
    pub(crate) settings: SettingsState,
    /// 自动扫描调度（开机 / 定时）。
    pub(crate) auto_scan: AutoScanState,
    /// 实时监控（clamonacc）管理器：按配置启停、收集检出。
    pub(crate) realtime: crate::realtime::RealtimeManager,
    /// 实时检出去重表：`path|virus` → 上次处理时刻。同一次文件访问会被
    /// clamonacc 记录多行，逐行告警/隔离会重复操作同一路径。
    realtime_seen: std::collections::HashMap<String, std::time::Instant>,
    /// 历史页面当前展开的记录索引。
    pub(crate) history_expanded: Option<usize>,
}

/// 扫描结束的一句话摘要（用于自动扫描的桌面通知/Toast）。把"打不开"（真实
/// 缺口）和"超过大小上限被跳过"（策略性跳过）分开表述，避免把后者说成失败。
fn scan_result_message(label: &str, threats: usize, incomplete: usize, skipped: usize) -> String {
    let mut msg = format!("{label} finished: {threats} threat(s)");
    if incomplete > 0 {
        msg.push_str(&format!(", {incomplete} file(s) could not be scanned"));
    }
    if skipped > 0 {
        msg.push_str(&format!(", {skipped} large file(s) skipped"));
    }
    msg
}

impl AppCore {
    pub(crate) fn new() -> Self {
        // 陈旧的忽略项（30 天）在启动时清一次，避免"永久放行"绕过。放在这里
        // 而不是每帧的 `poll_background`：忽略表可能上百条，没必要每秒扫 60 遍。
        let mut config = AppConfig::load();
        config.prune_expired_ignores();
        Self {
            page: Page::Dashboard,
            config,
            quick: ScanPageState::new(ScanKind::Quick),
            full: ScanPageState::new(ScanKind::Full),
            virus_db: VirusDbState::new(),
            settings: SettingsState::new(),
            auto_scan: AutoScanState::new(),
            realtime: crate::realtime::RealtimeManager::new(),
            realtime_seen: std::collections::HashMap::new(),
            history_expanded: None,
        }
    }

    pub(crate) fn any_scan_running(&self) -> bool {
        self.quick.is_running() || self.full.is_running()
    }

    pub(crate) fn poll_background(&mut self, ctx: &egui::Context) -> Vec<String> {
        let mut toasts = Vec::new();
        // 初始化自检：每次运行只做一次——探测当前配置依赖的 ClamAV 组件，
        // 缺失且用户没关过引导时自动打开安装弹窗。放在逻辑帧而不是构造时，
        // UI 预览/单元测试只渲染页面时不会被动弹窗。
        self.virus_db.startup_self_check(&self.config);
        // 自动更新：启动后检查一次（本次运行只做一次，见 VirusDbState）。
        // 关闭开关后完全由用户手动点「Update Database」触发。
        if self.config.auto_update_definitions && self.virus_db.maybe_auto_update(ctx.clone()) {
            // 静默进行，不打扰用户；结果通过「上次检查」时间和版本号体现。
        }
        if let Some((scanned, elapsed, cancelled)) = self.quick.poll(&self.config) {
            if !cancelled {
                // 先记下"发现了多少"：自动处置会清空 threats，通知不能因此谎报 0。
                let found = self.quick.threats.len();
                let record = self.make_scan_record(
                    ScanKind::Quick,
                    scanned,
                    elapsed,
                    &self.quick.threats,
                    self.quick.incomplete_count,
                );
                // 复验/重试也跑在 quick 状态上，但不能覆盖"上次闪电扫描"摘要——
                // 那会拿一次 5 个文件的复扫结果替换掉真正的全量结论。
                if matches!(
                    self.quick.trigger,
                    crate::scan::ScanTrigger::Manual
                        | crate::scan::ScanTrigger::Boot
                        | crate::scan::ScanTrigger::Scheduled
                ) {
                    self.config.last_quick_scan = Some(record.clone());
                }
                self.config.record_scan(record);
                self.config.save();
                // 历史已经记下"发现了什么"，再按设置处置；结果页展示剩余项。
                self.apply_scan_action(ScanKind::Quick, &mut toasts);
                // 自动扫描在后台跑完时发桌面通知（手动扫描也有结果，但不打扰）。
                if self.quick.trigger != crate::scan::ScanTrigger::Manual {
                    let msg = scan_result_message(
                        "Quick scan",
                        found,
                        self.quick.incomplete_count,
                        self.quick.skipped_count,
                    );
                    crate::notify::send("CLV3000 scan finished", &msg, found > 0);
                    toasts.push(msg);
                }
            }
        }
        if let Some((scanned, elapsed, cancelled)) = self.full.poll(&self.config) {
            if !cancelled {
                let found = self.full.threats.len();
                let record = self.make_scan_record(
                    ScanKind::Full,
                    scanned,
                    elapsed,
                    &self.full.threats,
                    self.full.incomplete_count,
                );
                // 验证/自定义扫描不覆盖"上次全盘扫描"摘要——那张信息卡+仪表盘
                // 状态环展示的是全盘基线，不该被一次单文件扫描替换掉。
                if matches!(
                    self.full.trigger,
                    crate::scan::ScanTrigger::Manual
                        | crate::scan::ScanTrigger::Boot
                        | crate::scan::ScanTrigger::Scheduled
                ) {
                    self.config.last_full_scan = Some(record.clone());
                }
                self.config.record_scan(record);
                self.config.save();
                self.apply_scan_action(ScanKind::Full, &mut toasts);
                if self.full.trigger != crate::scan::ScanTrigger::Manual {
                    let msg = scan_result_message(
                        "Full scan",
                        found,
                        self.full.incomplete_count,
                        self.full.skipped_count,
                    );
                    crate::notify::send("CLV3000 scan finished", &msg, found > 0);
                    toasts.push(msg);
                }
            }
        }
        // apt 安装引导：后台线程把 apt 输出逐行发回来，每帧排空。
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
        if let Some(result) = self.virus_db.poll() {
            match result {
                Ok(UpdateOutcome::Updated) => {
                    self.virus_db.refresh_db_version(ctx.clone());
                    self.virus_db.invalidate_engine_probe();
                    self.config.last_update_check = Some(Timestamp::now());
                    self.config.save();
                    toasts.push("Virus database updated".to_string());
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
        // 实时监控：配置变化时启停；检出后立即隔离，再转成桌面通知 + Toast。
        //
        // `clamonacc` 已用 `OnAccessPrevention yes` 拒绝了触发扫描的那次 `open()`，
        // 但文件本身还在原地——把它移进隔离区才算处置完成：否则文件可以换个路径
        // 继续被访问，用户也会在通知消失后忘了它。隔离失败（文件已被删、权限不足、
        // 只读挂载）不回滚阻断状态，只把"已阻断、未能隔离"如实说出来。
        self.realtime.sync(&self.config.realtime);
        let hits = self.realtime.poll();
        self.handle_realtime_detections(hits, true, &mut toasts);
        // 授权被拒绝（用户取消 polkit 密码框）：把 authorized 退回 false，
        // 否则下次开应用又会静默弹一次密码框。其它失败（clamd 还没起来、
        // 服务正在退避重试）保留授权，下次启动/重试后自动恢复。
        if let crate::realtime::Status::Failed(msg) = self.realtime.status()
            && self.config.realtime.authorized
            && crate::realtime::failure_clears_authorization(msg)
        {
            self.config.realtime.authorized = false;
            self.config.save();
        }
        // 威胁弹窗里排进来的复验 / 「Retry unscannable」：合并成一批交给同一个
        // clamscan 进程（每个文件单独起一次引擎 = 每次重载病毒库，几十个文件
        // 就会空等几分钟）。用**发起方所在的页面状态**跑，用户才能看到进度，
        // 而不是点了按钮后什么都没发生。应用内自定义目标仍然单独走目标扫描。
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
                    .start_paths(quick_batch, &config, crate::scan::ScanTrigger::Verify);
            } else if !full_batch.is_empty() {
                self.full
                    .start_paths(full_batch, &config, crate::scan::ScanTrigger::Verify);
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

    /// 处理实时检出：去重、跳过忽略/排除、隔离或如实报告，并通知。
    ///
    /// `from_poll` 区分来源：`realtime.poll()` 已经把它们记进「最近检出」和累计
    /// 计数，被忽略时要 `forget` 撤回；退出前从日志补读的检出没有记过账，不能
    /// 调 `forget`（会凭空扣减计数、也会让「最近检出」少一条本来就不在里面的）。
    fn handle_realtime_detections(
        &mut self,
        hits: Vec<crate::realtime::Detection>,
        from_poll: bool,
        toasts: &mut Vec<String>,
    ) {
        for hit in hits {
            if crate::realtime::is_duplicate_detection(
                &mut self.realtime_seen,
                &hit.key(),
                std::time::Instant::now(),
            ) {
                continue;
            }
            // 用户明确忽略过的（路径 + 病毒名）不要再弹一次：实时日志会在每次
            // 应用启动时补读，忽略项否则会变成"每次开机都报"的噪声。落在排除
            // 目录里的检出同理：那是用户划走的范围，不能告警也不能隔离。
            if self.config.suppresses_detection(&hit.path, &hit.virus) {
                if from_poll {
                    self.realtime.forget(&hit);
                }
                continue;
            }
            // 已隔离/已删除的文件会留下历史日志行（尤其启动时补读旧日志）：
            // 路径不存在就没有可处置对象，重复弹"隔离失败"只会制造噪声。
            if std::fs::symlink_metadata(&hit.path).is_err() {
                continue;
            }
            let shown = crate::notify::shorten_path(&hit.path);
            match crate::quarantine::quarantine_file(std::path::Path::new(&hit.path), &hit.virus) {
                Ok(entry) => {
                    self.config.add_quarantined(entry);
                    let msg = format!("Blocked and quarantined: {shown} — {}", hit.virus);
                    crate::notify::send("CLV3000 blocked a threat", &msg, true);
                    toasts.push(msg);
                }
                Err(err) => {
                    let msg = format!(
                        "Blocked but could not quarantine: {shown} — {} ({err})",
                        hit.virus
                    );
                    crate::notify::send("CLV3000 blocked a threat", &msg, true);
                    toasts.push(msg);
                }
            }
        }
    }

    /// 应用退出前的收尾：把 GUI 还没来得及处理的日志行处理掉，再留下后台代理。
    ///
    /// 顺序是刻意的：**先取游标、再补处理、最后把游标交给代理**。这样"处理期间"
    /// clamonacc 新写入的行一定落在游标之后，代理会读到，不会漏。
    ///
    /// 这里只隔离与通知，不改 `authorized`、不调用 `request_stop`——关闭窗口
    /// 不等于关闭实时防护，systemd 托管的 clamonacc 必须继续拦截。
    pub(crate) fn shutdown(&mut self) {
        // 测试/UI 预览会构造真实 `App` 并在结束时 Drop；不能让它们读真实系统
        // 日志、隔离用户文件或拉起后台进程。退出交接只在发布二进制里发生。
        if cfg!(test) {
            return;
        }
        if !crate::realtime_agent::should_run(&self.config.realtime) {
            return;
        }
        // 组件缺失/环境不可用/启动失败时没有可读的日志，也没有正在拦截的
        // clamonacc；留一个空转代理只会多一个常驻进程。`Degraded` 除外：
        // 服务已安装、systemd 正在重试，恢复后代理要立刻接上。
        if matches!(
            self.realtime.status(),
            crate::realtime::Status::NotInstalled
                | crate::realtime::Status::Unavailable(_)
                | crate::realtime::Status::Failed(_)
        ) {
            return;
        }
        let log = crate::realtime::active_log_path();
        let mut toasts = Vec::new();
        // 先把 worker 已经读到日志、但 GUI 还没来得及轮询的事件处理掉。必须
        // 先用 `poll()` 排空事件、再取游标：否则 worker 游标已经越过这些行，
        // 而事件还堆在通道里，退出时就会被当成"已处理"直接丢掉。
        let pending = self.realtime.poll();
        self.handle_realtime_detections(pending, true, &mut toasts);
        // 再补"worker 最后一次读取之后才写进日志"的尾部。用 worker 游标而不是
        // 从头读整份日志：历史行会被重复隔离/通知（典型是用户刚从隔离区恢复
        // 的文件，会在退出瞬间又被隔离回去）。
        let mut cursor = self.realtime.log_cursor();
        let tail = crate::realtime::read_new_detections(&log, &mut cursor);
        self.handle_realtime_detections(tail, false, &mut toasts);
        crate::realtime_agent::spawn(cursor);
    }

    fn state_for(&self, kind: ScanKind) -> &ScanPageState {
        if kind == ScanKind::Quick {
            &self.quick
        } else {
            &self.full
        }
    }

    fn make_scan_record(
        &self,
        kind: ScanKind,
        scanned: usize,
        elapsed: std::time::Duration,
        threats: &[crate::scan::Threat],
        incomplete_count: usize,
    ) -> ScanRecord {
        let state = self.state_for(kind);
        ScanRecord {
            time: Timestamp::now(),
            threats_found: threats.len(),
            scanned_count: scanned,
            kind,
            trigger: state.trigger,
            elapsed_secs: elapsed.as_secs_f64(),
            incomplete_count,
            skipped_count: state.skipped_count,
            threats: threats
                .iter()
                .take(MAX_RECORDED_THREATS)
                .map(|t| ThreatSnapshot {
                    path: t.path.display().to_string(),
                    virus_name: t.virus_name.clone(),
                })
                .collect(),
            target: state.target.as_ref().map(|p| p.display().to_string()),
        }
    }

    /// 手动扫描结束后按设置自动处置检出。
    ///
    /// 只处理用户主动发起的扫描（见 [`ScanAction::applies_to`]）；开机/定时
    /// 扫描与隔离后的复验扫描保持"只报告"。失败项（正在运行的程序无法删除、
    /// 只读挂载、权限不足等）留在 `threats` 里，用户仍可在弹窗中手动处理。
    fn apply_scan_action(&mut self, kind: ScanKind, toasts: &mut Vec<String>) {
        let action = self.config.scan_options.threat_action;
        let mut entries = Vec::new();
        let mut handled = 0usize;
        let mut failed = Vec::new();
        {
            let state = if kind == ScanKind::Quick {
                &mut self.quick
            } else {
                &mut self.full
            };
            if !action.applies_to(state.trigger) || state.threats.is_empty() {
                return;
            }
            for threat in std::mem::take(&mut state.threats) {
                let result = match action {
                    ScanAction::Quarantine => {
                        crate::quarantine::quarantine_file(&threat.path, &threat.virus_name)
                            .map(|entry| entries.push(entry))
                    }
                    ScanAction::Delete => crate::quarantine::delete_file(&threat.path),
                    // `applies_to` 已排除 Report。
                    ScanAction::Report => Ok(()),
                };
                match result {
                    Ok(()) => handled += 1,
                    Err(_) => failed.push(threat),
                }
            }
            state.threats = failed;
            state.auto_handled += handled;
            state.auto_action = Some(action);
        }
        let failed_count = self.state_for(kind).threats.len();
        if !entries.is_empty() {
            self.config.quarantined.extend(entries);
            self.config.save();
        }
        if handled == 0 && failed_count == 0 {
            return;
        }
        let plural = if handled == 1 { "" } else { "s" };
        let verb = match action {
            ScanAction::Quarantine => "Quarantined",
            ScanAction::Delete => "Deleted",
            ScanAction::Report => "Reported",
        };
        let mut msg = format!("{verb} {handled} threat{plural}");
        if failed_count > 0 {
            msg.push_str(&format!(
                "; {failed_count} could not be handled — review them in the list"
            ));
        }
        toasts.push(msg);
    }

    /// 发起一次自动扫描。定时计划按用户选的"闪电 / 全盘"走，开机扫描固定
    /// 闪电扫描（开机只是"快速确认一下"，不该占住机器几十分钟）。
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
            AutoScanKind::Boot => crate::scan::ScanTrigger::Boot,
            AutoScanKind::Scheduled => crate::scan::ScanTrigger::Scheduled,
        };
        if full {
            self.full.start_with_options(&self.config, trigger);
        } else {
            self.quick.start_with_options(&self.config, trigger);
        }
        toasts.push(format!("{} started", kind.label()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ScanTrigger;

    /// 构造一个不读真实配置的 AppCore（`AppCore::new()` 会 `AppConfig::load()`
    /// 并可能在处置时 `save()`，测试必须绕开）。
    fn core_for_test() -> AppCore {
        AppCore {
            page: Page::Dashboard,
            config: AppConfig::default(),
            quick: ScanPageState::new(ScanKind::Quick),
            full: ScanPageState::new(ScanKind::Full),
            virus_db: VirusDbState::new(),
            settings: SettingsState::new(),
            auto_scan: AutoScanState::new(),
            realtime: crate::realtime::RealtimeManager::new(),
            realtime_seen: std::collections::HashMap::new(),
            history_expanded: None,
        }
    }

    fn threat(path: &str) -> crate::scan::Threat {
        crate::scan::Threat {
            path: std::path::PathBuf::from(path),
            virus_name: "Eicar-Test-Signature".to_string(),
        }
    }

    /// 处置失败（删除不存在的文件 / 正在运行的程序）必须把威胁留在列表里，
    /// 由用户决定下一步——不能"处理失败还从列表消失"。
    #[test]
    fn failed_auto_action_keeps_threat_listed() {
        let mut core = core_for_test();
        core.config.scan_options.threat_action = ScanAction::Delete;
        core.quick.trigger = ScanTrigger::Manual;
        core.quick.threats = vec![threat("/clv3000-no-such-file-7f3a")];

        let mut toasts = Vec::new();
        core.apply_scan_action(ScanKind::Quick, &mut toasts);

        assert_eq!(core.quick.threats.len(), 1, "删不掉的文件必须留在列表里");
        assert_eq!(core.quick.auto_handled, 0);
        assert_eq!(core.quick.auto_action, Some(ScanAction::Delete));
        assert!(
            toasts.iter().any(|t| t.contains("could not be handled")),
            "必须提示有多少条没处置成功: {toasts:?}"
        );
    }

    /// 定时/开机扫描不自动动文件：即使设置了删除，也必须原样留在列表里。
    #[test]
    fn scheduled_scan_never_auto_handles() {
        let mut core = core_for_test();
        core.config.scan_options.threat_action = ScanAction::Delete;
        core.full.trigger = ScanTrigger::Scheduled;
        core.full.threats = vec![threat("/clv3000-no-such-file-7f3a")];

        let mut toasts = Vec::new();
        core.apply_scan_action(ScanKind::Full, &mut toasts);

        assert_eq!(core.full.threats.len(), 1);
        assert_eq!(core.full.auto_handled, 0);
        assert!(toasts.is_empty(), "未处置就不该弹处置提示");
    }
}
