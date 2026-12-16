//! AI 审计页面的跨帧状态与处置动作。
//!
//! 页面只渲染这里的状态；真正的审计在后台线程里跑（见 `core/mod.rs` 的
//! `start_ai_audit`）。处置动作（隔离/删除/忽略）与扫描页的威胁处置共用
//! `quarantine::quarantine_file` 与 `AppConfig` 的忽略/隔离记录，避免出现
//! "AI 的隔离"和"扫描的隔离"两个概念。

use crate::config::AppConfig;
use clv3000_security_use::{AuditProgress, AuditReport, AuditStep};
use std::path::Path;
use std::time::Instant;

/// 页面上的单条活动步骤：引擎的 `AuditStep` 加上 UI 的展开状态。
///
/// 步骤按 `id` 原地更新（running → done/error），所以列表顺序就是发生顺序，
/// 用户展开过的行不会因为后续事件到达而收起。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AiStep {
    pub(crate) id: usize,
    pub(crate) kind: String,
    pub(crate) label: String,
    pub(crate) status: String,
    pub(crate) input: String,
    pub(crate) output: String,
    pub(crate) duration_ms: u64,
    pub(crate) expanded: bool,
}

impl AiStep {
    pub(crate) fn is_running(&self) -> bool {
        self.status == "running"
    }

    pub(crate) fn is_error(&self) -> bool {
        self.status == "error"
    }
}

/// 用户在 finding 卡片上选择的处置动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FindingAction {
    Quarantine,
    Delete,
    Ignore,
}

impl FindingAction {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Quarantine => "Quarantine",
            Self::Delete => "Delete",
            Self::Ignore => "Ignore",
        }
    }

    /// 确认弹窗里的动作描述。
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::Quarantine => {
                "The file is moved into CLV3000's quarantine. You can restore it later."
            }
            Self::Delete => "The file is removed permanently. This cannot be undone.",
            Self::Ignore => {
                "This finding is suppressed locally and will not be reported again for this path."
            }
        }
    }
}

pub(crate) struct AiAuditState {
    pub(crate) running: bool,
    pub(crate) progress: AuditProgress,
    /// 本次审计到目前为止的步骤时间线（推理 + 工具调用）；最多保留最近
    /// `MAX_STEPS` 条，避免模型失控循环时列表无限长。
    pub(crate) steps: Vec<AiStep>,
    /// 本次审计的开始时刻（只用于展示已运行时长）。
    pub(crate) started_at: Option<Instant>,
    /// 最近一次报告（只在 `Completed` 时覆盖；持久化在 config.last_ai_audit）。
    pub(crate) report: Option<AuditReport>,
    /// 最近一次失败/取消的提示；上一份完成报告仍保留在 `report` 里。
    pub(crate) last_attempt_notice: Option<String>,
    /// 正在查看详情的 finding 下标。
    pub(crate) selected: Option<usize>,
    /// 等待用户确认的 `(finding 下标, 动作)`。
    pub(crate) confirm: Option<(usize, FindingAction)>,
    /// 未配置推理点时，用户点了 Run 弹出的引导。
    pub(crate) guide_open: bool,
    /// 结果态点"Audit timeline"按钮后打开的时间线弹窗。
    pub(crate) timeline_open: bool,
}

impl AiAuditState {
    pub(crate) fn new(report: Option<AuditReport>) -> Self {
        // 从持久化的报告恢复上次审计时间线（重启后仍可回看外发了什么）。
        let steps = report
            .as_ref()
            .map(|report| {
                report
                    .trail
                    .iter()
                    // 旧报告里可能保留"没有文本的推理步骤"（模型只发了工具调用）：
                    // 不渲染没有内容的空卡片。
                    .filter(|step| !(step.kind == "reasoning" && step.output.trim().is_empty()))
                    .map(|step| AiStep {
                        id: step.id,
                        kind: step.kind.clone(),
                        label: step.label.clone(),
                        status: step.status.clone(),
                        input: step.input.clone(),
                        output: step.output.clone(),
                        duration_ms: step.duration_ms,
                        expanded: false,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            running: false,
            progress: AuditProgress::default(),
            steps,
            started_at: None,
            report,
            last_attempt_notice: None,
            selected: None,
            confirm: None,
            guide_open: false,
            timeline_open: false,
        }
    }

    pub(crate) fn apply_progress(&mut self, progress: AuditProgress) {
        self.running = progress.phase != "done";
        if self.running && self.started_at.is_none() {
            self.started_at = Some(Instant::now());
        }
        self.progress = progress;
        if !self.running {
            self.started_at = None;
        }
    }

    /// 新一次审计开始前清空上一条时间线（并收起可能还开着的旧时间线弹窗）。
    pub(crate) fn reset_steps(&mut self) {
        self.steps.clear();
        self.timeline_open = false;
    }

    /// 应用一条步骤事件：同 id 原位更新（保留展开状态与开始时的输入），
    /// 新 id 追加到末尾。
    pub(crate) fn apply_step(&mut self, step: AuditStep) {
        // 引擎撤销空推理步骤（模型只调用工具、没有叙述文本）。
        if step.status == "skipped" {
            self.steps.retain(|item| item.id != step.id);
            return;
        }
        if let Some(existing) = self.steps.iter_mut().find(|item| item.id == step.id) {
            existing.kind = step.kind;
            existing.label = step.label;
            existing.status = step.status;
            // 结束事件可能不再携带 input，推理步骤的 output 也可能为空：
            // 空串不覆盖已有内容。
            if !step.input.is_empty() {
                existing.input = step.input;
            }
            if !step.output.is_empty() {
                existing.output = step.output;
            }
            existing.duration_ms = step.duration_ms;
            return;
        }
        self.steps.push(AiStep {
            id: step.id,
            kind: step.kind,
            label: step.label,
            status: step.status,
            input: step.input,
            output: step.output,
            duration_ms: step.duration_ms,
            expanded: false,
        });
        const MAX_STEPS: usize = 80;
        if self.steps.len() > MAX_STEPS {
            let overflow = self.steps.len() - MAX_STEPS;
            self.steps.drain(0..overflow);
        }
    }

    /// 点击某一行：展开/收起它的输入参数与输出结果。
    pub(crate) fn toggle_step(&mut self, id: usize) {
        if let Some(step) = self.steps.iter_mut().find(|item| item.id == id) {
            step.expanded = !step.expanded;
        }
    }

    /// 一次审计成功完成：更新时间线/报告状态，但**保留**步骤时间线（操作
    /// 完成后用户仍可回看每一步调用了什么、外发了什么）。
    pub(crate) fn apply_report(&mut self, report: AuditReport) {
        self.report = Some(report);
        self.running = false;
        self.started_at = None;
        self.last_attempt_notice = None;
        self.settle_running_steps();
        self.progress = AuditProgress {
            phase: "done".to_string(),
            message: String::new(),
            tool_calls: self.progress.tool_calls,
        };
        self.selected = None;
        self.confirm = None;
    }

    /// 失败/取消：不覆盖上一份完成报告，只记下本次失败原因并保留时间线。
    pub(crate) fn apply_attempt_failed(&mut self, notice: String) {
        self.running = false;
        self.started_at = None;
        self.settle_running_steps();
        self.last_attempt_notice = Some(notice);
        self.progress = AuditProgress {
            phase: "done".to_string(),
            message: String::new(),
            tool_calls: self.progress.tool_calls,
        };
        self.confirm = None;
    }

    fn settle_running_steps(&mut self) {
        for step in &mut self.steps {
            if step.status == "running" {
                step.status = "done".to_string();
            }
        }
    }

    /// 配置重载后同步报告（处置完一条 finding 后卡片立刻消失）。
    ///
    /// 即使审计正在进行也同步：磁盘上的 `last_ai_audit` 指的是"上一份完成
    /// 的报告"，进行中的新审计要到结束才会写入，所以同步不会覆盖进行中的结果。
    pub(crate) fn sync_report(&mut self, report: Option<AuditReport>) {
        self.report = report;
    }

    pub(crate) fn elapsed_secs(&self) -> Option<u64> {
        self.started_at.map(|at| at.elapsed().as_secs())
    }

    #[cfg(test)]
    pub(crate) fn finding(&self, index: usize) -> Option<&clv3000_security_use::Finding> {
        self.report.as_ref()?.findings.get(index)
    }
}

/// 从配置里的报告移除一条 finding（隔离/删除/忽略后调用）。
fn remove_finding(config: &mut AppConfig, id: &str) {
    if let Some(report) = &mut config.last_ai_audit {
        report.findings.retain(|finding| finding.id != id);
    }
}

/// 执行用户确认后的处置动作。所有改动写回传入的配置并落盘。
pub(crate) fn apply_action(
    index: usize,
    action: FindingAction,
    report: Option<&AuditReport>,
    config: &mut AppConfig,
) -> Result<String, String> {
    let finding = report
        .and_then(|report| report.findings.get(index))
        .ok_or_else(|| "this finding no longer exists".to_string())?
        .clone();
    let path = finding
        .primary_path()
        .ok_or_else(|| "this finding has no file path".to_string())?
        .to_string();
    if action != FindingAction::Ignore {
        if !finding.supports_file_action() {
            return Err("this finding does not support file actions".to_string());
        }
        // 系统目录不允许自动隔离/删除（隔离同样是破坏性搬移），需人工处理。
        if clv3000_security_use::is_protected_from_delete(Path::new(&path)) {
            return Err(format!(
                "Refusing to modify a protected system location: {path}. Handle it manually."
            ));
        }
        // 陈旧证据防护：执行前重验文件身份，和审计结束时不一致就拒绝。
        let Some(fingerprint) = &finding.fingerprint else {
            return Err(format!(
                "No file fingerprint was recorded for {path}; run the audit again before acting."
            ));
        };
        clv3000_security_use::verify_file_fingerprint(Path::new(&path), fingerprint)
            .map_err(|e| format!("Refusing to act on stale evidence: {e}"))?;
    }
    let tag = format!("AI: {}", finding.title);

    match action {
        FindingAction::Quarantine => {
            let entry = crate::quarantine::quarantine_file(Path::new(&path), &tag)?;
            config.add_quarantined(entry);
            remove_finding(config, &finding.id);
            config.save();
            Ok(format!("Moved to quarantine: {path}"))
        }
        FindingAction::Delete => {
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot access {path}: {e}"))?;
            if meta.is_dir() {
                return Err("refusing to delete a directory".to_string());
            }
            std::fs::remove_file(&path).map_err(|e| format!("cannot delete {path}: {e}"))?;
            remove_finding(config, &finding.id);
            config.save();
            Ok(format!("Deleted: {path}"))
        }
        FindingAction::Ignore => {
            if path.trim().is_empty() {
                return Err("this finding has no path to ignore".to_string());
            }
            let entry = crate::config::AiIgnoredEntry {
                path: path.clone(),
                title: finding.title.clone(),
                category: finding.category.label().to_string(),
            };
            if !config.ai_ignored.contains(&entry) {
                config.ai_ignored.push(entry);
            }
            remove_finding(config, &finding.id);
            config.save();
            Ok(format!("Ignored: {path}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clv3000_security_use::{AuditStatus, Category, Finding, Severity, SuggestedAction};

    fn report(findings: Vec<Finding>) -> AuditReport {
        AuditReport {
            status: AuditStatus::Completed,
            summary: "summary".to_string(),
            findings,
            model: "m".to_string(),
            tool_calls: 1,
            elapsed_secs: 1.0,
            started_unix: 0,
            finished_unix: 0,
            error: None,
            tools_used: Vec::new(),
            truncated_results: false,
            trail: Vec::new(),
            partial: false,
            partial_reason: None,
            coverage_gaps: Vec::new(),
        }
    }

    fn finding() -> Finding {
        Finding {
            id: "abc".to_string(),
            severity: Severity::High,
            category: Category::File,
            title: "Suspicious file".to_string(),
            detail: "detail".to_string(),
            evidence: vec![],
            paths: vec!["/tmp/evil".to_string()],
            pids: vec![],
            recommendation: "quarantine".to_string(),
            action: SuggestedAction::QuarantineFile,
            fingerprint: None,
            observed_unix: 0,
            grounded: true,
        }
    }

    #[test]
    fn progress_before_done_marks_running_and_done_stops_it() {
        let mut state = AiAuditState::new(None);
        assert!(!state.running);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: "x".to_string(),
            tool_calls: 1,
        });
        assert!(state.running);
        assert!(state.started_at.is_some());
        state.apply_progress(AuditProgress {
            phase: "done".to_string(),
            message: "done".to_string(),
            tool_calls: 2,
        });
        assert!(!state.running);
        assert!(state.started_at.is_none());
    }

    #[test]
    fn report_sync_applies_even_while_running() {
        let mut state = AiAuditState::new(Some(report(vec![finding()])));
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: "x".to_string(),
            tool_calls: 1,
        });
        state.sync_report(None);
        assert!(state.report.is_none());
        state.apply_progress(AuditProgress {
            phase: "done".to_string(),
            message: String::new(),
            tool_calls: 1,
        });
        state.sync_report(None);
        assert!(state.report.is_none());
    }

    #[test]
    fn non_file_findings_reject_destructive_actions() {
        let mut process = finding();
        process.category = Category::Process;
        process.action = SuggestedAction::None;
        let report = report(vec![process]);
        let mut config = AppConfig::default();
        assert!(apply_action(0, FindingAction::Quarantine, Some(&report), &mut config).is_err());
        assert!(apply_action(0, FindingAction::Delete, Some(&report), &mut config).is_err());
        assert!(apply_action(5, FindingAction::Ignore, Some(&report), &mut config).is_err());
    }

    fn step_event(id: usize, status: &str, input: &str, output: &str) -> AuditStep {
        AuditStep {
            id,
            kind: "tool".to_string(),
            tool: "list_processes".to_string(),
            label: "Listing running processes".to_string(),
            status: status.to_string(),
            input: input.to_string(),
            output: output.to_string(),
            duration_ms: if status == "running" { 0 } else { 120 },
        }
    }

    #[test]
    fn apply_step_updates_in_place_and_keeps_input_and_expansion() {
        let mut state = AiAuditState::new(None);
        state.apply_step(step_event(1, "running", "{\"limit\":5}", ""));
        state.apply_step(step_event(1, "done", "", "{\"count\":3}"));
        assert_eq!(state.steps.len(), 1, "同 id 的完成事件应原位更新");
        assert_eq!(state.steps[0].status, "done");
        assert_eq!(
            state.steps[0].input, "{\"limit\":5}",
            "完成事件不带 input 时不能丢掉开始时的参数"
        );
        assert_eq!(state.steps[0].output, "{\"count\":3}");
        assert_eq!(state.steps[0].duration_ms, 120);

        state.toggle_step(1);
        assert!(state.steps[0].expanded);
        state.apply_step(step_event(1, "error", "", "boom"));
        assert!(state.steps[0].expanded, "展开状态不应被后续更新重置");
        assert!(state.steps[0].is_error());

        state.timeline_open = true;
        state.reset_steps();
        assert!(state.steps.is_empty());
        assert!(!state.timeline_open, "新一次审计开始应收起旧的时间线弹窗");
    }

    #[test]
    fn skipped_reasoning_step_is_removed_and_empty_legacy_trail_is_filtered() {
        let mut state = AiAuditState::new(None);
        state.apply_step(AuditStep {
            id: 9,
            kind: "reasoning".to_string(),
            tool: String::new(),
            label: "Thinking about what the evidence means".to_string(),
            status: "running".to_string(),
            input: String::new(),
            output: String::new(),
            duration_ms: 0,
        });
        assert_eq!(state.steps.len(), 1);
        state.apply_step(AuditStep {
            id: 9,
            kind: "reasoning".to_string(),
            tool: String::new(),
            label: "Thinking about what the evidence means".to_string(),
            status: "skipped".to_string(),
            input: String::new(),
            output: String::new(),
            duration_ms: 5,
        });
        assert!(state.steps.is_empty(), "空推理步骤应被移除");

        let mut legacy = report(vec![]);
        legacy.trail = vec![AuditStep {
            id: 1,
            kind: "reasoning".to_string(),
            tool: String::new(),
            label: "Thinking about what the evidence means".to_string(),
            status: "done".to_string(),
            input: String::new(),
            output: String::new(),
            duration_ms: 10,
        }];
        let restored = AiAuditState::new(Some(legacy));
        assert!(
            restored.steps.is_empty(),
            "旧报告里没有文本的推理步骤不应恢复成空卡片"
        );
    }

    #[test]
    fn finding_lookup_is_bounds_checked() {
        let state = AiAuditState::new(Some(report(vec![finding()])));
        assert!(state.finding(0).is_some());
        assert!(state.finding(1).is_none());
        let empty = AiAuditState::new(None);
        assert!(empty.finding(0).is_none());
    }

    #[test]
    fn action_rejects_missing_fingerprint_and_changed_file_before_touching_fs() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("clv3000_stale_test_{}.txt", std::process::id()));
        std::fs::write(&path, b"original").unwrap();

        // 没有指纹：拒绝，不落盘、不隔离。
        let mut no_fp = finding();
        no_fp.paths = vec![path.display().to_string()];
        let rep = report(vec![no_fp]);
        let mut config = AppConfig::default();
        let err = apply_action(0, FindingAction::Quarantine, Some(&rep), &mut config).unwrap_err();
        assert!(err.contains("fingerprint"), "{err}");

        // 指纹与当前文件不一致：拒绝，文件仍然在原位。
        let mut stale = finding();
        stale.paths = vec![path.display().to_string()];
        stale.fingerprint = Some(clv3000_security_use::FileFingerprint {
            blake3: Some("0000".to_string()),
            size: 999,
            mtime_unix: 0,
            full_coverage: true,
        });
        let rep = report(vec![stale]);
        let err = apply_action(0, FindingAction::Delete, Some(&rep), &mut config).unwrap_err();
        assert!(err.contains("stale evidence"), "{err}");
        assert!(path.exists(), "校验失败时不应删除文件");

        // 缺少全量覆盖标记的指纹（旧报告/前缀哈希）同样拒绝处置。
        let mut legacy = finding();
        legacy.paths = vec![path.display().to_string()];
        legacy.fingerprint = Some(clv3000_security_use::FileFingerprint {
            blake3: Some(blake3::hash(b"original").to_hex().to_string()),
            size: 8,
            mtime_unix: 0,
            full_coverage: false,
        });
        let rep = report(vec![legacy]);
        let err = apply_action(0, FindingAction::Quarantine, Some(&rep), &mut config).unwrap_err();
        assert!(err.contains("stale evidence"), "{err}");

        // 未落地的 finding 不提供处置动作。
        let mut ungrounded = finding();
        ungrounded.paths = vec![path.display().to_string()];
        ungrounded.grounded = false;
        let rep = report(vec![ungrounded]);
        let err = apply_action(0, FindingAction::Delete, Some(&rep), &mut config).unwrap_err();
        assert!(err.contains("does not support file actions"), "{err}");
        assert!(path.exists(), "未落地的 finding 不应触发删除");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn failed_attempt_keeps_previous_report_and_timeline() {
        let state = &mut AiAuditState::new(Some(report(vec![finding()])));
        state.apply_step(step_event(1, "done", "", "{}"));
        state.apply_attempt_failed("boom".to_string());
        assert_eq!(state.report.as_ref().unwrap().summary, "summary");
        assert_eq!(state.last_attempt_notice.as_deref(), Some("boom"));
        assert_eq!(state.steps.len(), 1, "失败后保留本次时间线");
        assert!(!state.running);

        // 完成时同样保留时间线，并清掉上一次失败提示。
        let mut completed = report(vec![finding()]);
        completed.summary = "fresh".to_string();
        state.apply_report(completed);
        assert_eq!(state.report.as_ref().unwrap().summary, "fresh");
        assert!(state.last_attempt_notice.is_none());
        assert_eq!(state.steps.len(), 1, "完成后不丢弃时间线");
    }
}
