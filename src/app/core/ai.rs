//! AI 审计页面的跨帧状态与处置动作。
//!
//! 页面只渲染这里的状态；真正的审计在代理进程里跑，处置动作（隔离/删除/忽略）
//! 与 ClamAV 威胁弹窗保持同一套底层实现，避免出现"AI 的隔离"和"扫描的隔离"
//! 两个概念。

use crate::config::AppConfig;
use clv3000_security_use::{AuditProgress, AuditReport};
use std::path::Path;
use std::time::Instant;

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
    /// 本次审计的开始时刻（只用于展示已运行时长；重连后可能为 `None`）。
    pub(crate) started_at: Option<Instant>,
    /// 最近一次报告（来自代理写入的 config.last_ai_audit）。
    pub(crate) report: Option<AuditReport>,
    /// 正在查看详情的 finding 下标。
    pub(crate) selected: Option<usize>,
    /// 等待用户确认的 `(finding 下标, 动作)`。
    pub(crate) confirm: Option<(usize, FindingAction)>,
    /// 未配置推理点时，用户点了 Run 弹出的引导。
    pub(crate) guide_open: bool,
}

impl AiAuditState {
    pub(crate) fn new(report: Option<AuditReport>) -> Self {
        Self {
            running: false,
            progress: AuditProgress::default(),
            started_at: None,
            report,
            selected: None,
            confirm: None,
            guide_open: false,
        }
    }

    /// 重连/启动时从代理状态恢复"进行中"。
    pub(crate) fn apply_hello(&mut self, progress: Option<AuditProgress>) {
        match progress {
            Some(progress) => {
                self.running = progress.phase != "done";
                self.progress = progress;
                if self.running && self.started_at.is_none() {
                    self.started_at = Some(Instant::now());
                }
            }
            None => {
                self.running = false;
                self.started_at = None;
            }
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

    pub(crate) fn apply_report(&mut self, report: AuditReport) {
        self.report = Some(report);
        self.running = false;
        self.started_at = None;
        self.progress = AuditProgress {
            phase: "done".to_string(),
            message: String::new(),
            tool_calls: self.progress.tool_calls,
            steps: Vec::new(),
        };
        self.selected = None;
        self.confirm = None;
    }

    /// 配置重载后同步报告。
    ///
    /// 即使审计正在进行也同步：磁盘上的 `last_ai_audit` 指的是"上一份完成的
    /// 报告"，进行中的新审计要到结束才会写入，所以同步不会覆盖进行中的结果；
    /// 而用户在旧报告上处置完一条 finding 后，这里能让卡片立刻消失。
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

/// 执行用户确认后的处置动作。
///
/// 全部走 `AppConfig::update`（读磁盘最新配置再改），避免 GUI 的旧副本把代理
/// 刚写入的扫描历史/隔离记录覆盖掉。
pub(crate) fn apply_action(
    index: usize,
    action: FindingAction,
    report: Option<&AuditReport>,
) -> Result<String, String> {
    let finding = report
        .and_then(|report| report.findings.get(index))
        .ok_or_else(|| "this finding no longer exists".to_string())?
        .clone();
    let path = finding
        .primary_path()
        .ok_or_else(|| "this finding has no file path".to_string())?
        .to_string();
    if !finding.supports_file_action() && action != FindingAction::Ignore {
        return Err("this finding does not support file actions".to_string());
    }
    let tag = format!("AI: {}", finding.title);

    match action {
        FindingAction::Quarantine => {
            // 与删除同一套保护：系统目录不允许被移走，只允许用户忽略或人工处理。
            if clv3000_security_use::is_protected_from_delete(Path::new(&path)) {
                return Err(format!(
                    "Refusing to quarantine a file under a protected system directory: {path}."
                ));
            }
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot access {path}: {e}"))?;
            if !meta.file_type().is_file() {
                return Err("refusing to quarantine a non-regular file".to_string());
            }
            let entry = crate::quarantine::quarantine_file(Path::new(&path), &tag)?;
            AppConfig::update(|config| {
                config.add_quarantined(entry);
                remove_finding(config, &finding.id);
            });
            Ok(format!("Moved to quarantine: {path}"))
        }
        FindingAction::Delete => {
            // 与引擎的规则一致：系统目录不做永久删除。
            if clv3000_security_use::is_protected_from_delete(Path::new(&path)) {
                return Err(format!(
                    "Refusing to delete a file under a protected system directory: {path}."
                ));
            }
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot access {path}: {e}"))?;
            if !meta.file_type().is_file() {
                return Err("refusing to delete a non-regular file".to_string());
            }
            std::fs::remove_file(&path).map_err(|e| format!("cannot delete {path}: {e}"))?;
            AppConfig::update(|config| remove_finding(config, &finding.id));
            Ok(format!("Deleted: {path}"))
        }
        FindingAction::Ignore => {
            if path.trim().is_empty() {
                return Err("this finding has no path to ignore".to_string());
            }
            AppConfig::update(|config| {
                config.add_ignored(path.clone(), tag);
                remove_finding(config, &finding.id);
            });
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
            coverage: Vec::new(),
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
            steps: Vec::new(),
        });
        assert!(state.running);
        assert!(state.started_at.is_some());
        state.apply_progress(AuditProgress {
            phase: "done".to_string(),
            message: "done".to_string(),
            tool_calls: 2,
            steps: Vec::new(),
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
            steps: Vec::new(),
        });
        // 旧报告在磁盘上仍是"上一份完成结果"；同步它可以反映用户刚处置掉的
        // finding，而不会碰到进行中的新审计。
        state.sync_report(None);
        assert!(state.report.is_none());
        state.apply_progress(AuditProgress {
            phase: "done".to_string(),
            message: String::new(),
            tool_calls: 1,
            steps: Vec::new(),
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
        assert!(apply_action(0, FindingAction::Quarantine, Some(&report)).is_err());
        assert!(apply_action(0, FindingAction::Delete, Some(&report)).is_err());
        assert!(apply_action(5, FindingAction::Ignore, Some(&report)).is_err());
    }

    #[test]
    fn finding_lookup_is_bounds_checked() {
        let state = AiAuditState::new(Some(report(vec![finding()])));
        assert!(state.finding(0).is_some());
        assert!(state.finding(1).is_none());
        let empty = AiAuditState::new(None);
        assert!(empty.finding(0).is_none());
    }
}
