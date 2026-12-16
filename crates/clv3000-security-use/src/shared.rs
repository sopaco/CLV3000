//! 工具运行期共享状态：预算、取消、findings 收集与进度上报。
//!
//! 工具是异步闭包，但内部做的是阻塞的进程/文件/网络命令读取，统一用
//! `spawn_blocking` 执行；共享状态用原子量 + Mutex，避免在工具里再起线程。

use crate::types::{AuditProgress, AuditStep, AuditUpdate, Finding};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use serde_json::Value;

/// ClamAV 单文件扫描回调：由调用方注入（引擎不直接依赖主程序的 ClamAV 封装）。
pub type ScanFn = Arc<dyn Fn(&Path) -> Result<String, String> + Send + Sync>;

/// 进度回调：阶段快照或一条步骤事件，调用方把它转成页面上的进度状态。
pub type ProgressFn = Arc<dyn Fn(AuditUpdate) + Send + Sync>;

pub(crate) struct AuditShared {
    findings: Mutex<Vec<Finding>>,
    /// 模型在 `report_findings` 里给的结论摘要。
    summary: Mutex<String>,
    /// 是否已经调用过 `report_findings`。没有调用就结束的 run 是"半截审计"
    /// （推理端点可能提前断开），不能当成"没发现风险"。
    reported: AtomicBool,
    max_findings: usize,
    tool_calls: AtomicUsize,
    max_tool_calls: usize,
    /// 软截止时间：过了这个点，除 `report_findings` 外的工具直接返回"立即收尾"
    /// 的提示。硬超时（tokio timeout）会直接中断推理请求，来不及把已发现的
    /// 风险落盘；软截止先逼模型交付结论。
    soft_deadline: Option<std::time::Instant>,
    pub(crate) progress: ProgressFn,
    pub(crate) scan_file: Option<ScanFn>,
    pub(crate) cancelled: Arc<AtomicBool>,
    /// 已分配的逻辑步骤序号（每个工具调用 / 推理步骤占一个）。
    steps: AtomicUsize,
    /// 正在进行中的推理步骤（含开始时刻）；`finish_reasoning` 时收尾并清空。
    open_reasoning: Mutex<Option<(AuditStep, Instant)>>,
    /// 步骤时间线的持久化副本（同 id 覆盖，上限 80 条）：随报告落盘、供事后回看。
    log: Mutex<Vec<AuditStep>>,
    /// 本次审计实际调用过的工具名（顺序去重）。
    tools_used: Mutex<Vec<String>>,
    /// 是否有工具结果被截断（条目/文本上限）。
    truncated_results: AtomicBool,
}

impl AuditShared {
    pub(crate) fn new(
        max_tool_calls: usize,
        max_findings: usize,
        soft_deadline: Option<std::time::Instant>,
        progress: ProgressFn,
        scan_file: Option<ScanFn>,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            findings: Mutex::new(Vec::new()),
            summary: Mutex::new(String::new()),
            reported: AtomicBool::new(false),
            max_findings: max_findings.max(1),
            tool_calls: AtomicUsize::new(0),
            max_tool_calls: max_tool_calls.max(1),
            soft_deadline,
            progress,
            scan_file,
            cancelled,
            steps: AtomicUsize::new(0),
            open_reasoning: Mutex::new(None),
            log: Mutex::new(Vec::new()),
            tools_used: Mutex::new(Vec::new()),
            truncated_results: AtomicBool::new(false),
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) fn tool_calls(&self) -> usize {
        self.tool_calls.load(Ordering::SeqCst)
    }

    /// 每次工具调用先过预算：超预算/已取消时返回错误文本，模型会看到并收尾。
    ///
    /// `report_findings` 不受预算限制——否则最后一刻超预算会把整次审计的结论
    /// 一起丢掉，用户只能看到"失败"。
    pub(crate) fn begin_tool(&self, tool: &str) -> Result<usize, String> {
        if self.cancelled() {
            return Err("audit cancelled by the user".to_string());
        }
        // `report_findings` 不占调查预算、也不计入调用次数——否则最后一刻超预算会把
        // 整次审计的结论一起丢掉，报告里的调用数也会虚高。
        if tool == "report_findings" {
            return Ok(self.tool_calls());
        }
        if self
            .soft_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err("time budget nearly exhausted. Stop investigating and call \
                        report_findings now with the evidence you already have."
                .to_string());
        }
        // 被拒绝的调用不计数：原子地"检查上限 + 占用名额"。
        let mut current = self.tool_calls.load(Ordering::SeqCst);
        loop {
            if current >= self.max_tool_calls {
                return Err(format!(
                    "tool budget exhausted ({} calls). Stop investigating and call \
                     report_findings now with the findings you already have.",
                    self.max_tool_calls
                ));
            }
            match self.tool_calls.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    let count = current + 1;
                    (self.progress)(AuditUpdate::Progress(AuditProgress {
                        phase: "tool".to_string(),
                        message: format!("Running {tool}…"),
                        tool_calls: count,
                    }));
                    return Ok(count);
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// 记录一次工具调用的名称与结果是否被截断（覆盖率/局限性的机械来源）。
    pub(crate) fn record_output(&self, tool: &str, output: &Value) {
        if let Ok(mut tools) = self.tools_used.lock() {
            if !tools.iter().any(|name| name == tool) {
                tools.push(tool.to_string());
            }
        }
        if has_truncation(output) {
            self.truncated_results.store(true, Ordering::SeqCst);
        }
    }

    pub(crate) fn coverage(&self) -> (Vec<String>, bool) {
        let tools = self
            .tools_used
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        (tools, self.truncated_results.load(Ordering::SeqCst))
    }

    pub(crate) fn trail(&self) -> Vec<AuditStep> {
        self.log
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// 分配下一个步骤序号（从 1 开始）。工具调用与推理步骤共用一条序列。
    pub(crate) fn next_step_id(&self) -> usize {
        self.steps.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 把一条步骤事件推给调用方（开始用 running，结束用 done/error），
    /// 并在共享日志里按 id 合并保存（持久化时间线用）。
    pub(crate) fn emit_step(&self, step: AuditStep) {
        if let Ok(mut log) = self.log.lock() {
            if let Some(existing) = log.iter_mut().find(|item| item.id == step.id) {
                existing.kind = step.kind.clone();
                existing.tool = step.tool.clone();
                existing.label = step.label.clone();
                existing.status = step.status.clone();
                if !step.input.is_empty() {
                    existing.input = step.input.clone();
                }
                if !step.output.is_empty() {
                    existing.output = step.output.clone();
                }
                existing.duration_ms = step.duration_ms;
            } else {
                log.push(step.clone());
                const MAX_LOG: usize = 80;
                if log.len() > MAX_LOG {
                    let overflow = log.len() - MAX_LOG;
                    log.drain(0..overflow);
                }
            }
        }
        (self.progress)(AuditUpdate::Step(step));
    }

    /// 开一条"模型推理"步骤。已有进行中的推理步骤时不覆盖（重复调用幂等）。
    pub(crate) fn start_reasoning(&self, label: &str) {
        let mut guard = self.open_reasoning.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let step = AuditStep {
            id: self.next_step_id(),
            kind: "reasoning".to_string(),
            tool: String::new(),
            label: label.to_string(),
            status: "running".to_string(),
            input: String::new(),
            output: String::new(),
            duration_ms: 0,
        };
        self.emit_step(step.clone());
        *guard = Some((step, Instant::now()));
    }

    /// 结束当前推理步骤：带上模型输出的文本（可为空）与耗时。
    ///
    /// 推理文本可能很长（模型偶尔贴出整段分析），截断到 ~1600 字符，够用户在
    /// 展开行里看出思路，又不会把整份证据再塞进 UI 通道。
    pub(crate) fn finish_reasoning(&self, output: &str) {
        let taken = self.open_reasoning.lock().unwrap().take();
        if let Some((mut step, started)) = taken {
            step.status = "done".to_string();
            step.output = clipped(output, 1_600);
            step.duration_ms = started.elapsed().as_millis() as u64;
            self.emit_step(step);
        }
    }

    /// 记录模型提交的 findings。超出上限时只保留最严重的若干条。
    pub(crate) fn record_findings(&self, incoming: Vec<Finding>) -> Result<usize, String> {
        let mut guard = self.findings.lock().unwrap();
        for mut finding in incoming {
            finding.ensure_id();
            if finding.title.trim().is_empty() {
                continue;
            }
            // 同 id 的重复提交只保留第一条（模型有时会分两轮重复报告同一项）。
            if guard.iter().any(|f| f.id == finding.id) {
                continue;
            }
            guard.push(finding);
        }
        // 严重度优先，其次保持模型给出的顺序。
        guard.sort_by_key(|f| f.severity.rank());
        guard.truncate(self.max_findings);
        Ok(guard.len())
    }

    pub(crate) fn findings(&self) -> Vec<Finding> {
        self.findings.lock().unwrap().clone()
    }

    pub(crate) fn set_summary(&self, text: String) {
        if !text.trim().is_empty() {
            *self.summary.lock().unwrap() = text;
        }
    }

    pub(crate) fn summary(&self) -> String {
        self.summary.lock().unwrap().clone()
    }

    pub(crate) fn mark_reported(&self) {
        self.reported.store(true, Ordering::SeqCst);
    }

    pub(crate) fn reported(&self) -> bool {
        self.reported.load(Ordering::SeqCst)
    }
}

/// 步骤文本的脱敏 + 截断：步骤事件会带进 UI 通道，单条控制在 ~1.6KB 以内。
fn clipped(value: &str, max: usize) -> String {
    crate::tools::util::truncate(&crate::tools::util::sanitize(value), max)
}

/// 结果 JSON 里是否带有截断标记（含嵌套字段）。
fn has_truncation(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            if map
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || map
                    .get("walk_truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                return true;
            }
            map.values().any(has_truncation)
        }
        Value::Array(items) => items.iter().any(has_truncation),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Category, Severity, SuggestedAction};
    use std::sync::Arc;
    use std::time::Duration;

    fn shared(max_calls: usize, max_findings: usize) -> Arc<AuditShared> {
        let progress: ProgressFn = Arc::new(|_| {});
        Arc::new(AuditShared::new(
            max_calls,
            max_findings,
            None,
            progress,
            None,
            Arc::new(AtomicBool::new(false)),
        ))
    }

    fn finding(title: &str, severity: Severity, path: &str) -> Finding {
        Finding {
            id: String::new(),
            severity,
            category: Category::File,
            title: title.to_string(),
            detail: String::new(),
            evidence: Vec::new(),
            paths: vec![path.to_string()],
            pids: Vec::new(),
            recommendation: String::new(),
            action: SuggestedAction::None,
            fingerprint: None,
            observed_unix: 0,
        }
    }

    #[test]
    fn budget_counts_only_accepted_investigative_calls() {
        let shared = shared(2, 12);
        assert_eq!(shared.begin_tool("list_processes"), Ok(1));
        assert_eq!(shared.begin_tool("inspect_file"), Ok(2));
        assert!(shared.begin_tool("read_text_file").is_err());
        assert_eq!(shared.tool_calls(), 2);
        // report_findings 豁免、不占预算也不计数。
        assert_eq!(shared.begin_tool("report_findings"), Ok(2));
        assert_eq!(shared.begin_tool("report_findings"), Ok(2));
        assert_eq!(shared.tool_calls(), 2);
    }

    #[test]
    fn cancelled_shared_rejects_every_tool_including_report() {
        let progress: ProgressFn = Arc::new(|_| {});
        let flag = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(AuditShared::new(20, 12, None, progress, None, flag.clone()));
        flag.store(true, Ordering::SeqCst);
        assert!(shared.begin_tool("list_processes").is_err());
        assert!(shared.begin_tool("report_findings").is_err());
        assert_eq!(shared.tool_calls(), 0);
    }

    #[test]
    fn soft_deadline_blocks_tools_but_not_report() {
        let progress: ProgressFn = Arc::new(|_| {});
        let shared = AuditShared::new(
            20,
            12,
            Some(Instant::now() - Duration::from_millis(1)),
            progress,
            None,
            Arc::new(AtomicBool::new(false)),
        );
        assert!(shared.begin_tool("list_processes").is_err());
        assert!(shared.begin_tool("report_findings").is_ok());
        assert_eq!(shared.tool_calls(), 0);
    }

    #[test]
    fn record_findings_dedups_sorts_and_caps() {
        let shared = shared(20, 2);
        let incoming = vec![
            finding("low item", Severity::Low, "/tmp/a"),
            finding("high item", Severity::High, "/tmp/b"),
            finding("critical item", Severity::Critical, "/tmp/c"),
        ];
        assert_eq!(shared.record_findings(incoming).unwrap(), 2);
        let findings = shared.findings();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].title, "critical item");
        assert_eq!(findings[1].title, "high item");
        assert!(findings.iter().all(|f| !f.id.is_empty()));

        let duplicate = findings[0].clone();
        assert_eq!(shared.record_findings(vec![duplicate]).unwrap(), 2);
    }

    #[test]
    fn steps_log_merges_by_id_and_coverage_flags_truncation() {
        let shared = shared(20, 12);
        shared.emit_step(AuditStep {
            id: 1,
            kind: "tool".to_string(),
            tool: "list_processes".to_string(),
            label: "Listing processes".to_string(),
            status: "running".to_string(),
            input: "{\"limit\":10}".to_string(),
            output: String::new(),
            duration_ms: 0,
        });
        shared.emit_step(AuditStep {
            id: 1,
            status: "done".to_string(),
            output: "{\"truncated\":true}".to_string(),
            duration_ms: 42,
            ..Default::default()
        });
        let trail = shared.trail();
        assert_eq!(trail.len(), 1);
        assert_eq!(trail[0].status, "done");
        assert_eq!(trail[0].input, "{\"limit\":10}");
        assert_eq!(trail[0].duration_ms, 42);

        shared.record_output("list_processes", &serde_json::json!({"truncated": true}));
        shared.record_output("list_processes", &serde_json::json!({"total": 3}));
        shared.record_output("inspect_file", &serde_json::json!({"truncated": false}));
        let (tools, truncated) = shared.coverage();
        assert_eq!(
            tools,
            vec!["list_processes".to_string(), "inspect_file".to_string()]
        );
        assert!(truncated);
    }
}
