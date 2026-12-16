//! 工具运行期共享状态：预算、取消、findings、活动时间线与进度上报。
//!
//! 工具是异步闭包，但内部做的是阻塞的文件/`/proc` 读取，统一用
//! `spawn_blocking` 执行；共享状态用原子量 + Mutex，避免在工具里再起线程。
//!
//! 「活动时间线」是给用户看的：每次工具调用/模型推理都追加一条 [`AuditStep`]，
//! 进度事件携带整份快照（含步骤），GUI 重连后能从 `Status` 直接恢复。

use crate::tools::util::normalize_path_for_match;
use crate::types::{AuditProgress, AuditStep, AuditStepKind, AuditStepStatus, Finding};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// ClamAV 单文件扫描回调：由代理进程注入（引擎不直接依赖主程序的 ClamAV 封装）。
/// 第二个参数是审计的取消标志，长扫描期间需要透传给扫描引擎。
pub type ScanFn =
    Arc<dyn Fn(&Path, &Arc<AtomicBool>) -> Result<String, String> + Send + Sync>;

/// 进度回调：代理把它转成 IPC 事件。
pub type ProgressFn = Arc<dyn Fn(AuditProgress) + Send + Sync>;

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
    /// 活动时间线；`next_seq` 从 1 开始递增。
    steps: Mutex<Vec<AuditStep>>,
    next_seq: AtomicU64,
    phase: Mutex<String>,
    message: Mutex<String>,
    /// 本次审计中工具/基线实际观测过的路径与 PID。finding 落库前用它做
    /// 「证据闭环」校验：模型凭空给出的路径/PID 不会被当成已验证证据。
    verified_paths: Mutex<HashSet<String>>,
    verified_pids: Mutex<HashSet<u32>>,
    /// 覆盖范围限制（权限不足、目录不可读、解析失败等），最终写入报告。
    coverage: Mutex<Vec<String>>,
    /// 工具预算耗尽标志：置位后拒绝一切新的非 `report_findings` 调用，并让
    /// 引擎在下一次模型响应里发现仍要调工具时立即结束 run（不再无限重试）。
    budget_exhausted: AtomicBool,
    pub(crate) progress: ProgressFn,
    pub(crate) scan_file: Option<ScanFn>,
    pub(crate) cancelled: Arc<AtomicBool>,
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
            steps: Mutex::new(Vec::new()),
            next_seq: AtomicU64::new(0),
            phase: Mutex::new("preparing".to_string()),
            message: Mutex::new(String::new()),
            verified_paths: Mutex::new(HashSet::new()),
            verified_pids: Mutex::new(HashSet::new()),
            coverage: Mutex::new(Vec::new()),
            budget_exhausted: AtomicBool::new(false),
            progress,
            scan_file,
            cancelled,
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) fn cancelled_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    pub(crate) fn budget_exhausted(&self) -> bool {
        self.budget_exhausted.load(Ordering::SeqCst)
    }

    /// 记录工具输出/基线里真实出现过的路径。
    pub(crate) fn record_path(&self, path: &str) {
        let path = path.trim();
        if path.is_empty() {
            return;
        }
        let normalized = normalize_path_for_match(path);
        let mut guard = self.verified_paths.lock().unwrap();
        guard.insert(path.to_string());
        guard.insert(normalized);
    }

    pub(crate) fn record_pid(&self, pid: u32) {
        if pid > 0 {
            self.verified_pids.lock().unwrap().insert(pid);
        }
    }

    pub(crate) fn is_path_verified(&self, path: &str) -> bool {
        let normalized = normalize_path_for_match(path);
        let guard = self.verified_paths.lock().unwrap();
        guard.contains(path) || guard.contains(&normalized)
    }

    pub(crate) fn is_pid_verified(&self, pid: u32) -> bool {
        self.verified_pids.lock().unwrap().contains(&pid)
    }

    /// 记录一条覆盖范围限制（去重，避免重复刷屏）。
    pub(crate) fn push_coverage(&self, note: impl Into<String>) {
        let note = note.into();
        if note.trim().is_empty() {
            return;
        }
        let mut guard = self.coverage.lock().unwrap();
        if !guard.iter().any(|existing| existing == &note) {
            guard.push(note);
        }
    }

    pub(crate) fn coverage(&self) -> Vec<String> {
        self.coverage.lock().unwrap().clone()
    }

    pub(crate) fn tool_calls(&self) -> usize {
        self.tool_calls.load(Ordering::SeqCst)
    }

    /// 更新阶段文案并广播一份完整快照。
    pub(crate) fn emit(&self, phase: &str, message: impl Into<String>) {
        let message = message.into();
        {
            *self.phase.lock().unwrap() = phase.to_string();
            *self.message.lock().unwrap() = message;
        }
        self.emit_current();
    }

    /// 只广播当前快照（步骤状态变化时用，不改变阶段文案）。
    pub(crate) fn emit_current(&self) {
        let phase = self.phase.lock().unwrap().clone();
        let message = self.message.lock().unwrap().clone();
        let steps = self.steps.lock().unwrap().clone();
        (self.progress)(AuditProgress {
            phase,
            message,
            tool_calls: self.tool_calls(),
            steps,
        });
    }

    /// 开启一条进行中的工具步骤，返回 `seq`（完成时用它回填结果）。
    pub(crate) fn begin_step(
        &self,
        kind: AuditStepKind,
        label: String,
        input: Option<String>,
    ) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut steps = self.steps.lock().unwrap();
            steps.push(AuditStep {
                seq,
                kind,
                label: label.clone(),
                status: AuditStepStatus::Running,
                input,
                output: None,
            });
        }
        let phase = match kind {
            AuditStepKind::Tool => "tool",
            AuditStepKind::Reasoning => "thinking",
        };
        self.emit(phase, label);
        seq
    }

    /// 回填步骤结果（成功/失败 + 输出摘要）。
    pub(crate) fn finish_step(&self, seq: u64, status: AuditStepStatus, output: Option<String>) {
        {
            let mut steps = self.steps.lock().unwrap();
            if let Some(step) = steps.iter_mut().find(|step| step.seq == seq) {
                step.status = status;
                step.output = output;
            }
        }
        self.emit_current();
    }

    /// 直接追加一条已完成的步骤（预算耗尽/取消等没有真正执行的情况）。
    pub(crate) fn push_finished_step(
        &self,
        kind: AuditStepKind,
        label: String,
        input: Option<String>,
        status: AuditStepStatus,
        output: Option<String>,
    ) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut steps = self.steps.lock().unwrap();
            steps.push(AuditStep {
                seq,
                kind,
                label: label.clone(),
                status,
                input,
                output,
            });
        }
        let phase = match kind {
            AuditStepKind::Tool => "tool",
            AuditStepKind::Reasoning => "thinking",
        };
        self.emit(phase, label);
        seq
    }

    /// 记录一段模型文本作为"推理"步骤。
    ///
    /// 推理端点只暴露 assistant 的可见文本（不暴露隐藏思维链），我们把它按
    /// 轮次压成一句话标签，完整正文放到展开区域。连续重复的文本去重，避免
    /// 流式分片把同一段话追加成很多行。
    pub(crate) fn note_reasoning(&self, text: &str) {
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized.is_empty() {
            return;
        }
        let label = clip(&normalized, 110);
        let output = clip(text.trim(), 2_000);
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut steps = self.steps.lock().unwrap();
            if let Some(last) = steps.last()
                && last.kind == AuditStepKind::Reasoning
                && last.output.as_deref() == Some(output.as_str())
            {
                return;
            }
            steps.push(AuditStep {
                seq,
                kind: AuditStepKind::Reasoning,
                label: label.clone(),
                status: AuditStepStatus::Succeeded,
                input: None,
                output: Some(output),
            });
        }
        self.emit("thinking", label);
    }

    /// 每次工具调用先过预算：超预算/已取消时返回错误文本，模型会看到并收尾。
    ///
    /// `report_findings` 不受预算限制——否则最后一刻超预算会把整次审计的结论
    /// 一起丢掉，用户只能看到"失败"。
    pub(crate) fn begin_tool(&self, tool: &str) -> Result<usize, String> {
        if self.cancelled() {
            return Err("audit cancelled by the user".to_string());
        }
        if tool == "report_findings" {
            // 提交结论永远放行，也不占用工具预算。
            return Ok(self.tool_calls());
        }
        if self.budget_exhausted() {
            return Err("tool budget exhausted; no further tools will run. Call \
                        report_findings now with the findings you already have."
                .to_string());
        }
        if self
            .soft_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            self.budget_exhausted.store(true, Ordering::SeqCst);
            return Err("time budget nearly exhausted. Stop investigating and call \
                        report_findings now with the evidence you already have."
                .to_string());
        }
        // 只有真正获准执行的调用才计入预算：被拒绝的尝试不再把计数刷大，
        // 提示里的上限数字也不会和真实预算不一致。
        let count = self.tool_calls.load(Ordering::SeqCst) + 1;
        if count > self.max_tool_calls {
            self.budget_exhausted.store(true, Ordering::SeqCst);
            return Err(format!(
                "tool budget exhausted ({} calls). Stop investigating and call \
                 report_findings now with the findings you already have.",
                self.max_tool_calls
            ));
        }
        self.tool_calls.fetch_add(1, Ordering::SeqCst);
        Ok(count)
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

fn clip(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (index, ch) in text.chars().enumerate() {
        if index >= max {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared_with_budget(max: usize) -> AuditShared {
        AuditShared::new(
            max,
            10,
            None,
            Arc::new(|_| {}),
            None,
            Arc::new(AtomicBool::new(false)),
        )
    }

    #[test]
    fn rejected_tool_calls_do_not_inflate_the_count() {
        let shared = shared_with_budget(2);
        assert!(shared.begin_tool("list_processes").is_ok());
        assert!(shared.begin_tool("list_processes").is_ok());
        assert_eq!(shared.tool_calls(), 2);
        // 第三次起被拒绝，且计数保持 2，不会出现 66/30 这种数字。
        for _ in 0..5 {
            assert!(shared.begin_tool("list_processes").is_err());
        }
        assert_eq!(shared.tool_calls(), 2);
        assert!(shared.budget_exhausted());
        // report_findings 永远放行且不消耗预算。
        assert!(shared.begin_tool("report_findings").is_ok());
        assert_eq!(shared.tool_calls(), 2);
    }
}
