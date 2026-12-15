//! 工具运行期共享状态：预算、取消、findings 收集与进度上报。
//!
//! 工具是异步闭包，但内部做的是阻塞的进程/文件/网络命令读取，统一用
//! `spawn_blocking` 执行；共享状态用原子量 + Mutex，避免在工具里再起线程。

use crate::types::{AuditProgress, AuditStep, AuditUpdate, Finding};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
    /// 已分配的步骤序号（每个工具调用 / 推理步骤占一个）。
    steps: AtomicUsize,
    /// 正在进行中的推理步骤（含开始时刻）；`finish_reasoning` 时收尾并清空。
    open_reasoning: Mutex<Option<(AuditStep, Instant)>>,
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
        let count = self.tool_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if tool != "report_findings"
            && self
                .soft_deadline
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err("time budget nearly exhausted. Stop investigating and call \
                        report_findings now with the evidence you already have."
                .to_string());
        }
        if tool != "report_findings" && count > self.max_tool_calls {
            return Err(format!(
                "tool budget exhausted ({} calls). Stop investigating and call \
                 report_findings now with the findings you already have.",
                self.max_tool_calls
            ));
        }
        (self.progress)(AuditUpdate::Progress(AuditProgress {
            phase: "tool".to_string(),
            message: format!("Running {tool}…"),
            tool_calls: count,
        }));
        Ok(count)
    }

    /// 分配下一个步骤序号（从 1 开始）。工具调用与推理步骤共用一条序列。
    pub(crate) fn next_step_id(&self) -> usize {
        self.steps.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 把一条步骤事件推给调用方（开始用 running，结束用 done/error）。
    pub(crate) fn emit_step(&self, step: AuditStep) {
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
