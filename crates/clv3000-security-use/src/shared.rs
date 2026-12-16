//! 工具运行期共享状态：预算、取消、findings 收集与进度上报。
//!
//! 工具是异步闭包，但内部做的是阻塞的进程/文件/网络命令读取，统一用
//! `spawn_blocking` 执行；共享状态用原子量 + Mutex，避免在工具里再起线程。

use crate::types::{AuditProgress, AuditStep, AuditUpdate, Finding};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// 证据语料上限（仅用于落地校验的匹配，不展示也不外发）。
const MAX_CORPUS_BYTES: usize = 4 * 1024 * 1024;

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
    /// 工具输出/基线显式报告的覆盖缺口（如网络表无法把套接字归属到进程）。
    coverage_gaps: Mutex<Vec<String>>,
    /// 工具输出/基线中出现过的路径（规范化键），用于 finding 落地校验。
    observed_paths: Mutex<HashSet<String>>,
    /// 工具输出/基线中出现过的进程号。
    observed_pids: Mutex<HashSet<u32>>,
    /// 工具输出/基线/环境上下文的规范化文本语料（小写、逐行压缩空白）。
    corpus: Mutex<String>,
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
            coverage_gaps: Mutex::new(Vec::new()),
            observed_paths: Mutex::new(HashSet::new()),
            observed_pids: Mutex::new(HashSet::new()),
            corpus: Mutex::new(String::new()),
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
        self.observe_value(output);
        if has_truncation(output) {
            self.mark_truncated();
        }
        for gap in coverage_gaps_in(output) {
            self.add_coverage_gap(&gap);
        }
    }

    /// 标记本次审计的覆盖不完整（工具结果截断、基线截断/失败）。
    pub(crate) fn mark_truncated(&self) {
        self.truncated_results.store(true, Ordering::SeqCst);
    }

    /// 登记一条覆盖缺口：本轮某个采集面没能完整取证（例如套接字无法归属到进程）。
    /// 缺口随报告持久化，并使整体覆盖记为 partial。
    pub(crate) fn add_coverage_gap(&self, gap: &str) {
        let trimmed = gap.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut gaps) = self.coverage_gaps.lock() {
            if gaps.len() < 32 && !gaps.iter().any(|item| item == trimmed) {
                gaps.push(trimmed.to_string());
            }
        }
    }

    pub(crate) fn coverage_gaps(&self) -> Vec<String> {
        self.coverage_gaps
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// 把工具结果/基线中的字符串值、进程号与路径登记为"本轮确实观测到"，
    /// 供 `ground_finding` 校验 finding 是否可追溯。
    pub(crate) fn observe_value(&self, value: &Value) {
        let mut paths = Vec::new();
        let mut pids = Vec::new();
        let mut texts = Vec::new();
        collect_observations(value, None, &mut paths, &mut pids, &mut texts);
        if !paths.is_empty() {
            if let Ok(mut set) = self.observed_paths.lock() {
                for path in paths {
                    for key in path_keys(&path) {
                        set.insert(key);
                    }
                }
            }
        }
        if !pids.is_empty() {
            if let Ok(mut set) = self.observed_pids.lock() {
                set.extend(pids);
            }
        }
        for text in texts {
            self.append_corpus(&text);
        }
    }

    /// 把系统上下文（OS/主机名/ClamAV 状态等）登记进证据语料；这些内容虽然
    /// 以提示词形式注入，仍是模型可以合法引用的观测值。
    pub(crate) fn record_reference(&self, text: &str) {
        self.append_corpus(text);
    }

    fn append_corpus(&self, text: &str) {
        let normalized = normalize_block(text);
        if normalized.is_empty() {
            return;
        }
        if let Ok(mut corpus) = self.corpus.lock() {
            if corpus.len() >= MAX_CORPUS_BYTES {
                return;
            }
            corpus.push_str(&normalized);
            corpus.push('\n');
            if corpus.len() > MAX_CORPUS_BYTES {
                let mut end = MAX_CORPUS_BYTES;
                while !corpus.is_char_boundary(end) {
                    end -= 1;
                }
                corpus.truncate(end);
            }
        }
    }

    fn evidence_matches(&self, evidence: &str, observed_paths: &HashSet<String>) -> bool {
        let trimmed = evidence.trim();
        if trimmed.chars().count() < 4 {
            return false;
        }
        // 证据直接引用一个已观测路径（如 `/tmp/x`）也算落地。
        if path_keys(trimmed)
            .iter()
            .any(|key| observed_paths.contains(key))
        {
            return true;
        }
        let normalized = normalize_block(trimmed);
        if normalized.is_empty() {
            return false;
        }
        let Ok(corpus) = self.corpus.lock() else {
            return false;
        };
        if corpus.contains(&normalized) {
            return true;
        }
        // 模型可能把一条证据写成多行；任意一行（够长）命中也算。
        normalized
            .lines()
            .any(|line| line.chars().count() >= 6 && corpus.contains(line))
    }

    /// 落地校验：路径/PID 必须在工具输出或基线里出现过；没有标识的 finding
    /// 必须有至少一条证据能在观测语料里找到。任一伪造标识即判为未落地。
    fn ground_finding(&self, finding: &mut Finding) {
        let (Ok(observed_paths), Ok(observed_pids)) =
            (self.observed_paths.lock(), self.observed_pids.lock())
        else {
            finding.grounded = false;
            return;
        };
        let mut all_observed = true;
        for path in &finding.paths {
            let hit = path_keys(path)
                .iter()
                .any(|key| observed_paths.contains(key));
            if !hit {
                all_observed = false;
            }
        }
        for pid in &finding.pids {
            if !observed_pids.contains(pid) {
                all_observed = false;
            }
        }
        let has_identifiers = !finding.paths.is_empty() || !finding.pids.is_empty();
        let evidence_hit = finding
            .evidence
            .iter()
            .any(|item| self.evidence_matches(item, &observed_paths));
        finding.grounded = all_observed && (has_identifiers || evidence_hit);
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
    ///
    /// `skipped` 是撤销信号：用于"没有叙述文本的推理步骤"——从日志删除并通知
    /// UI 移除，避免时间线里堆满没有内容的"Result: No output recorded"。
    pub(crate) fn emit_step(&self, step: AuditStep) {
        if step.status == "skipped" {
            if let Ok(mut log) = self.log.lock() {
                log.retain(|item| item.id != step.id);
            }
            (self.progress)(AuditUpdate::Step(step));
            return;
        }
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
    ///
    /// 模型只发工具调用、没有文本时（常见于工具循环的中间轮），这里撤销该
    /// 推理步骤而不是留下一条"无输出"的空卡片。
    pub(crate) fn finish_reasoning(&self, output: &str) {
        let taken = self.open_reasoning.lock().unwrap().take();
        if let Some((mut step, started)) = taken {
            if output.trim().is_empty() {
                step.status = "skipped".to_string();
                step.duration_ms = started.elapsed().as_millis() as u64;
                self.emit_step(step);
                return;
            }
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
            self.ground_finding(&mut finding);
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

/// 去掉包裹的引号/标点后再判断是否像绝对路径；命中则登记。
fn push_path_like(paths: &mut Vec<String>, raw: &str) {
    let trimmed = raw
        .trim()
        .trim_matches(['"', '\'', '`', ',', ';', '(', ')', '[', ']', '{', '}', '<', '>']);
    if is_path_like(trimmed) {
        paths.push(trimmed.to_string());
    }
}

fn is_path_like(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    if trimmed.starts_with('/') || trimmed.starts_with("~/") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

/// 从 JSON 值里递归收集字符串值（语料）、路径（绝对路径样式）与进程号。
/// 只有真正出现在工具输出/基线里的值才会被登记，模型无法凭 finding 反推。
fn collect_observations(
    value: &Value,
    key: Option<&str>,
    paths: &mut Vec<String>,
    pids: &mut Vec<u32>,
    texts: &mut Vec<String>,
) {
    match value {
        Value::String(text) => {
            texts.push(text.clone());
            push_path_like(paths, text);
            // 命令行/文本里的路径同样算"观测到"：按空白与 `=` 拆词后提取。
            for token in text.split_whitespace() {
                push_path_like(paths, token);
                if let Some((_, value)) = token.split_once('=') {
                    push_path_like(paths, value);
                }
            }
            if let Some(name) = key {
                if matches!(name, "pid" | "ppid" | "pids") {
                    if let Ok(pid) = text.trim().parse::<u32>() {
                        pids.push(pid);
                    }
                }
            }
        }
        Value::Number(number) => {
            if let Some(name) = key {
                if matches!(name, "pid" | "ppid" | "pids") {
                    if let Some(pid) = number.as_u64().and_then(|v| u32::try_from(v).ok()) {
                        pids.push(pid);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_observations(item, key, paths, pids, texts);
            }
        }
        Value::Object(map) => {
            for (name, item) in map {
                collect_observations(item, Some(name.as_str()), paths, pids, texts);
            }
        }
        _ => {}
    }
}

/// 路径的规范化比较键；支持把 `/path:123` 这样的行号写法同时映射到其文件路径。
fn path_keys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return keys;
    }
    let Some(absolute) = crate::tools::util::explicit_absolute(trimmed) else {
        return keys;
    };
    let key = crate::tools::util::normalize_for_compare(
        absolute
            .to_string_lossy()
            .trim_end_matches(['/', '\\']),
    );
    if key.is_empty() {
        return keys;
    }
    keys.push(key.clone());
    if let Some((base, suffix)) = key.rsplit_once(':') {
        if !base.is_empty()
            && !suffix.is_empty()
            && suffix.chars().all(|ch| ch.is_ascii_digit())
        {
            keys.push(base.to_string());
        }
    }
    keys
}

fn collapse_ws_lower(line: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for ch in line.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        }
    }
    out
}

fn normalize_block(text: &str) -> String {
    text.lines()
        .map(collapse_ws_lower)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// 步骤文本的脱敏 + 截断：步骤事件会带进 UI 通道，单条控制在 ~1.6KB 以内。
fn clipped(value: &str, max: usize) -> String {
    crate::tools::util::truncate(&crate::tools::util::sanitize(value), max)
}

/// 从任意工具结果 JSON 里收集 `coverage_gaps` 字符串数组（含嵌套对象）。
pub(crate) fn coverage_gaps_in(value: &serde_json::Value) -> Vec<String> {
    fn collect(value: &serde_json::Value, gaps: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(items) = map.get("coverage_gaps").and_then(serde_json::Value::as_array) {
                    for item in items {
                        if let Some(text) = item.as_str() {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                gaps.push(trimmed.to_string());
                            }
                        }
                    }
                }
                for item in map.values() {
                    collect(item, gaps);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect(item, gaps);
                }
            }
            _ => {}
        }
    }
    let mut gaps = Vec::new();
    collect(value, &mut gaps);
    gaps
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
            grounded: false,
        }
    }

    #[test]
    fn empty_reasoning_steps_are_dropped_from_the_trail() {
        let shared = shared(20, 12);
        shared.start_reasoning("Thinking about what the evidence means");
        assert_eq!(shared.trail().len(), 1);
        shared.finish_reasoning("");
        assert!(
            shared.trail().is_empty(),
            "模型只调工具、没有文本时不应留下空推理步骤"
        );

        shared.start_reasoning("Thinking about what the evidence means");
        shared.finish_reasoning("I will inspect the process list first.");
        let trail = shared.trail();
        assert_eq!(trail.len(), 1);
        assert_eq!(trail[0].status, "done");
        assert!(trail[0].output.contains("process list"));
    }

    #[test]
    fn grounding_traces_paths_pids_and_verbatim_evidence() {
        let shared = shared(20, 12);
        shared.record_output(
            "list_processes",
            &serde_json::json!({
                "processes": [{ "pid": 4242, "exe": "/tmp/dropper.sh", "cmdline": "bash /tmp/dropper.sh" }],
                "truncated": false
            }),
        );

        // 路径与 pid 都在本轮工具输出里出现 → 落地。
        let mut observed = finding("observed", Severity::High, "/tmp/dropper.sh");
        observed.pids = vec![4242];
        shared.record_findings(vec![observed]).unwrap();

        // 只出现在命令行字符串里的路径也算观测到（拆分空白/引号后提取）。
        shared.record_output(
            "list_processes",
            &serde_json::json!({
                "processes": [{ "pid": 77, "cmdline": "sh -c /tmp/from_cmdline.sh --flag" }],
                "truncated": false
            }),
        );
        let inline = finding("inline", Severity::Medium, "/tmp/from_cmdline.sh");
        shared.record_findings(vec![inline]).unwrap();

        // 路径从未出现（即使 pid 看起来合理）→ 不落地。
        let mut fabricated = finding("fabricated", Severity::High, "/home/u/.ssh/authorized_keys");
        fabricated.pids = vec![4242];
        shared.record_findings(vec![fabricated]).unwrap();

        // 无路径/pids 的 finding 需要证据在语料里可找到（逐字引用）。
        let mut evidence_only = finding("evidence", Severity::Medium, "");
        evidence_only.paths.clear();
        evidence_only.evidence = vec!["bash /tmp/dropper.sh".to_string()];
        shared.record_findings(vec![evidence_only]).unwrap();

        let mut story = finding("story", Severity::Medium, "");
        story.paths.clear();
        story.evidence = vec!["remote attacker logged in yesterday".to_string()];
        shared.record_findings(vec![story]).unwrap();

        // 环境参考文本同样可作为证据来源。
        shared.record_reference("ClamAV database is 30 days old");
        let mut env_based = finding("env", Severity::Low, "");
        env_based.paths.clear();
        env_based.evidence = vec!["ClamAV database is 30 days old".to_string()];
        shared.record_findings(vec![env_based]).unwrap();

        let stored = shared.findings();
        let by_title = |title: &str| stored.iter().find(|f| f.title == title).unwrap();
        assert!(by_title("observed").grounded);
        assert!(by_title("inline").grounded);
        assert!(!by_title("fabricated").grounded);
        assert!(by_title("evidence").grounded);
        assert!(!by_title("story").grounded);
        assert!(by_title("env").grounded);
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
