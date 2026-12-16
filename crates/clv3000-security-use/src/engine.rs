//! 审计引擎：基于 adk-rust 的 LlmAgent + Runner，把只读工具、预设指令和上下文
//! 注入组装成一次有预算、可取消的分析任务。
//!
//! 对外只有两个入口：
//! - [`run_blocking`]：调用方在后台线程里调用，阻塞到审计结束并返回报告；
//! - [`probe_blocking`]：设置页「Test connection」用，验证推理点可达。

use crate::prompt;
use crate::shared::{AuditShared, ProgressFn, ScanFn};
use crate::tools;
use crate::types::{
    AiEngineConfig, AuditEnvironment, AuditProgress, AuditReport, AuditStatus, AuditUpdate, Category,
    Finding, SuggestedAction,
};
use adk_rust::model::openai_compatible::{OpenAICompatible, OpenAICompatibleConfig};
use adk_rust::prelude::{Agent, Content, LlmAgentBuilder, Part};
use adk_rust::runner::Runner;
use adk_rust::session::{CreateRequest, InMemorySessionService, SessionService};
use futures::StreamExt;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 取消哨兵：引擎在事件流/取消分支返回它，用来与"事件流自然结束"区分。
const CANCELLED_SENTINEL: &str = "__clv3000_audit_cancelled__";

/// 一次审计默认允许的工具调用次数（`report_findings` 不占预算）。
pub const DEFAULT_MAX_TOOL_CALLS: usize = 50;

/// 一次审计的资源边界。
pub struct AuditOptions {
    pub max_tool_calls: usize,
    pub timeout_secs: u64,
    pub max_findings: usize,
    /// 调用方注入的 ClamAV 单文件扫描回调；`None` 时 `scan_with_clamav` 返回不可用。
    pub scan_file: Option<ScanFn>,
    /// 用户点 Cancel 时置位；引擎在事件流与工具预算两处检查。
    pub cancelled: Arc<AtomicBool>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            max_tool_calls: DEFAULT_MAX_TOOL_CALLS,
            timeout_secs: 1_800,
            max_findings: 12,
            scan_file: None,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// 阻塞执行一次审计（内部建 tokio runtime）。
///
/// GUI 在自己的后台线程里调用它：进度通过 `progress` 回传，最终报告写回
/// `config.toml` 的 `last_ai_audit`。
pub fn run_blocking(
    config: AiEngineConfig,
    environment: AuditEnvironment,
    options: AuditOptions,
    progress: ProgressFn,
) -> AuditReport {
    let started_unix = unix_now();
    let started = Instant::now();
    let config = config.normalized();
    if !config.is_complete() {
        return failed_report(
            &config,
            started_unix,
            started.elapsed().as_secs_f64(),
            "AI endpoint is not configured (URL, API key and model are required)",
            0,
        );
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("clv3000-ai-audit")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            return failed_report(
                &config,
                started_unix,
                started.elapsed().as_secs_f64(),
                &format!("cannot start audit runtime: {e}"),
                0,
            );
        }
    };

    let report = runtime.block_on(async move {
        run_async(
            config,
            environment,
            options,
            progress,
            started_unix,
            started,
        )
        .await
    });
    // 卡在 spawn_blocking 的旧工具（如刚被取消的 ClamAV 扫描）可能还在收尾：
    // 最多等 1 秒，别让 GUI 一直停在"运行中"。
    runtime.shutdown_timeout(Duration::from_secs(1));
    report
}

async fn run_async(
    config: AiEngineConfig,
    environment: AuditEnvironment,
    options: AuditOptions,
    progress: ProgressFn,
    started_unix: i64,
    started: Instant,
) -> AuditReport {
    let model = config.model.clone();
    progress(AuditUpdate::Progress(AuditProgress {
        phase: "preparing".to_string(),
        message: "Preparing the audit…".to_string(),
        tool_calls: 0,
    }));

    let hard_timeout_secs = options.timeout_secs.clamp(30, 3_600);
    let hard_timeout = Duration::from_secs(hard_timeout_secs);
    let shared = Arc::new(AuditShared::new(
        options.max_tool_calls,
        options.max_findings,
        // 软截止：留出 25% 的时间让模型收尾并调用 report_findings。
        Some(Instant::now() + Duration::from_secs(hard_timeout_secs * 3 / 4)),
        progress.clone(),
        options.scan_file.clone(),
        options.cancelled.clone(),
    ));

    // 模型客户端：OpenAI 兼容端点（自定义 base_url），与 NVIDIA/本地网关通用。
    let client = match OpenAICompatible::new(
        OpenAICompatibleConfig::new(&config.api_key, &config.model)
            .with_base_url(&config.base_url)
            .with_provider_name("CLV3000 AI"),
    ) {
        Ok(client) => client,
        Err(e) => {
            return failed_report(
                &config,
                started_unix,
                started.elapsed().as_secs_f64(),
                &format!("cannot initialise the model client: {e}"),
                0,
            );
        }
    };

    // 基线快照（进程/网络/持久化/临时目录）在独立阻塞线程里采集，避免卡住
    // tokio worker；它只读且有限额，正常几百毫秒。采集失败/截断必须计入
    // 覆盖不完整（不能静默降级成"系统干净"）。
    let (baseline, baseline_truncated) = match tokio::task::spawn_blocking({
        let shared = shared.clone();
        move || tools::baseline_snapshot(&shared)
    })
    .await
    {
        Ok(snapshot) => snapshot,
        Err(_) => {
            shared.mark_truncated();
            (String::new(), true)
        }
    };
    if baseline_truncated {
        shared.mark_truncated();
    }
    // 环境上下文（OS/ClamAV 状态等）允许被当作证据引用，登记进观测语料。
    shared.record_reference(&prompt::environment_reference(&environment));
    let mut builder = LlmAgentBuilder::new("security_auditor")
        .description("CLV3000 AI security auditor: read-only intrusion analysis")
        .instruction(prompt::system_instruction(
            &environment,
            options.max_tool_calls,
            options.max_findings,
            hard_timeout_secs,
            &baseline,
        ))
        .model(Arc::new(client))
        // adk 的 max_iterations 按"模型调用次数"计数：每次调查工具占一轮，
        // report_findings 本身占一轮，之后还要一轮自由文本收尾；再留 2 轮给
        // 解析失败重试/收尾余量。预算 50 次调查 → 至少 54 轮，否则模型提交完
        // 完整报告仍会因为第 25 次模型调用超过上限而被判失败。
        .max_iterations(options.max_tool_calls.saturating_add(4) as u32)
        .tool_timeout(Duration::from_secs(120));
    for tool in tools::build_tools(shared.clone()) {
        builder = builder.tool(tool);
    }
    let agent = match builder.build() {
        Ok(agent) => agent,
        Err(e) => {
            return failed_report(
                &config,
                started_unix,
                started.elapsed().as_secs_f64(),
                &format!("cannot build the audit agent: {e}"),
                0,
            );
        }
    };

    let sessions = Arc::new(InMemorySessionService::new());
    let session_id = format!("audit-{}", started_unix);
    if let Err(e) = sessions
        .create(CreateRequest {
            app_name: "clv3000".to_string(),
            user_id: "clv3000".to_string(),
            session_id: Some(session_id.clone()),
            state: Default::default(),
        })
        .await
    {
        return failed_report(
            &config,
            started_unix,
            started.elapsed().as_secs_f64(),
            &format!("cannot create the audit session: {e}"),
            0,
        );
    }

    let runner = match Runner::builder()
        .app_name("clv3000")
        .agent(Arc::new(agent) as Arc<dyn Agent>)
        .session_service(sessions.clone() as Arc<dyn SessionService>)
        .build()
    {
        Ok(runner) => runner,
        Err(e) => {
            return failed_report(
                &config,
                started_unix,
                started.elapsed().as_secs_f64(),
                &format!("cannot start the runner: {e}"),
                0,
            );
        }
    };

    progress(AuditUpdate::Progress(AuditProgress {
        phase: "thinking".to_string(),
        message: "Analyzing the system…".to_string(),
        tool_calls: 0,
    }));
    // 时间线的第一行：模型拿到系统快照后开始推理。后面每次工具调用结束后
    // 会再开一条推理步骤，模型回复文本或下一个工具开始时收尾。
    shared.start_reasoning("Analyzing the system snapshot");

    let timeout = hard_timeout;
    let cancelled = options.cancelled.clone();
    let run_cancelled = cancelled.clone();
    let run = async {
        if run_cancelled.load(Ordering::SeqCst) {
            return Err(CANCELLED_SENTINEL.to_string());
        }
        let mut stream = runner
            .run_str(
                "clv3000",
                &session_id,
                Content::new("user").with_text(prompt::USER_PROMPT),
            )
            .await
            .map_err(|e| format!("cannot start the audit run: {e}"))?;
        let mut provider_error: Option<String> = None;
        let mut last_text = String::new();
        while let Some(event) = stream.next().await {
            if run_cancelled.load(Ordering::SeqCst) {
                return Err(CANCELLED_SENTINEL.to_string());
            }
            let event = event.map_err(|e| format!("audit stream failed: {e}"))?;
            if let Some(message) = event.llm_response.error_message.clone()
                && provider_error.is_none()
                && !message.trim().is_empty()
            {
                provider_error = Some(message);
            }
            if let Some(content) = &event.llm_response.content {
                let mut response_text = String::new();
                for part in &content.parts {
                    if let Part::Text { text } = part
                        && !text.trim().is_empty()
                    {
                        response_text.push_str(text);
                    }
                }
                if !response_text.trim().is_empty() {
                    last_text = response_text.clone();
                    // 模型给出了文字（分析思路或总结）：收掉挂着的推理步骤，
                    // 展开行里就能看到它这一轮说了什么。
                    shared.finish_reasoning(&response_text);
                }
            }
        }
        if let Some(error) = provider_error {
            return Err(error);
        }
        Ok::<String, String>(last_text)
    };

    let outcome = tokio::select! {
        biased;
        _ = wait_cancelled(cancelled) => RunOutcome::Cancelled,
        result = tokio::time::timeout(timeout, run) => match result {
            Ok(Ok(text)) => RunOutcome::Completed(text),
            Ok(Err(error)) => RunOutcome::Failed(error),
            Err(_) => RunOutcome::Timeout,
        },
    };
    // 收掉 runner 持有的 toolset/插件资源；失败也不影响已产生的报告。
    runner.close().await;
    // 取消/超时/异常结束时可能还挂着一条 running 的推理步骤：统一收尾，
    // 页面上不会留下永远转圈的步骤。
    shared.finish_reasoning("");

    let elapsed = started.elapsed().as_secs_f64();
    let tool_calls = shared.tool_calls();
    let mut findings = finalize_findings(shared.findings(), &environment, options.max_findings);
    let model_summary = shared.summary();
    let reported = shared.reported();
    let (tools_used, truncated_results) = shared.coverage();
    let coverage_gaps = shared.coverage_gaps();
    let trail = shared.trail();
    // 覆盖/收尾不完整的原因集合：即使模型已提交 findings，也要区分
    // "完整结论"与"部分覆盖/收尾异常"，避免把不完整审计说成"系统干净"。
    let mut partial_notes: Vec<String> = Vec::new();
    if truncated_results {
        partial_notes.push(
            "Some tool results or the baseline snapshot were truncated; coverage is incomplete."
                .to_string(),
        );
    }
    if !coverage_gaps.is_empty() {
        partial_notes.push(format!("Coverage gaps: {}", coverage_gaps.join("; ")));
    }
    let (status, summary, error) = if reported {
        // 模型已经调用过 report_findings：结论结构已落盘，但收尾异常仍记为
        // partial，不把部分完成误标为完整完成。
        if let Some(note) = partial_from_outcome(&outcome, timeout.as_secs()) {
            partial_notes.push(note);
        }
        // 已提交 findings：即便收尾文本阶段超时/迭代上限/连接断开，
        // 按 Completed 落库，同时用 partial 标记收尾不完整。
        (
            AuditStatus::Completed,
            fallback_summary(&model_summary),
            None,
        )
    } else {
        match outcome {
            RunOutcome::Completed(last_text) => {
                let summary = if last_text.trim().is_empty() {
                    "The model finished without returning a summary.".to_string()
                } else {
                    truncate(&last_text, 1_200)
                };
                // 流结束了但模型从没调用 report_findings：可能是推理端点提前
                // 断开，也可能是模型只回了半句开场白。不能谎报"没有风险"。
                (
                    AuditStatus::Failed,
                    fallback_summary(&summary),
                    Some(
                        "The model stopped before submitting a report. Run the audit again."
                            .to_string(),
                    ),
                )
            }
            RunOutcome::Cancelled => {
                findings.clear();
                (
                    AuditStatus::Cancelled,
                    "The audit was cancelled before it finished.".to_string(),
                    None,
                )
            }
            RunOutcome::Timeout => (
                AuditStatus::Failed,
                fallback_summary(&model_summary),
                Some(format!(
                    "The audit exceeded its {} second budget and was stopped.",
                    timeout.as_secs()
                )),
            ),
            RunOutcome::Failed(error) if error == CANCELLED_SENTINEL => {
                findings.clear();
                (
                    AuditStatus::Cancelled,
                    "The audit was cancelled before it finished.".to_string(),
                    None,
                )
            }
            RunOutcome::Failed(error) => (
                AuditStatus::Failed,
                fallback_summary(&model_summary),
                Some(truncate(&error, 600)),
            ),
        }
    };

    progress(AuditUpdate::Progress(AuditProgress {
        phase: "done".to_string(),
        message: match status {
            AuditStatus::Completed => "Audit complete".to_string(),
            AuditStatus::Failed => "Audit failed".to_string(),
            AuditStatus::Cancelled => "Audit cancelled".to_string(),
        },
        tool_calls,
    }));

    let partial = !partial_notes.is_empty();
    let partial_reason = partial.then(|| partial_notes.join(" "));

    AuditReport {
        status,
        summary,
        findings,
        model,
        tool_calls,
        elapsed_secs: elapsed,
        started_unix,
        finished_unix: unix_now(),
        error,
        tools_used,
        truncated_results,
        trail,
        partial,
        partial_reason,
        coverage_gaps,
    }
}

/// 把"已提交报告后的收尾结果"翻译成 partial 说明；正常完成返回 `None`。
fn partial_from_outcome(outcome: &RunOutcome, timeout_secs: u64) -> Option<String> {
    match outcome {
        RunOutcome::Completed(_) => None,
        RunOutcome::Timeout => Some(format!(
            "The audit hit its {timeout_secs}s time limit after the findings were submitted."
        )),
        RunOutcome::Cancelled => {
            Some("The audit was cancelled after the findings were submitted.".to_string())
        }
        RunOutcome::Failed(error) if error == CANCELLED_SENTINEL => {
            Some("The audit was cancelled after the findings were submitted.".to_string())
        }
        RunOutcome::Failed(error) => Some(format!(
            "The model stream ended with an error after the findings were submitted: {}",
            truncate(error, 300)
        )),
    }
}

enum RunOutcome {
    Completed(String),
    Failed(String),
    Timeout,
    Cancelled,
}

async fn wait_cancelled(flag: Arc<AtomicBool>) {
    while !flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// 结果落库前的最后一道约束：
/// - 已忽略/已隔离的路径不再报告；
/// - 非文件类 finding 一律清空 action（GUI 不提供破坏性按钮）；
/// - 系统目录的 delete 建议降级为 quarantine。
fn finalize_findings(
    findings: Vec<Finding>,
    environment: &AuditEnvironment,
    max_findings: usize,
) -> Vec<Finding> {
    let suppressed = |path: &str| {
        environment
            .ignored_paths
            .iter()
            .chain(environment.quarantined_paths.iter())
            .any(|candidate| crate::tools::util::same_path(candidate, path))
    };

    let mut out: Vec<Finding> = findings
        .into_iter()
        .filter(|finding| !finding.paths.iter().any(|path| suppressed(path)))
        .collect();

    for finding in &mut out {
        // 证据无法追溯到工具输出/基线：只展示，不提供任何处置动作。
        if !finding.grounded {
            finding.action = SuggestedAction::None;
        }
        if finding.category != Category::File {
            finding.action = SuggestedAction::None;
        }
        if finding.action.is_file_action() {
            let single = finding.paths.len() == 1;
            if !single {
                finding.action = SuggestedAction::None;
            } else if let Some(absolute) =
                crate::tools::util::explicit_absolute(&finding.paths[0])
            {
                finding.paths[0] = absolute.display().to_string();
                if crate::tools::util::protected_from_delete(&absolute) {
                    // 系统目录不做自动处置：既不允许删除，也不降级成隔离
                    // （隔离对系统文件同样是破坏性搬移）。
                    finding.action = SuggestedAction::None;
                } else if let Some(fingerprint) = crate::tools::file_fingerprint(&absolute) {
                    // 只有能生成"全量覆盖指纹"的文件才提供处置动作。
                    finding.fingerprint = Some(fingerprint);
                    finding.observed_unix = unix_now();
                } else {
                    // 无法完整哈希（过大/不可读）：撤销动作，交人工处理。
                    finding.action = SuggestedAction::None;
                }
            } else {
                // 相对路径按进程 CWD 解析可能命中意外文件，直接不提供动作。
                finding.action = SuggestedAction::None;
            }
        }
        finding.ensure_id();
    }
    // 路径规范化后再比对一次忽略/隔离表（`~/x` → `/home/u/x` 的情况）。
    out.retain(|finding| !finding.paths.iter().any(|path| suppressed(path)));
    out.truncate(max_findings);
    out
}

fn fallback_summary(summary: &str) -> String {
    if summary.trim().is_empty() {
        "The audit did not produce a final summary.".to_string()
    } else {
        summary.to_string()
    }
}

fn failed_report(
    config: &AiEngineConfig,
    started_unix: i64,
    elapsed_secs: f64,
    error: &str,
    tool_calls: usize,
) -> AuditReport {
    AuditReport {
        status: AuditStatus::Failed,
        summary: "The AI audit could not run.".to_string(),
        findings: Vec::new(),
        model: config.model.clone(),
        tool_calls,
        elapsed_secs,
        started_unix,
        finished_unix: unix_now(),
        error: Some(error.to_string()),
        tools_used: Vec::new(),
        truncated_results: false,
        trail: Vec::new(),
        partial: false,
        partial_reason: None,
        coverage_gaps: Vec::new(),
    }
}

/// 设置页「Test connection」：同步验证推理点，返回可展示的成功文案。
pub fn probe_blocking(config: AiEngineConfig, timeout_secs: u64) -> Result<String, String> {
    let config = config.normalized();
    if !config.is_complete() {
        return Err("URL, API key and model must all be set".to_string());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start probe runtime: {e}"))?;
    runtime.block_on(probe_async(config, timeout_secs))
}

async fn probe_async(config: AiEngineConfig, timeout_secs: u64) -> Result<String, String> {
    let url = format!("{}/chat/completions", config.base_url);
    // reqwest 默认代理策略：读取 HTTP(S)_PROXY / NO_PROXY 等环境变量（未启用
    // system-proxy 特性，不读系统级代理设置），不再强制直连。
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(5, 60)))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;
    let limit = timeout_secs.clamp(5, 60);
    let response = client
        .post(&url)
        .bearer_auth(&config.api_key)
        .json(&json!({
            "model": config.model,
            "messages": [{ "role": "user", "content": "Call the ping tool to confirm function calling works." }],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "ping",
                    "description": "Connectivity check used by the AI Audit connection test.",
                    "parameters": { "type": "object", "properties": {}, "additionalProperties": false }
                }
            }],
            "tool_choice": { "type": "function", "function": { "name": "ping" } },
            "max_tokens": 64,
        }))
        .send()
        .await
        .map_err(|e| {
            // 超时和"连不上"是两回事：超时说明网络/TLS/HTTP 已通，卡在模型
            // 迟迟不回复（模型不可用、排队或太慢）。分开提示，免得用户以为是
            // 网络问题一直排查代理。
            if e.is_timeout() {
                format!(
                    "timed out after {limit}s: {url} accepted the connection, but model \
                     `{}` did not reply. It may be unavailable, busy, or too slow for \
                     this API key — try another model.",
                    config.model
                )
            } else {
                format!("cannot reach {url}: {}", error_chain(&e))
            }
        })?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!(
            "endpoint returned HTTP {status}: {}",
            truncate(&body, 400)
        ));
    }
    let parsed: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| format!("endpoint returned invalid JSON: {e}: {}", truncate(&body, 200)))?;
    let tool_called = parsed
        .pointer("/choices/0/message/tool_calls")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|calls| !calls.is_empty());
    if !tool_called {
        return Err(format!(
            "model `{}` responded, but did not return a function call. AI Audit needs a \
             model/gateway that supports OpenAI-style tools/function calling.",
            config.model
        ));
    }
    Ok(format!(
        "Connected successfully. Model `{}` supports function calling.",
        config.model
    ))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 把错误连同 `source()` 链一起展开。reqwest 的 `Display` 只给顶层
/// "error sending request for url (...)"，真正原因（DNS 解析失败、代理拒绝、
/// TLS 握手失败、连接超时）都在下层——不展开的话用户在设置页只能看到一句
/// 无法定位的通用错误。
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut out = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !out.contains(&text) {
            out.push_str(" → ");
            out.push_str(&text);
        }
        source = cause.source();
    }
    out
}

fn truncate(text: &str, max: usize) -> String {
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
    use crate::types::{Severity, SuggestedAction};

    fn file_finding(path: &str, action: SuggestedAction) -> Finding {
        Finding {
            id: String::new(),
            severity: Severity::High,
            category: Category::File,
            title: "Suspicious file".to_string(),
            detail: "detail".to_string(),
            evidence: Vec::new(),
            paths: vec![path.to_string()],
            pids: Vec::new(),
            recommendation: "quarantine".to_string(),
            action,
            fingerprint: None,
            observed_unix: 0,
            grounded: true,
        }
    }

    #[test]
    fn finalize_drops_ignored_and_requires_grounding_and_full_fingerprint() {
        let dir = std::env::temp_dir();
        let actionable_path = dir.join(format!("clv3000_finalize_ok_{}.sh", std::process::id()));
        std::fs::write(&actionable_path, b"#!/bin/sh\necho ok\n").unwrap();
        let ungrounded_path = dir.join(format!("clv3000_finalize_bad_{}.sh", std::process::id()));
        std::fs::write(&ungrounded_path, b"#!/bin/sh\n").unwrap();
        let actionable = actionable_path.display().to_string();
        let ungrounded_file = ungrounded_path.display().to_string();

        let env = AuditEnvironment {
            ignored_paths: vec!["/tmp/ignored".to_string()],
            quarantined_paths: vec!["/tmp/gone".to_string()],
            ..Default::default()
        };
        #[cfg(windows)]
        let system_path = r"C:\Windows\System32\evil.exe";
        #[cfg(not(windows))]
        let system_path = "/usr/bin/x";
        let mut ungrounded = file_finding(&ungrounded_file, SuggestedAction::QuarantineFile);
        ungrounded.grounded = false;
        let findings = vec![
            file_finding("/tmp/ignored", SuggestedAction::QuarantineFile),
            file_finding("/tmp/gone", SuggestedAction::DeleteFile),
            file_finding(system_path, SuggestedAction::DeleteFile),
            file_finding(system_path, SuggestedAction::QuarantineFile),
            file_finding("relative/evil.sh", SuggestedAction::QuarantineFile),
            // 文件不存在 → 无法生成全量指纹 → 撤销处置动作。
            file_finding("/tmp/clv3000-missing-evil", SuggestedAction::QuarantineFile),
            ungrounded,
            file_finding(&actionable, SuggestedAction::QuarantineFile),
        ];
        let out = finalize_findings(findings, &env, 12);
        assert!(
            out.iter()
                .all(|f| !matches!(f.paths[0].as_str(), "/tmp/ignored" | "/tmp/gone")),
            "{out:?}"
        );
        let system: Vec<&Finding> = out.iter().filter(|f| f.paths[0] == system_path).collect();
        assert_eq!(system.len(), 2);
        assert!(system.iter().all(|f| f.action == SuggestedAction::None));
        let relative = out
            .iter()
            .find(|f| f.paths[0] == "relative/evil.sh")
            .unwrap();
        assert_eq!(relative.action, SuggestedAction::None);
        let missing = out
            .iter()
            .find(|f| f.paths[0] == "/tmp/clv3000-missing-evil")
            .unwrap();
        assert_eq!(missing.action, SuggestedAction::None);
        assert!(missing.fingerprint.is_none());
        let ungrounded = out
            .iter()
            .find(|f| f.paths[0] == ungrounded_file)
            .unwrap();
        assert_eq!(ungrounded.action, SuggestedAction::None);
        assert!(!ungrounded.grounded);
        let actionable = out.iter().find(|f| f.paths[0] == actionable).unwrap();
        assert_eq!(actionable.action, SuggestedAction::QuarantineFile);
        let fingerprint = actionable.fingerprint.as_ref().expect("fingerprint");
        assert!(fingerprint.full_coverage);
        assert!(fingerprint.blake3.is_some());

        let _ = std::fs::remove_file(&actionable_path);
        let _ = std::fs::remove_file(&ungrounded_path);
    }

    #[test]
    fn finalize_strips_actions_from_non_file_findings() {
        let env = AuditEnvironment::default();
        let mut finding = file_finding("/tmp/x", SuggestedAction::QuarantineFile);
        finding.category = Category::Process;
        let out = finalize_findings(vec![finding], &env, 12);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].action, SuggestedAction::None);
    }

    #[test]
    fn finalize_caps_findings() {
        let env = AuditEnvironment::default();
        let findings = (0..20)
            .map(|i| file_finding(&format!("/tmp/f{i}"), SuggestedAction::None))
            .collect();
        assert_eq!(finalize_findings(findings, &env, 5).len(), 5);
    }
}
