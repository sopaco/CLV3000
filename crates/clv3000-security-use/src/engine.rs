//! 审计引擎：基于 adk-rust 的 LlmAgent + Runner，把只读工具、预设指令和上下文
//! 注入组装成一次有预算、可取消的分析任务。
//!
//! 对外只有两个入口：
//! - [`run_blocking`]：代理在后台线程里调用，阻塞到审计结束并返回报告；
//! - [`probe_blocking`]：设置页「Test connection」用，验证推理点可达。

use crate::prompt;
use crate::shared::{AuditShared, ProgressFn, ScanFn};
use crate::tools;
use crate::types::{
    AiEngineConfig, AuditEnvironment, AuditProgress, AuditReport, AuditStatus, Category, Finding,
    SuggestedAction,
};
use adk_rust::model::openai_compatible::{OpenAICompatible, OpenAICompatibleConfig};
use adk_rust::prelude::{Agent, Content, LlmAgentBuilder, Part};
use adk_rust::runner::Runner;
use adk_rust::session::{CreateRequest, InMemorySessionService, SessionService};
use futures::StreamExt;
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 一次审计的资源边界。
pub struct AuditOptions {
    pub max_tool_calls: usize,
    pub timeout_secs: u64,
    pub max_findings: usize,
    /// 代理注入的 ClamAV 单文件扫描回调；`None` 时 `scan_with_clamav` 返回不可用。
    pub scan_file: Option<ScanFn>,
    /// 用户点 Cancel 时置位；引擎在事件流与工具预算两处检查。
    pub cancelled: Arc<AtomicBool>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            max_tool_calls: 12,
            timeout_secs: 420,
            max_findings: 12,
            scan_file: None,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// 阻塞执行一次审计（内部建 tokio runtime）。
///
/// 这是代理唯一需要的入口：`clv3000-agent` 在自己的主循环外起一个后台线程调用
/// 它，进度通过 `progress` 回传，最终报告写回 `config.toml`。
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

    runtime.block_on(async move {
        run_async(
            config,
            environment,
            options,
            progress,
            started_unix,
            started,
        )
        .await
    })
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
    progress(AuditProgress {
        phase: "preparing".to_string(),
        message: "Preparing the audit…".to_string(),
        tool_calls: 0,
        steps: Vec::new(),
    });

    let shared = Arc::new(AuditShared::new(
        options.max_tool_calls,
        options.max_findings,
        // 软截止：留出 25% 的时间让模型收尾并调用 report_findings。
        Some(Instant::now() + Duration::from_secs(options.timeout_secs * 3 / 4)),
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
    // tokio worker；它只读且有限额，正常几百毫秒。
    let baseline = tokio::task::spawn_blocking(tools::baseline_snapshot)
        .await
        .unwrap_or_default();
    let mut builder = LlmAgentBuilder::new("security_auditor")
        .description("CLV3000 AI security auditor: read-only intrusion analysis")
        .instruction(prompt::system_instruction(
            &environment,
            options.max_tool_calls,
            options.max_findings,
            options.timeout_secs,
            &baseline,
        ))
        .model(Arc::new(client))
        // 每一步都可能调用工具；10 轮覆盖"验证快照 → 深挖进程/文件 → 收尾"，
        // 同时把失控循环挡在预算之外。
        .max_iterations(10)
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

    shared.emit("thinking", "Analyzing the system…");

    let timeout = Duration::from_secs(options.timeout_secs.clamp(30, 1_800));
    // 取消要区分「事件流自然结束」与「用户取消」：只 break 循环会让 select 的
    // run 分支以 Ok 结束，被误判成 Completed（观察到的真实 bug）。
    const CANCELLED_SENTINEL: &str = "__clv3000_audit_cancelled__";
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
            // adk 默认 SSE 模式会把流式分片也作为事件吐出（partial=true），
            // 每片只有几个字。只认每轮收尾那条完整事件，否则时间线会被
            // "I / will / check / the …" 这样的碎片刷屏。
            if event.llm_response.partial {
                continue;
            }
            if let Some(content) = &event.llm_response.content {
                let mut turn_text = String::new();
                for part in &content.parts {
                    if let Part::Text { text } = part
                        && !text.trim().is_empty()
                    {
                        if !turn_text.is_empty() {
                            turn_text.push('\n');
                        }
                        turn_text.push_str(text);
                    }
                }
                if !turn_text.trim().is_empty() {
                    last_text = turn_text.clone();
                    // 模型这一轮的可见文本压成一条"推理"步骤：用户能看到它
                    // 正在往哪个方向查，而不是只有一个笼统的进度条。
                    shared.note_reasoning(&turn_text);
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

    let elapsed = started.elapsed().as_secs_f64();
    let tool_calls = shared.tool_calls();
    let mut findings = finalize_findings(shared.findings(), &environment, options.max_findings);
    let model_summary = shared.summary();
    let (status, summary, error) = match outcome {
        RunOutcome::Completed(last_text) => {
            let summary = if model_summary.trim().is_empty() {
                if last_text.trim().is_empty() {
                    "The model finished without returning a summary.".to_string()
                } else {
                    truncate(&last_text, 1_200)
                }
            } else {
                model_summary
            };
            if shared.reported() {
                (AuditStatus::Completed, summary, None)
            } else {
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
    };

    shared.emit(
        "done",
        match status {
            AuditStatus::Completed => "Audit complete",
            AuditStatus::Failed => "Audit failed",
            AuditStatus::Cancelled => "Audit cancelled",
        },
    );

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
            .any(|candidate| candidate == path)
    };

    let mut out: Vec<Finding> = findings
        .into_iter()
        .filter(|finding| !finding.paths.iter().any(|path| suppressed(path)))
        .collect();

    for finding in &mut out {
        if finding.category != Category::File {
            finding.action = SuggestedAction::None;
        }
        if finding.action.is_file_action() {
            let single = finding.paths.len() == 1 && !finding.paths[0].trim().is_empty();
            if !single {
                finding.action = SuggestedAction::None;
            } else if finding.action == SuggestedAction::DeleteFile
                && crate::tools::util::protected_from_delete(Path::new(&finding.paths[0]))
            {
                finding.action = SuggestedAction::QuarantineFile;
            }
        }
        finding.ensure_id();
    }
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
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(5, 60)))
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;
    let response = client
        .post(&url)
        .bearer_auth(&config.api_key)
        .json(&json!({
            "model": config.model,
            "messages": [{ "role": "user", "content": "Reply with OK." }],
            "max_tokens": 16,
        }))
        .send()
        .await
        .map_err(|e| format!("cannot reach {url}: {e}"))?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!(
            "endpoint returned HTTP {status}: {}",
            truncate(&body, 400)
        ));
    }
    Ok(format!(
        "Connected successfully. Model `{}` responded.",
        config.model
    ))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
        }
    }

    #[test]
    fn finalize_drops_ignored_and_downgrades_system_delete() {
        let env = AuditEnvironment {
            ignored_paths: vec!["/tmp/ignored".to_string()],
            quarantined_paths: vec!["/tmp/gone".to_string()],
            ..Default::default()
        };
        let findings = vec![
            file_finding("/tmp/ignored", SuggestedAction::QuarantineFile),
            file_finding("/tmp/gone", SuggestedAction::DeleteFile),
            file_finding("/usr/bin/x", SuggestedAction::DeleteFile),
            file_finding("/tmp/evil", SuggestedAction::QuarantineFile),
        ];
        let out = finalize_findings(findings, &env, 12);
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(out.iter().all(|f| f.paths[0] != "/tmp/ignored"));
        let system = out.iter().find(|f| f.paths[0] == "/usr/bin/x").unwrap();
        assert_eq!(system.action, SuggestedAction::QuarantineFile);
        let evil = out.iter().find(|f| f.paths[0] == "/tmp/evil").unwrap();
        assert_eq!(evil.action, SuggestedAction::QuarantineFile);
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
