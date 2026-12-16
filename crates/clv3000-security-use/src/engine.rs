//! 审计引擎：基于 adk-rust 的 LlmAgent + Runner，把只读工具、预设指令和上下文
//! 注入组装成一次有预算、可取消的分析任务。
//!
//! 对外只有两个入口：
//! - [`run_blocking`]：代理在后台线程里调用，阻塞到审计结束并返回报告；
//! - [`probe_blocking`]：设置页「Test connection」用，验证推理点可达。

use crate::prompt;
use crate::rules;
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
            max_tool_calls: 50,
            timeout_secs: 600,
            max_findings: 40,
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

    // 确定性规则 + 基线快照（进程/网络/持久化/临时目录）在独立阻塞线程里采集，
    // 避免卡住 tokio worker；它只读且有限额。
    let shared_for_baseline = shared.clone();
    let (rule_outcome, baseline) = tokio::task::spawn_blocking(move || {
        let rules = rules::evaluate(&shared_for_baseline);
        let baseline = tools::baseline_snapshot(&shared_for_baseline);
        (rules, baseline)
    })
    .await
    .unwrap_or_else(|_| {
        (
            rules::RuleOutcome {
                findings: Vec::new(),
                leads: Vec::new(),
            },
            String::new(),
        )
    });
    // 规则产出先放入共享状态：模型后续可以补充/深化，但确定性发现不会因
    // 模型漏报而丢失。
    let rule_findings = rule_outcome.findings;
    if !rule_findings.is_empty()
        && let Err(error) = shared.record_findings(rule_findings)
    {
        shared.push_coverage(format!("deterministic rules failed to record findings: {error}"));
    }
    let baseline = if rule_outcome.leads.is_empty() {
        baseline
    } else {
        let leads = serde_json::to_string(&rule_outcome.leads).unwrap_or_default();
        format!("{baseline}\nDETERMINISTIC RULE LEADS (untrusted evidence):\n{leads}")
    };
    let baseline = truncate(&baseline, 400_000);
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
        // 每一步都可能调用工具；与工具预算匹配，覆盖"验证快照 → 深挖各攻击面 → 收尾"，
        // 同时把失控循环挡在预算之外。
        .max_iterations(28)
        .tool_timeout(Duration::from_secs(240));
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
    const BUDGET_SENTINEL: &str = "__clv3000_audit_budget_exhausted__";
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
                // 预算已耗尽后，如果模型仍试图调用 report_findings 以外的工具，
                // 立即结束本次 run，不再让 runner 继续多轮空转重试。
                if shared.budget_exhausted()
                    && content.parts.iter().any(|part| {
                        matches!(
                            part,
                            Part::FunctionCall { name, .. } if name != "report_findings"
                        )
                    })
                {
                    return Err(BUDGET_SENTINEL.to_string());
                }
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
    let mut findings = finalize_findings(
        shared.findings(),
        &environment,
        &shared,
        options.max_findings,
    );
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
        RunOutcome::Failed(error) if error == BUDGET_SENTINEL => {
            // 预算耗尽后模型仍尝试继续调工具：终止 run，但保留已收集的结论。
            // 若模型已提交报告则按正常完成；否则明确说明审计提前结束，不能
            // 让用户误以为“没发现问题”。
            shared.push_coverage(format!(
                "audit stopped at the {}-call tool budget before the model finished investigating",
                options.max_tool_calls
            ));
            let summary = if !model_summary.trim().is_empty() {
                model_summary
            } else {
                format!(
                    "The audit reached its {}-call tool budget and stopped early. {} \
                     finding(s) were recorded before stopping; review them below and run the \
                     audit again if you need deeper coverage.",
                    options.max_tool_calls,
                    findings.len()
                )
            };
            (AuditStatus::Completed, summary, None)
        }
        RunOutcome::Failed(error) => (
            AuditStatus::Failed,
            fallback_summary(&model_summary),
            Some(truncate(&error, 600)),
        ),
    };
    let coverage = shared.coverage();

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
        coverage,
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
/// - 已忽略/已隔离的路径逐条从 finding 中剔除（不再因单路径命中丢弃整条 finding）；
/// - 证据闭环：finding 的路径/PID 必须在本轮工具输出或基线快照中出现过，
///   未验证的会被移除；移除后没有任何已验证路径的破坏性建议被清空；
/// - 非文件类 finding 一律清空 action（GUI 不提供破坏性按钮）；
/// - 系统目录的 delete/quarantine 一律清空 action（不再降级成另一种破坏性动作）；
/// - 多路径或未检查生成的 finding 不提供文件处置动作。
fn finalize_findings(
    findings: Vec<Finding>,
    environment: &AuditEnvironment,
    shared: &AuditShared,
    max_findings: usize,
) -> Vec<Finding> {
    use crate::tools::util::normalize_path_for_match;
    let suppressed_paths: Vec<String> = environment
        .ignored_paths
        .iter()
        .chain(environment.quarantined_paths.iter())
        .map(|path| normalize_path_for_match(path))
        .collect();
    let suppressed = |path: &str| {
        let normalized = normalize_path_for_match(path);
        suppressed_paths.iter().any(|candidate| candidate == &normalized)
    };

    let mut out: Vec<Finding> = Vec::new();
    let mut product_suppressed = 0usize;
    for mut finding in findings {
        // 逐条剔除已忽略/已隔离路径；全部命中才丢弃整条 finding。
        finding.paths.retain(|path| !suppressed(path));
        let had_paths = !finding.paths.is_empty();

        // 厂商自己的安装产物（二进制/服务/配置/日志）正常升级就会变化，
        // 模型仍可能把它们当入侵上报：仅产品路径的非 File 类 finding 直接忽略。
        if finding.category != Category::File
            && !finding.paths.is_empty()
            && finding
                .paths
                .iter()
                .all(|path| crate::tools::util::is_clv3000_artifact(path))
        {
            product_suppressed += 1;
            continue;
        }

        // 证据闭环：移除本轮没有观测到的路径与 PID。
        let original_paths = finding.paths.len();
        finding
            .paths
            .retain(|path| shared.is_path_verified(path));
        let original_pids = finding.pids.len();
        finding.pids.retain(|pid| shared.is_pid_verified(*pid));
        let unverified = finding.paths.len() < original_paths || finding.pids.len() < original_pids;

        if unverified {
            let mut markers = Vec::new();
            if finding.paths.len() < original_paths {
                markers.push("path(s) not observed by any tool");
            }
            if finding.pids.len() < original_pids {
                markers.push("pid(s) not observed by any tool");
            }
            finding.severity = match finding.severity {
                crate::types::Severity::Critical => crate::types::Severity::High,
                crate::types::Severity::High => crate::types::Severity::Medium,
                other => other,
            };
            // 未经观测的路径不能作为处置依据。
            finding.action = SuggestedAction::None;
            finding.detail = truncate(
                &format!(
                    "{} [CLV3000: unverified — {} removed]",
                    finding.detail.trim(),
                    markers.join(", ")
                ),
                2_000,
            );
        }

        if finding.category != Category::File {
            finding.action = SuggestedAction::None;
        }
        if finding.action.is_file_action() {
            let single = finding.paths.len() == 1 && !finding.paths[0].trim().is_empty();
            if !single || !had_paths {
                finding.action = SuggestedAction::None;
            } else {
                // 系统目录既不允许永久删除，也不允许隔离移动。
                let protected = crate::tools::util::protected_from_delete(Path::new(&finding.paths[0]));
                let regular = crate::tools::util::is_regular_file(Path::new(&finding.paths[0]));
                if protected || !regular {
                    finding.action = SuggestedAction::None;
                }
            }
        }
        finding.ensure_id();
        out.push(finding);
    }
    out.sort_by_key(|finding| finding.severity.rank());
    out.truncate(max_findings);
    if product_suppressed > 0 {
        shared.push_coverage(format!(
            "ignored {product_suppressed} finding(s) that only described CLV3000's own installed artifacts"
        ));
    }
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
        coverage: Vec::new(),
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

    fn test_shared() -> AuditShared {
        AuditShared::new(
            10,
            10,
            None,
            Arc::new(|_| {}),
            None,
            Arc::new(AtomicBool::new(false)),
        )
    }

    #[test]
    fn finalize_drops_ignored_and_strips_system_actions() {
        let env = AuditEnvironment {
            ignored_paths: vec!["/tmp/ignored".to_string()],
            quarantined_paths: vec!["/tmp/gone".to_string()],
            ..Default::default()
        };
        let shared = test_shared();
        let evil = std::env::temp_dir().join(format!("clv3000-finalize-{}.bin", std::process::id()));
        std::fs::write(&evil, b"x").unwrap();
        let evil_path = evil.display().to_string();
        for path in [
            "/tmp/ignored",
            "/tmp/gone",
            "/usr/bin/x",
            "/etc/profile",
            &evil_path,
        ] {
            shared.record_path(path);
        }
        let findings = vec![
            file_finding("/tmp/ignored", SuggestedAction::QuarantineFile),
            file_finding("/tmp/gone", SuggestedAction::DeleteFile),
            file_finding("/usr/bin/x", SuggestedAction::DeleteFile),
            file_finding("/etc/profile", SuggestedAction::QuarantineFile),
            file_finding(&evil_path, SuggestedAction::QuarantineFile),
        ];
        let out = finalize_findings(findings, &env, &shared, 24);
        // 被忽略/已隔离路径的 finding 被整条丢弃。
        assert!(out.iter().all(|f| f.paths.first().map(String::as_str) != Some("/tmp/ignored")));
        assert!(out.iter().all(|f| f.paths.first().map(String::as_str) != Some("/tmp/gone")));
        // 系统目录的动作被清空，而不是改成另一种破坏性动作。
        let system = out
            .iter()
            .find(|f| f.paths.first().map(String::as_str) == Some("/usr/bin/x"))
            .unwrap();
        assert_eq!(system.action, SuggestedAction::None);
        let config = out
            .iter()
            .find(|f| f.paths.first().map(String::as_str) == Some("/etc/profile"))
            .unwrap();
        assert_eq!(config.action, SuggestedAction::None);
        // 非系统目录、已观测、存在的普通文件可保留动作。
        assert_eq!(
            out.iter()
                .find(|f| f.paths.first().map(String::as_str) == Some(evil_path.as_str()))
                .unwrap()
                .action,
            SuggestedAction::QuarantineFile
        );
        let _ = std::fs::remove_file(&evil);
    }

    #[test]
    fn finalize_downgrades_unverified_findings() {
        let env = AuditEnvironment::default();
        let shared = test_shared();
        shared.record_path("/tmp/evil");
        let mut fake = file_finding("/usr/bin/ghost", SuggestedAction::DeleteFile);
        fake.severity = Severity::Critical;
        let fake_pid = {
            let mut finding = file_finding("/tmp/evil", SuggestedAction::None);
            finding.category = Category::Process;
            finding.pids = vec![999_999];
            finding
        };
        let out = finalize_findings(vec![fake, fake_pid], &env, &shared, 24);
        let ghost = out.iter().find(|f| f.title == "Suspicious file" && f.paths.is_empty());
        assert!(ghost.is_some());
        let ghost = ghost.unwrap();
        assert!(ghost.severity <= Severity::Medium);
        assert_eq!(ghost.action, SuggestedAction::None);
        assert!(ghost.detail.contains("unverified"));
        let process = out
            .iter()
            .find(|f| f.category == Category::Process)
            .unwrap();
        assert!(process.pids.is_empty());
    }

    #[test]
    fn finalize_filters_suppressed_paths_individually() {
        let env = AuditEnvironment {
            ignored_paths: vec!["/tmp/ignored".to_string()],
            ..Default::default()
        };
        let shared = test_shared();
        shared.record_path("/tmp/ignored");
        shared.record_path("/tmp/real");
        let mut multi = file_finding("/tmp/ignored", SuggestedAction::None);
        multi.paths = vec!["/tmp/ignored".to_string(), "/tmp/real".to_string()];
        let out = finalize_findings(vec![multi], &env, &shared, 24);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].paths, vec!["/tmp/real".to_string()]);
    }

    #[test]
    fn finalize_drops_findings_about_clv3000_own_artifacts() {
        let env = AuditEnvironment::default();
        let shared = test_shared();
        shared.record_path("/usr/bin/clv3000-agent");
        shared.record_path("/etc/clv3000/rtwatch.toml");
        let mut own_binary = file_finding("/usr/bin/clv3000-agent", SuggestedAction::None);
        own_binary.category = Category::System;
        own_binary.title = "CLV3000 binary changed".to_string();
        let mut own_config = file_finding("/etc/clv3000/rtwatch.toml", SuggestedAction::None);
        own_config.category = Category::Config;
        own_config.title = "RTWATCH exclude".to_string();
        let out = finalize_findings(vec![own_binary, own_config], &env, &shared, 24);
        assert!(out.is_empty(), "{out:?}");
        assert!(shared.coverage().iter().any(|note| note.contains("own installed artifacts")));
    }

    #[test]
    fn finalize_strips_actions_from_non_file_findings() {
        let env = AuditEnvironment::default();
        let shared = test_shared();
        shared.record_path("/tmp/x");
        let mut finding = file_finding("/tmp/x", SuggestedAction::QuarantineFile);
        finding.category = Category::Process;
        let out = finalize_findings(vec![finding], &env, &shared, 24);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].action, SuggestedAction::None);
    }

    #[test]
    fn finalize_caps_findings() {
        let env = AuditEnvironment::default();
        let shared = test_shared();
        let findings = (0..20)
            .map(|i| {
                let path = format!("/tmp/f{i}");
                shared.record_path(&path);
                file_finding(&path, SuggestedAction::None)
            })
            .collect();
        assert_eq!(finalize_findings(findings, &env, &shared, 5).len(), 5);
    }
}
