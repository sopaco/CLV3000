//! 暴露给 AI Agent 的只读取证工具集。
//!
//! 工具全部是**只读**的：不执行 shell、不杀进程、不改配置。处置动作只作为
//! finding 的建议输出，由 GUI 里用户确认后执行。唯一的例外是 `scan_with_clamav`，
//! 它调用调用方注入的扫描引擎对单个文件做一次真实扫描（仍然不改动文件）。
//!
//! 预算、取消与进度都在 [`AuditShared`] 里统一处理，单个工具实现只负责取数。

mod exposure;
mod files;
mod network;
mod persist;
mod processes;
pub(crate) mod redact;
pub(crate) mod util;

pub(crate) use files::{file_fingerprint, verify_file_fingerprint};

use crate::shared::AuditShared;
use crate::types::{AuditStep, AuditUpdate, Category, Finding, Severity, SuggestedAction};
use adk_rust::prelude::async_trait;
use adk_rust::prelude::{Result as AdkResult, Tool, ToolContext};
use serde_json::{Value, json};
use std::sync::Arc;

use util::{arg_str, error, sanitize, truncate};

type Handler = fn(&AuditShared, Value) -> Value;

/// 一个只读安全取证工具。
pub(crate) struct SecurityTool {
    name: &'static str,
    description: &'static str,
    schema: Value,
    read_only: bool,
    shared: Arc<AuditShared>,
    handler: Handler,
}

#[async_trait]
impl Tool for SecurityTool {
    fn name(&self) -> &str {
        self.name
    }

    fn description(&self) -> &str {
        self.description
    }

    fn parameters_schema(&self) -> Option<Value> {
        Some(self.schema.clone())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    async fn execute(&self, _ctx: Arc<dyn ToolContext>, args: Value) -> AdkResult<Value> {
        let shared = self.shared.clone();
        let kind = if self.name == "report_findings" {
            "report"
        } else {
            "tool"
        };
        // 语义化标签 + 参数快照：开始/结束两条步骤事件共用。
        let label = describe_tool(self.name, &args);
        let input = render_json(&args);
        let step_id = shared.next_step_id();
        // 预算在这里统一扣：模型即便循环调用同一个工具，最终也会收到"预算耗尽，
        // 立即 report_findings"的可读错误，而不是无限消耗推理端点。
        if let Err(message) = shared.begin_tool(self.name) {
            shared.emit_step(AuditStep {
                id: step_id,
                kind: kind.to_string(),
                tool: self.name.to_string(),
                label,
                status: "error".to_string(),
                input,
                output: truncate(&sanitize(&message), 600),
                duration_ms: 0,
            });
            return Ok(error(message));
        }
        // 工具开始前收掉进行中的推理步骤：时间线读起来是"模型思考 → 调用工具
        // → 模型思考 → …"，而不是两条并排挂在 running。
        shared.finish_reasoning("");
        shared.emit_step(AuditStep {
            id: step_id,
            kind: kind.to_string(),
            tool: self.name.to_string(),
            label: label.clone(),
            status: "running".to_string(),
            input: input.clone(),
            output: String::new(),
            duration_ms: 0,
        });
        let started = std::time::Instant::now();
        let handler = self.handler;
        let shared_for_handler = shared.clone();
        let joined = tokio::task::spawn_blocking(move || handler(&shared_for_handler, args)).await;
        let mut output = joined.unwrap_or_else(|e| error(format!("tool panicked: {e}")));
        // 唯一出口脱敏：所有工具结果（不论直接回给模型还是写进 UI 步骤）都先过
        // 敏感数据替换，避免任何工具漏掉某类密钥。
        redact::redact_value(&mut output);
        shared.record_output(self.name, &output);
        let failed = output.get("error").is_some();
        shared.emit_step(AuditStep {
            id: step_id,
            kind: kind.to_string(),
            tool: self.name.to_string(),
            label,
            status: if failed { "error" } else { "done" }.to_string(),
            input,
            output: render_json(&output),
            duration_ms: started.elapsed().as_millis() as u64,
        });
        // 工具结果回给模型后，下一段是模型推理（report_findings 之后是写总结）。
        if self.name == "report_findings" {
            shared.start_reasoning("Writing the final summary");
        } else {
            shared.start_reasoning("Thinking about what the evidence means");
        }
        Ok(output)
    }
}

/// 构建全部工具。顺序只影响模型看到的声明顺序。
pub(crate) fn build_tools(shared: Arc<AuditShared>) -> Vec<Arc<dyn Tool>> {
    const TOOLS: [(&str, bool, Handler); 13] = [
        ("system_overview", true, system_overview),
        ("list_processes", true, list_processes),
        ("inspect_process", true, inspect_process),
        ("list_network_connections", true, list_network_connections),
        ("list_persistence", true, list_persistence),
        ("list_recent_files", true, list_recent_files),
        ("inspect_file", true, inspect_file),
        ("read_text_file", true, read_text_file),
        ("list_special_files", true, list_special_files),
        ("list_credential_stores", true, list_credential_stores),
        ("list_exfil_surfaces", true, list_exfil_surfaces),
        ("scan_with_clamav", true, scan_with_clamav),
        ("report_findings", false, report_findings),
    ];
    TOOLS
        .into_iter()
        .map(|(name, read_only, handler)| {
            Arc::new(SecurityTool {
                name,
                description: description(name),
                schema: schema(name),
                read_only,
                shared: shared.clone(),
                handler,
            }) as Arc<dyn Tool>
        })
        .collect()
}

fn description(name: &str) -> &'static str {
    match name {
        "system_overview" => {
            "Return a compact snapshot of the machine: OS/kernel, hostname, current user, \
             uptime, CPU/memory and package manager. Call this first."
        }
        "list_processes" => {
            "List running processes (pid, ppid, uid, name, executable, command line). \
             Use name_contains to narrow results. Look for processes running from temp \
             folders, missing executables, hidden names, or odd parent/child chains."
        }
        "inspect_process" => {
            "Deep-dive one pid: executable, command line, cwd/root, uid/gid, memory, \
             open-fd count, code signature status and the parent process chain."
        }
        "list_network_connections" => {
            "List TCP/UDP sockets with local/remote address, state and owning pid when \
             resolvable. Focus on unexpected LISTEN sockets, outbound connections from \
             suspicious processes, and odd ports."
        }
        "list_persistence" => {
            "Collect autostart/persistence surfaces: on macOS LaunchAgents/LaunchDaemons \
             plists, shell startup files and SSH authorized_keys; on Windows the registry \
             Run/RunOnce keys, Startup folders, scheduled tasks, services, Winlogon, WMI \
             subscriptions and PowerShell profiles. Returns all meaningful lines \
             (suspicious-pattern hits are flagged and sorted first, not used as a filter)."
        }
        "list_credential_stores" => {
            "Enumerate credential and key stores with metadata (path, kind, size, mode, \
             mtime, recently modified, weak permissions): SSH keys, cloud credentials, \
             keychains, browser login stores, shell history. Use it to spot credential \
             access/stealing or persistence added to auth material."
        }
        "list_exfil_surfaces" => {
            "Find data-exfiltration staging signals: recently created archives/compressed \
             containers under temp/Downloads/Desktop/Documents and shell-history lines \
             containing upload or archiving commands (scp, curl -F/-T, aws s3, tar/zip, \
             base64|curl, etc.)."
        }
        "list_recent_files" => {
            "List files modified within the last N hours under one directory (depth-limited). \
             Use it on temp folders, startup folders, user config folders (including dotdirs \
             such as ~/.zeroclaw) and the user's config/bin folders."
        }
        "inspect_file" => {
            "Inspect a file: type, size, permissions, owner, mtime, BLAKE3 hash and a printable \
             string preview. Use it to triage executables/scripts found by other tools."
        }
        "read_text_file" => {
            "Read up to max_bytes of a text file under system config, logs, startup folders, \
             temp folders, user config folders (including dotdirs such as ~/.zeroclaw) or \
             paths already surfaced by this audit. Use it on a specific config/script, not \
             for bulk reads."
        }
        "list_special_files" => {
            "Find privileged or hidden persistence candidates: on macOS setuid/setgid or \
             world-writable files under system binary folders; on Windows hidden/system \
             files under startup and temp folders."
        }
        "scan_with_clamav" => {
            "Ask CLV3000's own ClamAV engine to scan one file and return the verdict. Use it \
             only for a concrete file you already consider suspicious; it is slow because the \
             engine may load the signature database."
        }
        "report_findings" => {
            "Submit the final audit result: one summary string plus zero or more findings. \
             Call this exactly once at the end. Every finding must be grounded in evidence \
             you collected with the read-only tools above."
        }
        _ => "Internal tool.",
    }
}

fn schema(name: &str) -> Value {
    match name {
        "system_overview" => {
            json!({ "type": "object", "properties": {}, "additionalProperties": false })
        }
        "list_processes" => json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer", "minimum": 1, "maximum": 300 },
                "name_contains": { "type": "string" }
            },
            "additionalProperties": false
        }),
        "inspect_process" => json!({
            "type": "object",
            "properties": { "pid": { "type": "integer", "minimum": 1 } },
            "required": ["pid"],
            "additionalProperties": false
        }),
        "list_network_connections" => json!({
            "type": "object",
            "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 400 } },
            "additionalProperties": false
        }),
        "list_persistence" => {
            json!({ "type": "object", "properties": {}, "additionalProperties": false })
        }
        "list_recent_files" => json!({
            "type": "object",
            "properties": {
                "directory": { "type": "string" },
                "hours": { "type": "integer", "minimum": 1, "maximum": 720 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            },
            "required": ["directory"],
            "additionalProperties": false
        }),
        "inspect_file" => json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "hash": { "type": "boolean" }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        "read_text_file" => json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "max_bytes": { "type": "integer", "minimum": 256, "maximum": 65536 }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        "list_special_files" => json!({
            "type": "object",
            "properties": { "directory": { "type": "string" } },
            "additionalProperties": false
        }),
        "list_credential_stores" => json!({
            "type": "object",
            "properties": { "include_missing": { "type": "boolean" } },
            "additionalProperties": false
        }),
        "list_exfil_surfaces" => json!({
            "type": "object",
            "properties": {
                "hours": { "type": "integer", "minimum": 1, "maximum": 720 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 300 }
            },
            "additionalProperties": false
        }),
        "scan_with_clamav" => json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"],
            "additionalProperties": false
        }),
        "report_findings" => json!({
            "type": "object",
            "properties": {
                "summary": { "type": "string" },
                "findings": {
                    "type": "array",
                    "maxItems": 20,
                    "items": {
                        "type": "object",
                        "properties": {
                            "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                            "category": { "type": "string", "enum": ["process", "network", "persistence", "config", "file", "system"] },
                            "title": { "type": "string" },
                            "detail": { "type": "string" },
                            "evidence": { "type": "array", "items": { "type": "string" }, "maxItems": 8 },
                            "paths": { "type": "array", "items": { "type": "string" }, "maxItems": 6 },
                            "pids": { "type": "array", "items": { "type": "integer" }, "maxItems": 8 },
                            "recommendation": { "type": "string" },
                            "action": { "type": "string", "enum": ["none", "quarantine_file", "delete_file", "ignore_path"] }
                        },
                        "required": ["severity", "category", "title", "detail"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["summary", "findings"],
            "additionalProperties": false
        }),
        _ => json!({ "type": "object", "properties": {}, "additionalProperties": false }),
    }
}

// ───────────────────────────── 工具实现 ─────────────────────────────

/// 上下文注入用的基线快照：在模型第一次推理前，先替它做完"机械扫描"。
///
/// 推理端点慢的时候，一轮 `list_processes → list_network_connections →
/// list_persistence` 就要好几十秒；把最有价值的线索直接放进系统提示词，
/// 模型可以立刻聚焦可疑项，用工具去验证而不是重新发现。
///
/// 快照只放"已经值得解释"的条目（临时目录里的可执行进程、非回环监听、
/// 可疑持久化行、临时目录里新出现的可执行文件），总量截断到 ~4.5KB。
///
/// 返回 `(文本, 是否截断)`：截断必须由引擎计入 `truncated_results`，否则
/// 模型/用户会把"没看全"当成"没风险"。同时把快照值登记到 `shared` 的
/// 观测集合里，基线中出现过的路径/pids 才允许作为 finding 的落地依据。
pub(crate) fn baseline_snapshot(shared: &AuditShared) -> (String, bool) {
    let processes = processes::suspicious_processes(12);

    let connections = network::list_connections(400);
    let mut truncated = value_truncated(&connections);
    for gap in crate::shared::coverage_gaps_in(&connections) {
        shared.add_coverage_gap(&gap);
    }
    let interesting_connections: Vec<Value> = connections
        .get("connections")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| {
                    let listening = row
                        .get("listening")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let wildcard = row
                        .get("wildcard_bind")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let established =
                        row.get("state").and_then(Value::as_str) == Some("ESTABLISHED");
                    let loopback = row
                        .get("loopback")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    (listening && wildcard) || (established && !loopback)
                })
                .take(15)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let persistence = persist::list_persistence();
    truncated |= value_truncated(&persistence);
    let persistence_entries: Vec<Value> = persistence
        .get("entries")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().take(15).cloned().collect())
        .unwrap_or_default();

    let mut recent_executables = Vec::new();
    for directory in util::temp_dirs() {
        if recent_executables.len() >= 12 {
            break;
        }
        let value = files::list_recent_files(shared, &json!({
            "directory": directory.display().to_string(),
            "hours": 48,
            "limit": 40,
        }));
        truncated |= value_truncated(&value);
        if let Some(rows) = value.get("files").and_then(Value::as_array) {
            for row in rows {
                if row
                    .get("executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && recent_executables.len() < 12
                {
                    recent_executables.push(row.clone());
                }
            }
        }
    }

    let snapshot = json!({
        "suspicious_processes": processes,
        "interesting_network": interesting_connections,
        "persistence": persistence_entries,
        "recent_executables_in_temp": recent_executables,
    });
    // 登记到观测集合/证据语料：用脱敏后的副本，保证语料与模型实际看到的内容一致。
    let mut observed = snapshot.clone();
    redact::redact_value(&mut observed);
    shared.observe_value(&observed);
    let encoded = serde_json::to_string(&snapshot).unwrap_or_default();
    let redacted = redact::redact_text(&encoded);
    truncated |= redacted.chars().count() > 4_500;
    (truncate(&redacted, 4_500), truncated)
}

fn value_truncated(value: &Value) -> bool {
    ["truncated", "walk_truncated"].iter().any(|key| {
        value
            .get(*key)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    })
}

/// 给步骤列表用的语义化标签：用户不展开也能看出"现在在干什么"。
/// 直接引用参数里的关键值（pid / 路径 / 搜索词），比只说"运行了 list_processes"好懂。
fn describe_tool(name: &str, args: &Value) -> String {
    let label = match name {
        "system_overview" => "Reviewing the system overview".to_string(),
        "list_processes" => match util::arg_str(args, "name_contains") {
            Some(query) => format!("Listing processes matching \"{query}\""),
            None => "Listing running processes".to_string(),
        },
        "inspect_process" => match util::arg_u64(args, "pid") {
            Some(pid) => format!("Inspecting process {pid}"),
            None => "Inspecting a process".to_string(),
        },
        "list_network_connections" => "Checking network connections".to_string(),
        "list_persistence" => "Reviewing startup items and persistence".to_string(),
        "list_recent_files" => match util::arg_str(args, "directory") {
            Some(directory) => format!("Looking for recently changed files in {directory}"),
            None => "Looking for recently changed files".to_string(),
        },
        "inspect_file" => match util::arg_str(args, "path") {
            Some(path) => format!("Inspecting file {path}"),
            None => "Inspecting a file".to_string(),
        },
        "read_text_file" => match util::arg_str(args, "path") {
            Some(path) => format!("Reading {path}"),
            None => "Reading a text file".to_string(),
        },
        "list_special_files" => "Scanning for hidden or privileged files".to_string(),
        "list_credential_stores" => "Reviewing credential stores".to_string(),
        "list_exfil_surfaces" => "Checking exfiltration surfaces".to_string(),
        "scan_with_clamav" => match util::arg_str(args, "path") {
            Some(path) => format!("Scanning {path} with ClamAV"),
            None => "Scanning a file with ClamAV".to_string(),
        },
        "report_findings" => "Compiling findings into the report".to_string(),
        _ => format!("Running {name}"),
    };
    truncate(&sanitize(&label), 110)
}

/// 把工具参数/结果渲染成给用户展开看的文本：pretty JSON，脱敏并截断。
/// 截断在引擎侧做，避免一条步骤事件把超大输出（整个进程表）塞进 UI 通道。
fn render_json(value: &Value) -> String {
    const STEP_TEXT_LIMIT: usize = 1_600;
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    truncate(&sanitize(&redact::redact_text(&raw)), STEP_TEXT_LIMIT)
}

fn system_overview(shared: &AuditShared, _args: Value) -> Value {
    processes::system_overview(shared)
}

fn list_processes(_shared: &AuditShared, args: Value) -> Value {
    processes::list_processes(&args)
}

fn inspect_process(_shared: &AuditShared, args: Value) -> Value {
    let Some(pid) = util::arg_u64(&args, "pid") else {
        return error("pid is required");
    };
    processes::inspect_process(pid as u32)
}

fn list_network_connections(_shared: &AuditShared, args: Value) -> Value {
    let limit = util::arg_u64(&args, "limit").unwrap_or(150).min(400) as usize;
    network::list_connections(limit)
}

fn list_persistence(_shared: &AuditShared, _args: Value) -> Value {
    persist::list_persistence()
}

fn list_recent_files(shared: &AuditShared, args: Value) -> Value {
    files::list_recent_files(shared, &args)
}

fn inspect_file(shared: &AuditShared, args: Value) -> Value {
    files::inspect_file(shared, &args)
}

fn read_text_file(shared: &AuditShared, args: Value) -> Value {
    files::read_text_file(shared, &args)
}

fn list_special_files(shared: &AuditShared, args: Value) -> Value {
    files::list_special_files(shared, &args)
}

fn list_credential_stores(shared: &AuditShared, args: Value) -> Value {
    exposure::list_credential_stores(shared, &args)
}

fn list_exfil_surfaces(shared: &AuditShared, args: Value) -> Value {
    exposure::list_exfil_surfaces(shared, &args)
}

fn scan_with_clamav(shared: &AuditShared, args: Value) -> Value {
    let Some(path) = arg_str(&args, "path") else {
        return error("path is required");
    };
    let Ok(path) = util::absolute_path(path) else {
        return error("invalid path");
    };
    let Some(scan) = shared.scan_file.clone() else {
        return error("ClamAV integration is unavailable in this build");
    };
    match scan(&path) {
        Ok(verdict) => {
            json!({ "path": path.display().to_string(), "verdict": truncate(&verdict, util::MAX_TEXT) })
        }
        Err(e) => error(e),
    }
}

/// `report_findings`：把模型输出转成结构化 finding。
///
/// 这里做**容错解析**而不是直接 `serde_json::from_value`：不同推理端点对
/// enum 大小写、别名（`quarantine` vs `quarantine_file`）的写法不一致，直接
/// 反序列化失败会让整次审计只剩一句 "bad arguments"。
fn report_findings(shared: &AuditShared, args: Value) -> Value {
    let Some(summary) = arg_str(&args, "summary").map(str::to_string) else {
        return error("summary is required");
    };
    let Some(items) = args.get("findings").and_then(Value::as_array) else {
        return error("findings must be an array");
    };

    let mut parsed = Vec::with_capacity(items.len());
    let mut problems = Vec::new();
    for (index, item) in items.iter().enumerate() {
        match parse_finding(item) {
            Ok(finding) => parsed.push(finding),
            Err(e) => problems.push(format!("findings[{index}]: {e}")),
        }
    }
    if !problems.is_empty() {
        return json!({
            "error": "some findings could not be parsed; fix them and call report_findings again",
            "problems": problems,
        });
    }

    shared.set_summary(summary);
    match shared.record_findings(parsed) {
        Ok(count) => {
            shared.mark_reported();
            (shared.progress)(AuditUpdate::Progress(crate::types::AuditProgress {
                phase: "reporting".to_string(),
                message: format!("Recording {count} finding(s)…"),
                tool_calls: shared.tool_calls(),
            }));
            json!({ "recorded": count, "status": "ok — stop investigating now and reply with a one-line summary" })
        }
        Err(e) => error(e),
    }
}

fn parse_finding(value: &Value) -> Result<Finding, String> {
    let severity = parse_severity(value.get("severity").and_then(Value::as_str).unwrap_or(""))?;
    let category = parse_category(value.get("category").and_then(Value::as_str).unwrap_or(""))?;
    let title = value
        .get("title")
        .and_then(Value::as_str)
        .map(sanitize)
        .map(|s| redact::redact_text(&s))
        .filter(|s| !s.trim().is_empty())
        .ok_or("title is required")?;
    let detail = value
        .get("detail")
        .and_then(Value::as_str)
        .map(sanitize)
        .map(|s| redact::redact_text(&s))
        .unwrap_or_default();
    let evidence = string_list(value.get("evidence"), 8, 400)
        .into_iter()
        .map(|item| redact::redact_text(&item))
        .collect();
    let paths = string_list(value.get("paths"), 6, 512);
    let pids = value
        .get("pids")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_u64())
                .take(8)
                .map(|v| v as u32)
                .collect()
        })
        .unwrap_or_default();
    let recommendation = value
        .get("recommendation")
        .and_then(Value::as_str)
        .map(sanitize)
        .map(|s| redact::redact_text(&s))
        .unwrap_or_default();
    let action = parse_action(
        value
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("none"),
    );

    Ok(Finding {
        id: String::new(),
        severity,
        category,
        title: truncate(&title, 160),
        detail: truncate(&detail, 2_000),
        evidence,
        paths,
        pids,
        recommendation: truncate(&recommendation, 600),
        action,
        fingerprint: None,
        observed_unix: 0,
        grounded: false,
    })
}

fn string_list(value: Option<&Value>, max_items: usize, max_chars: usize) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .take(max_items)
                .map(|s| truncate(&sanitize(s), max_chars))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_severity(raw: &str) -> Result<Severity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" | "moderate" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" | "informational" => Ok(Severity::Info),
        _ => Err(format!("unknown severity '{raw}'")),
    }
}

fn parse_category(raw: &str) -> Result<Category, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "process" => Ok(Category::Process),
        "network" => Ok(Category::Network),
        "persistence" | "autorun" => Ok(Category::Persistence),
        "config" | "configuration" => Ok(Category::Config),
        "file" => Ok(Category::File),
        "system" => Ok(Category::System),
        _ => Err(format!("unknown category '{raw}'")),
    }
}

fn parse_action(raw: &str) -> SuggestedAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "quarantine" | "quarantine_file" => SuggestedAction::QuarantineFile,
        "delete" | "delete_file" | "remove" => SuggestedAction::DeleteFile,
        "ignore" | "ignore_path" | "ignore_file" => SuggestedAction::IgnorePath,
        _ => SuggestedAction::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{AuditShared, ProgressFn};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn shared() -> Arc<AuditShared> {
        let progress: ProgressFn = Arc::new(|_| {});
        Arc::new(AuditShared::new(
            20,
            12,
            None,
            progress,
            None,
            Arc::new(AtomicBool::new(false)),
        ))
    }

    #[test]
    fn parse_enums_accept_aliases_and_reject_unknown() {
        assert_eq!(parse_severity("Critical").unwrap(), Severity::Critical);
        assert_eq!(parse_severity("moderate").unwrap(), Severity::Medium);
        assert_eq!(parse_severity("informational").unwrap(), Severity::Info);
        assert!(parse_severity("urgent").is_err());

        assert_eq!(parse_category("autorun").unwrap(), Category::Persistence);
        assert_eq!(parse_category("configuration").unwrap(), Category::Config);
        assert!(parse_category("kernel").is_err());

        assert_eq!(parse_action("quarantine"), SuggestedAction::QuarantineFile);
        assert_eq!(parse_action("DELETE"), SuggestedAction::DeleteFile);
        assert_eq!(parse_action("ignore_path"), SuggestedAction::IgnorePath);
        assert_eq!(parse_action("whatever"), SuggestedAction::None);
    }

    #[test]
    fn parse_finding_redacts_secrets_and_defaults_optional_fields() {
        let raw = json!({
            "severity": "high",
            "category": "file",
            "title": "Script uses token=abc123456789",
            "detail": "contains AWS key AKIAIOSFODNN7EXAMPLE",
            "evidence": ["Authorization: Bearer abcdefghijklmnopqrstuvwx"],
            "paths": ["/tmp/x"],
            "recommendation": "password=hunter2 should be rotated"
        });
        let finding = parse_finding(&raw).unwrap();
        assert!(!finding.title.contains("abc123456789"));
        assert!(!finding.detail.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!finding.evidence[0].contains("abcdefghijklmnopqrstuvwx"));
        assert!(!finding.recommendation.contains("hunter2"));
        assert!(finding.fingerprint.is_none());
        assert_eq!(finding.observed_unix, 0);
        assert_eq!(finding.pids.len(), 0);
    }

    #[test]
    fn report_findings_records_valid_payload_and_reports_bad_items() {
        let shared = shared();
        let bad = json!({
            "summary": "done",
            "findings": [
                { "severity": "high", "category": "file", "title": "ok", "detail": "d" },
                { "severity": "banana", "category": "file", "title": "bad", "detail": "d" }
            ]
        });
        let out = report_findings(&shared, bad);
        assert!(out.get("error").is_some());
        assert!(out.get("problems").is_some());
        assert!(!shared.reported());

        let good = json!({
            "summary": "one suspicious script",
            "findings": [{
                "severity": "HIGH",
                "category": "File",
                "title": "Dropper in temp",
                "detail": "recent executable",
                "paths": ["/tmp/dropper.sh"],
                "action": "quarantine"
            }]
        });
        let out = report_findings(&shared, good);
        assert_eq!(out["recorded"], 1);
        assert!(shared.reported());
        assert_eq!(shared.summary(), "one suspicious script");
        let findings = shared.findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].action, SuggestedAction::QuarantineFile);
    }

    #[test]
    fn describe_tool_labels_include_key_arguments() {
        assert_eq!(
            describe_tool("inspect_file", &json!({"path": "/tmp/a.sh"})),
            "Inspecting file /tmp/a.sh"
        );
        assert_eq!(
            describe_tool("inspect_process", &json!({"pid": 4242})),
            "Inspecting process 4242"
        );
        assert_eq!(
            describe_tool("list_processes", &json!({"name_contains": "curl"})),
            "Listing processes matching \"curl\""
        );
    }

    #[test]
    fn render_json_redacts_and_truncates() {
        let value = json!({
            "cmdline": "app --password supersecret",
            "long": "x".repeat(4000)
        });
        let rendered = render_json(&value);
        assert!(!rendered.contains("supersecret"));
        assert!(rendered.chars().count() <= 1_601);
    }
}
