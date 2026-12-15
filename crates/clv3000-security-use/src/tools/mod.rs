//! 暴露给 AI Agent 的只读取证工具集。
//!
//! 工具全部是**只读**的：不执行 shell、不杀进程、不改配置。处置动作只作为
//! finding 的建议输出，由 GUI 里用户确认后执行。唯一的例外是 `scan_with_clamav`，
//! 它调用代理自己的扫描引擎对单个文件做一次真实扫描（仍然不改动文件）。
//!
//! 预算、取消与进度都在 [`AuditShared`] 里统一处理，单个工具实现只负责取数。

mod files;
mod network;
mod persist;
mod procfs;
pub(crate) mod util;

use crate::shared::AuditShared;
use crate::types::{AuditStepKind, AuditStepStatus, Category, Finding, Severity, SuggestedAction};
use adk_rust::prelude::async_trait;
use adk_rust::prelude::{Result as AdkResult, Tool, ToolContext};
use serde_json::{Value, json};
use std::sync::Arc;

use util::{arg_str, arg_u64, error, sanitize, truncate};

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
        let label = step_label(self.name, &args);
        let input = step_input(&args);
        // 预算在这里统一扣：模型即便循环调用同一个工具，最终也会收到"预算耗尽，
        // 立即 report_findings"的可读错误，而不是无限消耗推理端点。被预算挡下的
        // 调用也会出现在活动时间线里，用户能看到"为什么没继续查"。
        if let Err(message) = shared.begin_tool(self.name) {
            shared.push_finished_step(
                AuditStepKind::Tool,
                label,
                input,
                AuditStepStatus::Failed,
                Some(truncate(&message, 400)),
            );
            return Ok(error(message));
        }
        let seq = shared.begin_step(AuditStepKind::Tool, label, input);
        let handler = self.handler;
        let worker_shared = shared.clone();
        let result = match tokio::task::spawn_blocking(move || handler(&worker_shared, args)).await
        {
            Ok(value) => value,
            Err(e) => error(format!("tool panicked: {e}")),
        };
        let (status, output) = summarize_result(self.name, &result);
        shared.finish_step(seq, status, Some(output));
        Ok(result)
    }
}

/// 构建全部工具。顺序只影响模型看到的声明顺序。
pub(crate) fn build_tools(shared: Arc<AuditShared>) -> Vec<Arc<dyn Tool>> {
    const TOOLS: [(&str, bool, Handler); 11] = [
        ("system_overview", true, system_overview),
        ("list_processes", true, list_processes),
        ("inspect_process", true, inspect_process),
        ("list_network_connections", true, list_network_connections),
        ("list_persistence", true, list_persistence),
        ("list_recent_files", true, list_recent_files),
        ("inspect_file", true, inspect_file),
        ("read_text_file", true, read_text_file),
        ("list_special_files", true, list_special_files),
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
             uptime, CPU/memory, logged-in sessions and package manager. Call this first."
        }
        "list_processes" => {
            "List running processes (pid, ppid, uid, name, executable, command line). \
             Use name_contains to narrow results. Look for processes running from /tmp, \
             /dev/shm, deleted executables, hidden names, or odd parent/child chains."
        }
        "inspect_process" => {
            "Deep-dive one pid: executable (including '(deleted)'), command line, cwd, root, \
             uid/gid, thread count, open file/socket inodes and loaded libraries."
        }
        "list_network_connections" => {
            "List TCP/UDP sockets from /proc/net with local/remote address, state, uid and \
             owning pid when resolvable. Focus on unexpected LISTEN sockets, outbound \
             connections from suspicious processes, and odd ports."
        }
        "list_persistence" => {
            "Collect autostart/persistence surfaces: systemd units, XDG autostart entries, \
             cron jobs, shell startup files, ld.so.preload and at jobs, with the suspicious \
             lines only (downloaders, eval, base64, /dev/tcp, chmod +x, miners)."
        }
        "list_recent_files" => {
            "List files modified within the last N hours under one directory (depth-limited). \
             Use it on /tmp, /dev/shm, ~/.config/autostart, ~/.local/bin, /etc/cron.d, /var/tmp."
        }
        "inspect_file" => {
            "Inspect a file: type, size, permissions, owner, mtime, BLAKE3 hash and a printable \
             string preview. Use it to triage executables/scripts found by other tools."
        }
        "read_text_file" => {
            "Read up to max_bytes of a text file under /etc, /var/log, /tmp, /dev/shm, /proc, \
             /sys or the user's config dirs. Use it on a specific config/script, not for bulk reads."
        }
        "list_special_files" => {
            "Find setuid/setgid/world-writable files under one directory (default: /usr/bin). \
             Unexpected setuid binaries are a classic privilege-escalation persistence trick."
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
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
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
pub(crate) fn baseline_snapshot() -> String {
    let processes = procfs::suspicious_processes(12);

    let connections = network::list_connections(400);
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
    let persistence_entries: Vec<Value> = persistence
        .get("entries")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().take(15).cloned().collect())
        .unwrap_or_default();

    let mut recent_executables = Vec::new();
    for directory in ["/tmp", "/dev/shm", "/var/tmp"] {
        let value = files::list_recent_files(&json!({
            "directory": directory,
            "hours": 48,
            "limit": 40,
        }));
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
    let encoded = serde_json::to_string(&snapshot).unwrap_or_default();
    truncate(&encoded, 4_500)
}

// ─────────────────────── 活动时间线的语意化描述 ───────────────────────

/// 给用户看的一句话标签。用"检查/扫描/读取 + 对象"的动宾结构，而不是工具名。
fn step_label(tool: &str, args: &Value) -> String {
    let path = arg_str(args, "path").map(|path| truncate(path, 70));
    let directory = arg_str(args, "directory").map(|dir| truncate(dir, 70));
    match tool {
        "system_overview" => "Read the system overview".to_string(),
        "list_processes" => match arg_str(args, "name_contains") {
            Some(needle) => format!("Scan processes matching “{}”", truncate(needle, 40)),
            None => "Scan the running process list".to_string(),
        },
        "inspect_process" => match arg_u64(args, "pid") {
            Some(pid) => format!("Inspect process {pid}"),
            None => "Inspect a process".to_string(),
        },
        "list_network_connections" => "Review network connections".to_string(),
        "list_persistence" => "Review autostart and persistence entries".to_string(),
        "list_recent_files" => match directory {
            Some(directory) => format!("Look for recent changes in {directory}"),
            None => "Look for recently modified files".to_string(),
        },
        "inspect_file" => match path {
            Some(path) => format!("Inspect {path}"),
            None => "Inspect a file".to_string(),
        },
        "read_text_file" => match path {
            Some(path) => format!("Read {path}"),
            None => "Read a configuration file".to_string(),
        },
        "list_special_files" => match directory {
            Some(directory) => format!("Check special-permission files in {directory}"),
            None => "Check setuid and world-writable files".to_string(),
        },
        "scan_with_clamav" => match path {
            Some(path) => format!("Scan {path} with ClamAV"),
            None => "Scan a file with ClamAV".to_string(),
        },
        "report_findings" => "Submit the audit findings".to_string(),
        _ => "Run a read-only check".to_string(),
    }
}

/// 折叠面板里的入参：无参数的调用（如系统概况）不显示空的 `{}`。
fn step_input(args: &Value) -> Option<String> {
    let empty = args.is_null() || args.as_object().is_some_and(|map| map.is_empty());
    if empty {
        return None;
    }
    let pretty = serde_json::to_string_pretty(args).unwrap_or_else(|_| args.to_string());
    Some(truncate(&pretty, 1_400))
}

/// 把工具 JSON 结果压成一句可读的完成摘要；`error` 字段视为失败。
fn summarize_result(tool: &str, value: &Value) -> (AuditStepStatus, String) {
    if let Some(message) = value.get("error").and_then(Value::as_str) {
        return (
            AuditStepStatus::Failed,
            format!("Failed: {}", truncate(message, 220)),
        );
    }
    let number = |key: &str| value.get(key).and_then(Value::as_u64).unwrap_or(0);
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or("unknown");
    let summary = match tool {
        "system_overview" => format!("{} · kernel {}", text("os"), text("kernel")),
        "list_processes" => format!(
            "Listed {} of {} processes",
            number("returned"),
            number("total")
        ),
        "inspect_process" => format!(
            "{} (pid {}), {} open file descriptors",
            text("name"),
            number("pid"),
            number("open_fds")
        ),
        "list_network_connections" => format!(
            "Reviewed {} of {} sockets",
            number("returned"),
            number("total")
        ),
        "list_persistence" => format!("Collected {} persistence entries", number("returned")),
        "list_recent_files" => format!(
            "Found {} recent files in {}",
            number("returned"),
            text("directory")
        ),
        "inspect_file" => format!(
            "{} · {} bytes · mode {}",
            text("type"),
            number("size"),
            text("mode")
        ),
        "read_text_file" => format!("Read {} bytes", number("bytes_read")),
        "list_special_files" => format!("Found {} special-permission files", number("returned")),
        "scan_with_clamav" => text("verdict").to_string(),
        "report_findings" => format!("Recorded {} finding(s)", number("recorded")),
        _ => truncate(&value.to_string(), 220),
    };
    (AuditStepStatus::Succeeded, summary)
}

fn system_overview(shared: &AuditShared, _args: Value) -> Value {
    procfs::system_overview(shared)
}

fn list_processes(_shared: &AuditShared, args: Value) -> Value {
    procfs::list_processes(&args)
}

fn inspect_process(_shared: &AuditShared, args: Value) -> Value {
    let Some(pid) = util::arg_u64(&args, "pid") else {
        return error("pid is required");
    };
    procfs::inspect_process(pid as u32)
}

fn list_network_connections(_shared: &AuditShared, args: Value) -> Value {
    let limit = util::arg_u64(&args, "limit").unwrap_or(150).min(400) as usize;
    network::list_connections(limit)
}

fn list_persistence(_shared: &AuditShared, _args: Value) -> Value {
    persist::list_persistence()
}

fn list_recent_files(_shared: &AuditShared, args: Value) -> Value {
    files::list_recent_files(&args)
}

fn inspect_file(_shared: &AuditShared, args: Value) -> Value {
    files::inspect_file(&args)
}

fn read_text_file(_shared: &AuditShared, args: Value) -> Value {
    files::read_text_file(&args)
}

fn list_special_files(_shared: &AuditShared, args: Value) -> Value {
    files::list_special_files(&args)
}

fn scan_with_clamav(shared: &AuditShared, args: Value) -> Value {
    let Some(path) = arg_str(&args, "path") else {
        return error("path is required");
    };
    let Ok(path) = util::absolute(path) else {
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
            shared.emit("reporting", format!("Recording {count} finding(s)…"));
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
        .filter(|s| !s.trim().is_empty())
        .ok_or("title is required")?;
    let detail = value
        .get("detail")
        .and_then(Value::as_str)
        .map(sanitize)
        .unwrap_or_default();
    let evidence = string_list(value.get("evidence"), 8, 400);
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
