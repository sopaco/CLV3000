//! 暴露给 AI Agent 的只读取证工具集。
//!
//! 工具全部是**只读**的：不执行 shell、不杀进程、不改配置。处置动作只作为
//! finding 的建议输出，由 GUI 里用户确认后执行。唯一的例外是 `scan_with_clamav`，
//! 它调用代理自己的扫描引擎对单个文件做一次真实扫描（仍然不改动文件）。
//!
//! 预算、取消与进度都在 [`AuditShared`] 里统一处理，单个工具实现只负责取数。

pub(crate) mod credentials;
pub(crate) mod exfil;
pub(crate) mod files;
pub(crate) mod logs;
pub(crate) mod network;
pub(crate) mod persist;
pub(crate) mod procfs;
pub(crate) mod system;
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
        // 立即 report_findings"的可读错误，而不是无限消耗推理端点。预算一旦
        // 耗尽就只保留第一条失败步骤，后续被拒绝的调用不再刷屏时间线。
        if self.name != "report_findings" && shared.budget_exhausted() {
            return Ok(error(
                "tool budget exhausted; no further tools will run. Call report_findings now.",
            ));
        }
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
        ingest_result(&shared, self.name, &result);
        shared.finish_step(seq, status, Some(output));
        Ok(result)
    }
}

/// 把工具结果里真实出现过的路径/PID 与覆盖范围限制登记到共享状态，
/// 供 `finalize_findings` 做证据闭环校验与报告展示。
fn ingest_result(shared: &AuditShared, tool: &str, result: &Value) {
    if let Some(notes) = result.get("coverage").and_then(Value::as_array) {
        for note in notes.iter().filter_map(Value::as_str) {
            shared.push_coverage(format!("{tool}: {note}"));
        }
    }
    let record_process_owners = |holders: &Value| {
        if let Some(list) = holders.as_array() {
            for holder in list {
                if let Some(pid) = holder.get("pid").and_then(Value::as_u64) {
                    shared.record_pid(pid as u32);
                }
            }
        }
    };
    match tool {
        "list_processes" => {
            if let Some(rows) = result.get("processes").and_then(Value::as_array) {
                for row in rows {
                    if let Some(pid) = row.get("pid").and_then(Value::as_u64) {
                        shared.record_pid(pid as u32);
                    }
                    if let Some(exe) = row.get("exe").and_then(Value::as_str) {
                        shared.record_path(exe);
                    }
                }
            }
        }
        "inspect_process" => {
            if let Some(pid) = result.get("pid").and_then(Value::as_u64) {
                shared.record_pid(pid as u32);
            }
            for key in ["exe", "cwd", "root"] {
                if let Some(path) = result.get(key).and_then(Value::as_str) {
                    shared.record_path(path);
                }
            }
            if let Some(rows) = result.get("parent_chain").and_then(Value::as_array) {
                for row in rows {
                    if let Some(pid) = row.get("pid").and_then(Value::as_u64) {
                        shared.record_pid(pid as u32);
                    }
                    if let Some(exe) = row.get("exe").and_then(Value::as_str) {
                        shared.record_path(exe);
                    }
                }
            }
            if let Some(rows) = result.get("interesting_maps").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "list_network_connections" => {
            for key in ["connections", "unix"] {
                if let Some(rows) = result.get(key).and_then(Value::as_array) {
                    for row in rows {
                        if let Some(holders) = row.get("processes") {
                            record_process_owners(holders);
                        }
                        if let Some(path) = row.get("path").and_then(Value::as_str) {
                            shared.record_path(path);
                        }
                    }
                }
            }
        }
        "list_persistence" => {
            if let Some(rows) = result.get("entries").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                        if let Some((base, suffix)) = path.rsplit_once(':')
                            && suffix.chars().all(|c| c.is_ascii_digit())
                        {
                            shared.record_path(base);
                        }
                    }
                }
            }
        }
        "list_recent_files" => {
            if let Some(rows) = result.get("files").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "inspect_file" => {
            for key in ["path", "symlink_target"] {
                if let Some(path) = result.get(key).and_then(Value::as_str) {
                    shared.record_path(path);
                }
            }
        }
        "read_text_file" | "scan_with_clamav" => {
            if let Some(path) = result.get("path").and_then(Value::as_str) {
                shared.record_path(path);
            }
            if let Some(rows) = result.get("results").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "list_special_files" => {
            if let Some(rows) = result.get("files").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "review_logs" => {
            if let Some(rows) = result.get("events").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("file").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "verify_packages" => {
            if let Some(rows) = result.get("files").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "collect_credentials" => {
            if let Some(rows) = result.get("credentials").and_then(Value::as_array) {
                for row in rows {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        "collect_exfiltration" => {
            for key in ["egress_connections", "staged_files"] {
                if let Some(rows) = result.get(key).and_then(Value::as_array) {
                    for row in rows {
                        if let Some(path) = row.get("path").and_then(Value::as_str) {
                            shared.record_path(path);
                        }
                        if let Some(holders) = row.get("processes") {
                            record_process_owners(holders);
                        }
                    }
                }
            }
            for key in ["shell_history_files", "shell_history_events"] {
                if let Some(rows) = result.get(key).and_then(Value::as_array) {
                    for row in rows {
                        if let Some(path) = row.get("path").and_then(Value::as_str) {
                            shared.record_path(path);
                        }
                    }
                }
            }
            if let Some(rows) = result.get("upload_processes").and_then(Value::as_array) {
                for row in rows {
                    if let Some(pid) = row.get("pid").and_then(Value::as_u64) {
                        shared.record_pid(pid as u32);
                    }
                    if let Some(exe) = row.get("exe").and_then(Value::as_str) {
                        shared.record_path(exe);
                    }
                }
            }
            if let Some(dns) = result.get("dns_and_proxy").and_then(|v| v.get("dns"))
                && let Some(object) = dns.as_object()
            {
                for value in object.values() {
                    if let Some(path) = value.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                }
            }
        }
        _ => {}
    }
}

/// 构建全部工具。顺序只影响模型看到的声明顺序。
pub(crate) fn build_tools(shared: Arc<AuditShared>) -> Vec<Arc<dyn Tool>> {
    const TOOLS: [(&str, bool, Handler); 15] = [
        ("system_overview", true, system_overview),
        ("list_processes", true, list_processes),
        ("inspect_process", true, inspect_process),
        ("list_network_connections", true, list_network_connections),
        ("list_persistence", true, list_persistence),
        ("list_recent_files", true, list_recent_files),
        ("inspect_file", true, inspect_file),
        ("read_text_file", true, read_text_file),
        ("list_special_files", true, list_special_files),
        ("review_logs", true, review_logs),
        ("verify_packages", true, verify_packages),
        ("collect_credentials", true, collect_credentials),
        ("collect_exfiltration", true, collect_exfiltration),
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
             uptime, CPU/memory, package manager. Call this first."
        }
        "list_processes" => {
            "List running processes (pid, ppid, uid, name, executable, command line, deleted \
             flag). Use name_contains to narrow results. Look for processes running from /tmp, \
             /dev/shm, /var/tmp, deleted executables, hidden names, or odd parent/child chains."
        }
        "inspect_process" => {
            "Deep-dive one pid: executable (including '(deleted)'), command line, cwd, root, \
             uid/gid, CapEff, Seccomp, NoNewPrivs, start time, cgroup, selective environment \
             variables (LD_PRELOAD/HISTFILE/...), memfd mappings, parent chain with exes, \
             open file/socket inodes and interesting mapped files."
        }
        "list_network_connections" => {
            "List TCP/UDP sockets from /proc/net and named UNIX sockets, with local/remote \
             address, state, uid and owning process (pid, name, cmdline) when resolvable. \
             Focus on unexpected LISTEN sockets, outbound connections from suspicious \
             processes, and odd ports."
        }
        "list_persistence" => {
            "Collect autostart/persistence surfaces: systemd units/timers/drop-ins (system, \
             vendor, runtime, user), XDG autostart, cron, shell/fish startup files, \
             ld.so.preload, at jobs, SSH authorized_keys (current user, root, /home/*), \
             sudoers, kernel modules, udev, PAM, environment files, init scripts and account \
             anomalies."
        }
        "list_recent_files" => {
            "List files modified or changed within the last N hours under any directory \
             (depth-limited to 4 levels, includes ctime). Works on any path the agent can read."
        }
        "inspect_file" => {
            "Inspect any file the agent can access: type, format, size, permissions, owner, \
             mtime/ctime, BLAKE3 hash, ELF metadata (interpreter/NEEDED/RPATH/entropy), \
             shebang, file capabilities, package owner and a printable string preview."
        }
        "read_text_file" => {
            "Read up to max_bytes of any text file the agent can access (default 256 KiB, up \
             to 2 MiB). Credential values are redacted automatically; use it on specific \
             configs, scripts, logs and evidence files."
        }
        "list_special_files" => {
            "Find setuid/setgid/world-writable files under any directory (default scans /usr, \
             /bin, /sbin, /lib, /opt, /snap, /etc, /var, /home, /tmp, /dev/shm); supports \
             offset/limit pagination."
        }
        "review_logs" => {
            "Summarize recent authentication/privilege/service log events from common \
             /var/log files: failed/accepted logins, sudo/su, account changes, crontab edits, \
             web/transfer logs and package history."
        }
        "verify_packages" => {
            "Run the system package manager's read-only verification (dpkg -V or rpm -Va) and \
             list modified/missing packaged files (conffile deltas excluded). Use it to detect \
             tampered system binaries."
        }
        "collect_credentials" => {
            "Enumerate credential stores on the host with metadata and exposure flags (never \
             plaintext values): /etc/shadow, SSH private keys/authorized_keys for all users, \
             cloud/kube/docker/netrc/registry tokens, browser credential stores, GPG/password \
             stores, shell histories and credential-looking files discovered under home \
             directories. Flags world-readable/loose permissions, unencrypted private keys, \
             empty-password/duplicate-UID-0 accounts and forced-command keys."
        }
        "collect_exfiltration" => {
            "Collect data-exfiltration surfaces: non-loopback established/syn-sent egress \
             connections with owning processes, /etc/resolv.conf and /etc/hosts, proxy \
             settings, shell history commands matching upload/archive/credential-harvest \
             patterns for all users, recent archives/large staged files (zip/tar/gz/7z/gpg/\
             age/sql/dump/kdbx and >=min_size_mb), and running processes with upload-like \
             command lines."
        }
        "scan_with_clamav" => {
            "Ask CLV3000's own ClamAV engine to scan one or more concrete files (path or \
             paths) and return verdicts. Slow; batch suspicious files into one call."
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
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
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
            "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 2000 } },
            "additionalProperties": false
        }),
        "list_persistence" => {
            json!({ "type": "object", "properties": {}, "additionalProperties": false })
        }
        "list_recent_files" => json!({
            "type": "object",
            "properties": {
                "directory": { "type": "string" },
                "hours": { "type": "integer", "minimum": 1, "maximum": 8760 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 2000 }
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
                "max_bytes": { "type": "integer", "minimum": 256, "maximum": 2097152 }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        "list_special_files" => json!({
            "type": "object",
            "properties": {
                "directory": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 2000 }
            },
            "additionalProperties": false
        }),
        "review_logs" => json!({
            "type": "object",
            "properties": {
                "hours": { "type": "integer", "minimum": 1, "maximum": 2160 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            },
            "additionalProperties": false
        }),
        "verify_packages" => json!({
            "type": "object", "properties": {}, "additionalProperties": false
        }),
        "collect_credentials" => json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer", "minimum": 1, "maximum": 1500 }
            },
            "additionalProperties": false
        }),
        "collect_exfiltration" => json!({
            "type": "object",
            "properties": {
                "hours": { "type": "integer", "minimum": 1, "maximum": 2160 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
                "min_size_mb": { "type": "integer", "minimum": 1, "maximum": 100000 }
            },
            "additionalProperties": false
        }),
        "scan_with_clamav" => json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 50
                }
            },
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
/// 快照按类别做条目级裁剪后输出完整 JSON（不再按字符硬切，避免截断成坏
/// JSON）；同时把观测到的路径/PID 登记到共享状态，供证据闭环校验使用。
pub(crate) fn baseline_snapshot(shared: &AuditShared) -> String {
    let processes = procfs::suspicious_processes(30);
    for row in &processes {
        if let Some(pid) = row.get("pid").and_then(Value::as_u64) {
            shared.record_pid(pid as u32);
        }
        if let Some(exe) = row.get("exe").and_then(Value::as_str) {
            shared.record_path(exe);
        }
    }

    let connections = network::list_connections(1200);
    if let Some(notes) = connections.get("coverage").and_then(Value::as_array) {
        for note in notes.iter().filter_map(Value::as_str) {
            shared.push_coverage(format!("baseline network: {note}"));
        }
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
                .take(40)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for row in &interesting_connections {
        if let Some(holders) = row.get("processes").and_then(Value::as_array) {
            for holder in holders {
                if let Some(pid) = holder.get("pid").and_then(Value::as_u64) {
                    shared.record_pid(pid as u32);
                }
            }
        }
    }

    let interesting_unix: Vec<Value> = connections
        .get("unix")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| {
                    let path = row.get("path").and_then(Value::as_str).unwrap_or("");
                    path.starts_with('/') || path.starts_with('@')
                })
                .take(40)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for row in &interesting_unix {
        if let Some(path) = row.get("path").and_then(Value::as_str) {
            shared.record_path(path);
        }
        if let Some(holders) = row.get("processes").and_then(Value::as_array) {
            for holder in holders {
                if let Some(pid) = holder.get("pid").and_then(Value::as_u64) {
                    shared.record_pid(pid as u32);
                }
            }
        }
    }

    let persistence = persist::list_persistence();
    if let Some(notes) = persistence.get("coverage").and_then(Value::as_array) {
        for note in notes.iter().filter_map(Value::as_str) {
            shared.push_coverage(format!("baseline persistence: {note}"));
        }
    }
    let mut persistence_entries: Vec<Value> = persistence
        .get("entries")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().cloned().collect())
        .unwrap_or_default();
    let source_priority = |source: &str| -> u8 {
        match source {
            "ld-preload" => 0,
            "ssh-authorized-keys" => 1,
            "sudoers" => 2,
            "account" => 3,
            "privileged-group" => 4,
            "cron" => 5,
            "shell-startup" => 6,
            "systemd-user" | "systemd-system" | "systemd-runtime" => 7,
            "systemd-vendor" | "systemd-vendor-user" | "systemd-user-system" => 8,
            "xdg-autostart" | "xdg-autostart-user" => 9,
            "at-jobs" => 10,
            "kernel-modules" => 11,
            "pam" => 12,
            "udev" => 13,
            "environment" | "environment-user" => 14,
            "rc-local" => 15,
            "init-script" => 16,
            _ => 17,
        }
    };
    persistence_entries.sort_by_key(|row| {
        source_priority(row.get("source").and_then(Value::as_str).unwrap_or(""))
    });
    persistence_entries.truncate(120);
    for row in &persistence_entries {
        if let Some(path) = row.get("path").and_then(Value::as_str) {
            shared.record_path(path);
            if let Some((base, suffix)) = path.rsplit_once(':')
                && suffix.chars().all(|c| c.is_ascii_digit())
            {
                shared.record_path(base);
            }
        }
    }

    let mut recent_executables = Vec::new();
    for directory in ["/tmp", "/dev/shm", "/var/tmp"] {
        let value = files::list_recent_files(&json!({
            "directory": directory,
            "hours": 48,
            "limit": 80,
        }));
        if let Some(notes) = value.get("coverage").and_then(Value::as_array) {
            for note in notes.iter().filter_map(Value::as_str) {
                shared.push_coverage(format!("baseline recent files: {note}"));
            }
        }
        if let Some(rows) = value.get("files").and_then(Value::as_array) {
            for row in rows {
                if row
                    .get("executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && recent_executables.len() < 40
                {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                    recent_executables.push(row.clone());
                }
            }
        }
    }

    let mut snapshot = json!({
        "suspicious_processes": processes,
        "interesting_network": interesting_connections,
        "interesting_unix_sockets": interesting_unix,
        "persistence": persistence_entries,
        "recent_executables_in_temp": recent_executables,
    });
    // 完整 JSON 的保底体积控制：超出时从最大的数组尾部收缩，而不是切坏字符串。
    const MAX_SNAPSHOT_CHARS: usize = 300_000;
    loop {
        let encoded = serde_json::to_string(&snapshot).unwrap_or_default();
        if encoded.chars().count() <= MAX_SNAPSHOT_CHARS {
            return encoded;
        }
        let Some(object) = snapshot.as_object_mut() else {
            return encoded;
        };
        let key = object
            .iter()
            .filter_map(|(key, value)| {
                value
                    .as_array()
                    .map(|array| (key.clone(), array.len()))
            })
            .filter(|(_, len)| *len > 5)
            .max_by_key(|(_, len)| *len)
            .map(|(key, _)| key);
        match key {
            Some(key) => {
                if let Some(array) = object.get_mut(&key).and_then(Value::as_array_mut) {
                    array.pop();
                } else {
                    return encoded;
                }
            }
            None => return encoded,
        }
    }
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
        "review_logs" => "Review authentication and privilege logs".to_string(),
        "verify_packages" => "Verify installed package integrity".to_string(),
        "collect_credentials" => "Collect credential stores and exposure flags".to_string(),
        "collect_exfiltration" => "Collect data-exfiltration surfaces".to_string(),
        "scan_with_clamav" => {
            if let Some(paths) = args.get("paths").and_then(Value::as_array)
                && !paths.is_empty()
            {
                format!("Scan {} files with ClamAV", paths.len())
            } else {
                match path {
                    Some(path) => format!("Scan {path} with ClamAV"),
                    None => "Scan file(s) with ClamAV".to_string(),
                }
            }
        }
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
    Some(truncate(&pretty, 2_000))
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
            "Reviewed {} of {} sockets plus {} UNIX sockets",
            number("returned"),
            number("total"),
            number("unix_returned")
        ),
        "list_persistence" => format!("Collected {} persistence entries", number("returned")),
        "list_recent_files" => format!(
            "Found {} recent files in {}",
            number("returned"),
            text("directory")
        ),
        "inspect_file" => format!(
            "{} · {} · {} bytes · mode {}",
            text("type"),
            text("format"),
            number("size"),
            text("mode")
        ),
        "read_text_file" => format!("Read {} bytes", number("bytes_read")),
        "list_special_files" => format!("Found {} special-permission files", number("returned")),
        "review_logs" => format!(
            "Collected {} log event(s) from {} readable log file(s)",
            number("returned"),
            number("readable_files")
        ),
        "verify_packages" => system::summarize(value),
        "collect_credentials" => format!(
            "Collected {} credential store(s)",
            number("returned")
        ),
        "collect_exfiltration" => format!(
            "Collected {} egress connection(s), {} staged file(s), {} history match(es)",
            number("egress_connections_total"),
            number("staged_files_total"),
            number("shell_history_matched_total")
        ),
        "scan_with_clamav" => {
            if let Some(results) = value.get("results").and_then(Value::as_array) {
                format!(
                    "Scanned {} file(s), {} infected",
                    results.len(),
                    number("infected")
                )
            } else {
                text("verdict").to_string()
            }
        }
        "report_findings" => format!("Recorded {} finding(s)", number("recorded")),
        _ => truncate(&value.to_string(), 400),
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
    let limit = util::arg_u64(&args, "limit").unwrap_or(500).min(2000) as usize;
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

fn review_logs(_shared: &AuditShared, args: Value) -> Value {
    logs::review_logs(&args)
}

fn verify_packages(_shared: &AuditShared, _args: Value) -> Value {
    system::verify_packages()
}

fn collect_credentials(_shared: &AuditShared, args: Value) -> Value {
    credentials::collect_credentials(&args)
}

fn collect_exfiltration(_shared: &AuditShared, args: Value) -> Value {
    exfil::collect_exfiltration(&args)
}

fn scan_with_clamav(shared: &AuditShared, args: Value) -> Value {
    let Some(scan) = shared.scan_file.clone() else {
        return error("ClamAV integration is unavailable in this build");
    };
    let mut requested: Vec<String> = Vec::new();
    if let Some(path) = arg_str(&args, "path") {
        requested.push(path.to_string());
    }
    if let Some(paths) = args.get("paths").and_then(Value::as_array) {
        for item in paths.iter().filter_map(Value::as_str) {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                requested.push(trimmed.to_string());
            }
        }
    }
    // 去重并限制批量大小。
    let mut unique = Vec::new();
    for path in requested {
        if !unique.iter().any(|existing: &String| existing == &path) {
            unique.push(path);
        }
        if unique.len() >= 50 {
            break;
        }
    }
    if unique.is_empty() {
        return error("path or paths is required");
    }

    let cancel = shared.cancelled_flag();
    let mut results = Vec::new();
    let mut infected_count = 0usize;
    for raw in unique {
        if shared.cancelled() {
            results.push(json!({ "path": raw, "error": "audit cancelled" }));
            break;
        }
        let Ok(path) = util::absolute(&raw) else {
            results.push(json!({ "path": raw, "error": "invalid path" }));
            continue;
        };
        let rendered = path.display().to_string();
        match scan(&path, &cancel) {
            Ok(verdict) => {
                if verdict.to_ascii_lowercase().contains("infected") {
                    infected_count += 1;
                }
                results.push(json!({
                    "path": rendered,
                    "verdict": truncate(&verdict, util::MAX_TEXT),
                }));
            }
            Err(e) => {
                results.push(json!({
                    "path": rendered,
                    "error": truncate(&sanitize(&e), 600),
                }));
            }
        }
    }
    let single = results.len() == 1;
    let mut value = json!({
        "scanned": results.iter().filter(|row| row.get("verdict").is_some()).count(),
        "infected": infected_count,
        "results": results,
    });
    if single
        && let Some(row) = value["results"].as_array().and_then(|rows| rows.first()).cloned()
    {
        value["path"] = row.get("path").cloned().unwrap_or(Value::Null);
        if let Some(verdict) = row.get("verdict") {
            value["verdict"] = verdict.clone();
        }
        if let Some(err) = row.get("error") {
            value["error"] = err.clone();
        }
    }
    value
}

/// `report_findings`：把模型输出转成结构化 finding。
///
/// 这里做**容错解析**而不是直接 `serde_json::from_value`：不同推理端点对
/// enum 大小写、别名（`quarantine` vs `quarantine_file`）的写法不一致，直接
/// 反序列化失败会让整次审计只剩一句 "bad arguments"。
fn report_findings(shared: &AuditShared, args: Value) -> Value {
    let Some(summary) = arg_str(&args, "summary").map(|text| sanitize(text)) else {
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
