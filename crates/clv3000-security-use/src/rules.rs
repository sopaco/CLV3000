//! 确定性规则引擎：在调用模型前先跑一批高置信度的规则并产出候选线索，
//! 减少对单次 LLM 推理的依赖。规则只读、不执行任何处置动作；产出的 finding
//! 仍会经过引擎的证据闭环与处置边界校验。

use crate::shared::AuditShared;
use crate::tools::{files, procfs};
use crate::tools::util::{current_euid, sanitize, truncate};
use crate::types::{Category, Finding, Severity, SuggestedAction};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

pub(crate) struct RuleOutcome {
    pub findings: Vec<Finding>,
    pub leads: Vec<Value>,
}

fn finding(
    severity: Severity,
    category: Category,
    title: String,
    detail: String,
    evidence: Vec<String>,
    paths: Vec<String>,
    pids: Vec<u32>,
) -> Finding {
    Finding {
        id: String::new(),
        severity,
        category,
        title: truncate(&title, 160),
        detail: truncate(&detail, 2_000),
        evidence: evidence
            .into_iter()
            .map(|item| truncate(&sanitize(&item), 400))
            .take(8)
            .collect(),
        paths,
        pids,
        recommendation: String::new(),
        action: SuggestedAction::None,
    }
}

fn read_optional(path: &Path, notes: &mut Vec<String>) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            notes.push(format!("permission denied reading {}", path.display()));
            None
        }
        Err(_) => None,
    }
}

/// 运行所有确定性规则。会把观测到的路径/PID 登记进 `shared`，
/// 这样规则产生的 finding 能通过证据校验。
pub(crate) fn evaluate(shared: &AuditShared) -> RuleOutcome {
    let mut findings: Vec<Finding> = Vec::new();
    let mut leads: Vec<Value> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if current_euid() != 0 {
        notes.push(
            "audit is not running as root: other users' processes, root-only logs and configs may be unreadable"
                .to_string(),
        );
    }

    // 1) ld.so.preload：任何非注释条目都值得作为持久化风险上报。
    let preload_path = Path::new("/etc/ld.so.preload");
    if let Some(text) = read_optional(preload_path, &mut notes) {
        let entries: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| truncate(&sanitize(line), 300))
            .take(8)
            .collect();
        if !entries.is_empty() {
            shared.record_path("/etc/ld.so.preload");
            for entry in &entries {
                let library = entry.split_whitespace().next().unwrap_or(entry);
                if library.starts_with('/') {
                    shared.record_path(library);
                }
            }
            findings.push(finding(
                Severity::High,
                Category::Persistence,
                "Global library preload via /etc/ld.so.preload".to_string(),
                "Every dynamically linked process loads the libraries listed in \
                 /etc/ld.so.preload. Attackers use it for userland rootkits; verify each \
                 library belongs to a trusted package."
                    .to_string(),
                entries.clone(),
                vec!["/etc/ld.so.preload".to_string()],
                Vec::new(),
            ));
            leads.push(json!({ "rule": "ld_preload", "entries": entries }));
        }
    }

    // 2) 可疑进程：临时目录可执行、deleted exe、memfd 映射。
    let processes = procfs::suspicious_processes(30);
    let mut process_findings = 0usize;
    for row in &processes {
        let pid = row.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
        let exe = row
            .get("exe")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let reasons: Vec<String> = row
            .get("reasons")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if pid == 0 || reasons.is_empty() {
            continue;
        }
        shared.record_pid(pid);
        if !exe.is_empty() {
            shared.record_path(&exe);
        }
        leads.push(row.clone());
        // 只有可执行 memfd、没有临时目录/已删除可执行文件等其它信号时，仅作为
        // 线索交给模型验证：现代桌面/运行时（GLib、pipewire、Electron 等）
        // 合法使用可执行 memfd（JIT/插件），直接报 critical 会产生大量误报。
        let only_memfd = reasons.iter().all(|reason| reason == "memfd_executable");
        if only_memfd {
            continue;
        }
        let severe = reasons.iter().any(|reason| reason == "exe_deleted");
        let title = format!(
            "Suspicious process {} (pid {pid})",
            row.get("name").and_then(Value::as_str).unwrap_or("unknown")
        );
        let mut evidence = Vec::new();
        if !exe.is_empty() {
            evidence.push(format!("exe: {exe}"));
        }
        if let Some(cmdline) = row.get("cmdline").and_then(Value::as_str)
            && !cmdline.trim().is_empty()
        {
            evidence.push(format!("cmdline: {cmdline}"));
        }
        evidence.push(format!("signals: {}", reasons.join(", ")));
        let mut paths = Vec::new();
        if exe.starts_with('/') {
            paths.push(exe);
        }
        findings.push(finding(
            if severe {
                Severity::Critical
            } else {
                Severity::High
            },
            Category::Process,
            title,
            format!(
                "Process {} matched deterministic intrusion signals: {}.",
                pid,
                reasons.join(", ")
            ),
            evidence,
            paths,
            vec![pid],
        ));
        process_findings += 1;
        if process_findings >= 10 {
            break;
        }
    }

    // 3) 账户异常：非 root 的 UID 0 账户、空密码字段。
    let passwd_path = Path::new("/etc/passwd");
    if let Some(text) = read_optional(passwd_path, &mut notes) {
        let mut added = 0usize;
        for line in text.lines() {
            if added >= 6 {
                break;
            }
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                continue;
            }
            let (user, password, uid) = (fields[0], fields[1], fields[2]);
            let non_root_uid0 = uid == "0" && user != "root";
            let empty_password = password.is_empty();
            if !non_root_uid0 && !empty_password {
                continue;
            }
            let reason = if non_root_uid0 {
                "account has UID 0 but is not root"
            } else {
                "account has an empty password field"
            };
            shared.record_path("/etc/passwd");
            findings.push(finding(
                Severity::Critical,
                Category::Config,
                format!("Anomalous account '{user}'"),
                format!("{reason}. Verify this account was created intentionally."),
                vec![truncate(&sanitize(line), 300)],
                vec!["/etc/passwd".to_string()],
                Vec::new(),
            ));
            added += 1;
        }
    }

    // 4) sudoers 免密授权 / 关闭认证。
    let mut sudoer_paths: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from("/etc/sudoers")];
    if let Ok(list) = fs::read_dir("/etc/sudoers.d") {
        for entry in list.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_file() {
                sudoer_paths.push(path);
            }
        }
    }
    let mut sudoer_hits = 0usize;
    for path in sudoer_paths {
        if sudoer_hits >= 6 {
            break;
        }
        let Some(text) = read_optional(&path, &mut notes) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("nopasswd") || lower.contains("!authenticate") {
                shared.record_path(&path.display().to_string());
                let display = path.display().to_string();
                findings.push(finding(
                    Severity::High,
                    Category::Config,
                    format!("Passwordless sudo rule in {display}"),
                    "A sudo rule allows execution without a password (NOPASSWD / \
                     !authenticate). Confirm this is intentional."
                        .to_string(),
                    vec![truncate(&sanitize(trimmed), 400)],
                    vec![display],
                    Vec::new(),
                ));
                sudoer_hits += 1;
                if sudoer_hits >= 6 {
                    break;
                }
            }
        }
    }

    // 5) 候选线索：临时目录里近期出现/变动的可执行文件（不自动定论，交给模型验证）。
    let mut temp_executables: Vec<Value> = Vec::new();
    for directory in ["/tmp", "/dev/shm", "/var/tmp"] {
        let value = files::list_recent_files(&json!({
            "directory": directory,
            "hours": 48,
            "limit": 80,
        }));
        if let Some(rows) = value.get("files").and_then(Value::as_array) {
            for row in rows {
                if row.get("executable").and_then(Value::as_bool).unwrap_or(false) {
                    if let Some(path) = row.get("path").and_then(Value::as_str) {
                        shared.record_path(path);
                    }
                    if temp_executables.len() < 20 {
                        temp_executables.push(row.clone());
                    }
                }
            }
        }
    }
    if !temp_executables.is_empty() {
        leads.push(json!({
            "rule": "recent_executables_in_temp",
            "files": temp_executables,
        }));
    }

    for note in notes {
        shared.push_coverage(format!("rules: {note}"));
    }
    RuleOutcome { findings, leads }
}
