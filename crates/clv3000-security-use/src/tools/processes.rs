//! 进程与系统概况：基于 sysinfo 的跨平台只读采集（Windows / macOS）。
//!
//! 不读取 Linux 专属的 `/proc`；拿不到的字段（fd 数、内存映射）返回 `null` /
//! 空数组，而不是伪造数据。

use crate::shared::AuditShared;
use crate::tools::redact::redact_text;
use crate::tools::util::{MAX_TEXT, arg_u64, error, sanitize, temp_dirs, truncate, under_any};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use sysinfo::{Pid, System};

fn load_system() -> System {
    System::new_all()
}

fn uid_string(process: &sysinfo::Process) -> Option<String> {
    process.user_id().map(|uid| uid.to_string())
}

fn exe_string(process: &sysinfo::Process) -> Option<String> {
    process
        .exe()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
}

fn cmdline_string(process: &sysinfo::Process) -> Option<String> {
    let parts: Vec<String> = process
        .cmd()
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn exe_deleted(exe: &Option<String>) -> bool {
    exe.as_deref()
        .is_some_and(|e| !Path::new(e).exists() || e.contains("(deleted)"))
}

/// OS / 内核 / 主机名 / 开启时长 / 内存 / CPU 数 / 当前用户。
pub(crate) fn system_overview(_shared: &AuditShared) -> Value {
    let sys = load_system();
    let os = System::long_os_version()
        .or_else(|| {
            let name = System::name().unwrap_or_default();
            let version = System::os_version().unwrap_or_default();
            let combined = format!("{name} {version}").trim().to_string();
            (!combined.is_empty()).then_some(combined)
        })
        .unwrap_or_else(|| "unknown".to_string());
    let kernel = System::kernel_version().unwrap_or_else(|| "unknown".to_string());
    let hostname = System::host_name().unwrap_or_else(|| "unknown".to_string());
    let uptime = format!("{:.1} hours", System::uptime() as f64 / 3600.0);
    let mem = json!({
        "total_mb": sys.total_memory() / 1024 / 1024,
        "available_mb": sys.available_memory() / 1024 / 1024,
    });
    let cpu_count = sys.cpus().len();
    let current_user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());

    json!({
        "os": os,
        "kernel": kernel,
        "hostname": hostname,
        "uptime": uptime,
        "memory": mem,
        "cpu_count": cpu_count,
        "package_manager": package_manager(),
        "current_user": current_user,
    })
}

fn package_manager() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/opt/homebrew/bin/brew").is_file()
            || Path::new("/usr/local/bin/brew").is_file()
        {
            return "homebrew";
        }
        "unknown"
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            if Path::new(&local)
                .join("Microsoft\\WindowsApps\\winget.exe")
                .is_file()
            {
                return "winget";
            }
        }
        "unknown"
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        "unknown"
    }
}

/// 进程列表。默认 120 条，上限 300；按 pid 升序，保证结果可复现。
pub(crate) fn list_processes(args: &Value) -> Value {
    let limit = arg_u64(args, "limit").unwrap_or(120).clamp(1, 300) as usize;
    let needle = args
        .get("name_contains")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);

    let sys = load_system();
    let mut ordered: Vec<&sysinfo::Process> = sys.processes().values().collect();
    ordered.sort_by_key(|p| p.pid().as_u32());

    let mut rows = Vec::new();
    let mut total = 0usize;
    for process in ordered {
        let pid = process.pid().as_u32();
        let ppid = process.parent().map(|p| p.as_u32());
        let name = process.name().to_string_lossy().to_string();
        let exe = exe_string(process);
        let cmdline = cmdline_string(process);
        if let Some(needle) = &needle {
            let haystack = format!(
                "{name} {} {}",
                exe.clone().unwrap_or_default(),
                cmdline.clone().unwrap_or_default()
            )
            .to_ascii_lowercase();
            if !haystack.contains(needle) {
                continue;
            }
        }
        total += 1;
        if rows.len() >= limit {
            continue;
        }
        rows.push(json!({
            "pid": pid,
            "ppid": ppid,
            "uid": uid_string(process),
            "name": sanitize(&name),
            "state": format!("{:?}", process.status()),
            "exe": exe.as_deref().map(|e| truncate(&sanitize(e), MAX_TEXT)),
            "exe_deleted": exe_deleted(&exe),
            "cmdline": cmdline.as_deref().map(|c| truncate(&sanitize(&redact_text(c)), 300)),
        }));
    }

    json!({ "total": total, "returned": rows.len(), "truncated": total > rows.len(), "processes": rows })
}

/// 预筛选：可执行文件位于临时目录的进程。作为上下文注入，让模型一上来就有
/// 具体线索，而不是先花一轮工具调用做同样的扫描。
pub(crate) fn suspicious_processes(limit: usize) -> Vec<Value> {
    let temp_roots: Vec<String> = temp_dirs()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let sys = load_system();
    let mut ordered: Vec<&sysinfo::Process> = sys.processes().values().collect();
    ordered.sort_by_key(|p| p.pid().as_u32());

    let mut rows = Vec::new();
    for process in ordered {
        if rows.len() >= limit {
            break;
        }
        let exe = exe_string(process);
        let suspicious = exe
            .as_deref()
            .is_some_and(|e| under_any(Path::new(e), &temp_roots) || e.contains("(deleted)"));
        if !suspicious {
            continue;
        }
        rows.push(json!({
            "pid": process.pid().as_u32(),
            "ppid": process.parent().map(|p| p.as_u32()),
            "name": sanitize(&process.name().to_string_lossy()),
            "exe": exe.as_deref().map(|e| truncate(&sanitize(e), 300)),
            "cmdline": cmdline_string(process).as_deref().map(|c| truncate(&sanitize(&redact_text(c)), 240)),
        }));
    }
    rows
}

/// 单个进程的详细视图：可执行文件、cwd、命令行、内存与父进程链。
pub(crate) fn inspect_process(pid: u32) -> Value {
    let sys = load_system();
    let key = Pid::from_u32(pid);
    let Some(process) = sys.processes().get(&key) else {
        return error(format!("process {pid} does not exist"));
    };
    let name = process.name().to_string_lossy().to_string();
    let ppid = process.parent().map(|p| p.as_u32());
    let exe = exe_string(process);
    let cmdline = cmdline_string(process);
    let cwd = process.cwd().map(|p| p.to_string_lossy().to_string());
    let root = process.root().map(|p| p.to_string_lossy().to_string());

    // 父进程链（最多 5 层）：判断"是谁拉起的"经常比进程本身更能说明问题。
    let mut chain = Vec::new();
    let mut cursor = process.parent();
    for _ in 0..5 {
        let Some(parent_pid) = cursor else {
            break;
        };
        if parent_pid.as_u32() == 0 {
            break;
        }
        let Some(parent) = sys.processes().get(&parent_pid) else {
            break;
        };
        chain.push(json!({
            "pid": parent_pid.as_u32(),
            "name": sanitize(&parent.name().to_string_lossy()),
        }));
        cursor = parent.parent();
    }

    let mut fields: BTreeMap<&str, Value> = BTreeMap::new();
    fields.insert("pid", json!(pid));
    fields.insert("name", json!(sanitize(&name)));
    fields.insert("state", json!(format!("{:?}", process.status())));
    fields.insert("ppid", json!(ppid));
    fields.insert("parent_chain", json!(chain));
    fields.insert("uid", json!(uid_string(process)));
    fields.insert("gid", Value::Null);
    fields.insert("threads", Value::Null);
    fields.insert("vm_rss_kb", json!(process.memory() / 1024));
    fields.insert("exe", json!(exe.as_deref().map(|e| truncate(&sanitize(e), MAX_TEXT))));
    fields.insert("exe_deleted", json!(exe_deleted(&exe)));
    fields.insert(
        "cmdline",
        json!(cmdline.as_deref().map(|c| truncate(&sanitize(&redact_text(c)), MAX_TEXT))),
    );
    fields.insert(
        "cwd",
        json!(cwd.as_deref().map(|c| truncate(&sanitize(c), MAX_TEXT))),
    );
    fields.insert(
        "root",
        json!(root.as_deref().map(|r| truncate(&sanitize(r), MAX_TEXT))),
    );
    fields.insert("open_fds", Value::Null);
    fields.insert("socket_inodes", json!(Vec::<String>::new()));
    fields.insert("interesting_maps", json!(Vec::<Value>::new()));

    let mut map = serde_json::Map::new();
    for (k, v) in fields {
        map.insert(k.to_string(), v);
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_list_is_populated_and_contains_self() {
        // 按自身进程名过滤：机器上进程数可能超过上限，按 pid 升序截断时
        // 新起的测试进程会被挤到窗口外。
        let value = list_processes(&json!({ "limit": 300, "name_contains": "clv3000" }));
        let processes = value.get("processes").and_then(Value::as_array).unwrap();
        assert!(!processes.is_empty());
        let me = std::process::id();
        assert!(
            processes.iter().any(|p| p["pid"] == me),
            "进程列表里应包含当前测试进程 {me}"
        );
    }

    #[test]
    fn inspect_unknown_pid_is_recoverable_error() {
        let value = inspect_process(u32::MAX);
        assert!(value.get("error").is_some());
    }
}
