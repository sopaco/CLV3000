//! 进程与系统概况：全部来自 `/proc`，只读、无子进程。

use crate::shared::AuditShared;
use crate::tools::util::{MAX_TEXT, arg_u64, error, sanitize, truncate};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn read(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn proc_pids() -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .collect();
    pids.sort_unstable();
    pids
}

/// 解析 `/proc/<pid>/stat` 的 `(comm)`、state、ppid。
///
/// comm 里可能含空格和右括号，必须取**最后一个** `)` 之后再切分。
fn proc_stat(pid: u32) -> Option<(String, char, u32)> {
    let text = read(&format!("/proc/{pid}/stat"))?;
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let state = rest.first()?.chars().next()?;
    let ppid = rest.get(1)?.parse().ok()?;
    Some((comm, state, ppid))
}

fn proc_uid(pid: u32) -> Option<u32> {
    let status = read(&format!("/proc/{pid}/status"))?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn proc_exe(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().to_string())
}

fn proc_cmdline(pid: u32) -> Option<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    let parts: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).to_string())
        .collect();
    Some(parts.join(" "))
}

/// OS / 内核 / 主机名 / 开启时长 / 内存 / 包管理器。
pub(crate) fn system_overview(_shared: &AuditShared) -> Value {
    let os = read("/etc/os-release")
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("PRETTY_NAME="))
                .map(|line| {
                    line.trim_start_matches("PRETTY_NAME=")
                        .trim_matches('"')
                        .to_string()
                })
        })
        .or_else(|| read("/etc/issue").map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "unknown".to_string());
    let kernel = read("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let hostname = read("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let uptime = read("/proc/uptime")
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|secs| format!("{:.1} hours", secs / 3600.0))
        .unwrap_or_else(|| "unknown".to_string());
    let load = read("/proc/loadavg")
        .map(|s| truncate(s.trim(), 120))
        .unwrap_or_default();
    let mem = read("/proc/meminfo")
        .map(|text| {
            let pick = |key: &str| {
                text.lines()
                    .find(|l| l.starts_with(key))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb / 1024)
                    .unwrap_or(0)
            };
            json!({ "total_mb": pick("MemTotal:"), "available_mb": pick("MemAvailable:") })
        })
        .unwrap_or(Value::Null);
    let cpu_count = read("/proc/cpuinfo")
        .map(|text| text.lines().filter(|l| l.starts_with("processor")).count())
        .unwrap_or(0);
    let package_manager = ["apt-get", "dnf", "yum", "pacman", "zypper"]
        .into_iter()
        .find(|name| {
            ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
                .iter()
                .any(|dir| Path::new(dir).join(name).is_file())
        })
        .unwrap_or("unknown");
    let sessions = read("/proc/self/loginuid").unwrap_or_default();

    json!({
        "os": os,
        "kernel": kernel,
        "hostname": hostname,
        "uptime": uptime,
        "loadavg": load,
        "memory": mem,
        "cpu_count": cpu_count,
        "package_manager": package_manager,
        "loginuid": sessions.trim(),
        "current_user": std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
    })
}

/// 进程列表。默认 120 条，上限 300；按 pid 升序，保证结果可复现。
pub(crate) fn list_processes(args: &Value) -> Value {
    let limit = arg_u64(args, "limit").unwrap_or(120).clamp(1, 300) as usize;
    let needle = args
        .get("name_contains")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);

    let mut rows = Vec::new();
    let mut total = 0usize;
    for pid in proc_pids() {
        let Some((comm, state, ppid)) = proc_stat(pid) else {
            continue;
        };
        let exe = proc_exe(pid);
        let cmdline = proc_cmdline(pid);
        if let Some(needle) = &needle {
            let haystack = format!(
                "{comm} {} {}",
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
        let exe_deleted = exe.as_deref().is_some_and(|e| e.contains("(deleted)"));
        rows.push(json!({
            "pid": pid,
            "ppid": ppid,
            "uid": proc_uid(pid),
            "name": sanitize(&comm),
            "state": state.to_string(),
            "exe": exe.map(|e| truncate(&sanitize(&e), MAX_TEXT)),
            "exe_deleted": exe_deleted,
            "cmdline": cmdline.map(|c| truncate(&sanitize(&c), 300)),
        }));
    }

    json!({ "total": total, "returned": rows.len(), "truncated": total > rows.len(), "processes": rows })
}

/// 预筛选：可执行文件位于临时目录、或镜像已被删除的进程。作为上下文注入，
/// 让模型一上来就有具体线索，而不是先花一轮工具调用做同样的扫描。
pub(crate) fn suspicious_processes(limit: usize) -> Vec<Value> {
    let mut rows = Vec::new();
    for pid in proc_pids() {
        if rows.len() >= limit {
            break;
        }
        let Some((comm, _, ppid)) = proc_stat(pid) else {
            continue;
        };
        let exe = proc_exe(pid);
        let cmdline = proc_cmdline(pid);
        let suspicious = exe.as_deref().is_some_and(|e| {
            e.starts_with("/tmp/")
                || e.starts_with("/dev/shm/")
                || e.starts_with("/var/tmp/")
                || e.contains("(deleted)")
        });
        if !suspicious {
            continue;
        }
        rows.push(json!({
            "pid": pid,
            "ppid": ppid,
            "name": sanitize(&comm),
            "exe": exe.map(|e| truncate(&sanitize(&e), 300)),
            "cmdline": cmdline.map(|c| truncate(&sanitize(&c), 240)),
        }));
    }
    rows
}

/// 单个进程的详细视图：可执行文件、cwd/root、线程、fd、socket inode、异常映射文件。
pub(crate) fn inspect_process(pid: u32) -> Value {
    if !Path::new(&format!("/proc/{pid}")).is_dir() {
        return error(format!("process {pid} does not exist"));
    }
    let Some((comm, state, ppid)) = proc_stat(pid) else {
        return error(format!("cannot read /proc/{pid}/stat (permission or race)"));
    };
    let status = read(&format!("/proc/{pid}/status")).unwrap_or_default();
    let status_value = |key: &str| {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .map(|l| l.trim_start_matches(key).trim().to_string())
    };
    let exe = proc_exe(pid);
    let exe_deleted = exe.as_deref().is_some_and(|e| e.contains("(deleted)"));
    let cwd = fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let root = fs::read_link(format!("/proc/{pid}/root"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let cmdline = proc_cmdline(pid);

    let mut socket_inodes = Vec::new();
    let mut fd_total = 0usize;
    if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in entries.filter_map(Result::ok) {
            fd_total += 1;
            if let Ok(target) = fs::read_link(entry.path())
                && let Some(rest) = target.to_string_lossy().strip_prefix("socket:[")
                && let Some(inode) = rest.strip_suffix(']')
                && socket_inodes.len() < 40
            {
                socket_inodes.push(inode.to_string());
            }
        }
    }

    // 映射文件：跳过发行版库路径，只留下 /tmp、/dev/shm、memfd、(deleted) 等
    // 值得解释的项——把几百行 /usr/lib 库塞给模型只会淹没证据。
    let mut interesting: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(maps) = read(&format!("/proc/{pid}/maps")) {
        for line in maps.lines() {
            let Some(path) = line.split_whitespace().nth(5) else {
                continue;
            };
            let interesting_path = path.starts_with("/tmp/")
                || path.starts_with("/dev/shm/")
                || path.starts_with("/var/tmp/")
                || path.starts_with("memfd:")
                || path.contains("(deleted)")
                || path.starts_with("/home/");
            if interesting_path {
                *interesting
                    .entry(truncate(&sanitize(path), 300))
                    .or_insert(0) += 1;
            }
        }
    }
    let mapped: Vec<Value> = interesting
        .into_iter()
        .take(30)
        .map(|(path, count)| json!({ "path": path, "mappings": count }))
        .collect();

    // 父进程链（最多 5 层）：判断"是谁拉起的"经常比进程本身更能说明问题。
    let mut chain = Vec::new();
    let mut cursor = ppid;
    for _ in 0..5 {
        if cursor == 0 {
            break;
        }
        let Some((parent_comm, _, parent_ppid)) = proc_stat(cursor) else {
            break;
        };
        chain.push(json!({ "pid": cursor, "name": sanitize(&parent_comm) }));
        cursor = parent_ppid;
    }

    json!({
        "pid": pid,
        "name": sanitize(&comm),
        "state": state.to_string(),
        "ppid": ppid,
        "parent_chain": chain,
        "uid": proc_uid(pid),
        "gid": status_value("Gid:"),
        "threads": status_value("Threads:"),
        "vm_rss": status_value("VmRSS:"),
        "exe": exe.map(|e| truncate(&sanitize(&e), MAX_TEXT)),
        "exe_deleted": exe_deleted,
        "cmdline": cmdline.map(|c| truncate(&sanitize(&c), MAX_TEXT)),
        "cwd": cwd.map(|c| truncate(&sanitize(&c), MAX_TEXT)),
        "root": root.map(|r| truncate(&sanitize(&r), MAX_TEXT)),
        "open_fds": fd_total,
        "socket_inodes": socket_inodes,
        "interesting_maps": mapped,
    })
}
