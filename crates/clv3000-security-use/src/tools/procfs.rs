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

fn boot_time_unix() -> Option<i64> {
    let text = read("/proc/stat")?;
    text.lines()
        .find(|line| line.starts_with("btime "))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<i64>().ok())
}

/// 进程启动的 UNIX 时间（秒）。依赖 `/proc/<pid>/stat` 的 starttime 与 btime。
fn proc_start_unix(pid: u32) -> Option<i64> {
    let text = read(&format!("/proc/{pid}/stat"))?;
    let close = text.rfind(')')?;
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    // rest[0] 是 field 3 (state)，starttime 是 field 22 → rest[19]。
    let ticks: i64 = rest.get(19)?.parse().ok()?;
    let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks_per_sec <= 0 {
        return None;
    }
    Some(boot_time_unix()? + ticks / ticks_per_sec)
}

/// 只取与入侵排查相关的环境变量，并且整体走 `sanitize`（含凭据脱敏）。
/// 不返回完整 environ，避免把用户密钥送给推理端点。
fn selective_env(pid: u32) -> Vec<String> {
    const KEYS: [&str; 9] = [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "HISTFILE",
        "SHELL",
        "PATH",
        "PYTHONPATH",
        "PERL5LIB",
        "GCONV_PATH",
        "WGETRC",
    ];
    let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in raw.split(|b| *b == 0) {
        if part.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(part);
        let Some((key, _)) = text.split_once('=') else {
            continue;
        };
        if KEYS.contains(&key) {
            out.push(truncate(&sanitize(&text), 300));
            if out.len() >= 12 {
                break;
            }
        }
    }
    out
}

/// 进程是否映射了**可执行** memfd。
///
/// 现代 GLib/pipewire/Electron 等正常运行时会映射非可执行的 memfd 共享内存，
/// 只看 `memfd:` 关键字会把整个桌面会话都误报成 fileless 注入。只有带 `x`
/// 权限的 memfd 映射才作为线索，且仅作为 lead 交给模型验证，不再直接定为风险。
fn proc_memfd_exec_names(pid: u32) -> Vec<String> {
    let Some(maps) = read(&format!("/proc/{pid}/maps")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for line in maps.lines() {
        if !line.contains("memfd:") {
            continue;
        }
        let mut fields = line.split_whitespace();
        let _address = fields.next();
        let perms = fields.next().unwrap_or("");
        if !perms.contains('x') {
            continue;
        }
        let path = fields
            .nth(3)
            .unwrap_or("memfd")
            .trim_end_matches(" (deleted)")
            .to_string();
        if !names.contains(&path) {
            names.push(truncate(&sanitize(&path), 120));
            if names.len() >= 4 {
                break;
            }
        }
    }
    names
}

fn proc_has_memfd(pid: u32) -> bool {
    !proc_memfd_exec_names(pid).is_empty()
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

/// 进程列表。默认 300 条，上限 1000；按 pid 升序，保证结果可复现。
pub(crate) fn list_processes(args: &Value) -> Value {
    let limit = arg_u64(args, "limit").unwrap_or(300).clamp(1, 1000) as usize;
    let needle = args
        .get("name_contains")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);

    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut unreadable = 0usize;
    for pid in proc_pids() {
        let Some((comm, state, ppid)) = proc_stat(pid) else {
            unreadable += 1;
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
            "cmdline": cmdline.map(|c| truncate(&sanitize(&c), 600)),
        }));
    }

    let mut value = json!({
        "total": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "unreadable": unreadable,
        "processes": rows
    });
    if unreadable > 0 {
        value["coverage"] = json!([format!(
            "{unreadable} process(es) in /proc could not be read (permission or exited)"
        )]);
    }
    value
}

/// 预筛选：可执行文件位于临时目录、镜像已被删除、或映射了 memfd 的进程。
/// 作为上下文注入，让模型一上来就有具体线索，而不是先花一轮工具调用做同样的扫描。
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
        let memfd_names = proc_memfd_exec_names(pid);
        let mut reasons = Vec::new();
        if let Some(path) = exe.as_deref() {
            if path.starts_with("/tmp/") {
                reasons.push("exe_in_tmp");
            }
            if path.starts_with("/dev/shm/") {
                reasons.push("exe_in_dev_shm");
            }
            if path.starts_with("/var/tmp/") {
                reasons.push("exe_in_var_tmp");
            }
            if path.contains("(deleted)") {
                reasons.push("exe_deleted");
            }
        }
        if !memfd_names.is_empty() {
            reasons.push("memfd_executable");
        }
        if reasons.is_empty() {
            continue;
        }
        rows.push(json!({
            "pid": pid,
            "ppid": ppid,
            "uid": proc_uid(pid),
            "name": sanitize(&comm),
            "exe": exe.map(|e| truncate(&sanitize(&e), 300)),
            "cmdline": cmdline.map(|c| truncate(&sanitize(&c), 300)),
            "memfd": !memfd_names.is_empty(),
            "memfd_names": memfd_names,
            "reasons": reasons,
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
        chain.push(json!({
            "pid": cursor,
            "name": sanitize(&parent_comm),
            "exe": proc_exe(cursor).map(|e| truncate(&sanitize(&e), 300)),
        }));
        cursor = parent_ppid;
    }

    let start_unix = proc_start_unix(pid);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cgroup = read(&format!("/proc/{pid}/cgroup"))
        .map(|text| truncate(&sanitize(text.trim()), 400))
        .unwrap_or_default();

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
        "cap_eff": status_value("CapEff:"),
        "seccomp": status_value("Seccomp:"),
        "no_new_privs": status_value("NoNewPrivs:"),
        "start_unix": start_unix,
        "age_secs": start_unix.map(|start| (now_unix - start).max(0)),
        "cgroup": cgroup,
        "interesting_env": selective_env(pid),
        "memfd": proc_has_memfd(pid),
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
