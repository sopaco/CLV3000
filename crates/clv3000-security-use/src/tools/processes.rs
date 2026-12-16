//! 进程与系统概况：基于 sysinfo 的跨平台只读采集（Windows / macOS）。
//!
//! 不读取 Linux 专属的 `/proc`；拿不到的字段（fd 数、内存映射）返回 `null` /
//! 空数组，而不是伪造数据。

use crate::shared::AuditShared;
use crate::tools::redact::redact_text;
use crate::tools::util::{
    MAX_TEXT, arg_u64, error, home_dir, sanitize, temp_dirs, truncate, under_any,
};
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

fn exe_deleted(exe: Option<&str>) -> bool {
    exe.is_some_and(|e| !Path::new(e).exists() || e.contains("(deleted)"))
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

/// 进程列表。默认 120 条，上限 300；按可疑度降序（并列时 pid 升序），
/// 保证截断时先保留最可疑的进程，而不是把它们和新起进程一起挤到窗口外。
pub(crate) fn list_processes(args: &Value) -> Value {
    let limit = arg_u64(args, "limit").unwrap_or(120).clamp(1, 300) as usize;
    let needle = args
        .get("name_contains")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let temp_roots: Vec<String> = temp_dirs()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let writable_roots = user_writable_roots();

    let sys = load_system();
    let mut total = 0usize;
    let mut matched: Vec<(u8, u32, Value)> = Vec::new();
    for process in sys.processes().values() {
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
        let signals = process_signals(exe.as_deref(), &name, &temp_roots, &writable_roots);
        matched.push((
            signals.score,
            pid,
            json!({
                "pid": pid,
                "ppid": ppid,
                "uid": uid_string(process),
                "name": sanitize(&name),
                "state": format!("{:?}", process.status()),
                "exe": exe.as_deref().map(|e| truncate(&sanitize(e), MAX_TEXT)),
                "exe_deleted": signals.exe_deleted,
                "exe_in_temp": signals.in_temp,
                "exe_in_user_writable": signals.in_user_writable,
                "name_mismatch": signals.name_mismatch,
                "suspicious_score": signals.score,
                "cmdline": cmdline.as_deref().map(|c| truncate(&sanitize(&redact_text(c)), 300)),
            }),
        ));
    }
    matched.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let rows: Vec<Value> = matched
        .into_iter()
        .take(limit)
        .map(|(_, _, row)| row)
        .collect();

    json!({
        "total": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "ordered_by": "suspicious_score_desc_then_pid_asc",
        "processes": rows,
    })
}

/// 进程名与可执行文件名是否明显不符（伪装线索）：大小写不敏感，允许前缀
/// 截断（如 "Google Chrome He" 与 Google Chrome Helper）；缺 exe 时不算不符。
fn name_matches_exe(name: &str, exe: Option<&str>) -> bool {
    let Some(exe) = exe else {
        return true;
    };
    let name = name.trim().to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    let stem = Path::new(exe)
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.is_empty() || stem.is_empty() {
        return true;
    }
    name == stem || (name.len() >= 4 && stem.starts_with(name))
}

fn user_writable_roots() -> Vec<String> {
    let mut roots: Vec<String> = temp_dirs()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    if let Some(home) = home_dir() {
        for name in [
            "Downloads",
            "Desktop",
            "Documents",
            "Library/Application Support",
            "AppData/Local/Temp",
            "AppData/Roaming",
        ] {
            roots.push(home.join(name).display().to_string());
        }
    }
    #[cfg(windows)]
    {
        roots.push(r"C:\Users\Public".to_string());
    }
    roots
}

/// 可执行文件的代码签名状态：macOS 走 `codesign`，Windows 走
/// `Get-AuthenticodeSignature`（路径经环境变量传入，避免 PowerShell 注入）。
fn code_signature(exe: Option<&str>) -> Value {
    let Some(exe) = exe else {
        return json!({ "status": "unknown", "detail": "no executable path" });
    };
    #[cfg(target_os = "macos")]
    {
        let verify = std::process::Command::new("codesign")
            .args(["--verify", "--verbose=2"])
            .arg(exe)
            .output();
        match verify {
            Ok(output) if output.status.success() => {
                let detail = std::process::Command::new("codesign")
                    .args(["-dv", "--verbose=2"])
                    .arg(exe)
                    .output()
                    .ok()
                    .map(|out| String::from_utf8_lossy(&out.stderr).to_string())
                    .unwrap_or_default();
                let authorities: Vec<String> = detail
                    .lines()
                    .filter_map(|line| line.trim().strip_prefix("Authority=").map(str::to_string))
                    .take(3)
                    .collect();
                json!({ "status": "valid", "authorities": authorities })
            }
            Ok(output) => json!({
                "status": "unsigned_or_invalid",
                "detail": truncate(
                    &sanitize(&String::from_utf8_lossy(&output.stderr)),
                    200
                ),
            }),
            Err(e) => json!({
                "status": "unknown",
                "detail": format!("codesign unavailable: {e}")
            }),
        }
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$s = Get-AuthenticodeSignature -LiteralPath $env:CLV_SIGN_TARGET; Write-Output ($s.Status.ToString()); if ($s.SignerCertificate) { Write-Output ($s.SignerCertificate.Subject) }",
            ])
            .env("CLV_SIGN_TARGET", exe)
            .output();
        match output {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout);
                let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
                let status = lines.next().unwrap_or("unknown").to_string();
                let signer = lines.next().map(str::to_string);
                json!({ "status": status, "signer": signer })
            }
            Ok(output) => json!({
                "status": "unknown",
                "detail": truncate(
                    &sanitize(&String::from_utf8_lossy(&output.stderr)),
                    200
                ),
            }),
            Err(e) => json!({
                "status": "unknown",
                "detail": format!("powershell unavailable: {e}")
            }),
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = exe;
        json!({
            "status": "unknown",
            "detail": "code signature verification is not available on this platform"
        })
    }
}

/// 可执行文件的危险权限位：(world_writable, setuid)。
fn exe_permission_flags(exe: Option<&str>) -> (bool, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(exe) = exe else {
            return (false, false);
        };
        match std::fs::metadata(exe) {
            Ok(meta) => (meta.mode() & 0o002 != 0, meta.mode() & 0o4000 != 0),
            Err(_) => (false, false),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = exe;
        (false, false)
    }
}

struct ProcessSignals {
    in_temp: bool,
    in_user_writable: bool,
    exe_deleted: bool,
    name_mismatch: bool,
    world_writable: bool,
    setuid: bool,
    score: u8,
}

/// 可疑度评分：临时目录可执行（+3）、已删除可执行（+2）、权限位危险（+2）、
/// 进程名与可执行名不符（+1）。`list_processes` 与 `suspicious_processes` 共用，
/// 保证排序口径与非截断预筛选一致。
fn process_signals(
    exe: Option<&str>,
    name: &str,
    temp_roots: &[String],
    writable_roots: &[String],
) -> ProcessSignals {
    let in_temp = exe
        .is_some_and(|e| under_any(Path::new(e), temp_roots) || e.contains("(deleted)"));
    let in_user_writable = exe.is_some_and(|e| under_any(Path::new(e), writable_roots));
    let deleted = exe_deleted(exe);
    let mismatch = !name_matches_exe(name, exe);
    let (world_writable, setuid) = exe_permission_flags(exe);
    let mut score: u8 = 0;
    if in_temp {
        score = score.saturating_add(3);
    }
    if deleted {
        score = score.saturating_add(2);
    }
    if mismatch {
        score = score.saturating_add(1);
    }
    if world_writable || setuid {
        score = score.saturating_add(2);
    }
    ProcessSignals {
        in_temp,
        in_user_writable,
        exe_deleted: deleted,
        name_mismatch: mismatch,
        world_writable,
        setuid,
        score,
    }
}

/// 预筛选：可执行文件位于临时/用户可写目录、已删除，或具备可疑权限/伪装
/// 特征的进程。按可疑度降序（并列按 pid 升序），避免只按 pid 截断时
/// 真正可疑的进程被无关条目挤出上下文。
pub(crate) fn suspicious_processes(limit: usize) -> Vec<Value> {
    let temp_roots: Vec<String> = temp_dirs()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let writable_roots = user_writable_roots();
    let sys = load_system();
    let mut collect: Vec<(u8, u32, Value)> = Vec::new();
    for process in sys.processes().values() {
        let exe = exe_string(process);
        let name = process.name().to_string_lossy().to_string();
        let signals = process_signals(exe.as_deref(), &name, &temp_roots, &writable_roots);
        if !(signals.in_temp || signals.in_user_writable || signals.exe_deleted) {
            continue;
        }
        let pid = process.pid().as_u32();
        let parent_name = process.parent().and_then(|ppid| {
            sys.processes()
                .get(&ppid)
                .map(|parent| sanitize(&parent.name().to_string_lossy()))
        });
        collect.push((
            signals.score,
            pid,
            json!({
                "pid": pid,
                "ppid": process.parent().map(|p| p.as_u32()),
                "parent_name": parent_name,
                "uid": uid_string(process),
                "name": sanitize(&name),
                "exe": exe.as_deref().map(|e| truncate(&sanitize(e), 300)),
                "cmdline": cmdline_string(process).as_deref().map(|c| truncate(&sanitize(&redact_text(c)), 240)),
                "exe_in_temp": signals.in_temp,
                "exe_deleted": signals.exe_deleted,
                "name_mismatch": signals.name_mismatch,
                "exe_world_writable": signals.world_writable,
                "exe_setuid": signals.setuid,
                "suspicious_score": signals.score,
            }),
        ));
    }
    collect.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    collect
        .into_iter()
        .take(limit)
        .map(|(_, _, row)| row)
        .collect()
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

    let temp_roots: Vec<String> = temp_dirs()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let writable_roots = user_writable_roots();
    let exe_in_temp = exe
        .as_deref()
        .is_some_and(|e| under_any(Path::new(e), &temp_roots) || e.contains("(deleted)"));
    let exe_in_user_writable = exe
        .as_deref()
        .is_some_and(|e| under_any(Path::new(e), &writable_roots));
    let name_mismatch = !name_matches_exe(&name, exe.as_deref());
    let (exe_world_writable, exe_setuid) = exe_permission_flags(exe.as_deref());

    let mut fields: BTreeMap<&str, Value> = BTreeMap::new();
    fields.insert("pid", json!(pid));
    fields.insert("name", json!(sanitize(&name)));
    fields.insert("state", json!(format!("{:?}", process.status())));
    fields.insert("ppid", json!(ppid));
    fields.insert("parent_chain", json!(chain));
    fields.insert("uid", json!(uid_string(process)));
    fields.insert(
        "gid",
        json!(process.group_id().map(|gid| gid.to_string())),
    );
    // `tasks` / `open_files` 只有部分平台提供；null 表示当前平台无法采集，
    // 不是"没有线程/没有打开文件"。
    fields.insert("threads", json!(process.tasks().map(|tasks| tasks.len())));
    fields.insert(
        "session_id",
        json!(process.session_id().map(|sid| sid.as_u32())),
    );
    fields.insert("vm_rss_kb", json!(process.memory() / 1024));
    fields.insert("vm_size_kb", json!(process.virtual_memory() / 1024));
    fields.insert("exe", json!(exe.as_deref().map(|e| truncate(&sanitize(e), MAX_TEXT))));
    fields.insert("exe_deleted", json!(exe_deleted(exe.as_deref())));
    fields.insert("exe_in_temp", json!(exe_in_temp));
    fields.insert("exe_in_user_writable", json!(exe_in_user_writable));
    fields.insert("name_mismatch", json!(name_mismatch));
    fields.insert("exe_world_writable", json!(exe_world_writable));
    fields.insert("exe_setuid", json!(exe_setuid));
    fields.insert("code_signature", code_signature(exe.as_deref()));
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
    fields.insert("open_fds", json!(process.open_files()));
    // socket inode / 内存映射枚举依赖 procfs，在 Windows/macOS 上不可得；
    // 明确返回 null，避免空数组被误读成"没有可疑映射/连接"。
    fields.insert("socket_inodes", Value::Null);
    fields.insert("interesting_maps", Value::Null);
    // 走系统网络工具补齐进程↔套接字关联（进程方向），网络表缺 PID 时
    // 在 `coverage_gaps` 里显式标注缺口，而不是静默返回空连接。
    let sockets = super::network::connections_for_pid(pid);
    fields.insert(
        "network_connections",
        sockets.get("connections").cloned().unwrap_or_else(|| json!([])),
    );
    fields.insert(
        "network_association",
        sockets
            .get("association")
            .cloned()
            .unwrap_or_else(|| json!("unknown")),
    );
    fields.insert(
        "coverage_gaps",
        sockets
            .get("coverage_gaps")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );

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

    #[test]
    fn name_mismatch_detects_masquerading_process_names() {
        assert!(name_matches_exe("Finder", Some("/tmp/Finder")));
        assert!(name_matches_exe("Finder", Some("/Applications/Finder.app/Contents/MacOS/Finder")));
        assert!(!name_matches_exe("Finder", Some("/tmp/evil")));
        assert!(!name_matches_exe("svchost.exe", Some(r"C:\Users\Public\dropper.exe")));
        assert!(name_matches_exe("anything", None));
    }

    #[test]
    fn inspect_self_reports_enriched_fields() {
        let me = std::process::id();
        let value = inspect_process(me);
        assert!(value.get("error").is_none(), "{value}");
        for key in [
            "gid",
            "threads",
            "open_fds",
            "vm_size_kb",
            "code_signature",
            "exe_in_temp",
            "name_mismatch",
            "network_connections",
            "network_association",
            "coverage_gaps",
        ] {
            assert!(value.get(key).is_some(), "missing {key}: {value}");
        }
    }
}
