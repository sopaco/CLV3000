//! 网络连接视图（Windows / macOS）：调用系统自带的只读网络工具并解析输出，
//! 再把 pid 映射回进程名。
//!
//! - macOS：`lsof -nP -iTCP -iUDP`（带 pid/命令名与状态），不可用时退回 `netstat -an`；
//! - Windows：`netstat -ano`（带 pid）。
//!
//! 只读、不执行 shell；解析函数独立可单测。

use crate::tools::util::{sanitize, truncate};
use serde_json::{Value, json};
use std::process::Command;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RawConn {
    proto: &'static str,
    local: String,
    remote: String,
    state: String,
    pid: Option<u32>,
    command: Option<String>,
    /// 拥有该套接字的用户（lsof 的 USER 列）；netstat 无法提供时为 None。
    user: Option<String>,
}

impl RawConn {
    fn listening(&self) -> bool {
        self.state == "LISTEN"
    }
    fn wildcard(&self) -> bool {
        self.listening()
            && (self.local.starts_with("0.0.0.0:")
                || self.local.starts_with("[::]:")
                || self.local.starts_with("*:")
                || self.local.starts_with(":::"))
    }
    fn loopback(&self) -> bool {
        self.local.starts_with("127.")
            || self.local.starts_with("[::1]:")
            || self.local.starts_with("::1:")
            || self.local.starts_with("localhost:")
    }
}

fn normalize_tcp_state(raw: &str) -> String {
    match raw.trim().to_ascii_uppercase().as_str() {
        "LISTENING" | "LISTEN" => "LISTEN".to_string(),
        "ESTABLISHED" => "ESTABLISHED".to_string(),
        "SYN_SENT" => "SYN_SENT".to_string(),
        "SYN_RECV" | "SYN_RCVD" => "SYN_RECV".to_string(),
        "FIN_WAIT1" | "FIN_WAIT_1" => "FIN_WAIT1".to_string(),
        "FIN_WAIT2" | "FIN_WAIT_2" => "FIN_WAIT2".to_string(),
        "TIME_WAIT" => "TIME_WAIT".to_string(),
        "CLOSE_WAIT" => "CLOSE_WAIT".to_string(),
        "LAST_ACK" => "LAST_ACK".to_string(),
        "CLOSING" => "CLOSING".to_string(),
        "CLOSED" | "CLOSE" => "CLOSE".to_string(),
        other => other.to_string(),
    }
}

/// 把 `127.0.0.1.8080` / `::1.8080` / `*.5353` 这类 netstat 形式转成 `addr:port`。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn normalize_netstat_addr(raw: &str) -> String {
    if raw == "*.*" || raw == "*:*" {
        return raw.replace('.', ":").to_string();
    }
    // 从最后一个 '.' 切出端口（macOS netstat 用点分隔端口）。
    let Some((addr, port)) = raw.rsplit_once('.') else {
        return raw.to_string();
    };
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return raw.to_string();
    }
    if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

/// 解析 `netstat -ano`（Windows）输出。
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_netstat_windows(text: &str) -> Vec<RawConn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let proto = match fields[0].to_ascii_uppercase().as_str() {
            "TCP" => "tcp",
            "UDP" => "udp",
            _ => continue,
        };
        let (state, pid_raw) = if proto == "tcp" {
            if fields.len() < 5 {
                continue;
            }
            (
                normalize_tcp_state(fields[3]),
                fields[4],
            )
        } else {
            (String::new(), fields[3])
        };
        let Ok(pid) = pid_raw.parse::<u32>() else {
            continue;
        };
        out.push(RawConn {
            proto,
            local: fields[1].to_string(),
            remote: fields[2].to_string(),
            state,
            pid: Some(pid),
            command: None,
            user: None,
        });
    }
    out
}

/// 解析 `lsof -nP -iTCP -iUDP`（macOS）输出。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_lsof_output(text: &str) -> Vec<RawConn> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 9 {
            continue;
        }
        // 找 NODE 列（TCP/UDP/...），它后面紧跟 NAME。
        let Some(node_idx) = tokens
            .iter()
            .position(|t| matches!(t.to_ascii_uppercase().as_str(), "TCP" | "UDP"))
        else {
            continue;
        };
        if node_idx + 1 >= tokens.len() {
            continue;
        }
        let proto = if tokens[node_idx].eq_ignore_ascii_case("tcp") {
            "tcp"
        } else {
            "udp"
        };
        let pid = tokens[1].parse::<u32>().ok();
        let command = Some(tokens[0].to_string());
        // COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
        let user = tokens.get(2).map(|value| sanitize(value));
        let mut name = tokens[node_idx + 1];
        let mut state = String::new();
        if name.contains('(') && !name.contains("->") {
            // 少数 lsof 版本会把状态贴在 NAME 后面。
            if let Some(idx) = name.rfind('(') {
                state = name[idx..].trim_matches(['(', ')']).to_string();
                name = name[..idx].trim();
            }
        } else if let Some(last) = tokens.last()
            && last.starts_with('(')
            && last.ends_with(')')
        {
            state = last.trim_matches(['(', ')']).to_string();
        }
        let (local, remote) = match name.split_once("->") {
            Some((l, r)) => (l.to_string(), r.to_string()),
            None => (name.to_string(), "*:*".to_string()),
        };
        out.push(RawConn {
            proto,
            local: local.clone(),
            remote,
            state: if state.is_empty() {
                String::new()
            } else {
                normalize_tcp_state(&state)
            },
            pid,
            command,
            user,
        });
    }
    out
}

/// 解析 `netstat -an`（macOS）输出（无 pid）。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_netstat_macos(text: &str) -> Vec<RawConn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let proto = match &fields[0][..fields[0].len().min(4)] {
            p if p.starts_with("tcp") => "tcp",
            p if p.starts_with("udp") => "udp",
            _ => continue,
        };
        let state = if proto == "tcp" && fields.len() >= 6 {
            normalize_tcp_state(fields[5])
        } else {
            String::new()
        };
        out.push(RawConn {
            proto,
            local: normalize_netstat_addr(fields[3]),
            remote: normalize_netstat_addr(fields[4]),
            state,
            pid: None,
            command: None,
            user: None,
        });
    }
    out
}

fn run_tool(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}

fn collect_raw() -> Vec<RawConn> {
    #[cfg(target_os = "macos")]
    {
        if let Some(text) = run_tool("lsof", &["-nP", "-iTCP", "-iUDP"]) {
            let parsed = parse_lsof_output(&text);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        let mut out = Vec::new();
        if let Some(text) = run_tool("netstat", &["-an", "-p", "tcp"]) {
            out.extend(parse_netstat_macos(&text));
        }
        if let Some(text) = run_tool("netstat", &["-an", "-p", "udp"]) {
            out.extend(parse_netstat_macos(&text));
        }
        out
    }
    #[cfg(windows)]
    {
        run_tool("netstat", &["-ano"])
            .map(|text| parse_netstat_windows(&text))
            .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Vec::new()
    }
}

pub(crate) fn list_connections(limit: usize) -> Value {
    let raw = collect_raw();
    let total = raw.len();
    let unresolved = raw.iter().filter(|conn| conn.pid.is_none()).count();

    // 只对出现过的 pid 查进程名/可执行路径/所在位置/uid，避免整表加载两次。
    #[cfg(any(target_os = "macos", windows))]
    let need_names: Vec<u32> = raw
        .iter()
        .filter_map(|c| c.pid)
        .filter(|pid| *pid > 0)
        .collect();

    #[cfg(any(target_os = "macos", windows))]
    let names: std::collections::HashMap<u32, (String, Option<String>, bool, Option<String>)> = {
        let temp_roots: Vec<String> = crate::tools::util::temp_dirs()
            .into_iter()
            .map(|path| path.display().to_string())
            .collect();
        let sys = sysinfo::System::new_all();
        let mut map = std::collections::HashMap::new();
        for process in sys.processes().values() {
            let pid = process.pid().as_u32();
            if need_names.contains(&pid) {
                let exe = process
                    .exe()
                    .map(|path| path.to_string_lossy().to_string());
                let in_temp = exe.as_deref().is_some_and(|path| {
                    crate::tools::util::under_any(std::path::Path::new(path), &temp_roots)
                        || path.contains("(deleted)")
                });
                let uid = process.user_id().map(|uid| uid.to_string());
                map.insert(
                    pid,
                    (
                        process.name().to_string_lossy().to_string(),
                        exe,
                        in_temp,
                        uid,
                    ),
                );
            }
        }
        map
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let names: std::collections::HashMap<u32, (String, Option<String>, bool, Option<String>)> =
        std::collections::HashMap::new();

    let rows: Vec<Value> = raw
        .into_iter()
        .take(limit)
        .map(|conn| {
            let info = conn.pid.and_then(|pid| names.get(&pid));
            let uid = info.and_then(|(_, _, _, uid)| uid.clone());
            let processes: Vec<Value> = conn
                .pid
                .map(|pid| {
                    let name = conn
                        .command
                        .clone()
                        .or_else(|| info.map(|(name, _, _, _)| name.clone()))
                        .unwrap_or_else(|| "?".to_string());
                    let exe = info.and_then(|(_, exe, _, _)| exe.clone());
                    let exe_in_temp = info.map(|(_, _, flag, _)| *flag).unwrap_or(false);
                    vec![json!({
                        "pid": pid,
                        "name": sanitize(&name),
                        "exe": exe.map(|path| truncate(&sanitize(&path), 300)),
                        "exe_in_temp": exe_in_temp,
                    })]
                })
                .unwrap_or_default();
            let listening = conn.listening();
            let wildcard_bind = conn.wildcard();
            let loopback = conn.loopback();
            let pid_resolved = conn.pid.is_some();
            json!({
                "proto": conn.proto,
                "local": conn.local,
                "remote": conn.remote,
                "state": conn.state,
                "listening": listening,
                "wildcard_bind": wildcard_bind,
                "loopback": loopback,
                "user": conn.user,
                "uid": uid,
                "inode": Value::Null,
                "pid_resolved": pid_resolved,
                "processes": processes,
            })
        })
        .collect();

    let coverage_gaps: Vec<String> = pid_coverage_gap(unresolved, total).into_iter().collect();
    json!({
        "total": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "pid_resolved_count": total - unresolved,
        "pid_missing_count": unresolved,
        "coverage_gaps": coverage_gaps,
        "connections": rows,
    })
}

/// 网络表无法归属到进程时的显式缺口说明（不给一个空数组让调用方误读为"没问题"）。
fn pid_coverage_gap(unresolved: usize, total: usize) -> Option<String> {
    (unresolved > 0).then(|| {
        format!(
            "{unresolved} of {total} socket(s) have no owning PID (network tool fallback); \
             process-to-socket attribution is incomplete"
        )
    })
}

/// 单个进程的套接字列表（进程 → socket 方向），并标注无法归属的缺口。
///
/// 返回 `{ connections, association, unresolved_sockets, coverage_gaps }`：
/// - `association == "resolved"`：网络表能完整归属到 PID；
/// - `"partial"`：该进程有可归属套接字，但网络表里仍有无法归属的套接字；
/// - `"unavailable"`：网络表整体缺 PID（例如 macOS 回退到 netstat）。
pub(crate) fn connections_for_pid(pid: u32) -> Value {
    let raw = collect_raw();
    let total = raw.len();
    let mut unresolved = 0usize;
    let mut connections = Vec::new();
    for conn in raw {
        match conn.pid {
            Some(owner) if owner == pid => {
                let listening = conn.listening();
                let wildcard_bind = conn.wildcard();
                let loopback = conn.loopback();
                connections.push(json!({
                    "proto": conn.proto,
                    "local": conn.local,
                    "remote": conn.remote,
                    "state": conn.state,
                    "listening": listening,
                    "wildcard_bind": wildcard_bind,
                    "loopback": loopback,
                }));
            }
            Some(_) => {}
            None => unresolved += 1,
        }
    }
    let association = if unresolved == 0 {
        "resolved"
    } else if connections.is_empty() {
        "unavailable"
    } else {
        "partial"
    };
    let coverage_gaps: Vec<String> = pid_coverage_gap(unresolved, total).into_iter().collect();
    json!({
        "connections": connections,
        "association": association,
        "unresolved_sockets": unresolved,
        "coverage_gaps": coverage_gaps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_netstat_tcp_and_udp() {
        let sample = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234
  TCP    127.0.0.1:5000         127.0.0.1:51234        ESTABLISHED     4321
  TCP    [::]:445               [::]:0                 LISTENING       4
  UDP    0.0.0.0:5353           *:*                                    999
";
        let rows = parse_netstat_windows(sample);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].state, "LISTEN");
        assert!(rows[0].wildcard());
        assert_eq!(rows[0].pid, Some(1234));
        assert_eq!(rows[1].state, "ESTABLISHED");
        assert!(rows[1].loopback());
        assert!(rows[2].wildcard());
        assert_eq!(rows[3].proto, "udp");
        assert!(!rows[3].listening());
        assert_eq!(rows[3].pid, Some(999));
    }

    #[test]
    fn parses_lsof_output_with_pids() {
        let sample = "\
COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    495 alice    8u  IPv4 0x1234abc     0t0  TCP *:49152 (LISTEN)
curl       4242 alice    5u  IPv4 0x5678def     0t0  TCP 127.0.0.1:5000->127.0.0.1:51234 (ESTABLISHED)
mDNSRes    321 alice   12u  IPv6 0x999         0t0  UDP *:5353 
";
        let rows = parse_lsof_output(sample);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].pid, Some(495));
        assert_eq!(rows[0].local, "*:49152");
        assert_eq!(rows[0].state, "LISTEN");
        assert!(rows[0].wildcard());
        assert_eq!(rows[0].command.as_deref(), Some("rapportd"));
        assert_eq!(rows[1].state, "ESTABLISHED");
        assert_eq!(rows[1].remote, "127.0.0.1:51234");
        assert!(rows[1].loopback());
        assert_eq!(rows[1].user.as_deref(), Some("alice"));
        assert_eq!(rows[2].proto, "udp");
        assert!(!rows[2].listening());
    }

    #[test]
    fn pid_coverage_gap_is_explicit_when_pids_are_missing() {
        assert!(pid_coverage_gap(0, 12).is_none());
        let gap = pid_coverage_gap(3, 12).expect("gap text");
        assert!(gap.contains("3 of 12"), "{gap}");
        assert!(gap.contains("no owning PID"), "{gap}");
    }

    #[test]
    fn parses_macos_netstat_addresses() {
        let sample = "\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)    
tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN     
tcp6       0      0  ::1.8080               *.*                    LISTEN     
udp4       0      0  *.5353                 *.*                               
";
        let rows = parse_netstat_macos(sample);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].local, "127.0.0.1:8080");
        assert_eq!(rows[0].state, "LISTEN");
        assert!(rows[0].loopback());
        assert_eq!(rows[1].local, "[::1]:8080");
        assert!(rows[1].loopback());
        assert_eq!(rows[2].proto, "udp");
        assert_eq!(rows[2].local, "*:5353");
    }
}
