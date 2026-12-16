//! 网络连接视图：解析 `/proc/net/{tcp,tcp6,udp,udp6}`，并把 socket inode
//! 反查回持有它的进程（`/proc/<pid>/fd` 的 `socket:[inode]`）。
//!
//! 反查是有限额的：一台繁忙机器可能有几万个 fd，全量扫描会拖慢工具并产生
//! 巨大输出，这里只保留前 3 万条 fd、前 2 万个 inode 映射。

use crate::tools::util::{sanitize, truncate};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

fn decode_hex_u32(text: &str, radix: u32) -> Option<u32> {
    u32::from_str_radix(text, radix).ok()
}

/// `0100007F:1F90` → `127.0.0.1:8080`。
fn decode_addr(raw: &str) -> String {
    let Some((addr, port)) = raw.split_once(':') else {
        return raw.to_string();
    };
    let port = decode_hex_u32(port, 16).unwrap_or(0);
    if addr.len() == 8 {
        let Some(value) = decode_hex_u32(addr, 16) else {
            return raw.to_string();
        };
        return format!("{}:{}", Ipv4Addr::from(value.to_le_bytes()), port);
    }
    if addr.len() == 32 {
        let mut bytes = [0u8; 16];
        for (index, chunk) in addr.as_bytes().chunks(8).enumerate() {
            let Ok(text) = std::str::from_utf8(chunk) else {
                return raw.to_string();
            };
            let Some(value) = decode_hex_u32(text, 16) else {
                return raw.to_string();
            };
            bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        return format!("[{}]:{}", Ipv6Addr::from(bytes), port);
    }
    raw.to_string()
}

fn state_name(raw: &str) -> &'static str {
    match raw {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// inode → 持有进程（pid, comm, cmdline）。只保留最早见到的若干条，避免极端情况下爆内存。
fn socket_owners() -> HashMap<String, Vec<(u32, String, String)>> {
    const MAX_FDS: usize = 60_000;
    const MAX_INODES: usize = 40_000;
    let mut owners: HashMap<String, Vec<(u32, String, String)>> = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return owners;
    };
    let mut fds_seen = 0usize;
    for entry in entries.filter_map(Result::ok) {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.filter_map(Result::ok) {
            fds_seen += 1;
            if fds_seen > MAX_FDS || owners.len() > MAX_INODES {
                return owners;
            }
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_string_lossy()
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .map(str::to_string)
            else {
                continue;
            };
            let name = fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "?".to_string());
            let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
                .map(|raw| {
                    raw.split(|b| *b == 0)
                        .filter(|part| !part.is_empty())
                        .map(|part| String::from_utf8_lossy(part).to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let cmdline = if cmdline.trim().is_empty() {
                String::new()
            } else {
                crate::tools::util::truncate(&sanitize(&cmdline), 240)
            };
            owners.entry(inode).or_default().push((pid, name, cmdline));
        }
    }
    owners
}

pub(crate) fn list_connections(limit: usize) -> Value {
    let owners = socket_owners();
    let mut rows = Vec::new();
    let mut total = 0usize;
    for (proto, path) in [
        ("tcp", "/proc/net/tcp"),
        ("tcp6", "/proc/net/tcp6"),
        ("udp", "/proc/net/udp"),
        ("udp6", "/proc/net/udp6"),
    ] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // sl local rem st tx:rx tr:tm retrnsmt uid timeout inode
            if fields.len() < 10 {
                continue;
            }
            total += 1;
            if rows.len() >= limit {
                continue;
            }
            let inode = fields[9];
            let holders = owners.get(inode).cloned().unwrap_or_default();
            let local = decode_addr(fields[1]);
            let remote = decode_addr(fields[2]);
            let state = state_name(fields[3]);
            let listening = state == "LISTEN";
            let loopback = local.starts_with("127.") || local.starts_with("[::1]");
            let wildcard = local.starts_with("0.0.0.0:") || local.starts_with("[::]");
            rows.push(json!({
                "proto": proto,
                "local": local,
                "remote": remote,
                "state": state,
                "listening": listening,
                "wildcard_bind": listening && wildcard,
                "loopback": loopback,
                "uid": fields[7],
                "inode": inode,
                "processes": holders.iter().map(|(pid, name, cmdline)| json!({
                    "pid": pid,
                    "name": sanitize(name),
                    "cmdline": if cmdline.is_empty() { Value::Null } else { json!(cmdline) },
                })).collect::<Vec<_>>(),
            }));
        }
    }

    let (unix_rows, unix_total) = list_unix_connections(&owners, 150);
    json!({
        "total": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "connections": rows,
        "unix_total": unix_total,
        "unix_returned": unix_rows.len(),
        "unix": unix_rows,
    })
}

/// `/proc/net/unix`：只列出带路径（文件系统/抽象命名）的 socket，按 inode 反查进程。
fn list_unix_connections(
    owners: &HashMap<String, Vec<(u32, String, String)>>,
    limit: usize,
) -> (Vec<Value>, usize) {
    let Ok(text) = fs::read_to_string("/proc/net/unix") else {
        return (Vec::new(), 0);
    };
    let mut rows = Vec::new();
    let mut total = 0usize;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 {
            continue;
        }
        let path = fields.get(7).copied().unwrap_or("");
        if path.is_empty() {
            continue;
        }
        total += 1;
        if rows.len() >= limit {
            continue;
        }
        let inode = fields[6];
        let holders = owners.get(inode).cloned().unwrap_or_default();
        rows.push(json!({
            "proto": "unix",
            "path": truncate(&sanitize(path), 300),
            "socket_type": fields[4],
            "state": fields[5],
            "inode": inode,
            "processes": holders.iter().map(|(pid, name, cmdline)| json!({
                "pid": pid,
                "name": sanitize(name),
                "cmdline": if cmdline.is_empty() { Value::Null } else { json!(cmdline) },
            })).collect::<Vec<_>>(),
        }));
    }
    (rows, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_little_endian() {
        assert_eq!(decode_addr("0100007F:1F90"), "127.0.0.1:8080");
        assert_eq!(decode_addr("00000000:0016"), "0.0.0.0:22");
    }

    #[test]
    fn decodes_ipv6_all_zero_and_loopback() {
        assert_eq!(
            decode_addr("00000000000000000000000000000000:0050"),
            "[::]:80"
        );
        // ::1 在每个 32 位分组内按小端存放。
        assert_eq!(
            decode_addr("00000000000000000000000001000000:1F90"),
            "[::1]:8080"
        );
    }
}
