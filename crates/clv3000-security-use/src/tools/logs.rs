//! 登录/认证/特权日志摘要：只读尾部若干 KB，提取与入侵排查相关的行。

use crate::tools::util::{arg_u64, sanitize, truncate};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const LOG_FILES: [&str; 18] = [
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/kern.log",
    "/var/log/cron",
    "/var/log/sudo.log",
    "/var/log/audit/audit.log",
    "/var/log/dpkg.log",
    "/var/log/apt/history.log",
    "/var/log/fail2ban.log",
    "/var/log/ufw.log",
    "/var/log/mail.log",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
    "/var/log/apache2/access.log",
    "/var/log/apache2/error.log",
    "/var/log/vsftpd.log",
];

const TAIL_BYTES: u64 = 2 * 1024 * 1024;

fn is_interesting_line(line: &str) -> bool {
    const PATTERNS: [&str; 24] = [
        "failed password",
        "invalid user",
        "authentication failure",
        "accepted password",
        "accepted publickey",
        "session opened",
        "session closed",
        "sudo:",
        "command=",
        " su:",
        "su[",
        "possible break-in",
        "pam_unix",
        "useradd",
        "usermod",
        "userdel",
        "passwd[",
        "chpasswd",
        "groupadd",
        "gpasswd",
        "visudo",
        "crontab",
        "sshd[",
        "refused connect",
    ];
    let lower = line.to_ascii_lowercase();
    PATTERNS.iter().any(|pattern| lower.contains(pattern))
}

fn read_tail(path: &str) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    if len > TAIL_BYTES {
        file.seek(SeekFrom::Start(len - TAIL_BYTES))
            .map_err(|e| e.to_string())?;
    }
    let mut data = Vec::new();
    file.take(TAIL_BYTES)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&data).to_string())
}

/// 汇总最近日志里与认证/提权/账户变更相关的事件。
pub(crate) fn review_logs(args: &Value) -> Value {
    let hours = arg_u64(args, "hours").unwrap_or(168).clamp(1, 2160);
    let limit = arg_u64(args, "limit").unwrap_or(300).clamp(1, 1000) as usize;
    let mut rows: Vec<Value> = Vec::new();
    let mut matched_total = 0usize;
    let mut readable_files = 0usize;
    let mut notes: Vec<String> = Vec::new();

    for path in LOG_FILES {
        match read_tail(path) {
            Ok(text) => {
                readable_files += 1;
                let mut lines = text.lines();
                // 若从中间截断，第一行可能不完整：跳过第一行（除非文件很小）。
                if text.len() as u64 >= TAIL_BYTES {
                    lines.next();
                }
                for line in lines {
                    if !is_interesting_line(line) {
                        continue;
                    }
                    matched_total += 1;
                    if rows.len() >= limit {
                        continue;
                    }
                    rows.push(json!({
                        "file": path,
                        "line": truncate(&sanitize(line), 500),
                    }));
                }
            }
            Err(error) => {
                if error.contains("Permission denied") {
                    notes.push(format!("{path}: permission denied"));
                }
            }
        }
    }

    if readable_files == 0 {
        notes.push(
            "no readable login/system logs were found in /var/log (run as root or check syslog configuration)"
                .to_string(),
        );
    }
    let mut value = json!({
        "hours_considered": hours,
        "readable_files": readable_files,
        "matched_total": matched_total,
        "returned": rows.len(),
        "truncated": matched_total > rows.len(),
        "events": rows,
    });
    if !notes.is_empty() {
        value["coverage"] = json!(notes);
    }
    value
}
