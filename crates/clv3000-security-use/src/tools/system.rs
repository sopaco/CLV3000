//! 包完整性校验：调用系统包管理器的只读校验模式（固定参数、无 shell）。

use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn run_with_timeout(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(i32, String, String, bool), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", program.display()))?;
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "cannot capture stdout".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "cannot capture stderr".to_string())?;
    let stdout_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let started = Instant::now();
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(error) => {
                let _ = child.kill();
                return Err(format!("cannot wait for {}: {error}", program.display()));
            }
        }
    }
    let exit = child
        .try_wait()
        .ok()
        .flatten()
        .and_then(|status| status.code())
        .unwrap_or(-1);
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok((
        exit,
        String::from_utf8_lossy(&stdout).to_string(),
        String::from_utf8_lossy(&stderr).to_string(),
        timed_out,
    ))
}

fn parse_modified_lines(tool: &str, stdout: &str, limit: usize) -> (Vec<Value>, usize, usize) {
    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut conffiles = 0usize;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        // dpkg -V 的 conffile 差异会在标记后带单独的 "c"（如 `??5?????? c /etc/...`）。
        // 用户修改配置文件是正常行为，不算完整性篡改，直接跳过避免误报。
        if tool == "dpkg" && tokens.get(1) == Some(&"c") {
            conffiles += 1;
            continue;
        }
        let path = tokens
            .iter()
            .rev()
            .find(|token| token.starts_with('/'))
            .copied()
            .unwrap_or("");
        let relevant = match tool {
            "dpkg" => trimmed.contains('/') || trimmed.to_ascii_lowercase().contains("missing"),
            "rpm" => trimmed.contains('/'),
            _ => false,
        };
        if !relevant {
            continue;
        }
        total += 1;
        if rows.len() >= limit {
            continue;
        }
        rows.push(json!({
            "path": path,
            "detail": crate::tools::util::truncate(&crate::tools::util::sanitize(trimmed), 300),
        }));
    }
    (rows, total, conffiles)
}

/// 运行 `dpkg -V` 或 `rpm -Va`，返回被修改/缺失的包文件列表。
pub(crate) fn verify_packages() -> Value {
    let mut notes: Vec<String> = Vec::new();
    let candidates: [(&str, &str, &[&str]); 2] = [
        ("dpkg", "/usr/bin/dpkg", &["-V"]),
        ("rpm", "/usr/bin/rpm", &["-Va"]),
    ];
    let Some((tool, program, args)) = candidates
        .iter()
        .find(|(_, program, _)| Path::new(program).is_file())
    else {
        return json!({
            "available": false,
            "modified_total": 0,
            "returned": 0,
            "files": [],
            "coverage": ["no package integrity tool found (dpkg/rpm); package integrity was not verified"],
        });
    };

    match run_with_timeout(Path::new(program), args, Duration::from_secs(180)) {
        Ok((exit, stdout, stderr, timed_out)) => {
            if timed_out {
                notes.push(format!("{tool} verification timed out after 180s"));
            }
            let (rows, total, conffiles) = parse_modified_lines(tool, &stdout, 500);
            if !stderr.trim().is_empty() {
                notes.push(format!(
                    "{tool} stderr: {}",
                    crate::tools::util::truncate(
                        &crate::tools::util::sanitize(stderr.trim()),
                        400
                    )
                ));
            }
            let mut value = json!({
                "available": true,
                "tool": tool,
                "exit_code": exit,
                "timed_out": timed_out,
                "modified_total": total,
                "conffiles_modified": conffiles,
                "returned": rows.len(),
                "truncated": total > rows.len(),
                "files": rows,
            });
            if !notes.is_empty() {
                value["coverage"] = json!(notes);
            }
            value
        }
        Err(error) => json!({
            "available": false,
            "error": error,
            "modified_total": 0,
            "returned": 0,
            "files": [],
            "coverage": [format!("package integrity check failed: {}", crate::tools::util::truncate(&error, 300))],
        }),
    }
}

/// 查询文件属于哪个系统包（`dpkg -S` / `rpm -qf`）。找不到包或工具不可用时
/// 返回 `None`，不阻塞审计主流程。
pub(crate) fn package_owner(path: &str) -> Option<String> {
    let candidates: [(&str, &str, &[&str]); 2] = [
        ("dpkg", "/usr/bin/dpkg", &["-S", path]),
        ("rpm", "/usr/bin/rpm", &["-qf", path]),
    ];
    for (tool, program, args) in candidates {
        if !Path::new(program).is_file() {
            continue;
        }
        let Ok((exit, stdout, _, timed_out)) =
            run_with_timeout(Path::new(program), args, Duration::from_secs(5))
        else {
            continue;
        };
        if timed_out || exit != 0 {
            continue;
        }
        let line = stdout.lines().next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if tool == "dpkg" {
            if let Some((package, _)) = line.split_once(':') {
                return Some(package.trim().to_string());
            }
        }
        return Some(line.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_conffile_differences_are_not_treated_as_tampering() {
        let stdout = "??5?????? c /etc/sudoers\n\
                      ??5??????   /usr/bin/evil\n\
                      missing     /usr/bin/gone\n";
        let (rows, total, conffiles) = parse_modified_lines("dpkg", stdout, 10);
        assert_eq!(conffiles, 1);
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row["path"] != "/etc/sudoers"));
    }
}

/// 汇总后的摘要行。
pub(crate) fn summarize(value: &Value) -> String {
    if value.get("available").and_then(Value::as_bool) == Some(false) {
        return "Package integrity check unavailable".to_string();
    }
    let tool = value.get("tool").and_then(Value::as_str).unwrap_or("package");
    let total = value
        .get("modified_total")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let conffiles = value
        .get("conffiles_modified")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if conffiles > 0 {
        format!(
            "{tool} reported {total} modified/missing file(s) ({conffiles} modified conffile(s) ignored)"
        )
    } else {
        format!("{tool} reported {total} modified/missing file(s)")
    }
}
