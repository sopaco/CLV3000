//! 工具实现共用的小工具：JSON 参数提取、输出截断、脱敏与路径策略。

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// 单条文本证据/输出的最大长度。
///
/// 主流推理模型上下文都在 300K 以上，单条截断过短会把关键证据切掉；
/// 这里放宽到 4K 字符，同时仍保留总量上限避免极端输出撑爆上下文。
pub(crate) const MAX_TEXT: usize = 8_000;

pub(crate) fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim)
}

pub(crate) fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            .or_else(|| v.as_f64().map(|f| f as u64))
    })
}

pub(crate) fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

/// 截断到 `max` 个字符（按字符而不是字节，避免切坏 UTF-8）。
pub(crate) fn truncate(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, ch) in text.chars().enumerate() {
        if i >= max {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// 工具统一用 `{"error": ...}` 返回可恢复错误：模型看得到、可以换参数重试，
/// 同时不会把整次 run 打断成失败。
pub(crate) fn error(message: impl Into<String>) -> Value {
    json!({ "error": message.into() })
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// 把用户/模型给的路径规范成绝对路径，不做 canonicalize（避免符号链接被解析到
/// 意外位置后绕过策略判断）。
pub(crate) fn absolute(path: &str) -> Result<PathBuf, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("path is empty".to_string());
    }
    if path.contains('\0') {
        return Err("path contains a NUL byte".to_string());
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
    Ok(cwd.join(p))
}

/// 用于「忽略/隔离路径」比较的规范化形式：解析符号链接、去掉末尾斜杠。
/// 解析失败（路径已不存在）时退化为字面裁剪，仍然比裸字符串比较稳。
pub(crate) fn normalize_path_for_match(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let candidate = Path::new(trimmed);
    let resolved = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    let mut out = resolved.to_string_lossy().to_string();
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// 只接受真正的普通文件（不跟随符号链接指向目录/设备）。
pub(crate) fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

/// 是否属于 CLV3000 自身安装产物：这些路径是宿主安全产品的一部分，
/// 正常升级会重写它们，不应被当成入侵 finding（可写入摘要提示）。
pub(crate) fn is_clv3000_artifact(path: &str) -> bool {
    let path = path.trim();
    if path.is_empty() {
        return false;
    }
    const PREFIXES: [&str; 9] = [
        "/usr/bin/clv3000",
        "/usr/sbin/clv3000",
        "/usr/local/bin/clv3000",
        "/usr/lib/clv3000/",
        "/etc/clv3000/",
        "/etc/systemd/system/clv3000-",
        "/usr/lib/systemd/system/clv3000-",
        "/var/log/clv3000/",
        "/var/lib/clv3000/",
    ];
    if PREFIXES.iter().any(|prefix| path.starts_with(prefix)) {
        return true;
    }
    path.ends_with("/clv3000-agent.desktop")
        || path.contains("/.config/autostart/clv3000")
        || path == "/etc/resolv.conf.clv3000.bak"
}

/// 模型建议「永久删除」或「隔离」时不允许落在这些目录：移走系统文件比留下
/// 可疑文件更糟。命中时动作会被清空为 `none`（不再降级成另一种破坏性动作）。
pub(crate) fn protected_from_delete(path: &Path) -> bool {
    let s = path.to_string_lossy();
    const ROOTS: [&str; 12] = [
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/boot/",
        "/etc/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/var/lib/",
        "/snap/",
    ];
    if ROOTS.iter().any(|root| s.starts_with(root)) {
        return true;
    }
    matches!(
        s.as_ref(),
        "/usr"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/boot"
            | "/etc"
            | "/proc"
            | "/sys"
            | "/dev"
    )
}

/// 最近的扫描/审计输出里把控制字符换成空格，并脱敏疑似凭据。
pub(crate) fn sanitize(text: &str) -> String {
    redact_secrets(text)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// 敏感键名关键词：命中后把等号右侧的值替换为 `[REDACTED]`。
const SECRET_KEY_HINTS: [&str; 14] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "secret_key",
    "credential",
    "auth",
    "private_key",
    "cookie",
];

fn looks_sensitive_key(raw: &str) -> bool {
    let lower = raw.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 80 {
        return false;
    }
    SECRET_KEY_HINTS.iter().any(|hint| lower.contains(hint))
}

fn redact_line(line: &str) -> String {
    // 1) KEY=VALUE / Environment="KEY=VALUE" 这类赋值。
    let mut owned = line.to_string();
    if let Some(eq) = owned.find('=') {
        let left = &owned[..eq];
        let key = left
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .rsplit(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .next()
            .unwrap_or("");
        if looks_sensitive_key(key) {
            let value = &owned[eq + 1..];
            let trailing_quote = value.trim_end().ends_with('"') || value.trim_end().ends_with('\'');
            let trailing = value
                .chars()
                .rev()
                .take_while(|c| c.is_whitespace() || *c == '"' || *c == '\'')
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            let replacement = if trailing_quote {
                format!("[REDACTED]{}", trailing)
            } else if trailing.is_empty() {
                "[REDACTED]".to_string()
            } else {
                format!("[REDACTED]{}", trailing)
            };
            owned = format!("{}{}", &owned[..=eq], replacement);
        }
    }

    // 2) Authorization: Bearer <token>
    let lower = owned.to_ascii_lowercase();
    if let Some(index) = lower.find("bearer ") {
        let start = index + "bearer ".len();
        let end = owned[start..]
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .map(|offset| start + offset)
            .unwrap_or(owned.len());
        if end > start {
            owned.replace_range(start..end, "[REDACTED]");
        }
    }

    // 3) 常见 CLI 参数 --password VALUE / --token=VALUE。
    for hint in SECRET_KEY_HINTS {
        for prefix in [format!("--{hint}"), format!("--{}", hint.replace('_', "-"))] {
            let lower_now = owned.to_ascii_lowercase();
            if let Some(index) = lower_now.find(&prefix) {
                let after = index + prefix.len();
                let rest = &owned[after..];
                if rest.starts_with('=') {
                    let value_start = after + 1;
                    let value_end = owned[value_start..]
                        .find(|c: char| c.is_whitespace())
                        .map(|offset| value_start + offset)
                        .unwrap_or(owned.len());
                    if value_end > value_start {
                        owned.replace_range(value_start..value_end, "[REDACTED]");
                    }
                } else if rest.starts_with(' ') {
                    let value_start = after + 1;
                    let value_end = owned[value_start..]
                        .find(|c: char| c.is_whitespace())
                        .map(|offset| value_start + offset)
                        .unwrap_or(owned.len());
                    if value_end > value_start && !owned[value_start..].starts_with('-') {
                        owned.replace_range(value_start..value_end, "[REDACTED]");
                    }
                }
            }
        }
    }

    // 4) 裸露的 sk-/ghp_/xoxb- 风格令牌。
    for marker in ["sk-", "ghp_", "xoxb-", "AKIA"] {
        let mut search_from = 0;
        while let Some(rel) = owned[search_from..].find(marker) {
            let start = search_from + rel;
            let boundary_ok = start == 0
                || !owned[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric());
            let token_end = owned[start..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .map(|offset| start + offset)
                .unwrap_or(owned.len());
            if boundary_ok && token_end - start > marker.len() + 4 {
                owned.replace_range(start..token_end, "[REDACTED]");
                search_from = start + "[REDACTED]".len();
            } else {
                search_from = start + marker.len();
            }
        }
    }

    owned
}

/// 对文本做凭据脱敏：赋值、Bearer、CLI 参数、常见令牌格式与 PEM 私钥块。
pub(crate) fn redact_secrets(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(text.len());
    let mut in_private_key = false;
    for line in text.split_inclusive('\n') {
        let has_newline = line.ends_with('\n');
        let body = if has_newline {
            &line[..line.len() - 1]
        } else {
            line
        };
        let upper = body.to_ascii_uppercase();
        if !in_private_key && upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY") {
            in_private_key = true;
            out.push_str("[REDACTED PRIVATE KEY BLOCK]");
            if has_newline {
                out.push('\n');
            }
            continue;
        }
        if in_private_key {
            if upper.contains("-----END") && upper.contains("PRIVATE KEY") {
                in_private_key = false;
            }
            if has_newline {
                out.push('\n');
            }
            continue;
        }
        out.push_str(&redact_line(body));
        if has_newline {
            out.push('\n');
        }
    }
    out
}

/// 当前有效用户 id：用于提示"非 root 覆盖范围有限"。
pub(crate) fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_is_protected_for_system_roots() {
        assert!(protected_from_delete(Path::new("/etc/profile.d/x.sh")));
        assert!(protected_from_delete(Path::new("/usr/bin/ls")));
        assert!(!protected_from_delete(Path::new("/tmp/dropper.sh")));
        assert!(!protected_from_delete(Path::new("/home/u/.local/bin/tool")));
    }

    #[test]
    fn redacts_common_credential_shapes() {
        let text = "TOKEN=abc123\npassword = hunter2\nAuthorization: Bearer eyJabc\n\
                    --api-key=sk-1234567890abcdef\nkey sk-abcdefghijklmnop";
        let redacted = redact_secrets(text);
        assert!(!redacted.contains("abc123"), "{redacted}");
        assert!(!redacted.contains("hunter2"), "{redacted}");
        assert!(!redacted.contains("eyJabc"), "{redacted}");
        assert!(!redacted.contains("sk-1234567890abcdef"), "{redacted}");
        assert!(!redacted.contains("sk-abcdefghijklmnop"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
    }

    #[test]
    fn redacts_private_key_blocks() {
        let text = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2E\n-----END OPENSSH PRIVATE KEY-----\nafter";
        let redacted = redact_secrets(text);
        assert!(!redacted.contains("AAAAB3NzaC1yc2E"), "{redacted}");
        assert!(redacted.contains("before"));
        assert!(redacted.contains("after"));
    }

    #[test]
    fn normalizes_paths_for_matching() {
        assert_eq!(normalize_path_for_match("/tmp/"), "/tmp");
        assert_eq!(normalize_path_for_match(""), "/");
    }
}
