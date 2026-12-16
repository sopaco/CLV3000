//! 敏感数据脱敏：模型外发之前统一过这一层。
//!
//! 文件系统访问本身不再按路径拦截（可读取凭据文件做元数据/结构判断），
//! 但密钥、令牌、口令这类值不应离开本机：
//! - 内容模式：常见 API key、私钥块、JWT、`password=...`、下划线键名
//!   （`aws_secret_access_key=...`）、命令行口令参数等；
//! - 工具输出在 [`crate::tools::SecurityTool::execute`] 里统一递归脱敏后再回给
//!   模型与 UI；`baseline_snapshot`、findings 文本也走同一套规则。

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

const REDACTED: &str = "[REDACTED]";

struct Rule {
    regex: Regex,
    replacement: &'static str,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    fn rule(pattern: &str, replacement: &'static str) -> Rule {
        Rule {
            regex: Regex::new(pattern).expect("valid redaction regex"),
            replacement,
        }
    }
    vec![
        // PEM 私钥块（多行或单行拼在一起的预览文本都覆盖）。
        rule(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED PRIVATE KEY]",
        ),
        // 没有 END 标记（例如预览被截断）时，从 BEGIN 起全部按密钥材料打码。
        rule(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
            "[REDACTED PRIVATE KEY]",
        ),
        // 常见云/模型/代码托管令牌前缀。
        rule(
            r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}\b",
            "[REDACTED]",
        ),
        rule(
            r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|ya29\.[A-Za-z0-9_-]{20,}|r8_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b",
            REDACTED,
        ),
        rule(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            "[REDACTED JWT]",
        ),
        // Authorization / Bearer 头。
        rule(
            r"(?i)(authorization[ \t]*[:=][ \t]*(?:bearer|basic|token)[ \t]+)([A-Za-z0-9._~+/=-]{8,})",
            "${1}[REDACTED]",
        ),
        rule(
            r"(?i)\b(bearer[ \t]+)([A-Za-z0-9._~+/=-]{16,})",
            "${1}[REDACTED]",
        ),
        // URL 里的 user:password@。
        rule(
            r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)@",
            "${1}[REDACTED]@",
        ),
        // `password = ...` / `"token": "..."` 之类的键值赋值。
        rule(
            r#"(?i)\b(password|passwd|pwd|secret|client[-_]?secret|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?token|access[-_]?token|refresh[-_]?token|token|credential)\b(["']?[ \t]*[:=][ \t]*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;"'<>|&]{4,})"#,
            "${1}${2}[REDACTED]",
        ),
        // 带下划线/前缀的凭据键（如 aws_secret_access_key / db_password / x-auth-token）。
        // `\b` 在 `_` 处不成立，上一类规则覆盖不到这些键名。
        rule(
            r#"(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?token|access[-_]?token|refresh[-_]?token|token|credential)[a-z0-9_.-]*)([ \t]*[:=][ \t]*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;"'<>|&]{4,})"#,
            "${1}${2}[REDACTED]",
        ),
        // 环境变量赋值：AWS_SECRET_ACCESS_KEY=... / GITHUB_TOKEN=...
        rule(
            r#"\b([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)[ \t]*=[ \t]*([^\s;"'&|]+)"#,
            "${1}=[REDACTED]",
        ),
        // 命令行密码/令牌参数：--password xxx / --token=xxx。
        rule(
            r#"(?i)(\s--(?:password|passwd|pass|token|api-key|apikey|secret|auth|access-key|secret-key)(?:=|[ \t]+))([^\s"']+)"#,
            "${1}[REDACTED]",
        ),
        // mysql -pSECRET / sshpass -pSECRET 这类紧贴的 -p 口令。
        rule(r#"(?i)(\s-p)([^\s"']{2,})"#, "${1}[REDACTED]"),
    ]
});

/// 对任意文本做敏感数据替换。保留非敏感内容，只替换密钥/令牌的值。
pub(crate) fn redact_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();
    for rule in RULES.iter() {
        if rule.regex.is_match(&out) {
            out = rule
                .regex
                .replace_all(&out, rule.replacement)
                .into_owned();
        }
    }
    out
}

/// 递归脱敏 JSON 里的所有字符串值（对象键不改）。
pub(crate) fn redact_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            let redacted = redact_text(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_value(item);
            }
        }
        _ => {}
    }
}

/// 该路径是否属于凭据/密钥载体（内容不应离开本机，元数据仍可审计）。
pub(crate) fn is_credential_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    const FRAGMENTS: [&str; 34] = [
        "/.aws/",
        "/.netrc",
        "/.npmrc",
        "/.git-credentials",
        "/.docker/config.json",
        "/.kube/config",
        "/.config/gh/hosts.yml",
        "/.gnupg/",
        "/.ssh/id_",
        "/.ssh/identity",
        "/.config/gcloud/",
        "/.azure/",
        "/.config/op/",
        "/.password-store/",
        "/.local/share/keyrings/",
        "/keychains/",
        "/login.keychain",
        ".keychain-db",
        "/etc/shadow",
        "/etc/master.passwd",
        "/etc/gshadow",
        "/microsoft/credentials/",
        "/microsoft/protect/",
        "/browser/",
        "/cookies",
        "/login data",
        "/local state",
        "/web data",
        "/key4.db",
        "/logins.json",
        "/cert9.db",
        "/places.sqlite",
        "/.config/chromium/",
        "/.config/google-chrome/",
    ];
    if FRAGMENTS.iter().any(|needle| lower.contains(needle)) {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or("");
    if name == "_netrc" || name == ".env" || name.starts_with(".env.") {
        return true;
    }
    // 私钥/证书容器扩展名（仅看文件名后缀，避免误判目录名）。
    if let Some((_, ext)) = name.rsplit_once('.') {
        if matches!(
            ext,
            "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "kdbx" | "ovpn"
        ) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_shapes() {
        let text = "AKIAIOSFODNN7EXAMPLE sk-abcdefghijklmnopqrstuvwxyz \
                    ghp_abcdefghijklmnopqrstuvwxyz0123456789 \
                    api_key = \"supersecret123\" password=hunter2 \
                    Authorization: Bearer abcdefghijklmnopqrstuvwx \
                    mysql://root:toor@127.0.0.1/db \
                    AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let out = redact_text(text);
        for secret in [
            "AKIAIOSFODNN7EXAMPLE",
            "sk-abcdefghijklmnopqrstuvwxyz",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "supersecret123",
            "hunter2",
            "abcdefghijklmnopqrstuvwx",
            "toor",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ] {
            assert!(!out.contains(secret), "secret leaked: {secret}\n{out}");
        }
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_private_key_and_cmdline_flags() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAbbbb\n-----END OPENSSH PRIVATE KEY-----";
        assert!(!redact_text(pem).contains("AAAAbbbb"));
        let cmd = "mysql -pS3cr3tPass -u root --token=tok_abcdef123456";
        let out = redact_text(cmd);
        assert!(!out.contains("S3cr3tPass"), "{out}");
        assert!(!out.contains("tok_abcdef123456"), "{out}");
        // 下划线键名（.aws/credentials 等）也必须脱敏。
        let aws = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = super-secret-value\n";
        let out = redact_text(aws);
        assert!(!out.contains("super-secret-value"), "{out}");
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "{out}");
        assert!(out.contains("aws_secret_access_key = [REDACTED]"), "{out}");
    }

    #[test]
    fn leaves_normal_text_and_paths_alone() {
        let text = "Listing running processes: /usr/local/bin/tool --limit 50";
        assert_eq!(redact_text(text), text);
        assert!(is_credential_path("/Users/alice/.aws/credentials"));
        assert!(is_credential_path(r"C:\Users\alice\.ssh\id_ed25519"));
        assert!(is_credential_path("/Users/a/Library/Application Support/Google/Chrome/Default/Login Data"));
        assert!(!is_credential_path("/Users/alice/Library/LaunchAgents/com.example.plist"));
        assert!(!is_credential_path("/tmp/dropper.sh"));
    }

    #[test]
    fn redacts_json_recursively() {
        let mut value = serde_json::json!({
            "cmdline": "curl --token abcdef123456 https://example.test",
            "nested": { "note": "password=secret123" },
            "count": 3
        });
        redact_value(&mut value);
        let encoded = value.to_string();
        assert!(!encoded.contains("abcdef123456"));
        assert!(!encoded.contains("secret123"));
        assert_eq!(value["count"], 3);
    }
}
