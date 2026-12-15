//! 工具实现共用的小工具：JSON 参数提取、输出截断、路径策略。

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// 单条文本证据/输出的最大长度，避免把整个 `/proc` 塞回模型上下文。
pub(crate) const MAX_TEXT: usize = 1_500;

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

/// 只读文本文件的允许范围：系统配置、用户配置、日志与 `/proc` 概况。
///
/// 不做成"任意文件可读"是刻意的：模型一旦被诱导去读 `~/.ssh/id_*` 或浏览器
/// Cookie，就会把密钥送进推理端点。工具只提供安全审计需要的配置面。
pub(crate) fn text_read_allowed(path: &Path) -> bool {
    let s = path.to_string_lossy();
    // 明确拒绝密钥/影子口令类文件：审计不需要它们，而一旦被提示注入诱导读取，
    // 内容就会被送到推理端点。`/etc` 的其它配置仍然允许。
    const DENY: [&str; 6] = [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/ssl/private/",
        "/etc/ssh/ssh_host_",
        "/etc/pki/private/",
        "/etc/clamav/",
    ];
    if DENY.iter().any(|deny| s.starts_with(deny)) {
        return false;
    }
    const SYSTEM_ROOTS: [&str; 9] = [
        "/etc/",
        "/var/log/",
        "/var/spool/cron/",
        "/usr/lib/systemd/",
        "/usr/local/etc/",
        "/proc/",
        "/sys/",
        "/tmp/",
        "/dev/shm/",
    ];
    if SYSTEM_ROOTS.iter().any(|root| s.starts_with(root)) {
        return true;
    }
    if let Some(home) = home_dir() {
        let home = home.to_string_lossy().to_string();
        if s.starts_with(&home) {
            // shell 启动文件：逐个精确匹配（避免把整个家目录当成可读）。
            const USER_FILES: [&str; 5] = [
                "/.bashrc",
                "/.bash_profile",
                "/.profile",
                "/.zshrc",
                "/.zprofile",
            ];
            if USER_FILES.iter().any(|file| s == format!("{home}{file}")) {
                return true;
            }
            // 只放行配置与用户级可执行目录；下载/文档目录不在此列。
            const USER_DIRS: [&str; 2] = ["/.config/", "/.local/bin/"];
            if USER_DIRS
                .iter()
                .any(|dir| s.starts_with(&format!("{home}{dir}")))
            {
                return true;
            }
            // `.ssh` 只读 authorized_keys / known_hosts / config，私钥不进入推理端点。
            const SSH_FILES: [&str; 3] = ["authorized_keys", "known_hosts", "config"];
            if let Some(name) = s.strip_prefix(&format!("{home}/.ssh/"))
                && !name.contains('/')
                && SSH_FILES.contains(&name)
            {
                return true;
            }
        }
    }
    false
}

/// 模型建议「永久删除」时不允许落在这些目录：删掉系统文件比留下可疑文件更糟。
/// 命中的建议会被降级为隔离（可恢复）。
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

/// 最近的扫描/审计输出里把控制字符换成空格，避免污染 JSON 展示。
pub(crate) fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_read_denies_secret_material_but_allows_configs() {
        assert!(!text_read_allowed(Path::new("/etc/shadow")));
        assert!(!text_read_allowed(Path::new("/etc/gshadow")));
        assert!(!text_read_allowed(Path::new("/etc/ssl/private/server.key")));
        assert!(text_read_allowed(Path::new("/etc/crontab")));
        assert!(text_read_allowed(Path::new("/etc/profile.d/x.sh")));
    }

    #[test]
    fn delete_is_protected_for_system_roots() {
        assert!(protected_from_delete(Path::new("/etc/profile.d/x.sh")));
        assert!(protected_from_delete(Path::new("/usr/bin/ls")));
        assert!(!protected_from_delete(Path::new("/tmp/dropper.sh")));
        assert!(!protected_from_delete(Path::new("/home/u/.local/bin/tool")));
    }
}
