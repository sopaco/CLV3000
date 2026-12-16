//! 工具实现共用的小工具：JSON 参数提取、输出截断、路径策略。
//!
//! 路径允许清单按平台区分（macOS / Windows）：系统配置、用户配置、日志与
//! 临时目录，尽量只开放安全审计需要的面，避免把密钥类文件送进推理端点。

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// 单条文本证据/输出的最大长度，避免把整个系统信息塞回模型上下文。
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
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// 供跨模块做路径相等性比较的规范化形式（Windows 小写+统一分隔符；macOS 小写）。
pub(crate) fn normalize_for_compare(path: &str) -> String {
    norm(path.trim())
}

/// 路径字符串规范化：Windows 下统一小写、统一分隔符并去掉 `\\?\` 前缀，
/// 便于做前缀比较；其它平台保持原样。
fn norm(path: &str) -> String {
    #[cfg(windows)]
    {
        let lower = path.replace('/', "\\").to_ascii_lowercase();
        lower.strip_prefix("\\\\?\\").unwrap_or(&lower).to_string()
    }
    #[cfg(target_os = "macos")]
    {
        // macOS 默认文件系统大小写不敏感（/System 与 /system 是同一个目录），
        // 白名单与黑名单都按小写比较，否则 /System/Library 这类路径会漏判。
        path.to_ascii_lowercase()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.to_string()
    }
}

/// `candidate` 是否等于 `root` 或位于其下（分量级，不是字符串前缀：`/tmpfoo`
/// 不属于 `/tmp`）。
pub(crate) fn under(candidate: &Path, root: &str) -> bool {
    let cand = norm(&candidate.to_string_lossy());
    let root = norm(root);
    if root.is_empty() {
        return false;
    }
    let root_trimmed = root.trim_end_matches(['/', '\\']);
    if cand == root_trimmed || cand == root {
        return true;
    }
    cand.starts_with(&format!("{root_trimmed}/")) || cand.starts_with(&format!("{root_trimmed}\\"))
}

pub(crate) fn under_any(candidate: &Path, roots: &[String]) -> bool {
    roots.iter().any(|root| under(candidate, root))
}

/// 跨平台"绝对路径"判定：Unix 以 `/` 开头；Windows 盘符/UNC 绝对路径，另外接受
/// 以 `/` 或 `\` 开头的根路径（模型常给 `/tmp/x` 这类写法）。
pub(crate) fn is_absolute_audit_path(path: &str) -> bool {
    let p = path.trim();
    if p.is_empty() {
        return false;
    }
    p.starts_with('/') || p.starts_with('\\') || Path::new(p).is_absolute()
}

/// 文件动作允许的路径：只接受显式绝对路径（`~`/`~/` 会展开到家目录），
/// 绝不按进程 CWD 解析相对路径。
pub(crate) fn explicit_absolute(path: &str) -> Option<PathBuf> {
    let path = path.trim();
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    if path == "~" || path.starts_with("~/") || path.starts_with("~\\") {
        let home = home_dir()?;
        let rest = path.trim_start_matches('~').trim_start_matches(['/', '\\']);
        return Some(if rest.is_empty() { home } else { home.join(rest) });
    }
    if is_absolute_audit_path(path) {
        return Some(PathBuf::from(path));
    }
    None
}

/// 路径字符串规范化比较（Windows/macOS 大小写与分隔符不敏感，忽略末尾分隔符）。
pub(crate) fn same_path(a: &str, b: &str) -> bool {
    let a = norm(a.trim());
    let b = norm(b.trim());
    a.trim_end_matches(['/', '\\']) == b.trim_end_matches(['/', '\\'])
}

/// 把用户/模型给的路径规范成绝对路径，不做 canonicalize（避免符号链接被解析到
/// 意外位置后绕过策略判断）。支持 `~` / `~/` 前缀（AI 模型经常这样写家目录）。
pub(crate) fn absolute_path(path: &str) -> Result<PathBuf, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("path is empty".to_string());
    }
    if path.contains('\0') {
        return Err("path contains a NUL byte".to_string());
    }
    if path == "~" || path.starts_with("~/") || path.starts_with("~\\") {
        if let Some(home) = home_dir() {
            let rest = path.trim_start_matches('~').trim_start_matches(['/', '\\']);
            return Ok(if rest.is_empty() {
                home
            } else {
                home.join(rest)
            });
        }
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
    Ok(cwd.join(p))
}

/// 用户的临时目录候选（基线快照与"最近文件"用）。
pub(crate) fn temp_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        for key in ["TEMP", "TMP"] {
            if let Some(v) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                let p = PathBuf::from(v);
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
        if let Some(windir) = std::env::var_os("WINDIR").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(windir).join("Temp"));
        }
        dirs.push(PathBuf::from(r"C:\Users\Public"));
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/tmp"));
        dirs.push(PathBuf::from("/var/tmp"));
        dirs.push(PathBuf::from("/private/tmp"));
        dirs.push(PathBuf::from("/private/var/tmp"));
        // macOS 的 std::env::temp_dir() 是 /var/folders/.../T（$TMPDIR）；
        // 用户临时目录里的可疑文件同样属于审计面。
        let env_temp = std::env::temp_dir();
        if !env_temp.as_os_str().is_empty() && !dirs.contains(&env_temp) {
            dirs.push(env_temp);
        }
    }
    dirs
}

fn roots_hit(s: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| {
        let root = root.trim_end_matches(['/', '\\']);
        !root.is_empty()
            && (s == root
                || s.starts_with(&format!("{root}/"))
                || s.starts_with(&format!("{root}\\")))
    })
}

/// 凭据/密钥材料判定（用于 `inspect_file` 的 `credential_material` 标记，
/// 不再作为读取门禁）。
pub(crate) fn is_secret_material_path(path: &Path) -> bool {
    is_secret_material(&norm(&path.to_string_lossy()))
}

/// 凭据/密钥类文件（仅标记，不拦截）。
fn is_secret_material(s: &str) -> bool {
    if super::redact::is_credential_path(s) {
        return true;
    }
    const DENY_FRAGMENTS: [&str; 9] = [
        "/etc/shadow",
        "/etc/master.passwd",
        "/etc/gshadow",
        "/etc/ssl/private/",
        "/etc/ssh/ssh_host_",
        "/private/etc/master.passwd",
        "/microsoft/credentials/",
        "/microsoft/protect/",
        "\\microsoft\\credentials\\",
    ];
    if DENY_FRAGMENTS.iter().any(|deny| s.contains(deny)) {
        return true;
    }
    // 浏览器/系统密钥库与 SSH 私钥。
    if s.contains("/keychains/")
        || s.contains("/login.keychain")
        || s.contains("\\.ssh\\id_")
        || s.contains("/.ssh/id_")
        || s.ends_with(".keychain-db")
    {
        return true;
    }
    // `.ssh/` 里只放行 authorized_keys / known_hosts / config；其余按凭据处理。
    for sep in ['/', '\\'] {
        let prefix = format!("{sep}.ssh{sep}");
        if let Some(rest) = s.split(&prefix).nth(1) {
            let name = rest.split(sep).next().unwrap_or("");
            if !matches!(name, "authorized_keys" | "known_hosts" | "config") {
                return true;
            }
        }
    }
    // Windows SAM / SYSTEM 注册表 hive。
    if s.contains("\\windows\\system32\\config\\sam")
        || s.contains("\\windows\\system32\\config\\system")
        || s.contains("\\windows\\system32\\config\\security")
    {
        return true;
    }
    false
}

#[cfg(windows)]
fn env_roots(vars: &[&str]) -> Vec<String> {
    vars.iter()
        .filter_map(|key| std::env::var_os(key).filter(|v| !v.is_empty()))
        .map(|v| norm(&PathBuf::from(v).to_string_lossy()))
        .collect()
}

/// 模型建议「永久删除」时不允许落在这些位置：删掉系统文件比留下可疑文件更糟。
/// 命中的建议会被降级为隔离（可恢复）。
pub(crate) fn protected_from_delete(path: &Path) -> bool {
    let s = norm(&path.to_string_lossy());
    #[cfg(windows)]
    {
        let roots = windows_protected_roots();
        if roots_hit(&s, &roots) {
            return true;
        }
        // 盘符根目录（`c:\`、`d:` 之类）本身不允许删。
        let trimmed = s.trim_end_matches('\\');
        return trimmed.len() <= 2 && trimmed.ends_with(':');
    }
    #[cfg(not(windows))]
    {
        const ROOTS: [&str; 14] = [
            "/system",
            "/usr",
            "/bin",
            "/sbin",
            "/library",
            "/applications",
            "/etc",
            "/private/etc",
            "/private/var/db",
            "/private/var/root",
            "/private/var/log",
            "/dev",
            "/cores",
            "/private/var/launchd",
        ];
        if ROOTS.iter().any(|root| roots_hit(&s, &[root.to_string()])) {
            return true;
        }
        matches!(s.as_str(), "/" | "/system" | "/library" | "/applications")
    }
}

#[cfg(windows)]
fn windows_protected_roots() -> Vec<String> {
    let mut roots = env_roots(&[
        "WINDIR",
        "SYSTEMROOT",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
    ]);
    roots.push("c:\\windows".to_string());
    roots.push("c:\\program files".to_string());
    roots.push("c:\\program files (x86)".to_string());
    roots.push("c:\\programdata".to_string());
    roots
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
    fn under_is_component_wise() {
        assert!(under(Path::new("/tmp"), "/tmp"));
        assert!(under(Path::new("/tmp/x/y"), "/tmp"));
        assert!(!under(Path::new("/tmpfoo"), "/tmp"));
        #[cfg(windows)]
        {
            assert!(under(Path::new(r"C:\Temp\a"), r"c:\temp"));
            assert!(!under(Path::new(r"C:\TempX\a"), r"c:\temp"));
        }
    }

    #[test]
    fn secrets_are_marked_but_not_intercepted() {
        // 凭据路径只用于元数据标记（credential_material），不再作为读取门禁；
        // 内容在输出前统一由 redact.rs 脱敏（见 files.rs 的单测）。
        assert!(is_secret_material_path(Path::new("/Users/alice/.ssh/id_rsa")));
        assert!(is_secret_material_path(Path::new("/etc/shadow")));
        assert!(!is_secret_material_path(Path::new("/tmp/dropper.sh")));
    }

    #[test]
    fn delete_is_protected_for_system_roots() {
        assert!(!protected_from_delete(Path::new("/tmp/dropper.sh")));
        #[cfg(not(windows))]
        {
            assert!(protected_from_delete(Path::new("/usr/bin/ls")));
            assert!(protected_from_delete(Path::new(
                "/System/Library/CoreServices/x"
            )));
            assert!(protected_from_delete(Path::new(
                "/Library/LaunchAgents/x.plist"
            )));
            assert!(!protected_from_delete(Path::new("/Users/u/.local/bin/tool")));
        }
        #[cfg(windows)]
        {
            assert!(protected_from_delete(Path::new(
                r"C:\Windows\System32\drivers\etc\hosts"
            )));
            assert!(protected_from_delete(Path::new(
                r"C:\Program Files\App\x.exe"
            )));
            assert!(!protected_from_delete(Path::new(
                r"C:\Users\u\AppData\Temp\x"
            )));
        }
    }
}
