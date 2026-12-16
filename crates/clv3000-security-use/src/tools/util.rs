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

/// 用户可审计面（位置维度）：系统配置、日志、启动项、临时目录、用户配置
/// 目录（含任意一级 dotdir，如 `~/.zeroclaw/`）与常见用户资料目录。
///
/// 位置只是第一层判据：凭据材料由 [`is_secret_material_path`] 另行拦截。
/// `text_read_allowed`、`list_recent_files`、`list_special_files` 共用这同
/// 一份定义，避免"列得出来却读不了"或"换个工具就能读到"的割裂。
pub(crate) fn audit_surface_allows(path: &Path) -> bool {
    audit_surface_allows_norm(&norm(&path.to_string_lossy()))
}

fn audit_surface_allows_norm(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        if roots_hit(s, &windows_surface_roots()) {
            return true;
        }
        if let Some(home) = home_dir() {
            let h = norm(&home.to_string_lossy());
            const USER_FILES: [&str; 11] = [
                "\\.bashrc",
                "\\.bash_profile",
                "\\.profile",
                "\\.zshrc",
                "\\.zprofile",
                "\\.zshenv",
                "\\.zlogin",
                "\\.bash_login",
                "\\.login",
                "\\documents\\windowspowershell\\profile.ps1",
                "\\documents\\powershell\\profile.ps1",
            ];
            if USER_FILES.iter().any(|file| s == format!("{h}{file}")) {
                return true;
            }
            if is_home_dotdir(s, &h, '\\') {
                return true;
            }
            // Windows 启动文件夹（Startup / StartUp）也是用户执行面。
            if s.starts_with(&format!(
                "{h}\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup"
            )) {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        if roots_hit(s, &unix_surface_roots()) {
            return true;
        }
        if let Some(home) = home_dir() {
            let h = norm(&home.to_string_lossy());
            const USER_FILES: [&str; 9] = [
                "/.bashrc",
                "/.bash_profile",
                "/.profile",
                "/.zshrc",
                "/.zprofile",
                "/.zshenv",
                "/.zlogin",
                "/.bash_login",
                "/.login",
            ];
            if USER_FILES.iter().any(|file| s == format!("{h}{file}")) {
                return true;
            }
            const USER_DIRS: [&str; 7] = [
                "/library/launchagents/",
                "/library/launchdaemons/",
                "/library/application support/",
                "/library/preferences/",
                "/downloads/",
                "/desktop/",
                "/documents/",
            ];
            if USER_DIRS
                .iter()
                .any(|dir| s.starts_with(&format!("{h}{dir}")))
            {
                return true;
            }
            // 任意一级用户 dotdir（`.config`/`.local`/`.zeroclaw`/`.ssh`…）都
            // 属于用户配置面；凭据文件会在读取前由 is_secret_material 拦截。
            if is_home_dotdir(s, &h, '/') {
                return true;
            }
        }
        false
    }
}

/// `s` 是否位于 `h` 下的一个一级 dotdir（`h/.<name>/...`）中。
fn is_home_dotdir(s: &str, h: &str, sep: char) -> bool {
    let Some(rest) = s.strip_prefix(&format!("{h}{sep}")) else {
        return false;
    };
    let Some(first) = rest.split(sep).next() else {
        return false;
    };
    first.len() > 1
        && first.starts_with('.')
        && (rest.len() == first.len() || rest[first.len()..].starts_with(sep))
}

/// 只读文本文件的允许范围：位置在审计面内，且不属于凭据材料。
pub(crate) fn text_read_allowed(path: &Path) -> bool {
    let s = norm(&path.to_string_lossy());
    if is_secret_material(&s) {
        return false;
    }
    audit_surface_allows_norm(&s)
}

/// 凭据/密钥材料判定（读取、inspect 预览与列表共用同一口径）。
pub(crate) fn is_secret_material_path(path: &Path) -> bool {
    is_secret_material(&norm(&path.to_string_lossy()))
}

/// 密钥/凭据类文件：审计不需要它们的内容，一旦被读取就会外泄。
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

#[cfg(windows)]
fn windows_surface_roots() -> Vec<String> {
    let mut roots = env_roots(&[
        "WINDIR",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "APPDATA",
        "LOCALAPPDATA",
    ]);
    let mut extra = Vec::new();
    for r in &roots {
        extra.push(format!("{r}\\temp"));
    }
    for r in env_roots(&["SYSTEMROOT", "WINDIR"]) {
        extra.push(format!("{r}\\system32\\drivers\\etc"));
        extra.push(format!("{r}\\system32\\tasks"));
        extra.push(format!("{r}\\tasks"));
    }
    for r in env_roots(&["PROGRAMDATA"]) {
        extra.push(format!(
            "{r}\\microsoft\\windows\\start menu\\programs\\startup"
        ));
    }
    roots.extend(extra);
    roots
}

#[cfg(not(windows))]
fn unix_surface_roots() -> Vec<String> {
    let mut roots: Vec<String> = temp_dirs()
        .into_iter()
        .map(|path| norm(&path.to_string_lossy()))
        .collect();
    for root in [
        "/etc",
        "/private/etc",
        "/var/log",
        "/private/var/log",
        "/var/spool/cron",
        "/private/var/spool/cron",
        "/usr/local",
        "/usr/bin",
        "/usr/sbin",
        "/usr/libexec",
        "/bin",
        "/sbin",
        "/opt",
        "/library",
        "/system/library/launchagents",
        "/system/library/launchdaemons",
        "/var/at",
        "/private/var/at",
        "/etc/emond.d",
        "/private/etc/emond.d",
        "/var/db/launchd.db",
        "/private/var/db/launchd.db",
    ] {
        roots.push(root.to_string());
    }
    roots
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
    fn text_read_denies_secret_material() {
        assert!(!text_read_allowed(Path::new("/Users/alice/.ssh/id_rsa")));
        assert!(!text_read_allowed(Path::new(
            r"C:\Users\alice\AppData\Local\Microsoft\Credentials\ABC"
        )));
        assert!(!text_read_allowed(Path::new("/etc/shadow")));
        assert!(!text_read_allowed(Path::new("/etc/ssl/private/server.key")));
        assert!(!text_read_allowed(Path::new(
            "/Library/Keychains/System.keychain"
        )));
        // .ssh 里除三类白名单文件外一律按凭据处理。
        assert!(!text_read_allowed(Path::new("/Users/alice/.ssh/custom_key")));
    }

    #[test]
    fn user_dotdirs_are_part_of_the_audit_surface() {
        let Some(home) = home_dir() else {
            return;
        };
        let zc = home.join(".zeroclaw/config.json");
        assert!(audit_surface_allows(&home.join(".zeroclaw")));
        assert!(audit_surface_allows(&zc), "user dotdirs must be auditable");
        assert!(text_read_allowed(&zc));
        assert!(text_read_allowed(&home.join(".ssh/authorized_keys")));
        assert!(!text_read_allowed(&home.join(".ssh/id_ed25519")));
        assert!(!text_read_allowed(&home.join(".aws/credentials")));
        // 非 dotdir 的普通用户资料目录也在面内，但凭据仍被拦截。
        assert!(audit_surface_allows(&home.join("Downloads/x.sh")));
    }

    #[cfg(not(windows))]
    #[test]
    fn macos_read_surface_allows_configs() {
        assert!(text_read_allowed(Path::new("/private/etc/hosts")));
        assert!(text_read_allowed(Path::new(
            "/Library/LaunchAgents/x.plist"
        )));
        assert!(text_read_allowed(Path::new("/private/tmp/dropper.sh")));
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
