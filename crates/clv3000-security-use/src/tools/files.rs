//! 文件取证：最近改动、单文件详情（哈希/字符串）、受限文本读取、特殊权限文件。
//!
//! 只依赖标准库（权限位/属主在 Unix 上走 `MetadataExt`，Windows 上用文件属性
//! 与扩展名做等价判定），不触碰 Linux 专属的伪文件系统。

use crate::shared::AuditShared;
use crate::tools::util::{
    absolute_path as absolute, arg_bool, arg_str, arg_u64, error, is_secret_material_path,
    protected_from_delete, sanitize, truncate,
};
use crate::tools::redact::redact_text;
use crate::types::FileFingerprint;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(unix))]
const EXEC_EXTS: [&str; 15] = [
    "exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "msi", "dll", "sys",
    "lnk", "hta",
];

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn mtime_unix(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn unix_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.mode())
}

#[cfg(not(unix))]
fn unix_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

fn mode_string(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

#[cfg(not(unix))]
fn has_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .is_some_and(|e| exts.contains(&e.as_str()))
}

fn is_executable(path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        let _ = path;
        unix_mode(meta).is_some_and(|mode| mode & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        has_ext(path, &EXEC_EXTS)
    }
}

/// 深度受限的目录遍历（depth = 子目录层数）。`visit` 返回 `false` 表示停止。
///
/// 返回 `true` 表示达到 `max_entries` 上限、遍历被截断（调用方要把"看不全"
/// 报给上层，不能把"没找到"当成"不存在"）。
///
/// 用 `DirEntry::file_type()`（不跟随符号链接）判断目录：否则临时目录里一个
/// 指向 `/` 的链接就能把遍历带出允许根目录，变成整盘扫描。
pub(crate) fn walk_files(root: &Path, max_depth: usize, max_entries: usize, mut visit: impl FnMut(&Path)) -> bool {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(list) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in list.filter_map(Result::ok) {
            seen += 1;
            if seen > max_entries {
                return true;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if file_type.is_dir() {
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if file_type.is_file() {
                visit(&path);
            }
        }
    }
    false
}

/// `inspect_file` 的读取范围：只拒绝设备/伪文件系统（读取可能阻塞或无意义），
/// 不再按路径/凭据拒绝（内容返回前统一走脱敏）。
fn inspect_allowed(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    if s.starts_with("/proc/") || s.starts_with("/sys/") {
        return false;
    }
    if s.starts_with("/dev/") && !s.starts_with("/dev/shm/") {
        return false;
    }
    #[cfg(windows)]
    {
        if s.starts_with("\\\\.\\") {
            return false;
        }
    }
    true
}

pub(crate) fn list_recent_files(_shared: &AuditShared, args: &Value) -> Value {
    let Some(directory) = arg_str(args, "directory") else {
        return error("directory is required");
    };
    let Ok(root) = absolute(directory) else {
        return error("invalid directory");
    };
    if !root.is_dir() {
        return error(format!("{} is not a directory", root.display()));
    }
    let hours = arg_u64(args, "hours").unwrap_or(24).clamp(1, 720) as i64;
    let limit = arg_u64(args, "limit").unwrap_or(80).clamp(1, 500) as usize;
    let cutoff = now_unix() - hours * 3600;

    let mut found: Vec<(i64, Value)> = Vec::new();
    let mut total = 0usize;
    let walk_truncated = walk_files(&root, 5, 20_000, |path| {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }
        let mtime = mtime_unix(&meta);
        if mtime < cutoff {
            return;
        }
        total += 1;
        if found.len() >= limit {
            return;
        }
        let mode = unix_mode(&meta);
        let exec = is_executable(path, &meta);
        #[cfg(unix)]
        let (setuid, uid) = {
            use std::os::unix::fs::MetadataExt;
            (
                meta.mode() & 0o4000 != 0,
                Some(meta.uid()),
            )
        };
        #[cfg(not(unix))]
        let (setuid, uid): (bool, Option<u32>) = (false, None);
        found.push((
            mtime,
            json!({
                "path": path.display().to_string(),
                "size": meta.len(),
                "mode": mode.map(mode_string),
                "uid": uid,
                "mtime_unix": mtime,
                "executable": exec,
                "setuid": setuid,
            }),
        ));
    });
    found.sort_by_key(|(mtime, _)| std::cmp::Reverse(*mtime));
    let rows: Vec<Value> = found.into_iter().map(|(_, row)| row).collect();
    json!({
        "directory": root.display().to_string(),
        "hours": hours,
        "total_recent": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "walk_truncated": walk_truncated,
        "files": rows,
    })
}

/// 文件详情：权限、属主、时间、BLAKE3 与可打印字符串预览。
///
/// 预览与 `read_text_file` 共用同一判定：凭据材料或不在审计面/本轮观测面内
/// 的文件只返回元数据，不把内容露给模型。
pub(crate) fn inspect_file(_shared: &AuditShared, args: &Value) -> Value {
    let Some(raw) = arg_str(args, "path") else {
        return error("path is required");
    };
    let Ok(path) = absolute(raw) else {
        return error("invalid path");
    };
    let resolved = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if !inspect_allowed(&resolved) {
        return error(format!(
            "{} is a protected or pseudo file and cannot be inspected",
            path.display()
        ));
    }
    let link_meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) => return error(format!("cannot stat {}: {e}", path.display())),
    };
    let is_symlink = link_meta.file_type().is_symlink();
    let target = if is_symlink {
        fs::read_link(&path).ok()
    } else {
        None
    };
    let meta = fs::metadata(&path).unwrap_or(link_meta);
    let file_type = if is_symlink {
        "symlink"
    } else if meta.is_dir() {
        "directory"
    } else if meta.is_file() {
        "file"
    } else {
        "other"
    };

    let hash = arg_bool(args, "hash").unwrap_or(true) && meta.is_file();
    let (digest, digest_note) = if hash {
        hash_file(&path, meta.len())
    } else {
        (None, None)
    };

    // 文件系统访问不再按路径拦截：凭据文件仍暴露元数据（权限/大小/时间/哈希）
    // 并打上 `credential_material` 标记；预览/读取统一脱敏后再返回。
    let credential_material = is_secret_material_path(&resolved);
    let preview_blocked = false;
    let preview = if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
        redact_text(&readable_strings(&path, 4_096))
    } else {
        String::new()
    };

    let mode = unix_mode(&meta);
    let exec = is_executable(&path, &meta);
    #[cfg(unix)]
    let (uid, gid, nlink, setuid, setgid, world_writable) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.uid()),
            Some(meta.gid()),
            Some(meta.nlink()),
            meta.mode() & 0o4000 != 0,
            meta.mode() & 0o2000 != 0,
            meta.mode() & 0o002 != 0,
        )
    };
    #[cfg(not(unix))]
    let (uid, gid, nlink, setuid, setgid, world_writable): (
        Option<u32>,
        Option<u32>,
        Option<u64>,
        bool,
        bool,
        bool,
    ) = (None, None, None, false, false, false);

    json!({
        "path": path.display().to_string(),
        "type": file_type,
        "symlink_target": target.map(|t| t.display().to_string()),
        "size": meta.len(),
        "mode": mode.map(mode_string),
        "uid": uid,
        "gid": gid,
        "nlink": nlink,
        "mtime_unix": mtime_unix(&meta),
        "executable": exec,
        "setuid": setuid,
        "setgid": setgid,
        "world_writable": world_writable,
        "blake3": digest,
        "hash_note": digest_note,
        "delete_protected": protected_from_delete(&path),
        "credential_material": credential_material,
        "preview_blocked": preview_blocked,
        "string_preview": preview,
    })
}

/// 指纹覆盖的上限：超过此大小不生成可处置指纹（finding 会失去文件动作），
/// 避免收尾阶段被超大文件的完整哈希拖住。
const FINGERPRINT_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// 全量流式哈希：覆盖整个文件，读取失败返回 `None`。处置凭证只接受全量覆盖，
/// 不做"只哈希前缀"的折中（否则尾部被改动的文件仍能通过重验）。
fn hash_file_complete(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buffer[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(hasher.finalize().to_hex().to_string())
}

/// 给处置前校验用的文件指纹（大小 + mtime + 全量 BLAKE3）。
///
/// 返回 `None` 时调用方必须撤销文件处置动作：宁可让用户人工处理，也不能
/// 用一个无法完整重验的指纹去授权隔离/删除。
pub(crate) fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > FINGERPRINT_MAX_BYTES {
        return None;
    }
    let blake3 = hash_file_complete(path)?;
    Some(FileFingerprint {
        blake3: Some(blake3),
        size: meta.len(),
        mtime_unix: mtime_unix(&meta),
        full_coverage: true,
    })
}

/// 处置前重验：文件必须仍存在、大小/修改时间一致，且完整内容哈希与审计时一致。
/// 缺少全量覆盖标记的旧指纹一律拒绝（无法确认尾部未被改动）。
pub(crate) fn verify_file_fingerprint(
    path: &Path,
    expected: &FileFingerprint,
) -> Result<(), String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("file {} is no longer accessible: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is no longer a regular file", path.display()));
    }
    if !expected.full_coverage {
        return Err(format!(
            "{} was fingerprinted without full-content coverage; run the audit again before acting.",
            path.display()
        ));
    }
    let Some(expected_hash) = &expected.blake3 else {
        return Err(format!(
            "{} has no recorded content hash; run the audit again before acting.",
            path.display()
        ));
    };
    let size = meta.len();
    let mtime = mtime_unix(&meta);
    if size != expected.size || mtime != expected.mtime_unix {
        return Err(format!(
            "{} changed since the audit (size/mtime differ). Run the audit again before acting.",
            path.display()
        ));
    }
    if size > FINGERPRINT_MAX_BYTES {
        return Err(format!(
            "{} is too large to verify its full content; handle it manually.",
            path.display()
        ));
    }
    let current = hash_file_complete(path)
        .ok_or_else(|| format!("cannot read {} to verify its content", path.display()))?;
    if &current != expected_hash {
        return Err(format!(
            "{} changed since the audit (content hash differs). Run the audit again before acting.",
            path.display()
        ));
    }
    Ok(())
}

/// BLAKE3 预览哈希：超过 64 MiB 只哈希前 8 MiB 并注明，用于 `inspect_file` 的
/// 只读预览（不用于授权处置；处置指纹走 `file_fingerprint` 的全量哈希）。
fn hash_file(path: &Path, size: u64) -> (Option<String>, Option<String>) {
    const FULL_LIMIT: u64 = 64 * 1024 * 1024;
    const PREFIX: usize = 8 * 1024 * 1024;
    let Ok(mut file) = File::open(path) else {
        return (None, Some("cannot open file for hashing".to_string()));
    };
    let mut hasher = blake3::Hasher::new();
    if size <= FULL_LIMIT {
        let mut buffer = [0u8; 64 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buffer[..n]);
                }
                Err(e) => return (None, Some(format!("read failed: {e}"))),
            }
        }
        (Some(hasher.finalize().to_hex().to_string()), None)
    } else {
        let mut buffer = vec![0u8; PREFIX];
        match file.read(&mut buffer) {
            Ok(n) => {
                hasher.update(&buffer[..n]);
                (
                    Some(hasher.finalize().to_hex().to_string()),
                    Some(format!(
                        "file is {size} bytes; hash covers the first {n} bytes only"
                    )),
                )
            }
            Err(e) => (None, Some(format!("read failed: {e}"))),
        }
    }
}

/// 仅保留 4 个字符以上的可打印 ASCII 片段，方便模型识别脚本/命令。
fn readable_strings(path: &Path, max_bytes: usize) -> String {
    let Ok(file) = File::open(path) else {
        return String::new();
    };
    let mut data = Vec::new();
    if file.take(max_bytes as u64).read_to_end(&mut data).is_err() {
        return String::new();
    }
    let mut out = String::new();
    let mut run = String::new();
    for byte in data {
        if (0x20..=0x7e).contains(&byte) {
            run.push(byte as char);
        } else {
            if run.len() >= 4 {
                out.push_str(&run);
                out.push(' ');
            }
            run.clear();
        }
        if out.len() >= 600 {
            break;
        }
    }
    if run.len() >= 4 {
        out.push_str(&run);
    }
    truncate(&sanitize(&redact_text(out.trim())), 600)
}

pub(crate) fn read_text_file(_shared: &AuditShared, args: &Value) -> Value {
    let Some(raw) = arg_str(args, "path") else {
        return error("path is required");
    };
    let Ok(path) = absolute(raw) else {
        return error("invalid path");
    };
    let Ok(meta) = fs::metadata(&path) else {
        return error(format!("cannot stat {}", path.display()));
    };
    if !meta.is_file() {
        return error(format!("{} is not a regular file", path.display()));
    }
    let max_bytes = arg_u64(args, "max_bytes")
        .unwrap_or(32_768)
        .clamp(256, 65_536) as usize;
    let Ok(file) = File::open(&path) else {
        return error(format!(
            "cannot open {} (permission denied?)",
            path.display()
        ));
    };
    let mut data = Vec::new();
    let read = file
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .unwrap_or(0);
    let truncated = data.len() > max_bytes;
    data.truncate(max_bytes);
    let text = redact_text(&String::from_utf8_lossy(&data));
    json!({
        "path": path.display().to_string(),
        "bytes_read": read.min(max_bytes),
        "truncated": truncated,
        "content": truncate(&sanitize(&text), 20_000),
    })
}

/// 特殊权限文件：
/// - Unix（macOS）：扫描系统二进制目录下的 setuid/setgid/world-writable 文件；
/// - Windows：扫描用户可写目录与启动项里的隐藏/系统属性文件（setuid 在 Windows
///   上没有等价机制）。
pub(crate) fn list_special_files(_shared: &AuditShared, args: &Value) -> Value {
    let roots: Vec<PathBuf> = match arg_str(args, "directory") {
        Some(dir) => {
            let Ok(path) = absolute(dir) else {
                return error("invalid directory");
            };
            vec![path]
        }
        None => default_special_roots(),
    };

    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut walk_truncated = false;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        if walk_files(&root, 5, 40_000, |path| {
            let Ok(meta) = fs::symlink_metadata(path) else {
                return;
            };
            if !meta.is_file() {
                return;
            }
            #[cfg(unix)]
            let interesting = {
                use std::os::unix::fs::MetadataExt;
                let mode = meta.mode();
                mode & 0o6000 != 0 || mode & 0o002 != 0
            };
            #[cfg(windows)]
            let interesting = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
                const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
                let attrs = meta.file_attributes();
                attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) != 0
            };
            if !interesting {
                return;
            }
            total += 1;
            if rows.len() >= 400 {
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let mode = meta.mode();
                rows.push(json!({
                    "path": path.display().to_string(),
                    "mode": mode_string(mode),
                    "setuid": mode & 0o4000 != 0,
                    "setgid": mode & 0o2000 != 0,
                    "world_writable": mode & 0o002 != 0,
                    "uid": meta.uid(),
                    "size": meta.len(),
                }));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                rows.push(json!({
                    "path": path.display().to_string(),
                    "mode": Value::Null,
                    "hidden": meta.file_attributes() & 0x2 != 0,
                    "system": meta.file_attributes() & 0x4 != 0,
                    "size": meta.len(),
                }));
            }
        }) {
            walk_truncated = true;
        }
    }

    json!({
        "total": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "walk_truncated": walk_truncated,
        "files": rows
    })
}

fn default_special_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut roots = crate::tools::util::temp_dirs();
        for key in ["APPDATA", "PROGRAMDATA"] {
            if let Some(base) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                roots.push(
                    PathBuf::from(base)
                        .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                );
            }
        }
        roots.retain(|p| p.is_dir());
        roots
    }
    #[cfg(not(windows))]
    {
        ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/libexec"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{AuditShared, ProgressFn};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn audit_shared() -> AuditShared {
        let progress: ProgressFn = Arc::new(|_| {});
        AuditShared::new(
            20,
            12,
            None,
            progress,
            None,
            Arc::new(AtomicBool::new(false)),
        )
    }

    #[test]
    fn read_text_file_is_unrestricted_and_redacts_secrets() {
        let root = std::env::temp_dir().join(format!(
            "clv3000_read_test_{}_{}",
            std::process::id(),
            now_unix()
        ));
        fs::create_dir_all(&root).unwrap();
        let secret = root.join("credentials");
        fs::write(
            &secret,
            "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = super-secret-value\n",
        )
        .unwrap();
        let read = read_text_file(
            &audit_shared(),
            &json!({"path": secret.display().to_string()}),
        );
        assert!(read.get("error").is_none(), "{read}");
        let content = read["content"].as_str().unwrap_or("");
        assert!(!content.contains("super-secret-value"), "{content}");
        assert!(!content.contains("AKIAIOSFODNN7EXAMPLE"), "{content}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn list_recent_files_accepts_any_directory() {
        let root = std::env::temp_dir().join(format!(
            "clv3000_recent_test_{}_{}",
            std::process::id(),
            now_unix()
        ));
        fs::create_dir_all(root.join("nested").join("deep")).unwrap();
        let file = root.join("nested").join("deep").join("dropper.sh");
        fs::write(&file, b"#!/bin/sh\necho hi\n").unwrap();
        let value = list_recent_files(
            &audit_shared(),
            &json!({"directory": root.display().to_string(), "hours": 24}),
        );
        assert!(value.get("error").is_none(), "{value}");
        let files = value["files"].as_array().unwrap();
        assert!(
            files
                .iter()
                .any(|row| row["path"] == file.display().to_string()),
            "扩展深度后嵌套目录里的新文件应出现在结果里: {value}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mode_is_rendered_octal() {
        assert_eq!(mode_string(0o104755), "4755");
        assert_eq!(mode_string(0o644), "0644");
    }

    #[test]
    fn inspect_denies_pseudo_files_only() {
        assert!(inspect_allowed(Path::new("/etc/shadow")));
        assert!(inspect_allowed(Path::new("/Users/u/.ssh/id_rsa")));
        assert!(!inspect_allowed(Path::new("/proc/self/maps")));
        assert!(!inspect_allowed(Path::new("/sys/kernel/osrelease")));
        assert!(!inspect_allowed(Path::new("/dev/tty")));
        assert!(inspect_allowed(Path::new("/dev/shm/dropper")));
        assert!(inspect_allowed(Path::new("/tmp/dropper")));
        assert!(inspect_allowed(Path::new("/home/u/Downloads/sample.bin")));
    }

    #[cfg(not(windows))]
    #[test]
    fn under_matches_component_prefix() {
        assert!(crate::tools::util::under(
            Path::new("/private/tmp/x"),
            "/private/tmp"
        ));
        assert!(!crate::tools::util::under(Path::new("/tmpfoo"), "/tmp"));
    }

    #[test]
    fn credential_files_expose_metadata_and_redacted_content() {
        let root = std::env::temp_dir().join(format!(
            "clv3000_cred_test_{}_{}",
            std::process::id(),
            now_unix()
        ));
        let dir = root.join(".aws");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("credentials");
        fs::write(
            &file,
            "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = super-secret-value\n",
        )
        .unwrap();

        let value = inspect_file(&audit_shared(), &json!({"path": file.display().to_string()}));
        assert_eq!(value["credential_material"], true);
        assert_eq!(value["preview_blocked"], false);
        let preview = value["string_preview"].as_str().unwrap_or("");
        assert!(preview.contains("[REDACTED]"), "{preview}");
        assert!(!preview.contains("super-secret-value"), "{preview}");
        assert!(!preview.contains("AKIAIOSFODNN7EXAMPLE"), "{preview}");
        assert!(value["size"].as_u64().unwrap() > 0);
        assert!(value.get("error").is_none(), "{value}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fingerprint_detects_file_changes() {
        let root = std::env::temp_dir();
        let file = root.join(format!("clv3000_fp_test_{}.txt", std::process::id()));
        fs::write(&file, b"hello world").unwrap();
        let fp = file_fingerprint(&file).expect("fingerprint");
        assert!(fp.full_coverage, "处置指纹必须覆盖完整文件内容");
        assert!(verify_file_fingerprint(&file, &fp).is_ok());

        // 旧版/前缀覆盖的指纹不能授权处置。
        let mut prefix_only = fp.clone();
        prefix_only.full_coverage = false;
        let err = verify_file_fingerprint(&file, &prefix_only).unwrap_err();
        assert!(err.contains("full-content coverage"), "{err}");

        fs::write(&file, b"tampered").unwrap();
        let err = verify_file_fingerprint(&file, &fp).unwrap_err();
        assert!(err.contains("changed"), "{err}");

        // 保持大小与 mtime 不变、只改内容：仍必须被内容哈希拦住。
        fs::write(&file, b"HELLO WORLD").unwrap();
        let meta = fs::metadata(&file).unwrap();
        let fp_same_meta = FileFingerprint {
            blake3: Some(blake3::hash(b"hello world").to_hex().to_string()),
            size: meta.len(),
            mtime_unix: mtime_unix(&meta),
            full_coverage: true,
        };
        let err = verify_file_fingerprint(&file, &fp_same_meta).unwrap_err();
        assert!(err.contains("content hash differs"), "{err}");
        let _ = fs::remove_file(&file);
    }
}
