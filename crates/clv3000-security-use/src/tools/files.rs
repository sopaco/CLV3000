//! 文件取证：最近改动、单文件详情（哈希/字符串）、受限文本读取、特殊权限文件。

use crate::tools::util::{
    absolute, arg_bool, arg_str, arg_u64, error, home_dir, protected_from_delete, sanitize,
    text_read_allowed, truncate,
};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 最近文件扫描允许的根目录（避免模型把整个磁盘遍历一遍）。
fn recent_allowed(path: &Path) -> bool {
    const ROOTS: [&str; 6] = ["/tmp", "/dev/shm", "/var/tmp", "/etc", "/usr/local", "/opt"];
    if ROOTS.iter().any(|root| path.starts_with(root)) {
        return true;
    }
    if let Some(home) = home_dir() {
        const USER_ROOTS: [&str; 7] = [
            ".config",
            ".local/bin",
            ".cache",
            ".ssh",
            "Downloads",
            "Desktop",
            "Documents",
        ];
        return USER_ROOTS
            .iter()
            .any(|root| path.starts_with(home.join(root)));
    }
    false
}

fn mode_string(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 深度受限的目录遍历。`visit` 返回 `false` 表示停止。
///
/// 用 `DirEntry::file_type()`（不跟随符号链接）判断目录：否则 /tmp 里一个
/// 指向 `/` 的链接就能把遍历带出允许根目录，变成整盘扫描。
fn walk_files(root: &Path, max_depth: usize, max_entries: usize, mut visit: impl FnMut(&Path)) {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(list) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in list.filter_map(Result::ok) {
            seen += 1;
            if seen > max_entries {
                return;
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
}

/// `inspect_file` 的读取范围：不做整盘策略，但拒绝影子口令/私钥与伪文件系统。
/// 符号链接会先 canonicalize，防止 /tmp/link -> /etc/shadow 绕过检查。
fn inspect_allowed(path: &Path) -> bool {
    let s = path.to_string_lossy();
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
    if s.starts_with("/proc/") || s.starts_with("/sys/") {
        return false;
    }
    if s.starts_with("/dev/") && !s.starts_with("/dev/shm/") {
        return false;
    }
    true
}

pub(crate) fn list_recent_files(args: &Value) -> Value {
    let Some(directory) = arg_str(args, "directory") else {
        return error("directory is required");
    };
    let Ok(root) = absolute(directory) else {
        return error("invalid directory");
    };
    if !recent_allowed(&root) {
        return error(format!(
            "directory {} is outside the allowed audit roots (/tmp, /dev/shm, /var/tmp, /etc, \
             /usr/local, /opt and the user's config/bin/download folders)",
            root.display()
        ));
    }
    if !root.is_dir() {
        return error(format!("{} is not a directory", root.display()));
    }
    let hours = arg_u64(args, "hours").unwrap_or(24).clamp(1, 720) as i64;
    let limit = arg_u64(args, "limit").unwrap_or(60).clamp(1, 200) as usize;
    let cutoff = now_unix() - hours * 3600;

    let mut found: Vec<(i64, Value)> = Vec::new();
    let mut total = 0usize;
    walk_files(&root, 3, 6_000, |path| {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }
        let mtime = meta.mtime();
        if mtime < cutoff {
            return;
        }
        total += 1;
        if found.len() >= limit {
            return;
        }
        let exec = meta.mode() & 0o111 != 0;
        let setuid = meta.mode() & 0o4000 != 0;
        found.push((
            mtime,
            json!({
                "path": path.display().to_string(),
                "size": meta.len(),
                "mode": mode_string(meta.mode()),
                "uid": meta.uid(),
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
        "files": rows,
    })
}

/// 文件详情：权限、属主、时间、BLAKE3 与可打印字符串预览。
pub(crate) fn inspect_file(args: &Value) -> Value {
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

    let preview = if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
        readable_strings(&path, 4_096)
    } else {
        String::new()
    };

    json!({
        "path": path.display().to_string(),
        "type": file_type,
        "symlink_target": target.map(|t| t.display().to_string()),
        "size": meta.len(),
        "mode": mode_string(meta.mode()),
        "uid": meta.uid(),
        "gid": meta.gid(),
        "nlink": meta.nlink(),
        "mtime_unix": meta.mtime(),
        "executable": meta.mode() & 0o111 != 0,
        "setuid": meta.mode() & 0o4000 != 0,
        "world_writable": meta.mode() & 0o002 != 0,
        "blake3": digest,
        "hash_note": digest_note,
        "delete_protected": protected_from_delete(&path),
        "string_preview": preview,
    })
}

/// BLAKE3：超过 64 MiB 只哈希前 8 MiB 并注明，避免一次工具调用把审计拖住。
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
    truncate(&sanitize(out.trim()), 600)
}

pub(crate) fn read_text_file(args: &Value) -> Value {
    let Some(raw) = arg_str(args, "path") else {
        return error("path is required");
    };
    let Ok(path) = absolute(raw) else {
        return error("invalid path");
    };
    let resolved = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if !text_read_allowed(&resolved) {
        return error(format!(
            "{} is outside the readable audit surface (/etc, /var/log, /var/spool/cron, \
             /tmp, /dev/shm, /proc, /sys and the user's shell/config folders)",
            path.display()
        ));
    }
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
    let text = String::from_utf8_lossy(&data).to_string();
    json!({
        "path": path.display().to_string(),
        "bytes_read": read.min(max_bytes),
        "truncated": truncated,
        "content": truncate(&sanitize(&text), 20_000),
    })
}

pub(crate) fn list_special_files(args: &Value) -> Value {
    let roots: Vec<PathBuf> = match arg_str(args, "directory") {
        Some(dir) => {
            let Ok(path) = absolute(dir) else {
                return error("invalid directory");
            };
            // 特殊权限扫描会遍历整棵子树：只允许系统二进制目录与用户 bin，
            // 防止一次调用把 / 或家目录整个走一遍。
            let allowed = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/snap"]
                .iter()
                .any(|root| path.starts_with(root))
                || home_dir().is_some_and(|home| path.starts_with(home.join(".local/bin")));
            if !allowed {
                return error(format!(
                    "{} is outside the allowed special-file roots (/usr, /bin, /sbin, /lib, \
                     /opt, /snap and ~/.local/bin)",
                    path.display()
                ));
            }
            vec![path]
        }
        None => ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    };

    let mut rows = Vec::new();
    let mut total = 0usize;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        walk_files(&root, 3, 20_000, |path| {
            let Ok(meta) = fs::symlink_metadata(path) else {
                return;
            };
            if !meta.is_file() {
                return;
            }
            let mode = meta.mode();
            let setuid = mode & 0o4000 != 0;
            let setgid = mode & 0o2000 != 0;
            let world_writable = mode & 0o002 != 0;
            if !(setuid || setgid || world_writable) {
                return;
            }
            total += 1;
            if rows.len() >= 200 {
                return;
            }
            rows.push(json!({
                "path": path.display().to_string(),
                "mode": mode_string(mode),
                "setuid": setuid,
                "setgid": setgid,
                "world_writable": world_writable,
                "uid": meta.uid(),
                "size": meta.len(),
            }));
        });
    }

    json!({ "total": total, "returned": rows.len(), "truncated": total > rows.len(), "files": rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_roots_are_enforced_component_wise() {
        assert!(recent_allowed(Path::new("/tmp")));
        assert!(recent_allowed(Path::new("/tmp/x/y")));
        assert!(!recent_allowed(Path::new("/tmpfoo")));
        assert!(!recent_allowed(Path::new("/root")));
    }

    #[test]
    fn mode_is_rendered_octal() {
        assert_eq!(mode_string(0o104755), "4755");
        assert_eq!(mode_string(0o644), "0644");
    }

    #[test]
    fn inspect_denies_pseudo_files_and_secret_material() {
        assert!(!inspect_allowed(Path::new("/etc/shadow")));
        assert!(!inspect_allowed(Path::new("/proc/self/maps")));
        assert!(!inspect_allowed(Path::new("/sys/kernel/osrelease")));
        assert!(!inspect_allowed(Path::new("/dev/tty")));
        assert!(inspect_allowed(Path::new("/dev/shm/dropper")));
        assert!(inspect_allowed(Path::new("/tmp/dropper")));
        assert!(inspect_allowed(Path::new("/home/u/Downloads/sample.bin")));
    }
}
