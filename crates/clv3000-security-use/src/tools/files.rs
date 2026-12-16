//! 文件取证：最近改动、单文件详情（哈希/字符串）、受限文本读取、特殊权限文件。

use crate::tools::util::{
    absolute, arg_bool, arg_str, arg_u64, error, protected_from_delete, sanitize, truncate,
};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn mode_string(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 深度受限的目录遍历，返回 `true` 表示命中条目上限被提前截断。
///
/// 用 `DirEntry::file_type()`（不跟随符号链接）判断目录：否则 /tmp 里一个
/// 指向 `/` 的链接就能把遍历带出允许根目录，变成整盘扫描。
fn walk_files(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
    mut visit: impl FnMut(&Path),
) -> bool {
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

pub(crate) fn list_recent_files(args: &Value) -> Value {
    let Some(directory) = arg_str(args, "directory") else {
        return error("directory is required");
    };
    let Ok(root) = absolute(directory) else {
        return error("invalid directory");
    };
    if !root.is_dir() {
        return error(format!("{} is not a directory", root.display()));
    }
    let hours = arg_u64(args, "hours").unwrap_or(24).clamp(1, 8760) as i64;
    let limit = arg_u64(args, "limit").unwrap_or(240).clamp(1, 2000) as usize;
    let cutoff = now_unix() - hours * 3600;

    // 先收集全部满足时间条件的条目，再按最近改动排序取前 limit 条。
    // 旧实现遍历时填满 limit 就停，返回的是任意 limit 条而不是最新的 limit 条。
    let mut found: Vec<(i64, Value)> = Vec::new();
    let mut total = 0usize;
    let walk_truncated = walk_files(&root, 4, 40_000, |path| {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }
        let mtime = meta.mtime();
        let ctime = meta.ctime();
        // mtime 可被 touch 伪造；ctime 反映 inode 变更时间，两者任一较新都保留。
        if mtime < cutoff && ctime < cutoff {
            return;
        }
        total += 1;
        let exec = meta.mode() & 0o111 != 0;
        let setuid = meta.mode() & 0o4000 != 0;
        let setgid = meta.mode() & 0o2000 != 0;
        let sort_key = mtime.max(ctime);
        found.push((
            sort_key,
            json!({
                "path": path.display().to_string(),
                "size": meta.len(),
                "mode": mode_string(meta.mode()),
                "uid": meta.uid(),
                "mtime_unix": mtime,
                "ctime_unix": ctime,
                "executable": exec,
                "setuid": setuid,
                "setgid": setgid,
            }),
        ));
    });
    found.sort_by_key(|(key, _)| std::cmp::Reverse(*key));
    let rows: Vec<Value> = found.into_iter().take(limit).map(|(_, row)| row).collect();
    let mut value = json!({
        "directory": root.display().to_string(),
        "hours": hours,
        "total_recent": total,
        "returned": rows.len(),
        "truncated": total > rows.len() || walk_truncated,
        "files": rows,
    });
    if walk_truncated {
        value["coverage"] = json!([format!(
            "directory walk in {} hit the 40000-entry cap; some files were not listed",
            root.display()
        )]);
    }
    value
}

fn read_u16(data: &[u8], off: usize, little: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(data: &[u8], off: usize, little: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_u64(data: &[u8], off: usize, little: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

fn read_cstr(data: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = data.get(off..off.checked_add(max_len)?)?;
    let end = slice
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn vaddr_to_offset(loads: &[(u64, u64, u64)], vaddr: u64) -> Option<usize> {
    loads.iter().find_map(|(seg_vaddr, seg_offset, seg_filesz)| {
        if vaddr >= *seg_vaddr && vaddr < seg_vaddr.saturating_add(*seg_filesz) {
            Some((*seg_offset + (vaddr - *seg_vaddr)) as usize)
        } else {
            None
        }
    })
}

fn shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in sample {
        counts[*byte as usize] += 1;
    }
    let len = sample.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// 轻量 ELF 解析：解释器、DT_NEEDED、RPATH/RUNPATH 与文件熵。
/// 不依赖外部 `readelf`，避免在被入侵机器上信任可能被替换的二进制。
fn inspect_elf(path: &Path, size: u64) -> Option<Value> {
    if size < 52 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    // ELF 头/程序头通常在前 1MB 内；动态字符串表可能更靠后，读全文件上限 32MB。
    let limit = size.min(32 * 1024 * 1024) as usize;
    let mut data = Vec::new();
    file.by_ref().take(limit as u64).read_to_end(&mut data).ok()?;
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let class = data[4];
    let endian = data[5];
    if !(class == 1 || class == 2) || !(endian == 1 || endian == 2) {
        return None;
    }
    let little = endian == 1;
    let elf_type = read_u16(&data, 16, little)?;
    let machine = read_u16(&data, 18, little)?;
    let (phoff, phentsize, phnum) = if class == 2 {
        (
            read_u64(&data, 32, little)?,
            read_u16(&data, 54, little)? as u64,
            read_u16(&data, 56, little)? as u64,
        )
    } else {
        (
            read_u32(&data, 28, little)? as u64,
            read_u16(&data, 42, little)? as u64,
            read_u16(&data, 44, little)? as u64,
        )
    };
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut interpreter: Option<String> = None;
    let mut dynamic: Option<(usize, usize)> = None;
    let phnum = phnum.min(256);
    for index in 0..phnum {
        let Some(base) = phoff
            .checked_add(index * phentsize)
            .map(|value| value as usize)
        else {
            break;
        };
        let Some(p_type) = read_u32(&data, base, little) else {
            break;
        };
        let (p_offset, p_vaddr, p_filesz) = if class == 2 {
            (
                read_u64(&data, base + 8, little).unwrap_or(0),
                read_u64(&data, base + 16, little).unwrap_or(0),
                read_u64(&data, base + 32, little).unwrap_or(0),
            )
        } else {
            (
                read_u32(&data, base + 4, little).unwrap_or(0) as u64,
                read_u32(&data, base + 8, little).unwrap_or(0) as u64,
                read_u32(&data, base + 16, little).unwrap_or(0) as u64,
            )
        };
        match p_type {
            1 => loads.push((p_vaddr, p_offset, p_filesz)),
            3 => {
                let len = p_filesz.min(512) as usize;
                interpreter = read_cstr(&data, p_offset as usize, len);
            }
            2 => {
                dynamic = Some((p_offset as usize, p_filesz as usize));
            }
            _ => {}
        }
    }

    let mut needed: Vec<String> = Vec::new();
    let mut rpath: Option<String> = None;
    let mut runpath: Option<String> = None;
    if let Some((dyn_off, dyn_size)) = dynamic {
        let entry_size = if class == 2 { 16 } else { 8 };
        let mut dynstr_vaddr: Option<u64> = None;
        let mut needed_offsets: Vec<u64> = Vec::new();
        let mut rpath_offset: Option<u64> = None;
        let mut runpath_offset: Option<u64> = None;
        let count = (dyn_size / entry_size).min(512);
        for index in 0..count {
            let base = dyn_off + index * entry_size;
            let tag = if class == 2 {
                read_u64(&data, base, little).unwrap_or(0)
            } else {
                read_u32(&data, base, little).unwrap_or(0) as u64
            };
            let value = if class == 2 {
                read_u64(&data, base + 8, little).unwrap_or(0)
            } else {
                read_u32(&data, base + 4, little).unwrap_or(0) as u64
            };
            if tag == 0 {
                break;
            }
            match tag {
                1 => needed_offsets.push(value),
                5 => dynstr_vaddr = Some(value),
                15 => rpath_offset = Some(value),
                29 => runpath_offset = Some(value),
                _ => {}
            }
        }
        if let Some(str_vaddr) = dynstr_vaddr
            && let Some(str_off) = vaddr_to_offset(&loads, str_vaddr)
        {
            for offset in needed_offsets.into_iter().take(32) {
                if let Some(name) = read_cstr(&data, str_off + offset as usize, 256) {
                    needed.push(name);
                }
            }
            if let Some(offset) = rpath_offset {
                rpath = read_cstr(&data, str_off + offset as usize, 512);
            }
            if let Some(offset) = runpath_offset {
                runpath = read_cstr(&data, str_off + offset as usize, 512);
            }
        }
    }

    let sample = &data[..data.len().min(1 << 20)];
    let entropy = (shannon_entropy(sample) * 100.0).round() / 100.0;
    Some(json!({
        "class": if class == 2 { "elf64" } else { "elf32" },
        "type": match elf_type { 2 => "executable", 3 => "shared_object/pie", 4 => "core", _ => "other" },
        "machine": match machine { 62 => "x86_64", 3 => "i386", 183 => "aarch64", 40 => "arm", 243 => "riscv", _ => "unknown" },
        "interpreter": interpreter,
        "needed": needed,
        "rpath": rpath,
        "runpath": runpath,
        "entropy": entropy,
    }))
}

/// 读取 `security.capability` xattr（文件能力是一种常被忽略的提权持久化）。
fn file_capability(path: &Path) -> Option<String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = CString::new("security.capability").ok()?;
    let mut buffer = [0u8; 64];
    let len = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            buffer.as_mut_ptr() as *mut libc::c_void,
            buffer.len(),
        )
    };
    if len <= 0 {
        return None;
    }
    let bytes = &buffer[..(len as usize).min(buffer.len())];
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    )
}

fn shebang(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 256];
    let read = file.read(&mut buf).ok()?;
    let text = &buf[..read];
    if !text.starts_with(b"#!") {
        return None;
    }
    let end = text.iter().position(|byte| *byte == b'\n').unwrap_or(read);
    Some(truncate(
        &sanitize(&String::from_utf8_lossy(&text[..end])),
        200,
    ))
}

fn file_format(path: &Path, meta: &fs::Metadata) -> (String, Option<Value>, Option<String>) {
    if !meta.is_file() || meta.len() == 0 {
        return ("other".to_string(), None, None);
    }
    if let Some(elf) = inspect_elf(path, meta.len()) {
        return ("elf".to_string(), Some(elf), None);
    }
    if let Some(line) = shebang(path) {
        return ("script".to_string(), None, Some(line));
    }
    let format = if meta.mode() & 0o111 != 0 {
        "binary"
    } else {
        "file"
    };
    (format.to_string(), None, None)
}

/// 文件详情：权限、属主、时间、BLAKE3、ELF/脚本特征、文件能力与可打印字符串预览。
pub(crate) fn inspect_file(args: &Value) -> Value {
    let Some(raw) = arg_str(args, "path") else {
        return error("path is required");
    };
    let Ok(path) = absolute(raw) else {
        return error("invalid path");
    };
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

    let (format, elf, shebang_line) = file_format(&path, &meta);
    let capability = if meta.is_file() {
        file_capability(&path).map(|hex| {
            if hex.is_empty() {
                truncate(&hex, 128)
            } else {
                hex
            }
        })
    } else {
        None
    };
    let package = if meta.is_file() {
        crate::tools::system::package_owner(&path.display().to_string())
    } else {
        None
    };
    let preview = if meta.is_file() && meta.len() <= 4 * 1024 * 1024 {
        readable_strings(&path, 8_192)
    } else {
        String::new()
    };

    json!({
        "path": path.display().to_string(),
        "type": file_type,
        "format": format,
        "symlink_target": target.map(|t| t.display().to_string()),
        "size": meta.len(),
        "mode": mode_string(meta.mode()),
        "uid": meta.uid(),
        "gid": meta.gid(),
        "nlink": meta.nlink(),
        "mtime_unix": meta.mtime(),
        "ctime_unix": meta.ctime(),
        "executable": meta.mode() & 0o111 != 0,
        "setuid": meta.mode() & 0o4000 != 0,
        "setgid": meta.mode() & 0o2000 != 0,
        "world_writable": meta.mode() & 0o002 != 0,
        "file_capability": capability,
        "package": package,
        "shebang": shebang_line,
        "elf": elf,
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
        if out.len() >= 1_500 {
            break;
        }
    }
    if run.len() >= 4 {
        out.push_str(&run);
    }
    truncate(&sanitize(out.trim()), 1_500)
}

pub(crate) fn read_text_file(args: &Value) -> Value {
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
        .unwrap_or(262_144)
        .clamp(256, 2_097_152) as usize;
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
        "content": truncate(&sanitize(&text), 200_000),
    })
}

pub(crate) fn list_special_files(args: &Value) -> Value {
    let roots: Vec<PathBuf> = match arg_str(args, "directory") {
        Some(dir) => {
            let Ok(path) = absolute(dir) else {
                return error("invalid directory");
            };
            vec![path]
        }
        None => [
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/snap", "/etc", "/var", "/home",
            "/tmp", "/dev/shm",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect(),
    };

    let offset = arg_u64(args, "offset").unwrap_or(0) as usize;
    let limit = arg_u64(args, "limit").unwrap_or(600).clamp(1, 2000) as usize;
    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut walk_truncated = false;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        walk_truncated |= walk_files(&root, 4, 120_000, |path| {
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
            if total <= offset || rows.len() >= limit {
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

    let next_offset = if offset + rows.len() < total {
        Some(offset + rows.len())
    } else {
        None
    };
    let mut value = json!({
        "total": total,
        "returned": rows.len(),
        "offset": offset,
        "next_offset": next_offset,
        "truncated": next_offset.is_some() || walk_truncated,
        "files": rows,
    });
    if walk_truncated {
        value["coverage"] = json!([
            "special-file walk hit the 120000-entry cap; some files were not inspected"
        ]);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_is_rendered_octal() {
        assert_eq!(mode_string(0o104755), "4755");
        assert_eq!(mode_string(0o644), "0644");
    }

}
