//! 凭证面取证：定位主机上的口令/私钥/云凭证/浏览器凭据/令牌文件，并返回
//! 元数据、权限暴露与结构特征（不把明文密钥值发给推理端点）。

use crate::tools::util::{arg_u64, home_dir, truncate};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_TEXT_BYTES: usize = 262_144;

fn mode_string(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

fn user_homes() -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = Vec::new();
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 7 {
                let home = fields[5].trim();
                if home.starts_with('/') && Path::new(home).is_dir() {
                    homes.push(PathBuf::from(home));
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/home") {
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                homes.push(path);
            }
        }
    }
    if let Some(home) = home_dir() {
        homes.push(home);
    }
    homes.sort();
    homes.dedup();
    homes
}

fn candidate_files() -> Vec<(PathBuf, &'static str)> {
    let mut out: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut push = |path: PathBuf, kind: &'static str| out.push((path, kind));

    for (path, kind) in [
        ("/etc/shadow", "shadow"),
        ("/etc/gshadow", "gshadow"),
        ("/etc/passwd", "account-db"),
        ("/etc/master.passwd", "account-db"),
        ("/etc/sudoers", "sudoers"),
        ("/etc/ssl/private", "tls-private-key-dir"),
        ("/etc/pki/private", "tls-private-key-dir"),
        ("/etc/kubernetes/admin.conf", "kube-credential"),
        ("/etc/kubernetes/kubelet.conf", "kube-credential"),
        ("/etc/rancher/k3s/k3s.yaml", "kube-credential"),
        ("/var/lib/kubelet/kubeconfig", "kube-credential"),
        ("/etc/ssh/ssh_host_rsa_key", "ssh-host-key"),
        ("/etc/ssh/ssh_host_ed25519_key", "ssh-host-key"),
        ("/etc/ssh/ssh_host_ecdsa_key", "ssh-host-key"),
    ] {
        push(PathBuf::from(path), kind);
    }
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        for entry in entries.filter_map(Result::ok) {
            if entry.path().is_file() {
                push(entry.path(), "sudoers");
            }
        }
    }
    for dir in ["/etc/ssl/private", "/etc/pki/private"] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.filter_map(Result::ok) {
                if entry.path().is_file() {
                    push(entry.path(), "tls-private-key");
                }
            }
        }
    }

    for home in user_homes() {
        let ssh_dir = home.join(".ssh");
        if let Ok(entries) = fs::read_dir(&ssh_dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                let kind = if name == "authorized_keys" || name == "authorized_keys2" {
                    "ssh-authorized-keys"
                } else if name == "known_hosts" {
                    "ssh-known-hosts"
                } else if name == "config" {
                    "ssh-config"
                } else if name.ends_with(".pub") {
                    "ssh-public-key"
                } else {
                    "ssh-private-key"
                };
                push(path, kind);
            }
        }
        for (relative, kind) in [
            (".aws/credentials", "cloud-aws"),
            (".aws/config", "cloud-aws"),
            (".config/gcloud/credentials.db", "cloud-gcp"),
            (".config/gcloud/application_default_credentials.json", "cloud-gcp"),
            (".azure/accessTokens.json", "cloud-azure"),
            (".azure/msal_token_cache.json", "cloud-azure"),
            (".kube/config", "kube-credential"),
            (".docker/config.json", "docker-credential"),
            (".netrc", "netrc"),
            (".npmrc", "package-registry-token"),
            (".pypirc", "package-registry-token"),
            (".git-credentials", "git-credential"),
            (".config/gh/hosts.yml", "github-cli-token"),
            (".config/rclone/rclone.conf", "rclone-credential"),
            (".config/sops/age/keys.txt", "age-key"),
            (".vault-token", "vault-token"),
            (".password-store", "password-store-dir"),
            (".gnupg", "gpg-keyring-dir"),
            ("id_rsa", "ssh-private-key"),
            ("id_ed25519", "ssh-private-key"),
            ("id_ecdsa", "ssh-private-key"),
            ("id_dsa", "ssh-private-key"),
            (".bash_history", "shell-history"),
            (".zsh_history", "shell-history"),
            (".local/share/fish/fish_history", "shell-history"),
        ] {
            push(home.join(relative), kind);
        }
        // 浏览器保存的登录/会话数据：只做元数据暴露检查。
        let browser_dirs = [
            (".mozilla/firefox", "browser-credential"),
            (".config/google-chrome", "browser-credential"),
            (".config/chromium", "browser-credential"),
            (".config/BraveSoftware", "browser-credential"),
            (".config/microsoft-edge", "browser-credential"),
        ];
        for (root, kind) in browser_dirs {
            let root = home.join(root);
            let mut stack = vec![(root, 0usize)];
            let mut seen = 0usize;
            while let Some((dir, depth)) = stack.pop() {
                if depth > 3 || seen > 2000 {
                    continue;
                }
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.filter_map(Result::ok) {
                    seen += 1;
                    let path = entry.path();
                    let Ok(file_type) = entry.file_type() else {
                        continue;
                    };
                    if file_type.is_dir() {
                        stack.push((path, depth + 1));
                        continue;
                    }
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    if matches!(
                        name,
                        "logins.json" | "key4.db" | "Login Data" | "Cookies" | "cookies.sqlite"
                    ) {
                        push(path, kind);
                    }
                }
            }
        }
        // 家目录内深度受限发现常见凭证扩展名/文件名。
        let mut stack = vec![(home, 0usize)];
        let mut seen = 0usize;
        let mut discovered = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            if depth > 4 || seen > 8000 || discovered >= 120 {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                seen += 1;
                let path = entry.path();
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_dir() {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    if !matches!(
                        name,
                        ".git" | "node_modules" | "target" | ".cargo" | "snap" | ".cache"
                    ) {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                let interesting = lower == ".env"
                    || lower.starts_with(".env.")
                    || lower == "credentials"
                    || lower.starts_with("credentials.")
                    || lower.starts_with("secrets")
                    || lower.ends_with(".pem")
                    || lower.ends_with(".key")
                    || lower.ends_with(".p12")
                    || lower.ends_with(".pfx")
                    || lower.ends_with(".kdbx")
                    || lower.ends_with(".ovpn")
                    || lower.ends_with(".jks");
                if interesting {
                    discovered += 1;
                    push(path, "discovered-credential");
                }
            }
        }
    }
    out
}

fn line_count(text: &str) -> usize {
    text.lines().filter(|line| !line.trim().is_empty()).count()
}

 /// 只提取结构与键名，不提取密钥值。
fn credential_key_names(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for line in text.lines().take(200) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let key = if let Some((left, _)) = trimmed.split_once('=') {
            left.trim()
        } else if let Some((left, _)) = trimmed.split_once(':') {
            left.trim().trim_matches('"')
        } else {
            trimmed.split_whitespace().next().unwrap_or("")
        };
        if !key.is_empty() && key.len() < 80 && !keys.iter().any(|existing| existing == key) {
            keys.push(key.to_string());
            if keys.len() >= 30 {
                break;
            }
        }
    }
    keys
}

fn analyze_kind(kind: &str, text: Option<&str>) -> (Vec<String>, Value) {
    let mut flags: Vec<String> = Vec::new();
    let mut details = json!({});
    match kind {
        "shadow" => {
            if let Some(text) = text {
                let mut empty: Vec<String> = Vec::new();
                let mut accounts = 0usize;
                for line in text.lines() {
                    let fields: Vec<&str> = line.split(':').collect();
                    if fields.len() < 2 {
                        continue;
                    }
                    accounts += 1;
                    if fields[1].is_empty() {
                        empty.push(fields[0].to_string());
                    }
                }
                if !empty.is_empty() {
                    flags.push("account_with_empty_password".to_string());
                }
                details = json!({
                    "accounts": accounts,
                    "empty_password_accounts": empty.into_iter().take(20).collect::<Vec<_>>(),
                });
            }
        }
        "account-db" => {
            if let Some(text) = text {
                let mut uid0: Vec<String> = Vec::new();
                let mut empty: Vec<String> = Vec::new();
                for line in text.lines() {
                    let fields: Vec<&str> = line.split(':').collect();
                    if fields.len() < 7 {
                        continue;
                    }
                    if fields[2] == "0" && fields[0] != "root" {
                        uid0.push(fields[0].to_string());
                    }
                    if fields[1].is_empty() {
                        empty.push(fields[0].to_string());
                    }
                }
                if !uid0.is_empty() {
                    flags.push("duplicate_uid0_account".to_string());
                }
                if !empty.is_empty() {
                    flags.push("empty_password_field".to_string());
                }
                details = json!({
                    "uid0_non_root": uid0,
                    "empty_password_accounts": empty,
                });
            }
        }
        "ssh-private-key" | "ssh-host-key" | "tls-private-key" => {
            flags.push("private_key_material".to_string());
            if let Some(text) = text {
                let encrypted = text.contains("ENCRYPTED") || text.contains("Proc-Type: 4");
                if !encrypted {
                    flags.push("private_key_unencrypted_or_unknown".to_string());
                }
                let key_type = text
                    .lines()
                    .next()
                    .map(|line| line.trim().trim_start_matches("-----BEGIN ").trim_end_matches("-----"))
                    .unwrap_or("unknown");
                details = json!({
                    "key_header": truncate(key_type, 80),
                    "encrypted_header": encrypted,
                    "lines": line_count(text),
                });
            }
        }
        "ssh-public-key" => {
            if let Some(text) = text {
                let fields: Vec<&str> = text.split_whitespace().collect();
                details = json!({
                    "key_type": fields.first().copied().unwrap_or(""),
                    "comment": fields.get(2).copied().unwrap_or(""),
                });
            }
        }
        "ssh-authorized-keys" => {
            if let Some(text) = text {
                let mut lines = 0usize;
                let mut forced = 0usize;
                let mut from_restricted = 0usize;
                let mut key_types: Vec<String> = Vec::new();
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    lines += 1;
                    if trimmed.contains("command=") {
                        forced += 1;
                    }
                    if trimmed.contains("from=") {
                        from_restricted += 1;
                    }
                    if let Some(kind) = trimmed
                        .split_whitespace()
                        .find(|token| token.contains("-") && !token.contains('='))
                    {
                        if !key_types.iter().any(|existing| existing == kind) {
                            key_types.push(kind.to_string());
                        }
                    }
                }
                if forced > 0 {
                    flags.push("authorized_key_forced_command".to_string());
                }
                details = json!({
                    "keys": lines,
                    "forced_command_keys": forced,
                    "from_restricted_keys": from_restricted,
                    "key_types": key_types,
                });
            }
        }
        "ssh-known-hosts" | "shell-history" => {
            if let Some(text) = text {
                details = json!({ "non_empty_lines": line_count(text) });
            }
        }
        "cloud-aws" | "cloud-gcp" | "cloud-azure" | "docker-credential"
        | "netrc" | "package-registry-token" | "git-credential" | "github-cli-token"
        | "rclone-credential" | "kube-credential" | "sudoers" | "discovered-credential"
        | "age-key" | "vault-token" | "tls-private-key-dir" | "password-store-dir"
        | "gpg-keyring-dir" | "browser-credential" | "ssh-config" => {
            if let Some(text) = text {
                let keys = credential_key_names(text);
                if !keys.is_empty() {
                    details = json!({ "credential_fields": keys });
                }
                if kind == "discovered-credential" {
                    // 只返回行数/字段名，不返回任何内容预览，避免未知格式的密钥外泄。
                    details["non_empty_lines"] = json!(line_count(text));
                }
            }
        }
        _ => {}
    }
    (flags, details)
}

pub(crate) fn collect_credentials(args: &Value) -> Value {
    let limit = arg_u64(args, "limit").unwrap_or(400).clamp(1, 1500) as usize;
    let mut items = Vec::new();
    let mut total = 0usize;
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut notes: Vec<String> = Vec::new();

    for (path, kind) in candidate_files() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        let resolved_meta = if meta.file_type().is_symlink() {
            match fs::metadata(&path) {
                Ok(resolved) => resolved,
                Err(_) => continue,
            }
        } else {
            meta.clone()
        };
        if resolved_meta.is_dir() {
            // 目录型凭证库（.gnupg/.password-store/私钥目录）只列目录元数据。
            total += 1;
            if items.len() < limit {
                items.push(json!({
                    "path": path.display().to_string(),
                    "kind": kind,
                    "type": "directory",
                    "mode": mode_string(meta.mode()),
                    "uid": meta.uid(),
                    "gid": meta.gid(),
                    "mtime_unix": meta.mtime(),
                    "ctime_unix": meta.ctime(),
                    "flags": if meta.mode() & 0o004 != 0 { vec!["world_readable".to_string()] } else { Vec::<String>::new() },
                }));
            }
            continue;
        }
        if !resolved_meta.is_file() {
            continue;
        }
        total += 1;
        if items.len() >= limit {
            continue;
        }
        let mode = resolved_meta.mode();
        let mut flags: Vec<String> = Vec::new();
        if mode & 0o004 != 0 {
            flags.push("world_readable".to_string());
        }
        if mode & 0o002 != 0 {
            flags.push("world_writable".to_string());
        }
        if mode & 0o020 != 0 {
            flags.push("group_writable".to_string());
        }
        if kind == "shadow" && resolved_meta.uid() != 0 {
            flags.push("shadow_not_owned_by_root".to_string());
        }
        if matches!(kind, "ssh-private-key" | "ssh-host-key" | "tls-private-key")
            && mode & 0o077 != 0
        {
            flags.push("private_key_loose_permissions".to_string());
        }
        if kind == "shadow" && mode & 0o004 != 0 {
            flags.push("shadow_world_readable".to_string());
        }
        let text = if matches!(kind, "browser-credential" | "gpg-keyring-dir" | "password-store-dir")
        {
            None
        } else {
            let mut data = Vec::new();
            use std::io::Read;
            match fs::File::open(&path)
                .and_then(|file| file.take(MAX_TEXT_BYTES as u64).read_to_end(&mut data).map(|_| ()))
            {
                Ok(()) => Some(String::from_utf8_lossy(&data).to_string()),
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::PermissionDenied {
                        flags.push("unreadable_permission_denied".to_string());
                    } else {
                        flags.push("unreadable".to_string());
                    }
                    None
                }
            }
        };
        let (extra_flags, details) = analyze_kind(kind, text.as_deref());
        for flag in extra_flags {
            if !flags.iter().any(|existing| existing == &flag) {
                flags.push(flag);
            }
        }
        items.push(json!({
            "path": path.display().to_string(),
            "kind": kind,
            "type": "file",
            "size": resolved_meta.len(),
            "mode": mode_string(mode),
            "uid": resolved_meta.uid(),
            "gid": resolved_meta.gid(),
            "mtime_unix": resolved_meta.mtime(),
            "ctime_unix": resolved_meta.ctime(),
            "flags": flags,
            "details": details,
        }));
    }

    if total == 0 {
        notes.push("no credential stores were found in the scanned locations".to_string());
    }
    let mut value = json!({
        "total": total,
        "returned": items.len(),
        "truncated": total > items.len(),
        "credentials": items,
    });
    if !notes.is_empty() {
        value["coverage"] = json!(notes);
    }
    value
}
