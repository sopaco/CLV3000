//! freshclam 子进程调用：所有病毒库更新都由 `clv3000-agent` 执行，GUI 只发
//! IPC 请求并展示结果。
//!
//! 更新策略（用户 2026-12 要求「通过 clamav-freshclam 实现」）：
//! - 使用 apt 安装的 `freshclam` 时，写入 `/var/lib/clamav` 需要 root，统一通过
//!   `pkexec` 提权；若系统存在 `clamav-freshclam` 服务且正在运行，先停服务、
//!   同步执行 freshclam、再拉起服务，避免守护进程锁住病毒库。
//! - 随包内置 / 用户级 freshclam 仍直接执行，不需要提权。
//!
//! Linux 上没有「exe 旁边」的默认 freshclam.conf，必须显式指定 `--config-file`；
//! 同时传 `--datadir` 兜底，确保库写到 `resolved_clamav_database_dir()` 指向的目录。

use crate::paths;
use crate::system_setup;
use serde::{Deserialize, Serialize};

/// 病毒库更新结果：区分"真的更新了"和"已经是最新、无需更新"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateOutcome {
    Updated,
    AlreadyUpToDate,
}

pub fn run_freshclam() -> Result<UpdateOutcome, String> {
    use std::process::Stdio;

    let db_dir = paths::resolved_clamav_database_dir().unwrap_or_else(paths::clamav_database_dir);
    // 跑之前先记一份数据库目录签名，跑完再比对——freshclam 在「已是最新」时
    // 也返回退出码 0，光看退出码会把「没变化」误判成「更新成功」。
    let before = database_signature(&db_dir);

    let detection = system_setup::Detection::detect();
    let config = paths::freshclam_config_path();
    // 只有 apt 管理的 freshclam 才可能与常驻服务抢锁；服务是否在运行必须
    // 在更新线程里现查，不要缓存（用户可能刚启停过服务）。这里只关心
    // `clamav-freshclam.service` 本身：定时器模式没有常驻进程可停/起。
    let service_active =
        detection.freshclam_service && system_setup::freshclam_service_unit_active();
    let plan = detection.freshclam_plan(config.as_deref(), &db_dir, service_active)?;

    let mut cmd = plan.command();
    // 保留 stdout / stderr 管道：freshclam 的更新进度走 stdout，报错（配置文件缺失、
    // 连不上镜像源、pkexec 授权被取消等）走 stderr。失败时把它们写进调试日志，
    // 比只报退出码有用得多。
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    // 先算出结果，再统一写调试日志（含 stdout/stderr/退出码），最后返回。
    // stderr_log 在 match 的两个分支里都会被赋值，故用延迟初始化声明。
    let mut stdout_log = String::new();
    let stderr_log: String;
    let result = match cmd.output() {
        Ok(out) => {
            stdout_log = String::from_utf8_lossy(&out.stdout).trim().to_string();
            stderr_log = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if out.status.success() {
                let after = database_signature(&db_dir);
                if after != before {
                    Ok(UpdateOutcome::Updated)
                } else {
                    Ok(UpdateOutcome::AlreadyUpToDate)
                }
            } else if stderr_log.is_empty() {
                Err(format!(
                    "Database update failed with exit code {}",
                    out.status
                ))
            } else {
                Err(format!(
                    "Database update failed (exit {}): {}",
                    out.status, stderr_log
                ))
            }
        }
        Err(e) => {
            let msg = format!("Failed to start freshclam: {e}");
            stderr_log = msg.clone();
            Err(msg)
        }
    };
    debug_log_freshclam(&plan.display, &result, &stdout_log, &stderr_log);
    result
}

/// 数据库目录签名：把所有签名文件（.cvd/.cld/.cud）的「文件名:大小:修改时间」
/// 拼成一段稳定字符串，用来判断 freshclam 跑完之后文件到底有没有变。
fn database_signature(dir: &std::path::Path) -> String {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<String, (u64, std::time::SystemTime)> = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if matches!(ext, "cvd" | "cld" | "cud")
                && let Ok(meta) = std::fs::metadata(&p)
            {
                let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    map.insert(name.to_string(), (meta.len(), mtime));
                }
            }
        }
    }
    let mut sig = String::new();
    for (name, (len, mtime)) in map {
        sig.push_str(&format!("{name}:{len}:{mtime:?}|"));
    }
    sig
}

/// 调试用：把 freshclam 的命令行、退出码、stdout、stderr 追加写到临时目录下的
/// `clv3000_freshclam.log`，方便在代理无界面运行时复现失败时拿到完整现场。
fn debug_log_freshclam(
    command: &str,
    result: &Result<UpdateOutcome, String>,
    stdout: &str,
    stderr: &str,
) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!(
        "[{stamp}] command={command}\n  result={result:?}\n  stdout={stdout}\n  stderr={stderr}\n"
    );
    let path = std::env::temp_dir().join("clv3000_freshclam.log");
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
}
