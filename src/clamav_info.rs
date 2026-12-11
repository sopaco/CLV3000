//! 查询内置 ClamAV 引擎与病毒库版本信息（供「关于」对话框展示）。

use crate::paths;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ClamAvInfo {
    /// 仅「关于」视图使用；Linux 版关于视图只在测试构建里存在，因此生产构建不保留该字段。
    #[cfg(test)]
    pub engine: String,
    #[cfg(test)]
    pub database: String,
}

impl ClamAvInfo {
    /// 采集引擎 + 病毒库信息。仅「关于」视图使用，而 Linux 版关于视图只在测试构建里存在。
    #[cfg(test)]
    pub fn gather() -> Self {
        Self {
            engine: query_engine_version(),
            database: query_database_version(),
        }
    }

    /// 只查病毒库版本（更新完成后刷新界面用，避免再跑一遍引擎查询）。
    pub fn database_version() -> String {
        query_database_version()
    }
}

#[cfg(test)]
fn query_engine_version() -> String {
    if !paths::clamscan_available() {
        return "Not found (ClamAV engine missing)".to_string();
    }
    match run_clamscan_version_flag() {
        Ok(text) => parse_engine_from_clamscan_v(&text).unwrap_or_else(|| first_line(&text)),
        Err(e) => format!("Unavailable ({e})"),
    }
}

fn query_database_version() -> String {
    if !paths::clamscan_available() {
        return summarize_database_files();
    }
    match run_clamscan_version_flag() {
        Ok(text) => parse_database_from_clamscan_v(&text).unwrap_or_else(summarize_database_files),
        Err(_) => summarize_database_files(),
    }
}

/// `clamscan -V` 典型输出：`ClamAV 1.0.6/28901/Mon Jan  1 12:00:00 2024`
fn run_clamscan_version_flag() -> Result<String, String> {
    let mut cmd = Command::new(paths::clamscan_path());
    cmd.arg("-V");
    // ClamAV 的默认库目录常常是空的（系统里没库、或库在 `/var/lib/clamav`、
    // `~/.clamav` 这类非默认位置），不指定 -d 的话 `clamscan -V` 只打印引擎版本、
    // 不带 daily 库编号与日期；显式传入解析到的库目录，让版本号里带上库信息。
    if let Some(db) = paths::resolved_clamav_database_dir() {
        cmd.arg("-d").arg(db);
    }
    let output = cmd.output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !stdout.is_empty() {
        Ok(stdout)
    } else if !stderr.is_empty() {
        Ok(stderr)
    } else if output.status.success() {
        Ok(String::new())
    } else {
        Err(format!("exit {}", output.status))
    }
}

#[cfg(test)]
fn parse_engine_from_clamscan_v(line: &str) -> Option<String> {
    let head = line.split('/').next()?.trim();
    head.strip_prefix("ClamAV")
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(head.to_string()))
}

fn parse_database_from_clamscan_v(line: &str) -> Option<String> {
    let mut parts = line.split('/');
    let _engine = parts.next()?;
    let db_ver = parts.next()?.trim();
    let date = parts.next().map(str::trim).filter(|s| !s.is_empty());
    match date {
        Some(d) => Some(format!("{db_ver} ({d})")),
        None if !db_ver.is_empty() => Some(db_ver.to_string()),
        None => None,
    }
}

#[cfg(test)]
fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or(text).trim().to_string()
}

/// 把版本串拆成「编号 + 日期」两段，供界面分两行展示。
///
/// `parse_database_from_clamscan_v` 产出的形态是 `28170 (Sat Oct 31 14:24:42
/// 2026)`——整串塞进一行太占地方（仪表盘信息卡的主值位只有 ~170px，会被
/// 中间省略成没用的碎片），拆开后编号当主值、日期当说明行。
///
/// 编号是 ClamAV 每日签名库（daily.cvd）的**版本号**，不是数量——所以保持
/// 原始数字形态（`28170`），不加千分位：加了逗号会被读成"两万多条签名"，
/// 跟 `clamscan -V` 的输出也对不上了。
/// 引擎缺失时回退的签名文件名列表（`daily.cvd, daily.cld`）拆不出日期，
/// 这时第二个返回值为 `None`。
pub fn split_version(raw: &str) -> (String, Option<String>) {
    let raw = raw.trim();
    if let Some(open) = raw.find('(') {
        let head = raw[..open].trim();
        let tail = raw[open + 1..].trim_end_matches(')').trim();
        if !head.is_empty() && !tail.is_empty() {
            return (head.to_string(), Some(short_date(tail)));
        }
    }
    (raw.to_string(), None)
}

/// 病毒库日期距 `now` 有多少天。输入既接受 `Oct 25, 2026`（`split_version`
/// 的短日期），也接受 `Sat Oct 25 09:32:57 2026`（`clamscan -V` 原始日期）。
/// 结构不认识返回 `None`——不能凭猜测给出"过期"结论。
pub fn days_old(raw: &str, now: &crate::localtime::Timestamp) -> Option<i64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    let (mon, day, year) = match parts.as_slice() {
        [mon, day, year] => (*mon, *day, *year),
        // Wdy Mon DD HH:MM:SS YYYY
        [_wdy, mon, day, _time, year] => (*mon, *day, *year),
        _ => return None,
    };
    let month = month_from_abbr(mon)?;
    let day: u16 = day.trim_end_matches(',').parse().ok()?;
    let year: u16 = year.parse().ok()?;
    let then = crate::localtime::Timestamp {
        year,
        month,
        day,
        hour: 0,
        minute: 0,
    };
    Some((now.stamp() - then.stamp()).div_euclid(86_400))
}

fn month_from_abbr(mon: &str) -> Option<u16> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(mon))
        .map(|i| i as u16 + 1)
}

/// `Sat Oct 25 09:32:57 2026` → `Oct 25, 2026`；结构不认识就原样返回。
fn short_date(raw: &str) -> String {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    // 形如 `Wdy Mon DD HH:MM:SS YYYY`——DD 可能是单位数（`Jan  1` 里有两个
    // 空格，split_whitespace 已经归一），所以按"5 段 + 末段是 4 位年"判定。
    if parts.len() == 5 && parts[4].len() == 4 && parts[4].chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}, {}", parts[1], parts[2], parts[4])
    } else {
        raw.to_string()
    }
}

/// 引擎不可用时，尽量从 `database\` 目录里的签名文件推断状态。
fn summarize_database_files() -> String {
    let dir = paths::resolved_clamav_database_dir().unwrap_or_else(paths::clamav_database_dir);
    if !dir.is_dir() {
        return format!("Not found ({})", dir.display());
    }
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            let ext = p.extension()?.to_str()?;
            if matches!(ext, "cvd" | "cld" | "cud") {
                p.file_name().map(|n| n.to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect();
    if names.is_empty() {
        return format!("No signature files in {}", dir.display());
    }
    names.sort();
    names.join(", ")
}
