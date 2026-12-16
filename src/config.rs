//! 持久化配置：上次扫描摘要、已忽略的威胁条目。
//! 存放在 `%APPDATA%\CLV3000\config.toml`。

use crate::localtime::Timestamp;
use crate::paths;
use crate::scan::{ScanKind, ScanTrigger};
use clv3000_security_use::{AiEngineConfig, AuditReport};
use serde::{Deserialize, Serialize};

/// 历史记录里保存的单条威胁快照（路径 + 病毒名）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatSnapshot {
    pub path: String,
    pub virus_name: String,
}

/// 历史扫描记录上限（FIFO 淘汰）。
pub const MAX_HISTORY: usize = 100;

/// 单条记录里最多保留的威胁数——避免历史把 config.toml 撑到几 MB。
pub const MAX_RECORDED_THREATS: usize = 200;

/// 一次扫描的持久化摘要。新增字段一律 `#[serde(default)]`，保证老版本
/// config.toml 仍能加载（见 `AppConfig::load`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub time: Timestamp,
    pub threats_found: usize,
    pub scanned_count: usize,
    #[serde(default)]
    pub kind: ScanKind,
    #[serde(default)]
    pub trigger: ScanTrigger,
    /// 扫描耗时（秒）。
    #[serde(default)]
    pub elapsed_secs: f64,
    /// 因权限/读取错误等原因未能扫描的文件数（真实检测缺口）。
    #[serde(default)]
    pub incomplete_count: usize,
    /// 因超过大小上限被策略性跳过的文件数（不是错误，但没有真正扫描）。
    #[serde(default)]
    pub skipped_count: usize,
    /// 当次威胁清单快照（上限见 `MAX_RECORDED_THREATS`）。
    #[serde(default)]
    pub threats: Vec<ThreatSnapshot>,
    /// 扫描目标（自定义扫描时非空）。
    #[serde(default)]
    pub target: Option<String>,
    /// 自动处置之后仍需要用户处理的威胁数。老记录没有该字段：`None` 时按
    /// `threats_found` 处理（保守地视为未处置）。
    #[serde(default)]
    pub unresolved: Option<usize>,
    /// 本次扫描被取消（用户中止）。取消记录进历史，但不参与「上次扫描」状态。
    #[serde(default)]
    pub cancelled: bool,
    /// 本次扫描被自动处置（隔离/删除）的威胁数。
    #[serde(default)]
    pub auto_handled: usize,
}

impl Default for ScanRecord {
    fn default() -> Self {
        Self {
            time: Timestamp::now(),
            threats_found: 0,
            scanned_count: 0,
            kind: ScanKind::Quick,
            trigger: ScanTrigger::Manual,
            elapsed_secs: 0.0,
            incomplete_count: 0,
            skipped_count: 0,
            threats: Vec::new(),
            target: None,
            unresolved: None,
            cancelled: false,
            auto_handled: 0,
        }
    }
}

impl ScanRecord {
    /// 仍待处理的威胁数。新记录用显式 `unresolved`；老记录退回 `threats_found`。
    #[allow(dead_code)]
    pub fn unresolved_count(&self) -> usize {
        self.unresolved.unwrap_or(self.threats_found)
    }
}

/// 数量加千分位：128450 → "128,450"。全盘扫描动辄几十万文件，不加分隔符
/// 一眼看不出量级（"128450 files" 很容易读成 "12845"）。
pub fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// 定时扫描计划：每周几（位掩码，bit0=周一 … bit6=周日）+ 每天固定时刻。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduleConfig {
    /// 生效的星期几，bit i 表示"周一 + i"生效。
    pub days_mask: u8,
    /// 触发时刻（0-23 时）。
    pub hour: u8,
    /// 触发时刻（0-59 分）。
    pub minute: u8,
    /// 扫全盘（false = 闪电扫描）。
    pub scan_full: bool,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            days_mask: 1 << 0, // 默认周一
            hour: 9,
            minute: 0,
            scan_full: false,
        }
    }
}

impl ScheduleConfig {
    /// 某一天（0=周一）是否在计划内。
    pub fn includes_day(&self, weekday: u8) -> bool {
        self.days_mask & (1 << (weekday % 7)) != 0
    }

    /// 计划是否有效：至少选了一天，且时刻在合法范围内。
    pub fn is_valid(&self) -> bool {
        self.days_mask != 0 && self.hour < 24 && self.minute < 60
    }
}

/// 用户点了"忽略"的威胁条目：同一个文件路径 + 同一个病毒名下次扫描不再打扰。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoredEntry {
    pub path: String,
    pub virus_name: String,
}

/// 隔离区里的一条记录：原始路径 + 病毒名 + 隔离时间 + 隔离区里实际的文件名
/// （`stored_name`，不含目录，配合 `paths::quarantine_dir()` 定位真实文件，见 `quarantine.rs`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub original_path: String,
    pub virus_name: String,
    pub quarantined_at: Timestamp,
    pub stored_name: String,
}

/// OpenAI 兼容推理点的用户配置（AI Audit）。
///
/// 空字段回退到 `CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME`
/// 环境变量，方便无 GUI 的测试与命令行环境；三项都齐全才算配置完成。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiOptions {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub model: String,
    /// 单次审计的超时（分钟）。默认 12 分钟：20 次工具调用 + 多轮推理需要留余量。
    #[serde(default = "default_ai_timeout_minutes")]
    pub timeout_minutes: u32,
}

impl std::fmt::Debug for AiOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiOptions")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .field("timeout_minutes", &self.timeout_minutes)
            .finish()
    }
}

fn default_ai_timeout_minutes() -> u32 {
    12
}

impl Default for AiOptions {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_key: String::new(),
            model: String::new(),
            timeout_minutes: default_ai_timeout_minutes(),
        }
    }
}

impl AiOptions {
    /// 解析出实际生效的推理点配置（配置字段优先，空字段用环境变量兜底）。
    /// 三项齐全才返回 `Some`。
    pub fn resolved(&self) -> Option<AiEngineConfig> {
        let pick = |value: &str, key: &str| {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                trimmed.to_string()
            } else {
                std::env::var(key).unwrap_or_default().trim().to_string()
            }
        };
        let config = AiEngineConfig {
            base_url: pick(&self.base_url, "CLV3000_AI_URL"),
            api_key: pick(&self.api_key, "CLV3000_AI_K"),
            model: pick(&self.model, "CLV3000_AI_MODELNAME"),
        }
        .normalized();
        config.is_complete().then_some(config)
    }

    /// GUI 提示用：当前进程环境里是否提供了完整的兜底变量。
    pub fn has_env_fallback(&self) -> bool {
        ["CLV3000_AI_URL", "CLV3000_AI_K", "CLV3000_AI_MODELNAME"]
            .iter()
            .all(|key| {
                std::env::var(key)
                    .map(|value| !value.trim().is_empty())
                    .unwrap_or(false)
            })
    }

    pub fn timeout_secs(&self) -> u64 {
        u64::from(self.timeout_minutes.clamp(1, 60)) * 60
    }
}

/// AI Audit 忽略记录：与 ClamAV 的 `IgnoredEntry`（路径 + 病毒名）分开存放，
/// 避免把 `AI: <title>` 塞进设置页的扫描忽略列表、也避免影响 `is_ignored`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiIgnoredEntry {
    pub path: String,
    pub title: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub last_quick_scan: Option<ScanRecord>,
    pub last_full_scan: Option<ScanRecord>,
    #[serde(default)]
    pub ignored: Vec<IgnoredEntry>,
    /// 已隔离的威胁文件记录，设置页「Quarantine」tab 用来渲染列表 + 支持还原/删除。
    #[serde(default)]
    pub quarantined: Vec<QuarantineEntry>,
    /// 全盘扫描是否包含可移动盘（U盘等），默认不包含，避免扫描时间不可控。
    #[serde(default)]
    pub scan_removable_drives: bool,
    /// 是否自动检查病毒库更新（默认开）。关闭后只能手动点「Update Database」。
    #[serde(default = "default_true")]
    pub auto_update_definitions: bool,
    /// 上次自动/手动检查病毒库更新的时间，用于界面展示"上次检查"。
    #[serde(default)]
    pub last_update_check: Option<Timestamp>,
    /// 开机时自动跑一次闪电扫描（Boot Scan）。
    #[serde(default)]
    pub auto_scan_on_boot: bool,
    /// 定时扫描计划（按周内天 + 固定时刻）。`None` = 不启用。
    #[serde(default)]
    pub scheduled_scan: Option<ScheduleConfig>,
    /// 病毒库更新完成后自动跑一次扫描。
    #[serde(default)]
    pub auto_scan_after_update: bool,
    /// 扫描历史（最新在前，FIFO 上限 `MAX_HISTORY`），History 页「Scans」标签的数据源。
    #[serde(default)]
    pub scan_history: Vec<ScanRecord>,
    /// AI Audit 推理点配置。
    #[serde(default)]
    pub ai: AiOptions,
    /// 最近一次 AI 审计结果。审计结束时由应用写入；处置 finding 后更新。
    #[serde(default)]
    pub last_ai_audit: Option<AuditReport>,
    /// 用户对 AI Audit finding 选择"Ignore"后记录的路径（独立于扫描忽略表）。
    #[serde(default)]
    pub ai_ignored: Vec<AiIgnoredEntry>,
}

fn default_true() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_quick_scan: None,
            last_full_scan: None,
            ignored: Vec::new(),
            quarantined: Vec::new(),
            scan_removable_drives: false,
            // 自动更新默认开：病毒库过期是安全风险，不该让用户自己记得点。
            auto_update_definitions: true,
            last_update_check: None,
            // 三个自动扫描开关默认全关：开机就扫、定时扫都是"用户不在场时
            // 发生的事"，必须由用户明确开启。
            auto_scan_on_boot: false,
            scheduled_scan: None,
            auto_scan_after_update: false,
            scan_history: Vec::new(),
            ai: AiOptions::default(),
            last_ai_audit: None,
            ai_ignored: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        let path = paths::config_file_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) {
        let dir = paths::app_data_dir();
        paths::ensure_dir(&dir);
        if let Ok(text) = toml::to_string_pretty(self) {
            let path = paths::config_file_path();
            if std::fs::write(&path, text).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
    }

    pub fn is_ignored(&self, path: &str, virus_name: &str) -> bool {
        self.ignored
            .iter()
            .any(|e| e.path == path && e.virus_name == virus_name)
    }

    pub fn add_ignored(&mut self, path: String, virus_name: String) {
        let entry = IgnoredEntry { path, virus_name };
        if !self.ignored.contains(&entry) {
            self.ignored.push(entry);
        }
        self.save();
    }

    /// 设置页「Ignored」列表的"移除"按钮用：把某条忽略记录删掉，下次扫描到同一
    /// 文件路径 + 同一病毒名会重新报出来。
    pub fn remove_ignored(&mut self, path: &str, virus_name: &str) {
        self.ignored
            .retain(|e| !(e.path == path && e.virus_name == virus_name));
        self.save();
    }

    pub fn add_quarantined(&mut self, entry: QuarantineEntry) {
        self.quarantined.push(entry);
        self.save();
    }

    /// 追加一条扫描历史（最新在前，超过上限淘汰最旧记录）并落盘。
    pub fn record_scan(&mut self, record: ScanRecord) {
        self.scan_history.insert(0, record);
        self.scan_history.truncate(MAX_HISTORY);
        self.save();
    }

    /// 清空扫描历史（历史页的清理动作）。只删历史列表：`last_quick_scan` /
    /// `last_full_scan` 与隔离区/忽略表都不动。
    pub fn clear_scan_history(&mut self) {
        self.scan_history.clear();
        self.save();
    }

    /// 按 `stored_name`（隔离区里的实际文件名，唯一）移除一条隔离记录并落盘；
    /// 返回被移除的记录，供调用者（还原/彻底删除）拿到 `original_path` 等字段。
    pub fn remove_quarantined(&mut self, stored_name: &str) -> Option<QuarantineEntry> {
        let idx = self
            .quarantined
            .iter()
            .position(|e| e.stored_name == stored_name)?;
        let entry = self.quarantined.remove(idx);
        self.save();
        Some(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_options_debug_redacts_api_key() {
        let options = AiOptions {
            base_url: "https://example.test/v1".to_string(),
            api_key: "sk-super-secret-key".to_string(),
            model: "m".to_string(),
            timeout_minutes: 12,
        };
        let text = format!("{options:?}");
        assert!(!text.contains("sk-super-secret-key"));
        assert!(text.contains("[REDACTED]"));
    }
}
