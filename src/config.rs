//! 持久化配置：上次扫描摘要、已忽略的威胁条目。
//! 存放在 `~/.config/CLV3000/config.toml`（见 `paths::config_file_path`）。

use crate::localtime::Timestamp;
use crate::paths;
use crate::scan::{ScanKind, ScanTrigger};
use clv3000_security_use::{AiEngineConfig, AuditReport};
use serde::{Deserialize, Serialize};

/// 一次威胁发现的快照：隔离/忽略/文件被删后仍要留在历史里，供事后审计。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatSnapshot {
    pub path: String,
    pub virus_name: String,
}

/// 一次完整扫描的持久化摘要。新增字段一律 `#[serde(default)]`，
/// 保证老版本 config.toml 仍能加载（见 `AppConfig::load`）。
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
    /// `threats_found` 处理（保守地视为未处置），避免旧配置被误读成"已安全"。
    #[serde(default)]
    pub unresolved: Option<usize>,
    /// 本次扫描被取消（用户中止 / 代理重启）。取消记录进历史，但不参与
    /// 「上次扫描」状态，避免半截结果被当成安全结论。
    #[serde(default)]
    pub cancelled: bool,
    /// 本次扫描被自动处置（隔离/删除）的威胁数。
    #[serde(default)]
    pub auto_handled: usize,
}

impl ScanRecord {
    /// 仍待处理的威胁数。新记录用显式 `unresolved`；老记录退回 `threats_found`。
    pub fn unresolved_count(&self) -> usize {
        self.unresolved.unwrap_or(self.threats_found)
    }
}

/// 单条记录里最多保留的威胁数——避免历史把 config.toml 撑到几 MB。
pub const MAX_RECORDED_THREATS: usize = 200;
/// 历史扫描记录上限（FIFO 淘汰）。
pub const MAX_HISTORY: usize = 100;

/// 实时监控检出的一条风险程序。历史页「Real-time」标签的数据源。
///
/// 与 `ScanRecord` 不同，这里一条记录只对应一次检出——实时防护按文件粒度拦截，
/// 没有"一次扫描的汇总"这层结构。写入口在代理（`handle_detection`），所以 GUI
/// 的整文件保存必须像 `scan_history` 一样以磁盘为准（见 `AppConfig::save`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RealtimeDetection {
    pub time: Timestamp,
    pub virus_name: String,
    pub path: String,
    /// 是否成功隔离。失败时文件已被拦下，但仍留在原处。
    #[serde(default)]
    pub quarantined: bool,
}

/// 实时监控检出记录上限（FIFO 淘汰）。和扫描历史同一量级：历史页要能回溯
/// 一段时间，但不能让 config.toml 无限膨胀。
pub const MAX_REALTIME_HISTORY: usize = 100;

impl Default for ScanRecord {
    fn default() -> Self {
        Self {
            time: Timestamp::now(),
            threats_found: 0,
            scanned_count: 0,
            kind: ScanKind::Quick,
            trigger: crate::scan::ScanTrigger::Manual,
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
    /// 生效的星期几，bit i 表示"周一 + i"生效。`daily = true` 时忽略该字段。
    pub days_mask: u8,
    /// 触发时刻（0-23 时）。
    pub hour: u8,
    /// 触发时刻（0-59 分）。
    pub minute: u8,
    /// 扫全盘（false = 闪电扫描）。
    pub scan_full: bool,
    /// 每天运行（忽略 `days_mask`）。老配置没有该字段，默认按星期选择。
    #[serde(default)]
    pub daily: bool,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            days_mask: 1 << 0, // 默认周一
            hour: 9,
            minute: 0,
            scan_full: false,
            daily: false,
        }
    }
}

impl ScheduleConfig {
    /// 某一天（0=周一）是否在计划内。
    pub fn includes_day(&self, weekday: u8) -> bool {
        self.daily || self.days_mask & (1 << (weekday % 7)) != 0
    }

    /// 计划是否有效：至少选了一天（或每天模式），且时刻在合法范围内。
    pub fn is_valid(&self) -> bool {
        (self.daily || self.days_mask != 0) && self.hour < 24 && self.minute < 60
    }

    /// 计划时刻换算成"当天第几分钟"。
    pub fn minute_of_day(&self) -> i32 {
        i32::from(self.hour) * 60 + i32::from(self.minute)
    }
}

/// 用户点了"忽略"的威胁条目：同一个文件路径 + 同一个病毒名下次扫描不再打扰。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoredEntry {
    pub path: String,
    pub virus_name: String,
    /// 忽略时刻：老配置中没有该字段，加载后视为立即过期并清理。
    #[serde(default)]
    pub ignored_at: Option<Timestamp>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub last_quick_scan: Option<ScanRecord>,
    pub last_full_scan: Option<ScanRecord>,
    /// 最近一次**完成的**扫描（任意类型/来源），用于首页"最近活动"与自定义
    /// 扫描的时效显示。老配置没有该字段。
    #[serde(default)]
    pub last_activity: Option<ScanRecord>,
    /// 当前仍需要用户处理的威胁集合（自动处置后剩余 + 手动处置会从中移除）。
    /// 首页的 "At Risk" 以它为准：一次干净的闪电扫描不会把此前未处理的威胁
    /// 洗白，手动隔离/忽略后也能立刻恢复安全状态。
    #[serde(default)]
    pub unresolved_threats: Vec<ThreatSnapshot>,
    /// `unresolved_threats` 是否已经是可信的完整集合。老配置没有该字段：
    /// 在第一次新扫描/处置之前，首页退回按"上次扫描记录"推断（保守地认为
    /// 当时发现的威胁仍未处理）。
    #[serde(default)]
    pub unresolved_known: bool,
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
    /// 最近一次成功完成的定时扫描时刻。代理用它判断"错过的档位要不要补扫"
    /// （例如电脑在计划时刻休眠，唤醒后补一次）。
    #[serde(default)]
    pub last_scheduled_scan: Option<Timestamp>,
    /// 扫描历史（最新在前，FIFO 淘汰，上限 `MAX_HISTORY`）。
    #[serde(default)]
    pub scan_history: Vec<ScanRecord>,
    /// 实时监控检出历史（最新在前，FIFO 淘汰，上限 `MAX_REALTIME_HISTORY`）。
    /// 代理写入；历史页「Real-time」标签读取。
    #[serde(default)]
    pub realtime_history: Vec<RealtimeDetection>,
    /// 自定义扫描选项（深度模式 / 用户目录清单）。
    #[serde(default)]
    pub scan_options: ScanOptions,
    /// 实时监控（clamonacc）：开关、监听目录、排除目录。
    #[serde(default)]
    pub realtime: RealtimeOptions,
    /// 启动自检的提醒状态（是否已经关过"缺少组件"的安装引导）。
    #[serde(default)]
    pub setup: SetupOptions,
    /// GUI 窗口尺寸/最大化状态。由 GUI 保存；代理不修改。
    #[serde(default)]
    pub window: WindowOptions,
    /// AI 安全审计的推理点配置（OpenAI 兼容）。
    #[serde(default)]
    pub ai: AiOptions,
    /// 最近一次 AI 审计结果。由代理写入；GUI 只读并在处置后更新 findings。
    #[serde(default)]
    pub last_ai_audit: Option<AuditReport>,
}

/// OpenAI 兼容推理点的用户配置。
///
/// 字段全部允许为空：空字段按 [`AiOptions::resolved`] 回落到
/// `CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME` 环境变量，
/// 方便无 GUI 的测试与容器环境；三项都齐全才算配置完成。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiOptions {
    #[serde(default)]
    pub base_url: String,
    /// API Key。config.toml 本身以 0600 落盘（见 `save_unlocked`）。
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub model: String,
    /// 单次审计的超时（分钟）。默认 7 分钟：推理模型 + 多轮工具调用需要留余量。
    #[serde(default = "default_ai_timeout_minutes")]
    pub timeout_minutes: u32,
}

fn default_ai_timeout_minutes() -> u32 {
    7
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

/// 窗口偏好：允许用户缩放/最大化，并在下次启动时恢复。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct WindowOptions {
    #[serde(default = "default_window_size")]
    pub size: [f32; 2],
    #[serde(default)]
    pub maximized: bool,
}

impl Default for WindowOptions {
    fn default() -> Self {
        Self {
            size: default_window_size(),
            maximized: false,
        }
    }
}

fn default_window_size() -> [f32; 2] {
    [900.0, 600.0]
}

/// 启动自检的持久化状态。
///
/// 组件是否安装由每次启动的实际探测决定；这里只记住"用户是不是已经明确忽略过
/// 那个引导弹窗"，避免每次开应用都弹一遍。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupOptions {
    /// 用户主动关闭过"缺少组件"的安装引导：不再在启动时自动弹出。
    /// 首页与病毒库页仍会持续提示，用户可以随时手动重新打开。
    #[serde(default)]
    pub auto_install_dismissed: bool,
    /// 用户看过/关掉了首页的"实时防护还没开启"首次引导。
    #[serde(default)]
    pub realtime_prompt_dismissed: bool,
}

fn default_true() -> bool {
    true
}

/// ClamAV 病毒库档位：在一次扫描里加载哪些签名。
///
/// 病毒库同时决定「能认出多少恶意文件」和「加载要多久、占多少内存」，两者
/// 只能取舍。做成三个显式档位，而不是让用户自己往目录里删文件：
///
/// - [`Daily`](Self::Daily)（默认）：只加载 `daily.cvd`。日常新签名几乎都在
///   daily 里，加载最快、常驻内存最小——配合常驻 clamd 后基本感觉不到病毒库
///   开销。代价是认不出 main 里那些多年前的老病毒（日常几乎不会遇到）。
/// - [`Full`](Self::Full)：`main.cvd` + `daily.cvd`。main 是历史签名库，能多
///   认约 300 万条老样本，代价是首次加载慢一倍以上、常驻内存明显变大。
/// - [`Bytecode`](Self::Bytecode)：`daily.cvd` + `bytecode.cvd`，并打开
///   ClamAV 的 bytecode 启发式引擎。bytecode 是**通用规则**而不是具体签名，
///   能覆盖部分变种/未知样本；每条规则要 JIT 编译执行，所以扫描明显变慢。
///
/// 注意：这个档位只作用于**按需扫描**（手动/定时/自定义目标）。实时监控走
/// 系统 `clamd`，它的库由发行版 `/etc/clamav/clamd.conf` 决定，改这里不会
/// 影响它——设置页里必须如实说明，不能让用户以为实时监控也变快了。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseProfile {
    #[default]
    Daily,
    Full,
    Bytecode,
}

impl DatabaseProfile {
    /// 设置页按这个顺序渲染选项（默认项在最前）。
    pub const ALL: [Self; 3] = [Self::Daily, Self::Full, Self::Bytecode];

    /// 紧凑选择器上的可见文字。
    pub fn chip_label(self) -> &'static str {
        match self {
            Self::Daily => "Daily only",
            Self::Full => "Daily + main",
            Self::Bytecode => "Daily + heuristics",
        }
    }

    /// 无障碍名（kittest / 屏幕阅读器）。与可见文字分开：可见文字为了排布
    /// 紧凑做过省略，读屏时要说全。
    pub fn accessible_label(self) -> &'static str {
        match self {
            Self::Daily => "Daily only (high performance)",
            Self::Full => "Daily + main (comprehensive)",
            Self::Bytecode => "Daily + bytecode heuristics",
        }
    }

    /// 一行说明，选中的档位下方展示。
    pub fn description(self) -> &'static str {
        match self {
            Self::Daily => {
                "Loads daily.cvd only — fastest startup, lowest memory. Recommended for \
                 everyday protection."
            }
            Self::Full => {
                "Loads main.cvd + daily.cvd — about 3.6M signatures including years-old \
                 malware. Slower startup and much more RAM."
            }
            Self::Bytecode => {
                "Adds ClamAV's generic bytecode heuristics to daily.cvd — catches some \
                 unseen variants, but every file is slower to scan."
            }
        }
    }

    /// 病毒库状态行里的短描述（病毒库页/关于页）。
    pub fn summary(self) -> &'static str {
        match self {
            Self::Daily => "daily.cvd",
            Self::Full => "main.cvd + daily.cvd",
            Self::Bytecode => "daily.cvd + bytecode heuristics",
        }
    }

    /// 稳定的短标识：配置文件里的值、clamd 库目录软链农场的子目录名。
    pub fn key(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Full => "full",
            Self::Bytecode => "bytecode",
        }
    }

    /// 这一档需要加载的官方库文件基名（扩展名 `.cvd`/`.cld` 由解析器决定，
    /// 增量更新后文件会变成 `.cld`）。
    pub fn db_stems(self) -> &'static [&'static str] {
        match self {
            Self::Daily => &["daily"],
            Self::Full => &["main", "daily"],
            Self::Bytecode => &["bytecode", "daily"],
        }
    }

    /// 是否需要打开 bytecode 启发式引擎（独立 clamscan 的 `--bytecode=`、
    /// clamd.conf 的 `Bytecode`）。
    pub fn bytecode(self) -> bool {
        matches!(self, Self::Bytecode)
    }
}

/// 手动扫描发现威胁后的自动处置方式。
///
/// 只作用于**用户主动发起**的扫描（Quick / Full 的 Start、文件管理器「打开
/// 方式」、应用内自定义目标）。开机/定时扫描在后台跑，自动删文件太激进；
/// 隔离后的复验扫描只负责确认结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanAction {
    /// 默认：移进隔离区，可在设置页还原。
    #[default]
    Quarantine,
    /// 直接删除文件（不可恢复，仅用于用户明确要求的场景）。
    Delete,
    /// 只报告，不碰文件（旧行为）。
    Report,
}

impl ScanAction {
    /// 设置页按这个顺序渲染选项（默认项在最前）。
    pub const ALL: [Self; 3] = [Self::Quarantine, Self::Delete, Self::Report];

    pub fn chip_label(self) -> &'static str {
        match self {
            Self::Quarantine => "Quarantine",
            Self::Delete => "Delete",
            Self::Report => "Report only",
        }
    }

    /// 无障碍名（kittest / 屏幕阅读器）。
    pub fn accessible_label(self) -> &'static str {
        match self {
            Self::Quarantine => "Quarantine detected files",
            Self::Delete => "Delete detected files permanently",
            Self::Report => "Report only, leave files untouched",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Quarantine => {
                "Moves threats into the quarantine folder, where you can restore or \
                 delete them later."
            }
            Self::Delete => {
                "Deletes detected files immediately. This cannot be undone — quarantining \
                 is safer."
            }
            Self::Report => "Lists threats and waits for you to choose an action.",
        }
    }

    /// 该处置方式是否适用于这次扫描。
    pub fn applies_to(self, trigger: ScanTrigger) -> bool {
        self != Self::Report
            && matches!(
                trigger,
                ScanTrigger::Manual | ScanTrigger::FileManager | ScanTrigger::Custom
            )
    }
}

/// 用户可配置的扫描范围。全盘扫描的引擎开关由这里决定，不再全部硬编码。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanOptions {
    /// 手动扫描检出后的处置方式（隔离 / 删除 / 只报告）。
    #[serde(default)]
    pub threat_action: ScanAction,
    /// 深度模式：打开 bytecode / PUA / 归档 / 文档解析，并放宽大小与单文件超时。
    /// 明显更慢，但对脚本/文档载荷与拆包木马是唯一检出途径。
    #[serde(default)]
    pub deep_mode: bool,
    /// 用户指定的额外扫描根目录（例如 `/mnt/data`）。
    #[serde(default)]
    pub extra_roots: Vec<String>,
    /// 用户指定的排除目录子树（绝对路径，支持家目录下的 `~/` 前缀）。
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// 优先用 ClamAV 守护进程（clamdscan）扫描：省掉每次扫描重新加载病毒库的
    /// 几秒开销。守护进程不可用时自动退回独立的 clamscan。
    #[serde(default = "default_true")]
    pub use_clamd: bool,
    /// 加载哪一档病毒库（默认只加载 daily，见 [`DatabaseProfile`]）。
    #[serde(default)]
    pub database_profile: DatabaseProfile,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            threat_action: ScanAction::default(),
            deep_mode: false,
            extra_roots: Vec::new(),
            exclude_paths: Vec::new(),
            use_clamd: true,
            database_profile: DatabaseProfile::default(),
        }
    }
}

/// 实时监控（clamonacc / fanotify）配置。
///
/// 开关默认**开**：实时监控是杀毒软件的基本承诺。但真正启动 clamonacc 需要
/// root（fanotify）和 `clamav-daemon`，所以第一次必须由用户显式授权一次
/// （`authorized`），之后才允许随应用启动静默拉起——否则每次开应用都弹
/// polkit 密码框，没人受得了。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RealtimeOptions {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 是否已经成功授权（启动过）一次。未授权的 `enabled = true` 只表示"想要"，
    /// 设置页会显示「需要完成设置」和一个启用按钮。
    #[serde(default)]
    pub authorized: bool,
    /// 监听的目录（默认只覆盖用户内容目录、用户应用目录与可移动存储；
    /// clamonacc 不接受 `/` 作为监听根）。
    #[serde(default = "default_realtime_watch")]
    pub watch_paths: Vec<String>,
    /// 不监听的目录子树。默认只留一小份"安全网"（伪文件系统、缓存、私钥
    /// 目录等）——默认监听范围已经很窄，只有用户自己把 `~` 之类的大目录加
    /// 进来时才需要它们兜底。
    #[serde(default = "default_realtime_excludes")]
    pub exclude_paths: Vec<String>,
    /// 按**目录名/文件名**排除的条目，不限定绝对路径：`target` 会跳过任意
    /// 项目里的 `target/`，`node_modules` 会跳过任意层级的 `node_modules/`。
    ///
    /// 这些目录几乎全是构建工具生成、可随时重建的内容；实时扫描它们只会把
    /// `cargo build`、`npm install`、`flutter run` 拖慢几个数量级。默认清单按
    /// 语言/生态给出（Rust、.NET、Node/Web、Python、Java/Kotlin/Android、
    /// iOS、Flutter），用户可在配置里追加（如 `*.egg-info`）。
    ///
    /// 注意：这是**目录名级**规则，无法区分"项目里的 node_modules"和"用户
    /// 自己命名成 node_modules 的资料目录"。需要更精确的范围时请用
    /// `exclude_paths` 指定绝对路径。
    #[serde(default = "default_realtime_exclude_names")]
    pub exclude_names: Vec<String>,
}

impl Default for RealtimeOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            authorized: false,
            watch_paths: default_realtime_watch(),
            exclude_paths: default_realtime_excludes(),
            exclude_names: default_realtime_exclude_names(),
        }
    }
}

/// 默认监听目录：只覆盖**恶意文件真正会落地的地方**。
///
/// 需求（2026-12）：不做整机实时监控——普通用户在 Linux 上写不了系统目录，
/// 全盘/全家目录 fanotify 只会带来持续扫描开销。默认只监听：
/// - 用户内容目录（Downloads / Desktop / Documents）：下载、解压、U 盘拷贝
///   的第一落点；
/// - 用户自己安装的应用与可执行文件（`~/Applications` 放 AppImage，
///   `~/bin` / `~/.local/bin` 放用户级命令）；
/// - 可移动存储的挂载根（Ubuntu/Debian 是 `/media`，
///   Fedora/Arch 是 `/run/media`）。
///
/// 系统目录（`/usr/bin`、`/opt`…）**不默认监听**：它们由包管理器写入、普通
/// 用户改不了，实时扫它们只会让每条命令的执行都排队等 clamd；真被改写了也
/// 说明攻击者已经拿到 root，实时监控拦不住。用户需要时可以在设置页手动加。
///
/// 不存在于本机的路径会在启动时被跳过（见 `realtime.rs`），留在配置里等目录
/// 出现后自动生效；用户可以在设置页随时增删。
fn default_realtime_watch() -> Vec<String> {
    vec![
        // 用户内容目录
        "~/Downloads",
        "~/Desktop",
        "~/Documents",
        // 用户安装的应用 / 可执行文件
        "~/Applications",
        "~/bin",
        "~/.local/bin",
        // 可移动存储挂载根（不同发行版各用一个）
        "/media",
        "/run/media",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// 默认排除目录：默认监听范围很窄，这里只保留一份**安全网**，防止用户把
/// `~`、`/var` 之类的大目录加进监听后，把伪文件系统、缓存和私钥目录也拖进
/// fanotify + clamd 扫描。
///
/// 取舍标准：**要么是内核/运行时伪文件系统，要么是高频改写且没有检测价值的
/// 缓存/临时目录，要么是病毒库自身/私钥**。这些路径要么读一半就变、要么
/// 扫描价值接近零；`/proc`、`/sys`、`/dev` 还会让 clamonacc 报一堆无意义的
/// I/O 错误。
pub fn default_realtime_excludes() -> Vec<String> {
    vec![
        // 内核/运行时伪文件系统
        "/proc",
        "/sys",
        "/dev",
        // 不能整个排除 `/run`：可移动存储可能挂在 `/run/media`。只排除其中
        // 高频改写的运行时子目录。
        "/run/user",
        "/run/lock",
        // 高频临时目录
        "/tmp",
        "/var/tmp",
        // ClamAV 自己的库（扫自己的库既慢又可能和 freshclam 抢锁）
        "/var/lib/clamav",
        // 用户级缓存、回收站与私钥：高频改写或不该送进扫描器
        "~/.cache",
        "~/.local/share/Trash",
        "~/.ssh",
        "~/.gnupg",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// 默认按名字排除的目录：各语言/生态的构建产物与包缓存。
///
/// 只放**名字本身已经足够独特**的项；`build`、`bin`、`obj`、`dist` 这类
/// 普通用户也会用的名字不在这里，而是由 [`GENERATED_DIR_RULES`] 结合项目
/// 标记文件（`build.gradle`、`.csproj`、`package.json`…）判断，避免把
/// `~/Downloads/build` 里真正需要扫描的内容误排除。
pub fn default_realtime_exclude_names() -> Vec<String> {
    vec![
        // 版本控制内部数据：对象库体积大、内容不可执行，且损坏时由 VCS 重建。
        ".git",
        ".svn",
        ".hg",
        ".bzr",
        // Rust
        "target",
        ".cargo",
        ".rustup",
        // Node / 前端
        "node_modules",
        "bower_components",
        ".npm",
        ".yarn",
        ".pnpm-store",
        ".bun",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".parcel-cache",
        ".angular",
        ".expo",
        // Python
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "virtualenv",
        // Java / Kotlin / Android
        ".gradle",
        ".idea",
        ".kotlin",
        ".android",
        ".cxx",
        ".externalNativeBuild",
        // iOS / Swift
        "Pods",
        "DerivedData",
        ".build",
        "xcuserdata",
        // Flutter / Dart
        ".dart_tool",
        ".pub-cache",
        ".flutter-plugins",
        ".flutter-plugins-dependencies",
        // .NET
        ".vs",
        ".nuget",
        ".m2",
        "TestResults",
        // Terraform / 基础设施
        ".terraform",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// 「名字很普通、但在项目里通常是生成目录」的规则。
///
/// `markers` 是项目根标记文件：只有当匹配目录的祖先里存在这些文件之一时，
/// 才认为它是构建产物。比如 `~/Downloads/build` 不会被排除，而
/// `~/code/app/build`（旁边有 `build.gradle`）会被整棵跳过。
/// 空 `markers` 表示无条件排除。
struct GeneratedDirRule {
    pattern: &'static str,
    markers: &'static [&'static str],
}

const GENERATED_DIR_RULES: &[GeneratedDirRule] = &[
    GeneratedDirRule {
        pattern: "build",
        markers: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "pom.xml",
            "pubspec.yaml",
            "Package.swift",
            "Podfile",
            "CMakeLists.txt",
            "meson.build",
        ],
    },
    GeneratedDirRule {
        pattern: "bin",
        markers: &["*.csproj", "*.fsproj", "*.vbproj", "*.sln"],
    },
    GeneratedDirRule {
        pattern: "obj",
        markers: &["*.csproj", "*.fsproj", "*.vbproj", "*.sln"],
    },
    GeneratedDirRule {
        pattern: "dist",
        markers: &[
            "package.json",
            "pyproject.toml",
            "setup.py",
            "Cargo.toml",
            "pom.xml",
            "*.csproj",
        ],
    },
    GeneratedDirRule {
        pattern: "out",
        markers: &[
            "build.gradle",
            "build.gradle.kts",
            "pom.xml",
            "package.json",
        ],
    },
    GeneratedDirRule {
        pattern: "coverage",
        markers: &[
            "package.json",
            "pyproject.toml",
            ".nycrc",
            ".coveragerc",
            "jest.config.js",
        ],
    },
    GeneratedDirRule {
        pattern: "vendor",
        markers: &["go.mod", "composer.json", "Gemfile"],
    },
    GeneratedDirRule {
        pattern: "packages",
        markers: &[".sln", "package.json", "lerna.json", "pnpm-workspace.yaml"],
    },
    GeneratedDirRule {
        pattern: "artifacts",
        markers: &["*.sln", "*.csproj", "Cargo.toml"],
    },
];

/// 是否为「构建/包管理器生成、可随时重建」的目录名。
///
/// 这是实时监控与扫描共用的判定：`path` 的任意一层目录命中规则即返回
/// `true`。`extra_names` 是用户在配置里追加的名字（无条件排除），支持
/// `*` / `?` 通配。
///
/// **该版本把 `path` 自身也当成目录**，只应用于"已经确定是目录"的场景
/// （全盘扫描的目录剪枝、实时监控挂标记前的目录判定）。普通文件的路径必须用
/// [`is_generated_excluded_file`]：否则一个恰好叫 `target` / `node_modules`
/// 的文件会被当成构建目录排除，等于给恶意程序留了一个改名就能躲开扫描的口子。
pub fn is_generated_excluded_path(path: &std::path::Path, extra_names: &[String]) -> bool {
    is_generated_excluded_impl(path, extra_names, true)
}

/// [`is_generated_excluded_path`] 的文件版本：只检查**父目录**的目录名，
/// 不把文件自身的名字当成目录规则命中。
pub fn is_generated_excluded_file(path: &std::path::Path, extra_names: &[String]) -> bool {
    is_generated_excluded_impl(path, extra_names, false)
}

fn is_generated_excluded_impl(
    path: &std::path::Path,
    extra_names: &[String],
    leaf_is_dir: bool,
) -> bool {
    let mut ancestors = path.ancestors();
    if !leaf_is_dir {
        // 跳过 `path` 自身：命中的必须是它的某一层**目录**。
        ancestors.next();
    }
    for ancestor in ancestors {
        let Some(name) = ancestor.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if extra_names
            .iter()
            .any(|pattern| name_matches(pattern, name))
        {
            return true;
        }
        let Some(rule) = GENERATED_DIR_RULES.iter().find(|r| r.pattern == name) else {
            continue;
        };
        if rule.markers.is_empty() || has_project_marker(ancestor, rule.markers) {
            return true;
        }
    }
    false
}

/// 从 `dir` 向上最多看 6 层，找规则里的标记文件。项目根通常就在匹配目录的
/// 上一两层；限制层数避免在 `/` 下做大范围 stat。
///
/// 每层只 `read_dir` **一次**：`markers` 里可能有好几个 `*.csproj` 这类通配
/// 项，逐项各读一遍目录在事件热路径上是 4 倍的无谓开销（`~/bin`、`~/.local/bin`
/// 恰好是默认监听根，`bin` 规则就挂在这里）。
fn has_project_marker(dir: &std::path::Path, markers: &[&str]) -> bool {
    let mut current = Some(dir);
    for _ in 0..6 {
        let Some(candidate) = current else {
            break;
        };
        if dir_has_marker(candidate, markers) {
            return true;
        }
        current = candidate.parent();
    }
    false
}

/// 单层目录的标记判定：非通配项直接 `stat`（便宜，且常见情况在 `read_dir`
/// 之前就能命中），通配项共用同一次 `read_dir`。
fn dir_has_marker(dir: &std::path::Path, markers: &[&str]) -> bool {
    let mut globs = Vec::new();
    for marker in markers {
        if marker.contains(['*', '?']) {
            globs.push(*marker);
        } else if dir.join(marker).exists() {
            return true;
        }
    }
    if globs.is_empty() {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| globs.iter().any(|glob| glob_match(glob, name)))
    })
}

/// 目录名匹配：无通配符的常见项直接做字符串比较，避免每个事件都为几十个
/// 默认名字分配 `Vec<char>`（实时事件路径上这点分配开销会被放大）。
fn name_matches(pattern: &str, name: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == name;
    }
    glob_match(pattern, name)
}

/// 极简通配匹配：只支持 `*`（任意长度）和 `?`（任意单字符），不跨 `/`。
/// 目录名里不会有 `/`，所以不需要路径分隔符语义。
fn glob_match(pattern: &str, text: &str) -> bool {
    // 绝大多数规则/标记是 `*.csproj`、`*.egg-info` 这种"单星号 + 固定后缀"：
    // `ends_with` 不需要为 pattern/text 各分配一个 `Vec<char>`。这个函数在
    // `read_dir` 的逐条目循环里被调用，分配开销会被目录条目数放大。
    // 语义与下面的实现一致（`*` 允许匹配空串，与 `ends_with` 相同）。
    if let Some(suffix) = pattern.strip_prefix('*')
        && !suffix.contains(['*', '?'])
    {
        return text.ends_with(suffix);
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(star_pos) = star {
            pi = star_pos + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl RealtimeOptions {
    /// 实际交给 clamonacc 的监听目录。
    ///
    /// 规则：
    /// - `/` 会被丢掉：clamonacc 明确拒绝把 `/` 作为 `OnAccessIncludePath`
    ///   （fanotify 挂全盘会让关键系统文件的访问全部被阻塞，有内核级死锁风险）。
    /// - 被排除清单完整覆盖的监听根直接丢掉：用户明确不看的目录不该再挂
    ///   fanotify。注意只丢"监听根 ⊆ 排除目录"的情况，父目录仍然监听、
    ///   由 `--exclude-list` 跳过其中的排除子树。
    /// - 去掉被其它监听根包含的子目录：父目录已经递归覆盖，重复的 include
    ///   会让 clamonacc 报重复路径或在同一 inode 上挂多个 mark。
    pub fn resolved_watch(&self) -> Vec<std::path::PathBuf> {
        let excludes = self.resolved_excludes();
        let mut watch: Vec<std::path::PathBuf> = self
            .watch_paths
            .iter()
            .filter_map(|p| expand_home(p))
            .filter(|p| p != std::path::Path::new("/"))
            .filter(|p| !excludes.iter().any(|excluded| p.starts_with(excluded)))
            .collect();
        watch.sort();
        watch.dedup();
        let mut resolved: Vec<std::path::PathBuf> = Vec::with_capacity(watch.len());
        for path in watch {
            if resolved.iter().any(|parent| path.starts_with(parent)) {
                continue;
            }
            resolved.push(path);
        }
        resolved
    }

    /// 排除目录的绝对路径。
    pub fn resolved_excludes(&self) -> Vec<std::path::PathBuf> {
        self.exclude_paths
            .iter()
            .filter_map(|p| expand_home(p))
            .collect()
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_quick_scan: None,
            last_full_scan: None,
            last_activity: None,
            unresolved_threats: Vec::new(),
            unresolved_known: false,
            ignored: Vec::new(),
            quarantined: Vec::new(),
            scan_removable_drives: false,
            // 自动更新默认开：病毒库过期是安全风险，不该让用户自己记得点。
            auto_update_definitions: true,
            last_update_check: None,
            // 自动扫描开关默认全关：开机就扫、定时扫都是"用户不在场时
            // 发生的事"，必须由用户明确开启。
            auto_scan_on_boot: false,
            scheduled_scan: None,
            last_scheduled_scan: None,
            scan_history: Vec::new(),
            realtime_history: Vec::new(),
            scan_options: ScanOptions::default(),
            realtime: RealtimeOptions::default(),
            setup: SetupOptions::default(),
            window: WindowOptions::default(),
            ai: AiOptions::default(),
            last_ai_audit: None,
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
        let _lock = ConfigLock::acquire();
        // GUI 用整文件保存用户设置。扫描历史、最后一次扫描、更新时间与隔离
        // 记录由代理写入；用磁盘上的版本覆盖内存里的旧副本，避免扫描刚结束
        // 时 GUI 的一次保存把它们抹掉。隔离区的增删走 `commit`（已经落盘并
        // 回读），所以这里以磁盘为准不会丢掉用户刚做的隔离操作。
        let mut config = self.clone();
        let disk = Self::load();
        config.scan_history = disk.scan_history;
        config.realtime_history = disk.realtime_history;
        config.last_quick_scan = disk.last_quick_scan;
        config.last_full_scan = disk.last_full_scan;
        config.last_activity = disk.last_activity;
        config.unresolved_threats = disk.unresolved_threats;
        config.unresolved_known = disk.unresolved_known;
        config.last_scheduled_scan = disk.last_scheduled_scan;
        config.last_update_check = disk.last_update_check;
        config.quarantined = disk.quarantined;
        // AI 审计结果由代理写入；GUI 保存设置时不能把它覆盖回旧副本。
        config.last_ai_audit = disk.last_ai_audit;
        config.save_unlocked();
    }

    fn save_unlocked(&self) {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let dir = paths::app_data_dir();
        paths::ensure_dir(&dir);
        let Ok(text) = toml::to_string_pretty(self) else {
            return;
        };
        let path = paths::config_file_path();
        // 先写临时文件再 rename：GUI 与后台代理都可能写配置。直接 `write` 中途
        // 被杀（注销、崩溃）会留下半截 TOML，下次 `load` 解析失败会把整份配置
        // 退回默认值，等于把用户的设置与隔离记录一起清空。
        //
        // 临时文件名带上 pid：GUI 与代理各自有自己的 tmp，不会互相覆盖再
        // rename 出一个"对方的半成品"。
        let tmp = path.with_extension(format!("toml.{}.tmp", std::process::id()));
        // 配置里有扫描历史、忽略路径、隔离记录（含原始路径与病毒名），不该让
        // 同机其他用户读到。先删旧 tmp，再以 0600 创建：即使 umask 宽松也不会
        // 出现世界可读的窗口。
        let _ = std::fs::remove_file(&tmp);
        let written = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut file| file.write_all(text.as_bytes()));
        if written.is_ok() {
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::rename(&tmp, &path);
            // 应用自己写的配置，同步更新完整性基线；外部改动才会被识别为篡改。
            crate::selfprotect::record_written(&path);
        }
    }

    /// 在跨进程排他锁内对**磁盘上最新的配置**做一次读-改-写。
    ///
    /// 代理写扫描历史、隔离记录、`last_update_check` 时必须用它：如果拿启动时
    /// 的旧副本整文件覆盖，会把 GUI 刚保存的设置一起抹掉。GUI 的整文件
    /// [`save`](Self::save) 也走同一把锁，至少保证不会出现撕裂的 TOML。
    pub fn update<F>(f: F)
    where
        F: FnOnce(&mut AppConfig),
    {
        let _lock = ConfigLock::acquire();
        let mut config = Self::load();
        f(&mut config);
        config.save_unlocked();
    }

    /// 追加一条实时检出记录（最新在前，超过 `MAX_REALTIME_HISTORY` 淘汰最旧的）。
    ///
    /// 只在代理的检出处置路径里调用；时间取写入时刻（clamonacc 日志行没有
    /// 可靠的结构化时间戳，用处理时间已经足够做"哪天被拦了什么"的回溯）。
    pub fn record_realtime_detection(&mut self, virus_name: &str, path: &str, quarantined: bool) {
        self.realtime_history.insert(
            0,
            RealtimeDetection {
                time: Timestamp::now(),
                virus_name: virus_name.to_string(),
                path: path.to_string(),
                quarantined,
            },
        );
        self.realtime_history.truncate(MAX_REALTIME_HISTORY);
    }

    pub fn is_ignored(&self, path: &str, virus_name: &str) -> bool {
        self.ignored
            .iter()
            .any(|e| e.path == path && e.virus_name == virus_name)
    }

    /// 实时检出是否应当被完全忽略：不弹通知、不进"最近检出"、不隔离。
    ///
    /// 两类来源：
    /// - 用户逐条忽略过的同一条记录（路径 + 病毒名精确匹配，见 [`Self::is_ignored`]）；
    /// - 落在任一排除目录子树内。排除清单在扫描侧本就不该被访问；实时侧
    ///   引擎也会跳过这些目录，应用侧再按路径前缀兜一层，保证用户明确排除
    ///   的目录**不会**弹告警、不会被隔离。
    pub fn suppresses_detection(&self, path: &str, virus_name: &str) -> bool {
        self.is_ignored(path, virus_name) || self.is_in_excluded_tree(path)
    }

    /// 路径是否位于扫描或实时监控的排除目录子树内（含排除目录本身）。
    ///
    /// 用 `Path::starts_with` 做分量级比较，`/home/u/Downloads2` 不会被当成
    /// `/home/u/Downloads` 的子路径。
    pub fn is_in_excluded_tree(&self, path: &str) -> bool {
        let candidate = std::path::Path::new(path);
        let mut roots = self.realtime.resolved_excludes();
        roots.extend(self.exclude_paths());
        roots.iter().any(|root| candidate.starts_with(root))
            // 检出对象是文件：只看父目录的目录名，不能因为文件名恰好叫
            // `target` / `node_modules` 就把真实威胁当成构建产物忽略掉。
            || is_generated_excluded_file(candidate, &self.realtime.exclude_names)
    }

    pub fn add_ignored(&mut self, path: String, virus_name: String) {
        let entry = IgnoredEntry {
            path: path.clone(),
            virus_name: virus_name.clone(),
            ignored_at: Some(Timestamp::now()),
        };
        self.commit(|cfg| {
            if !cfg.ignored.contains(&entry) {
                cfg.ignored.push(entry);
            }
            cfg.remove_unresolved(&path, &virus_name);
        });
    }

    /// 设置页「Ignored」列表的"移除"按钮用：把某条忽略记录删掉，下次扫描到同一
    /// 文件路径 + 同一病毒名会重新报出来。
    pub fn remove_ignored(&mut self, path: &str, virus_name: &str) {
        self.commit(|cfg| {
            cfg.ignored
                .retain(|e| !(e.path == path && e.virus_name == virus_name));
        });
    }

    pub fn add_quarantined(&mut self, entry: QuarantineEntry) {
        let original = entry.original_path.clone();
        let virus = entry.virus_name.clone();
        self.commit(|cfg| {
            cfg.quarantined.push(entry);
            cfg.remove_unresolved(&original, &virus);
        });
    }

    /// 从"待处理威胁"集合里移除一条（手动隔离 / 忽略 / 验证扫描确认已清除）。
    pub fn remove_unresolved(&mut self, path: &str, virus_name: &str) {
        self.unresolved_known = true;
        self.unresolved_threats
            .retain(|t| !(t.path == path && t.virus_name == virus_name));
    }

    /// 一条威胁已被用户处置：同步落盘，首页随即恢复安全状态。
    pub fn mark_threat_handled(&mut self, path: &str, virus_name: &str) {
        let path = path.to_string();
        let virus_name = virus_name.to_string();
        self.commit(|cfg| cfg.remove_unresolved(&path, &virus_name));
    }

    /// 最近一次完成的扫描（任意来源）。老配置只有 last_quick/last_full 时取
    /// 两者中较新的一个。
    pub fn latest_activity(&self) -> Option<&ScanRecord> {
        [
            self.last_activity.as_ref(),
            self.last_quick_scan.as_ref(),
            self.last_full_scan.as_ref(),
        ]
        .into_iter()
        .flatten()
        .max_by_key(|r| r.time.stamp())
    }

    /// 当前需要用户处理的威胁数。新配置以 `unresolved_threats` 为准；老配置
    /// 尚无该集合时，保守地沿用最近一次扫描的未处置数。
    pub fn outstanding_threats(&self) -> usize {
        if self.unresolved_known {
            self.unresolved_threats.len()
        } else {
            self.latest_activity()
                .filter(|r| !r.cancelled)
                .map(ScanRecord::unresolved_count)
                .unwrap_or(0)
        }
    }

    /// 是否已经有一次完整、无缺口且没有遗留威胁的全盘扫描（首页可以据此
    /// 声称 "System Status: Secure"；只有快速扫描干净时不能）。
    pub fn has_clean_full_scan(&self) -> bool {
        self.last_full_scan.as_ref().is_some_and(|r| {
            !r.cancelled
                && r.unresolved_count() == 0
                && r.incomplete_count == 0
                && r.skipped_count == 0
        })
    }

    /// 按 `stored_name`（隔离区里的实际文件名，唯一）移除一条隔离记录并落盘；
    /// 返回被移除的记录，供调用者（还原/彻底删除）拿到 `original_path` 等字段。
    pub fn remove_quarantined(&mut self, stored_name: &str) -> Option<QuarantineEntry> {
        let entry = self
            .quarantined
            .iter()
            .find(|e| e.stored_name == stored_name)?
            .clone();
        self.commit(|cfg| {
            cfg.quarantined.retain(|e| e.stored_name != stored_name);
        });
        Some(entry)
    }

    /// 把一次"对单条记录的小改动"安全地落盘：在跨进程锁内重新读取磁盘上的
    /// 最新配置、应用改动、写回，然后把本进程的内存副本同步成合并后的结果。
    ///
    /// GUI 与代理是不同进程：GUI 内存里的 `AppConfig` 可能是几秒前的。直接
    /// 整文件覆盖会把代理刚写入的扫描历史/隔离记录抹掉；只做"读盘 → 改 → 写"
    /// 又会让 GUI 内存继续落后，下一次保存同样会覆盖。两步一起做才闭环。
    fn commit<F>(&mut self, f: F)
    where
        F: FnOnce(&mut AppConfig),
    {
        AppConfig::update(f);
        *self = AppConfig::load();
    }

    /// 把用户配置的排除项解析成绝对路径（`~` 展开为家目录）。
    pub fn exclude_paths(&self) -> Vec<std::path::PathBuf> {
        self.scan_options
            .exclude_paths
            .iter()
            .filter_map(|p| expand_home(p))
            .collect()
    }

    /// 把用户配置的额外根目录解析成绝对路径。
    pub fn extra_scan_roots(&self) -> Vec<std::path::PathBuf> {
        self.scan_options
            .extra_roots
            .iter()
            .filter_map(|p| expand_home(p))
            .collect()
    }

    /// 记录一次扫描到历史（最新在前）。威胁快照限长，历史 FIFO 淘汰。
    /// `save` 由调用方在处理完这次扫描的其余状态后统一调用。
    pub fn record_scan(&mut self, record: ScanRecord) {
        self.scan_history.insert(0, record);
        self.scan_history.truncate(MAX_HISTORY);
    }

    /// 清空扫描历史（历史页「Scans」标签的清理动作）。
    ///
    /// 只删历史列表：`last_quick_scan` / `last_full_scan` / 未处理威胁 / 隔离区
    /// 都不动——它们分别是首页状态与处置闭环的数据，不属于"日志"。
    pub fn clear_scan_history(&mut self) {
        self.commit(|cfg| cfg.scan_history.clear());
    }

    /// 清空实时检出历史（历史页「Real-time」标签的清理动作）。
    /// 隔离区记录不受影响（那是文件处置，不是日志）。
    pub fn clear_realtime_history(&mut self) {
        self.commit(|cfg| cfg.realtime_history.clear());
    }

    /// 忽略条目超过 30 天后自动失效：忽略是"这次误报别再打扰我"，
    /// 不是永久放行。文件换了内容或病毒库大版本升级后必须重新报出来。
    ///
    /// 返回是否真的删掉了条目——**落盘由调用方决定**。早先这里直接
    /// `self.save()`，于是任何持有 `AppConfig::default()` 的测试调用它都会把
    /// 测试用的默认配置写进用户真实的 `config.toml`（`cargo test` 会把
    /// `realtime.authorized` 清成 false，直接把正在运行的服务停掉）。
    pub fn prune_expired_ignores(&mut self) -> bool {
        let before = self.ignored.len();
        self.ignored.retain(|e| {
            e.ignored_at
                .map(|t| now_secs() - t.stamp() < IGNORE_TTL_SECS)
                .unwrap_or(false)
        });
        self.ignored.len() != before
    }
}

/// `config.toml` 的跨进程写锁。
///
/// GUI 与代理是两个进程，都会整文件保存配置。`flock(LOCK_EX)` 在进程退出时由
/// 内核自动释放，不会留下需要人工清理的 stale lock。锁只覆盖"读 → 改 → 写"
/// 这一小段，不覆盖整个运行期。
struct ConfigLock {
    _file: Option<std::fs::File>,
}

impl ConfigLock {
    fn acquire() -> Self {
        use std::os::fd::AsRawFd;

        let dir = paths::app_data_dir();
        paths::ensure_dir(&dir);
        let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(paths::config_lock_path())
        else {
            // 锁文件打不开（只读家目录等）：退化为不加锁，至少不要因此让
            // 保存完全失效。
            return Self { _file: None };
        };
        // SAFETY: `file` 在本次调用期间有效（局部变量）；`flock` 只操作 fd。
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_EX);
        }
        Self { _file: Some(file) }
    }
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        if let Some(file) = &self._file {
            // SAFETY: fd 来源同上；进程退出时内核也会自动释放，这里显式解锁是
            // 为了让同一进程内的后续保存能及时拿到锁。
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

const IGNORE_TTL_SECS: i64 = 30 * 24 * 3600;

/// `~/dir` → `<home>/dir`；相对路径与空串直接忽略（不做隐式当前目录解析）。
pub(crate) fn expand_home(p: &str) -> Option<std::path::PathBuf> {
    let p = p.trim();
    if p.is_empty() {
        return None;
    }
    let expanded = if p == "~" {
        directories::BaseDirs::new()?.home_dir().to_path_buf()
    } else if let Some(rest) = p.strip_prefix("~/") {
        directories::BaseDirs::new().map(|b| b.home_dir().join(rest))?
    } else {
        std::path::PathBuf::from(p)
    };
    if expanded.is_absolute() {
        Some(expanded)
    } else {
        None
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_action_defaults_to_quarantine_and_round_trips() {
        // 旧配置没有 threat_action 字段：必须按"隔离"读取，而不是拒绝解析
        // 整个 config.toml（默认值变更只应影响新安装/未写过的用户）。
        let cfg: AppConfig = toml::from_str("").expect("空配置也必须能解析");
        assert_eq!(cfg.scan_options.threat_action, ScanAction::Quarantine);

        let text = toml::to_string(&AppConfig::default()).expect("序列化");
        let back: AppConfig = toml::from_str(&text).expect("反序列化");
        assert_eq!(back.scan_options.threat_action, ScanAction::Quarantine);
    }

    #[test]
    fn scan_action_applies_only_to_user_started_scans() {
        use crate::scan::ScanTrigger;
        for action in [ScanAction::Quarantine, ScanAction::Delete] {
            assert!(action.applies_to(ScanTrigger::Manual));
            assert!(action.applies_to(ScanTrigger::FileManager));
            assert!(action.applies_to(ScanTrigger::Custom));
            assert!(
                !action.applies_to(ScanTrigger::Scheduled),
                "定时扫描自动删文件太激进"
            );
            assert!(!action.applies_to(ScanTrigger::Boot));
            // 隔离后的复验扫描只负责确认结果，不能再处置一次。
            assert!(!action.applies_to(ScanTrigger::Verify));
        }
        // 只报告模式下无论何种触发都不自动动文件。
        for trigger in [
            ScanTrigger::Manual,
            ScanTrigger::Boot,
            ScanTrigger::Scheduled,
            ScanTrigger::FileManager,
            ScanTrigger::Verify,
            ScanTrigger::Custom,
        ] {
            assert!(!ScanAction::Report.applies_to(trigger));
        }
    }

    /// 实时检出历史与扫描历史同一套约定：最新在前、FIFO 淘汰。历史页按这个
    /// 顺序直接渲染，顺序反了会把"刚拦下的威胁"埋在最底下。
    #[test]
    fn realtime_history_is_bounded_and_newest_first() {
        let mut config = AppConfig::default();
        for i in 0..(MAX_REALTIME_HISTORY + 5) {
            config.record_realtime_detection(&format!("Virus-{i}"), "/tmp/file", true);
        }
        assert_eq!(config.realtime_history.len(), MAX_REALTIME_HISTORY);
        assert_eq!(
            config.realtime_history[0].virus_name,
            format!("Virus-{}", MAX_REALTIME_HISTORY + 4)
        );
        assert_eq!(
            config.realtime_history[0].path, "/tmp/file",
            "路径要原样保留，历史页用它做定位"
        );
        assert!(config.realtime_history[0].quarantined);
    }

    #[test]
    fn scan_history_is_bounded_and_newest_first() {
        let mut config = AppConfig::default();
        for i in 0..(MAX_HISTORY + 5) {
            config.record_scan(ScanRecord {
                threats_found: i,
                ..Default::default()
            });
        }
        assert_eq!(config.scan_history.len(), MAX_HISTORY);
        // 最新在前：第一条是最后一次写入的威胁数。
        assert_eq!(config.scan_history[0].threats_found, MAX_HISTORY + 4);
    }

    /// 首页只有在「完整、没有遗留威胁、没有漏扫」时才能声称安全。跳过的大文件
    /// 同样是没有真正扫描的文件，不能让一次含 skips 的全盘扫描变成绿色结论。
    #[test]
    fn clean_full_scan_requires_no_skips_or_gaps() {
        let mut config = AppConfig::default();
        config.last_full_scan = Some(ScanRecord {
            kind: ScanKind::Full,
            skipped_count: 1,
            ..Default::default()
        });
        assert!(!config.has_clean_full_scan());

        config.last_full_scan = Some(ScanRecord {
            kind: ScanKind::Full,
            incomplete_count: 1,
            ..Default::default()
        });
        assert!(!config.has_clean_full_scan());

        config.last_full_scan = Some(ScanRecord {
            kind: ScanKind::Full,
            cancelled: true,
            ..Default::default()
        });
        assert!(!config.has_clean_full_scan());

        config.last_full_scan = Some(ScanRecord {
            kind: ScanKind::Full,
            ..Default::default()
        });
        assert!(config.has_clean_full_scan());
    }

    #[test]
    fn expired_and_legacy_ignores_are_pruned() {
        let mut config = AppConfig::default();
        config.ignored = vec![
            IgnoredEntry {
                path: "/old".to_string(),
                virus_name: "X".to_string(),
                // 老配置（无 ignored_at）：视为已过期。
                ignored_at: None,
            },
            IgnoredEntry {
                path: "/fresh".to_string(),
                virus_name: "Y".to_string(),
                ignored_at: Some(Timestamp::now()),
            },
        ];
        // 落盘由调用方负责：本方法在测试里绝不能碰真实的 config.toml。
        assert!(config.prune_expired_ignores());
        assert_eq!(config.ignored.len(), 1);
        assert_eq!(config.ignored[0].path, "/fresh");
        assert!(!config.prune_expired_ignores(), "没有变化时返回 false");
    }

    #[test]
    fn older_config_deserializes_with_defaults() {
        let old = r#"
last_quick_scan = { time = { year = 2026, month = 1, day = 1, hour = 0, minute = 0 }, threats_found = 0, scanned_count = 10 }
"#;
        let parsed: AppConfig = toml::from_str(old).unwrap();
        assert!(parsed.scan_history.is_empty());
        assert!(!parsed.scan_options.deep_mode);
        assert_eq!(parsed.last_quick_scan.unwrap().scanned_count, 10);
        // 老配置没有 realtime / use_clamd 段：必须落到安全默认值，而不是
        // 反序列化失败导致整份配置被 `unwrap_or_default()` 丢掉。
        assert!(parsed.realtime.enabled, "实时监控默认应开启");
        assert!(
            !parsed.realtime.authorized,
            "未授权前不得静默拉起 root 进程"
        );
        assert!(parsed.scan_options.use_clamd, "守护进程加速默认开启");
        assert_eq!(
            parsed.scan_options.database_profile,
            DatabaseProfile::Daily,
            "老配置没有 database_profile：默认只加载 daily（快、省内存）"
        );
        assert!(
            parsed
                .realtime
                .watch_paths
                .iter()
                .any(|p| p == "~/Downloads"),
            "缺少 realtime 段的旧配置应落到新的默认监听清单"
        );
        assert!(
            parsed.realtime.exclude_paths.iter().any(|p| p == "/proc"),
            "默认排除清单必须包含伪文件系统"
        );
        assert!(
            parsed
                .realtime
                .exclude_names
                .iter()
                .any(|p| p == "node_modules"),
            "缺少 realtime 段的旧配置应落到新的目录名排除清单"
        );
        assert!(
            !parsed.setup.auto_install_dismissed,
            "老配置默认仍应显示一次启动自检引导"
        );
    }

    /// 档位写进配置要是稳定的小写标识（`daily`/`full`/`bytecode`），改完重新
    /// 加载必须还原，不能悄悄退回默认。
    #[test]
    fn database_profile_roundtrips_and_declares_expected_files() {
        for profile in DatabaseProfile::ALL {
            let mut config = AppConfig::default();
            config.scan_options.database_profile = profile;
            let text = toml::to_string(&config).unwrap();
            let parsed: AppConfig = toml::from_str(&text).unwrap();
            assert_eq!(parsed.scan_options.database_profile, profile);
        }
        assert!(
            toml::to_string(&AppConfig::default())
                .unwrap()
                .contains("database_profile = \"daily\""),
            "默认档位必须是 daily"
        );

        assert_eq!(DatabaseProfile::Daily.db_stems(), &["daily"]);
        assert_eq!(DatabaseProfile::Full.db_stems(), &["main", "daily"]);
        assert_eq!(DatabaseProfile::Bytecode.db_stems(), &["bytecode", "daily"]);
        assert!(DatabaseProfile::Bytecode.bytecode());
        assert!(!DatabaseProfile::Daily.bytecode());
        assert!(!DatabaseProfile::Full.bytecode());
    }

    #[test]
    fn realtime_defaults_are_ubuntu_oriented() {
        let rt = RealtimeOptions::default();
        assert!(rt.enabled);
        assert!(!rt.authorized);
        // 默认只监听内容目录、用户应用目录与可移动存储，不再监听整个家目录。
        for must in [
            "~/Downloads",
            "~/Desktop",
            "~/Documents",
            "~/Applications",
            "~/bin",
            "~/.local/bin",
            "/media",
            "/run/media",
        ] {
            assert!(
                rt.watch_paths.iter().any(|p| p == must),
                "默认监听清单缺少 {must}"
            );
        }
        assert!(
            !rt.watch_paths.iter().any(|p| p == "~"),
            "不应再默认监听整个家目录"
        );
        // 各语言/生态的构建产物默认按目录名跳过（可随配置覆盖）。
        for must in [
            "target",
            "node_modules",
            ".git",
            ".cargo",
            ".rustup",
            "__pycache__",
            ".venv",
            ".gradle",
            "Pods",
            ".dart_tool",
        ] {
            assert!(
                rt.exclude_names.iter().any(|p| p == must),
                "默认目录名排除清单缺少 {must}"
            );
        }
        for must in [
            "/proc",
            "/sys",
            "/dev",
            "/run/user",
            "/run/lock",
            "/tmp",
            "/var/tmp",
            "/var/lib/clamav",
            "~/.cache",
            "~/.local/share/Trash",
            "~/.ssh",
            "~/.gnupg",
        ] {
            assert!(
                rt.exclude_paths.iter().any(|p| p == must),
                "默认排除清单缺少 {must}"
            );
        }
        // `/run` 不能整棵排除：可移动存储可能挂在 `/run/media`。
        assert!(!rt.exclude_paths.iter().any(|p| p == "/run"));
        // 监听根全部解析成绝对路径；`/` 会被丢弃（clamonacc 拒绝全盘监听）。
        assert_eq!(rt.resolved_watch().len(), rt.watch_paths.len());
        assert!(rt.resolved_watch().iter().all(|p| p.is_absolute()));
        let mut full = rt.clone();
        full.watch_paths = vec!["/".to_string()];
        assert!(full.resolved_watch().is_empty());
    }

    /// 监听根落在排除子树里就不再挂 fanotify；嵌套的监听根只保留父目录。
    #[test]
    fn resolved_watch_subtracts_excludes_and_nested_roots() {
        let rt = RealtimeOptions {
            watch_paths: vec![
                "~/Downloads".to_string(),
                "~/Downloads/sub".to_string(),
                "/tmp".to_string(),
                "/media".to_string(),
            ],
            exclude_paths: vec!["/tmp".to_string()],
            ..RealtimeOptions::default()
        };
        let watch = rt.resolved_watch();
        assert!(watch.iter().any(|p| p.ends_with("Downloads")));
        assert!(
            !watch.iter().any(|p| p.ends_with("sub")),
            "被父监听根覆盖的子目录应去掉"
        );
        assert!(!watch.iter().any(|p| p == std::path::Path::new("/tmp")));
        assert!(watch.iter().any(|p| p == std::path::Path::new("/media")));
    }

    /// 用户排除的是监听根**内部**的子目录时，父目录继续监听，子目录通过
    /// `--exclude-list` 交给 clamonacc 跳过；不能因为有一条排除就把整个
    /// 父目录从监听清单里删掉。
    #[test]
    fn nested_exclude_keeps_parent_watch_root() {
        let rt = RealtimeOptions {
            watch_paths: vec!["~/Downloads".to_string()],
            exclude_paths: vec!["~/Downloads/private".to_string()],
            ..RealtimeOptions::default()
        };
        let watch = rt.resolved_watch();
        assert_eq!(watch.len(), 1);
        assert!(watch[0].ends_with("Downloads"));

        let excludes = rt.resolved_excludes();
        assert!(
            excludes.iter().any(|p| p.ends_with("Downloads/private")),
            "排除路径必须解析成绝对路径交给 clamonacc"
        );
    }

    /// 目录名排除规则必须对**任意层级**生效，而不只是硬编码的绝对路径。
    /// 这是 Rust/Node/Python 等项目的构建产物不再拖慢实时扫描的基础。
    #[test]
    fn generated_dir_names_match_anywhere() {
        let names = default_realtime_exclude_names();
        for path in [
            "/home/u/proj/target/debug/app",
            "/home/u/proj/node_modules/react/index.js",
            "/home/u/proj/.git/objects/ab/cdef",
            "/home/u/.cargo/registry/cache/x.crate",
            "/home/u/.rustup/toolchains/stable/lib/libx.so",
            "/home/u/app/__pycache__/x.cpython-312.pyc",
            "/home/u/app/.venv/lib/python3.12/site-packages/x.py",
            "/home/u/app/.gradle/caches/x.bin",
            "/home/u/ios/Pods/AFNetworking/x.m",
            "/home/u/flutter/.dart_tool/package_config.json",
        ] {
            assert!(
                is_generated_excluded_path(std::path::Path::new(path), &names),
                "{path} 应被目录名规则排除"
            );
        }
        for path in [
            "/home/u/Downloads/invoice.pdf",
            "/home/u/Documents/project/src/main.rs",
            "/home/u/Downloads/build", // 没有项目标记：不能误排除
            "/home/u/Downloads/bin",
        ] {
            assert!(
                !is_generated_excluded_path(std::path::Path::new(path), &names),
                "{path} 不应被排除"
            );
        }
    }

    /// 一条**文件**路径即使文件名恰好是 `target` / `node_modules`，也不能被
    /// 当成构建目录排除：恶意程序把载荷命名为 `target` 就能躲过实时/全盘扫描。
    #[test]
    fn files_named_like_generated_dirs_are_not_excluded() {
        let names = default_realtime_exclude_names();
        for path in [
            "/home/u/Downloads/target",
            "/home/u/Documents/node_modules",
            "/home/u/app/.git",
        ] {
            assert!(
                !is_generated_excluded_file(std::path::Path::new(path), &names),
                "{path} 是文件，不应被目录名规则排除"
            );
        }
        // 父目录命中规则仍然生效。
        assert!(is_generated_excluded_file(
            std::path::Path::new("/home/u/proj/target/payload"),
            &names
        ));
    }

    /// `build` / `bin` / `obj` 这类普通名字只有旁边存在项目标记时才排除。
    /// 通配型项目标记（`bin` 规则用 `*.csproj`）：同一层只读一次目录，
    /// 且没有标记的普通 `bin/` 不能被误排除（它可能是用户自己的工具目录，
    /// 也是默认监听根 `~/bin`、`~/.local/bin`）。
    #[test]
    fn glob_project_marker_gates_ambiguous_dirs() {
        let root = std::env::temp_dir().join(format!(
            "clv3000-exclude-glob-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let project = root.join("csapp");
        let project_bin = project.join("bin");
        let plain_bin = root.join("plain").join("bin");
        std::fs::create_dir_all(&project_bin).unwrap();
        std::fs::create_dir_all(&plain_bin).unwrap();
        std::fs::write(project.join("App.csproj"), "").unwrap();
        let names = default_realtime_exclude_names();

        assert!(
            is_generated_excluded_path(&project_bin.join("Debug/App.dll"), &names),
            "*.csproj 旁边的 bin/ 是构建产物，应被排除"
        );
        assert!(
            !is_generated_excluded_path(&plain_bin.join("tool"), &names),
            "没有项目标记的 bin/ 不能误排除"
        );

        // 通配匹配的等价语义（`*` 允许匹配空前缀）。
        assert!(glob_match("*.csproj", "App.csproj"));
        assert!(glob_match("*.csproj", ".csproj"));
        assert!(!glob_match("*.csproj", "App.csprojx"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("App.?sproj", "App.csproj"));
        assert!(!glob_match("App.?sproj", "App.cxsproj"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ambiguous_dir_needs_project_marker() {
        let root = std::env::temp_dir().join(format!(
            "clv3000-exclude-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let project = root.join("app");
        let build = project.join("build");
        let loose = root.join("loose").join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::write(project.join("build.gradle"), "").unwrap();
        let names = default_realtime_exclude_names();

        assert!(
            is_generated_excluded_path(&build.join("lib/app.jar"), &names),
            "build.gradle 旁边的 build/ 应被排除"
        );
        assert!(
            !is_generated_excluded_path(&loose.join("notes.txt"), &names),
            "没有项目标记的 build/ 不能误排除"
        );

        // 用户追加的通配规则同样生效。
        let mut extra = names.clone();
        extra.push("*.egg-info".to_string());
        assert!(is_generated_excluded_path(
            std::path::Path::new("/home/u/proj/foo.egg-info/PKG-INFO"),
            &extra
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 排除目录里的实时检出必须被完全忽略（不告警、不隔离、不进最近列表）。
    /// 扫描排除项与实时排除项都算；路径比较必须是分量级，不能把 `/a/b2`
    /// 当成 `/a/b` 的子路径。
    #[test]
    fn excluded_trees_suppress_detections() {
        let mut config = AppConfig {
            realtime: RealtimeOptions {
                exclude_paths: vec!["/home/u/Downloads/private".to_string()],
                ..RealtimeOptions::default()
            },
            ..AppConfig::default()
        };
        config.scan_options.exclude_paths = vec!["/home/u/Documents/tmp".to_string()];

        assert!(config.is_in_excluded_tree("/home/u/Downloads/private/a.zip"));
        assert!(config.is_in_excluded_tree("/home/u/Downloads/private"));
        assert!(config.is_in_excluded_tree("/home/u/Documents/tmp/deep/x"));
        assert!(!config.is_in_excluded_tree("/home/u/Downloads/private2/a.zip"));
        assert!(!config.is_in_excluded_tree("/home/u/Downloads/a.zip"));

        assert!(
            config.suppresses_detection("/home/u/Downloads/private/a.zip", "Eicar-Test-Signature")
        );
        assert!(!config.suppresses_detection("/home/u/Downloads/a.zip", "Eicar-Test-Signature"));

        // 精确忽略仍然只对同一条（路径 + 病毒）生效，不能顺带放行同路径的其它病毒。
        config.ignored = vec![IgnoredEntry {
            path: "/home/u/Downloads/a.zip".to_string(),
            virus_name: "Eicar-Test-Signature".to_string(),
            ignored_at: Some(Timestamp::now()),
        }];
        assert!(config.suppresses_detection("/home/u/Downloads/a.zip", "Eicar-Test-Signature"));
        assert!(!config.suppresses_detection("/home/u/Downloads/a.zip", "Win.Trojan.Other-1"));
    }

    /// AI 配置：三项齐全才可用，base URL 末尾斜杠要去掉，超时按分钟换算。
    #[test]
    fn ai_options_resolve_and_normalize() {
        let mut ai = AiOptions {
            base_url: " https://example.test/v1/ ".to_string(),
            api_key: "secret".to_string(),
            model: "model-x".to_string(),
            timeout_minutes: 3,
        };
        let resolved = ai.resolved().expect("三项齐全应可用");
        assert_eq!(resolved.base_url, "https://example.test/v1");
        assert_eq!(resolved.api_key, "secret");
        assert_eq!(resolved.model, "model-x");
        assert_eq!(ai.timeout_secs(), 180);

        // 超时被夹在 1..=60 分钟，避免误填成 0 或一个不合理的超长值。
        ai.timeout_minutes = 0;
        assert_eq!(ai.timeout_secs(), 60);
        ai.timeout_minutes = 999;
        assert_eq!(ai.timeout_secs(), 3600);
    }

    /// 老配置没有 ai / last_ai_audit 字段时必须能正常反序列化。
    #[test]
    fn old_config_without_ai_fields_still_loads() {
        // 用默认配置生成一份完整 TOML，再删掉新字段模拟旧版本文件。
        let full = toml::to_string_pretty(&AppConfig::default()).expect("默认配置可序列化");
        let mut value: toml::Value = toml::from_str(&full).expect("TOML 可解析");
        let table = value.as_table_mut().expect("顶层是 table");
        table.remove("ai");
        table.remove("last_ai_audit");
        let config: AppConfig = value.try_into().expect("老配置应能加载");
        assert!(config.ai.base_url.is_empty());
        assert_eq!(config.ai.timeout_minutes, default_ai_timeout_minutes());
        assert!(config.last_ai_audit.is_none());
    }
}
