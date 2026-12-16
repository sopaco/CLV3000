//! AI 安全审计的数据模型。
//!
//! 这些类型由后台审计线程产出、GUI 渲染，并且会随 `config.toml` 落盘，
//! 所以字段一律保持可序列化、可缺省：老配置缺少新字段时不能让整份
//! 配置解析失败。

use serde::{Deserialize, Serialize};

/// 风险等级。排序时 `Critical` 最靠前（`rank()` 最小）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    #[default]
    Info,
}

impl Severity {
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Info,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Info => "Info",
        }
    }

    /// 排序权重：越小越严重。
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
        }
    }

    /// 人读的等级说明，同时作为给模型的评分口径（写在系统提示词里）。
    pub fn rubric(self) -> &'static str {
        match self {
            Self::Critical => "active compromise or malware execution with immediate impact",
            Self::High => "strong evidence of intrusion, persistence, or credential exposure",
            Self::Medium => "suspicious configuration or behaviour that needs verification",
            Self::Low => "hardening gap with limited direct impact",
            Self::Info => "observation worth showing, not a vulnerability by itself",
        }
    }
}

/// 风险所属的取证面。GUI 按它决定是否提供文件处置动作。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Process,
    Network,
    Persistence,
    Config,
    File,
    #[default]
    System,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Self::Process => "Process",
            Self::Network => "Network",
            Self::Persistence => "Persistence",
            Self::Config => "System config",
            Self::File => "File",
            Self::System => "System",
        }
    }
}

/// 建议的处置动作。只作为建议：真正执行必须经过 GUI 里用户的二次确认。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestedAction {
    /// 只展示，不提供处置按钮（进程/网络/配置类风险的默认值）。
    #[default]
    None,
    /// 移动到隔离区（文件类风险，可恢复）。
    QuarantineFile,
    /// 永久删除（文件类风险，需强确认）。
    DeleteFile,
    /// 加入忽略名单（误报或已知安全项）。
    IgnorePath,
}

impl SuggestedAction {
    /// 该动作是否只对「文件」类 finding 生效。
    pub fn is_file_action(self) -> bool {
        matches!(self, Self::QuarantineFile | Self::DeleteFile)
    }
}

/// 审计结束时记录的文件身份：处置动作执行前用它重验文件是否已变化。
///
/// `full_coverage` 必须为 `true` 才允许处置：旧版本报告或无法完成全量
/// 哈希的文件一律拒绝动作，避免只比对前缀却放行被篡改过尾部的文件。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileFingerprint {
    #[serde(default)]
    pub blake3: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mtime_unix: i64,
    /// `blake3` 是否覆盖了完整文件内容（而非被截断的前缀）。
    #[serde(default)]
    pub full_coverage: bool,
}

/// 一条 AI 风险发现。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    /// 稳定标识（类别 + 标题 + 主路径的哈希），GUI 用它跨刷新定位同一条风险。
    #[serde(default)]
    pub id: String,
    pub severity: Severity,
    pub category: Category,
    pub title: String,
    /// 面向用户的说明：看到了什么、为什么可疑。不允许空泛结论。
    pub detail: String,
    /// 支撑该结论的工具证据（命令输出摘要、文件行、连接五元组等）。
    #[serde(default)]
    pub evidence: Vec<String>,
    /// 相关文件路径（文件类风险用于处置；其它类别用于「查看定位」）。
    #[serde(default)]
    pub paths: Vec<String>,
    /// 相关进程号。
    #[serde(default)]
    pub pids: Vec<u32>,
    /// 建议用户怎么处理。
    #[serde(default)]
    pub recommendation: String,
    #[serde(default)]
    pub action: SuggestedAction,
    /// 审计结束时的文件指纹（只有可处置的文件类 finding 才填充）。
    #[serde(default)]
    pub fingerprint: Option<FileFingerprint>,
    /// 记录指纹的 UNIX 秒数；UI 用它提示"证据可能已过期"。
    #[serde(default)]
    pub observed_unix: i64,
    /// 路径/PID/证据是否能在本轮工具输出中找到支撑（见 `AuditShared` 的落地校验）。
    ///
    /// 旧版本落库的报告没有该字段，反序列化为 `false`：无法追溯的 finding
    /// 只展示、不提供处置动作。
    #[serde(default)]
    pub grounded: bool,
}

impl Finding {
    /// 主路径（第一个相关文件），没有则为 `None`。
    pub fn primary_path(&self) -> Option<&str> {
        self.paths.first().map(String::as_str)
    }

    /// 是否允许在 GUI 里提供文件处置按钮。
    ///
    /// 规则与用户确认过的产品口径一致：只有「文件」类风险、且带有具体路径、
    /// 且模型建议的是隔离/删除时才给按钮。其它类别即便模型写了 action，也只
    /// 展示证据与建议，避免把「杀掉进程/改配置」做成一个点一下就生效的按钮。
    pub fn supports_file_action(&self) -> bool {
        self.grounded
            && self.category == Category::File
            && self.action.is_file_action()
            && self
                .primary_path()
                .is_some_and(|p| crate::tools::util::is_absolute_audit_path(p))
    }

    /// 计算稳定 id（模型没给或给空时由引擎补上）。
    pub fn ensure_id(&mut self) {
        if !self.id.trim().is_empty() {
            return;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(category_key(self.category).as_bytes());
        hasher.update(b"\0");
        hasher.update(self.title.trim().as_bytes());
        hasher.update(b"\0");
        for path in &self.paths {
            hasher.update(path.as_bytes());
            hasher.update(b"\0");
        }
        self.id = hasher.finalize().to_hex()[..16].to_string();
    }
}

fn category_key(category: Category) -> &'static str {
    match category {
        Category::Process => "process",
        Category::Network => "network",
        Category::Persistence => "persistence",
        Category::Config => "config",
        Category::File => "file",
        Category::System => "system",
    }
}

/// 一次审计的最终状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Completed,
    Failed,
    Cancelled,
}

impl AuditStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }
}

/// 一次审计的完整结果，由 GUI 写入 `config.toml` 的 `last_ai_audit`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditReport {
    pub status: AuditStatus,
    /// 模型给出的结论摘要（一句话到一段话）。
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub tool_calls: usize,
    #[serde(default)]
    pub elapsed_secs: f64,
    /// 审计开始/结束的 UNIX 秒数（GUI 转成本地时间展示）。
    #[serde(default)]
    pub started_unix: i64,
    #[serde(default)]
    pub finished_unix: i64,
    /// 失败原因（`status == Failed` 时非空）。
    #[serde(default)]
    pub error: Option<String>,
    /// 本次审计实际执行过的工具名（机械记录的覆盖范围，不依赖模型自述）。
    #[serde(default)]
    pub tools_used: Vec<String>,
    /// 是否有工具结果被截断（环境受限于预算/权限/条目上限）。
    #[serde(default)]
    pub truncated_results: bool,
    /// 本次审计的步骤时间线（随报告持久化，供事后回看外发了什么）。
    #[serde(default)]
    pub trail: Vec<AuditStep>,
    /// 覆盖或收尾不完整（基线/工具结果被截断，或模型提交 findings 后收尾失败/超时）。
    /// `partial == true` 时，"无 findings"不能解读为"系统干净"。
    #[serde(default)]
    pub partial: bool,
    /// `partial` 的人读原因。
    #[serde(default)]
    pub partial_reason: Option<String>,
    /// 本轮审计显式报告的覆盖缺口（如网络表无法把套接字归属到进程、采集面不可用）。
    #[serde(default)]
    pub coverage_gaps: Vec<String>,
}

/// 审计过程中的进度快照。
///
/// 审计线程通过进度回调回传；GUI 不需要自己推断阶段。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditProgress {
    /// `preparing` / `thinking` / `tool` / `reporting` / `done`
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub tool_calls: usize,
}

/// 审计过程中的一个步骤：一次模型推理，或一次只读工具调用。
///
/// GUI 把它渲染成活动的步骤列表：`label` 是给人看的一句话（"正在检查进程
/// 1234"），`input` / `output` 是用户点开某一行后看到的参数与结果（已脱敏、
/// 截断的 JSON 文本）。同 `id` 的步骤会被后来的更新覆盖（running → done）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditStep {
    /// 步骤序号，从 1 开始；同 id 表示同一步的更新。
    #[serde(default)]
    pub id: usize,
    /// `reasoning` | `tool` | `report`
    #[serde(default)]
    pub kind: String,
    /// 工具名；推理步骤为空串。
    #[serde(default)]
    pub tool: String,
    /// 语义化标签：不展开也能大致看懂这一步在干什么。
    #[serde(default)]
    pub label: String,
    /// `running` | `done` | `error`
    #[serde(default)]
    pub status: String,
    /// 输入参数（已脱敏的 JSON 文本）。
    #[serde(default)]
    pub input: String,
    /// 输出结果（已脱敏、截断的 JSON 文本）。
    #[serde(default)]
    pub output: String,
    /// 耗时（毫秒），完成时填入。
    #[serde(default)]
    pub duration_ms: u64,
}

/// 进度回调里的事件：阶段快照，或步骤的开始/完成。
///
/// 以前只有 `AuditProgress`，页面上只能画一条不确定进度条；现在工具/模型
/// 的每一步都作为事件流出来，页面可以显示"正在做什么"的时间线。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditUpdate {
    Progress(AuditProgress),
    Step(AuditStep),
}

/// OpenAI 兼容推理点的配置。
///
/// `api_key` 会传给后台审计线程与推理端点，但 `Debug` 永远打码，避免日志泄漏。
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiEngineConfig {
    /// 例如 `https://integrate.api.nvidia.com/v1`（不含 `/chat/completions`）。
    pub base_url: String,
    pub api_key: String,
    pub model: String,
}

impl std::fmt::Debug for AiEngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiEngineConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .finish()
    }
}

impl AiEngineConfig {
    /// 三项都有值才算可用的配置。
    pub fn is_complete(&self) -> bool {
        !self.base_url.trim().is_empty()
            && !self.api_key.trim().is_empty()
            && !self.model.trim().is_empty()
    }

    /// 规范化：去掉首尾空白与末尾 `/`，避免拼出 `//chat/completions`。
    pub fn normalized(mut self) -> Self {
        self.base_url = self.base_url.trim().trim_end_matches('/').to_string();
        self.api_key = self.api_key.trim().to_string();
        self.model = self.model.trim().to_string();
        self
    }
}

/// 注入给模型的只读环境上下文（由主程序采集，引擎不直接读 ClamAV 状态）。
#[derive(Debug, Clone, Default)]
pub struct AuditEnvironment {
    pub os: String,
    pub kernel: String,
    pub hostname: String,
    pub current_user: String,
    pub clamav_engine: Option<String>,
    pub clamav_db: Option<String>,
    /// 病毒库年龄/最近更新时间的人读描述。
    pub clamav_db_age: Option<String>,
    /// 上一次 ClamAV 扫描的摘要（例如 "Quick scan, 1234 files, 0 threats, 2 days ago"）。
    pub last_scan: Option<String>,
    /// 用户已忽略的路径：模型不应重复报告。
    pub ignored_paths: Vec<String>,
    /// 已隔离的原始路径。
    pub quarantined_paths: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_action_requires_file_category_and_path() {
        let mut finding = Finding {
            id: String::new(),
            severity: Severity::High,
            category: Category::File,
            title: "Suspicious ELF in /tmp".to_string(),
            detail: "d".to_string(),
            evidence: vec![],
            paths: vec!["/tmp/x".to_string()],
            pids: vec![],
            recommendation: "Quarantine".to_string(),
            action: SuggestedAction::QuarantineFile,
            fingerprint: None,
            observed_unix: 0,
            grounded: true,
        };
        assert!(finding.supports_file_action());
        finding.ensure_id();
        assert_eq!(finding.id.len(), 16);

        // 未落地的 finding 一律不提供处置按钮。
        finding.grounded = false;
        assert!(!finding.supports_file_action());
        finding.grounded = true;

        // 进程类风险不应提供文件处置按钮。
        finding.category = Category::Process;
        assert!(!finding.supports_file_action());

        // 文件类但模型只给了 none：仍然不提供按钮。
        finding.category = Category::File;
        finding.action = SuggestedAction::None;
        assert!(!finding.supports_file_action());

        // 没有路径时也不提供。
        finding.action = SuggestedAction::DeleteFile;
        finding.paths.clear();
        assert!(!finding.supports_file_action());

        // 相对路径不提供文件动作。
        finding.paths = vec!["relative/path.sh".to_string()];
        assert!(!finding.supports_file_action());
        finding.paths = vec!["/tmp/x".to_string()];
        assert!(finding.supports_file_action());
    }

    #[test]
    fn ensure_id_is_stable_for_same_finding() {
        let base = Finding {
            id: String::new(),
            severity: Severity::Medium,
            category: Category::Persistence,
            title: "Cron entry downloads a script".to_string(),
            detail: String::new(),
            evidence: vec![],
            paths: vec!["/etc/cron.d/x".to_string()],
            pids: vec![],
            recommendation: String::new(),
            action: SuggestedAction::None,
            fingerprint: None,
            observed_unix: 0,
            grounded: true,
        };
        let mut a = base.clone();
        let mut b = base.clone();
        a.ensure_id();
        b.ensure_id();
        assert_eq!(a.id, b.id);

        b.title.push_str(" (variant)");
        b.id.clear();
        b.ensure_id();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn engine_config_normalizes_and_redacts() {
        let cfg = AiEngineConfig {
            base_url: " https://example.test/v1/ ".to_string(),
            api_key: " sk-123 ".to_string(),
            model: " m ".to_string(),
        }
        .normalized();
        assert_eq!(cfg.base_url, "https://example.test/v1");
        assert_eq!(cfg.api_key, "sk-123");
        assert_eq!(cfg.model, "m");
        assert!(cfg.is_complete());
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("sk-123"));
        assert!(debug.contains("[REDACTED]"));
    }
}
