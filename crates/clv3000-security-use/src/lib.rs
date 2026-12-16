//! CLV3000 的 AI 安全审计能力（SecurityUse）。
//!
//! 架构分层（与产品设计一致）：
//!
//! ```text
//! Agent（adk-rust LlmAgent + Runner）
//!   └── SecurityUse（本 crate：只读工具、预设指令、上下文注入、预算/取消）
//!         └── CLV3000 GUI / Popup（消费 AuditReport，负责用户确认与处置）
//! ```
//!
//! 本 crate 不知道 GUI 的存在，也不执行任何破坏性动作；它只把系统取证结果
//! 结构化地交给上层。这样 AI 是一个"分析引擎"，而不是一个能直接改系统的聊天
//! 机器人。

mod engine;
mod prompt;
mod shared;
mod tools;
mod types;

pub use engine::{AuditOptions, DEFAULT_MAX_TOOL_CALLS, probe_blocking, run_blocking};
pub use shared::{ProgressFn, ScanFn};
pub use types::{
    AiEngineConfig, AuditEnvironment, AuditProgress, AuditReport, AuditStatus, AuditStep,
    AuditUpdate, Category, FileFingerprint, Finding, Severity, SuggestedAction,
};

/// 处置前重验：文件必须仍存在、且大小/修改时间/哈希与审计结束时一致。
pub fn verify_file_fingerprint(
    path: &std::path::Path,
    expected: &FileFingerprint,
) -> Result<(), String> {
    tools::verify_file_fingerprint(path, expected)
}

/// GUI 侧处置前的最后一道保护：系统目录里的文件不允许「永久删除」建议
/// （引擎已把模型给的 delete 降级为 quarantine，这里供上层再校验一次，
/// 防止手工编辑过的历史报告绕过）。
pub fn is_protected_from_delete(path: &std::path::Path) -> bool {
    tools::util::protected_from_delete(path)
}
