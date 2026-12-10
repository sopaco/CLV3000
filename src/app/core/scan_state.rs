//! 扫描页状态机：`ScanPhase` 与 `ScanPageState`，以及可单测的 `apply_scan_event`。

use crate::config::AppConfig;
use crate::scan::{self, CancelFlag, IncompleteReason, ScanEvent, ScanKind, ScanTrigger, Threat};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) enum ScanPhase {
    Idle,
    /// 仅闪电扫描会经历这个阶段：进程/模块枚举中。
    Enumerating {
        done: usize,
        total: usize,
        files_found: usize,
    },
    Scanning {
        /// 全盘扫描不知道总数，只能显示"已扫描 N 个"；闪电扫描枚举完就知道总数了。
        total: Option<usize>,
        scanned: usize,
        current_path: String,
    },
    Done {
        scanned: usize,
        elapsed: Duration,
        cancelled: bool,
    },
}

pub(crate) struct ScanPageState {
    pub(crate) kind: ScanKind,
    pub(crate) phase: ScanPhase,
    cancel: Option<CancelFlag>,
    rx: Option<Receiver<ScanEvent>>,
    pub(crate) threats: Vec<Threat>,
    /// 本次扫描中被自动处置（隔离/删除）移出 `threats` 的数量。结果页据此
    /// 如实显示"已处置"，而不是因为列表清空就谎报"未发现威胁"。
    pub(crate) auto_handled: usize,
    /// 自动处置方式（措辞用：quarantined / deleted）。
    pub(crate) auto_action: Option<crate::config::ScanAction>,
    pub(crate) last_error: Option<String>,
    pub(crate) started_at: Option<Instant>,
    pub(crate) content_height: f32,
    pub(crate) engine_loading: bool,
    pub(crate) engine_loading_remaining: usize,
    pub(crate) walk_files_found: usize,
    pub(crate) engine_scanning_path: Option<String>,
    /// 威胁列表弹窗是否打开（弹窗渲染见 `pages/scan.rs::threats_modal`）。
    pub(crate) threats_modal_open: bool,
    /// 本次扫描的触发来源（写进历史）。
    pub(crate) trigger: ScanTrigger,
    /// 真正"没能扫描"的文件数（权限 / I-O 错误等，属于检测缺口）。
    pub(crate) incomplete_count: usize,
    /// 因超过大小上限被**策略性跳过**的文件数。ClamAV 会把它当 `OK`，
    /// 这不是错误，但也不能悄悄当成"扫过且干净"，所以单独计数、单独提示。
    pub(crate) skipped_count: usize,
    /// 未能扫描的文件路径（最多 `MAX_INCOMPLETE_PATHS` 条，供 UI 列出）。
    pub(crate) incomplete_paths: Vec<String>,
    /// 本次扫描的目标路径（自定义扫描 / 验证扫描时非空，写进历史）。
    pub(crate) target: Option<std::path::PathBuf>,
    /// 威胁弹窗里点 "Re-scan" 后待验证的路径，由 AppCore 在帧末消费。
    pub(crate) verification_queue: Vec<std::path::PathBuf>,
    /// 「Retry unscannable」排进来的待复扫路径，由 AppCore 在帧末消费。
    pub(crate) retry_queue: Vec<std::path::PathBuf>,
    /// 应用内「选择扫描目标」按钮设置的自定义目标，由 AppCore 在帧末消费。
    pub(crate) custom_scan_request: Option<std::path::PathBuf>,
    /// 自定义目标输入弹窗是否打开。
    pub(crate) custom_target_dialog_open: bool,
    /// 弹窗里的路径输入框内容。
    pub(crate) custom_target_input: String,
}

/// 未完整扫描路径的最多保留数（防止 UI 列表过长）。
pub(crate) const MAX_INCOMPLETE_PATHS: usize = 50;

/// `apply_scan_event` 的可变视图：把 `ScanPageState` 里会被事件更新的字段
/// 集中传给纯函数，便于单测而不构造完整的 `ScanPageState`。
pub(crate) struct ScanEventContext<'a> {
    pub phase: &'a mut ScanPhase,
    pub engine_loading: &'a mut bool,
    pub engine_loading_remaining: &'a mut usize,
    pub walk_files_found: &'a mut usize,
    pub engine_scanning_path: &'a mut Option<String>,
    pub started_at: &'a mut Option<Instant>,
    pub last_error: &'a mut Option<String>,
    pub threats: &'a mut Vec<Threat>,
    pub config: &'a AppConfig,
    pub incomplete_count: &'a mut usize,
    pub skipped_count: &'a mut usize,
    pub incomplete_paths: &'a mut Vec<String>,
}

/// 把单个 `ScanEvent` 应用到扫描 UI 状态。返回 `Some((scanned, elapsed, cancelled))`
/// 当事件为 `Finished`。
pub(crate) fn apply_scan_event(
    ctx: &mut ScanEventContext<'_>,
    event: ScanEvent,
) -> Option<(usize, Duration, bool)> {
    match event {
        ScanEvent::Enumerating {
            processes_done,
            processes_total,
            files_found,
        } => {
            *ctx.phase = ScanPhase::Enumerating {
                done: processes_done,
                total: processes_total,
                files_found,
            };
            None
        }
        ScanEvent::ScanStarted { total } => {
            *ctx.engine_loading = false;
            *ctx.engine_loading_remaining = 0;
            *ctx.engine_scanning_path = None;
            *ctx.walk_files_found = 0;
            *ctx.phase = ScanPhase::Scanning {
                total,
                scanned: 0,
                current_path: String::new(),
            };
            None
        }
        ScanEvent::WalkProgress { files_found } => {
            *ctx.walk_files_found = files_found;
            None
        }
        ScanEvent::EngineLoading { remaining } => {
            *ctx.engine_loading = true;
            *ctx.engine_loading_remaining = remaining;
            *ctx.engine_scanning_path = None;
            None
        }
        ScanEvent::ScanningFile { path } => {
            *ctx.engine_loading = false;
            *ctx.engine_scanning_path = Some(path.clone());
            if let ScanPhase::Scanning { current_path, .. } = ctx.phase {
                *current_path = path;
            }
            None
        }
        ScanEvent::FileScanned {
            path,
            infected,
            incomplete,
        } => {
            *ctx.engine_loading = false;
            *ctx.engine_scanning_path = None;
            if let Some(reason) = incomplete {
                match reason {
                    // 打不开是真实缺口：计入 incomplete，并提供重试入口。
                    IncompleteReason::Inaccessible => {
                        *ctx.incomplete_count += 1;
                        if ctx.incomplete_paths.len() < MAX_INCOMPLETE_PATHS {
                            ctx.incomplete_paths.push(path.clone());
                        }
                    }
                    // 体积超限是策略性跳过（同样的配置重试也没用），单独计数，
                    // 不把整体状态拉成"扫描失败"。
                    IncompleteReason::TooLarge => *ctx.skipped_count += 1,
                }
            }
            let total_hint = match ctx.phase {
                ScanPhase::Enumerating { files_found, .. } => Some(*files_found),
                ScanPhase::Scanning { total, .. } => *total,
                _ => None,
            };
            let scanned_before = match ctx.phase {
                ScanPhase::Scanning { scanned, .. } => *scanned,
                _ => 0,
            };
            if let Some(name) = infected
                && !ctx.config.is_ignored(&path, &name)
            {
                ctx.threats.push(Threat {
                    path: PathBuf::from(&path),
                    virus_name: name,
                });
            }
            *ctx.phase = ScanPhase::Scanning {
                total: total_hint,
                scanned: scanned_before + 1,
                current_path: path,
            };
            None
        }
        ScanEvent::Finished {
            scanned,
            elapsed,
            cancelled,
        } => {
            *ctx.phase = ScanPhase::Done {
                scanned,
                elapsed,
                cancelled,
            };
            *ctx.started_at = None;
            Some((scanned, elapsed, cancelled))
        }
        ScanEvent::Error(e) => {
            *ctx.last_error = Some(e);
            None
        }
    }
}

impl ScanPageState {
    /// `pub(crate)`：除 `core::AppCore` 外，`pages/scan.rs` 的 egui_kittest 测试
    /// 也用它构造弹窗测试状态（见 AGENTS.md「UI 代码验证流程」）。
    pub(crate) fn new(kind: ScanKind) -> Self {
        Self {
            kind,
            phase: ScanPhase::Idle,
            cancel: None,
            rx: None,
            threats: Vec::new(),
            auto_handled: 0,
            auto_action: None,
            last_error: None,
            started_at: None,
            content_height: 0.0,
            engine_loading: false,
            engine_loading_remaining: 0,
            walk_files_found: 0,
            engine_scanning_path: None,
            threats_modal_open: false,
            trigger: ScanTrigger::Manual,
            incomplete_count: 0,
            skipped_count: 0,
            incomplete_paths: Vec::new(),
            target: None,
            verification_queue: Vec::new(),
            retry_queue: Vec::new(),
            custom_scan_request: None,
            custom_target_dialog_open: false,
            custom_target_input: String::new(),
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        matches!(
            self.phase,
            ScanPhase::Enumerating { .. } | ScanPhase::Scanning { .. }
        )
    }

    /// 启动一次扫描。`trigger` 决定历史记录里的来源标签。
    pub(crate) fn start_with_options(&mut self, config: &AppConfig, trigger: ScanTrigger) {
        if self.is_running() {
            return;
        }
        self.trigger = trigger;
        self.reset_for_start();
        let cancel = scan::new_cancel_flag();
        let (tx, rx) = std::sync::mpsc::channel();
        self.cancel = Some(cancel.clone());
        self.rx = Some(rx);
        self.phase = match self.kind {
            ScanKind::Quick => ScanPhase::Enumerating {
                done: 0,
                total: 0,
                files_found: 0,
            },
            ScanKind::Full => ScanPhase::Scanning {
                total: None,
                scanned: 0,
                current_path: String::new(),
            },
        };
        let deep = config.scan_options.deep_mode;
        let use_daemon = config.scan_options.use_clamd;
        let profile = config.scan_options.database_profile;
        let excludes = config.exclude_paths();
        match self.kind {
            ScanKind::Quick => {
                std::thread::spawn(move || {
                    scan::quick_scan::run(tx, cancel, deep, use_daemon, profile)
                });
            }
            ScanKind::Full => {
                let removable = config.scan_removable_drives;
                let roots = config.extra_scan_roots();
                std::thread::spawn(move || {
                    scan::full_scan::run(
                        tx, cancel, removable, deep, roots, excludes, use_daemon, profile,
                    )
                });
            }
        }
    }

    /// 用户主动发起的扫描（UI 按钮）。
    pub(crate) fn start(&mut self, config: &AppConfig) {
        self.start_with_options(config, ScanTrigger::Manual);
    }

    /// 对指定路径扫描（文件管理器「打开方式」/ IPC 转发）。用户明确点名了目标，
    /// 就按"尽力扫干净"处理：收集所有文件 + deep mode，别对 `.zip`/`.pdf`/脚本
    /// 只做一遍原始字节匹配。
    pub(crate) fn start_path(&mut self, target: std::path::PathBuf, config: &AppConfig) {
        self.start_target_with_trigger(target, config, ScanTrigger::FileManager);
    }

    /// 应用内「选择扫描目标」：收目录下所有文件（含脚本/文档/压缩包），
    /// 且强制打开 deep mode——否则"自定义扫描"跟全盘一样只扫 ELF，没有意义。
    pub(crate) fn start_custom(&mut self, target: std::path::PathBuf, config: &AppConfig) {
        self.start_target_with_trigger(target, config, ScanTrigger::Custom);
    }

    /// 用户显式点名的目标：收集所有文件（不只 ELF）并强制 deep mode。
    fn start_target_with_trigger(
        &mut self,
        target: std::path::PathBuf,
        config: &AppConfig,
        trigger: ScanTrigger,
    ) {
        if self.is_running() {
            return;
        }
        self.trigger = trigger;
        self.reset_for_start();
        self.target = Some(target.clone());
        let cancel = scan::new_cancel_flag();
        let (tx, rx) = std::sync::mpsc::channel();
        self.cancel = Some(cancel.clone());
        self.rx = Some(rx);
        self.phase = ScanPhase::Scanning {
            total: None,
            scanned: 0,
            current_path: String::new(),
        };
        // 点名目标一律 deep：用户想扫的就是这个文件/目录，不该因为默认的
        // ELF-only 快扫而只对 `.zip`/`.pdf`/脚本做一遍原始字节匹配。
        let excludes = config.exclude_paths();
        let profile = config.scan_options.database_profile;
        std::thread::spawn(move || {
            // 深度模式强制走独立 clamscan（daemon 无法逐次切换解析开关），
            // 所以这里的 use_daemon 无意义，传 false 以免误导。
            scan::full_scan::run_custom_target(tx, cancel, target, true, excludes, false, profile)
        });
    }

    /// 对一批已发现问题的路径一次性复扫（威胁复验 / 「Retry unscannable」）：
    /// 同一个 clamscan 进程扫完整批，避免每个文件都重启引擎重载病毒库。
    pub(crate) fn start_paths(
        &mut self,
        paths: Vec<PathBuf>,
        config: &AppConfig,
        trigger: ScanTrigger,
    ) {
        if self.is_running() || paths.is_empty() {
            return;
        }
        self.trigger = trigger;
        self.reset_for_start();
        let cancel = scan::new_cancel_flag();
        let (tx, rx) = std::sync::mpsc::channel();
        self.cancel = Some(cancel.clone());
        self.rx = Some(rx);
        self.phase = ScanPhase::Scanning {
            total: Some(paths.len()),
            scanned: 0,
            current_path: String::new(),
        };
        let deep = config.scan_options.deep_mode;
        let use_daemon = config.scan_options.use_clamd;
        let profile = config.scan_options.database_profile;
        std::thread::spawn(move || {
            scan::full_scan::run_paths(tx, cancel, paths, deep, use_daemon, profile);
        });
    }

    fn reset_for_start(&mut self) {
        self.threats.clear();
        self.auto_handled = 0;
        self.auto_action = None;
        self.threats_modal_open = false;
        self.last_error = None;
        self.incomplete_count = 0;
        self.skipped_count = 0;
        self.incomplete_paths.clear();
        self.target = None;
        self.started_at = Some(Instant::now());
        self.engine_loading = false;
        self.engine_loading_remaining = 0;
        self.walk_files_found = 0;
        self.engine_scanning_path = None;
    }

    pub(crate) fn request_cancel(&self) {
        if let Some(c) = &self.cancel {
            c.store(true, Ordering::SeqCst);
        }
    }

    pub(super) fn poll(&mut self, config: &AppConfig) -> Option<(usize, Duration, bool)> {
        let mut finished = None;
        let Some(rx) = &self.rx else {
            return None;
        };
        while let Ok(event) = rx.try_recv() {
            let mut ctx = ScanEventContext {
                phase: &mut self.phase,
                engine_loading: &mut self.engine_loading,
                engine_loading_remaining: &mut self.engine_loading_remaining,
                walk_files_found: &mut self.walk_files_found,
                engine_scanning_path: &mut self.engine_scanning_path,
                started_at: &mut self.started_at,
                last_error: &mut self.last_error,
                threats: &mut self.threats,
                config,
                incomplete_count: &mut self.incomplete_count,
                skipped_count: &mut self.skipped_count,
                incomplete_paths: &mut self.incomplete_paths,
            };
            if let Some(result) = apply_scan_event(&mut ctx, event) {
                finished = Some(result);
            }
        }
        finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    struct TestScanCtx<'a> {
        phase: ScanPhase,
        engine_loading: bool,
        engine_loading_remaining: usize,
        walk_files_found: usize,
        engine_scanning_path: Option<String>,
        started_at: Option<Instant>,
        last_error: Option<String>,
        threats: Vec<Threat>,
        config: &'a AppConfig,
        incomplete_count: usize,
        skipped_count: usize,
        incomplete_paths: Vec<String>,
    }

    impl<'a> TestScanCtx<'a> {
        fn new(config: &'a AppConfig) -> Self {
            Self {
                phase: ScanPhase::Idle,
                engine_loading: false,
                engine_loading_remaining: 0,
                walk_files_found: 0,
                engine_scanning_path: None,
                started_at: Some(Instant::now()),
                last_error: None,
                threats: Vec::new(),
                config,
                incomplete_count: 0,
                skipped_count: 0,
                incomplete_paths: Vec::new(),
            }
        }

        fn apply(&mut self, event: ScanEvent) -> Option<(usize, Duration, bool)> {
            let mut ctx = ScanEventContext {
                phase: &mut self.phase,
                engine_loading: &mut self.engine_loading,
                engine_loading_remaining: &mut self.engine_loading_remaining,
                walk_files_found: &mut self.walk_files_found,
                engine_scanning_path: &mut self.engine_scanning_path,
                started_at: &mut self.started_at,
                last_error: &mut self.last_error,
                threats: &mut self.threats,
                config: self.config,
                incomplete_count: &mut self.incomplete_count,
                skipped_count: &mut self.skipped_count,
                incomplete_paths: &mut self.incomplete_paths,
            };
            apply_scan_event(&mut ctx, event)
        }
    }

    #[test]
    fn enumerating_to_scanning_via_scan_started() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.apply(ScanEvent::Enumerating {
            processes_done: 2,
            processes_total: 10,
            files_found: 42,
        });
        state.apply(ScanEvent::ScanStarted { total: Some(42) });
        match state.phase {
            ScanPhase::Scanning {
                total,
                scanned,
                current_path,
            } => {
                assert_eq!(total, Some(42));
                assert_eq!(scanned, 0);
                assert!(current_path.is_empty());
            }
            other => panic!("expected Scanning, got {other:?}"),
        }
    }

    #[test]
    fn file_scanned_records_threat_when_not_ignored() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.phase = ScanPhase::Scanning {
            total: Some(1),
            scanned: 0,
            current_path: String::new(),
        };
        state.apply(ScanEvent::FileScanned {
            path: "/tmp/evil.exe".to_string(),
            infected: Some("EICAR".to_string()),
            incomplete: None,
        });
        assert_eq!(state.threats.len(), 1);
        assert_eq!(state.threats[0].virus_name, "EICAR");
        match state.phase {
            ScanPhase::Scanning { scanned, total, .. } => {
                assert_eq!(scanned, 1);
                assert_eq!(total, Some(1));
            }
            other => panic!("expected Scanning, got {other:?}"),
        }
    }

    #[test]
    fn file_scanned_skips_ignored_threat() {
        let mut config = AppConfig::default();
        // 直接构造忽略项，别走 `add_ignored`——它会 `save()` 到测试机真实的
        // `~/.config/CLV3000/config.toml`（见 AGENTS.md「禁止事项」）。
        config.ignored.push(crate::config::IgnoredEntry {
            path: "/tmp/evil.exe".to_string(),
            virus_name: "EICAR".to_string(),
            ignored_at: Some(crate::localtime::Timestamp::now()),
        });
        let mut state = TestScanCtx::new(&config);
        state.phase = ScanPhase::Scanning {
            total: Some(1),
            scanned: 0,
            current_path: String::new(),
        };
        state.apply(ScanEvent::FileScanned {
            path: "/tmp/evil.exe".to_string(),
            infected: Some("EICAR".to_string()),
            incomplete: None,
        });
        assert!(state.threats.is_empty());
    }

    #[test]
    fn inaccessible_scan_is_counted_and_retryable() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.apply(ScanEvent::FileScanned {
            path: "/tmp/locked.so".to_string(),
            infected: None,
            incomplete: Some(IncompleteReason::Inaccessible),
        });
        assert_eq!(state.incomplete_count, 1);
        assert_eq!(state.incomplete_paths, vec!["/tmp/locked.so".to_string()]);
        assert!(state.threats.is_empty());
    }

    /// 体积超限是策略性跳过（同样的配置重试也没用）：单独计入 `skipped_count`，
    /// 不污染"未能扫描"（那个会拉响仪表盘警报），也不进 Retry 队列。
    #[test]
    fn oversize_scan_is_counted_as_skipped_not_failure() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.apply(ScanEvent::FileScanned {
            path: "/tmp/huge.iso".to_string(),
            infected: None,
            incomplete: Some(IncompleteReason::TooLarge),
        });
        assert_eq!(state.skipped_count, 1);
        assert_eq!(state.incomplete_count, 0);
        assert!(
            state.incomplete_paths.is_empty(),
            "超限文件不该被排进重试队列"
        );
    }

    #[test]
    fn finished_clears_started_at_and_returns_summary() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.phase = ScanPhase::Scanning {
            total: Some(5),
            scanned: 5,
            current_path: String::new(),
        };
        let elapsed = Duration::from_secs(3);
        let result = state.apply(ScanEvent::Finished {
            scanned: 5,
            elapsed,
            cancelled: false,
        });
        assert_eq!(result, Some((5, elapsed, false)));
        assert!(state.started_at.is_none());
        match state.phase {
            ScanPhase::Done {
                scanned, cancelled, ..
            } => {
                assert_eq!(scanned, 5);
                assert!(!cancelled);
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[test]
    fn walk_progress_updates_counter() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.apply(ScanEvent::WalkProgress { files_found: 128 });
        assert_eq!(state.walk_files_found, 128);
    }

    #[test]
    fn engine_loading_sets_flags() {
        let config = AppConfig::default();
        let mut state = TestScanCtx::new(&config);
        state.apply(ScanEvent::EngineLoading { remaining: 7 });
        assert!(state.engine_loading);
        assert_eq!(state.engine_loading_remaining, 7);
    }
}
