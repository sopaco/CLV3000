//! 扫描页状态机：`ScanPhase` 与 `ScanPageState`，以及可单测的 `apply_scan_event`。

use crate::config::AppConfig;
use crate::scan::{IncompleteReason, ScanEvent, ScanKind, ScanTrigger, Threat};
use std::path::PathBuf;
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
    /// 原生文件/文件夹选择器的后台结果（用户可能停在对话框里很久，
    /// 不能阻塞渲染帧）。
    pub(crate) target_pick: Option<std::sync::mpsc::Receiver<Result<Option<PathBuf>, String>>>,
    /// 用户暂停了当前扫描（界面状态；真正的暂停由代理对引擎子进程发信号）。
    pub(crate) paused: bool,
    /// 近期扫描速度（文件/秒）与预计剩余时间，由 `update_progress_metrics`
    /// 按采样窗口计算；仅在扫描中存在。
    pub(crate) speed_per_sec: f32,
    pub(crate) eta: Option<Duration>,
    /// 速度采样锚点 `(时刻, 已扫数)`。
    speed_mark: Option<(Instant, usize)>,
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
            target_pick: None,
            paused: false,
            speed_per_sec: 0.0,
            eta: None,
            speed_mark: None,
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        matches!(
            self.phase,
            ScanPhase::Enumerating { .. } | ScanPhase::Scanning { .. }
        )
    }

    /// 代理重启/断开后，原本在跑的扫描已经不存在：把界面退回空闲并说明原因，
    /// 否则首页会一直显示"正在扫描"（进度再也不会推进）。
    pub(crate) fn abandon_remote(&mut self) {
        if !self.is_running() {
            return;
        }
        self.phase = ScanPhase::Idle;
        self.started_at = None;
        self.last_error = Some("Background agent restarted; the scan was interrupted".to_string());
    }

    /// 启动一次扫描。`trigger` 决定历史记录里的来源标签。
    ///
    /// 扫描本身由 `clv3000-agent` 执行：这里只把请求发过去，并立即切到
    /// "进行中"界面；后续进度通过事件流回到 [`apply_event`](Self::apply_event)。
    pub(crate) fn start_with_options(&mut self, _config: &AppConfig, trigger: ScanTrigger) {
        if self.is_running() {
            return;
        }
        self.trigger = trigger;
        self.reset_for_start();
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
        if let Err(err) = crate::agent_client::request_scan(self.kind, trigger, None, Vec::new()) {
            self.fail_to_start(err);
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
        _config: &AppConfig,
        trigger: ScanTrigger,
    ) {
        if self.is_running() {
            return;
        }
        self.trigger = trigger;
        self.reset_for_start();
        self.target = Some(target.clone());
        self.phase = ScanPhase::Scanning {
            total: None,
            scanned: 0,
            current_path: String::new(),
        };
        // 点名目标一律 deep：用户想扫的就是这个文件/目录，不该因为默认的
        // ELF-only 快扫而只对 `.zip`/`.pdf`/脚本做一遍原始字节匹配。
        if let Err(err) =
            crate::agent_client::request_scan(self.kind, trigger, Some(target), Vec::new())
        {
            self.fail_to_start(err);
        }
    }

    /// 代理拒绝启动扫描（不可达 / 已有扫描在跑）：把界面退回空闲并如实报错。
    fn fail_to_start(&mut self, err: String) {
        self.phase = ScanPhase::Idle;
        self.started_at = None;
        self.last_error = Some(err);
    }

    /// 对一批已发现问题的路径一次性复扫（威胁复验 / 「Retry unscannable」）：
    /// 同一个 clamscan 进程扫完整批，避免每个文件都重启引擎重载病毒库。
    pub(crate) fn start_paths(
        &mut self,
        paths: Vec<PathBuf>,
        _config: &AppConfig,
        trigger: ScanTrigger,
    ) {
        if self.is_running() || paths.is_empty() {
            return;
        }
        self.trigger = trigger;
        self.reset_for_start();
        self.phase = ScanPhase::Scanning {
            total: Some(paths.len()),
            scanned: 0,
            current_path: String::new(),
        };
        if let Err(err) = crate::agent_client::request_scan(self.kind, trigger, None, paths) {
            self.fail_to_start(err);
        }
    }

    /// 代理在 GUI 空闲时发起了自动扫描：把界面切到对应的初始阶段，后续事件
    /// 由 [`apply_event`](Self::apply_event) 推进。
    pub(crate) fn begin_remote(&mut self, trigger: ScanTrigger) {
        self.trigger = trigger;
        self.reset_for_start();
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
        self.paused = false;
        self.speed_per_sec = 0.0;
        self.eta = None;
        self.speed_mark = None;
    }

    pub(crate) fn request_cancel(&self) {
        crate::agent_client::cancel_scan();
    }

    /// 请求暂停/恢复。状态先本地切换（按钮立即响应），代理确认后事件流
    /// 也会带回同样的状态。
    pub(crate) fn request_pause(&mut self, paused: bool) {
        if !self.is_running() || self.paused == paused {
            return;
        }
        self.paused = paused;
        if paused {
            self.speed_per_sec = 0.0;
            self.eta = None;
            self.speed_mark = None;
        } else {
            self.speed_mark = None; // 恢复后重新起算，不把暂停时长算进速度
        }
        crate::agent_client::pause_scan(paused);
    }

    /// 代理广播的暂停状态（`ScanPaused`）。只同步正在跑的页面，避免把空闲
    /// 页面的状态也改掉。
    pub(crate) fn set_paused(&mut self, paused: bool) {
        if !self.is_running() {
            return;
        }
        self.paused = paused;
        self.speed_mark = None;
        if paused {
            self.speed_per_sec = 0.0;
            self.eta = None;
        }
    }

    /// 每帧推进一次速度/ETA 采样（只在扫描中且未暂停时有效）。
    pub(crate) fn update_progress_metrics(&mut self) {
        let (total, scanned) = match &self.phase {
            ScanPhase::Scanning { total, scanned, .. } => (*total, *scanned),
            ScanPhase::Enumerating { .. } => (None, 0),
            _ => {
                self.speed_per_sec = 0.0;
                self.eta = None;
                self.speed_mark = None;
                return;
            }
        };
        if self.paused {
            self.speed_per_sec = 0.0;
            self.eta = None;
            self.speed_mark = None;
            return;
        }
        let now = Instant::now();
        match self.speed_mark {
            None => self.speed_mark = Some((now, scanned)),
            Some((then, count)) => {
                let dt = now.duration_since(then).as_secs_f32();
                if dt >= 1.0 {
                    let delta = scanned.saturating_sub(count) as f32;
                    self.speed_per_sec = delta / dt;
                    self.eta = total
                        .filter(|t| *t > scanned && self.speed_per_sec > 0.5)
                        .map(|t| {
                            Duration::from_secs_f32(
                                (t - scanned) as f32 / self.speed_per_sec,
                            )
                        });
                    self.speed_mark = Some((now, scanned));
                }
            }
        }
    }

    /// 应用一个来自代理的扫描事件。返回 `Some((scanned, elapsed, cancelled))`
    /// 当事件为 `Finished`。
    pub(crate) fn apply_event(
        &mut self,
        event: ScanEvent,
        config: &AppConfig,
    ) -> Option<(usize, Duration, bool)> {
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
        let result = apply_scan_event(&mut ctx, event);
        if matches!(self.phase, ScanPhase::Done { .. }) {
            self.paused = false;
            self.speed_per_sec = 0.0;
            self.eta = None;
            self.speed_mark = None;
        }
        result
    }

    /// 应用代理给出的最终结果：自动处置后的剩余威胁与统计。
    pub(crate) fn apply_outcome(&mut self, outcome: &crate::agent::ScanOutcome) {
        self.threats = outcome
            .threats
            .iter()
            .map(|t| Threat {
                path: PathBuf::from(&t.path),
                virus_name: t.virus_name.clone(),
            })
            .collect();
        self.auto_handled = outcome.auto_handled;
        self.auto_action = outcome.auto_action;
        self.incomplete_count = outcome.incomplete_count;
        self.skipped_count = outcome.skipped_count;
        self.target = outcome.target.as_ref().map(PathBuf::from);
        if !matches!(self.phase, ScanPhase::Done { .. }) {
            self.phase = ScanPhase::Done {
                scanned: outcome.scanned,
                elapsed: Duration::from_secs_f64(outcome.elapsed_secs),
                cancelled: outcome.cancelled,
            };
        }
        self.started_at = None;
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
