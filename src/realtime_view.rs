//! GUI 侧的实时监控只读视图。
//!
//! `RealtimeManager` 的 worker（pkexec / clamonacc 子进程、日志游标、检出去重）
//! 现在归 `clv3000-agent` 所有；GUI 不能再自己起一份，否则两个进程会争抢同一个
//! root 进程和日志。这里保留 UI 需要的只读接口，动作统一转成 IPC 命令。

use crate::agent::{RealtimeAction, RealtimeSnapshot};
use crate::config::RealtimeOptions;
use crate::realtime::{self, Detection, SkipRecord, Status};
use std::time::{Duration, Instant};

/// 与 `RealtimeManager` 的挂载检查节流一致：设置页每帧调用 `refresh_mounts`
/// 时不能每帧都发一条 IPC。
const MOUNT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct RealtimeView {
    snapshot: RealtimeSnapshot,
    last_mount_refresh: Option<Instant>,
}

impl RealtimeView {
    pub fn new() -> Self {
        Self {
            snapshot: RealtimeSnapshot {
                status: realtime::preflight_status(),
                ..RealtimeSnapshot::default()
            },
            last_mount_refresh: None,
        }
    }

    pub fn apply_snapshot(&mut self, snapshot: RealtimeSnapshot) {
        self.snapshot = snapshot;
    }

    pub fn status(&self) -> &Status {
        &self.snapshot.status
    }

    pub fn recent(&self) -> &[Detection] {
        &self.snapshot.recent
    }

    pub fn total_detections(&self) -> usize {
        self.snapshot.total
    }

    /// 最近被引擎跳过、没有真正扫描的文件。
    pub fn recent_skips(&self) -> &[SkipRecord] {
        &self.snapshot.skips
    }

    /// 最近被引擎报告的错误（可能意味着有文件未扫描就放行）。
    pub fn recent_errors(&self) -> &[crate::realtime::ErrorRecord] {
        &self.snapshot.errors
    }

    /// 引擎日志路径，供设置页「Show log」按钮使用。
    pub fn log_path(&self) -> Option<&str> {
        self.snapshot.log_path.as_deref()
    }

    /// 测试用：直接注入跳过记录，不需要真跑 root 引擎。
    #[cfg(test)]
    pub fn set_skips_for_test(&mut self, skips: Vec<SkipRecord>) {
        self.snapshot.skips = skips;
    }

    /// 测试用：直接注入引擎错误，不需要真跑 root 引擎。
    #[cfg(test)]
    pub fn set_errors_for_test(&mut self, errors: Vec<crate::realtime::ErrorRecord>) {
        self.snapshot.errors = errors;
    }

    pub fn needs_restart(&self, _cfg: &RealtimeOptions) -> bool {
        self.snapshot.needs_restart
    }

    pub fn mounts_changed(&self) -> bool {
        self.snapshot.mounts_changed
    }

    /// 设置页可见时限流刷新挂载表（真实读取发生在代理进程里）。
    pub fn refresh_mounts(&mut self) {
        if self
            .last_mount_refresh
            .is_some_and(|at| at.elapsed() < MOUNT_CHECK_INTERVAL)
        {
            return;
        }
        self.refresh_mounts_now();
    }

    /// 窗口重获焦点等一次性事件：无视限流立刻请代理核对。
    pub fn refresh_mounts_now(&mut self) {
        self.last_mount_refresh = Some(Instant::now());
        let _ = crate::agent_client::realtime(
            RealtimeAction::RefreshMounts,
            &RealtimeOptions::default(),
        );
    }

    pub fn request_start(&mut self, cfg: &RealtimeOptions) {
        self.snapshot.status = Status::Starting;
        self.fail_if_unreachable(crate::agent_client::realtime(RealtimeAction::Start, cfg));
    }

    pub fn request_stop(&mut self) {
        self.snapshot.status = Status::Off;
        self.snapshot.needs_restart = false;
        self.fail_if_unreachable(crate::agent_client::realtime(
            RealtimeAction::Stop,
            &RealtimeOptions::default(),
        ));
    }

    pub fn request_restart(&mut self, cfg: &RealtimeOptions) {
        self.snapshot.status = Status::Starting;
        self.snapshot.needs_restart = false;
        self.fail_if_unreachable(crate::agent_client::realtime(RealtimeAction::Restart, cfg));
    }

    pub fn recheck_environment(&mut self) {
        let _ = crate::agent_client::realtime(RealtimeAction::Recheck, &RealtimeOptions::default());
    }

    /// 代理不可达时不要把界面留在 `Starting`：后续不会再有代理事件来纠正，
    /// 状态条会一直显示"正在启动"。如实转成 `Failed`，让用户看到原因。
    fn fail_if_unreachable(&mut self, result: Result<(), String>) {
        if let Err(err) = result {
            self.snapshot.status = Status::Failed(err);
        }
    }
}
