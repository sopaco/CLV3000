//! 自动扫描调度：开机快速扫描、按周内天/每天定时扫描。
//!
//! 调度发生在常驻的 `clv3000-agent` 主循环里（以前在 GUI 的每帧
//! `poll_background` 里），因此 GUI 关闭时定时/开机扫描仍然生效。
//!
//! 两种触发共用一套"到点了就发起一次扫描"的逻辑，区别只在**怎么判定到点**。
//! 判定内部有节流，不会每次循环都去问系统时间。
//!
//! [`AutoScanState::due`] 只判定、不记账；真正把扫描交给代理成功后才调用
//! [`AutoScanState::mark_started`]。"错过"的定时档位会补扫：代理在计划时刻
//! 没运行（关机/休眠）时，下次启动仍会跑最近一次错过的计划，而不是直接跳过。

use crate::config::AppConfig;
use crate::localtime::Timestamp;
use std::time::{Duration, Instant};

/// 代理启动后延迟多久发起开机扫描：给引擎/病毒库预热留出时间。
const BOOT_DELAY: Duration = Duration::from_secs(5);
/// 定时判定的节流间隔。
const CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// 补扫回溯窗口（天）：最多回头找 7 天内的计划档位。再久的错过不再补——
/// 否则一台关机数月的机器会在开机瞬间跑一堆历史扫描。
const CATCHUP_DAYS: i64 = 7;

/// 自动扫描的触发来源（用于提示文案）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoScanKind {
    Boot,
    Scheduled,
}

impl AutoScanKind {
    pub fn label(self) -> &'static str {
        match self {
            AutoScanKind::Boot => "Startup scan",
            AutoScanKind::Scheduled => "Scheduled scan",
        }
    }
}

/// 自动扫描的跨帧状态。
pub struct AutoScanState {
    started_at: Instant,
    /// 开机扫描是否还没触发（触发一次后置位，保证每次运行只扫一次）。
    boot_pending: bool,
    /// 上一次已经触发过的定时档位（日期戳 + 计划分钟），避免同一天重复触发。
    last_fired: Option<(u32, u16)>,
    /// [`due`](Self::due) 判定为"定时扫描到点"时记下的档位键，
    /// 等 `mark_started` 真正提交。
    pending_scheduled: Option<(u32, u16)>,
    /// 上次真正对表的时间（节流用）。
    last_check: Option<Instant>,
}

impl AutoScanState {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            boot_pending: true,
            last_fired: None,
            pending_scheduled: None,
            last_check: None,
        }
    }

    /// 开机扫描是否该触发（只判定，不置位）。
    fn boot_due(&self) -> bool {
        self.boot_pending && self.started_at.elapsed() >= BOOT_DELAY
    }

    /// 定时扫描是否到点。到点时把这一档记进 `pending_scheduled`，由
    /// [`mark_started`](Self::mark_started) 提交。
    fn scheduled_due(&mut self, config: &AppConfig) -> bool {
        let Some(sched) = config.scheduled_scan else {
            return false;
        };
        if !sched.is_valid() {
            return false;
        }
        let now = match self.last_check {
            Some(last) if last.elapsed() < CHECK_INTERVAL => return false,
            _ => {
                self.last_check = Some(Instant::now());
                Timestamp::now()
            }
        };
        self.scheduled_due_at(config, &now)
    }

    /// [`scheduled_due`](Self::scheduled_due) 的纯时间判定部分（不含节流），
    /// 便于单测直接用固定时刻驱动。
    fn scheduled_due_at(&mut self, config: &AppConfig, now: &Timestamp) -> bool {
        let Some(sched) = config.scheduled_scan else {
            return false;
        };
        if !sched.is_valid() || !scheduled_due(&sched, now, config.last_scheduled_scan) {
            return false;
        }
        let key = (day_stamp(now), sched.minute_of_day() as u16);
        if self.last_fired == Some(key) {
            return false;
        }
        self.pending_scheduled = Some(key);
        true
    }

    /// 此刻是否该发起一次自动扫描（开机 / 定时）。返回触发来源。
    ///
    /// 只是判定：调用方真正启动扫描成功后必须调用 [`mark_started`]。
    pub fn due(&mut self, config: &AppConfig) -> Option<AutoScanKind> {
        if config.auto_scan_on_boot && self.boot_due() {
            return Some(AutoScanKind::Boot);
        }
        if self.scheduled_due(config) {
            return Some(AutoScanKind::Scheduled);
        }
        None
    }

    /// 提交一次已经成功启动的自动扫描，避免同一档位重复触发。
    pub fn mark_started(&mut self, kind: AutoScanKind) {
        match kind {
            AutoScanKind::Boot => self.boot_pending = false,
            AutoScanKind::Scheduled => {
                self.last_fired = self.pending_scheduled.take();
            }
        }
    }
}

impl Default for AutoScanState {
    fn default() -> Self {
        Self::new()
    }
}

/// 日期戳（yyyyMMdd），用来区分"不同一天的同一档计划"。
fn day_stamp(t: &Timestamp) -> u32 {
    u32::from(t.year) * 10_000 + u32::from(t.month) * 100 + u32::from(t.day)
}

/// 最近一次已经到点的计划档位（含补扫回溯）。找不到返回 `None`。
fn latest_occurrence(
    sched: &crate::config::ScheduleConfig,
    now: &Timestamp,
) -> Option<Timestamp> {
    let today = now.days_since_epoch();
    (0..=CATCHUP_DAYS).find_map(|back| {
        let ts = Timestamp::from_days(today - back, sched.hour.into(), sched.minute.into());
        (ts.stamp() <= now.stamp() && sched.includes_day(ts.weekday())).then_some(ts)
    })
}

/// 下一次计划档位（用于设置页展示 "Next run"）。
pub fn next_occurrence(
    sched: &crate::config::ScheduleConfig,
    now: &Timestamp,
) -> Option<Timestamp> {
    let today = now.days_since_epoch();
    (0..=8).find_map(|ahead| {
        let ts = Timestamp::from_days(today + ahead, sched.hour.into(), sched.minute.into());
        (ts.stamp() > now.stamp() && sched.includes_day(ts.weekday())).then_some(ts)
    })
}

/// 纯判定：给定时计划、当前时刻与上次成功执行的档位，判断"现在该不该扫"。
///
/// - 星期不在计划内 → 不扫；
/// - 还没有到今天的计划时刻，也没有更晚的错过档位 → 不扫；
/// - 到点后（含最多 7 天内的补扫窗口）且该档位还没执行过 → 扫。
fn scheduled_due(
    sched: &crate::config::ScheduleConfig,
    now: &Timestamp,
    last_run: Option<Timestamp>,
) -> bool {
    let Some(occurrence) = latest_occurrence(sched, now) else {
        return false;
    };
    match last_run {
        Some(last) if last.stamp() >= occurrence.stamp() => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScheduleConfig;

    fn at(year: u16, month: u16, day: u16, hour: u16, minute: u16) -> Timestamp {
        Timestamp {
            year,
            month,
            day,
            hour,
            minute,
        }
    }

    /// 2026-10-26 是周一、10-28 是周三（weekday 换算的基础事实）。
    #[test]
    fn weekday_matches_calendar() {
        assert_eq!(at(2026, 10, 26, 0, 0).weekday(), 0, "2026-10-26 是周一");
        assert_eq!(at(2026, 10, 27, 0, 0).weekday(), 1, "2026-10-27 是周二");
        assert_eq!(at(2026, 10, 28, 0, 0).weekday(), 2, "2026-10-28 是周三");
        assert_eq!(at(2026, 1, 1, 0, 0).weekday(), 3, "2026-01-01 是周四");
        assert_eq!(at(2024, 2, 29, 0, 0).weekday(), 3, "2024-02-29 是周四");
    }

    /// 定时判定：计划内的星期、到点后触发；错过的档位会在补扫窗口内补上。
    #[test]
    fn schedule_fires_only_in_window() {
        let mut sched = ScheduleConfig::default(); // 周一 09:00
        // 周一 09:00 → 触发
        assert!(scheduled_due(&sched, &at(2026, 10, 26, 9, 0), None));
        // 周一 09:03（节流错开）→ 触发
        assert!(scheduled_due(&sched, &at(2026, 10, 26, 9, 3), None));
        // 周一 09:30 → 已过点，补扫（代理晚启动/休眠唤醒）。
        assert!(scheduled_due(&sched, &at(2026, 10, 26, 9, 30), None));
        // 周一 08:00 → 还没到今天的点；但如果上一档（上周一）已经跑过，
        // 就不能再补扫旧档位。
        let last_monday = at(2026, 10, 19, 9, 0);
        assert!(!scheduled_due(
            &sched,
            &at(2026, 10, 26, 8, 0),
            Some(last_monday)
        ));
        // 周三 09:00 → 星期不在计划内（周一档位已经跑过 → 不补扫）
        assert!(!scheduled_due(
            &sched,
            &at(2026, 10, 28, 9, 0),
            Some(at(2026, 10, 26, 9, 0))
        ));

        // 勾上周三后，周三 09:00 也触发
        sched.days_mask |= 1 << 2;
        assert!(scheduled_due(&sched, &at(2026, 10, 28, 9, 0), None));
    }

    /// 补扫窗口：代理晚启动/机器休眠错过档位后，7 天内仍会补一次；
    /// 超过 7 天就不再追（避免开机后立刻跑一个"上古"计划）。
    #[test]
    fn missed_slot_is_caught_up_within_a_week() {
        let sched = ScheduleConfig::default(); // 周一 09:00
        // 周一 08:00，但上一档（上周一）从没跑过 → 补扫。
        assert!(scheduled_due(&sched, &at(2026, 10, 26, 8, 0), None));
        // 最后一次是上周一（7 天前）的档位 → 补扫窗口内仍会补。
        assert!(scheduled_due(
            &sched,
            &at(2026, 10, 26, 9, 0),
            Some(at(2026, 10, 19, 9, 0))
        ));
    }

    /// 已经执行过最近档位后，不再补扫；直到下一个计划档位到来。
    #[test]
    fn scheduled_scan_does_not_repeat_after_last_run() {
        let sched = ScheduleConfig::default(); // 周一 09:00
        let last = at(2026, 10, 26, 9, 0);
        assert!(!scheduled_due(&sched, &at(2026, 10, 26, 12, 0), Some(last)));
        // 下一周同一档位是新的，要扫。
        assert!(scheduled_due(
            &sched,
            &at(2026, 11, 2, 9, 0),
            Some(last)
        ));
    }

    /// "每天"模式忽略星期选择，每天到点都触发。
    #[test]
    fn daily_schedule_includes_every_day() {
        let sched = ScheduleConfig {
            daily: true,
            days_mask: 0,
            hour: 9,
            minute: 0,
            scan_full: false,
        };
        assert!(sched.is_valid());
        for day in 26..=31 {
            assert!(scheduled_due(&sched, &at(2026, 10, day, 9, 0), None));
        }
        // 周二 08:59：今天的点还没到，而且昨天（周一）的档位从没跑过 →
        // 补扫窗口内仍然会跑（这正是"错过就补"的语义）。
        assert!(scheduled_due(&sched, &at(2026, 10, 27, 8, 59), None));
        // 但周一档位已经跑过时，周二早上不该再重复扫。
        assert!(!scheduled_due(
            &sched,
            &at(2026, 10, 27, 8, 59),
            Some(at(2026, 10, 26, 9, 0))
        ));
    }

    /// 下一次运行时刻：今天还没到点就是今天，否则顺延到下一个计划日。
    #[test]
    fn next_occurrence_is_forward_looking() {
        let mut sched = ScheduleConfig::default(); // 周一 09:00
        assert_eq!(
            next_occurrence(&sched, &at(2026, 10, 26, 8, 0)),
            Some(at(2026, 10, 26, 9, 0))
        );
        assert_eq!(
            next_occurrence(&sched, &at(2026, 10, 26, 10, 0)),
            Some(at(2026, 11, 2, 9, 0))
        );
        sched.daily = true;
        assert_eq!(
            next_occurrence(&sched, &at(2026, 10, 26, 10, 0)),
            Some(at(2026, 10, 27, 9, 0))
        );
    }

    /// 无效计划（一天都没选且非每天）不触发。
    #[test]
    fn empty_schedule_never_fires() {
        let sched = ScheduleConfig {
            days_mask: 0,
            ..Default::default()
        };
        assert!(!sched.is_valid());
        assert!(!scheduled_due(&sched, &at(2026, 10, 26, 9, 0), None));
    }

    /// 只有 `mark_started` 才提交档位；判定阶段重复调用不会丢失补扫机会。
    #[test]
    fn due_does_not_commit_until_marked() {
        let mut state = AutoScanState::new();
        let config = AppConfig {
            auto_scan_on_boot: true,
            ..Default::default()
        };
        // 启动宽限期内不触发开机扫描。
        assert_eq!(state.due(&config), None);
        // 直接把内部时钟拨到"已超过 BOOT_DELAY"：用私有字段在子模块测试里可访问。
        state.started_at = Instant::now() - BOOT_DELAY;
        assert_eq!(state.due(&config), Some(AutoScanKind::Boot));
        // 没提交前仍会再次判定为到点（例如扫描因其它任务忙碌未能启动）。
        assert_eq!(state.due(&config), Some(AutoScanKind::Boot));
        state.mark_started(AutoScanKind::Boot);
        assert_eq!(state.due(&config), None, "开机扫描每次运行只触发一次");
    }

    /// 定时扫描：同一档位只在 `mark_started` 前重复判定；提交后当天不再触发，
    /// 下一周同一时刻重新触发。
    #[test]
    fn scheduled_scan_fires_once_per_day() {
        let mut state = AutoScanState::new();
        let config = AppConfig {
            scheduled_scan: Some(ScheduleConfig::default()), // 周一 09:00
            ..Default::default()
        };
        let monday = at(2026, 10, 26, 9, 0);
        assert!(state.scheduled_due_at(&config, &monday));
        // 还没真正启动（例如另一个扫描在跑）时，下一次判定仍会补扫。
        assert!(state.scheduled_due_at(&config, &monday));
        state.mark_started(AutoScanKind::Scheduled);
        assert!(
            !state.scheduled_due_at(&config, &monday),
            "同一档位不能重复触发"
        );
        // 下一周同一时刻是新的档位。
        assert!(state.scheduled_due_at(&config, &at(2026, 11, 2, 9, 0)));
    }
}
