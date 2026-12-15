//! 极简本地时间工具：用 `libc::localtime_r` 拿本地时间（含夏令时），与 `date`
//! 命令看到的一致。定时扫描按「周几 + 几点」触发，用 UTC 会让非 UTC 时区的用户
//! 在自己设定的时间之外被唤醒，这不是预览问题而是真 bug。
//!
//! 注意区分：`localtime_r` 是线程安全版本（可重入，写调用方提供的 `tm`），
//! 不要用 `localtime`（返回进程内静态缓冲区，多线程下会串数据——扫描线程和 UI
//! 线程都会调 `Timestamp::now()`）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Timestamp {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
}

impl Timestamp {
    /// 取当前本地时间。
    pub fn now() -> Self {
        imp::now()
    }

    /// 星期几（0 = 周一 … 6 = 周日）。定时扫描按「周内天 + 固定时刻」设定，
    /// 需要把日期换算成星期几——用 Howard Hinnant 的 days_from_civil 算法
    /// （1970-01-01 是周四，往前推 3 天对齐「周一=0」）。
    pub fn weekday(&self) -> u8 {
        let days = days_from_civil(self.year as i64, self.month as i64, self.day as i64);
        ((days + 3).rem_euclid(7)) as u8
    }

    /// 粗略的 UNIX 秒数（分钟精度，用于忽略条目 30 天过期判定；
    /// 容差 ±30 分钟远小于 TTL，足够安全）。
    pub fn stamp(&self) -> i64 {
        let days = days_from_civil(self.year as i64, self.month as i64, self.day as i64);
        days * 86400 + self.hour as i64 * 3600 + self.minute as i64 * 60
    }

    /// 距 1970-01-01 的天数（用于日期加减：定时扫描的下一次/上一次档位）。
    pub fn days_since_epoch(&self) -> i64 {
        days_from_civil(self.year as i64, self.month as i64, self.day as i64)
    }

    /// 从"距 1970-01-01 的天数 + 当天时刻"构造本地时间。
    pub fn from_days(days: i64, hour: u16, minute: u16) -> Self {
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour,
            minute,
        }
    }

    /// 从 UNIX 秒数构造**本地**时间（分钟精度）。
    ///
    /// AI 审计报告只带 `i64` 时间戳（引擎 crate 不依赖本模块），展示时统一
    /// 转成本地时间，与扫描历史的口径一致。时区/夏令时由 `localtime_r` 处理。
    pub fn from_unix(secs: i64) -> Option<Self> {
        imp::from_unix(secs)
    }

    /// 渲染成「Today 09:12」/「08/08 09:12」这种展示文案，`today` 用于判断是否是当天。
    pub fn display_relative_to(&self, today: &Timestamp) -> String {
        if self.year == today.year && self.month == today.month && self.day == today.day {
            format!("Today {:02}:{:02}", self.hour, self.minute)
        } else {
            format!(
                "{:02}/{:02} {:02}:{:02}",
                self.month, self.day, self.hour, self.minute
            )
        }
    }
}

/// 公历日期 → 距 1970-01-01 的天数（Howard Hinnant's algorithm）。
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = (m + 9) % 12; // 3月=0 … 2月=11
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// `days_from_civil` 的逆运算。
fn civil_from_days(days: i64) -> (u16, u16, u16) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y as u16, m as u16, d as u16)
}

mod imp {
    use super::Timestamp;

    pub fn now() -> Timestamp {
        // SAFETY: `localtime_r` 是线程安全版本，只写我们提供的 `tm`；
        // `libc::time` 传空指针表示「把当前时间写进返回值」，不会解引用空指针。
        unsafe {
            let now: libc::time_t = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&now, &mut tm).is_null() {
                // 理论上不会失败（失败只会发生在时区数据损坏时）。退化成
                // 「1970-01-01 00:00」，宁可显示一个明显不对的时间也不 panic。
                return Timestamp {
                    year: 1970,
                    month: 1,
                    day: 1,
                    hour: 0,
                    minute: 0,
                };
            }
            Timestamp {
                year: (tm.tm_year + 1900) as u16,
                month: (tm.tm_mon + 1) as u16,
                day: tm.tm_mday as u16,
                hour: tm.tm_hour as u16,
                minute: tm.tm_min as u16,
            }
        }
    }

    pub fn from_unix(secs: i64) -> Option<Timestamp> {
        let when: libc::time_t = secs as libc::time_t;
        // SAFETY: 同上，`localtime_r` 只写调用方提供的 `tm`。
        unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&when, &mut tm).is_null() {
                return None;
            }
            Some(Timestamp {
                year: (tm.tm_year + 1900) as u16,
                month: (tm.tm_mon + 1) as u16,
                day: tm.tm_mday as u16,
                hour: tm.tm_hour as u16,
                minute: tm.tm_min as u16,
            })
        }
    }
}
