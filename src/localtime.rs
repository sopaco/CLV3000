//! 极简本地时间工具：Windows 下只用 `windows` crate 的 `GetLocalTime` /
//! `FileTimeToLocalFileTime`，macOS 下用 `libc::localtime_r`（线程安全版本），
//! 不引入 chrono 之类的重量级依赖。定时扫描按「周几 + 几点」触发，必须用真实
//! 本地时间（含夏令时），不能用 UTC。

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

    /// 星期几（0 = 周一 … 6 = 周日）。定时扫描按"周内天 + 固定时刻"设定，
    /// 需要把日期换算成星期几——用 Howard Hinnant 的 days_from_civil 算法
    /// （1970-01-01 是周四，往前推 3 天对齐"周一=0"）。
    pub fn weekday(&self) -> u8 {
        let days = days_from_civil(self.year as i64, self.month as i64, self.day as i64);
        ((days + 3).rem_euclid(7)) as u8
    }

    /// 粗略的 UNIX 秒数（分钟精度；用于同一时区内的先后排序与相对时间比较）。
    pub fn stamp(&self) -> i64 {
        let days = days_from_civil(self.year as i64, self.month as i64, self.day as i64);
        days * 86400 + self.hour as i64 * 3600 + self.minute as i64 * 60
    }

    /// 距 1970-01-01 的天数（用于日期加减与按天分组）。
    pub fn days_since_epoch(&self) -> i64 {
        days_from_civil(self.year as i64, self.month as i64, self.day as i64)
    }

    /// 从"距 1970-01-01 的天数 + 当天时刻"构造本地时间。
    #[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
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
    /// 转成本地时间，与扫描历史的口径一致。
    pub fn from_unix(secs: i64) -> Option<Self> {
        imp::from_unix(secs)
    }

    /// 渲染成"Today 09:12" / "08/08 09:12" 这种展示文案，`today` 用于判断是否是当天。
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
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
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

#[cfg(windows)]
mod imp {
    use super::Timestamp;
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
    use windows::Win32::System::SystemInformation::GetLocalTime;
    use windows::Win32::System::Time::FileTimeToSystemTime;

    pub fn now() -> Timestamp {
        // SAFETY: GetLocalTime 只是把当前本地时间写进一个 SYSTEMTIME 输出参数，无其它前置条件。
        let st = unsafe { GetLocalTime() };
        Timestamp {
            year: st.wYear,
            month: st.wMonth,
            day: st.wDay,
            hour: st.wHour,
            minute: st.wMinute,
        }
    }

    pub fn from_unix(secs: i64) -> Option<Timestamp> {
        // UNIX 秒 → FILETIME（1601-01-01 起的 100ns 间隔）。
        const EPOCH_DIFF_SECS: i128 = 11_644_473_600;
        let intervals = (i128::from(secs) + EPOCH_DIFF_SECS) * 10_000_000;
        if intervals < 0 || intervals > i128::from(u64::MAX) {
            return None;
        }
        let intervals = intervals as u64;
        let ft = FILETIME {
            dwLowDateTime: (intervals & 0xffff_ffff) as u32,
            dwHighDateTime: (intervals >> 32) as u32,
        };
        let mut local = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut st = SYSTEMTIME {
            wYear: 0,
            wMonth: 0,
            wDayOfWeek: 0,
            wDay: 0,
            wHour: 0,
            wMinute: 0,
            wSecond: 0,
            wMilliseconds: 0,
        };
        // SAFETY: 两个输出参数都是调用方栈上的有效结构体指针。
        unsafe {
            FileTimeToLocalFileTime(&ft, &mut local).ok()?;
            FileTimeToSystemTime(&local, &mut st).ok()?;
        }
        Some(Timestamp {
            year: st.wYear,
            month: st.wMonth,
            day: st.wDay,
            hour: st.wHour,
            minute: st.wMinute,
        })
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::Timestamp;

    pub fn now() -> Timestamp {
        // SAFETY: `localtime_r` 是线程安全版本，只写我们提供的 `tm`；
        // `libc::time` 传空指针表示「把当前时间写进返回值」，不会解引用空指针。
        unsafe {
            let now: libc::time_t = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&now, &mut tm).is_null() {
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

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use super::Timestamp;

    pub fn now() -> Timestamp {
        from_unix(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        )
        .unwrap_or(Timestamp {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
        })
    }

    /// 非 Windows / macOS 目标（仅开发机预览）没有本地时区换算，按 UTC 近似。
    pub fn from_unix(secs: i64) -> Option<Timestamp> {
        let days = secs.div_euclid(86_400);
        let secs_of_day = secs.rem_euclid(86_400);
        Some(Timestamp::from_days(
            days,
            (secs_of_day / 3600) as u16,
            ((secs_of_day % 3600) / 60) as u16,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        let day = days_from_civil(2026, 12, 15);
        assert_eq!(civil_from_days(day), (2026, 12, 15));
        let ts = Timestamp::from_days(day, 9, 30);
        assert_eq!(ts.days_since_epoch(), day);
        assert_eq!(ts.stamp(), day * 86400 + 9 * 3600 + 30 * 60);
        // 2026-12-15 是周二（周一=0 → 1）。
        assert_eq!(ts.weekday(), 1);
    }

    #[test]
    fn from_unix_returns_plausible_local_time() {
        let ts = Timestamp::from_unix(1_700_000_000).expect("valid timestamp");
        assert!(ts.year >= 2023 && ts.year <= 2024);
        assert!(ts.month >= 1 && ts.month <= 12);
        assert!(ts.day >= 1 && ts.day <= 31);
    }
}
