# time 模块深度探索

## 这个模块在做什么

`time` 模块是 CLV3000 的**极简本地时间工具**：它提供 `Timestamp`（年/月/日/时/分）值对象，负责获取当前本地时间、从 UNIX 秒转换本地时间、计算星期几、把日期换算成距 1970-01-01 的天数，以及生成“今天/非今天”的相对展示文案。它没有引入 chrono/time 等重量级时间库，而是按平台直接调用系统时间 API，再配合 Howard Hinnant 的公历换算算法实现日期与星期计算。

这个模块看起来很小，但它同时支撑三类关键行为：**定时扫描**必须用含夏令时的真实本地时间判断“今天周几、是否到点”；**扫描历史与隔离记录**用本地时间序列化到 `config.toml`；**AI 审计报告**只带 UNIX 秒时间戳，展示时要通过 `from_unix` 转成本地时间，与历史页口径一致。没有它，扫描记录可能差几小时、定时计划可能在不该触发的星期触发。

## 核心机制

**`Timestamp` 值对象。** `Timestamp` 字段为 `year: u16`、`month: u16`、`day: u16`、`hour: u16`、`minute: u16`，派生 `Serialize`/`Deserialize`/`PartialEq`/`Eq`/`Copy`。分钟精度足够满足定时计划、历史摘要与隔离时间展示，避免引入秒级时区数据库的复杂度。它提供 `now()` 获取当前本地时间；`from_unix(secs)` 把 UNIX 秒转换为本地时间；`weekday()` 返回 0=周一 … 6=周日；`stamp()` 返回粗略的 UNIX 秒（分钟精度，用于同一时区内排序与相对比较）；`days_since_epoch()` / `from_days(days, hour, minute)` 做日期加减/分组；`display_relative_to(today)` 渲染成 `Today HH:MM` 或 `MM/DD HH:MM` 风格字符串。

**平台时间来源。** Windows 下 `imp::now()` 调用 Win32 `GetLocalTime()` 直接得到本地 `SYSTEMTIME`；`imp::from_unix()` 先把 UNIX 秒加上 1601-01-01 的偏移换算成 `FILETIME`（100ns 间隔），再调用 `FileTimeToLocalFileTime` 与 `FileTimeToSystemTime` 得到本地时间。macOS 下 `imp::now()` / `imp::from_unix()` 使用 `libc::time` + 线程安全的 `libc::localtime_r`，遵守本地时区与夏令时；出错时 `now()` 回退 1970-01-01 00:00，`from_unix` 返回 `None`。其它开发预览平台（Linux 等）使用 mock 实现：读取 `SystemTime` 的 UNIX 秒后按 UTC 换算（仅用于预览，不保证生产时区语义），并实现星期与显示文案逻辑。这样主流程在开发机上可运行、可测试，生产 Windows/macOS 走真实本地时间。

**公历与星期算法。** `days_from_civil(y, m, d)` 使用 Howard Hinnant 算法计算公历日期距 1970-01-01 的天数；`weekday()` 用 `((days + 3).rem_euclid(7)) as u8`——因为 1970-01-01 是周四，往前推 3 天对齐“周一=0”。`civil_from_days` 是逆运算，供 `from_days` 在预览/mock 及测试中使用。`Timestamp::weekday()` 的结果与 `ScheduleConfig.days_mask` 的 bit 位置严格对齐（bit0=周一），这是定时自动扫描正确触发的关键契约；自动扫描的单元测试会验证 2026-10-26 是周一、2024-02-29 是周四等基础事实。

**相对时间文案。** `display_relative_to(today)` 比较年月日：如果与 `today` 同年同月同日，输出 `Today HH:MM`；否则输出 `MM/DD HH:MM`。`today = Timestamp::now()` 时，扫描历史与隔离记录会显示成“今天 09:12”或“10/26 09:12”这样的可读文案。AI 审计报告里的 `started_unix` / `finished_unix` 是 `i64` UNIX 秒，界面通过 `Timestamp::from_unix` 转成本地时间再展示，保证与扫描历史同一个时区口径；如果转换失败（极端时间值），界面回退为空或原始信息而不 panic。

## 关键组件

下表列出本模块的核心类型、函数与平台实现文件。每一行指向实际源码位置。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `Timestamp` | `src/localtime.rs` | 本地时间值对象及 `Serialize`/`Deserialize`/`Copy`/`Eq` |
| `Timestamp::now` / `from_unix` | `src/localtime.rs` | 获取当前本地时间 / 把 UNIX 秒转换为本地时间 |
| `Timestamp::weekday` | `src/localtime.rs` | 根据日期计算星期（0=周一…6=周日），与 `days_mask` 对齐 |
| `Timestamp::stamp` / `days_since_epoch` / `from_days` | `src/localtime.rs` | 分钟精度 UNIX 秒、距纪元天数、从天数构造日期 |
| `display_relative_to` | `src/localtime.rs` | 生成 `Today HH:MM` 或 `MM/DD HH:MM` 展示文案 |
| `days_from_civil` / `civil_from_days` | `src/localtime.rs` | Howard Hinnant 公历与距纪元天数互转 |
| Windows 时间实现 | `src/localtime.rs`（`#[cfg(windows)] mod imp`） | `GetLocalTime`、`FileTimeToLocalFileTime`、`FileTimeToSystemTime` |
| macOS 时间实现 | `src/localtime.rs`（`#[cfg(target_os = "macos")] mod imp`） | `libc::time` + `libc::localtime_r` |
| 开发预览 mock | `src/localtime.rs`（`#[cfg(not(any(windows, target_os = "macos")))] mod imp`） | 基于 `SystemTime` 的 UTC 换算（仅预览） |

## 内部数据流

下面的流程图展示时间模块如何从系统时钟产生 `Timestamp`，再被配置、扫描历史、隔离区、自动扫描与 AI 报告消费。它像“统一校准的钟表”，不同模块都从这里读时间，避免各自实现出不同时区口径。

```mermaid
flowchart TD
    A["系统本地时钟"] --> B{"平台实现"}
    B -->|"Windows"| C["GetLocalTime / FileTimeToLocalFileTime"]
    B -->|"macOS"| D["libc::time + localtime_r"]
    B -->|"开发预览"| E["SystemTime UNIX 秒 → UTC 换算 mock"]
    C --> F["Timestamp::now"]
    D --> F
    E --> F
    G["UNIX 秒（AI 报告时间戳等）"] --> H["Timestamp::from_unix"]
    F --> I["Timestamp 值对象"]
    H --> I
    I --> J["显示：display_relative_to"]
    I --> K["定时：weekday + days_mask"]
    I --> L["序列化：config.toml 的 ScanRecord / QuarantineEntry / last_update_check"]
    I --> M["审计报告展示：本地时间转换"]
    N["days_from_civil / civil_from_days"] --> K
    N --> I
```

## 关键接口与扩展点

对外只暴露 `Timestamp` 的关联函数和字段；`days_from_civil` / `civil_from_days` 是模块内私有辅助。新增时间展示需求时，优先在 `Timestamp` 上提供纯函数（例如新的相对日期文案或格式化），并保持本地时间语义；如果引入新的时间字段，需确认 `serde` 能序列化为 TOML 且旧配置缺失时使用 `#[serde(default)]` 或 `Option`。

如果未来需要秒级精度、时区名或跨时区调度，不建议在这里硬塞时区数据库；可以考虑引入专门时间库并保持 `Timestamp` 作为配置/展示兼容层，但这会与“最小依赖”原则冲突，应做明确取舍。当前定时计划按“本地星期几 + 本地时/分”设计，已经覆盖普通桌面用户的每周定时需求；跨时区迁移时配置时间按本地时间解释，这是便携工具可接受的语义。

## 与其他模块的协作

`config`（`src/config.rs`）在 `ScanRecord.time`、`QuarantineEntry.quarantined_at`、`last_update_check` 等字段使用 `Timestamp`；`quarantine`（`src/quarantine.rs`）在隔离成功时调用 `Timestamp::now()` 记录时间；`app/core`（`src/app/core/mod.rs`）在扫描结束、更新成功、AI 环境上下文里使用 `Timestamp::now()` 与 `display_relative_to`；`app/core/auto_scan`（`src/app/core/auto_scan.rs`）用 `Timestamp::weekday()` 与小时/分钟判定计划；`ai_audit` 页面（`src/app/pages/ai_audit.rs`）把报告里的 UNIX 秒通过 `Timestamp::from_unix` 转为本地时间展示；`clamav-integration` 的 `VirusDbState`（`src/app/core/virus_db.rs`）保存 `last_update_check`；`scan`（`src/scan/mod.rs`）的历史记录时间也来自这里。反之，`time` 不依赖任何业务模块，只依赖 `serde` 与平台 crate（`windows` / `libc`），处于依赖图底层。

## 在核心业务流程中的角色

在定时扫描流程中，`AutoScanState::scheduled_due` 节流后调用 `Timestamp::now()` 得到本地时间，`is_due` 用 `sched.includes_day(now.weekday())` 判断星期是否命中，再比较当天分钟差是否落在 `GRACE_MINUTES` 内；若星期或分钟换算错误，自动扫描会在错误日子触发或从不触发，因此 `weekday` 的 0=周一口径与 `ScheduleConfig` 的位掩码必须一起改动。在扫描历史流程中，`finish_scan` 用 `Timestamp::now()` 构造 `ScanRecord.time`，History 页用 `display_relative_to(&Timestamp::now())` 生成“今天/日期”展示；在隔离区流程中，隔离记录时间用于设置页展示；在 AI 审计流程中，报告记录 UNIX 秒并在页面上转本地时间，避免直接暴露裸时间戳。

## 性能与注意事项

`Timestamp` 是 Copy 的小值类型，获取时间一次系统调用即可，计算星期/日期只做整数算术，没有锁与堆分配；在 UI 帧里调用 `display_relative_to(&Timestamp::now())` 成本可忽略。需要注意的语义点有三：第一，mock 平台按 UTC 换算仅用于开发预览，不能作为 Windows/macOS 本地时区行为的验证依据；第二，Windows `GetLocalTime` 和 macOS `localtime_r` 都依赖系统时区设置，用户改时区后历史记录中的旧时间不会自动重解释（配置保存的是当时本地年月日时分，不保存时区）；第三，`from_unix` 在 Windows 对超出范围的负值/过大值返回 `None`，调用方应优雅处理而不是 `unwrap`。

测试方面，星期算法、公历往返、相对文案都是纯函数，适合单元测试覆盖边界日期（闰年 2 月 29 日、跨年、周一/周日边界）；自动扫描模块已有日历事实测试来锁住 `weekday` 行为。修改本模块时，建议同时跑 `auto_scan` 的定时判定测试和配置序列化相关测试，确保时间格式与位掩码契约不被破坏。
