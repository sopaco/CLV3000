# 时间与本地化领域（time）

**模块路径**：`src/localtime.rs`
**生成日期**：2026-12-11

---

## 概述

time 是应用里最小的公共件，却决定了很多文案与行为是否正确。它提供一个「本地时区正确」的 `Timestamp`，负责星期换算和「今天 09:12 / 08/08 09:12」这类相对时间文案，并提供「距 1970 多少天」的日期运算，供定时扫描计算下一次/上一次档位。

如果把这件事交给 UTC，会出两个真 bug：中国用户在晚上 9 点设的定时扫描，可能在凌晨 5 点被触发；扫描记录里的时间会比系统时钟差 8 小时，用户会以为「上次扫描」发生在未来或昨天。这不是「预览不好看」的问题，而是功能错误，所以项目没有用「先存 UTC、显示时再转」的常见方案，而是直接在取时间时就调用 `libc::localtime_r`。

它刻意保持极简：不引入 chrono/time 这类完整日期库，只实现项目真正需要的四件事——取本地时间、算星期、算天数、格式化。代价是没有时区数据库、没有跨时区转换、没有秒级精度；收益是依赖面最小，并且行为与系统 `date` 命令完全一致（包括夏令时）。

---

## 核心功能点

1. **本地时间值对象**——`Timestamp`（`src/localtime.rs`）保存 `year/month/day/hour/minute`，不存时区、不存秒。扫描记录、忽略过期、定时计划只需要分钟精度；存秒会增加格式与比较的复杂度，却没有实际用途。

2. **线程安全的 `now()`**——用 `libc::localtime_r`（可重入，写调用方提供的 `tm`），而不是 `localtime`（返回进程内静态缓冲区，多线程会串数据）。扫描线程、代理、UI 线程都会调 `Timestamp::now()`，这个区别是硬性要求。

3. **星期换算**——`weekday()` 返回 0=周一 … 6=周日，内部用 Howard Hinnant 的 `days_from_civil` 把公历日期换算成距 1970-01-01 的天数（1970-01-01 是周四，加 3 再对 7 取模对齐「周一=0」）。这个编号必须与 `ScheduleConfig.days_mask` 的 bit 位置严格一致（bit0=周一），否则定时扫描会在错误的星期触发。

4. **日期加减**——`days_since_epoch()` 与 `from_days()` 让调度可以「往前/往后数天」找档位，而不需要完整的日期库。定时扫描的补扫窗口（最多回溯 7 天）就是靠这两个函数实现的。

5. **粗粒度 UNIX 秒**——`stamp()` 返回分钟精度的 UNIX 秒，用于忽略条目的 30 天过期判定。±30 分钟的误差远小于 TTL，不影响正确性。

6. **相对时间文案**——`display_relative_to(today)` 对当天输出 `Today HH:MM`，否则输出 `MM/DD HH:MM`。它不做「3 天前」这种模糊文案，因为历史记录需要精确时间；模糊表述留给页面按需组合。

---

## 关键组件

这个文件只有一个公开类型和几个自由函数，但每个函数都对应一个明确的使用场景。下表按「谁在用」组织，方便在改时间逻辑时评估影响面。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `Timestamp` | `src/localtime.rs` | 本地时间值对象；实现序列化，直接存进 TOML |
| `Timestamp::now` | `src/localtime.rs` | 取当前本地时间（`localtime_r`，含夏令时） |
| `weekday` | `src/localtime.rs` | 0=周一 … 6=周日，与 `days_mask` 对齐 |
| `stamp` / `days_since_epoch` / `from_days` | `src/localtime.rs` | 分钟精度时间戳、日期加减、从天数构造 |
| `display_relative_to` | `src/localtime.rs` | `Today HH:MM` / `MM/DD HH:MM` 文案 |
| `days_from_civil` / `civil_from_days` | `src/localtime.rs` | 公历 ↔ 天数互转（Hinnant 算法） |

---

## 内部数据流

```mermaid
flowchart TD
    A["libc::time + localtime_r"] --> B["Timestamp::now"]
    B --> C["weekday<br/>days_from_civil"]
    B --> D["stamp / days_since_epoch"]
    C --> E["ScheduleConfig::includes_day"]
    D --> F["自动调度<br/>下一次/补扫档位"]
    B --> G["display_relative_to"]
    G --> H["历史页 / 仪表盘 / 隔离列表"]
    B --> I["config.toml 序列化"]
```

**关键步骤说明**：

1. `now()` 在 `src/localtime.rs` 的 `imp` 模块里：`time(null)` 取当前时间，`localtime_r` 填 `tm`，失败时退化成 1970-01-01（宁可显示明显错误的时间，也不 panic）。
2. `weekday()` 不依赖系统 `tm_wday`，而是用日期算法自己算；这样从配置里读出的历史日期也能正确算星期，不需要先转成 `time_t`。
3. `from_days()` 用于「计划时刻 + N 天」的构造，返回的 `Timestamp` 仍然是本地时间语义；跨夏令时切换时可能出现「这一天少/多一小时」，但定时计划是分钟粒度，实际影响可忽略。
4. 序列化直接用字段名（`year`/`month`/…），TOML 里可读性不错；反序列化没有 `default`，因为时间字段是记录的核心，缺失时应视为损坏而不是猜一个默认值。

---

## 关键接口与扩展点

**需要秒级精度时**不要直接改 `Timestamp` 的字段（会破坏所有历史配置的兼容性），而是新增一个独立类型或额外字段，并在使用处显式选择。当前所有业务（扫描记录、忽略过期、定时计划）都不需要秒。

**需要时区转换**（例如显示「UTC 时间」）应显式引入转换函数，而不是改变 `now()` 的语义。`Timestamp` 的契约是「本地民用时间」，一旦混入 UTC，调用方就很难判断自己拿到的是什么。

**修改 `weekday` 的编号**必须同步检查 `ScheduleConfig::includes_day`、`days_mask` 的 UI 渲染与所有测试。这个编号是跨模块契约，不是内部实现细节。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| config | 被依赖 | `Timestamp`（序列化字段）、`stamp` | 扫描时间、忽略过期、定时计划、上次更新时间 |
| auto_scan | 被依赖 | `weekday`、`days_since_epoch`、`from_days` | 判断计划日、计算补扫窗口 |
| quarantine | 被依赖 | `Timestamp::now` | 隔离记录时间 |
| clamav-integration | 被依赖 | `Timestamp`、`days_old` | 病毒库日期与「几天前更新」文案 |
| app（历史/仪表盘） | 被依赖 | `display_relative_to` | 记录列表的时间展示 |

---

## 跨模块协作场景

**在「定时扫描」中**：代理读取 `ScheduleConfig`，用 `Timestamp::now().weekday()` 判断今天是否在 `days_mask` 里，用 `minute_of_day()` 与当前时刻比较；如果代理在计划时刻没运行（关机/休眠），启动后用 `days_since_epoch` 回溯最多 7 天，找到最近一个错过的档位补扫。这里的时间必须是本地时间，否则「每周一 9 点」对非 UTC 用户就是错的。

**在「历史记录」中**：扫描结束写 `ScanRecord.time = Timestamp::now()`；历史页用 `display_relative_to(&Timestamp::now())` 渲染，当天的显示 `Today 09:12`，更早的显示 `08/08 09:12`。因为时间在写入时就是本地时间，展示时不需要再做时区转换。

**在「忽略过期」中**：`IgnoredEntry.ignored_at` 存本地时间；启动时用 `stamp()` 与当前时间比较，超过 30 天就清理。分钟精度带来的 ±30 分钟误差不会让「30 天」这个阈值失去意义。

**在「病毒库页」中**：库文件的日期字符串（如 `daily.cvd` 的版本日期）由 `clamav_info::days_old` 结合 `Timestamp` 计算「几天前」，让用户判断库是否过期。

---

## 性能考量

`now()` 是一次 `time` + `localtime_r` 系统调用，成本可忽略；它被调用在扫描结束、隔离、配置保存等低频路径上，不在渲染循环里每帧调用。`weekday()`/`stamp()` 是纯整数运算，没有分配。

`display_relative_to` 每次格式化都会分配一个 `String`，但只用于列表里可见的少量记录；没有做缓存，因为记录数量小、格式化成本低。

## 实现亮点

**不用 chrono，是为了「行为与系统一致」。** 引入完整日期库会带来自己的时区数据与更新节奏，可能与系统 `date` 不一致；`localtime_r` 直接复用系统的时区配置，夏令时、历史时区变更都由系统负责。项目需要的只是「现在几点、今天周几、往前数几天」，自己实现反而更小、更可控。

**`localtime_r` 而不是 `localtime`，是多线程应用的底线。** `localtime` 返回进程内静态缓冲区，两个线程同时调用会互相覆盖；这种 bug 往往表现为「时间偶尔差几小时」，极难复现。代码注释里明确写了这个区别，避免后来者「简化」回去。

**星期编号是跨模块契约。** `weekday()` 返回 0=周一，`days_mask` 的 bit0 也是周一；两端都写清楚并靠测试固定，胜过在某一侧做「更符合直觉」的转换。定时功能最怕的就是「周日晚上跑成了周一」。
