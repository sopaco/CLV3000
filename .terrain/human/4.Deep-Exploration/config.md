# 配置与持久化领域（config）

**模块路径**：`src/config.rs`
**生成日期**：2026-12-11

---

## 概述

config 是应用的「记事本」：用户的偏好、上次扫描摘要、忽略名单、隔离索引、定时计划、实时监控开关、窗口尺寸，全部写进一个人类可读的 TOML 文件，下次启动原样恢复。它刻意保持简单——没有数据库、没有迁移框架、没有后台写线程，所有状态就是一个 `AppConfig` 结构体加一次 `toml::to_string_pretty`。

简单不等于没有难点。CLV3000 有两个进程都会写同一个 `config.toml`：GUI 保存用户设置，代理写扫描历史、隔离记录、更新时间。如果两边各自「读一份旧副本 → 改 → 整文件覆盖」，后写的会把先写的抹掉。这个模块因此做了三件事：用 `flock` 串行化整文件保存；保存前把「代理拥有的字段」替换成磁盘上的最新值；对必须基于最新配置做读-改-写的场景提供 `AppConfig::update`。这些设计不是过度谨慎——扫描刚结束时，GUI 的一次设置保存真的会把刚写入的隔离记录覆盖掉。

它也是「向后兼容」的集中体现。几乎每个新增字段都带 `#[serde(default)]`，老版本 `config.toml` 缺少字段也能加载；`IgnoredEntry::ignored_at` 缺失时按「立即过期」处理，`ScanRecord::unresolved` 缺失时退回 `threats_found`——宁可保守地认为「威胁还没处理」，也不要把旧配置误读成「已经安全」。

---

## 核心功能点

1. **单一配置根**——`AppConfig`（`src/config.rs`）承载全部持久化字段：两次扫描摘要、最近活动、未处理威胁集合、忽略列表、隔离记录、扫描选项、实时监控选项、安装引导状态、窗口偏好。没有第二个配置文件，避免「这个设置到底存哪」的困惑。

2. **宽松反序列化**——集合/可选字段带 `#[serde(default)]`；`AppConfig::load` 在解析失败时退回默认配置，而不是让应用起不来。代价是「配置写坏了会静默丢设置」，所以保存路径用临时文件 + rename，尽量避免写出半截 TOML。

3. **跨进程安全保存**——`save` 先取 `paths::config_lock_path()` 的排他锁，再把磁盘上的代理字段（历史、上次扫描、未处理威胁、隔离记录等）合并进内存副本，最后写带 pid 的临时文件并 rename。`update` 则在锁内「加载磁盘最新 → 闭包修改 → 保存」，供代理写历史/隔离记录使用。

4. **忽略语义与过期**——`is_ignored` / `add_ignored` / `remove_ignored` 以 path + virus 二元组为准；`prune_expired_ignores` 在启动时清掉 30 天前的忽略项，避免「永久放行」绕过后续扫描。

5. **隔离索引**——`QuarantineEntry` 记录原路径、病毒名、隔离时间、存储名；它与隔离目录里的真实文件一一对应，设置页据此渲染列表并支持还原/删除。

6. **历史与上限**——`scan_history` 与 `realtime_history` 各保留最近 100 条（FIFO）；单条扫描记录最多保留 200 条威胁快照（`MAX_RECORDED_THREATS`），避免 `config.toml` 被撑到几 MB。

7. **扫描与实时选项**——`ScanOptions`（处置方式、深度模式、额外根目录、排除路径、是否用 clamd、库档位）与 `RealtimeOptions`（开关、是否授权、监听目录、排除目录）都是独立结构体，默认值在代码里，不在 UI 里。

---

## 关键组件

配置模块的类型数量不少，但可以按「谁写、写什么、什么时候写」分成三组：用户设置（GUI 写）、运行记录（代理写）、派生状态（启动时清理/合并）。下表按这个视角组织。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `AppConfig` | `src/config.rs` | 配置根；加载、保存、合并、`update` |
| `ScanRecord` / `ThreatSnapshot` | `src/config.rs` | 一次扫描的摘要与威胁快照；`unresolved_count` 兼容旧记录 |
| `RealtimeDetection` | `src/config.rs` | 实时监控的单次检出记录 |
| `ScheduleConfig` | `src/config.rs` | 周内天位掩码 + 时刻 + 是否扫全盘 + 每天模式 |
| `IgnoredEntry` | `src/config.rs` | path + virus + 忽略时间；30 天过期 |
| `QuarantineEntry` | `src/config.rs` | 隔离索引行，指向 `quarantine_dir()` 中的真实文件 |
| `ScanOptions` | `src/config.rs` | 处置方式、深度模式、额外/排除路径、clamd 开关、库档位 |
| `RealtimeOptions` | `src/config.rs` | 实时监控开关、授权状态、监听/排除目录 |
| `WindowOptions` / `SetupOptions` | `src/config.rs` | 窗口尺寸/最大化；安装引导的「已忽略」状态 |

---

## 内部数据流

```mermaid
flowchart TD
    A["config.toml"] --> B["AppConfig::load<br/>toml::from_str"]
    B --> C["AppCore / Agent"]
    C --> D["用户操作 / 扫描结束"]
    D --> E{"写哪类数据?"}
    E -->|"GUI 设置"| F["AppConfig::save<br/>flock + 合并磁盘代理字段"]
    E -->|"代理记录"| G["AppConfig::update<br/>锁内读-改-写"]
    F --> H["临时文件 + rename"]
    G --> H
    H --> A
    B --> I["prune_expired_ignores<br/>30 天清理"]
    I --> C
```

**关键步骤说明**：

1. `load` 在 `src/config.rs`：解析失败即返回 `Default::default()`，保证「配置坏了也能打开应用」；代价是用户设置丢失，所以写入侧必须尽量避免半截文件。
2. `save` 的合并逻辑是双进程架构的关键：扫描历史、实时历史、上次扫描、未处理威胁、定时扫描时间、更新时间、隔离记录都以磁盘为准，GUI 只覆盖自己拥有的设置字段。
3. `update` 在同一把 `flock` 内完成「读磁盘最新 → 修改 → 写回」，代理写历史/隔离记录时用它，避免「拿启动时旧副本覆盖」。
4. 临时文件名带 pid，GUI 与代理各自的 tmp 不会互相覆盖；`rename` 是原子替换，读到半截 TOML 的概率被降到最低。

---

## 关键接口与扩展点

**新增配置字段**：加到 `AppConfig` 或对应子结构体，带 `#[serde(default)]` 或实现 `Default`；如果是 GUI 与代理都可能写的字段，要明确「谁拥有它」，并在 `save` 的合并列表里决定以磁盘还是内存为准。不要新增第二个配置文件——跨进程合并会变成两倍工作量。

**新增历史类型**：参考 `RealtimeDetection` 的做法，定义独立结构体 + 上限常量 + `record_*` 方法，并在 `save` 的磁盘优先列表里登记。历史是「追加型」数据，永远以磁盘为准，GUI 不应覆盖。

**迁移旧配置**：优先用 `serde` 默认值做「缺字段兼容」，而不是写版本号迁移框架。确实需要改变语义时（例如 `unresolved` 缺失时保守视为未处理），在读取处做显式兼容，并在注释里写清「为什么保守」。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| paths | 依赖 | `config_file_path`、`config_lock_path`、`app_data_dir` | 配置位置与跨进程锁 |
| time | 依赖 | `Timestamp`、`weekday` | 扫描时间、忽略过期、定时计划匹配 |
| app | 被依赖 | `AppConfig`、`ScanOptions`、`RealtimeOptions` | 设置页读写、扫描参数来源 |
| agent | 被依赖 | `AppConfig::update`、`record_realtime_detection` | 写历史、隔离记录、更新时间；推送 `ConfigChanged` |
| quarantine | 被依赖 | `QuarantineEntry`、`add_quarantined` | 隔离记录持久化 |
| scan | 间接依赖 | `ScanKind`、`ScanTrigger` | 历史记录里的类型与触发来源 |

---

## 跨模块协作场景

**在「扫描结束」中**：代理在锁内 `update`：追加 `ScanRecord`、更新 `last_quick_scan`/`last_full_scan`/`last_activity`、重算 `unresolved_threats`，然后推送 `ConfigChanged`。GUI 收到后重新加载配置，确保首页的「At Risk」与历史页立刻反映最新结果——而不是等下一次重启。

**在「用户改设置」中**：GUI 修改内存里的 `AppConfig` 并调用 `save`；`save` 会把代理拥有的字段替换成磁盘最新值。这样即使用户在扫描刚结束时点了「关闭自启动」，也不会把这次扫描的历史记录一起抹掉。

**在「定时扫描」中**：代理读取 `ScheduleConfig` 判断是否到点，成功后写 `last_scheduled_scan`；GUI 只展示计划与上次执行时间。计划的有效性（至少选一天、时刻合法）由 `ScheduleConfig::is_valid` 判断，UI 与调度共用同一份规则。

**在「忽略威胁」中**：界面调用 `add_ignored` 写 path + virus + 当前时间；下次扫描的 `is_ignored` 直接跳过同一组合。30 天后 `prune_expired_ignores` 清理，避免用户一次误点变成永久放行。

---

## 性能考量

配置是低频写入：扫描结束、用户改设置、隔离/还原时各写一次。每次都是整文件重写（几十 KB 到几 MB），没有增量写；这在桌面应用里完全可以接受，也避免了「增量更新把 TOML 写坏」的风险。

读取侧的开销主要在启动时：解析 TOML + 清理过期忽略项。历史最多 100 条、每条最多 200 个威胁快照，内存占用可控。保存时先克隆一份配置再合并，短期内存翻倍，但配置规模小，不值得为省这点内存引入更复杂的写时复制。

## 实现亮点

**「以磁盘为准」的字段清单，是双进程架构的必需品。** 单进程应用里，`save` 直接写内存状态就行；双进程里，GUI 内存里的历史永远是旧的。`save` 显式列出代理拥有的字段并用磁盘值覆盖，等于把「谁是权威」写进了代码，而不是靠开发者记住。

**保守的旧数据解释。** 老 `ScanRecord` 没有 `unresolved` 字段，如果按 0 处理，旧记录会被读成「威胁都处理完了」，首页会错误地显示安全。`unresolved_count` 在缺失时退回 `threats_found`，宁可多报「有风险」，也不要把未知当成安全。

**`flock` 而不是 pid 文件锁。** `flock` 在进程退出时自动释放，不会留下「上次崩溃留下的锁文件」；它也不需要判断「持锁进程是不是还活着」。对于「两个进程偶尔同时写一个文件」这种场景，这是最省心的选择。
