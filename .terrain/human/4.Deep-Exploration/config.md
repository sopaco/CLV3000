# config 模块深度探索

## 这个模块在做什么

`config` 模块是 CLV3000 的**便携记事本**：它把用户偏好、上次扫描摘要、扫描历史、忽略名单、隔离区索引、病毒库更新设置、自动扫描计划，以及 AI 审计的推理端点配置和最近一次审计报告，统一写进一个人类可读的 TOML 文件；下次启动时原样恢复。

它刻意保持简单——没有数据库、没有迁移框架、没有复杂的 ORM。对便携工具而言，“把配置目录拷到另一台机器就能带走状态”本身就是一项产品能力。配置结构中的每个集合/可选字段都使用 `#[serde(default)]`，老版本配置文件缺少新字段时仍能加载；配置文件损坏解析失败时 `load()` 回退到 `AppConfig::default()`，绝不因为记事本坏了就让应用起不来。

## 核心数据模型

**`AppConfig` 是唯一持久化根。** 它包含：`last_quick_scan` 与 `last_full_scan`（Dashboard 用的上次扫描摘要）、`ignored`（忽略条目列表）、`quarantined`（隔离区索引）、`scan_removable_drives`（全盘扫描是否包含可移动盘，默认 `false`，避免扫描时长不可控）、`auto_update_definitions`（是否自动检查病毒库更新，默认 `true`，因为过期病毒库本身就是安全风险）、`last_update_check`（上次检查更新时间）、`auto_scan_on_boot`（开机自动扫描，默认 `false`）、`scheduled_scan`（每周定时计划，默认 `None`）、`auto_scan_after_update`（病毒库更新后自动扫描，默认 `false`）、`scan_history`（扫描历史，最新在前）、`ai`（AI 审计配置）、`last_ai_audit`（最近一次完成的 AI 审计报告）和 `ai_ignored`（AI Audit 独立忽略列表）。

**扫描记录与威胁快照。** `ScanRecord` 记录单次扫描的摘要：`time`（本地 `Timestamp`）、`threats_found`、`scanned_count`、`kind`（`ScanKind`）、`trigger`（`ScanTrigger`）、`elapsed_secs`、`incomplete_count`（因权限/读取错误未扫的真实检测缺口）、`skipped_count`（因大小上限策略性跳过）、`threats`（`ThreatSnapshot` 列表，含路径与病毒名）、`target`（自定义扫描目标）、`unresolved`（自动处置后仍需用户处理的威胁数，`None` 时保守按 `threats_found` 处理）、`cancelled` 与 `auto_handled`。为了防止 `config.toml` 被历史记录撑到几 MB，`scan_history` 按 FIFO 限制最近 `MAX_HISTORY = 100` 条，每条记录最多保留 `MAX_RECORDED_THREATS = 200` 条威胁快照。`format_count` 手写千分位格式化（如 `128450` → `128,450`），方便界面阅读大文件数。

**定时计划。** `ScheduleConfig` 用 `days_mask: u8` 位掩码表示每周生效日（bit0=周一 … bit6=周日），配合 `hour`、`minute` 与 `scan_full`（是否全盘，否则闪电）。`includes_day(weekday)` 与 `is_valid()` 提供纯函数判定；默认值是周一 09:00 闪电扫描，但 `scheduled_scan` 默认为 `None` 表示不启用。位掩码与 `localtime::Timestamp::weekday()` 的 0=周一口径严格对齐。

**忽略与隔离索引。** `IgnoredEntry { path, virus_name }` 以“路径 + 病毒名”二元组为忽略语义，`is_ignored` 精确匹配两者，避免同一文件被不同病毒感染时被错误吞掉；`add_ignored` 去重后保存，`remove_ignored` 删除对应记录后保存。`QuarantineEntry` 保存 `original_path`、`virus_name`、`quarantined_at`、`stored_name`（隔离区实际文件名，不含目录）；`add_quarantined` 追加并保存，`remove_quarantined(stored_name)` 按唯一存储名移除并返回被移除记录，供还原/永久删除调用方拿到原路径。

**AI 配置与报告。** `AiOptions` 包含 `base_url`、`api_key`、`model`、`timeout_minutes`（默认 30，限制 1–60），其 `Debug` 实现把 `api_key` 打码为 `[REDACTED]`。`resolved()` 先对配置字段做 `trim`，空字段回退环境变量 `CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME`，合并后归一化（`AiEngineConfig::normalized()`），三项齐全才返回 `Some`；`has_env_fallback()` 用来判断当前环境是否完整提供了兜底变量。`timeout_secs()` 返回钳制后的秒数。`last_ai_audit` 直接序列化 `clv3000_security_use::AuditReport`，包含状态、摘要、finding 列表、模型名、工具调用次数、耗时、起止时间、错误信息、`tools_used`、`truncated_results`、`trail`、`partial`、`partial_reason` 与 `coverage_gaps`；仅在审计 `Completed` 时覆盖保存，finding 处置成功后 GUI 会从该报告移除对应 finding 并保存。`ai_ignored` 保存 `AiIgnoredEntry { path, title, category }` 列表，供 AI Audit 的 Ignore 动作去重追加，和 ClamAV 的扫描忽略表 `ignored` 分开存放以免影响 `is_ignored`。

**为什么这样保存。** `AppConfig::save()` 在 `app_data_dir()` 确保目录存在后用 `toml::to_string_pretty` 序列化，再 `std::fs::write` 整文件覆盖，并在 Unix 上把 `config.toml` 权限设为 `0600`（保护明文 `api_key`）；写失败静默忽略（配置失败不应阻断扫描/隔离主流程）。它不是数据库事务，也不声称原子替换；可靠性靠“读取失败回退默认值 + 关键修改后立即保存 + 所有字段宽容反序列化”来保证。

## 关键组件

下表列出本模块的组件、路径与职责。虽然模块主体集中在 `src/config.rs`，但路径解析与时间值对象是它直接依赖的边界，一并列出。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `AppConfig` | `src/config.rs` | 所有持久化字段的根结构；`load` / `save`、忽略/隔离/历史增删改 |
| `ScanRecord` / `ThreatSnapshot` | `src/config.rs` | 单次扫描摘要与威胁快照；含 `Default` 与取消/未解决统计字段 |
| `ScheduleConfig` | `src/config.rs` | 每周定时计划位掩码与时刻；`includes_day` / `is_valid` |
| `IgnoredEntry` / `AiIgnoredEntry` / `QuarantineEntry` | `src/config.rs` | 扫描忽略项、AI 审计独立忽略项与隔离索引记录 |
| `AiOptions` | `src/config.rs` | AI 端点配置、环境变量兜底、完整性判断与超时换算 |
| `format_count` | `src/config.rs` | 文件数/数量的千分位格式化 |
| `paths::app_data_dir` / `config_file_path` | `src/paths.rs` | 配置目录与 `config.toml` 路径解析（Windows `%APPDATA%/CLV3000`，macOS Application Support） |
| `Timestamp` | `src/localtime.rs` | 配置中时间字段的本地时间表示与序列化 |

## 内部数据流

下面的数据流图展示配置从磁盘加载到被 UI/后台任务修改、再立即写回磁盘的循环。它像“登记簿每改一笔就合上本子”，不存在单独的后台保存线程或批量提交队列。

```mermaid
flowchart TD
    A["config.toml"] -->|"启动 AppCore::new"| B["AppConfig::load"]
    B -->|"读取成功"| C["toml::from_str（缺失字段用 serde default）"]
    B -->|"读取失败或解析失败"| D["AppConfig::default"]
    C --> E["AppCore 持有 config"]
    D --> E
    E --> F["扫描结束 finish_scan"]
    E --> G["用户忽略/隔离/还原/删除"]
    E --> H["修改设置/定时计划/AI 配置"]
    F --> I["record_scan: 插入历史、截断到 100 条"]
    G --> J["add_ignored / remove_ignored / add_quarantined / remove_quarantined"]
    H --> K["AiOptions::resolved 读取配置或环境变量"]
    I --> L["AppConfig::save"]
    J --> L
    K --> M["审计 Completed 写 last_ai_audit / Ignore 写 ai_ignored / 处置后移除 finding"]
    M --> L
    L --> N["toml::to_string_pretty → fs::write"]
    N --> A
```

## 关键接口与扩展点

`AppConfig::load` 与 `save` 是唯一磁盘边界；其余方法都是内存修改后立即保存。新增配置字段时，标准做法是：给字段加 `#[serde(default)]`（或 `Option`），为需要默认值的布尔/i32 写默认函数，更新 `Default` 实现，并考虑旧版本配置的兼容语义（例如旧历史记录没有 `unresolved` 时用 `threats_found` 兜底）。不要假设新字段一定存在，也不要在反序列化阶段做重校验导致整份配置回退默认值——校验应发生在使用点（如 `ScheduleConfig::is_valid`）。

新增列表型状态时，需要明确容量上限与淘汰策略，避免 `config.toml` 无限增长；扫描历史已经用 `MAX_HISTORY` 与 `MAX_RECORDED_THREATS` 做了示范。涉及敏感数据的字段（如 `ai.api_key`）目前仍是明文 TOML（写入时在 Unix 上设 0600 权限），文档与关于页应提醒用户保护配置目录权限；`AiOptions` 的 `Debug` 已对密钥打码，日志输出也不要直接打印密钥。

## 与其他模块的协作

`config` 被几乎所有模块使用：`app` 在 `AppCore` 中加载并修改配置；`scan` 读取 `scan_removable_drives` 并写扫描结束历史/缓存（缓存文件独立于配置，但同处应用数据目录）；`quarantine` 调用方（扫描页和 AI 处置）把 `QuarantineEntry` 写入配置；`ai-audit` 通过 `AiEngineConfig` 接收解析后的配置，`AuditReport` 通过 `serde` 直接落盘到 `last_ai_audit`；`clamav-integration` 的自动更新/更新后扫描开关与 `last_update_check` 存在这里；`time` 提供 `Timestamp` 序列化与相对展示。`QuarantineEntry` 与隔离目录中的实际文件是一对一关系，但文件删除/移动由 `quarantine` 负责，配置只存索引。

## 在核心业务流程中的角色

在启动流程中，`AppCore::new` 调用 `AppConfig::load`，把 `last_ai_audit` 克隆给 `AiAuditState` 作为上次报告展示；配置解析失败时用默认值继续启动。在扫描收尾时，`finish_scan` 构造 `ScanRecord` 调用 `record_scan` 写历史；如果扫描未取消，还更新 `last_quick_scan` / `last_full_scan`。在威胁处置时，忽略直接调用 `add_ignored`，隔离在文件移动成功后调用 `add_quarantined`，还原/删除成功后调用 `remove_quarantined`。在 AI 审计中，`AiOptions::resolved` 决定是否允许启动审计与使用哪个端点，审计 `Completed` 时由 `AppCore` 写入 `last_ai_audit`（失败/取消保留上一份），Ignore 追加到 `ai_ignored`，隔离/删除成功后从报告 `findings` 中移除并保存。在自动扫描中，`AutoScanState` 与 `start_auto_scan` 读取开关和 `ScheduleConfig` 决定触发，`last_update_check` 用于界面展示与 AI 环境上下文。
