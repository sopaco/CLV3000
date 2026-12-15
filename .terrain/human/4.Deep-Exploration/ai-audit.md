# ai-audit 模块深度探索

## 这个模块在做什么

`ai-audit` 模块是 CLV3000 的 **AI 安全审计领域引擎**：它把“这台机器目前有没有入侵迹象”这个问题交给用户自己配置的 OpenAI 兼容大模型，但不是让模型自由执行命令，而是通过一套**只读取证工具**去观察进程、网络连接、持久化项、文件与 ClamAV 复核结果，最后用结构化协议提交风险发现。它像一位**只带记录本、不带工具箱的现场审计员**：可以四处查看、询问、拍照取证，但不能拆机器或改系统；真正的处置必须写进报告，交回用户确认。

从代码边界看，它由两部分组成：独立 workspace crate `crates/clv3000-security-use` 负责模型 Agent、11 个工具、预算/取消、报告类型与安全归约，不依赖 GUI，也不知道桌面窗口的存在；应用侧的 `src/app/core/ai.rs`、`src/app/core/mod.rs` 与 `src/app/pages/ai_audit.rs` 负责读取配置启动后台线程、渲染步骤时间线与 finding 卡片、弹出确认框并根据用户确认调用 `quarantine` / `AppConfig` 执行处置。这种分层保证了 AI 既是可替换的分析引擎，又被严格限制在“建议权”而不是“执行权”。

## 核心机制

**配置与启动边界。** AI 端点由 `AppConfig.ai`（`AiOptions`）配置：`base_url`、`api_key`、`model`、`timeout_minutes`（默认 7，钳制 1–60）。`AiOptions::resolved()` 先 trim 配置字段，空字段回退环境变量 `CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME`，经 `AiEngineConfig::normalized()` 归一化后三项齐全才返回配置。界面层 `AppCore::start_ai_audit` 拒绝三种情况：已有 AI 审计在运行、当前有 ClamAV 扫描在运行（避免审计内单文件扫描与用户扫描互相干扰）、端点未配置（返回引导文案让用户去 Settings → AI 配置）。通过后采集 `AuditEnvironment`（OS/内核/主机名/当前用户、ClamAV 引擎与库版本、上次库更新时间、最近一次扫描摘要、忽略路径列表、隔离原路径列表），以 `AuditOptions { max_tool_calls: 10, timeout_secs: config.ai.timeout_secs(), max_findings: 12, scan_file: Some(clamav_scan_callback()), cancelled }` 启动名为 `clv3000-ai-audit` 的后台线程调用 `clv3000_security_use::run_blocking`。进度和结果通过两个 mpsc 通道回传，GUI 在运行期间每 250ms 请求重绘；用户点击 Cancel 时 `AppCore::cancel_ai_audit` 置位 `Arc<AtomicBool>`，引擎在事件流和工具预算检查点收尾并返回 `Cancelled` 报告。

**引擎运行模型。** `run_blocking(config, environment, options, progress)` 在独立线程里创建一个 2 个 worker 的 tokio runtime（线程名 `clv3000-ai-audit`），先校验 `AiEngineConfig::is_complete()`，再创建 `OpenAICompatible` 客户端（`OpenAICompatibleConfig::new(&api_key, &model).with_base_url(&base_url).with_provider_name("CLV3000 AI")`）。引擎先通过 `spawn_blocking` 采集只读基线快照（`tools::baseline_snapshot`，覆盖进程/网络/持久化/临时目录，有限额，正常几百毫秒），然后构造 `LlmAgentBuilder::new("security_auditor")`：注入 `prompt::system_instruction(environment, max_tool_calls, max_findings, timeout_secs, baseline)` 生成的系统提示、`max_iterations(10)`、`tool_timeout(120s)`，并注册 `tools::build_tools(shared.clone())` 返回的 11 个工具。会话使用 `InMemorySessionService` 与 `session_id = audit-{started_unix}`，通过 `Runner::run_str` 流式消费事件；流式循环里监控取消标志与模型响应错误，收集最终文本与 `report_findings` 的工具调用结果，最后归一化成 `AuditReport`。

**11 个只读取证工具。** 工具在 `crates/clv3000-security-use/src/tools/` 下按域组织（`processes.rs`、`network.rs`、`persist.rs`、`files.rs`、`util.rs` 与 `mod.rs` 注册）：`system_overview` 提供系统与安全面概览；`list_processes` / `inspect_process` 列进程与查看单个进程细节（命令行、父进程、路径等）；`list_network_connections` 查网络连接；`list_persistence` 查自启动/持久化项；`list_recent_files` 查最近文件；`inspect_file` 查文件元信息；`read_text_file` 在大小/路径白名单约束下读取文本片段；`list_special_files` 查特殊文件/路径；`scan_with_clamav` 通过注入的 `ScanFn` 回调调用 CLV3000 自身 `scan::engine::run` 对单文件做 ClamAV 复核（返回 `INFECTED: ...` / `clean: ...` / 错误文本）；`report_findings` 是模型提交结构化发现的唯一出口。前 10 个工具都是只读的，输出经过大小截断与路径/内容白名单约束，避免把大型二进制或敏感文件整份灌进模型上下文。

**预算、软截止与取消。** `AuditShared`（`src/shared.rs`）集中管理共享状态：工具调用计数器（`max_tool_calls` 作为软上限——模型可能并行调用多个工具，超出的调用会收到错误并被要求立即 `report_findings`，不会无限消耗端点）、已收集 finding 数（`max_findings`）、软截止时间（`Instant::now() + timeout_secs * 3 / 4`，留出约 25% 时间让模型收尾并提交报告）、进度回调、`scan_file` 回调与取消标志。`run_blocking` 外层还有 `tokio::time::timeout` 硬超时（`timeout_secs` 在引擎里钳制到 30–1800 秒）。取消的正确区分是一个真实踩过的坑：仅 `break` 流循环会让 `runner.run_str` 分支以 `Ok` 结束从而被误判为 `Completed`，实现中使用 sentinel 错误区分“事件流自然结束”与“用户取消”，保证取消报告状态为 `Cancelled`。

**结构化报告与安全归约。** `types.rs` 定义 `Severity`（Critical/High/Medium/Low/Info，`rank()` 越小越严重，`rubric()` 同时作为给模型的评分口径）、`Category`（Process/Network/Persistence/Config/File/System）、`SuggestedAction`（None/QuarantineFile/DeleteFile/IgnorePath）、`Finding`（`id`、严重度、类别、标题、详情、证据、路径、PID、建议、动作）、`AuditStatus`（Completed/Failed/Cancelled）、`AuditReport`（状态、摘要、findings、模型、工具调用数、耗时、起止 UNIX 秒、错误）、`AuditProgress`（phase/message/tool_calls）和 `AuditStep`（推理/工具/报告步骤，含标签、输入、输出、耗时、状态）。`Finding::ensure_id()` 在模型没给或给空 id 时用 `blake3(category + title + paths)` 前 16 位生成稳定 id；`supports_file_action()` 只对 `Category::File` 且带非空主路径且动作为隔离/删除的 finding 返回 true。引擎在归一化阶段会把模型提出的系统目录删除建议降级为隔离，并提供 `is_protected_from_delete(path)` 给 GUI 做第二道校验（防止手工编辑历史报告绕过）。

**页面状态与处置。** `AiAuditState`（`src/app/core/ai.rs`）维护运行状态、`AuditProgress`、步骤时间线 `Vec<AiStep>`（按 `id` 原位更新 running → done/error，保留用户展开状态，最多保留最近 40 条，开始新审计前清空）、开始时刻、最近报告、选中 finding 下标、待确认 `(index, FindingAction)` 与未配置引导弹窗状态。`FindingAction` 有 `Quarantine` / `Delete` / `Ignore`，各自有面向用户的描述文案；所有动作必须经确认弹窗。`apply_action(index, action, report, config)` 从报告取 finding、取 `primary_path()`、校验 `supports_file_action()`（Ignore 除外）：隔离调用 `quarantine::quarantine_file(path, tag)` 并 `config.add_quarantined`；删除先检查 `is_protected_from_delete`，拒绝系统目录文件与目录，再 `std::fs::remove_file`；忽略调用 `config.add_ignored`；成功后从 `config.last_ai_audit.findings` 移除该 finding 并保存，同时 `AiAuditState::sync_report` 刷新页面。所有错误返回 `Result<String, String>` 交给页面 Toast，不会 panic。

**连接探测。** 设置页的“Test connection”调用 `AppCore::start_ai_probe`，在后台线程里运行 `probe_blocking(config, 45)`（reqwest 直连 HTTPS，显式 `.no_proxy()`，不读系统/环境代理），结果通过通道异步回填到 `SettingsState.ai_probe` / `ai_probe_pending`；AI 设置使用 `ai_draft` 草稿，只有点 Save 才写回配置，避免每帧保存。

## 关键组件

下表列出 ai-audit 模块的源码组件、路径与职责。前半部分是独立 crate 的领域实现，后半部分是 GUI 接线与页面。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `run_blocking` / `probe_blocking` / `AuditOptions` | `crates/clv3000-security-use/src/engine.rs` | 阻塞执行一次审计（建 tokio runtime、构造 OpenAI 兼容客户端、LlmAgent/Runner、超时/取消/归一化）；探测端点可达性 |
| 公开导出与删除保护 | `crates/clv3000-security-use/src/lib.rs` | 导出 `run_blocking`、`probe_blocking`、`AuditOptions`、`ProgressFn`、`ScanFn`、报告类型；提供 `is_protected_from_delete` |
| 数据模型 | `crates/clv3000-security-use/src/types.rs` | `Severity`、`Category`、`SuggestedAction`、`Finding`、`AuditStatus`、`AuditReport`、`AuditProgress`、`AuditStep`、`AuditUpdate`、`AiEngineConfig`、`AuditEnvironment` |
| 共享预算/进度/取消 | `crates/clv3000-security-use/src/shared.rs` | `AuditShared`：工具调用预算、finding 计数、软截止、步骤与进度发射、扫描回调、取消检查 |
| 预设提示词 | `crates/clv3000-security-use/src/prompt.rs` | 构造系统指令与用户提示，注入环境/基线/预算/评分口径 |
| 只读工具集合 | `crates/clv3000-security-use/src/tools/mod.rs` 及 `processes.rs`、`network.rs`、`persist.rs`、`files.rs`、`util.rs` | 注册 11 个工具、基线快照、输出截断/路径白名单与系统删除保护判定 |
| 页面状态与处置 | `src/app/core/ai.rs` | `AiAuditState`、`AiStep`、`FindingAction`、步骤原位更新、报告同步、`apply_action` 处置与 finding 移除 |
| 应用编排 | `src/app/core/mod.rs` | `start_ai_audit`、`cancel_ai_audit`、`start_ai_probe`、`poll_ai`、`ai_environment`、`clamav_scan_callback`、`run_ai_action` |
| AI Audit 页面 | `src/app/pages/ai_audit.rs` | 进度面板、步骤时间线、报告摘要、finding 卡片/详情、确认弹窗、未配置引导、Run/Cancel 交互 |
| 设置页 AI 配置 | `src/app/settings.rs`、`src/app/core/settings_state.rs` | `AiOptions` 草稿编辑、密钥显示切换、Test connection、Save 与配置保存 |
| 配置与报告持久化 | `src/config.rs` | `AiOptions` 解析与环境变量兜底、`AppConfig.last_ai_audit` 序列化落盘 |

## 内部数据流

下面的流程图展示一次 AI 审计从配置解析、后台运行、工具调用到报告展示与用户确认处置的完整数据流。注意“模型只能建议、GUI 才能执行”的边界在图中表现为 `report_findings` 之后还要经过页面确认弹窗与 `apply_action`。

```mermaid
flowchart TD
    A["用户点击 Run audit"] --> B["AppCore::start_ai_audit"]
    B --> C{"运行冲突检查：AI/扫描/端点配置"}
    C -->|"不可运行"| D["返回错误或打开配置引导"]
    C -->|"可运行"| E["采集 AuditEnvironment"]
    E --> F["spawn 后台线程 run_blocking"]
    F --> G["建 tokio runtime 与 OpenAICompatible 客户端"]
    G --> H["baseline_snapshot 只读基线快照"]
    H --> I["LlmAgent + Runner 流式会话"]
    I --> J["模型请求工具调用"]
    J --> K["AuditShared 检查预算/软截止/取消"]
    K --> L["执行只读取证工具（进程/网络/持久化/文件/ClamAV 复核）"]
    L --> M["结构化结果截断后回传模型"]
    M --> J
    I --> N["report_findings 提交 Finding 列表"]
    N --> O["归一化：补 id、限制数量、系统删除降级"]
    O --> P["AuditReport 落盘 last_ai_audit"]
    P --> Q["AiAuditState 报告卡片与步骤时间线"]
    Q --> R["用户查看详情并选择动作"]
    R --> S["确认弹窗"]
    S --> T["apply_action：隔离/删除/忽略"]
    T --> U["从报告移除 finding 并保存配置"]
    J -.-> V["AuditUpdate::Progress / Step 通道"]
    V -.-> Q
```

## 关键接口与扩展点

独立 crate 对外的核心接口只有 `run_blocking` 与 `probe_blocking`，以及报告/配置/进度类型和 `is_protected_from_delete`。新增取证能力时，应在 `tools/` 下实现新工具、在 `tools/mod.rs` 的 `build_tools(shared)` 中注册、调整 `prompt.rs` 的系统提示让模型知道工具用途与边界，并同步更新工具调用预算/输出截断策略；如果工具会产生副作用，原则上不应加入——当前权限模型要求“只读取证”，需要处置的能力应作为 finding 的建议动作回到 GUI 经用户确认。新增 finding 类别或严重度时需要同步更新 `types.rs`、评分口径 `rubric()`、页面筛选项/图标颜色与 `supports_file_action()` 的文件动作限制。

新增报告字段时保持 `#[serde(default)]` 以便旧 `config.toml` 兼容；`AuditProgress.phase` 是字符串约定（如 `preparing`、`thinking`、`tool`、`reporting`、`done`），页面按阶段展示，不应依赖未公开的枚举顺序。调整 `timeout_minutes` 时记住 `AiOptions::timeout_secs()` 限制 1–60 分钟，而引擎层 `run_blocking` 对传入值再做 30–1800 秒钳制，两层保护都保留。`AuditOptions` 的默认 `max_tool_calls` 是 12、默认超时 420 秒，GUI 启动时显式覆盖为 10 次调用与配置超时，修改默认值时注意不要意外放宽 GUI 的实际预算。

## 与其他模块的协作

`ai-audit` 的独立 crate 不依赖 GUI 或主 crate，只依赖 `adk-rust`、tokio、reqwest、futures、serde、serde_json、blake3 等；应用层通过 `clv3000_security_use` 的公开类型接入。它与 `scan` 的协作通过注入的 `ScanFn` 回调实现：`clamav_scan_callback` 在后台线程里调用 `scan::engine::run(PathSource::InMemory(vec![path]))`，收集 `FileScanned` / `Error` 事件返回给工具，从而保证 AI 的单文件复核与手动扫描共享缓存、签名预筛与错误口径。它与 `quarantine`、`config` 的协作集中在 `AppCore::run_ai_action` / `ai::apply_action`：隔离调用同一个 `quarantine_file` 并写 `quarantined` 索引，忽略调用 `add_ignored`，删除先过 `is_protected_from_delete`；报告本身随 `config.toml` 的 `last_ai_audit` 持久化，下次启动由 `AppCore::new` 载入给 `AiAuditState`。它与 `time` 的协作是把报告里的 UNIX 秒转换为本地时间展示；与 `app` 页面/设置的协作是状态渲染、Run/Cancel 按钮、配置草稿与 Test connection。

## 在核心业务流程中的角色

AI 安全审计流程从设置页配置端点或环境变量开始，用户点击 Run 后 `AppCore` 组装环境与选项、后台线程跑 `run_blocking`，页面实时显示 progress 与步骤时间线（推理 + 工具调用，用户可展开查看输入/输出）。审计结束后报告写入 `last_ai_audit` 并持久化，页面按严重度排序展示 finding 卡片，用户点开可看详情、证据与建议；只有文件类且带主路径的隔离/删除建议才显示处置按钮，并且都要确认。处置成功后对应 finding 从配置报告移除，页面立即刷新；取消审计会生成 `Cancelled` 状态报告，不会留下半截扫描或错误状态。设置页的 Test connection 独立验证端点可达与鉴权，帮助用户在真正开始一次可能耗时数分钟的审计前排除配置问题。

## 性能、安全与测试注意事项

性能上，审计在线程中运行，不阻塞 UI；基线与工具采集使用限制与截断，避免读取大文件或产生巨大上下文；预算（工具调用数、最大 finding 数、最大迭代轮数 10、单工具超时 120 秒、软截止与硬超时）共同防止模型失控循环和费用爆炸；进度/步骤通过通道批量排空，页面只保留最近 40 条步骤防止无限增长。安全上，AI 是唯一主动出网能力：只访问用户配置的 `base_url`，请求携带用户 API key 与主机取证数据（进程/网络/持久化/文件元信息/历史摘要），`probe_blocking` 与请求使用 reqwest 直连且 `.no_proxy()`；配置中的 `api_key` 以明文 TOML 保存，文档和关于页提醒用户保护配置目录。模型输出永远不被直接执行：文件动作只限 `Category::File`，删除有系统目录保护且拒绝目录，隔离/删除/忽略必须经 GUI 二次确认；引擎侧还会对系统目录删除建议做降级，形成双重防线。

测试方面，结果模型与 `Finding::ensure_id` / `supports_file_action`、`is_protected_from_delete`、`AuditOptions` 默认值、`AuditShared` 预算/取消/步骤等适合纯函数或本地单测；GUI 的 `AiAuditState` 步骤原位更新、展开状态保留、步骤数量上限、报告同步、确认处置状态机可在 `egui_kittest` 或状态单测中覆盖，但不要在测试里触发真实 AI 网络请求、真实隔离或删除文件。处理 AI 相关 UI 时记得遵循“真实组件驱动、状态变化优先断言、不要伪造布局”的项目测试规范。
