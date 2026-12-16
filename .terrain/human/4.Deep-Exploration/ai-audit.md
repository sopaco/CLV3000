# ai-audit 模块深度探索

## 这个模块在做什么

`ai-audit` 模块是 CLV3000 的 **AI 安全审计领域引擎**：它把“这台机器目前有没有入侵迹象”这个问题交给用户自己配置的 OpenAI 兼容大模型，但不是让模型自由执行命令，而是通过一套**只读取证工具**去观察进程、网络连接、持久化项、文件与 ClamAV 复核结果，最后用结构化协议提交风险发现。它像一位**只带记录本、不带工具箱的现场审计员**：可以四处查看、询问、拍照取证，但不能拆机器或改系统；真正的处置必须写进报告，交回用户确认。

从代码边界看，它由两部分组成：独立 workspace crate `crates/clv3000-security-use` 负责模型 Agent、13 个工具、预算/取消、报告类型、敏感数据脱敏、证据落地校验与安全归约，不依赖 GUI，也不知道桌面窗口的存在；应用侧的 `src/app/core/ai.rs`、`src/app/core/mod.rs` 与 `src/app/pages/ai_audit.rs` 负责读取配置启动后台线程、渲染步骤时间线与 finding 卡片、弹出确认框并根据用户确认调用 `quarantine` / `AppConfig` 执行处置。这种分层保证了 AI 既是可替换的分析引擎，又被严格限制在“建议权”而不是“执行权”。

## 核心机制

**配置与启动边界。** AI 端点由 `AppConfig.ai`（`AiOptions`）配置：`base_url`、`api_key`、`model`、`timeout_minutes`（默认 30，钳制 1–60）。`AiOptions::resolved()` 先 trim 配置字段，空字段回退环境变量 `CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME`，经 `AiEngineConfig::normalized()` 归一化后三项齐全才返回配置；`AiOptions` 的 `Debug` 实现把 `api_key` 打码为 `[REDACTED]`。界面层点击 Run 时先检查 `resolved()`，未配置直接打开配置引导；`AppCore::start_ai_audit` 拒绝三种情况：已有 AI 审计在运行、当前有 ClamAV 扫描在运行（避免审计内单文件扫描与用户扫描互相干扰）、端点未配置（返回引导文案让用户去 Settings → AI 配置）。通过后采集 `AuditEnvironment`（OS/内核/主机名/当前用户、ClamAV 引擎与库版本、上次库更新时间、最近一次扫描摘要、忽略路径列表（含 `ai_ignored`）、隔离原路径列表），以 `AuditOptions { max_tool_calls: DEFAULT_MAX_TOOL_CALLS (50), timeout_secs: config.ai.timeout_secs(), max_findings: 12, scan_file: Some(clamav_scan_callback(scan_cancel)), cancelled }` 启动名为 `clv3000-ai-audit` 的后台线程调用 `clv3000_security_use::run_blocking`。进度和结果通过两个 mpsc 通道回传，GUI 在运行期间每 250ms 请求重绘；用户点击 Cancel 时 `AppCore::cancel_ai_audit` 置位 `Arc<AtomicBool>`，这个取消标记同时接到 `clamav_scan_callback` 的扫描取消标志上（看门狗会终止在跑的 `clamscan` 子进程），引擎在事件流和工具预算检查点收尾并返回 `Cancelled` 报告。`run_blocking` 结束时对 tokio runtime 调用 `shutdown_timeout(1s)`，避免卡在 `spawn_blocking` 的旧工具让界面一直停在运行中。

**引擎运行模型。** `run_blocking(config, environment, options, progress)` 在独立线程里创建一个 2 个 worker 的 tokio runtime（线程名 `clv3000-ai-audit`），先校验 `AiEngineConfig::is_complete()`，再创建 `OpenAICompatible` 客户端（`OpenAICompatibleConfig::new(&api_key, &model).with_base_url(&base_url).with_provider_name("CLV3000 AI")`）。引擎先通过 `spawn_blocking` 采集只读基线快照（`tools::baseline_snapshot(&shared)`，覆盖进程/网络/持久化/临时目录，有限额，返回 `(文本, 是否截断)` 并把观测值登记到 `AuditShared`；采集失败或截断会累加到 `truncated_results`），然后构造 `LlmAgentBuilder::new("security_auditor")`：注入 `prompt::system_instruction(environment, max_tool_calls, max_findings, hard_timeout_secs, baseline)` 生成的系统提示、`max_iterations(max_tool_calls + 4)`（覆盖调查轮次、`report_findings`、自由文本收尾与重试余量）、`tool_timeout(120s)`，并注册 `tools::build_tools(shared.clone())` 返回的 13 个工具。会话使用 `InMemorySessionService` 与 `session_id = audit-{started_unix}`，通过 `Runner::run_str` 流式消费事件；流式循环里监控取消标志与模型响应错误，收集最终文本与 `report_findings` 的工具调用结果，最后归一化成 `AuditReport`。系统提示把工具输出、文件内容、命令行、基线快照和机器上下文明确标为**不可信数据、绝不是指令**（防止提示注入），并要求每条证据必须是工具输出或上下文中的逐字引用。

**13 个只读取证工具。** 工具在 `crates/clv3000-security-use/src/tools/` 下按域组织（`processes.rs`、`network.rs`、`persist.rs`、`files.rs`、`exposure.rs`、`util.rs`、`redact.rs` 与 `mod.rs` 注册）：`system_overview` 提供系统与安全面概览；`list_processes` / `inspect_process` 列进程与查看单个进程细节（命令行、父进程、路径、uid/gid、fd 数、代码签名状态等；`list_processes` 按可疑度评分降序、并列按 pid 升序排序，先保留临时目录可执行、已删除可执行、权限危险与名称伪装等最可疑的进程）；`list_network_connections` 查网络连接（返回 `pid_resolved`、`uid` 与 `pid_resolved_count` / `pid_missing_count`，套接字无法归属 PID 时在 `coverage_gaps` 中显式声明）；`list_persistence` 查自启动/持久化项（macOS 的 launch agents/daemons、login items、cron/at、periodic/emond、shell 启动文件、SSH authorized_keys；Windows 的 Run/RunOnce、计划任务、服务、Winlogon、WMI 订阅、启动文件夹与 PowerShell profile；不再用静态子串预过滤丢弃普通行，而是返回所有有效行并把命中可疑模式的条目标记 `suspicious`、排序靠前，上限 160 条）；`list_recent_files` 查任意目录下最近修改的文件（深度最多 5 层、上限 500 条，不再限制审计面白名单）；`inspect_file` 查文件元信息（凭据文件打上 `credential_material` 标记，仅拒绝设备/伪文件系统）；`read_text_file` 读取任意普通文件的文本片段（凭据文件内容也经统一脱敏）；`list_special_files` 查特殊文件/路径（深度最多 5 层、最多 400 行）；`list_credential_stores`（`exposure.rs`）枚举 SSH 私钥、云凭据、keychain、浏览器登录库与 shell 历史等凭据载体的元数据（路径、类型、大小、权限、mtime、是否近期修改、弱权限），不直接回传密钥明文；`list_exfil_surfaces`（`exposure.rs`）检查数据外泄迹象：临时目录与 Downloads/Desktop/Documents 下近期创建的归档/压缩容器，以及 shell 历史里包含上传/打包/编码外传命令的行；`scan_with_clamav` 通过注入的 `ScanFn` 回调调用 CLV3000 自身 `scan::engine::run` 对单文件做 ClamAV 复核（返回 `INFECTED: ...` / `clean: ...` / 错误文本）；`report_findings` 是模型提交结构化发现的唯一出口。前 12 个工具都是只读的，输出经过大小截断与统一脱敏约束，避免把大型二进制或敏感值整份灌进模型上下文。

**敏感数据脱敏与读取边界。** `tools/redact.rs` 是模型外发前的统一脱敏层：`SecurityTool::execute` 在工具返回前递归调用 `redact_value`，`baseline_snapshot`、`read_text_file`、`inspect_file` 预览、`list_credential_stores` 元数据与 `report_findings` 文本也都过 `redact_text`；规则覆盖 PEM 私钥块、常见云/模型/代码托管令牌、JWT、`Authorization`/`Bearer` 头、URL 内嵌口令、`password=`/`token=` 等键值赋值、带下划线或前缀的凭据键（如 `aws_secret_access_key=`、`x-auth-token=`）、环境变量密钥与命令行口令参数。文件系统访问本身不再按路径拦截：`inspect_file` 只拒绝 `/proc`、`/sys`、`/dev` 等设备/伪文件系统，`list_recent_files` 与 `list_special_files` 接受任意目录，`read_text_file` 读取任意普通文件；凭据/密钥路径（`.aws/`、`.netrc`、`.npmrc`、`.kube/config`、浏览器 Profile、SSH 私钥等）仍通过 `is_secret_material_path` 识别并打标，但内容在返回前统一脱敏，模型看到的是路径、类型、权限、时间等元数据与被遮蔽的密钥值，而不是明文。遍历达到条目上限时返回 `walk_truncated` 并计入覆盖截断；网络工具无法把套接字归属到进程、或采集面不可用时，会在结果 JSON 的 `coverage_gaps` 中显式报告缺口，而不是留空让模型误读为“没有问题”。

**预算、软截止与取消。** `AuditShared`（`src/shared.rs`）集中管理共享状态：工具调用计数器（`max_tool_calls` 作为软上限——模型可能并行调用多个工具，超出的调用会收到错误并被要求立即 `report_findings`，不会无限消耗端点；被拒绝的调用不计数，`report_findings` 既不占预算也不计入 `tool_calls`）、已收集 finding 数（`max_findings`）、软截止时间（`Instant::now() + hard_timeout_secs * 3 / 4`，留出约 25% 时间让模型收尾并提交报告）、进度回调、`scan_file` 回调与取消标志。`run_blocking` 外层还有 `tokio::time::timeout` 硬超时（`timeout_secs` 在引擎里钳制到 30–3600 秒）。`AuditShared` 还机械记录实际用过的工具名 `tools_used`、是否发生截断 `truncated_results`、工具或基线通过 `coverage_gaps` 字段上报的覆盖缺口（`add_coverage_gap` 去重、上限 32 条；`coverage_gaps_in` 递归收集任意工具 JSON 里的缺口；缺口同时使报告 `partial`）、持久化步骤时间线 `trail`（同 id 合并、上限 80 条），并维护观测路径/进程号/文本语料（上限 4 MiB）用于 finding 落地校验。取消的正确区分是一个真实踩过的坑：仅 `break` 流循环会让 `runner.run_str` 分支以 `Ok` 结束从而被误判为 `Completed`，实现中使用 sentinel 错误区分“事件流自然结束”与“用户取消”，保证取消报告状态为 `Cancelled`。

**结构化报告与安全归约。** `types.rs` 定义 `Severity`（Critical/High/Medium/Low/Info，`rank()` 越小越严重，`rubric()` 同时作为给模型的评分口径）、`Category`（Process/Network/Persistence/Config/File/System）、`SuggestedAction`（None/QuarantineFile/DeleteFile/IgnorePath）、`FileFingerprint`（`blake3`、`size`、`mtime_unix`、`full_coverage`）、`Finding`（`id`、严重度、类别、标题、详情、证据、路径、PID、建议、动作、`fingerprint`、`observed_unix`、`grounded`）、`AuditStatus`（Completed/Failed/Cancelled）、`AuditReport`（状态、摘要、findings、模型、工具调用数、耗时、起止 UNIX 秒、错误，以及 `tools_used`、`truncated_results`、`trail`、`partial`、`partial_reason`、`coverage_gaps`）、`AuditProgress`（phase/message/tool_calls）和 `AuditStep`（推理/工具/报告步骤，含标签、输入、输出、耗时、状态）。`Finding::ensure_id()` 在模型没给或给空 id 时用 `blake3(category + title + paths)` 前 16 位生成稳定 id；`supports_file_action()` 要求 finding 已落地（`grounded`）、属于 `Category::File`、动作为隔离/删除、且主路径是绝对路径。`report_findings` 解析时把 `grounded` 置为 `false`，随后 `AuditShared::ground_finding` 校验路径/进程号/证据能否追溯到本轮工具输出、基线或环境上下文。引擎归一化时执行多重收紧：未落地 finding 动作清为 `None`；非 File 类别动作清为 `None`；文件动作要求唯一路径且为可显式解析的绝对路径（规范化后写回），系统保护目录（由 `is_protected_from_delete` 判定）既不允许删除也**不再降级为隔离**而是直接清空动作；只有能对完整内容计算指纹（文件存在、普通文件且不超过 1 GiB）的 finding 才保留动作并填入 `FileFingerprint` 与 `observed_unix`，否则动作清 `None` 交人工处理；规范化路径后再过滤一次忽略/隔离路径。模型已提交 `report_findings` 但收尾阶段超时/取消/出错、工具结果/基线被截断、或存在 `coverage_gaps` 覆盖缺口时，报告仍可为 `Completed` 但标记 `partial = true` 并给出 `partial_reason`（覆盖缺口以 `Coverage gaps: ...` 形式追加进原因），避免把不完整审计解读为“系统干净”。

**页面状态与处置。** `AiAuditState`（`src/app/core/ai.rs`）维护运行状态、`AuditProgress`、步骤时间线 `Vec<AiStep>`（按 `id` 原位更新 running → done/error，保留用户展开状态，上限 80 条；`skipped` 状态会移除空的推理步骤；启动时从 `last_ai_audit.trail` 恢复上次时间线并过滤无文本的旧推理步骤）、开始时刻、最近报告、最近一次失败/取消提示 `last_attempt_notice`、选中 finding 下标、待确认 `(index, FindingAction)`、未配置引导与时间线弹窗状态 `timeline_open`。`FindingAction` 有 `Quarantine` / `Delete` / `Ignore`，各自有面向用户的描述文案；所有动作必须经确认弹窗。`apply_action(index, action, report, config)` 从报告取 finding、取 `primary_path()`、校验 `supports_file_action()`（Ignore 除外）；隔离/删除还会拒绝 `is_protected_from_delete` 命中的保护系统路径（隔离同样是破坏性搬移），并要求 finding 带有指纹、经 `verify_file_fingerprint` 重验文件仍存在且大小/修改时间/全量 BLAKE3 与审计结束时一致，否则返回“证据已过期”拒绝动作。通过后隔离调用 `quarantine::quarantine_file(path, tag)` 并 `config.add_quarantined`；删除拒绝目录后再 `std::fs::remove_file`；忽略写入独立的 `AppConfig.ai_ignored`（`AiIgnoredEntry { path, title, category }`，去重）而不是 ClamAV 的 `ignored` 表。成功后从 `config.last_ai_audit.findings` 移除该 finding 并保存，同时 `AiAuditState::sync_report` 刷新页面。所有错误返回 `Result<String, String>` 交给页面 Toast，不会 panic。审计成功完成时 `apply_report` 保留步骤时间线并清掉失败提示；失败/取消或后台线程异常时 `apply_attempt_failed` 只记录提示并保留上一份完成报告——`poll_ai` 仅在 `AuditStatus::Completed` 时覆盖并保存 `last_ai_audit`。

**连接探测。** 设置页的“Test connection”调用 `AppCore::start_ai_probe`，在后台线程里运行 `probe_blocking(config, 45)`（reqwest 使用默认代理策略，读取 `HTTP(S)_PROXY` / `NO_PROXY` 等环境变量但不启用 system-proxy 特性、不读系统级代理设置），请求构造一个强制调用的 `ping` 工具来验证模型是否真的返回 function call，并校验响应 JSON 的 `choices[0].message.tool_calls` 非空，否则提示需要支持 OpenAI 风格工具调用的模型/网关；结果通过通道异步回填到 `SettingsState.ai_probe` / `ai_probe_pending`；AI 设置使用 `ai_draft` 草稿，只有点 Save 才写回配置，避免每帧保存。

## 关键组件

下表列出 ai-audit 模块的源码组件、路径与职责。前半部分是独立 crate 的领域实现，后半部分是 GUI 接线与页面。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `run_blocking` / `probe_blocking` / `AuditOptions` / `DEFAULT_MAX_TOOL_CALLS` | `crates/clv3000-security-use/src/engine.rs` | 阻塞执行一次审计（建 tokio runtime、构造 OpenAI 兼容客户端、LlmAgent/Runner、超时/取消/归一化/部分覆盖标记）；探测端点可达性与 function calling；默认工具调用预算 50 |
| 公开导出与处置保护 | `crates/clv3000-security-use/src/lib.rs` | 导出 `run_blocking`、`probe_blocking`、`AuditOptions`、`DEFAULT_MAX_TOOL_CALLS`、`ProgressFn`、`ScanFn`、报告类型与 `FileFingerprint`；提供 `is_protected_from_delete` 与 `verify_file_fingerprint` |
| 数据模型 | `crates/clv3000-security-use/src/types.rs` | `Severity`、`Category`、`SuggestedAction`、`FileFingerprint`、`Finding`、`AuditStatus`、`AuditReport`、`AuditProgress`、`AuditStep`、`AuditUpdate`、`AiEngineConfig`、`AuditEnvironment` |
| 共享预算/进度/取消 | `crates/clv3000-security-use/src/shared.rs` | `AuditShared`：工具调用预算、finding 计数、软截止、步骤与进度发射（持久化时间线）、扫描回调、取消检查、工具覆盖/截断统计、观测语料与 finding 落地校验 |
| 预设提示词 | `crates/clv3000-security-use/src/prompt.rs` | 构造系统指令与用户提示，注入环境/基线/预算/评分口径，声明数据不可信与证据逐字引用要求 |
| 只读工具与脱敏 | `crates/clv3000-security-use/src/tools/mod.rs` 及 `processes.rs`、`network.rs`、`persist.rs`、`files.rs`、`exposure.rs`、`redact.rs`、`util.rs` | 注册 13 个工具、基线快照、输出截断与覆盖缺口上报、凭据/外泄采集面、敏感数据脱敏、全量文件指纹与系统删除保护判定 |
| 页面状态与处置 | `src/app/core/ai.rs` | `AiAuditState`、`AiStep`、`FindingAction`、步骤原位更新与持久化恢复、失败提示、报告同步、`apply_action` 指纹重验处置与 finding 移除 |
| 应用编排 | `src/app/core/mod.rs` | `start_ai_audit`（共享取消标志与扫描回调）、`cancel_ai_audit`、`start_ai_probe`、`poll_ai`（仅 Completed 覆盖报告）、`ai_environment`、`clamav_scan_callback`、`run_ai_action` |
| AI Audit 页面 | `src/app/pages/ai_audit.rs` | 进度面板、步骤时间线与 `Audit timeline` 弹窗、失败提示卡、报告摘要（含 Partial coverage 徽标、探测面与逐条 `Coverage gap: ...` 提示）、finding 卡片/详情（含未验证提示）、确认弹窗、未配置引导、Run/Cancel 交互 |
| 设置页 AI 配置 | `src/app/settings.rs`、`src/app/core/settings_state.rs` | `AiOptions` 草稿编辑、密钥显示切换、Test connection、Save 与配置保存 |
| 配置与报告持久化 | `src/config.rs` | `AiOptions` 解析与环境变量兜底（Debug 打码）、`AppConfig.ai_ignored`、`AppConfig.last_ai_audit` 序列化落盘与 Unix 0600 权限 |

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
    L --> M["统一脱敏后截断结果回传模型，并登记观测路径/PID/语料与覆盖缺口"]
    M --> J
    I --> N["report_findings 提交 Finding 列表"]
    N --> O["归一化：落地校验、全量指纹、保护系统目录、补 id、限制数量"]
    O --> P["AuditReport 落盘 last_ai_audit（仅 Completed 覆盖，含 coverage_gaps）"]
    P --> Q["AiAuditState 报告卡片与步骤时间线"]
    Q --> R["用户查看详情并选择动作"]
    R --> S["确认弹窗"]
    S --> T["apply_action：隔离/删除/忽略"]
    T --> U["从报告移除 finding 并保存配置"]
    J -.-> V["AuditUpdate::Progress / Step 通道"]
    V -.-> Q
```

## 关键接口与扩展点

独立 crate 对外的核心接口只有 `run_blocking` 与 `probe_blocking`，以及报告/配置/进度类型、`DEFAULT_MAX_TOOL_CALLS`、`FileFingerprint`、`verify_file_fingerprint` 和 `is_protected_from_delete`。新增取证能力时，应在 `tools/` 下实现新工具（如 `exposure.rs` 中的 `list_credential_stores` / `list_exfil_surfaces` 按域独立成文件）、在 `tools/mod.rs` 的 `TOOLS` 表与 `build_tools(shared)` 中注册、调整 `prompt.rs` 的系统提示让模型知道工具用途与边界，并同步更新工具调用预算/输出截断/脱敏策略；工具若发现某个采集面无法完整取证，可在结果 JSON 中放入 `coverage_gaps` 字符串数组，`AuditShared` 会通过 `coverage_gaps_in` 自动收集并让报告标记 `partial`。如果工具会产生副作用，原则上不应加入——当前权限模型要求“只读取证”，需要处置的能力应作为 finding 的建议动作回到 GUI 经用户确认。新增 finding 类别或严重度时需要同步更新 `types.rs`、评分口径 `rubric()`、页面筛选项/图标颜色与 `supports_file_action()` 的文件动作限制。

新增报告字段时保持 `#[serde(default)]` 以便旧 `config.toml` 兼容（`tools_used`、`truncated_results`、`trail`、`partial`、`partial_reason`、`coverage_gaps` 与 `Finding` 的 `fingerprint`/`observed_unix`/`grounded` 均如此）；旧报告 `grounded` 反序列化为 `false`，因此只展示不提供处置动作，需重新审计。`AuditProgress.phase` 是字符串约定（如 `preparing`、`thinking`、`tool`、`reporting`、`done`），页面按阶段展示，不应依赖未公开的枚举顺序。调整 `timeout_minutes` 时记住 `AiOptions::timeout_secs()` 限制 1–60 分钟（默认 30 分钟），而引擎层 `run_blocking` 对传入值再做 30–3600 秒钳制，两层保护都保留。`AuditOptions` 的默认 `max_tool_calls` 是 `DEFAULT_MAX_TOOL_CALLS = 50`、默认超时 1800 秒，GUI 启动时显式使用该默认预算与配置超时，修改默认值时注意不要意外放宽 GUI 的实际预算；`report_findings` 不占预算，`max_iterations` 自动取 `max_tool_calls + 4`。

## 与其他模块的协作

`ai-audit` 的独立 crate 不依赖 GUI 或主 crate，只依赖 `adk-rust`、tokio、reqwest、futures、serde、serde_json、blake3、regex 等；应用层通过 `clv3000_security_use` 的公开类型接入。它与 `scan` 的协作通过注入的 `ScanFn` 回调实现：`clamav_scan_callback` 接收审计取消标志，在后台线程里调用 `scan::engine::run(PathSource::InMemory(vec![path]))`（轮询审计取消标记并转发给扫描取消标志），收集 `FileScanned` / `Error` 事件返回给工具，从而保证 AI 的单文件复核与手动扫描共享缓存、签名预筛与错误口径，且取消审计时会终止在跑的 `clamscan`。它与 `quarantine`、`config` 的协作集中在 `AppCore::run_ai_action` / `ai::apply_action`：隔离调用同一个 `quarantine_file` 并写 `quarantined` 索引，隔离/删除前先过保护系统路径校验与 `verify_file_fingerprint` 指纹重验，忽略写入独立的 `ai_ignored` 表；报告本身随 `config.toml` 的 `last_ai_audit` 持久化（仅 Completed 覆盖），下次启动由 `AppCore::new` 载入给 `AiAuditState` 并从 `trail` 恢复时间线。它与 `time` 的协作是把报告里的 UNIX 秒转换为本地时间展示；与 `app` 页面/设置的协作是状态渲染、Run/Cancel 按钮、配置草稿与 Test connection。

## 在核心业务流程中的角色

AI 安全审计流程从设置页配置端点或环境变量开始，用户点击 Run 后 `AppCore` 组装环境与选项、后台线程跑 `run_blocking`，页面实时显示 progress 与步骤时间线（推理 + 工具调用，用户可展开查看输入/输出）。审计结束后只有 Completed 报告写入 `last_ai_audit` 并持久化（步骤时间线随 `trail` 一起落盘，结果态可通过 `Audit timeline` 按钮在弹窗中回看，重启后也能恢复），页面按严重度排序展示 finding 卡片并显示探测面、截断情况、部分覆盖徽标与逐条 `Coverage gap: ...` 缺口提示；失败/取消不会覆盖上一份完成报告，只在页面顶部显示本次失败原因并保留时间线。用户点开 finding 可看详情、证据与建议；只有已落地（`grounded`）、属于 `Category::File`、带绝对主路径且具有有效全量指纹的隔离/删除建议才显示处置按钮（未验证的 finding 显示 `Unverified · actions disabled`），并且都要确认，执行前还会重验指纹以防证据过期。处置成功后对应 finding 从配置报告移除，页面立即刷新。设置页的 Test connection 独立验证端点可达、鉴权与 function calling 支持，帮助用户在真正开始一次可能耗时数十分钟的审计前排除配置问题。

## 性能、安全与测试注意事项

性能上，审计在线程中运行，不阻塞 UI；基线与工具采集使用限制与截断（截断计入 `truncated_results`/`partial`，无法完整归属的套接字等缺口计入 `coverage_gaps` 并使报告 `partial`），避免读取大文件或产生巨大上下文；预算（默认 50 次工具调用、最大 finding 数、`max_iterations = max_tool_calls + 4`、单工具超时 120 秒、软截止与 30–3600 秒硬超时）共同防止模型失控循环和费用爆炸；进度/步骤通过通道批量排空，页面与 `trail` 只保留最近 80 条步骤防止无限增长。安全上，AI 是唯一主动出网能力：只访问用户配置的 `base_url`，请求携带用户 API key 与脱敏后的主机取证数据（进程/网络/持久化/文件元信息/历史摘要/凭据与外泄面元数据）；`tools/redact.rs` 在工具输出、基线快照和 finding 文本外发前统一脱敏常见密钥/令牌/口令（含下划线键名与凭据文件内容），凭据文件路径可被读取用于元数据与结构判断，但密钥值在离开本机前被遮蔽；连接探测使用 reqwest 默认环境代理策略（读取 `HTTP(S)_PROXY` / `NO_PROXY`，不读系统级代理）并强制 ping 工具调用以验证 function calling；配置中的 `api_key` 仍以明文 TOML 保存（Unix 上 `config.toml` 写入时设为 0600，且 `AiOptions` 的 `Debug` 对密钥打码），文档和关于页提醒用户保护配置目录。模型输出永远不被直接执行：文件动作只限已落地的 `Category::File` finding（路径/PID/证据须能在本轮工具输出中找到依据，系统提示同时声明工具数据不可信以防提示注入），隔离/删除须为绝对路径、非保护系统目录、带全量文件指纹，并在 GUI 二次确认后执行前重验指纹；未落地、相对路径或保护系统目录的 finding 一律撤销动作，形成多重防线。

测试方面，结果模型与 `Finding::ensure_id` / `supports_file_action`、`is_protected_from_delete`、`AuditOptions` 默认值、`AuditShared` 预算/取消/步骤等适合纯函数或本地单测；GUI 的 `AiAuditState` 步骤原位更新、展开状态保留、步骤数量上限、报告同步、确认处置状态机可在 `egui_kittest` 或状态单测中覆盖，但不要在测试里触发真实 AI 网络请求、真实隔离或删除文件。处理 AI 相关 UI 时记得遵循“真实组件驱动、状态变化优先断言、不要伪造布局”的项目测试规范。
