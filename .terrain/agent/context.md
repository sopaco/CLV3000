---
type: agent_context
project: clv3000
title: Agent Architecture Context
source: .
---

## 项目概览

CLV3000 是面向 Windows 与 macOS 的便携式按需杀毒扫描器，使用 Rust 编写，由 ClamAV 驱动。面向应急/救援场景：从 U 盘直接运行、免安装，发现可疑行为后立即扫描，再隔离或忽略结果。使用者包括终端用户、IT 运维和离线救援人员（在 WinPE 或脚本中通过 `--scan-path` 调用）。

除基于 ClamAV 的本地特征扫描外，还提供 **AI Audit**：LLM Agent（经由用户配置的 OpenAI 兼容推理端点）调用一组只读取证工具（进程、网络、持久化、文件、凭据/外泄面、ClamAV 复核），产出结构化、可追溯的风险发现与建议动作；工具输出统一脱敏，finding 需通过落地校验，任何处置都必须经 GUI 二次确认。

关键约束：**便携优先**（路径相对可执行文件解析）；**流水线架构**（枚举 → 预过滤 → ClamAV 子进程 → UI 事件）；**非阻塞 GUI**（后台线程 + `ScanEvent` 通道）；**小体积发布**（`opt-level = "s"`、LTO、strip）。不是实时/常驻防护：扫描由用户发起，或由用户显式开启的自动计划（开机、每周定时、病毒库更新后）触发。

## 架构设计

| 容器 | 分层 | 职责 |
|------|------|------|
| App UI | 表现层 + 应用层 | egui 页面、`AppCore`/`ScanPageState`/`AiAuditState`、设置（含 AI tab）、病毒库视图、关于独占窗口 |
| Auto Scan Scheduler | 应用层 | 开机/定时/更新后自动扫描的到点判定与去重 |
| Scan Engine | 领域层 | 路径枚举、预扫缓存/签名、ClamAV 封装 |
| AI Audit (SecurityUse) | 领域层 | 只读取证工具、预设指令、上下文注入、预算与取消、输出脱敏、证据落地校验与文件指纹、覆盖缺口上报（adk-rust LlmAgent + Runner） |
| Threat Management | 领域层 | 隔离区、忽略列表、还原 |
| Persistence | 基础设施层 | TOML 配置（含 AI 配置、AI 忽略表与最近审计报告）、TSV 扫描缓存、路径解析 |
| Platform Layer | 基础设施层 | 托盘、单实例 IPC、开机自启、右键菜单 |
| ClamAV | 外部子进程 | 可执行文件旁的 `clamscan` / `freshclam` |
| 推理端点 | 外部 HTTP 服务 | 用户配置的 OpenAI 兼容 `base_url`；reqwest 默认代理策略（仅 `HTTP(S)_PROXY` / `NO_PROXY` 环境变量，不读系统代理） |

**模式：** 带类型事件的扫描流水线；`ScanPhase` 状态机（Idle → Enumerating → Scanning → Done）；`AppCore::poll_background` 每帧轮询自动更新、自动扫描计划与 AI 审计/探测结果（内部节流）；AI 审计为独立后台线程 + `AuditUpdate`（进度 / 步骤）事件流，结果落盘 `config.last_ai_audit`（含步骤时间线 `trail`、已探测面 `tools_used`、覆盖缺口 `coverage_gaps` 与 partial 标记）；生命周期视图对账（主窗 / 托盘 / 关于独占窗口，切换视口可见性与尺寸）；`#[cfg(...)]` 平台策略，Linux 下用 mock 支持 UI 预览；单实例锁 + 扫描/显示请求转发。

**主要依赖：** eframe/egui 0.36（glow）、sysinfo、walkdir、blake3、muda/tray-icon、windows crate（Win32）、objc2（macOS）；AI 审计用 adk-rust 3.0（`default-features = false`，OpenAI 兼容模型 + Agent/Runner/Session）、tokio、reqwest 0.13（rustls）、regex、futures；测试用 egui_kittest 0.36.1。

```
User/CLI → lifecycle (main.rs) → App UI ←ScanEvent— Scan thread
                                    ↓   ↑            ↓
                         AppCore 自动扫描调度   quick_scan/full_scan
                                    ↓                  ↓
                            config/quarantine   engine (prescan → clamscan)

              App UI → AI Audit thread → clv3000-security-use
                            (只读工具) → OpenAI 兼容推理端点
```

## 模块地图

| 模块 | 职责 | 主要路径 |
|------|------|----------|
| app | UI 外壳、页面路由、扫描编排、设置 | `src/app/`, `src/app/app_shell.rs`, `src/app/pages/` |
| app/core | 跨帧状态：路由、配置、扫描阶段、设置页、病毒库、自动扫描调度、AI 审计状态、历史页状态 | `src/app/core/` |
| ai-audit | 只读系统取证工具、预设指令、审计引擎、输出脱敏与预算/取消/证据校验/覆盖缺口（独立 workspace crate，不依赖 GUI） | `crates/clv3000-security-use/` |
| about | 托盘触发的「关于」独占窗口；预留主窗内覆盖层模态 | `src/about_dialog.rs` |
| scan | 枚举、引擎流水线、内容缓存、Authenticode 跳过 | `src/scan/` |
| quarantine | 威胁文件移入隔离区；还原 | `src/quarantine.rs` |
| persistence | 用户配置（TOML）与便携路径布局 | `src/config.rs`, `src/paths.rs` |
| lifecycle | CLI 解析、启动模式、运行/托盘切换 | `src/lifecycle.rs`, `src/main.rs` |
| platform | 托盘、IPC、开机自启、资源管理器右键菜单、唤醒 | `src/tray.rs`, `src/single_instance.rs`, `src/autostart.rs`, `src/context_menu.rs`, `src/wakeup.rs` |
| system-integration | ClamAV 探测、病毒库更新（freshclam）、版本查询 | `src/app/freshclam.rs`, `src/clamav_info.rs`, `src/app/core/virus_db.rs` |
| system-info | About 页只读系统规格采集（sysinfo，`OnceLock` 缓存） | `src/system_info.rs` |
| ui-infra | 主题、控件、图标与品牌图、资源监视、平台窗口外壳 | `src/theme.rs`, `src/widgets.rs`, `src/icons.rs`, `src/icon_data.rs`, `src/sysmon.rs`, `src/windows_chrome.rs`, `src/app/chrome.rs` |
| ui-testing | 无头 egui_kittest 测试与 PNG 视觉预览 | `src/app/ui_preview.rs`, 组件同文件 `mod tests` |
| build/packaging | macOS 打包脚本、Windows 资源 | `build.rs`, `scripts/bundle-macos.sh` |

## 核心流程

### 1. 应用启动与第二实例转发

1. 解析 CLI（`--tray-only`、`--show`、`--scan-path`，Windows 专用 `--force-quarantine` 在单实例检查前直接执行提权隔离子进程并退出）。
2. 尝试 `single_instance::acquire`；若锁被占用，则把扫描/显示请求写入 IPC（Windows：`scan_request.txt` + 事件；macOS：Unix socket）后退出，转发失败时提示“已在运行”。
3. 初始化 `wakeup`、启动请求监听线程、构建系统托盘。
4. 解析 `InitialMode`（`ShowWindow` / `TrayOnly` / `QuickScan` / `About` / `ScanPath`）；Windows 托盘启动时在 eframe 之外运行 Win32 消息循环（`wait_in_tray`），避免闪窗；托盘菜单「关于」以 `About` 模式启动。
5. 启动 `eframe::run_native`，用 `&egui::Context` 构造 `App`；`TrayOnly` 与 `About` 均以隐藏姿态创建，首帧由 `reconcile_lifecycle` 对账可见性与视口尺寸（主窗 900×600、关于窗 480×512），之后每帧 `App::logic` 调用 `AppCore::poll_background` 处理自动更新、自动扫描、AI 审计结果与探测结果。
6. 关闭关于独占窗（OK / Esc / 标题栏关闭）后：原为托盘模式则 `hide_to_tray` 回到托盘，否则恢复主窗尺寸。

### 2. 闪电扫描

1. 用户触发闪电扫描；`ScanPageState` 启动带取消标志的后台线程。
2. `quick_scan::run` 快照进程列表、枚举已加载模块/DLL，去重路径。
3. 发出 `ScanEvent::Enumerating` / `ScanStarted`，以 `PathSource::InMemory` 进入引擎。
4. `engine::prescan` 并行检查 blake3 缓存与代码签名；命中时直接发 `FileScanned`。
5. 剩余路径批量写入临时文件列表，启动单个 `clamscan` 子进程，逐行解析 stdout 为事件。
6. UI 通过 `apply_scan_event` 更新状态；`ScanPhase` 进入 Done，威胁可隔离/忽略。

### 3. 全盘扫描

1. 用户启动全盘扫描；是否包含可移动盘由 `AppConfig.scan_removable_drives` 决定。
2. `full_scan::run` 遍历固定磁盘，通过 `WalkListWriter` 流式写入临时文件（避免 10 万+ 路径常驻内存）。
3. 枚举阶段发出 `WalkProgress`；随后复用引擎预扫 → 单批 `clamscan`。
4. 结果写入配置（`last_full_scan`）与 TSV 缓存，供后续复扫。

### 4. 自动扫描调度（开机 / 定时 / 更新后）

1. `AutoScanState` 挂在 `AppCore`，由 `poll_background` 每帧询问；时间判定节流为 10 秒一次。
2. 开机扫描：启动 5 秒后若 `auto_scan_on_boot` 开启则触发一次（每次运行仅一次）。
3. 定时扫描：`ScheduleConfig` 用星期位掩码（bit0=周一）+ 时/分描述；到点后 5 分钟宽限窗口内补扫，同一天同一档位用日期戳去重。
4. 病毒库更新：`freshclam` 成功后若 `auto_scan_after_update` 开启则触发；自动检查每次运行只发起一次。
5. `start_auto_scan` 在已有扫描运行时跳过；定时计划按 `scan_full` 选择全盘/闪电，其余两种固定闪电扫描，并通过 Toast 提示触发来源。

### 5. AI 安全审计（AI Audit 页）

1. 推理点来自 `AppConfig.ai`（`base_url` / `api_key` / `model` / `timeout_minutes`，默认 30 分钟、限制 1–60 分钟），空字段回退到 `CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME`；三项齐全才算已配置，未配置时页面给出引导跳转到设置页 AI tab。
2. 用户点「Run audit」→ `AppCore::start_ai_audit` 起后台线程，调用 `clv3000_security_use::run_blocking`；`AiAuditState` 接收 `AuditUpdate`（`Progress` 阶段 + `AuditStep` 步骤，按 `id` 原地更新 running → done/error/skipped），页面渲染语义化步骤时间线，并在完成后用 `report.trail` 持久化供「Audit timeline」弹窗回看。
3. 引擎采集只读 `AuditEnvironment`（OS/内核、ClamAV 状态、上次扫描、忽略/隔离路径），先跑一次只读基线快照，再以 adk-rust `LlmAgent` + `Runner` 暴露 13 个工具：`system_overview`、`list_processes`、`inspect_process`、`list_network_connections`、`list_persistence`、`list_recent_files`、`inspect_file`、`read_text_file`、`list_special_files`、`list_credential_stores`（凭据/密钥载体元数据，不回传明文）、`list_exfil_surfaces`（最近归档与 shell 历史中的上传/打包命令）、`scan_with_clamav`、`report_findings`（前 12 个只读，输出受大小/路径白名单限制；最后一个提交结构化发现）。GUI 注入 ClamAV 单文件扫描回调（与审计共用取消标志）；工具输出、基线快照与 finding 文本统一经 `redact` 规则脱敏，凭据/密钥路径 `inspect_file` 只回元数据、`read_text_file` 拒绝读内容。工具可在结果中显式上报 `coverage_gaps`（如套接字无法归属进程、采集面不可用），由 `AuditShared` 汇总。
4. 预算与取消：默认 50 次工具调用（`report_findings` 不占调用预算，也不计入工具调用次数）+ 最多 12 条 finding + 软截止时间（硬超时的 75%，逼模型收尾提交报告）+ 硬超时（`tokio::time::timeout`）+ 取消标志，产出 `AuditReport`（状态 Completed/Failed/Cancelled、摘要、`Vec<Finding>`、工具调用次数、耗时、`tools_used`、`truncated_results`、`trail`、`partial`/`partial_reason`、`coverage_gaps`）；未调用 `report_findings` 就结束，不会报告“无风险”。
5. 结果落库前由 `finalize_findings` 约束：过滤已忽略/已隔离路径，非 `File` 类一律清空 `action`，证据无法追溯到工具输出/基线（`grounded=false`）的 finding 禁用动作，系统目录或相对路径不提供动作；仅单一路径、绝对路径且能生成全量 blake3 指纹的文件 finding 才填充 `fingerprint`/`observed_unix`，结果写回 `config.last_ai_audit` 并落盘；页面按严重度渲染 finding 卡片、证据/路径/PID、证据过期提示、partial 提示与 Unverified 标记，并展示已探测面（Surfaces probed）、`coverage_gaps` 覆盖缺口提示，以及覆盖不完整时“无 finding 不代表系统干净”的告警。
6. 仅在可处置的文件类 finding 上提供 Quarantine / Delete / Ignore 按钮，均需确认弹窗。处置由 `core/ai.rs::apply_action` 执行：先校验 `supports_file_action`、`is_protected_from_delete`（系统目录拒绝隔离/删除）与 `verify_file_fingerprint`（陈旧证据拒绝），隔离走 `quarantine::quarantine_file`，删除前拒绝目录，忽略写入独立的 `config.ai_ignored`（`AiIgnoredEntry`，不影响扫描忽略表）；处置成功后从 `last_ai_audit` 移除该 finding。
7. 设置页「Test connection」走 `start_ai_probe` → `probe_blocking`（reqwest 默认代理策略，仅读取 `HTTP(S)_PROXY` / `NO_PROXY` 环境变量；发送 `ping` 工具定义验证 function calling），异步回填 `settings.ai_probe`。

### 6. 扫描历史（History 页）

1. 每次扫描结束（含自动/取消）由 `AppCore` 组装 `ScanRecord`（时间、`kind`、`trigger`、扫描数、威胁数与快照、耗时、incomplete/skipped、`unresolved`、`auto_handled`、`cancelled`、`target`）并通过 `AppConfig::record_scan` 写入 `scan_history`（最新在前，FIFO 上限 `MAX_HISTORY`）。
2. History 页按时间倒序展示「Today 09:12」式相对时间摘要，可展开查看当次威胁快照；顶部「Clear scans」走二次确认，只清历史，不动隔离区/忽略表。

## 技术选型

- **语言：** Rust 2024 edition（v0.7.8），根 crate + workspace 成员 `crates/clv3000-security-use`（resolver 3）
- **GUI：** eframe 0.36 + egui 0.36（glow 后端，默认字体）
- **测试：** egui_kittest 0.36.1（dev-dependency，`snapshot` feature）；组件同文件无头 UI 测试；`src/app/ui_preview.rs` 将真实 `App` 的 20 个状态（含关于独占窗口、设置页 AI tab、AI Audit 运行中）渲染为 `target/ui_preview/*.png`（`#[ignore]`）
- **扫描引擎：** ClamAV 子进程（`clamscan`、`freshclam`）——不走 libclamav FFI
- **AI 审计：** adk-rust 3.0（仅启用 OpenAI 兼容模型 + Agent/Runner/Session + 函数工具，不带 server/telemetry/graph）、tokio（rt/time/net，多线程 runtime）、reqwest 0.13（`json` + `rustls`，默认代理策略仅读 `HTTP(S)_PROXY` / `NO_PROXY` 环境变量，不读系统代理）、regex（敏感数据脱敏）、futures、serde_json
- **进程枚举：** sysinfo；Windows Toolhelp32 通过 `windows` crate
- **系统规格采集：** sysinfo（About 页，`SystemInfo::cached()`）
- **签名预过滤：** Windows WinVerifyTrust / macOS codesign（`src/scan/authenticode.rs`）
- **内容缓存：** blake3 哈希，扁平 TSV，按病毒库修订号做 TTL
- **持久化：** TOML（`serde` + `toml`）保存配置（Unix 保存时设 0600 权限）；TSV 保存扫描缓存
- **时间：** Windows `GetLocalTime`；非 Windows 用 `SystemTime` + Howard Hinnant 公历换算（UTC，仅预览用），`Timestamp::weekday` 支持定时计划，`display_relative_to` 生成「Today 09:12」展示文案
- **系统集成：** tray-icon、muda 菜单；Win32 注册表；macOS LaunchAgents + objc2
- **发布：** `opt-level = "s"`、LTO、`panic = "abort"`、strip；winresource 写入 Windows 元数据
- **开发基础设施：** Terrain 知识库 `.terrain/`；CodeGraph 索引 `.codegraph/`

## 系统边界

| 边界 | 参与者 / 系统 | 接口 | 信任模型 |
|------|----------------|------|----------|
| ClamAV 引擎 | 外部子进程 | 启动 `clamscan`/`freshclam`；位于 `<exe>/clamav/` 或 macOS `Contents/Resources/clamav/` | 受信任的扫描权威；引擎缺失时 UI 报错、不崩溃 |
| 推理端点（OpenAI 兼容） | 外部 HTTPS 服务 | `POST {base_url}/chat/completions`：工具调用循环；默认代理策略仅读取 `HTTP(S)_PROXY` / `NO_PROXY` 环境变量，不读系统代理；携带用户 API key | 用户显式配置后才出网；端点由用户负责；外发前统一脱敏（API key/令牌/JWT/私钥块/口令等替换为 `[REDACTED]`，凭据文件不读内容，凭据载体仅回元数据）；发送的上下文含主机取证数据（进程、网络、持久化、文件元信息、凭据/外泄面元数据、历史扫描摘要） |
| 本地文件系统 | 操作系统 | 读取扫描目标；写入隔离区、缓存 TSV、临时文件列表；AI 处置经确认后隔离/删除/忽略 | 用户文件；错误以 Toast/`ScanEvent::Error` 呈现；AI 文件处置仅限 `grounded` 且带全量指纹的文件类 finding，执行前重验指纹（陈旧证据拒绝）；系统目录拒绝隔离/永久删除 |
| 用户配置 | Windows `%APPDATA%/CLV3000/config.toml`；macOS `~/Library/Application Support/CLV3000/` | TOML：忽略/隔离记录、扫描历史（`scan_history`）、AI 配置（`ai`）、最近审计报告（`last_ai_audit`）、AI 忽略表（`ai_ignored`）、可移动盘/自动更新/自动扫描计划等设置 | 应用自有；不加密（含 `api_key` 明文，`Debug` 输出打码），Unix 保存时限制为 0600 |
| 系统本地时钟 | 操作系统 | `GetLocalTime` / `SystemTime`；定时扫描按本地星期几与时刻判定 | 信任系统时钟；时间异常只会导致不触发或宽限窗口内补触发 |
| CLI | 用户 / 资源管理器 / 脚本 | `--tray-only`、`--show`、`--scan-path`、`--force-quarantine`（Windows UAC 内部助手） | `--force-quarantine` 不面向直接用户 |
| 单实例 IPC | 第二个进程 | 互斥量 + 事件 + `scan_request.txt`（Windows）；`clv3000.sock`（macOS） | 仅同用户本地 |
| 注册表 / LaunchAgents | 设置页开关 | 开机自启（`--tray-only`）；资源管理器右键菜单（Windows） | 需用户通过设置页授权 |
| 环境变量 | 开发者 / 命令行测试 | `CLV3000_ALLOW_MULTIPLE_INSTANCES` 绕过单实例锁；`CLV3000_AI_URL` / `CLV3000_AI_K` / `CLV3000_AI_MODELNAME` 作为 AI 配置兜底 | 仅本机进程环境；配置字段优先于环境变量 |

**范围之外：** 云端/远程病毒库扫描、常驻实时防护、Linux 生产扫描（Linux 构建使用 mock 供 UI 开发）。除 AI 审计向用户配置的推理端点发出的请求外，不主动出网。

## 代码映射索引

| 概念 | 位置 | 说明 |
|------|------|------|
| 进程入口与 eframe 启动 | `src/main.rs` | 托盘循环、视口、强制隔离助手 |
| CLI 参数与运行模式 | `src/lifecycle.rs` | `InitialMode`、`RunMode`、`Lifecycle` |
| 便携路径解析 | `src/paths.rs` | `exe_dir`、`clamscan_path`、病毒库目录 |
| 用户配置 | `src/config.rs` | `AppConfig`、`ScheduleConfig`、`AiOptions`、`AiIgnoredEntry`、`ScanRecord`/`ThreatSnapshot`、`record_scan`/`clear_scan_history` |
| 扫描事件类型 | `src/scan/mod.rs` | `ScanEvent`、`ScanKind`、`ScanTrigger`、`Threat`、`PathSource` |
| ClamAV 子进程封装 | `src/scan/engine.rs` | 预扫、批量 clamscan、取消看门狗 |
| 内容缓存与签名跳过 | `src/scan/cache.rs`, `src/scan/authenticode.rs` | `ScanCache`、不可变 `CacheSnapshot`、受信任发布者判断 |
| 闪电/全盘枚举 | `src/scan/quick_scan.rs`, `src/scan/full_scan.rs` | 进程模块枚举；磁盘遍历与流式路径列表 |
| 扫描 UI 状态机 | `src/app/core/scan_state.rs` | `ScanPhase`、`apply_scan_event`、`threats_modal_open`、`start_with_trigger` |
| 自动扫描调度 | `src/app/core/auto_scan.rs` | `AutoScanState`、开机/定时/更新后触发与去重 |
| AI 审计引擎（独立 crate） | `crates/clv3000-security-use/src/` | `engine.rs`（`run_blocking`/`probe_blocking`/`finalize_findings`/`AuditOptions`）、`prompt.rs`、`shared.rs`（预算/取消/步骤轨迹/证据语料与落地校验/覆盖缺口）、`types.rs`（`Finding`/`FileFingerprint`/`AuditReport`/`AuditEnvironment`）、`lib.rs`（`verify_file_fingerprint`/`is_protected_from_delete`）、`tools/`（`exposure.rs`/`files.rs`/`network.rs`/`persist.rs`/`processes.rs`/`util.rs`/`redact.rs` 与 13 个工具注册） |
| AI 审计 UI 状态与处置 | `src/app/core/ai.rs`, `src/app/core/mod.rs` | `AiAuditState`、`FindingAction`、`apply_action`（指纹重验）、`start_ai_audit`/`cancel_ai_audit`/`start_ai_probe`、`ai_environment`、ClamAV 扫描回调注入 |
| AI Audit 页面 | `src/app/pages/ai_audit.rs` | 进度/步骤时间线与持久化 Timeline 弹窗、报告卡片、证据与 Unverified/partial 提示、已探测面与覆盖缺口告警、详情与确认弹窗、未配置引导 |
| 扫描历史页 | `src/app/pages/history.rs` | 倒序摘要、展开威胁快照、清理确认弹窗 |
| 应用外壳与导航 | `src/app/app_shell.rs`, `src/app/chrome.rs`, `src/app/mod.rs`, `src/about_dialog.rs` | `App`、标题栏/侧栏（Dashboard/Quick Scan/Full Scan/Virus Database/AI Audit/History）、`Page` 路由、关于独占窗口 |
| 页面与威胁弹窗 | `src/app/pages/` | 仪表盘、扫描页、病毒库页、设置页（General/AI/Quarantine/Ignored/About）；`threats_modal` |
| 病毒库更新与版本查询 | `src/app/freshclam.rs`, `src/app/core/virus_db.rs`, `src/clamav_info.rs`, `src/app/pages/virus_db.rs` | freshclam 编排、自动检查、版本展示（关于窗经 `ClamAvInfo` 进程内缓存） |
| 系统规格 | `src/system_info.rs` | `SystemInfo::gather`/`cached`，供关于页使用 |
| 平台集成 | `src/quarantine.rs`, `src/single_instance.rs`, `src/tray.rs`, `src/wakeup.rs`, `src/autostart.rs`, `src/context_menu.rs` | 隔离/还原、IPC、托盘、唤醒、自启、右键菜单 |
| UI 基础设施与视觉预览 | `src/theme.rs`, `src/widgets.rs`, `src/icons.rs`, `src/icon_data.rs`, `src/app/ui_preview.rs` | 设计令牌、复用控件（主/次操作按钮、开关行、标签页）、图标（新增 `spark`/`clock`）、主题仅启动时应用、20 状态无头预览 |