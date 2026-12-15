# app 模块深度探索

## 这个模块在做什么

`app` 模块是 CLV3000 的**前台总调度室**：它把 egui 的逐帧渲染循环变成一个真正有页面、有状态、有后台任务的桌面应用。用户看到的标题栏、侧边导航、Dashboard、闪电/全盘扫描页、病毒库页、AI Audit 页、History 页、Settings 页、威胁弹窗和 Toast，都由这里驱动；后台扫描线程、病毒库更新线程、AI 审计线程和设置页探测线程的结果，也都在这里每帧被回收、翻译成界面状态。

如果只把它理解成“画界面”，会漏掉它最重要的职责——**隔离 UI 线程与阻塞业务**。扫描、遍历、哈希、子进程等待、网络探测都不在 UI 线程里跑；`app` 只负责发起任务、轮询通道、更新跨帧状态并请求重绘。这样的结构让窗口在扫描数万文件或等待 AI 端点响应时仍然可以拖动、取消和切换页面。

## 核心职责与设计思路

**页面路由与外壳。** `Page` 枚举（`Dashboard`、`QuickScan`、`VirusDb`、`FullScan`、`AiAudit`、`History`、`Settings`）驱动左侧导航；`App::run_ui`（`src/app/app_shell.rs`）负责按当前页面调用对应渲染函数，并叠加全局 Toast 与关于窗口。窗口不是系统装饰框，而是 `src/app/chrome.rs` 自绘的无边框外壳，带有自定义标题栏、导航项和底部资源条；Windows 下还配合 `src/windows_chrome.rs` 做 DWM 帧调谐与标题栏子类保护。

**跨帧状态总成。** `AppCore`（`src/app/core/mod.rs`）持有 `page`、`config`、两个 `ScanPageState`、`VirusDbState`、`SettingsState`、`AutoScanState`、`AiAuditState`，以及历史页展开状态和各个后台通道的 `Receiver`/取消标志。这样拆分的意义在于：`App` 管 eframe 生命周期和平台资源，`AppCore` 管“应用跨帧保留的业务状态”，两者都能被无头测试驱动，而不需要真的启动窗口。

**扫描页状态机。** `ScanPageState`（`src/app/core/scan_state.rs`）为闪电扫描和全盘扫描各持有一份，内部用 `ScanPhase`（`Idle` / `Enumerating` / `Scanning` / `Done`）描述当前阶段。`apply_scan_event` 是一个纯函数：它把 `ScanEvent` 映射为阶段、当前路径、已扫描数、威胁列表、错误信息和引擎加载状态的变化，返回 `Finished` 时的统计元组。纯函数设计让扫描事件协议可以单测，而不用构造完整的 `App` 或启动真实线程。

**后台结果轮询。** 每帧 `App::logic` 调用 `run_logic`（`src/app/app_shell.rs`），其中依次处理托盘事件、显示请求、扫描请求、生命周期对账、`AppCore::poll_background` 和资源监控采样。`poll_background` 是跨帧副作用的统一收口：自动更新检查、扫描收尾与历史写入、病毒库更新结果、自动扫描调度、AI 进度/步骤/报告/探测结果都在这里排空通道并更新状态。

**页面与弹窗组织。** 扫描页渲染进度环、枚举/遍历统计、当前文件、耗时、威胁列表和操作按钮；威胁处置使用 `threats_modal` 弹窗并在测试中通过 `egui_kittest` 驱动。AI Audit 页有自己的 `AiAuditState`（运行状态、进度、步骤时间线、最近报告、选中 finding、确认弹窗、未配置引导），其处置动作通过 `AppCore::run_ai_action` 复用扫描页的隔离与忽略语义。History 页按时间倒序展示 `scan_history` 并支持展开威胁快照与清空确认。

## 关键组件

下表列出 `app` 模块的核心组件与其实际文件路径。每一行都对应一个可阅读的源码入口，便于从界面行为反查实现。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `App` 应用外壳 | `src/app/app_shell.rs` | 实现 `eframe::App`，持有 `AppCore`、`Lifecycle`、托盘、sysmon、Toast、纹理；提供 `run_logic` / `run_ui` 与资源懒加载/释放 |
| `AppCore` 跨帧状态 | `src/app/core/mod.rs` | 聚合页面路由、配置、扫描页、病毒库、设置、自动扫描、AI 审计与历史状态；实现 `poll_background`、`finish_scan`、`start_auto_scan`、AI 启停与探测 |
| `ScanPageState` / `ScanPhase` | `src/app/core/scan_state.rs` | 单次扫描的状态机、取消标志、事件接收端、威胁列表与威胁弹窗状态；包含 `apply_scan_event` |
| `AiAuditState` / `AiStep` | `src/app/core/ai.rs` | AI 审计页面跨帧状态、步骤按 id 原位更新、报告同步、`apply_action` 处置动作 |
| `SettingsState` / `SettingsState::new` | `src/app/core/settings_state.rs` | 设置页 tab、自启动/右键菜单探测状态、隔离确认、AI 草稿与连接探测状态 |
| `VirusDbState` | `src/app/core/virus_db.rs` | 病毒库更新后台任务、版本查询、引擎探测缓存与自动检查标记 |
| `AutoScanState` | `src/app/core/auto_scan.rs` | 开机/定时扫描的节流判定与去重（`poll`、`is_due`） |
| `Page` 与页面导出 | `src/app/mod.rs` | 导航枚举与子模块边界；模块级 re-export 供外壳与测试使用 |
| 页面渲染集合 | `src/app/pages/dashboard.rs`、`src/app/pages/scan.rs`、`src/app/pages/virus_db.rs`、`src/app/pages/ai_audit.rs`、`src/app/pages/history.rs`、`src/app/settings.rs` | Dashboard 摘要、扫描页与威胁弹窗、病毒库页、AI 审计页、历史页、设置页各 tab |
| 自绘标题栏/侧栏 | `src/app/chrome.rs` | 绘制应用 Logo/标题、侧边导航按钮、底部系统资源条与窗口控制区 |
| 生命周期视图对账 | `src/app/lifecycle_view.rs` | 根据 `Lifecycle`/`RunMode`/关于窗口状态切换视口可见性、尺寸与激活行为；处理 macOS 激活重试 |
| 关于独占窗口 | `src/about_dialog.rs` | 托盘“关于”打开的独立界面，展示应用信息、引擎/库版本与只读系统规格 |
| freshclam 调用适配 | `src/app/freshclam.rs` | 为 `VirusDbState` 提供平台分派的 `run_freshclam` 与数据库目录签名比对 |

## 内部数据流

下面的数据流图展示一次用户操作如何穿过 UI 外壳、跨帧状态与后台线程，再回到界面。它像“前台接单 → 后台窗口分流 → 结果回到前台公告板”的闭环。

```mermaid
flowchart TD
    A["eframe 帧回调<br/>App::logic / App::ui"] --> B["App::run_logic"]
    B --> C["poll_tray / poll_show_requests / poll_scan_requests"]
    C --> D["reconcile_lifecycle<br/>主窗 / 托盘 / 关于"]
    D --> E["AppCore::poll_background"]
    E --> F["ScanPageState::poll → finish_scan → record_scan"]
    E --> G["VirusDbState::poll 与自动更新结果"]
    E --> H["AutoScanState::poll → start_auto_scan"]
    E --> I["poll_ai 进度/报告/探测"]
    E --> J["Toast 列表"]
    B --> K["App::run_ui → 按 Page 路由页面"]
    K --> L["Dashboard / QuickScan / FullScan / VirusDb"]
    K --> M["AiAudit / History / Settings"]
    K --> N["威胁弹窗 / 确认弹窗 / Toast"]
    O["后台扫描线程"] -->|"ScanEvent"| F
    P["AI 后台线程"] -->|"AuditUpdate / AuditReport"| I
    Q["托盘与 IPC 监听线程"] -->|"wakeup 队列"| B
```

## 关键接口与扩展点

`eframe::App` 的 `logic` 和 `ui` 是外部框架入口，但真正的可测试逻辑被抽成 `App::run_logic(&mut self, ctx)` 与 `App::run_ui(&mut self, ui)`。新增页面时，通常在 `Page` 枚举加一项，在 `chrome.rs` 增加导航入口，在 `run_ui` 增加分支并实现一个页面渲染函数；该页面需要的跨帧状态放进 `AppCore` 或独立 `*State` 子模块，并在 `poll_background` 中处理对应后台通道。新增后台任务时，遵循“建通道 → spawn 线程 → 在 `poll_background` 用 `try_recv` 排空 → 必要时 `request_repaint_after`”的固定模式，不要从后台线程直接改 UI 状态。

`InitialMode` 是启动装配的扩展点，`App::new` 根据 `ShowWindow`、`TrayOnly`、`QuickScan`、`About`、`ScanPath` 初始化页面、扫描状态或关于窗口。`App::ensure_ui_resources` / `release_ui_resources` 统一管理纹理、sysmon、字体缓存和 Toast，保证长时间托盘常驻不会持续占用显存与后台采样。

## 与其他模块的协作

`app` 是依赖中心：它依赖 `scan` 提供 `ScanEvent` 和启动函数，依赖 `config` 持久化所有状态，依赖 `quarantine` 执行文件处置，依赖 `ai-audit` 产出报告，依赖 `clamav-integration` 定位引擎与更新病毒库，依赖 `ipc-lifecycle` 接收转发请求并管理托盘生命周期，依赖 `ui-kit` 渲染页面，依赖 `sysmon-autostart` 采样资源和管理开机自启，依赖 `time` 格式化历史与相对时间。反过来，其他领域模块并不依赖 `app`（除 freshclam 适配和 AI 页面状态这类胶水层）；保持依赖方向单一是本模块能保持可测试的前提。

## 在核心业务流程中的角色

在闪电/全盘扫描流程中，`App` 导航到对应页面，`ScanPageState` 启动后台线程，`poll_background` 消费事件并通过 `apply_scan_event` 更新阶段；结束时 `finish_scan` 写历史。在右键转发/单实例流程中，`poll_scan_requests` 接收 `wakeup` 队列的路径，切到扫描页并 `start_path`。在托盘流程中，`reconcile_lifecycle` 根据 `RunMode` 隐藏主窗、显示独占关于窗口或释放 UI 资源。在 AI 审计流程中，页面只读 `AiAuditState`，真正启动与结果落盘由 `AppCore` 完成，处置动作经过确认弹窗后再调用 `apply_action`。

## 性能、测试与注意事项

资源懒加载是 `app` 的重要优化：窗口隐藏后 `release_ui_resources` 停止 sysmon 并释放纹理与 egui 缓存，重新显示时再创建，避免 `--tray-only` 进程长期持有 OpenGL 与采样线程相关资源。扫描进行中与 AI 审计运行中通过定时重绘推进动画，但事件轮询本身都是非阻塞 `try_recv`。

测试方面，`App::new` 接收 `&egui::Context` 而不是 eframe 的 `CreationContext`，因此可以在无头环境构造 `App` 并驱动 `run_logic` / `run_ui`；组件级测试放在各页面同文件 `mod tests`，使用 `egui_kittest` 查询 accesskit 树并断言状态变化。`src/app/ui_preview.rs` 还提供 `#[ignore]` 的 20 状态预览测试，使用内置 CPU 光栅化输出 PNG 到 `target/ui_preview/`。写 UI 时应优先测试状态变化与几何，而不是复制一份布局再断言手抄品；涉及隔离文件或配置保存的路径不要在测试里直接触发真实文件系统副作用。
