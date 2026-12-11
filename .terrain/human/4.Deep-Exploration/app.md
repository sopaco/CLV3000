# 应用界面与页面编排领域（app）

**模块路径**：`src/app/`
**生成日期**：2026-12-11

---

## 概述

`app` 是 CLV3000 的「前台总调度」：它把 egui 的帧循环变成一个真正有页面、有状态、有后台任务的桌面应用。所有用户看得见的东西——无边框标题栏、侧边导航、仪表盘、扫描页、病毒库页、历史页、SecureNet 页、设置页——都由它渲染；代理进程推来的每一条事件，也都由它每帧回收、分发给对应页面。

需要先澄清一个容易误解的点：这个模块**不执行扫描**。在「GUI + 代理」的双进程架构里，`app` 只负责「用户想做什么」和「现在该显示什么」，真正的 ClamAV 操作在 `clv3000-agent` 里。`app` 通过 `agent_client` 发请求、订阅事件，把结果翻译成界面状态。这种划分让页面代码可以被 `egui_kittest` 无头驱动，也让「关掉窗口后防护继续」成为默认行为。

它的另一个职责是「状态的所有权」。`AppCore` 持有配置、两个扫描页状态、病毒库状态、SecureNet 状态、设置页状态、实时监控镜像与历史页展开状态；页面函数只借用这些状态，不自己持有线程、文件句柄或子进程。这条约束是后面所有测试与重构的前提。

---

## 核心功能点

1. **帧级状态聚合与事件分发**——`AppCore`（`src/app/core/mod.rs`）每帧调用 `poll_background`，先排空代理事件流（`drain_agent_events`），再把 `AgentEvent::Scan` 分发给快速/全盘扫描页，把 `Realtime` 镜像进 `RealtimeView`，把 `ConfigChanged` 转成「重新加载配置」。所有跨帧状态都集中在这里，页面之间不直接通信。

2. **测试友好的 UI 解耦**——`App::run_logic` / `App::run_ui`（`src/app/app_shell.rs`）被刻意从 `eframe::App` 的回调里抽出来，前者处理逻辑与事件，后者只负责渲染。`egui_kittest` 可以在无窗口、无 GPU 的环境里驱动真实界面；`src/app/ui_preview.rs` 还能整窗渲染 13 个状态做视觉回归。

3. **页面路由与自绘外壳**——`Page` 枚举（`src/app/mod.rs`）定义了 `Dashboard`、`SecureNet`、`QuickScan`、`VirusDb`、`FullScan`、`History`、`Settings` 七个目的地；`chrome.rs` 负责无边框标题栏、侧边导航、窗口缩放热区和底部资源条，替代系统窗口装饰。关窗即退出 GUI，不留托盘。

4. **扫描状态机**——`ScanPageState` 与 `ScanPhase`（`src/app/core/scan_state.rs`）把「发起 → 枚举/遍历 → 扫描 → 结束/取消/暂停」建模成显式状态；纯函数 `apply_scan_event` 把事件映射成新状态，`apply_outcome` 用代理返回的最终结果收尾。快速扫描与全盘扫描各持有一个实例，互斥由 `any_scan_running` 保证。

5. **代理订阅与请求封装**——`agent_client` 提供 `request_scan`、`cancel_scan`、`pause_scan`、`update_database`、`realtime` 等函数，页面不直接拼 JSON、不直接碰 socket。订阅线程在 GUI 退出时随 receiver 释放而结束，避免后台线程泄漏。

6. **设置与路径列表**——`SettingsState`（`src/app/core/settings_state.rs`）用 `SettingsTab`（隔离/忽略、通用、实时）与 `PathListTarget`（扫描包含/排除、实时监听/排除）统一四类路径列表的编辑；原生目录选择通过 `folder_picker` 在后台线程跑 `zenity`/`kdialog`，不阻塞渲染。

---

## 关键组件

下表是 `app` 模块里「改动时需要先找谁」的索引。表格之外还有一层隐含关系：页面函数都是「只读 `&AppCore` + 返回动作」的形态，真正的状态修改集中在 `App` 的方法与 `AppCore` 的事件处理里——这让「某个按钮为什么改变了两页状态」这类问题有唯一答案。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `App` | `src/app/app_shell.rs` | 顶层应用对象：持有纹理、`AppCore`、窗口持久化；实现 `eframe::App` 并转发到 `run_logic` / `run_ui` |
| `AppCore` | `src/app/core/mod.rs` | 跨帧业务状态总成；`poll_background` 排空代理事件并分发 |
| `ScanPageState` / `ScanPhase` | `src/app/core/scan_state.rs` | 单个扫描页的状态机、进度指标、取消/暂停、事件应用 |
| `VirusDbState` | `src/app/core/virus_db.rs` | 病毒库版本、更新、缺失组件安装引导的状态 |
| `SecureNetState` | `src/app/core/securenet.rs` | DNS 预设读取、提权命令轮询、状态文案 |
| `SettingsState` | `src/app/core/settings_state.rs` | 设置页 tab、路径列表编辑、待确认操作 |
| `RealtimeView` | `src/realtime_view.rs`（被 `AppCore` 持有） | 代理推送的实时监控快照镜像 |
| 页面渲染函数 | `src/app/pages/{dashboard,scan,virus_db,history,securenet}.rs` | 各页面的纯渲染与交互入口 |
| 设置页 | `src/app/settings.rs` | 隔离区、忽略列表、通用选项、实时监控设置 |
| 自绘外壳 | `src/app/chrome.rs` | 标题栏、侧边栏、资源条、窗口拖拽/缩放热区 |

---

## 内部数据流

```mermaid
flowchart TD
    A["eframe 帧回调"] --> B["App::run_logic<br/>poll_background"]
    B --> C["drain_agent_events<br/>Scan / Realtime / ConfigChanged / Toast"]
    C --> D["AppCore 状态更新"]
    C --> E["wakeup 队列消费<br/>IPC 请求"]
    B --> F["App::run_ui<br/>Page 分发"]
    D --> F
    E --> D
    F --> G["dashboard / scan / virus_db / history / securenet / settings"]
    G --> H["agent_client 请求"]
    H --> I["clv3000-agent"]
    I -.->|"AgentEvent 事件流"| C
```

**关键步骤说明**：

1. `poll_background` 是所有异步结果的唯一入口，位于 `src/app/core/mod.rs`。它先处理代理事件，再处理 SecureNet 的后台提权结果，最后按需请求重绘（例如授权弹窗还开着时保持 250ms 节奏）。
2. `apply_scan_event`（`src/app/core/scan_state.rs`）是纯函数，不读 `AppCore` 其他字段；它只根据旧状态和事件决定新状态，因此可以在单测里逐条构造事件序列。
3. `run_ui` 只做分发：根据 `core.page` 调对应页面函数。页面内部不 spawn 线程，所有「慢动作」都通过 `agent_client` 或 `folder_picker` 的后台任务完成。

---

## 关键接口与扩展点

**新增一个页面**需要三步：在 `Page` 枚举加一项、在 `run_ui` 加一个分支、写一个 `pub(in crate::app) fn xxx_page(ui, app)`。如果页面有自己的跨帧状态，应在 `AppCore` 里加字段并在 `new()` 初始化，而不是用 `static` 或线程局部变量。

**新增一个后台任务**的惯用形态是：在 `AppCore` 里加状态 + `Option<Receiver<T>>`，在动作发生时 spawn 线程并把 receiver 存起来，在 `poll_background` 里 `try_recv` 排空。`SecureNetState` 与 `VirusDbState` 都是这个模式的具体例子。

**新增一个代理能力**则要同时改三处：`agent::Request` / `AgentEvent`（协议）、`agent_client` 的封装函数、以及 `AppCore` 的事件分发。协议新增字段应带 `#[serde(default)]`，保证旧代理/旧 GUI 混跑时不会直接解析失败。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| ipc-lifecycle / agent | 依赖 | `agent_client::{request_scan, subscribe}`、`wakeup` | 所有扫描、更新、实时防护动作都经代理执行；事件流反向驱动 UI |
| scan | 间接依赖 | `ScanKind`、`ScanEvent`、`ScanTrigger` | 页面只认识事件类型，不直接调用 `engine::run` |
| config | 依赖 | `AppConfig` | 读写设置、历史、忽略与隔离索引；保存失败不阻断界面 |
| quarantine | 依赖 | `quarantine_file`、`restore_file`、`delete_permanently` | 设置页的隔离区操作与扫描后的自动处置 |
| clamav-integration | 依赖 | `ClamAvInfo`、`Detection`、`DatabaseProfile` | 病毒库页展示版本、触发安装引导；扫描页选择库档位 |
| ui-kit | 依赖 | `widgets`、`theme`、`icons` | 所有页面共享的按钮、卡片、进度环与图标 |
| sysmon-autostart | 依赖 | `SysMonHandle`、`autostart::set_enabled` | 底部资源条与通用设置里的自启动开关 |
| time | 依赖 | `Timestamp`、`display_relative_to` | 历史/仪表盘的时间文案 |

---

## 跨模块协作场景

**在「手动扫描」中**：本模块是发起者与展示者。用户在扫描页点击 Start 后，`ScanPageState::begin_remote` 先把页面切到「等待代理」，随后 `agent_client::request_scan` 把 `ScanKind` 与 `ScanTrigger` 交给代理；代理回的每条 `AgentEvent::Scan` 由 `drain_agent_events` 找到对应扫描页并调用 `apply_event`。扫描结束时 `ScanFinished` 携带 `ScanOutcome`，`apply_outcome` 负责把「扫描数、耗时、剩余威胁」落到界面，并触发配置重新加载。

**在「实时防护」中**：本模块不是执行者，而是镜像者。代理推送 `AgentEvent::Realtime(RealtimeSnapshot)`，`AppCore` 把它交给 `RealtimeView`；仪表盘/SecureNet 页只读这个快照来显示「正在保护 / 已中断 / 需要重启」。这种「只镜像、不探测」的设计避免了 GUI 与 root 服务之间的直接耦合。

**在「病毒库更新」中**：病毒库页发起 `update_database`，随后只消费 `UpdateStarted`、`UpdateFinished`、`DbVersion` 三类事件；更新失败时展示代理返回的错误文本，而不是自己猜原因。

---

## 性能考量

界面性能的核心不是「画得快」，而是「不要每帧做重活」。`run_logic` 每帧只做非阻塞排空；扫描列表的威胁计数、进度百分比等派生值由状态机在事件到达时更新，而不是在渲染时遍历全部记录。历史页只渲染当前展开项，避免上百条记录每帧布局。资源条的 sysmon 采样在独立线程里做，UI 线程只读最新样本。

另一个容易忽略的点是重绘节奏：代理事件到达时调用 `ctx.request_repaint()`，但在没有新事件时不主动刷新。这样空闲时 CPU 占用接近零，而扫描时又能保持进度连续。

## 实现亮点

**「逻辑/渲染」拆分是测试策略的基础。** 很多 egui 项目把业务逻辑写在 `update()` 里，导致只能靠肉眼验收。CLV3000 把 `run_logic` 与 `run_ui` 分开后，`egui_kittest` 可以只驱动逻辑、或者只驱动某个弹窗的渲染；`ui_preview` 则能在一台没有 GPU 的 CI 机器上输出整窗 PNG。

**自绘控件必须补 `widget_info`。** `ui.allocate_painter` 手搓的按钮不会自动进入 accesskit 树，kittest 查不到、屏幕阅读器也读不出。项目在 `widgets` 与扫描页的威胁弹窗里都补了 `WidgetInfo::labeled(...)`，这不是「为了测试」的额外工作，而是无障碍本身的要求。

**窗口状态持久化放在 GUI 侧。** 窗口尺寸/最大化写入 `AppConfig::window`，代理不碰这个字段；这避免了「代理在没有图形会话时保存了一个无意义的窗口尺寸」这种跨进程职责混乱。
