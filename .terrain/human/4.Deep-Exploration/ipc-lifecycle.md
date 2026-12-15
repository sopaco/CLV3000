# ipc-lifecycle 模块深度探索

## 这个模块在做什么

`ipc-lifecycle` 模块管理 CLV3000 的**进程从启动到退出**，以及**第二个进程怎样跟第一个进程说话**。它要解决的问题很具体：CLV3000 是单实例应用，重复点击图标不应该开出两份扫描、抢占同一个缓存与隔离目录；但从 Windows 资源管理器右键“Scan with CLV3000”或命令行 `--scan-path` 启动时，又要能把扫描路径交给已经在运行的主实例，而不是弹一句“已经在运行”就退出。

它可以类比成大楼的**门禁与传达室**：第一个进门的人拿到门禁锁并开启传达室窗口；后来的人发现门锁已被占用，就把来意（扫描某个路径，或请求把主窗口叫出来）写成纸条从传达窗口递进去，然后自己离开。传达室把纸条放进前台队列，并拍一下前台铃（`request_repaint`），正在运行的实例下一帧就会处理。此外，本模块还决定启动时是“直接显示主窗口”“隐藏到托盘”还是“直接开始扫描/显示关于”，以及窗口关闭/托盘唤回时运行模式如何切换。

## 核心机制

**启动顺序与强制隔离助手。** `main()`（`src/main.rs`）最前面先拦截 Windows 专用的 `--force-quarantine <original> <dest>`：这是普通隔离失败时通过 UAC 提权启动的内部助手子进程，只做“杀占用进程 + 搬文件”，不做 UI、不抢单实例锁，完成即退出。随后解析 `--scan-path` 与 `--show`（必须在抢锁前解析，因为第二实例转发时需要它们），再调用 `single_instance::acquire()`。拿到锁的主实例初始化 `wakeup`、启动请求监听线程、构建托盘、解析 `InitialMode`，最后调用 `eframe::run_native`（Windows `--tray-only` 则先在 eframe 之外跑 Win32 消息循环）。

**单实例锁与请求转发。** Windows 使用名为 `Global\CLV3000_SingleInstance_Mutex` 的具名 Mutex：`CreateMutexW` 后通过 `GetLastError() == ERROR_ALREADY_EXISTS` 区分“新建”与“已存在”；返回 `false` 表示已有实例。扫描请求经同目录的 `scan_request.txt` 传递，配合具名自动复位 Event `CLV3000_ScanRequestEvent` 唤醒主实例监听线程；显示请求用独立 Event `CLV3000_ShowRequestEvent`，不需要写文件。监听线程阻塞等待事件，醒来读取并删除请求文件、调用 `wakeup::push_scan_request` 或 `push_show_request`。macOS 使用 Unix domain socket `clv3000.sock`（位于 `app_data_dir()`）：`UnixListener::bind` 成功即拿到锁；绑定失败时尝试 `UnixStream::connect`，连得上说明旧实例活着返回 `false`，连不上说明是崩溃残留的僵尸 socket，删除后重新绑定。第二实例对 socket 写入路径文本或魔数 `__CLV3000_SHOW__` 后关闭连接（EOF 表示消息结束）；主实例的 accept 线程读到 EOF 后把请求推入 `wakeup` 队列。`CLV3000_ALLOW_MULTIPLE_INSTANCES` 环境变量设置在任意平台都会绕过单实例锁，方便开发并行对比或测试。

**启动模式与运行模式。** `lifecycle.rs` 定义 `InitialMode`：`ShowWindow`（直接显示主窗口）、`TrayOnly`（启动即隐藏到托盘）、`QuickScan`（直接进入闪电扫描）、`About`（独占关于窗口）、`ScanPath(PathBuf)`（启动并扫描指定路径）。`RunMode` 只有 `ShowWindow`、`TrayOnly`、`Quit`；`Lifecycle { mode, about_open, about_standalone }` 记录当前运行形态。`main` 的 `resolve_initial_mode` 决定初始模式：有 `--scan-path` 时无论是否带 `--tray-only` 都进 `ScanPath`（用户明确要看一次扫描结果）；否则 `--tray-only` 在 Windows 上有托盘就进 `wait_in_tray`，没有托盘则回退 `ShowWindow`（没有托盘就无法从后台唤回，显示窗口是唯一可用兜底）；macOS 仍进 `eframe` 但以 `TrayOnly` 隐藏启动，因为托盘事件依赖 NSApplication 事件循环。

**Windows 无窗口托盘循环。** `wait_in_tray`（`src/main.rs`）在 eframe 之外运行一个小小的 Win32 消息循环：排空 `wakeup::tray_events`（双击托盘图标 → `ShowWindow`）、`menu_events`（“Show Main Window”/“Quick Scan”/“Optimize PC”/“About”/“Quit”分别返回对应模式或 `launch_or_open_releases()`）、转发来的扫描请求（→ `ScanPath`）和显示请求（→ `ShowWindow`）；然后用 `PeekMessageW` 非阻塞排空消息队列并 `TranslateMessage` / `DispatchMessageW` 让 tray-icon/muda 的隐藏窗口 wndproc 处理托盘点击与菜单；最后用 `MsgWaitForMultipleObjectsEx` 等待新消息（带 100ms 超时兜底转发线程与主线程的竞态）。为什么不直接阻塞等 channel？因为 tray-icon/muda 在主线程创建的隐藏消息窗口只有运行消息循环时才能派发点击/菜单事件；condvar 阻塞会导致托盘菜单永远打不开。

**CLI 参数解析。** `parse_start_tray_only` 识别 `--tray-only` 或 `--tray`；`parse_show` 识别 `--show`；`parse_scan_path` 同时支持 `--scan-path=<path>` 和 `--scan-path <path>` 两种写法，只取第一次出现（多个无意义），空值忽略；`parse_force_quarantine`（仅 Windows）取 `--force-quarantine` 后两个参数返回 `(原路径, 目标路径)`。解析函数都直接读 `std::env::args()`，不引入 clap 等参数框架，保持入口轻量且旧快捷方式/脚本不受未知参数影响。

**UI 唤醒通道。** `wakeup` 模块维护托盘事件、菜单事件、显示请求、扫描请求四类全局队列，并在 `register_ctx(ctx)` 后持有 `egui::Context`，任何队列入队都调用 `ping()` 触发 `request_repaint()`；`App` 在 `run_logic` 中轮询这些队列，`App::drop` 调用 `unregister_ctx()` 清理上下文引用。托盘/菜单事件由 `src/wakeup.rs` 的转发线程阻塞等待 tray-icon/muda 的 channel，收到就推到全局队列并唤醒 UI，比旧版 100ms 定时轮询响应更快、闲置时事件循环真正睡眠。

## 关键组件

下表列出本模块的主要组件、源码路径和职责。启动链路横跨 `main.rs`、`lifecycle.rs`、`single_instance.rs` 与 `wakeup.rs`，理解它们的分工比单看一个文件更重要。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `main` | `src/main.rs` | 进程入口；拦截强制隔离助手、解析 CLI、抢锁/转发、初始化唤醒与托盘、解析初始模式、启动 eframe |
| `resolve_initial_mode` | `src/main.rs` | 根据 `--scan-path`、`--show`、`--tray-only` 与托盘可用性决定 `InitialMode` |
| `wait_in_tray`（Windows） | `src/main.rs` | eframe 之外运行 Win32 消息循环，等待托盘/转发请求后再启动 GUI |
| `InitialMode` / `RunMode` / `Lifecycle` | `src/lifecycle.rs` | 启动模式、运行模式与关于窗口状态；窗口生命周期描述 |
| `parse_*` 参数解析 | `src/lifecycle.rs` | `--tray-only`/`--tray`、`--show`、`--scan-path`、`--force-quarantine` 解析 |
| `acquire` / `forward_*` / `start_request_listeners` | `src/single_instance.rs` | Windows 具名 Mutex/Event/请求文件；macOS Unix socket 锁与消息；mock 直接放行 |
| `notice_already_running` | `src/single_instance.rs` | 转发失败时向用户提示已有实例在运行（macOS 用 `osascript` 原生告警） |
| `wakeup` 全局队列 | `src/wakeup.rs` | 托盘/菜单事件转发，扫描/显示请求入队，持有 egui Context 并请求重绘 |
| `Tray` / `TrayMenuIds` | `src/tray.rs` | 构建托盘图标、菜单项与菜单 ID，供生命周期路由使用 |
| 生命周期视图对账 | `src/app/lifecycle_view.rs` | 将 `Lifecycle` 状态映射到窗口可见性、尺寸、置前与激活重试 |

## 内部数据流

下面的流程图从两个视角合并展示：左侧是第二实例启动后的判断与转发，右侧是主实例收到请求后如何经 `wakeup` 队列进入 GUI 帧循环；同时标出强制隔离助手和 Windows 托盘循环这两个特殊分支。

```mermaid
flowchart TD
    A["第二实例 main()"] --> B{"Windows 且 --force-quarantine?"}
    B -->|"是"| C["run_force_quarantine_helper 完成后退出"]
    B -->|"否"| D["解析 --scan-path 与 --show"]
    D --> E{"single_instance::acquire()"}
    E -->|"成功：主实例"| F["wakeup::init 并 start_request_listeners"]
    F --> G["构建托盘 → resolve_initial_mode"]
    G --> H{"Windows 且 TrayOnly?"}
    H -->|"是且托盘存在"| I["wait_in_tray Win32 消息循环"]
    H -->|"否"| J["eframe::run_native → App::new"]
    I -->|"显示/扫描/关于请求"| J
    I -->|"退出"| K["main 返回"]
    E -->|"失败：已有实例"| L{"有 --scan-path?"}
    L -->|"是"| M["Windows 写 scan_request.txt + SetEvent / macOS 写 socket 路径"]
    L -->|"否"| N["Windows SetEvent 显示事件 / macOS 写 __CLV3000_SHOW__"]
    M --> O{"转发成功?"}
    N --> O
    O -->|"是"| P["第二实例退出"]
    O -->|"否"| Q["notice_already_running 提示并退出"]
    M --> R["主实例监听线程读取请求"]
    N --> R
    R --> S["wakeup::push_scan_request / push_show_request 入队 + request_repaint"]
    S --> T["App::run_logic 帧内轮询并处理请求"]
```

## 关键接口与扩展点

对外可观察的入口主要是 CLI 参数、环境变量和 `InitialMode`/`RunMode` 状态。新增启动模式时需要同时在 `lifecycle.rs` 定义变体、`main.rs` 的 `resolve_initial_mode` 给出判定、`App::new` 处理初始化（如设置页面、启动扫描、关于窗口），以及 `wait_in_tray` 如果来自托盘事件则返回对应模式。新增 IPC 请求类型时，Windows 侧需要新的事件/文件约定并在 `start_request_listeners` 增加监听线程；macOS 侧需要在 socket 文本协议中增加新的魔数或结构化标记并保持 EOF 语义；两端都统一通过 `wakeup` 队列和 `request_repaint` 交给 UI 线程，不要在监听线程直接改 UI。

修改单实例实现时，要保留几个边界语义：锁必须跨进程有效；崩溃残留的 macOS socket 必须能自动清理；转发失败必须有用户可见反馈；`CLV3000_ALLOW_MULTIPLE_INSTANCES` 必须仍能绕过锁用于开发。Windows 上强制隔离助手必须在 `acquire()` 之前拦截，否则提权子进程会与主实例冲突或触发不必要的提示。

## 与其他模块的协作

`ipc-lifecycle` 位于依赖上游：`main` 依赖 `paths` 定位应用数据目录、`tray` 构建托盘、`wakeup` 接收事件、`app` 消费请求；`app` 的 `run_logic` 通过 `wakeup` 的队列和 `lifecycle_view` 的对账来处理显示、扫描与模式切换。`app` 不直接解析 CLI，而是接收已经解析好的 `InitialMode`；`single_instance` 不依赖 egui，只依赖 `paths` 和 `wakeup`，因此可以在 Windows 托盘循环期间独立工作。`tray` 的菜单 ID 由生命周期路由消费，`clv3000_plus::launch_or_open_releases` 负责托盘“Optimize PC”打开链接的外部动作。

## 在核心业务流程中的角色

在启动与单实例转发流程中，本模块决定“谁是主实例、谁转发、转发什么、转发失败怎么办”。在托盘常驻流程中，它负责关闭主窗后 `RunMode` 切到 `TrayOnly`、托盘“显示/快速扫描/关于/退出”事件映射，以及 Windows `--tray-only` 在 eframe 启动前空等消息循环的闪窗规避。在扫描请求流程中，右键菜单/命令行触发的第二实例把路径交给主实例，主实例 `App::poll_scan_requests` 收到后导航到扫描页并启动 `start_path`。在生命周期对账中，`Lifecycle` 驱动窗口可见性、尺寸（主窗 900×600、关于 480×512）和隐藏资源释放，macOS 额外通过 `macos_reopen` 处理 Dock 图标点击与 App Nap 防休眠。

## 性能与可靠性注意事项

Windows 使用自动复位事件 + 请求文件是为了避免写一个复杂命名管道往返协议：一次只转发“最新一条待处理路径”足够满足单次右键扫描语义；事件自动复位避免重复唤醒；监听线程删除请求文件避免陈旧路径重放。`wait_in_tray` 用 `MsgWaitForMultipleObjectsEx` 阻塞等待而非自旋，闲置时 CPU 接近零；100ms 超时只是兜底转发竞态，不用于周期轮询业务。macOS socket 监听线程是长期阻塞 accept 循环，`acquire` 时把 listener 存入 `OnceLock` 保持存活，并由 `start_request_listeners` 克隆 listener 交给线程。所有 IPC 失败都尽力返回 `bool` 并由 `main` 给出“已在运行”的兜底提示，避免用户点了右键却毫无反馈。
