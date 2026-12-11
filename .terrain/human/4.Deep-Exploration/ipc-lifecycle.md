# 单实例与 IPC 领域（ipc-lifecycle）

**模块路径**：`src/main.rs`、`src/cli.rs`、`src/single_instance.rs`、`src/wakeup.rs`、`src/agent.rs`、`src/agent_client.rs`
**生成日期**：2026-12-11

---

## 概述

这个模块管两件事：**进程从生到死**，以及**第二个进程怎么跟第一个说话**。CLV3000 是一个「GUI + 常驻代理」的双进程应用，如果不管这两件事，会出现三种很烦人的情况：重复点图标开出两份扫描、抢同一个缓存；文件管理器「用 CLV3000 打开」时参数落到一个不存在的窗口；代理崩溃后 GUI 以为扫描还在跑，进度条永远停在 37%。

它的解法是两条 Unix socket。GUI 侧绑定 `~/.config/CLV3000/clv3000.sock`，绑定成功即主实例；第二个 GUI 进程把 `--scan-path` 或 `__CLV3000_SHOW__` 写进去再退出。代理侧绑定 `$XDG_RUNTIME_DIR/CLV3000/agent.sock`，用逐行 JSON 协议接受扫描/更新/实时防护请求，并持续向订阅者推送事件。GUI 与代理之间不是「调用-返回」那么简单，而是「请求/响应 + 长连接事件流」两条通道。

还有一个容易被忽略的职责：**唤醒**。egui 在空闲时会真的睡死（这是好事，省 CPU），但后台扫描完成、实时检出、第二个实例转发请求这些事件不会自己产生鼠标键盘事件。`wakeup` 用全局队列 + 注册的 `egui::Context` 调 `request_repaint()`，把 winit 事件循环叫醒跑一帧。没有它，后台发生的事要等用户动一下鼠标才会显示。

---

## 核心功能点

1. **GUI 单实例锁**——`acquire`（`src/single_instance.rs`）在配置目录绑定 `clv3000.sock`；绑定失败时先 `connect` 探测：连得上说明主实例还活着，本进程应转发后退出；连不上说明是崩溃残留的僵尸 socket，删掉重绑。

2. **请求转发**——`forward_scan_request` / `forward_show_request` 把路径字符串或 `__CLV3000_SHOW__` 魔数写进 socket 后关闭（EOF 表示消息结束）。主实例的 accept 循环读到后推进 `wakeup` 队列，不直接操作 UI。

3. **代理单实例与协议**——`agent::run`（`src/agent.rs`）绑定 `agent.sock`，绑定成功即拥有代理；协议是 Unix socket 上的逐行 JSON：普通连接发一个 `Request`、读一个 `Response` 后关闭；`Subscribe` 连接保持打开，代理持续写 `AgentEvent` 行。

4. **事件订阅与重连**——`agent_client::subscribe`（`src/agent_client.rs`）在后台线程连接代理；连接失败每 2 秒重试，并向 GUI 发 `AgentEvent::Disconnected`；代理重启后重新 `Subscribe`，靠 `Hello` 事件带回最新状态（是否在扫描、实时防护状态、库版本）。

5. **UI 唤醒**——`wakeup` 维护扫描请求与显示请求两个队列；`push_*` 入队后 `ping()`，通过 `register_ctx` 注册的 `egui::Context` 请求重绘。队列是全局静态，因为请求可能在 eframe 会话创建之前到达（`main` 先起监听线程，再 `run_native`）。

6. **启动装配与退出清理**——`main`（`src/main.rs`）的顺序是：解析 CLI → `acquire`（失败则转发并退出）→ `ensure_running` 拉起代理 → `wakeup::init` → `start_request_listeners` → 加载窗口配置 → `run_native`；正常退出后 `single_instance::cleanup` 删掉 socket，避免下次启动走僵尸探测。

7. **自启动**——代理通过 XDG 的 `~/.config/autostart/clv3000-agent.desktop` 在登录时启动（`src/autostart.rs`），GUI 不随登录弹出；用户点图标时 `ensure_running` 会复用已在跑的代理。

---

## 关键组件

这个模块横跨「GUI 入口」「代理入口」「客户端封装」「唤醒队列」四个位置，阅读时建议沿着「一次启动」的顺序走：`main` → `acquire` → `ensure_running` → `subscribe` → `wakeup`。下表按这个顺序列出组件。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `main` / `build_viewport` | `src/main.rs` | 进程入口：单实例、拉代理、初始化唤醒、启动 eframe、退出清理 |
| `parse_scan_path` | `src/cli.rs` | 解析 `--scan-path` 两种写法；未知参数静默忽略 |
| `acquire` / `cleanup` | `src/single_instance.rs` | GUI socket 锁、僵尸 socket 处理、正常退出清理 |
| `forward_scan_request` / `forward_show_request` | `src/single_instance.rs` | 第二实例的请求转发 |
| `start_request_listeners` | `src/single_instance.rs` | accept 循环，把请求推进 wakeup 队列 |
| `push_scan_request` / `push_show_request` / `wake` | `src/wakeup.rs` | 全局队列与 UI 唤醒 |
| `Request` / `Response` / `AgentEvent` | `src/agent.rs` | 代理协议与事件类型 |
| `send` / `subscribe` / `ensure_running` | `src/agent_client.rs` | GUI 侧请求封装、订阅线程、代理拉起 |

---

## 内部数据流

```mermaid
flowchart TD
    A["第二实例启动"] --> B["cli::parse_scan_path"]
    B --> C{"acquire 绑定 clv3000.sock"}
    C -->|"成功"| D["主实例"]
    C -->|"失败"| E{"connect 探测"}
    E -->|"连得上"| F["forward_scan_request / forward_show_request"]
    F --> G["主实例 accept 线程"]
    E -->|"连不上"| H["删僵尸 socket 重绑"]
    H --> D
    G --> I["wakeup 队列 + request_repaint"]
    I --> J["AppCore 下一帧消费"]
    D --> K["agent_client::ensure_running"]
    K --> L{"agent.sock 有响应?"}
    L -->|"否"| M["spawn clv3000-agent<br/>setsid 脱离会话"]
    L -->|"是"| N["subscribe 长连接"]
    M --> N
    N --> O["AgentEvent 事件流"]
    O --> P["wakeup::wake → GUI 刷新"]
```

**关键步骤说明**：

1. `main` 在 `acquire` 之前先解析 `--scan-path`，因为第二实例需要在退出前把路径转发出去；顺序反过来就会丢掉参数。
2. `acquire` 的僵尸判定是「connect 失败即视为残留」，没有 pid 文件校验。这是有意的：socket 的「连得上」比「pid 文件里的数字」更能说明对面真的在 listen。
3. `ensure_running` 先 `Ping`，没有响应才 spawn 代理；spawn 时 `setsid()` 让代理脱离 GUI 的会话与进程组，GUI 退出不会带走代理。随后最多等 5 秒，每 50ms `Ping` 一次，确认 socket 就绪。
4. 订阅线程读到 EOF 或错误时发 `Disconnected` 并重连；代理重启后的 `Hello` 会带回 `AgentStatus`/`RealtimeSnapshot`，GUI 用它校准「当前是否在扫描」等状态。

---

## 关键接口与扩展点

**新增 CLI 参数**：在 `cli.rs` 里解析，但要注意「未知参数静默忽略」是刻意行为——旧 `.desktop` 文件可能带已移除的参数，直接报错会让自启动失败。新增参数应写进 `main` 的启动装配，而不是散落在 `App::new` 里。

**新增代理请求**：在 `agent::Request` 加枚举项、在 `Agent` 主循环加处理分支、在 `agent_client` 加封装函数。请求应尽量幂等或可拒绝（返回 `Response::Busy`），不要让 GUI 依赖「请求一定成功」。

**新增事件**：在 `AgentEvent` 加枚举项，并考虑旧 GUI 的反序列化兼容（未知变体在旧端会解析失败，因此协议演进最好伴随版本字段或「只增不改」的约定）。事件推送后记得 `wakeup::wake()`，否则 GUI 空闲时不会刷新。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| app | 被依赖 | `wakeup`、`agent_client`、`App::new(initial_scan)` | 请求进入 UI 队列；事件流驱动 AppCore |
| scan / agent | 被依赖 | `Request::StartScan`、`ScanEvent` | 代理把扫描事件包成 `AgentEvent` 推送 |
| config | 依赖 | `AppConfig::load`（窗口）、`config_file_path` | 启动时读取窗口尺寸；socket 路径来自 `paths` |
| autostart | 协作 | `clv3000-agent.desktop` | 登录时拉起代理，GUI 按需连接 |
| paths | 依赖 | `app_data_dir`、`app_runtime_dir`、`agent_socket` | socket/pid/log 的位置 |

---

## 跨模块协作场景

**在「文件管理器打开文件」中**：桌面环境执行 `clv3000 --scan-path /path/to/file`。如果已有 GUI，第二进程转发路径后退出；主实例的 accept 线程把路径入队并唤醒 UI，`App` 在下一帧把它交给 `agent_client::request_scan`，触发一次 `ScanTrigger::FileManager` 扫描。整条链路没有「先关掉旧窗口」的步骤。

**在「重复点击图标」中**：第二进程没有 `--scan-path`，转发 `__CLV3000_SHOW__`；主实例把窗口提到前台（并在需要时取消最小化）。如果主实例其实已经崩了但 socket 还在，`connect` 失败会触发删除重绑，新进程成为主实例。

**在「代理崩溃/重启」中**：订阅线程读到 EOF，GUI 收到 `Disconnected`，扫描页从「扫描中」切到「中断」而不是一直转圈；代理被重新拉起后 `Hello` 带回真实状态。代理自己也用 socket 单实例，避免出现两份扫描抢同一个缓存。

**在「开机自启」中**：XDG autostart 只启动代理，不弹窗口；代理在后台开始实时防护与定时调度。用户点图标时 GUI 连接已有代理，`ensure_running` 的 `Ping` 直接成功，不会重复 spawn。

---

## 性能考量

IPC 的消息量在扫描时可能很大（几万条 `FileScanned`），因此协议选择逐行 JSON 而不是「每条一个连接」：订阅连接复用，写入是流式的；GUI 侧每帧批量排空，而不是每条事件都触发一次重绘。`wakeup::wake()` 只在有新事件时调用，避免「事件洪水 → 重绘洪水」。

启动路径上唯一的等待是 `ensure_running` 的最多 5 秒轮询。正常情况代理已由自启动拉起，`Ping` 一次就返回；只有用户手动启动 GUI 且禁用了自启动时才会走 spawn 路径。

## 实现亮点

**同一个 socket 既是锁又是通道。** 很多应用用 pid 文件判活、再用另一个机制传参；CLV3000 把两件事合并：能 bind 就是主实例，能 connect 就能转发。僵尸处理也因此变得简单——connect 失败即可删除，不需要判断 pid 是否复用。

**唤醒队列放在全局静态，而不是 `App` 字段。** 请求可能在 eframe 会话创建之前到达（监听线程先启动），如果队列属于 `App`，这些请求会丢失。全局队列 + 可选的 `Context` 注册，让「先入队、后消费」成立。

**代理用 `setsid` 脱离 GUI 会话。** 这不是仪式感：如果代理与 GUI 同属一个进程组，终端里 Ctrl-C 或会话注销可能把代理一起带走，后台防护就断了。`setsid` 让代理成为独立会话首进程，GUI 退出后它仍然活着。
