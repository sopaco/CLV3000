# 资源监控与自启动领域（sysmon-autostart）

**模块路径**：`src/sysmon.rs`、`src/autostart.rs`
**生成日期**：2026-12-11

---

## 概述

这个模块负责两件「让程序看起来是活的」和「让程序自己活过来」的事。sysmon 每秒采集一次系统 CPU/内存占用，做一点平滑后通过 channel 交给界面，在窗口底栏画成一条不吓人的曲线；autostart 则通过 XDG 的 `.desktop` 文件把 CLV3000 的后台代理挂到桌面会话的启动项里，让登录后就开始实时防护与定时扫描。

两者看起来毫不相干，放在同一个领域是因为它们共享同一条设计约束：**只能在有用户会话时工作，但不能依赖 GUI 一直开着**。资源条属于 GUI（窗口关了就没人看），自启动属于代理（GUI 不启动也要保护机器）。把这两个「生命周期不同」的能力放在一起，正好提醒读者：不要把它们都塞进 `App`，否则关窗后自启动逻辑也跟着消失。

资源监控只做采集与展示，不做告警。它不判断「CPU 到 90% 是不是异常」，也不写日志；用户看到的是一条平滑曲线和一个颜色（`accent_for` 按占用率选色）。这是刻意的：安全软件不该因为「你自己在编译大项目」就弹一个惊吓提示。

---

## 核心功能点

1. **1Hz 采样**——`spawn`（`src/sysmon.rs`）起一个后台线程，用 `sysinfo` 每秒刷新一次 CPU 与内存；第一次先「热身」一次 `refresh_cpu_usage`，因为 sysinfo 需要两次采样才能算出有意义的百分比。

2. **指数平滑**——CPU 与内存都做 `prev + (raw - prev) * 0.3` 的滑动平均（`SMOOTHING = 0.3`）。系统级数字本来就会被别的进程带得乱跳，平滑牺牲一点实时性，换一条人能看懂的曲线。

3. **数据驱动重绘**——每产出一份采样就 `ctx.request_repaint()`，底栏按数据节奏刷新；UI 线程不需要为资源条维持定时心跳，空闲时不会因为「要刷新资源条」而被迫每秒醒来。

4. **优雅停止**——`SysMonHandle::drop` 置停止标记并 `notify_one`，后台线程从 `Condvar::wait_timeout` 立刻返回并退出，不必空转到下一个采样周期；窗口关闭后不残留采样线程。

5. **XDG 自启动开关**——`is_enabled` / `set_enabled`（`src/autostart.rs`）读写 `~/.config/autostart/clv3000-agent.desktop`；开启时写入 `Exec=` 指向代理可执行文件，关闭时删除文件（不影响当前正在跑的代理，只影响以后登录）。

6. **代理而不是 GUI 自启**——desktop 条目启动的是 `clv3000-agent`，`NoDisplay=true`，登录后不弹窗；旧版本曾把 GUI 写进 `clv3000.desktop`，现在开启新自启动时会顺手删掉旧文件，避免「登录后既弹窗口又跑代理」。

7. **失败可展示**——解析不到家目录、代理可执行文件不存在、写入 desktop 文件失败，都返回 `Result<(), String>`，由设置页提示，不 panic。

---

## 关键组件

这个模块只有两个文件，组件也不多；阅读时重点看「谁拥有线程」「谁拥有文件」：sysmon 拥有一个后台线程与一个 channel，autostart 只拥有一个文件路径。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `ResourceSample` | `src/sysmon.rs` | 一次采样：CPU 百分比、已用/总内存；`mem_percent()` 派生百分比 |
| `SysMonHandle` | `src/sysmon.rs` | 持有 receiver 与停止标记；`Drop` 停止线程 |
| `spawn` | `src/sysmon.rs` | 启动采样线程，按 1Hz 发送样本并唤醒 UI |
| `is_enabled` / `set_enabled` | `src/autostart.rs` | 探测/写入/删除 XDG autostart 条目 |
| `desktop_path` / `legacy_desktop_path` | `src/autostart.rs` | `clv3000-agent.desktop` 与旧 `clv3000.desktop` 的位置 |
| `theme::accent_for` | `src/theme.rs`（协作） | 按 CPU/内存占用率选强调色，供底栏使用 |

---

## 内部数据流

```mermaid
flowchart TD
    A["sysinfo::System"] --> B["spawn 线程<br/>1Hz 采样"]
    B --> C["指数平滑 0.3"]
    C --> D["ResourceSample<br/>cpu / mem_used / mem_total"]
    D --> E["mpsc channel"]
    E --> F["chrome 底部资源条"]
    D --> G["ctx.request_repaint"]
    H["设置页 General 开关"] --> I["autostart::set_enabled"]
    I --> J["~/.config/autostart/clv3000-agent.desktop"]
    J --> K["桌面会话登录"]
    K --> L["clv3000-agent 启动"]
```

**关键步骤说明**：

1. 线程启动后先 `refresh_cpu_usage` 并睡一个 `MINIMUM_CPU_UPDATE_INTERVAL`，否则第一帧 CPU 百分比会是 0 或乱值。
2. 每轮循环用 `Condvar::wait_timeout(1s)` 等待，而不是 `sleep(1s)`：`Drop` 置位后 `notify_one` 能立刻唤醒退出，关闭窗口时不会多等一秒。
3. `mem_percent()` 在展示侧计算，采样结构只存原始字节；这样总内存变化（热插拔/虚拟机调整）不需要重新采样历史。
4. autostart 写入的 `Exec=` 用代理的绝对路径并整体加引号；路径含空格时不会把参数截断。`X-GNOME-Autostart-enabled=true` 是 GNOME 认的开关，KDE/XFCE 会忽略未知键但按文件存在与否加载。

---

## 关键接口与扩展点

**新增一个资源指标**（例如磁盘 IO）：扩展 `ResourceSample` 字段 + 在采样线程里刷新 + 在底栏渲染；不要新建第二个采样线程，多个 1Hz 线程会让「空闲时零 CPU」的承诺失效。

**新增一个自启动项**（例如「登录时也启动 GUI」）：不要改现有 desktop 文件，另建一个条目；代理与 GUI 的生命周期不同，混在一个文件里会让「关闭自启动」的语义变得含糊。

**测试自启动**：`set_enabled` 会真的写用户家目录，不适合在常规单测里调用；可以把路径解析抽成可注入的函数，或只在临时 `XDG_CONFIG_HOME` 下测试。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| app / chrome | 被依赖 | `SysMonHandle`、`ResourceSample` | 底栏资源条读取最新样本；handle 随 App 生命周期 |
| app / settings | 被依赖 | `autostart::{is_enabled,set_enabled}` | 通用设置里的「Start at login」开关 |
| paths | 依赖 | `agent_exe_path()` | desktop 条目指向的代理可执行文件 |
| theme | 协作 | `accent_for(percent)` | 资源条按占用率变色（绿/琥珀/红） |
| ipc-lifecycle | 协作 | 代理路径与启动方式 | 自启动拉起代理，GUI 通过 socket 复用它 |

---

## 跨模块协作场景

**在「窗口打开」中**：`App::new` 调 `sysmon::spawn(ctx)`，handle 存在 `App` 里；每帧 `try_recv` 取最新样本（可能积压多份，只保留最后一份），底栏画 CPU/内存条。窗口关闭时 handle 被 drop，线程收到停止信号退出。

**在「登录自启动」中**：用户在设置页打开开关，`set_enabled(true)` 写 desktop 文件；下次登录桌面会话执行 `Exec=`，代理启动并绑定 `agent.sock`。用户随后点应用图标，GUI 的 `ensure_running` 发现代理已在跑，直接订阅，不重复启动。

**在「关闭自启动」中**：`set_enabled(false)` 只删文件，不停止当前代理——用户可能只是不想下次登录自动跑，而不是想立刻关掉防护。这个区分写在代码注释里，避免后来者「顺手」把代理也杀了。

---

## 性能考量

采样线程平时真正睡死（`Condvar::wait_timeout`），不空转；1Hz 的频率对桌面应用足够，也不会让 `sysinfo` 的刷新成为负担。平滑计算是两次乘加，可忽略。

`sysinfo` 的 `System::new()` 会分配一些内部结构，但只在启动时一次；每轮只 refresh CPU/内存，不枚举进程，避免把「资源监控」变成「另一个扫描器」。底栏只保留最新样本，不维护历史曲线，内存恒定。

## 实现亮点

**用 Condvar 而不是 sleep 轮询。** 原实现是 10 次 100ms 自旋，关闭时要等最多 100ms 才退出；现在 `wait_timeout` + `notify_one` 让线程平时零 CPU、退出几乎无延迟。这是「小模块也值得做对」的例子。

**自启动的目标是代理，不是 GUI。** 很多桌面应用把「开机启动」理解成「开机弹窗口」；CLV3000 反过来：登录后先有防护，用户需要界面时再打开。`NoDisplay=true` 与旧 desktop 文件清理都是为了这个语义服务。

**颜色只表达程度，不制造焦虑。** `accent_for` 只按占用率在绿/琥珀/红之间切换，不弹通知、不写日志。资源监控是「让你知道扫描有多重」，不是「替你判断系统是否异常」。
