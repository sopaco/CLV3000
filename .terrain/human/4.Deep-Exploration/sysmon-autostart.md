# sysmon-autostart 模块深度探索

## 这个模块在做什么

`sysmon-autostart` 模块负责两类“让程序融入桌面”的能力：一是**让用户感觉程序是活的**——后台每秒采集一次 CPU/内存占用，在底部资源条展示平滑后的数据；二是**让程序按用户意愿出现在正确的地方**——开机自启动、系统托盘菜单、Windows 资源管理器右键菜单，以及托盘里的“Optimize PC”外部入口。

它可以类比成汽车的**仪表盘与点火开关**：`sysmon` 是仪表盘，持续显示当前“发动机转速/油量”（CPU/内存），但只做展示不做告警；`autostart`、`tray`、`context_menu` 是点火与中控开关，决定车辆何时自动启动、从哪个入口唤醒、停车（关闭主窗）后是否继续待命。本模块的所有平台副作用都通过 `#[cfg]` 分派，其它开发平台提供无副作用的 mock，方便 UI 在 macOS/Linux 开发机上预览。

## 核心机制

**资源采样（sysmon）。** `sysmon::spawn(ctx)`（`src/sysmon.rs`）启动一个独立后台线程并返回 `SysMonHandle { rx, stop }`。线程先创建 `sysinfo::System`，调用一次 `refresh_cpu_usage()` 并等待 `MINIMUM_CPU_UPDATE_INTERVAL` 热身（sysinfo 需要两次刷新间隔才能算出有意义的 CPU 百分比）；主循环用 `Condvar::wait_timeout(1s)` 等待停止信号或一秒到期，醒来后刷新 CPU 与内存，读取 `global_cpu_usage()` 与 `used_memory()`/`total_memory()`，对 CPU 与内存都用 `SMOOTHING = 0.3` 做指数滑动平均（首次采样直接采用原始值），生成 `ResourceSample { cpu_percent, mem_used_bytes, mem_total_bytes }` 通过 mpsc 发给 UI，并调用 `ctx.request_repaint()` 主动唤醒界面刷新。采样线程不再使用 `10×100ms` 自旋，而是用条件变量真正睡眠，闲置时零 CPU；`SysMonHandle` 的 `Drop` 会置位停止标志并 `notify_one()`，让线程立刻退出，避免窗口隐藏或应用退出后残留线程。

**开机自启动。** `autostart::is_enabled()` / `set_enabled(enabled)`（`src/autostart.rs`）提供跨平台 facade，内部按平台分派。Windows 写入 `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` 下名为 `CLV3000` 的字符串值，内容是 `"<exe绝对路径>" --tray-only`（带引号防止路径含空格被拆参数），无需管理员权限；关闭时删除该值，值不存在也视为成功。macOS 写入 `~/Library/LaunchAgents/com.sgnetworks.clv3000.plist`，`ProgramArguments` 使用 `/usr/bin/open -a <bundle路径> --args --tray-only`，而不是直接 exec 裸二进制。原因是 LaunchAgent 的 `RunAtLoad` 可能在 WindowServer/NSStatusItem 尚未就绪时 early-spawn，直接 exec 不是经 Launch Services 启动的正规 GUI App，容易导致托盘图标创建失败且以 accessory 策略运行时既无托盘也无 Dock 图标；通过 `open -a` 让系统在用户会话就绪后把 App 作为正规 GUI App 拉起。启用时只写 plist 文件、**不调用 `launchctl load`**，避免用户刚勾选“开机自启动”就立刻在当前会话多开一个进程撞上单实例锁；macOS 登录时会自动加载 LaunchAgents 目录下的 plist。关闭时删除 plist 文件。其它开发平台用内存 `AtomicBool` 模拟，仅供设置页开关可点。

**系统托盘。** `tray::build(icon_rgba, icon_w, icon_h)`（`src/tray.rs`）使用 `tray-icon` 与 `muda` 创建托盘图标和菜单。菜单项固定为：`Show Main Window`、`Quick Scan`、`Optimize PC`、分隔线、`About`、`Quit`，并返回 `Tray { icon, ids }` 供生命周期路由比较菜单 ID；托盘图标 RGBA 来自内嵌品牌图 `icon_data::load_tray_icon(32)`，tooltip 为 “CLV3000 - Lightweight Security”。`Tray` 必须一直持有，Drop 后托盘图标会立即消失。托盘点击与菜单事件由 tray-icon/muda 的内部 channel 发出，`wakeup` 的转发线程阻塞等待并推入全局队列，再 `request_repaint` 唤醒主线程；Windows `--tray-only` 时 `main::wait_in_tray` 在 eframe 外直接运行消息循环消费这些事件，映射到 `InitialMode::ShowWindow` / `QuickScan` / `About`、`clv3000_plus::launch_or_open_releases()`（Optimize PC）或退出。双击托盘图标也映射为显示主窗口。

**Windows 资源管理器右键菜单。** `context_menu::is_enabled()` / `set_enabled(enabled)`（`src/context_menu.rs`）仅在 Windows 提供真实实现，其它平台 `set_enabled` 返回“不支持”。Windows 在 `HKEY_CURRENT_USER\Software\Classes\*\shell\CLV3000Scan`（任意文件）与 `HKEY_CURRENT_USER\Software\Classes\Directory\shell\CLV3000Scan`（文件夹）下注册菜单：默认值为显示文字 `Scan with CLV3000`，`Icon` 写 `"<exe>,-2"` 按资源 ID 2 引用简化托盘图标（避免使用主图标 `icon_app`），子键 `command` 默认值为 `"<exe>" --scan-path "%1"`；关闭时用 `RegDeleteTreeW` 递归删除两组键。这样用户右键任意文件或文件夹即可调用 CLV3000，若已有实例在运行，第二实例会通过 IPC 把路径转发给主实例（见 `ipc-lifecycle` 模块）。

**“Optimize PC”入口。** 托盘菜单里的 `Optimize PC` 不执行本地清理，而是调用 `src/clv3000_plus.rs` 的 `launch_or_open_releases()` 在浏览器打开项目发布/工具页面（具体 URL 由该模块维护）。它属于托盘菜单的外部跳转项，不在扫描或自动启动主链路里。

## 关键组件

下表列出本模块的核心组件、源码路径和职责。每一行都对应当前仓库中真实存在的文件。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `ResourceSample` | `src/sysmon.rs` | 一次 CPU/内存采样数据与 `mem_percent()` 计算 |
| `SysMonHandle` / `spawn` | `src/sysmon.rs` | 启动/停止 1Hz 采样线程，Condvar 等待与 Drop 清理，采样后请求重绘 |
| `autostart::is_enabled` / `set_enabled` | `src/autostart.rs` | 跨平台自启动开关；Windows 注册表、macOS LaunchAgent plist、其它 mock |
| `expected_command` / `plist` 生成逻辑 | `src/autostart.rs` | 构造带 `--tray-only` 的自启动命令或 `open -a <bundle>` LaunchAgent |
| `Tray` / `TrayMenuIds` / `tray::build` | `src/tray.rs` | 托盘图标与菜单项创建，返回菜单 ID 供生命周期处理 |
| `context_menu::is_enabled` / `set_enabled` | `src/context_menu.rs` | Windows HKCU 右键菜单注册/探测/删除；非 Windows 返回不支持 |
| `launch_or_open_releases` | `src/clv3000_plus.rs` | 托盘 Optimize PC 打开外部发布/工具页面 |
| 托盘/菜单事件队列与转发 | `src/wakeup.rs` | 将 tray-icon/muda 事件转入全局队列并唤醒 UI |
| 资源条与托盘图标数据 | `src/app/chrome.rs`、`src/icon_data.rs`、`src/widgets.rs` | 底部资源条渲染、托盘 PNG 解码与资源条组件 |

## 内部数据流

下面的流程图展示资源监控线程与 UI 的闭环，以及自启动/托盘/右键菜单三条平台集成交互。上半部分是周期采样展示，下半部分是用户开关与系统注册表/文件写入。

```mermaid
flowchart TD
    A["sysmon::spawn(ctx)"] --> B["后台线程：sysinfo 预热 CPU"]
    B --> C["Condvar::wait_timeout 1s 或停止通知"]
    C --> D["refresh_cpu_usage / refresh_memory"]
    D --> E["指数滑动平均 SMOOTHING=0.3"]
    E --> F["ResourceSample → mpsc 通道"]
    F --> G["ctx.request_repaint 唤醒 UI"]
    G --> H["App::run_logic 取最新采样 → chrome 底部资源条"]
    I["SysMonHandle Drop"] --> J["置位停止标志 + notify_one"]
    J --> C
    K["设置页切换自启动"] --> L["autostart::set_enabled"]
    L --> M{"平台"}
    M -->|"Windows"| N["HKCU Run 写入/删除值 CLV3000 = \"<exe>\" --tray-only"]
    M -->|"macOS"| O["写入/删除 ~/Library/LaunchAgents/com.sgnetworks.clv3000.plist"]
    M -->|"其它"| P["内存 AtomicBool mock"]
    Q["设置页切换右键菜单"] --> R["context_menu::set_enabled"]
    R -->|"Windows"| S["注册/删除 * 与 Directory 下的 CLV3000Scan 键"]
    R -->|"非 Windows"| T["返回 Not supported"]
    U["用户点击托盘"] --> V["tray-icon/muda 事件 → wakeup 转发线程"]
    V --> W["全局队列 + request_repaint"]
    W --> X["main::wait_in_tray 或 App::poll_tray 处理"]
    X --> Y["Show / QuickScan / About / Optimize PC / Quit"]
```

## 关键接口与扩展点

`sysmon::spawn(ctx) -> SysMonHandle` 的接口非常稳定：调用方只需持有 handle、在帧里 `try_recv` 读取最新采样；隐藏窗口时 `release_ui_resources` 会 `take()` 掉 handle 从而触发 Drop 停线程。新增资源指标（例如磁盘 IO）时，可以扩展 `ResourceSample` 并在采样循环里刷新，但要控制刷新开销和采样周期，避免每帧同步系统调用。

`autostart` 与 `context_menu` 的 facade 设计让设置页无需按平台分叉：调用统一返回 `bool`/`Result<(), String>`，失败由 UI Toast 呈现。新增平台集成（如 Linux 桌面自启动或 macOS 右键 Quick Action）应遵循同样模式：facade 保持统一签名，平台细节放 `#[cfg]` 子模块，非目标平台返回明确“不支持”而不是 panic。修改托盘菜单项时，要同步更新 `TrayMenuIds`、`main::wait_in_tray` 与 `App::poll_tray` 的事件路由，避免某个入口只在托盘循环外可用或反之。

## 与其他模块的协作

本模块依赖 `paths` 获取可执行文件路径与应用数据目录，依赖 `egui::Context` 请求重绘，依赖 `icon_data` 提供图标像素，依赖 `wakeup` 把托盘事件送入主线程，依赖 `config` 保存设置页开关的期望状态（自启动/右键菜单本身由系统注册表或 plist 表示，设置页启动时探测真实状态）。`app` 的 `App` 持有 `Option<Tray>` 与 `Option<SysMonHandle>`，`chrome.rs` 消费资源采样渲染底部条；`ipc-lifecycle` 的 `wait_in_tray` 直接读取托盘菜单 ID 并路由到启动模式；`context_menu` 注册的命令调用 `--scan-path`，最终由单实例转发和扫描模块处理。

## 在核心业务流程中的角色

在应用常驻流程中，托盘是窗口隐藏后的唯一入口：关闭主窗后 `App` 仍持有托盘，用户可从托盘显示主窗、发起闪电扫描、打开关于窗口或退出；系统托盘事件经 `wakeup` 唤醒帧循环，不需要轮询。在设置流程中，General tab 初始化时探测 `autostart::is_enabled()` 与 `context_menu::is_enabled()`，用户切换开关调用 `set_enabled`，失败 Toast 提示；自启动下次登录/开机生效，右键菜单立即生效。在资源展示流程中，sysmon 采样驱动底部资源条约 1Hz 刷新，窗口隐藏时采样线程随资源释放而停止，重新显示再启动。Windows 右键菜单触发的扫描请求会进入单实例转发链路，冷启动则为 `InitialMode::ScanPath` 直接扫描。

## 性能与可靠性注意事项

sysmon 使用 `Condvar::wait_timeout` 而不是忙等，线程生命周期与 `SysMonHandle` 绑定，隐藏/退出能快速停止；采样值做指数平滑是为了让系统级全局 CPU/内存读数不在 UI 上剧烈跳动，但会牺牲一点实时性。`tray::build` 失败不会让应用崩溃：`main` 打印错误并继续以无托盘模式运行；Windows 上如果 `--tray-only` 且托盘创建失败，`resolve_initial_mode` 回退到显示主窗口，避免无入口可唤回。

自启动写入需要特别小心平台语义：Windows 只写 HKCU 避免 UAC；macOS 只写 plist 不立刻 `launchctl load`，并构造 `open -a <bundle>` 而不是裸二进制；macOS 若无法从可执行路径推导 `.app` bundle 会返回明确错误，不写一个无效 plist。右键菜单只针对当前用户 HKCU Classes，卸载时递归删除 `CLV3000Scan` 键，非 Windows 设置页显示不支持。所有这些失败都以 `Result<(), String>` 交给设置页提示，符合“失败即降级、绝不 panic”的项目约定。
