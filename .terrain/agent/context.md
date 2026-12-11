---
type: agent_context
project: clv3000
title: Agent Architecture Context
source: .
---

## 项目概览

CLV3000 是一个 Rust 编写的**系统级安全防护**开源免费桌面应用，以 ClamAV 为检测引擎，面向 Linux（Debian/Ubuntu 为主，兼容非 systemd 环境的降级路径）。具备驱动级高性能实时监控、闪电杀毒、全盘杀毒、家庭网络净化，检出后支持隔离、还原、删除、忽略与 SecureNet DNS 过滤。

关键约束：

- **进程分离是硬约束**：GUI 不直接执行任何 ClamAV 操作，全部由常驻代理 `clv3000-agent` 通过 Unix socket IPC 完成；GUI 关闭后防护与定时调度必须继续生效。
- **不允许「假干净」**：超过大小上限、读不到的文件必须计为 `skipped` / `incomplete`，不得静默报 OK。
- **低端机友好**：release 用 `opt-level="s"` + `lto` + `panic=abort` + `strip`，缓存有容量与 TTL 上限。
- 不捆绑 ClamAV 二进制，优先使用 apt 安装的发行版包。

## 架构设计

两个可执行目标共用同一个库 crate（`src/lib.rs`），形成「GUI 客户端 + 特权代理」的经典双进程分层。

| 容器 | 职责 | 入口 |
|---|---|---|
| `clv3000`（GUI） | eframe/egui 渲染与交互、单实例转发、只读镜像代理状态 | `src/main.rs` → `src/app/app_shell.rs` |
| `clv3000-agent`（代理） | **唯一**拥有 clamscan/freshclam/clamd/clamonacc、自动扫描与自动更新调度、实时检出处置 | `src/bin/clv3000-agent.rs` → `src/agent.rs::run` |
| 共享 lib | 配置、路径、扫描编排、缓存、隔离、系统集成 | `src/lib.rs` |

分层（自上而下）：

- **表现层** `src/app/`：`app_shell.rs`（`App` 与 `eframe::App` 实现）、`chrome.rs`（无边框自绘标题栏与缩放手柄）、`pages/`（Dashboard / Scan / VirusDb / SecureNet / History 页面渲染）、`settings.rs`（设置页）、`core/`（跨帧业务状态 `AppCore` 与各页子状态）、`events.rs`（转发请求消费）。
- **领域服务层** `src/scan/`（引擎适配 + 目标枚举 + 缓存）、`src/realtime.rs`、`src/quarantine.rs`、`src/securenet.rs`、`src/freshclam.rs`、`src/auto_scan.rs`。
- **平台集成层** `src/paths.rs`、`src/config.rs`、`src/system_setup.rs`、`src/realtime_service.rs`、`src/autostart.rs`、`src/single_instance.rs`、`src/wakeup.rs`、`src/notify.rs`、`src/sysmon.rs`。
- **IPC 层** `src/agent.rs`（协议 + 服务端）/ `src/agent_client.rs`（客户端 + 订阅线程）。

主要依赖方向：`app/*` → `agent_client` / `realtime_view` / `config` / `sysmon`；`agent` → `scan` / `realtime` / `freshclam` / `quarantine` / `auto_scan` / `config`；`scan` → `paths` / `config` / `cache`。GUI 与代理之间**无共享内存**，只有 socket 上逐行 JSON。

## 模块地图

| 模块 | 职责 | 主要路径 |
|---|---|---|
| 代理与 IPC 协议 | `Request`/`Response`/`AgentEvent`、socket 服务端、心跳、订阅推送 | `src/agent.rs`, `src/agent_client.rs`, `src/bin/clv3000-agent.rs` |
| 扫描引擎适配 | 一次性 spawn `clamscan`（`--file-list` 临时文件、`-v --stdout`）、看门狗取消、clamd 后端选择 | `src/scan/engine.rs`, `src/scan/clamd.rs` |
| 扫描目标枚举 | 闪电扫描读 `/proc/<pid>/{exe,maps}`
 按 inode 去重；全盘扫描按挂载表 + 风险类型过滤并边遍历边写盘 | `src/scan/quick_scan.rs`, `src/scan/full_scan.rs` |
| 文件基因缓存 | BLAKE3 内容哈希 → 上次结果；绑定 `db_revision` + TTL + LRU 上限；路径索引加速 | `src/scan/cache.rs` |
| 实时防护 | `clamonacc` 生命周期（`pkexec` 或 systemd unit）、fanotify 特权的现实约束、快照与去重键 | `src/realtime.rs`, `src/realtime_service.rs`, `src/realtime_view.rs`, `src/ftsfix.c` |
| GUI 壳与状态 | `App` 装配、`AppCore` 跨帧状态、代理事件分发、托盘/转发的等价处理、Toast | `src/app/app_shell.rs`, `src/app/core/`, `src/app/events.rs` |
| GUI 页面与设置 | 五大页面渲染、设置页分 tab、历史展开、窗口尺寸持久化 | `src/app/pages/`, `src/app/settings.rs`, `src/app/chrome.rs` |
| 配置与路径 | `config.toml` 读写与 `flock` 跨进程锁、历史记录上限、XDG 目录解析 | `src/config.rs`, `src/paths.rs`, `src/localtime.rs` |
| 威胁处置 | 隔离区搬移（blake3 命名）、还原、永久删除、失败可回退 | `src/quarantine.rs` |
| 病毒库与系统依赖 | `freshclam` 提权执行与服务避让、apt 安装引导、组件探测 | `src/freshclam.rs`, `src/system_setup.rs`, `src/clamav_info.rs` |
| SecureNet | `/etc/resolv.conf` 三档预设读写、备份与恢复、提权方案 `CommandPlan` | `src/securenet.rs`, `src/app/core/securenet.rs` |
| 平台集成与 UI 基建 | XDG 自启动、单实例 socket、事件驱动重绘、桌面通知、资源采样、主题/图标/控件 | `src/autostart.rs`, `src/single_instance.rs`, `src/wakeup.rs`, `src/notify.rs`, `src/sysmon.rs`, `src/theme.rs`, `src/widgets.rs`, `src/icons.rs`, `src/cli.rs` |

## 核心流程

### 1. 手动闪电扫描

1. 用户在扫描页点 Start，`AppCore` 通过 `agent_client::request_scan` 发送 `Request::StartScan{kind: Quick, trigger, ...}`；若代理不可达，先 `ensure_running()` 尝试拉起同目录 `clv3000-agent`。
2. 代理在后台线程起 `quick_scan::run`：`snapshot_pids()` 快照全部 PID，逐个读 `/proc/<pid>/exe` 与 `maps`，以 `(st_dev, st_ino)` 去重（防止 snap 多路径重复扫描），先算出确切总数以便 UI 画进度环。
3. 路径列表交给 `engine::run`：按 `DatabaseProfile` 选病毒库文件，通过 `--file-list=<临时文件>` 一次性提交 `clamscan`（或走 `clamdscan` 加速）。
4. `-v --stdout` 的每行输出被解析为 `ScanEvent::{Progress, Threat, Incomplete, Skipped}`，经 `tx` 回到代理主循环。
5. 代理把 `ScanEvent` 转成 `AgentEvent` 推给所有订阅者；GUI 侧 `poll_background` 消费并刷新 `ScanPageState`，同时 `wakeup::wake()` 触发重绘。
6. 扫描结束写 `ScanRecord` 进 `config.toml`（含 `threats_found` / `unresolved` / `cancelled` 等），用户按 `ScanAction`（Quarantine / Delete / Report）处置。

### 2. 全盘扫描与取消/暂停

1. `full_scan::run` 解析挂载表，启动盘固定为 `/`，可移动盘从 `/proc/self/mounts` 识别，剪掉网络挂载与内核虚拟文件系统。
2. walk 阶段用 `WalkListWriter` **边发现边追加写临时文件**，内存只保留计数器；每累计约 100 个文件上报一次 `WalkProgress`。
3. walk 完成后 `engine` 读回路径列表，分块给多个 worker 做预筛与缓存查询，命中者直接复用结果，未命中者入批扫描。
4. 取消：GUI 发 `CancelScan`，代理置位 `CancelFlag`，看门狗线程 kill 子进程，stdout 管道关闭后读取循环自然退出；暂停/恢复用 `SIGSTOP` / `SIGCONT`。

### 3. 实时防护启动与检出处置

1. 用户在设置页启用：GUI 发 `Request::Realtime{action: Start}`；代理 `RealtimeManager` 先做环境预检（`clamonacc` 与系统 `clamd` 是否安装、polkit 是否可用）。
2. systemd 可用时走 `realtime_service`：写入 unit 与配置到 `/etc/clv3000`（root 拥有、用户只读）、日志到 `/var/log/clv3000`，参数以 base64 传递避免 root shell 解释路径；不可用时退回 `pkexec` 逐次拉起 `clamonacc`。
3. 代理后台 worker 独占子进程与日志游标，定期（5s）刷新挂载表以发现新插入的 U 盘；状态机 `NotInstalled / Unavailable / Off / Starting / Running / Degraded / Failed` 通过快照推送 GUI。
4. 检出上报后代理执行 `handle_detection`：按 `path|virus` 去重键入库（写历史 `ScanRecord` 风格的实时条目）、按配置隔离并 `notify::send` 通知（正文只含计数，不带路径/病毒名）。

### 4. 病毒库更新与自动调度

1. 代理启动 30s 后首次检查更新，此后每 24h 一次；**启动失败**（如未装 freshclam）改为 1h 重试，避免用户装好后白等一天。
2. `freshclam::run_freshclam` 先记录数据库目录签名，检测 `clamav-freshclam.service` 是否活跃——活跃则先停服务、同步执行 freshclam、再拉起，避免抢 `/var/lib/clamav` 锁；apt 版需 `pkexec` 提权。
3. 用跑前/跑后目录签名比对区分 `Updated` 与 `AlreadyUpToDate`（freshclam 在「已是最新」时也返回 0）。
4. 更新成功后 `db_revision` 变化，`scan/cache.rs` 中所有旧条目自动按未命中处理，保证新签名能重新判定旧缓存为干净的文件。
5. `auto_scan::AutoScanState::due` 依据配置决定开机扫描/定时扫描，`mark_started` 记录，触发来源写入 `ScanTrigger` 使历史可审计。

## 技术选型

- **语言/构建**：Rust `edition = "2024"`，`version 0.7.8`；`build.rs` 在 Linux 上用系统 `cc` 编译 `src/ftsfix.c` 为 `libclv3000_ftsfix.so`（`has_ftsfix` cfg），失败降级不阻断构建。
- **GUI**：`eframe 0.36.1`（`glow` 后端，显式启用 `x11` + `wayland`）、`egui 0.36.1`；无原生标题栏，边框热区自绘；`image 0.25`（仅 png）加载图标。
- **序列化/配置**：`serde` + `serde_json`（IPC 逐行 JSON）、`toml 1.1`（`config.toml`，新增字段一律 `#[serde(default)]` 保兼容）。
- **文件遍历/哈希**：`walkdir 2.5`、`blake3 1`（内容哈希「文件基因」、隔离文件名）。
- **系统信息**：`sysinfo 0.39.6`（CPU/内存采样）、`libc`（`localtime_r` 等）、`directories 6`（XDG 目录）。
- **测试**：`egui_kittest 0.36.1`（`snapshot` 特性）做无头 UI 渲染与视觉回归，CPU 光栅化，不进 release。
- **发布/分发**：`packaging/build-deb.sh` 生成 `.deb`；release profile 体积优先（`opt-level="s"`、`lto=true`、`codegen-units=1`、`panic="abort"`、`strip=true`）。
- **外部程序**：ClamAV 全家桶（`clamscan` / `freshclam` / `clamd` / `clamdscan` / `clamonacc`）、`pkexec`、`systemctl`、`apt-get`、`notify-send`。

## 系统边界

| 边界 | 交互方式 | 信任与约束 |
|---|---|---|
| ClamAV 引擎 | 子进程 `clamscan`（临时 file-list）、本地 socket `clamdscan` | clamscan stdout 是**不可信输入**，解析失败不得升级为「干净」结论 |
| system clamd | `clamonacc` 必须连系统 clamd（`OnAccessExcludeUname` 需 daemon 与用户不同 uid） | 不用发行版默认配置扫描——其 `MaxFileSize` 过低会导致超限文件直接报 OK |
| root 特权 | `pkexec` / systemd unit（`/etc/clv3000` 配置、`/var/log/clv3000` 日志） | 用户可写的 `~/.config/CLV3000/config.toml` 仅为「意图」，须经 polkit 授权后才落 `/etc`；参数 base64 传递防注入 |
| 文件系统 | `/proc/<pid>/{exe,maps}`、`/proc/self/mounts`、`/etc/resolv.conf` | 受保护进程路径在枚举阶段即跳过，不计入 incomplete；写 `/etc/resolv.conf` 前备份为 `.clv3000.bak` |
| 包管理/服务 | `apt-get` 安装 `clamav` / `clamav-freshclam` / `clamav-daemon`；`systemctl` 停起 `clamav-freshclam` | 缺什么装什么，不整包重装；`/var/lib/clamav` 锁冲突靠先停服务规避 |
| 桌面集成 | XDG autostart `~/.config/autostart/clv3000-agent.desktop`、`notify-send` | 自启动的是代理而非 GUI；通知失败完全静默，正文不含路径/病毒名 |
| 本地持久化 | `~/.config/CLV3000/{config.toml, scan_cache.tsv, scan_cache_paths.tsv, scan_cache_deep.tsv, agent.log, agent.pid}`、`clv3000.sock`；运行时目录 `agent.sock` | GUI 与代理都会整文件写 config，用 `flock`（`config.lock`）串行化；socket 放运行时目录以规避 108 字节路径上限 |
| 浏览器/GUI 会话 | 无 `DISPLAY` / `WAYLAND_DISPLAY` 时不发通知 | 通知为附加反馈，永不阻塞扫描主流程 |

## 代码映射索引

| 概念 | 位置 | 说明 |
|---|---|---|
| 双进程边界声明 | `src/lib.rs:1`, `src/main.rs:1`, `src/agent.rs:1` | 三处模块文档共同定义「谁拥有 ClamAV」 |
| IPC 协议定义 | `src/agent.rs`（`Request` / `Response` / `AgentEvent` / `RealtimeAction`） | 逐行 JSON，订阅连接长驻 |
| 代理主循环与调度常量 | `src/agent.rs`（`IDLE_TICK` / `SCAN_TICK` / `AUTO_UPDATE_INTERVAL`） | 扫描中缩短 tick 以推快进度 |
| GUI 客户端 | `src/agent_client.rs` | `send` 5s 读超时；订阅连接**不设**读超时 |
| 扫描事件类型 | `src/scan/mod.rs`（`ScanKind` / `ScanTrigger` / `IncompleteReason` / `Threat`） | `Inaccessible` 可重试、`TooLarge` 不可重试 |
| 引擎调用与取消看门狗 | `src/scan/engine.rs` | 一次 spawn + `--file-list`；`--scan-elf=yes`、`--scan-pe=no` |
| 病毒库档位 | `src/config.rs`（`DatabaseProfile`: `Daily` / `Full` / `Bytecode`） | 仅作用于按需扫描，不影响系统 clamd |
| 处置动作 | `src/config.rs`（`ScanAction`: `Quarantine` / `Delete` / `Report`） | 仅对用户主动发起的扫描生效 |
| 缓存键与失效 | `src/scan/cache.rs`（`db_revision` + `TTL_SECS` + `MAX_ENTRIES`） | 库版本变化即全量失效 |
| 隔离命名规则 | `src/quarantine.rs`（`quarantine_file`） | `blake3(路径+时间戳)` 前 16 位 + `.quarantined`，不保留原扩展名 |
| 实时状态机 | `src/realtime.rs`（`Status`） | `Degraded` 与 `Failed` 必须区分，避免误清用户授权 |
| systemd 单元与安全边界 | `src/realtime_service.rs`（`SERVICE_NAME`, `unit_text`, `install_script`） | 配置/日志落 `/etc/clv3000`、`/var/log/clv3000` |
| fts 兼容垫片 | `src/ftsfix.c`, `build.rs` | 修正 glibc ≥ 2.44 `fts_children()` 语义导致的 clamonacc 目录树失效 |
| 路径解析 | `src/paths.rs`（`clamscan_path` / `agent_socket` / `app_data_dir` / `quarantine_dir`） | `<exe>/clamav/` 便携布局优先于 PATH 兜底 |
| 单实例与请求转发 | `src/single_instance.rs`, `src/cli.rs`, `src/wakeup.rs` | `--scan-path` / `--show` 经 `clv3000.sock` 转发 |
| 页面与状态骨架 | `src/app/mod.rs`（`Page`）、`src/app/core/mod.rs`（`AppCore`）、`src/app/pages/` | 状态跨帧保留，切页不丢 |
