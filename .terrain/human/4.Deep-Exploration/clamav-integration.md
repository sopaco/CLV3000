# clamav-integration 模块深度探索

## 这个模块在做什么

`clamav-integration` 模块是 CLV3000 与 ClamAV 之间的**定位、翻译与后勤部门**。CLV3000 自己不做特征匹配，它需要知道：便携包里的 `clamscan` 在哪里、系统中的 ClamAV 装在哪里、病毒库真实位于哪个目录、引擎和库的版本是什么、`freshclam` 应该带什么配置和 `--datadir` 才能更新成功、以及一次更新到底是真的下载了新库还是本来就最新。

它像一台“外接检验设备的转接头”：上层流程只说“扫描”或“更新病毒库”，本模块负责把便携 U 盘、macOS `.app` 包、`/usr/local/clamav` 系统安装、Homebrew PATH 安装、用户级 `~/.clamav` 等不同布局统一成明确的路径和命令。没有它，扫描引擎连“引擎在哪、库在哪”都不知道；病毒库页也无法给出可信的版本和更新状态。

## 核心机制

**便携优先的路径解析。** `paths::exe_dir()` 取当前可执行文件所在目录；`clamav_dir()` 在 Windows/普通目录下返回 `<exe>/clamav`，在 macOS 上若可执行文件位于 `.../Contents/MacOS/` 且上级是 `.../Contents/`，则优先返回 `.../Contents/Resources/clamav`（对应打包脚本把 ClamAV 放进 `.app` 资源目录的布局）。`clamscan_path()` 在 Windows 返回 `<clamav_dir>/clamscan.exe`；在 macOS 依次检查包内 `clamav/clamscan`、`/usr/local/clamav/bin/clamscan`，最后才回退到 PATH 上的 `"clamscan"`。`freshclam_path()` 采用同样的优先级。`clamscan_available()` / `freshclam_available()` 在 Windows 上只做路径存在判断，在 macOS 上还通过扫描 PATH 判断命令是否存在（不额外 spawn 进程），其它预览平台直接返回 `true` 交给 mock 引擎。

**病毒库目录解析。** `resolved_clamav_database_dir()` 的候选顺序是：`<clamav_dir>/database`（便携包）、macOS 的 `/usr/local/clamav/share/clamav`、用户目录 `~/.clamav`。关键在于**优先返回包含真实签名文件（`.cvd/.cld/.cud`）的目录**：开发机上的 `<exe>/clamav/database` 常常是空占位目录，不能因为它存在就覆盖用户已经下载好病毒库的 `~/.clamav`；当所有候选都没有签名文件时，才退回第一个存在的目录，方便 `freshclam` 联网拉取后写入；都不存在时返回 `None`。`paths::freshclam_config_path()` 在 macOS 上依次寻找“解析到的病毒库目录下的 `freshclam.conf`”、`/usr/local/clamav/etc/freshclam.conf`、包内 `<clamav_dir>/freshclam.conf`，因为 macOS 没有系统默认配置时 `freshclam` 会直接报 “Can't open/parse the config file”。

**版本查询。** `ClamAvInfo::gather()`（`src/clamav_info.rs`）返回引擎版本与数据库版本。实现通过执行 `clamscan -V` 并解析典型输出 `ClamAV 1.0.6/28901/Mon Jan 1 12:00:00 2024`：引擎版本取首段，数据库版本取第二段编号加括号日期。Windows 上设置 `CREATE_NO_WINDOW` 标志避免弹命令行窗口；macOS 上在解析到病毒库目录时追加 `-d <dir>`，否则 `clamscan -V` 常常只打印引擎版本而不带 daily 库编号与日期。若引擎不可用，则退回读取病毒库目录里的签名文件名摘要；`split_version` 把版本串拆成“编号 + 短日期（如 Oct 25, 2026）”供界面分两行显示，编号不加千分位以保持与 `clamscan -V` 输出一致。

**freshclam 更新与结果判定。** `src/app/freshclam.rs` 按平台提供 `run_freshclam()`。核心技巧是更新前后都计算 `database_signature(&db_dir)`：遍历目录中 `.cvd/.cld/.cud` 文件，按文件名排序，把 `name:size:mtime` 拼成稳定字符串。`freshclam` 即使在“已是最新”时也返回退出码 0，单看退出码会把“没有变化”误判为“更新成功”；比较更新前后签名才能区分 `UpdateOutcome::Updated` 与 `AlreadyUpToDate`。Windows 调用 `freshclam.exe --datadir=<dir>`，stdout 置空、stderr 保留以便失败时把镜像源/配置错误拼进错误信息，并用 `creation_flags(0x0800_0000)` 隐藏控制台窗口；macOS 调用 `--config-file <cfg>`（若找到）和 `--datadir=<dir>`，同时捕获 stdout/stderr 并将完整命令行、结果与输出追加写入 `/tmp/clv3000_freshclam.log`，解决 GUI 子进程环境与终端手敲环境不同导致难以复现的问题。开发预览平台不联网，睡眠 1200ms 后用原子计数器在 `Updated` / `AlreadyUpToDate` 间交替模拟。

**病毒库更新状态编排。** `VirusDbState`（`src/app/core/virus_db.rs`）负责把 `run_freshclam` 包进后台线程，用 `catch_unwind` 捕获 panic 并转成错误；维护 `updating` 防并发更新，保存 `db_version`/`engine_version` 查询结果，用 `EngineProbe` 缓存“引擎是否可用 + 详情目录”。自动检查 `maybe_auto_update` 在每次运行中只发起一次（`auto_check_done` 置位），是否自动检查由 `AppConfig.auto_update_definitions` 决定，默认开启，关闭后只能手动点更新。`AppCore::poll_background` 排空更新结果后刷新版本、清空引擎探测缓存、写 `last_update_check` 并保存配置；若结果是 `Updated` 且开启 `auto_scan_after_update`，再触发一次自动闪电扫描。

## 关键组件

下表列出本模块的核心文件、类型和职责。每一行都有明确文件路径，方便从“找不到引擎/更新失败”反查具体实现。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `exe_dir` / `clamav_dir` | `src/paths.rs` | 解析可执行文件目录与便携 ClamAV 目录；macOS 优先 `.app` 的 `Contents/Resources/clamav` |
| `clamscan_path` / `freshclam_path` | `src/paths.rs` | 按平台优先级定位扫描与更新可执行文件 |
| `resolved_clamav_database_dir` | `src/paths.rs` | 在便携、系统、用户级目录中优先选择含签名文件的病毒库目录 |
| `freshclam_config_path` | `src/paths.rs` | 在 macOS 上查找可用的 `freshclam.conf` 候选路径 |
| `ClamAvInfo` / `split_version` | `src/clamav_info.rs` | 调 `clamscan -V`（必要时带 `-d`）并解析引擎/库版本；引擎缺失时退化为签名文件摘要 |
| `run_freshclam` | `src/app/freshclam.rs` | 平台分派的 freshclam 调用、数据库签名前后比对、错误信息整理、macOS 调试日志 |
| `database_signature` | `src/app/freshclam.rs` | 对 `.cvd/.cld/.cud` 的 `name:size:mtime` 生成签名，判断是否真正更新 |
| `VirusDbState` / `UpdateOutcome` | `src/app/core/virus_db.rs` | 更新状态机、版本异步刷新、引擎探测缓存、自动检查去重 |
| 应用数据与配置路径 | `src/paths.rs` | `app_data_dir`、`config_file_path`、`quarantine_dir` 及目录创建工具 |

## 内部数据流

下面的流程图展示从“打开病毒库页/启动应用”到“定位引擎与库、查询版本、更新病毒库”的链路。它是一条“先确认设备在哪，再确认配方版本，最后去取新配方”的后勤流程。

```mermaid
flowchart TD
    A["启动自动检查 / 病毒库页刷新"] --> B["paths::clamscan_available / freshclam_available"]
    B --> C{"引擎是否存在"}
    C -->|"否"| D["ClamAvInfo 退化展示缺失信息与库文件摘要"]
    C -->|"是"| E["paths::resolved_clamav_database_dir"]
    E --> F["ClamAvInfo::gather 调 clamscan -V 解析版本"]
    F --> G["VirusDbState 异步回填 engine_version / db_version"]
    A --> H["run_freshclam 后台线程"]
    H --> I["database_signature 计算更新前签名"]
    I --> J["spawn freshclam（Windows --datadir / macOS --config-file + --datadir）"]
    J --> K["退出成功?"]
    K -->|"否"| L["返回 Err（含 stderr / 调试日志）"]
    K -->|"是"| M["database_signature 计算更新后签名"]
    M --> N{"签名变化?"}
    N -->|"是"| O["Ok(Updated)"]
    N -->|"否"| P["Ok(AlreadyUpToDate)"]
    O --> Q["AppCore 刷新版本、写 last_update_check、Toast、可选触发自动扫描"]
    P --> Q
    L --> R["Toast 提示 Database update failed"]
```

## 关键接口与扩展点

本模块对外主要暴露路径查询函数、`ClamAvInfo::gather`、`run_freshclam`（crate 内可见）和 `VirusDbState` 方法。新增平台布局时，主要修改 `paths.rs` 的候选列表与可用性判断；新增更新方式时，在 `freshclam.rs` 增加平台分派或参数拼装；若未来支持 ClamAV 版本更新下载（而不只是调用系统/便携 freshclam），应在 `VirusDbState` 增加新的 `UpdateOutcome` 分支并保持“配置保存由 `AppCore` 收口”的分工。

扩展时需要保持三条约定：其一，路径解析始终以可执行文件为基准并优先便携目录，保证 U 盘与安装版共用一套代码；其二，任何病毒库目录选择都要考虑空占位目录与用户级目录的优先级，不能因为目录存在就把用户真实库目录盖掉；其三，更新结果必须来自可验证的状态变化，不依赖退出码猜测。

## 与其他模块的协作

`clamav-integration` 被 `scan` 用于确定 `clamscan` 路径与 `--database=` 参数，被 `cache` 用于计算 `db_revision`，被 `app` 的病毒库页与 `AppCore` 用于更新和版本展示，被关于窗口用于展示引擎/库版本；它依赖 `config` 保存上次检查时间和自动更新/更新后扫描开关，依赖 `time` 生成本地时间戳。它与 `ai-audit` 没有直接编译依赖，但 `AppCore::ai_environment` 会把 `VirusDbState` 中的引擎/库版本和上次更新时间注入给 AI 作为环境上下文。

## 在核心业务流程中的角色

在扫描流程中，`engine::run` 启动前调用 `clamscan_available`，不存在时发出 `ScanEvent::Error` 并结束；存在时把 `resolved_clamav_database_dir` 传给 `--database=`，并把同一个目录传给 `ScanCache::open` 计算 `db_revision`。在病毒库更新流程中，`VirusDbState` 负责后台执行与结果回传，`AppCore` 负责刷新版本、保存配置、Toast 以及可选的更新后自动扫描。在关于页与 Dashboard 中，`ClamAvInfo` 提供版本展示，帮助用户确认当前特征库是否过期。

## 性能与失败处理

路径与可用性检查尽量使用文件是否存在与 PATH 目录遍历，不额外启动子进程；`clamscan -V` 查询异步执行，避免阻塞 UI 帧；版本查询有 `version_rx` 防重入（正在查询时再次调用直接返回）；`EngineProbe` 缓存“可用性与目录”直到更新完成才失效。失败处理方面，引擎缺失、freshclam 缺失、配置文件缺失、网络失败、子进程 panic 都转为错误返回值，由 `VirusDbState` / `AppCore` 转成 Toast 或界面提示；更新失败不会删除已有病毒库，也不会把状态误报为成功。
