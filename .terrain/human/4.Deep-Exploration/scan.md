# scan 模块深度探索

## 这个模块在做什么

`scan` 模块是 CLV3000 的**发动机舱**：它决定扫描哪些文件、怎样把工作交给 ClamAV、怎样把 `clamscan` 的文本输出翻译成 UI 能理解的逐文件事件，以及如何让扫描可取消、可进度化、可缓存。它不实现病毒检测本身，而是把 ClamAV 的特征匹配能力编排成一条稳定、可解释、对用户界面友好的流水线。

它可以类比成一座**自动化检验流水线**：上游 `quick_scan` / `full_scan` 是采样员，负责把要检查的样本（路径）送进流水线；`prescan` 是前置分诊，先查既往报告（内容缓存）和可信证明（代码签名），能免检的直接贴“干净”标签；剩下的样本被批量装进一个 `--file-list` 托盘，只启动一次 `clamscan` 检测仪；检测仪逐行吐出结果，由解析器翻译成 `ScanningFile` / `FileScanned` 事件送回前台；取消按钮启动看门狗，直接终止检测仪；结束时把新结论写回缓存。整条线的核心是“只启动一次引擎、但让用户看到逐文件进度”。

## 核心机制

**统一事件协议。** `ScanEvent`（`src/scan/mod.rs`）是后台扫描线程发往 UI 的类型化消息，包含：`Enumerating`（闪电扫描枚举进程进度）、`ScanStarted { total }`（枚举/遍历结束、即将/正在扫描）、`WalkProgress { files_found }`（全盘遍历中发现的可扫文件数）、`EngineLoading { remaining }`（引擎已启动、病毒库加载中）、`ScanningFile { path }`（`clamscan -v` 的 `Scanning <path>` 行）、`FileScanned { path, infected }`（单文件结果）、`Finished { scanned, elapsed, cancelled }` 与 `Error(String)`（引擎不可用/启动失败，不中断已展示结果）。`PathSource` 区分 `InMemory(Vec<PathBuf>)`（闪电枚举结果）与 `File { path, count }`（全盘流式清单临时文件）；`CancelFlag = Arc<AtomicBool>` 供 UI 设置取消；`Threat { path, virus_name }` 记录检出项。`ScanTrigger` 记录 Manual / Boot / Scheduled / AfterUpdate / Custom 供历史审计。

**平台分派与共享管线。** `engine::run(source, tx, cancel)` 是阻塞函数，调用者必须在后台线程运行它。Windows/macOS 走 `real::run`，其它开发预览平台走 `mock::run`（按相同接口模拟扫描过程，方便 Linux 开发机预览 UI）。`real` 模块里的编排完全跨平台共享：可用性检查、空列表短路、加载路径源、打开缓存、预筛、决定是否需要 clamscan、单次批量调用、事件解析、收尾写缓存。平台差异只集中在启动 `clamscan` 的参数与进程属性：Windows 调 `clamscan.exe`，设置 `CREATE_NO_WINDOW` 避免黑框，并开 `--scan-pe=yes`；macOS 调 `clamscan`（包内 / `/usr/local/clamav/bin` / PATH），`--scan-pe=no`（macOS 无 PE，Mach-O 由 ClamAV 单独解析）；其它平台 mock。

**一次批量 spawn 与参数收敛。** `run_clamscan_batch` 把待扫路径写入临时文件清单，只启动一次 `clamscan`：使用 `--no-summary -v --stdout --file-list=<tmp>`，解析到病毒库目录时显式传 `--database=<dir>`（不依赖 clamscan 编译期默认目录）。为了速度与可预期性，扫描参数关闭了 ELF/归档/邮件/PDF/HTML/XML/SWF/HWP3/OneNote/图片/钓鱼/字节码/PUA 等非目标类型或高开销检测，并设置 `--max-filesize=100M`、`--max-scansize=200M`、`--max-scantime=5000`（毫秒级上限），把引擎火力集中在可执行文件上。这与产品定位一致：CLV3000 不是归档扫描器，目标是快速检查正在运行或磁盘上的可执行代码。`stdout` 逐行读取，`Scanning:` 行发 `ScanningFile`，`: OK` / `: <virus> FOUND` 行发 `FileScanned`；错误输出被收集用于 `Error` 事件或诊断。若引擎返回“无法扫描/不可处理”类判决，该结果不会写入缓存，避免把未能真正检查的文件缓存成干净。

**并行预筛与缓存。** `prescan` 在打开缓存、取只读 `CacheSnapshot` 后对路径分片并行处理：最多 8 个 worker（`PRESCAN_MAX_WORKERS`），每个 worker 至少处理 32 个文件（`PRESCAN_MIN_FILES_PER_WORKER`），列表很小时自动退化为顺序执行。对每个文件，先发 `ScanningFile` 让进度看起来连续，再取 metadata；超过 `CACHE_SKIP_SIZE = 64MB` 的文件跳过缓存哈希但仍交给 ClamAV；否则先 `quick_hash(path, size, mtime)` 尝试复用旧内容哈希，未命中才 `file_hash` 计算 blake3 并把 `PathHash` 攒在本地。拿到哈希后 `CacheSnapshot::lookup(hash)` 检查修订号与 TTL，命中则直接发 `FileScanned`（不启动引擎），未命中再查可信代码签名预筛 `authenticode::is_trusted_signed`（默认 `ENABLE = true`：Windows 对 PE 后缀用 `WinVerifyTrust` 校验嵌入签名与目录签名，不做吊销检查；macOS 对 Mach-O 用 `codesign --verify` 校验代码签名），可信签名通过则直接判为 clean 并把 `Verdict` 攒在本地。所有 worker 结束后主线程把 `CacheWrite` 批量写回真正的 `ScanCache`，再进入批量 clamscan；若预筛后没有任何剩余文件，直接 `finish_scan` 跳过 spawn 与病毒库加载。

**闪电扫描枚举。** `quick_scan::run` 的目标是收集当前运行中的代码路径：Windows 通过 Toolhelp32 枚举进程 PID 及每个进程加载的模块路径（DLL/EXE 等）；macOS 使用 sysinfo 获取运行进程的可执行文件路径；其它开发目标用 mock 进程列表（例如 342 个模拟进程）驱动 UI 进度。枚举去重后发出 `ScanEvent::Enumerating` 与 `ScanStarted { total: Some(n) }`，把路径以 `PathSource::InMemory` 交给 `engine::run`。它的优势是快且直击“当前活跃威胁面”，覆盖范围则限于运行中进程及其加载模块，不替代全盘扫描。

**全盘扫描枚举。** `full_scan::run` 先确定扫描根：Windows 通过本地驱动器检测固定盘，并按 `AppConfig.scan_removable_drives` 决定是否包含可移动盘；macOS 扫描 `/` 并按配置追加 `/Volumes/*` 卷。遍历使用 `walkdir` 并跳过符号链接、自身以及大量噪声目录（macOS 上包括 `/System/Volumes`、`/private/var/vm`、`/private/var/folders`、`/.Spotlight-V100`、`/net`、`/Network`、`/home`、各类缓存/日志/数据库、`DerivedData`、`.git` 等）；Windows 只收集可执行扩展名白名单（`exe`、`dll`、`sys`、`scr`、`com`、`cpl`、`ocx`、`drv`），macOS 用 `is_macho_file` / `is_collectable_macho` 判断 Mach-O 魔数并读取文件头 `filetype`，只保留 `MH_EXECUTE`、`MH_DYLIB`、`MH_BUNDLE`，丢弃大量不可独立执行的 `.o` 目标文件。遍历通过 `WalkListWriter` 把路径流式写入临时文件，每发现 100 个文件发一次 `WalkProgress`，walk 期间只在内存保留计数器；walk 完成后发 `ScanStarted { total }` 并以 `PathSource::File { path, count }` 交给引擎。`engine::load_path_source` 在遍历结束后一次性读回清单并删除临时文件，因为此时预筛需要把路径分片给 worker，读的是刚写完的本地热文件，与“walk 期间攒巨大 Vec”性质不同。

**单路径与目标构建。** `full_scan::run_single_target` 处理 `--scan-path`、右键菜单转发和界面自定义目标：目标是文件时直接作为单文件任务（不经过全盘扩展名/魔数筛选，确保用户明确指定的文件一定会被扫）；目标是目录时走单目录遍历（仍应用剪枝与可执行筛选）。单路径扫描同样进入 `engine::run`，并在 UI 状态里记录 `target` 与 `ScanTrigger::Custom`。

**取消与安全收尾。** `ScanResult` 的调用方通过 `CancelFlag` 取消；`run_clamscan_batch` 启动一个看门狗线程轮询取消标志，置位后终止子进程，stdout 管道关闭后读取循环自然退出。`finish_scan` 发送 `Finished` 事件，并在完成后用后台线程保存缓存（避免缓存压缩写盘阻塞 UI 收尾）；取消、空列表、引擎缺失等路径都保证最终发出 `Finished`，让 UI 状态机不会卡在 Scanning。引擎缺失时先发 `Error("Scan engine not found: ...")` 再发 `Finished(scanned=0)`。

## 关键组件

下表列出 scan 模块的核心组件与文件路径。每一行都对应实际源码入口，便于从“为什么没扫某个文件/为什么进度不动”反查。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `ScanEvent` / `PathSource` / `Threat` / `ScanTrigger` / `CancelFlag` | `src/scan/mod.rs` | 扫描事件协议、路径来源、威胁与触发来源类型、取消标志与取消标志构造 |
| `engine::run` | `src/scan/engine.rs` | 扫描编排入口：可用性检查、加载源、缓存、预筛、必要时批量 clamscan、收尾 |
| `prescan` / `prescan_one` / `CacheWrite` | `src/scan/engine.rs` | 并行预筛 worker 分片、单文件缓存/签名判定、本地写回记录 |
| `run_clamscan_batch` / `load_path_source` | `src/scan/engine.rs` | 单次 `clamscan` 启动、临时 file-list、stdout 解析、取消看门狗；路径源读回与临时文件清理 |
| `finish_scan` / `apply_scan_flags` | `src/scan/engine.rs` | 发送 Finished、异步保存缓存、扫描参数/平台 flags 设置 |
| `quick_scan::run` 与进程枚举 | `src/scan/quick_scan.rs` | 闪电扫描：Windows Toolhelp32、macOS sysinfo、其它 mock 进程；枚举事件与去重 |
| `full_scan::run` / `run_single_target` / `WalkListWriter` | `src/scan/full_scan.rs` | 全盘/目录遍历、驱动器/卷选择、剪枝与可执行筛选、流式路径清单与 WalkProgress |
| `is_macho_file` / `is_collectable_macho` | `src/scan/mod.rs` | 共享 Mach-O 魔数判断与可收集 `filetype`（EXECUTE/DYLIB/BUNDLE）筛选 |
| `is_trusted_signed` / `ENABLE` | `src/scan/authenticode.rs` | Windows `WinVerifyTrust` 与 macOS `codesign --verify` 可信签名预筛 |
| `ScanCache` / `CacheSnapshot` | `src/scan/cache.rs` | 内容哈希缓存、路径戳、修订号/TTL 失效与 TSV 持久化 |

## 内部数据流

下面的流程图把一次扫描从路径来源到事件结束的完整链路串起来，并标出缓存/签名命中的短路分支与取消看门狗。它像“样本进分诊台，有旧报告或免检证明的直接贴标签，其余进检测仪批量化验”的流水线。

```mermaid
flowchart TD
    A["PathSource: InMemory / File"] --> B["engine::run"]
    B --> C{"clamscan_available?"}
    C -->|"否"| D["发 ScanEvent::Error 与 Finished(0)"]
    C -->|"是"| E["load_path_source 读回路径并删临时清单"]
    E --> F["ScanCache::open 计算 db_revision 并取 CacheSnapshot"]
    F --> G["prescan 并行分片（最多 8 worker，每 worker ≥32 文件）"]
    G --> H["prescan_one 单文件"]
    H --> I{"metadata 可读且 size ≤64MB?"}
    I -->|"否"| J["NeedsScan { hash: None }"]
    I -->|"是"| K["CacheSnapshot::quick_hash(path, size, mtime)"]
    K -->|"命中"| L["CacheSnapshot::lookup(hash)"]
    K -->|"未命中"| M["file_hash 读文件算 blake3<br/>本地记录 PathHash"]
    M --> L
    L -->|"命中"| N["发 FileScanned(infected=None) 并计数"]
    L -->|"未命中"| O["authenticode::is_trusted_signed 可信签名?"]
    O -->|"是"| P["本地记录 Verdict=clean，发 FileScanned 并计数"]
    O -->|"否"| Q["加入 to_scan；有哈希则记住 hash_by_path"]
    J --> Q
    N --> R{"to_scan 为空?"}
    P --> R
    Q --> R
    R -->|"是"| S["finish_scan：发 Finished，异步保存缓存"]
    R -->|"否"| T["run_clamscan_batch 写 --file-list 临时文件"]
    T --> U["spawn 一次 clamscan<br/>--no-summary -v --stdout --file-list --database"]
    U --> V["看门狗轮询 CancelFlag，置位则 kill 子进程"]
    U --> W["逐行解析 stdout：Scanning → ScanningFile；OK/FOUND → FileScanned"]
    W --> X["结果写回 Cache（不可扫描判决不缓存）"]
    X --> S
```

## 关键接口与扩展点

对外核心接口是 `engine::run(PathSource, Sender<ScanEvent>, CancelFlag)` 以及 `quick_scan::run` / `full_scan::run` / `full_scan::run_single_target`。新增扫描来源时，应该产出 `PathSource` 并复用 `engine::run`，同时确保事件顺序遵循 `ScanStarted` → 逐文件 `ScanningFile`/`FileScanned` → `Finished` 的契约，让 UI 的 `apply_scan_event` 无需特殊分支。新增平台真实实现时，在 `engine.rs` 的平台分派、`quick_scan.rs` 的进程枚举、`full_scan.rs` 的根/卷与筛选规则中补模块，并保持其它平台 mock 可编译；路径可用性检查继续通过 `paths` 统一。调整扫描参数或类型开关时，需要同步评估检查覆盖与速度，并在文档中明确这是产品边界。

如果未来要支持自定义扫描选项（例如允许用户扫描压缩包、调整最大文件大小或关闭可信签名预筛），建议把参数集中在 `engine` 的 flags 构造函数中、沿用 `ScanEvent` 协议，并让 UI/历史记录携带相应配置，避免在事件层散落魔法值。

## 与其他模块的协作

`scan` 依赖 `cache` 做内容判定复用，依赖 `clamav-integration`（`paths`）定位引擎和病毒库，依赖 `authenticode` 做系统代码签名预筛，依赖 `paths` 获取应用数据目录与临时清单位置，依赖 `config`（由调用方传入的 `scan_removable_drives` 等）决定扫描范围；它向上被 `app` 的 `ScanPageState` 启动和消费事件，被 `ai-audit` 的 `scan_with_clamav` 回调用于单文件复核。`full_scan` 的 `WalkProgress` 与 `quick_scan` 的 `Enumerating` 事件通过 UI 状态机映射为不同阶段的进度展示。AI 审计不直接依赖 `scan` crate，而是通过应用层注入的 `ScanFn` 回调复用同一套引擎，保持 AI crate 不依赖 GUI 或扫描实现细节。

## 在核心业务流程中的角色

在闪电扫描中，`quick_scan` 枚举运行进程与模块并交给 `engine`；在全盘扫描中，`full_scan` 遍历磁盘并流式写清单，再交给同一个 `engine`；在单路径扫描中，`run_single_target` 对单文件/目录做目标化处理；在自动扫描中，`AutoScanState` 触发 `ScanPageState::start_with_trigger`，最终仍落到这里并带上 `ScanTrigger`。扫描结束后由 `app::core` 的 `finish_scan` 写历史，缓存由 `engine` 的收尾逻辑异步保存。AI 审计中的 `scan_with_clamav` 对单个可疑文件发起一次 `engine::run(PathSource::InMemory(vec![path]))` 并收集 `FileScanned`/`Error` 生成“INFECTED / clean / error”文本结果，确保 AI 复核与普通扫描使用同一套判定口径。

## 性能、安全与测试注意事项

性能上，批量 spawn 消除进程启动开销；并行预筛让缓存和签名校验成为不再阻塞的多核任务；`CacheSnapshot` 无锁只读避免锁竞争；全盘流式写清单避免 walk 阶段内存峰值；64MB 以上文件跳过哈希避免无谓读取；预筛全部命中时不加载病毒库直接结束。安全上必须牢记几条启发式取舍：可信签名预筛可能被合法签名/盗签恶意文件绕过，内容缓存可能受时间戳伪造影响，TTL 与病毒库修订失效是兜底；项目默认开启这些优化以换取便携设备上可接受的扫描时间，文档和代码都明确标注了风险与关闭方法。引擎参数关闭了大量非可执行类型，意味着产品定位是“可执行代码急救扫描”而非全格式归档查毒。

测试方面，`apply_scan_event`、计划判定、缓存失效、Mach-O/PE 判定等都可以在 crate 内纯函数单测覆盖；UI 扫描页使用 `egui_kittest` 驱动真实渲染函数并通过 `ScanPageState` 构造状态，禁止在测试中真正启动 clamscan 或写真实缓存/隔离目录。修改扫描逻辑时，应同时检查事件顺序对 UI 状态机的影响（如 `EngineLoading` 不切换轮询阶段、`FileScanned` 更新计数与 `total` hint、取消后必须发 `Finished`）以及空列表/引擎缺失/取消竞态等边界。
