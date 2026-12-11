# 扫描引擎领域（scan）

**模块路径**：`src/scan/`
**生成日期**：2026-12-11

---

## 概述

`scan` 是 CLV3000 的「发动机舱」。它决定扫哪些文件、怎么把工作交给 ClamAV、怎么把 clamscan/clamdscan 的文本输出翻译成 UI 能理解的逐文件事件，以及怎么在用户点「取消」时真正让引擎停下来。它不实现任何病毒检测——检测是 ClamAV 的事；它做的是「把引擎的能力编排成一条可进度化、可取消、可缓存、可复现的流水线」。

这个模块的边界感很强：上游是代理（谁发起、扫什么类型），下游是 ClamAV（怎么启动、怎么读输出），中间是缓存与路径解析。它不关心「用户现在在哪一页」，也不关心「隔离区里有什么」；它只保证「给定一批路径，按当前配置扫完，并把每一件发生的事说清楚」。

需要特别理解的一点是：扫描有两条后端路径。普通扫描优先走常驻的私有 `clamd`（`clamdscan`），省掉每次重新加载病毒库的几秒；深度模式或守护进程不可用时退回独立 `clamscan`。这个选择不是性能优化那么简单——`clamdscan` 会忽略命令行里的大小限制，所以两条路径的语义必须由不同的配置源保证一致（详见「实现亮点」）。

---

## 核心功能点

1. **统一事件协议**——`ScanEvent`（`src/scan/mod.rs`）覆盖 `Enumerating`、`ScanStarted`、`WalkProgress`、`EngineLoading`、`ScanningFile`、`FileScanned`、`Finished`、`Error` 八类消息。它同时是进程内事件与跨进程 IPC 事件（代理会把它包进 `AgentEvent`），因此实现了 `Serialize`/`Deserialize`。

2. **闪电枚举**——`quick_scan::run`（`src/scan/quick_scan.rs`）用 `snapshot_pids` 遍历 `/proc/*/`，再用 `modules_of_process` 读 `/proc/<pid>/maps` 提取已加载的 `.so` 与可执行文件；权限不足的进程被跳过，不会让整次扫描失败。

3. **全盘遍历与剪枝**——`full_scan::run`（`src/scan/full_scan.rs`）先枚举本地挂载点（可选包含 removable），用 `walk_root` 遍历、`should_prune_dir` 剪掉虚拟/网络/容器/缓存目录，并用 `same_file_system(true)` 防止从 `/` 误入别的挂载点。候选文件边发现边写进临时清单，内存里只留一个计数。

4. **文件类型筛选**——默认全盘扫描不只收 ELF：`RISKY_EXTENSIONS` 覆盖脚本（`.sh`/`.py`/`.js`…）、桌面项与 systemd 单元（`Exec=` 一行就是任意命令执行）、压缩包与安装包，以及 `.ko` 这类内核模块。深度模式才扩大到「几乎所有常规文件」。

5. **批量引擎调用**——`run_clamscan_batch`（`src/scan/engine.rs`）把待扫路径写成 `--file-list` 临时文件，只启动一次引擎；独立 clamscan 用 `--database=<单个库文件>` 逐文件点名，保证用户选的库档位真的生效，而不是把目录里所有库都加载进来。

6. **并行预筛**——`prescan`（`src/scan/engine.rs`）根据文件数决定 worker 数（最多 8 个，每个至少 32 个文件，小列表退化为顺序），worker 只读 `CacheSnapshot`，命中的文件直接发 `FileScanned`，不进入引擎。

7. **取消与暂停**——取消是置位 `CancelFlag` 后由看门狗 kill 子进程，stdout 关闭让读取循环自然退出；暂停是代理对引擎子进程发 SIGSTOP/SIGCONT。选择信号而不是「循环里查标志」，是因为扫描的大部分时间花在子进程内部。

8. **未完成扫描的区分**——`FileScanned` 带 `incomplete: Option<IncompleteReason>`，把「访问被拒绝/超时/超过大小上限」与「干净」严格分开。UI 不得把未完成计入安全，历史也要如实记录，重试只对 `Inaccessible` 有意义（`TooLarge` 用同样配置重试必然再次失败）。

---

## 关键组件

扫描模块的组件可以按「谁决定范围」「谁调用引擎」「谁解释结果」三组来读。下表把每个组件的落点写清楚，方便在改动扫描行为时快速定位。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `engine::run` | `src/scan/engine.rs` | 扫描编排入口：预筛 → 选后端 → 批处理 → 收尾；阻塞函数，由代理在后台线程调用 |
| `prescan` / `prescan_chunk` | `src/scan/engine.rs` | 缓存命中判定、哈希计算、按 CPU/工作量分片；只读快照 |
| `run_clamscan_batch` | `src/scan/engine.rs` | 写临时清单、启动 clamdscan/clamscan、逐行解析、看门狗 |
| `finish_scan` | `src/scan/engine.rs` | 单线程写回缓存、发 `Finished`、清理临时文件 |
| `ScanEvent` / `PathSource` / `Threat` | `src/scan/mod.rs` | 事件协议、待扫路径来源、威胁记录 |
| `quick_scan::run` / `modules_of_process` | `src/scan/quick_scan.rs` | `/proc` 进程与模块枚举 |
| `full_scan::run` / `walk_root` / `run_custom_target` | `src/scan/full_scan.rs` | 挂载点枚举、遍历剪枝、自定义目标扫描 |
| `clamd::ensure_for_scan` / `Backend` | `src/scan/clamd.rs` | 私有 clamd 的探测、配置生成与拉起 |

---

## 内部数据流

```mermaid
flowchart TD
    A["PathSource<br/>InMemory / File"] --> B["prescan<br/>CacheSnapshot 判定"]
    B -->|"缓存命中"| C["FileScanned<br/>复用上次判定"]
    B -->|"未命中"| D{"deep_mode 或<br/>clamd 不可用?"}
    D -->|"否"| E["clamdscan<br/>--config-file + --file-list"]
    D -->|"是"| F["clamscan<br/>--database=逐个库文件"]
    E --> G["逐行解析 stdout"]
    F --> G
    G --> H["FileScanned / ScanningFile"]
    C --> I["finish_scan"]
    H --> I
    I --> J["缓存 compact 落盘<br/>Finished"]
    E -.->|"启动失败"| K["Error + Finished"]
    F -.->|"启动失败"| K
```

**关键步骤说明**：

1. `prescan`（`src/scan/engine.rs`）先看文件是否大于 `CACHE_SKIP_SIZE`（64MB），再判断路径表里的 `(size, mtime)` 是否变化；只有变化的文件才重新算 blake3。命中缓存的结果不需要引擎确认，直接作为 `FileScanned` 发出。
2. 后端选择在 `run` 里完成：`use_daemon && !deep_mode` 才尝试 `clamd::ensure_for_scan(profile)`；失败则静默退回 `Standalone`，扫描继续，只是慢几秒。
3. `run_clamscan_batch` 把待扫路径写进 `std::env::temp_dir()` 下的清单文件，启动引擎后逐行读取 stdout；`Scanning <path>` 行发 `ScanningFile`，`OK`/`FOUND` 行发 `FileScanned`，`EngineLoading` 在启动时告知还有多少文件在队列里。
4. `finish_scan` 负责把本次新学到的缓存记录写回并 compact；即使扫描被取消，也会走这里发 `Finished { cancelled: true }`，保证 UI 不会卡在扫描中。

---

## 关键接口与扩展点

**新增一种扫描来源**只需要实现「产出一批路径 + 发进度事件」，然后调用 `engine::run`。闪电扫描用 `PathSource::InMemory`（几百到几千条，放内存无妨），全盘扫描用 `PathSource::File`（几万条，流式落盘）。如果新来源的路径规模不确定，优先选 `File`。

**新增一个引擎后端**的接入点是 `ClamBackend` 枚举与 `run_clamscan_batch` 里的命令构造；同时要在 `prescan` 之后保持同样的"结果行 → `FileScanned`"映射。不要在后端里偷偷放宽大小限制——`clamdscan` 的教训说明，限制必须由配置源保证，而不是命令行参数。

**新增一类「未完成」原因**要同时更新 `IncompleteReason`、解析逻辑与 UI 的重试策略。区分 `Inaccessible` 与 `TooLarge` 不是分类癖好，而是决定「Retry 按钮该不该出现」的产品逻辑。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| app（经 agent） | 被依赖 | `ScanEvent`、`ScanKind`、`ScanTrigger` | 代理把事件包装成 `AgentEvent` 推给 GUI；GUI 只认识事件 |
| cache | 依赖 | `ScanCache`、`CacheSnapshot`、`record` | 预筛命中复用结论；扫描结束写回 |
| clamav-integration | 依赖 | `paths::resolve_database`、`clamd::ensure_for_scan` | 库档位解析、私有守护进程拉起、引擎路径 |
| config | 依赖 | `ScanOptions`、`DatabaseProfile` | 深度模式、额外根目录、排除路径、库档位 |
| time | 依赖 | `Timestamp` | 扫描记录的时间戳由上层写入，扫描本身只用 `Instant` 计耗时 |
| quarantine | 无直接依赖 | — | 隔离发生在代理层，扫描只报告威胁，不处置文件 |

---

## 跨模块协作场景

**在「闪电扫描」中**：本模块负责枚举与执行。`quick_scan::run` 先发 `Enumerating`（进程进度 + 已发现文件数），再把去重后的路径交给 `engine::run`；引擎的 `ScanStarted` 携带总数，UI 据此从「枚举中」切到「扫描中」。扫描结束后，代理把威胁写进历史与未处理集合，而不是由扫描模块直接改配置。

**在「全盘扫描」中**：本模块先完成磁盘遍历，再进入与闪电扫描完全相同的引擎管线。遍历阶段发 `WalkProgress`（每 100 个文件一次），此时总数未知，UI 显示「已发现 N 个」而不是百分比；`walk` 结束才发 `ScanStarted(total)`。

**在「自定义目标」中**：`run_custom_target` 不做类型过滤，目录下所有常规文件都进引擎；它复用同一个 `PathSource::File` 机制，因此进度、取消、缓存的行为与全盘扫描一致，用户不会遇到「这个入口的取消不灵」这类不一致。

**在「深度模式」中**：本模块改变的不只是开关，而是后端选择——深度模式的归档/文档/bytecode 解析是 daemon 侧配置，`clamdscan` 无法逐次覆盖，所以深扫一律走独立 `clamscan`，用命令行参数精确控制。

---

## 性能考量

第一层是「少启动进程」：一次 `--file-list` 批量调用，避免数万次进程启动与病毒库加载。第二层是「少读文件」：缓存用 `(size, mtime)` 先判断是否变化，命中就不算哈希；大于 64MB 的文件直接跳过缓存（仍会扫描），因为哈希成本超过收益。第三层是「少扫无关文件」：全盘剪枝 + 风险类型筛选，把扫描范围从「整块磁盘」缩到「可能被执行/被投递载荷的东西」。

并行预筛是唯一的多线程热点。worker 数按 `min(cpu, total/32)` 且上限 8 计算；列表小于 64 个文件时直接顺序执行，避免线程启动成本超过收益。预筛期间不持有任何共享可变锁——这不是过度设计，而是对一次真实死锁事故的修复。

## 实现亮点

**「假干净」是最大的敌人。** 项目里反复出现同一个设计动机：宁可报「未完成」，也不要报「安全」。`clamdscan` 忽略 `--max-filesize` 会让大文件直接 OK，所以私有 clamd 的配置由应用生成；`FileScanned.incomplete` 把访问失败与干净分开；历史记录里也保留未完成计数。这些细节不提升「检出率」，但决定了用户能不能信任「没报毒」这个结论。

**库档位按文件点名，而不是按目录。** `--database=<目录>` 会把目录里所有库都加载进来，用户选「只加载 daily」就失效了。代码改为对 `DatabaseSelection.files` 逐个传 `--database=`，同时保留用户自放的 `.hdb/.ndb` 等自定义签名——否则「装了自定义签名」的用户会静默失去那部分检测能力。

**取消是「杀进程」，不是「查标志」。** 扫描时间主要花在 ClamAV 子进程内部，Rust 侧循环大多在等 stdout。看门狗 kill 子进程后管道关闭，读取循环自然退出，这比在每个解析分支里插检查点更可靠，也更及时。
