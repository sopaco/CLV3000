# cache 模块深度探索

## 这个模块在做什么

`cache` 模块是扫描引擎的**记忆系统**：它记住“具有某个内容指纹的文件上次扫出来是干净还是某个病毒名”，下次如果文件内容没变、病毒库版本也没变，就直接复用上次结论，把一次重复扫描从“读取整个文件 + 启动引擎等待结果”降为“查表”。

它像检验科里的**既往报告索引**：同样的血液样本（内容哈希相同）不必每次重新化验；但报告只在“检验设备/试剂批号（病毒库修订号）没变、报告没过期（TTL）”的前提下有效。这个安全约束是本模块最核心的设计：缓存是性能优化，不是安全兜底；病毒库一旦更新，旧结论必须自动失效，让新签名重新检查旧文件。

## 核心机制

**内容指纹与两张表。** 主表 `index` 以文件内容的 blake3 哈希为键，记录 `result`（`"clean"` 或病毒名）、扫描时间 `ts`、当时病毒库修订号 `dbrev` 和最近使用时间 `last_used`。第二张表 `path_index` 以文件路径为键，记录 `(size, mtime_ns, hash, last_used)`，用于 `quick_hash` 快速路径：如果路径与 `(size, mtime)` 完全匹配，就直接复用上次算出的内容哈希，省掉重新读取整份文件算 blake3 的最贵步骤。两张表刻意分文件保存为 `scan_cache.tsv` 与 `scan_cache_paths.tsv`，因为它们字段结构、失效规则不同：主表受 `dbrev`/TTL 约束，路径戳表只受大小与修改时间匹配约束，混在一个文件里会让保留策略互相污染。

**病毒库修订号失效。** `db_revision`（`src/scan/cache.rs`）遍历解析到的 ClamAV 病毒库目录中的 `.cvd/.cld/.cud` 文件，按 `name:size:mtime` 生成稳定指纹并哈希成 `u64`。`is_fresh(dbrev, ts, current_rev)` 同时检查 `dbrev == current_rev` 与 `now - ts <= TTL_SECS`（30 天）。这个判定被 `ScanCache::lookup` 与只读 `CacheSnapshot::lookup` 共用，避免安全相关规则出现两份实现后漂移。加载时会先在内存中剔除过期或不匹配修订号的条目，降低常驻内存；物理重写磁盘留到 `compact` 落盘时进行。

**容量控制。** 主表上限 `MAX_ENTRIES = 200_000`，超过后按 `last_used` 最久未用淘汰到 `TARGET_ENTRIES = 160_000`，留 20% 余量避免每次插入都触发淘汰；路径戳表同样有 200k/160k 的容量目标。估算每条约 80~130 字节，20 万条约 16~26 MB，面向低端机防止缓存无限膨胀。

**不可变快照解决并行死锁。** 预筛阶段会启动最多 8 个 worker 并行处理待扫路径。早期若让多线程共享 `Mutex<ScanCache>`，细粒度锁在 6 个 worker 下曾真实卡死在 `pthread_mutex_firstfit_lock_wait`。当前设计让每个 worker 只持有 `&CacheSnapshot`——一份不含 `last_used` 的两表只读拷贝——并发读取无需加锁；每个 worker 把新学到的 `PathHash` / `Verdict` 记录攒在本地 `Vec<CacheWrite>` 中，所有 worker 结束后由主线程一次性写回真正的 `ScanCache`。这是“用数据布局消除锁”的典型做法。

**快速哈希的安全权衡。** `quick_hash` 只比较 `(size, mtime_ns)` 就复用旧内容哈希，属于**启发式加速**而非安全保证：如果攻击者能在保留文件大小和修改时间的前提下替换内容（timestomping），就可能误用旧哈希与旧 clean 判定。项目与可信签名预筛一样明确接受这一取舍，靠定期全盘扫描、病毒库修订失效和 TTL 兜底；代码注释也给出关闭方法——去掉 `quick_hash` 短路、始终走 `file_hash` 即可，不影响其它功能。生产路径使用只读的 `CacheSnapshot::quick_hash`，可变的 `ScanCache::quick_hash` 保留给单线程场景与单元测试。

## 关键组件

下表给出缓存模块的主要类型、函数和落盘文件。每一行都指向实际源码位置，便于核对字段与失效条件。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `ScanCache` | `src/scan/cache.rs` | 可变缓存：加载/保存、`lookup`、`insert`、`remember_path_hash`、容量裁剪与紧凑落盘 |
| `CacheSnapshot` | `src/scan/cache.rs` | 某一时刻的不可变只读视图，供并行预筛多线程共享；提供 `lookup` 与 `quick_hash` |
| `Record` / `PathStamp` | `src/scan/cache.rs` | 主表记录与路径戳记录的内部结构，字段语义分别是判定结果/时间/修订/最近使用与大小/纳秒修改时间/哈希 |
| `is_fresh` | `src/scan/cache.rs` | 统一的“是否新鲜”判定：修订号一致且未超过 30 天 TTL |
| `db_revision` | `src/scan/cache.rs` | 对病毒库签名文件 `name:size:mtime` 计算修订号指纹 |
| `file_hash` / `mtime_ns` | `src/scan/cache.rs` | 计算文件 blake3 哈希与纳秒级修改时间 |
| `path_index_file` | `src/scan/cache.rs` | 从主缓存路径推导 `scan_cache_paths.tsv` 路径，保持双表同目录 |
| 缓存文件 | `<app_data_dir>/scan_cache.tsv`、`<app_data_dir>/scan_cache_paths.tsv` | TSV 文本格式：主表 5 列，路径表用 `splitn(5)` 将 path 放最后一列以容忍路径中含 tab |

## 内部数据流

下面的流程图展示一次扫描预筛中缓存如何被查询、写回与失效。它像“先翻旧报告，再决定是否重新化验”的分诊过程。

```mermaid
flowchart TD
    A["待扫文件路径"] --> B["metadata: size / mtime_ns"]
    B --> C{"size 超过 CACHE_SKIP_SIZE?"}
    C -->|"是"| D["不参与缓存哈希，交给 clamscan"]
    C -->|"否"| E["CacheSnapshot::quick_hash(path, size, mtime)"]
    E -->|"命中"| F["得到旧内容哈希"]
    E -->|"未命中"| G["file_hash 读取文件计算 blake3"]
    G --> H["记录 PathHash 到 worker 本地 writes"]
    F --> I["CacheSnapshot::lookup(hash)"]
    H --> I
    I --> J{"dbrev 匹配当前修订且未超 TTL?"}
    J -->|"命中"| K["复用结果，发 FileScanned，不启动引擎"]
    J -->|"未命中"| L["交给 clamscan"]
    L --> M["得到扫描结果后写 Verdict 与新 PathHash"]
    K --> N["扫描结束：主线程应用 writes 到 ScanCache"]
    M --> N
    N --> O["compact 保存两张 TSV；超容量时按 LRU 淘汰"]
    P["病毒库更新"] --> Q["db_revision 变化"]
    Q --> R["下次 open/lookup 时旧条目全部失效"]
```

## 关键接口与扩展点

`ScanCache::open(path, db_dir)` 是加载入口：它计算当前 `current_rev`，逐行解析主表与路径表，容忍旧版 4 列主表（无 `last_used` 时以 `ts` 兜底）、跳过非法行与坏 UTF-8 行，并在加载后剔除过期/修订不匹配条目及超目标容量的旧记录。任何 IO 失败都退化为空缓存，扫描继续。

`snapshot()` 生成 `CacheSnapshot` 供预筛并行读取；`lookup` / `quick_hash` 是纯只读判定。写回侧由引擎在 worker 结束后调用 `insert` / `remember_path_hash` 或等价的批量应用路径，把可信签名判定的 `Verdict` 与新算出的 `PathHash` 记录进去。缓存文件格式保持向后兼容：列数增加时读取逻辑按最小列数容错；路径列放最后并用 `splitn(5)` 防止路径中的特殊字符切错列。

扩展缓存策略时要注意安全边界：任何“跳过重新扫描”的捷径都必须经过病毒库修订号失效和 TTL 兜底，且应能在不破坏正确性的前提下被关闭。若未来要改变哈希算法或字段，需要同时考虑旧文件兼容读取与安全的渐进失效策略。

## 与其他模块的协作

`cache` 被 `scan` 的 `engine`（`src/scan/engine.rs`）在预筛和收尾阶段直接使用，并依赖 `paths`（`src/paths.rs`）定位应用数据目录与病毒库目录；`clamav-integration` 提供的 `resolved_clamav_database_dir` 决定 `db_revision` 的输入。它与 `config`（`src/config.rs`）没有强耦合：缓存独立于 `config.toml`，坏了也不会影响用户设置或扫描历史。AI 审计的 `scan_with_clamav` 回调调用同一个 `engine::run`，因此单文件复核同样能享受缓存与签名预筛。

## 在核心业务流程中的角色

在闪电扫描与全盘扫描中，`engine::prescan` 先打开 `ScanCache` 并取快照，然后根据列表大小决定并行或顺序预筛；命中缓存的条目直接通过通道发 `FileScanned`，用户看到的进度总数不会因为跳过引擎而少算。未命中的文件交给 `run_clamscan_batch` 批量扫描，结果回来后连同本次算出的哈希写入缓存；扫描收尾后缓存以紧凑格式重写落盘。病毒库更新完成后，下一次扫描自动使用新的 `db_revision`，旧条目自然失效。

## 性能考量与已知权衡

缓存设计显著降低重复扫描成本：路径戳让未修改文件免于重新读取整份内容；内容哈希让相同内容在不同路径间共享判定；批量落盘和 20 万条上限控制磁盘与内存开销；超过 64MB 的文件直接不参与缓存哈希，避免为大文件付出不划算的读取成本。缓存写入发生在扫描完成后的收尾阶段，不阻塞 UI 帧；缓存采用内存快照并行读避免锁竞争。

已知安全权衡需要在使用文档中保持透明：`quick_hash`、可信签名预筛和缓存 TTL 都是“用一定误判风险换速度”的启发式策略；如果场景要求最严格检测，应关闭快速哈希短路（或在产品层提供关闭开关）、关注病毒库更新并及时做全盘扫描。缓存文件损坏或缺失不会导致扫描失败，只是回到较慢的路径。
