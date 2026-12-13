//! ClamAV 调用封装：闪电扫描和全盘扫描共用这一份逻辑。
//!
//! 设计要点（对应技术方案 3.3 节）：
//! - 只 spawn 一次 `clamscan`，用 `--file-list=<临时文件>` 传入待扫描路径。
//!   ClamAV 1.5.x 不支持 `--file-list=-`（stdin），必须用实际文件。
//! - 用 `-v` + `--stdout` 让 clamscan 对每个文件都输出一行结果到 stdout，从而拿到逐文件级进度。
//! - 取消扫描：一个"看门狗"线程检测到取消标记后直接 kill 子进程，stdout 管道关闭后读取循环自然退出。
//!
//! 平台差异只在"怎么叫起 clamscan"这一段，扫描编排逻辑（临时文件、stdout 解析、
//! 看门狗、基因缓存）是完全共享的。Linux 上：
//! - 调 `clamscan`（系统安装 / 随包内置 / PATH 兜底），`--scan-elf=yes`（**必须开**，
//!   Linux 的可执行文件就是 ELF）、`--scan-pe=no`（Linux 没有 PE）。
//! - 病毒库按用户选的档位（[`crate::config::DatabaseProfile`]）逐文件传给
//!   `--database=`：只加载 daily 时不会顺带把 main 也读进内存。

use super::{CancelFlag, PathSource, ScanEvent};
use crate::config::DatabaseProfile;
use std::sync::mpsc::Sender;

/// 消费 `source` 里的路径，交给扫描引擎处理，结果通过 `tx` 发出去。
///
/// `use_daemon`：允许走常驻 clamd（`clamdscan`）时优先用它——省掉每次扫描
/// 重新加载病毒库的时间；不可用时自动退回独立 `clamscan`。
///
/// `profile`：加载哪一档病毒库（见 [`DatabaseProfile`]）。
///
/// 这个函数是阻塞的，调用者需要自己在后台线程里跑它。
pub fn run(
    source: PathSource,
    tx: Sender<ScanEvent>,
    cancel: CancelFlag,
    deep_mode: bool,
    use_daemon: bool,
    profile: DatabaseProfile,
) {
    real::run(source, tx, cancel, deep_mode, use_daemon, profile);
}

mod real {
    use super::super::cache;
    use super::super::clamd;
    use super::super::{CancelFlag, IncompleteReason, PathSource, ScanEvent};
    use crate::config::DatabaseProfile;
    use crate::paths;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// 本批文件由谁来扫。
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ClamBackend {
        /// 独立 clamscan：每次重新加载病毒库，但支持全部扫描开关（深度模式）。
        Standalone,
        /// 常驻 clamd：`clamdscan` 通过本地 socket 提交任务，无需重复加载库。
        Clamd { conf: PathBuf },
    }

    /// 需要 clamscan 扫描的文件：内容哈希 + 预筛时看到的文件身份（含 `ctime`）。
    /// 扫描结束后只有身份没变才允许把结果写进内容缓存（防止扫的是 A、缓存
    /// 结论却记到随后被替换成的 B 的哈希上）。
    #[derive(Debug, Clone)]
    struct ScanCandidate {
        hash: String,
        stamp: cache::FileStamp,
    }

    /// 预筛结束后、在当前（已由调用者放到后台的）线程上同步执行的 clamscan 批次。
    struct ClamscanWork {
        to_scan: Vec<PathBuf>,
        hash_by_path: HashMap<String, ScanCandidate>,
        cache: cache::ScanCache,
        scanned: usize,
        deep_mode: bool,
        /// 病毒库档位是否要求 bytecode 启发式（独立 clamscan 的 `--bytecode=`）。
        bytecode: bool,
    }

    /// `run_clamscan_batch` 的返回值：本批扫描数、更新后的缓存、可选的 stderr 输出。
    type ClamscanOutcome = (usize, cache::ScanCache, Option<String>);

    /// 大于这个体积的文件不进缓存（避免无谓地哈希大文件）；它们仍会被 ClamAV 正常扫描。
    const CACHE_SKIP_SIZE: u64 = 64 * 1024 * 1024;

    /// 单个文件走 `INSTREAM` 的总时限。快速模式下超过这个时间还没结论，说明
    /// 守护进程卡住了；按"没扫成"上报，让用户看到缺口而不是当成干净。
    const INSTREAM_TIMEOUT_SECS: u64 = 120;

    /// clamscan `--max-filesize` 的阈值（字节），必须与 `apply_scan_flags` 里传的
    /// 参数一致。超过阈值的文件 ClamAV 会**跳过并输出 `OK`**（即"假定干净"），
    /// 从结果行上完全看不出没扫过。所以预筛阶段要用同一阈值主动判为"未完整扫描"，
    /// 不然超大文件就是一个静默的检测缺口。
    const MAX_FILESIZE_FAST: u64 = 100 * 1024 * 1024;
    const MAX_FILESIZE_DEEP: u64 = 1000 * 1024 * 1024;

    fn max_filesize(deep_mode: bool) -> u64 {
        if deep_mode {
            MAX_FILESIZE_DEEP
        } else {
            MAX_FILESIZE_FAST
        }
    }

    pub fn run(
        source: PathSource,
        tx: Sender<ScanEvent>,
        cancel: CancelFlag,
        deep_mode: bool,
        use_daemon: bool,
        profile: DatabaseProfile,
    ) {
        let start = Instant::now();
        // 已扫文件计数：缓存命中的文件也会在这里累加，UI 进度才对得上总数。
        let mut scanned: usize = 0;

        if !paths::clamscan_available() && !paths::clamdscan_available() {
            let _ = tx.send(ScanEvent::Error(format!(
                "Scan engine not found: {}\nMake sure ClamAV is installed (or bundled in the clamav/ directory).",
                paths::clamscan_path().display()
            )));
            let _ = tx.send(ScanEvent::Finished {
                scanned: 0,
                elapsed: start.elapsed(),
                cancelled: cancel.load(Ordering::SeqCst),
            });
            return;
        }

        if cancel.load(Ordering::SeqCst) {
            let _ = tx.send(ScanEvent::Finished {
                scanned: 0,
                elapsed: start.elapsed(),
                cancelled: true,
            });
            return;
        }

        let paths = load_path_source(source);

        // 枚举阶段未发现任何可扫文件：直接结束，不打开缓存、不碰 clamscan。
        if paths.is_empty() {
            let _ = tx.send(ScanEvent::Finished {
                scanned: 0,
                elapsed: start.elapsed(),
                cancelled: false,
            });
            return;
        }

        // ── 文件基因缓存：按内容哈希复用上次结果，重复扫描近乎免费 ──
        // 深度模式用独立的缓存文件：深度模式解析脚本/文档/压缩包，判定范围比
        // 默认 ELF-only 扫描广，共用缓存会让"快扫判干净"的错误结论污染深度扫描。
        let cache_name = if deep_mode {
            "scan_cache_deep.tsv"
        } else {
            "scan_cache.tsv"
        };
        let cache_path = paths::app_data_dir().join(cache_name);
        paths::ensure_dir(&paths::app_data_dir());
        // 解析「这次扫描要加载哪些库文件」。缓存身份必须用**这批文件**而不是
        // 整个库目录：档位（daily / main+daily / daily+bytecode）切换后加载的
        // 签名数量差一个数量级，只按目录算版本会让旧的"clean"判定继续命中。
        let selection = paths::resolve_database(profile);
        // 缓存不可用不会阻断扫描：open 内部失败会退化为空缓存，insert 失败也会静默忽略。
        let mut cache = cache::ScanCache::open_for_files(&cache_path, &selection.files);

        // 选定本批的执行后端。深度模式的解析开关（归档/文档/bytecode）是
        // daemon 侧配置，clamdscan 无法逐次覆盖；为保住深度模式的语义，深扫
        // 一律走独立 clamscan。普通扫描能用常驻 clamd 就用，省下几秒加载时间。
        //
        // 这里只**探测**已经在运行、且配置跟当前档位一致的守护进程（不启动
        // 任何东西）：有它才让预筛跳过哈希、扫描阶段走 `INSTREAM` 边扫边算
        // （单次读取，见 `run_instream_batch`）。全盘缓存命中时连几秒的病毒库
        // 加载都不该付。真的需要扫但守护进程没起来，预筛已经算过哈希，等下
        // 再拉起（见下方 `ensure_for_scan`），重复读只发生在这一次冷启动批次。
        let existing = if use_daemon && !deep_mode {
            clamd::running_backend(profile)
        } else {
            None
        };
        let mut backend = match &existing {
            Some(backend) => ClamBackend::Clamd {
                conf: backend.conf.clone(),
            },
            None => ClamBackend::Standalone,
        };
        let mut clamd_socket = existing.map(|backend| backend.socket);
        let stream_hashes = clamd_socket.is_some();

        // 预筛：缓存/签名可即时判定的立刻发 `FileScanned`，需 clamscan 的记入
        // 待扫列表——对用户呈现为统一的「逐文件检测」进度。多核机器上并行跑
        // （见 `prescan`），单核或列表很小时自动退化为顺序执行。`prescan` 内部
        // 不共享任何可变缓存状态（教训见 `cache::CacheSnapshot` 的文档），这里
        // 传 `&mut cache` 只是给它"跑完之后把新学到的记录写回来"，不会被多线程
        // 并发访问。
        let (to_scan, hash_by_path, prescanned) =
            prescan(&paths, &tx, &cancel, &mut cache, deep_mode, stream_hashes);
        scanned += prescanned;

        let pending = to_scan.len();

        // 预筛后无需 clamscan（全部命中基因缓存 / 可信签名）：跳过 spawn 与病毒库加载。
        if pending == 0 {
            finish_scan(start, scanned, &cancel, &tx, cache);
            return;
        }

        if cancel.load(Ordering::SeqCst) {
            finish_scan(start, scanned, &cancel, &tx, cache);
            return;
        }

        // 有文件要扫、但预筛阶段没有可用的 daemon（或者探测之后它退出了）：
        // 现在才值得拉起/校准它。socket 文件可能是崩溃残留，所以连一次再决定，
        // 不然整批会以"每个文件都 Inaccessible"收场。
        if use_daemon
            && !deep_mode
            && clamd_socket
                .as_ref()
                .is_none_or(|socket| !clamd::reachable(socket))
        {
            match clamd::ensure_for_scan(profile) {
                Ok(daemon) => {
                    clamd_socket = Some(daemon.socket.clone());
                    backend = ClamBackend::Clamd { conf: daemon.conf };
                }
                // 起不来不阻断扫描：退回独立 clamscan（预筛算出的哈希仍可用）。
                Err(_) => {
                    clamd_socket = None;
                    backend = ClamBackend::Standalone;
                }
            }
        }

        let work = ClamscanWork {
            to_scan,
            hash_by_path,
            cache,
            scanned,
            deep_mode,
            bytecode: profile.bytecode(),
        };
        let (final_scanned, final_cache, _stderr) = match &clamd_socket {
            // 流式后端：单次读取 + 边扫边算哈希，扫描结论与缓存键来自同一份字节。
            Some(socket) => run_instream_batch(work, socket, &tx, &cancel),
            None => run_clamscan_batch(work, backend, &tx, &cancel, &selection),
        };
        finish_scan(start, final_scanned, &cancel, &tx, final_cache);
    }

    /// 把 `PathSource` 归一化成内存里的 `Vec<PathBuf>`。
    ///
    /// - `InMemory`：闪电扫描的枚举结果，本来就不大，直接用。
    /// - `File`：全盘扫描 walk 阶段边发现边流式写盘的临时列表（见
    ///   `full_scan.rs` 的 `WalkListWriter`）——这里做**一次性**读回，发生在
    ///   磁盘遍历已经结束之后：读的是本机刚写完、还热在系统页缓存里的本地
    ///   文件，跟"walk 期间越走越大的 Vec"是两件不同的事——walk 那段可能耗时
    ///   很久（遍历整个磁盘），期间内存只有一个计数器；这里的读回是遍历结束后
    ///   的一次性操作，千级到十万级路径通常在毫秒到几百毫秒内读完。之所以还要
    ///   落回一个 `Vec`：预筛阶段要把路径分片给多个 worker 线程并行处理（见
    ///   `prescan`），最简单可靠的分片方式就是一段连续的 `&[PathBuf]`。
    ///   读完立即删除这份临时文件——它已经被完整消费进内存，没有必要留到整个
    ///   扫描结束才清理。
    fn load_path_source(source: PathSource) -> Vec<PathBuf> {
        match source {
            PathSource::InMemory(paths) => paths,
            PathSource::File { path, count } => {
                if count == 0 {
                    let _ = std::fs::remove_file(&path);
                    return Vec::new();
                }
                let mut paths = Vec::with_capacity(count);
                if let Ok(f) = std::fs::File::open(&path) {
                    super::super::for_each_line_skip_invalid_utf8(f, |line| {
                        if !line.is_empty() {
                            paths.push(PathBuf::from(line));
                        }
                    });
                }
                let _ = std::fs::remove_file(&path);
                paths
            }
        }
    }

    /// 预筛单个文件：先查文件基因缓存（含 `quick_hash` 快速路径，见
    /// `cache::quick_hash` 的安全权衡说明），命中就直接判定，否则交给 clamscan
    /// （`NeedsScan`）。
    enum PrescanOutcome {
        /// 缓存/签名已判定，已经发出 `FileScanned`，不需要 clamscan 再扫一遍。
        Resolved,
        /// 枚举完成到预筛之间文件消失了（进程退出、并发删除/替换）。静默跳过：
        /// 交给 clamscan 只会换来一条 "No such file"，被误计成"未能扫描"。
        Vanished,
        /// 需要交给 clamscan；`candidate` 是"算出来了、体积也没超限"的内容哈希
        /// 与预筛时看到的身份。clamscan 给出结果后要用它把新结果回写缓存
        /// （见 `run_clamscan_batch`）。大文件跳过哈希、或者读文件失败时为
        /// `None`，不参与后续缓存回写。
        NeedsScan { candidate: Option<ScanCandidate> },
    }

    /// 预筛期间新学到的一条缓存记录——不直接写进任何共享的 `ScanCache`，而是
    /// 由调用方本地攢起来，等所有 worker 都跑完之后单线程一次性应用（见
    /// `cache::CacheSnapshot` 顶部关于"为什么不能共享可变缓存"的说明）。
    enum CacheWrite {
        /// 路径级快速哈希：`quick_hash` miss、真的读了文件算出哈希之后要记住。
        PathHash {
            path: String,
            stamp: cache::FileStamp,
            hash: String,
        },
    }

    #[allow(clippy::too_many_arguments)]
    fn prescan_one(
        p: &Path,
        snapshot: &cache::CacheSnapshot,
        tx: &Sender<ScanEvent>,
        writes: &mut Vec<CacheWrite>,
        max_filesize: u64,
        defer_hash: bool,
    ) -> PrescanOutcome {
        let path_str = p.display().to_string();
        let _ = tx.send(ScanEvent::ScanningFile {
            path: path_str.clone(),
        });

        let meta = match std::fs::metadata(p) {
            Ok(m) => m,
            // 枚举之后、真正扫之前文件没了：进程退出、临时文件被删，都属正常
            // 竞态。交给 clamscan 只会得到一条 "No such file"，被当成检测缺口
            // （闪电扫描里几百条这种幻影路径就是它）。静默跳过。
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return PrescanOutcome::Vanished;
            }
            // 文件还在但读不了（权限/I-O 错误）——这是真实缺口，必须让用户看见。
            Err(_) => {
                let _ = tx.send(ScanEvent::FileScanned {
                    path: path_str,
                    infected: None,
                    incomplete: Some(IncompleteReason::Inaccessible),
                });
                return PrescanOutcome::Resolved;
            }
        };

        // ClamAV 对超过 `--max-filesize` 的文件**直接跳过并报 `OK`**（假定干净），
        // 结果行上看不出没扫过。按同一阈值主动判为"未完整扫描"，避免静默缺口。
        if meta.len() > max_filesize {
            let _ = tx.send(ScanEvent::FileScanned {
                path: path_str,
                infected: None,
                incomplete: Some(IncompleteReason::TooLarge),
            });
            return PrescanOutcome::Resolved;
        }
        if meta.len() > CACHE_SKIP_SIZE {
            return PrescanOutcome::NeedsScan { candidate: None };
        }
        let stamp = cache::stamp_of(&meta);

        // 快速路径：路径 + 文件身份（含 ctime）跟快照里记录的一致就直接拿旧
        // 哈希，省掉重新读整个文件算 blake3；miss 了才真的读文件，并把新哈希
        // 记到本地 `writes`（不直接写共享状态）。
        //
        // 走 clamd 的 `INSTREAM` 时**不在这里读**：扫描阶段会把内容流给守护
        // 进程，顺便算哈希（一次读取）。旧实现先整份 blake3 再把路径交给
        // clamdscan，同一份内容读两遍——全盘首扫等于把 IO 翻倍。
        let mut freshly_hashed = false;
        let hash = match snapshot.quick_hash(&path_str, &stamp) {
            Some(h) => Some(h),
            None if defer_hash => {
                return PrescanOutcome::NeedsScan { candidate: None };
            }
            None => {
                freshly_hashed = true;
                cache::file_hash(p)
            }
        };

        let Some(hash) = hash else {
            return PrescanOutcome::NeedsScan { candidate: None };
        };

        // 读文件期间内容可能已经被替换：新算出的哈希描述的是**旧内容**，不能
        // 拿它去查缓存并据此宣布当前路径干净，也不能把"路径 → 哈希"写回。
        // 直接交给 clamscan 扫当前内容（没有候选哈希，结果也不回写）。
        let unchanged = !freshly_hashed
            || std::fs::metadata(p)
                .ok()
                .is_some_and(|m| m.is_file() && cache::stamp_of(&m) == stamp);
        if !unchanged {
            return PrescanOutcome::NeedsScan { candidate: None };
        }
        if freshly_hashed
            // `/proc/<pid>/root/...` 是跨命名空间路径：PID 一变路径就失效，
            // 存进"路径 → 哈希"表只会制造一堆永远命中不了的条目，把真正
            // 稳定的全盘路径挤出去。内容哈希本身仍会经 `cache.insert` 复用。
            && !path_str.starts_with("/proc/")
        {
            writes.push(CacheWrite::PathHash {
                path: path_str.clone(),
                stamp,
                hash: hash.clone(),
            });
        }

        if let Some(res) = snapshot.lookup(&hash) {
            let infected = if res == "clean" { None } else { Some(res) };
            let _ = tx.send(ScanEvent::FileScanned {
                path: path_str,
                infected,
                incomplete: None,
            });
            return PrescanOutcome::Resolved;
        }

        PrescanOutcome::NeedsScan {
            candidate: Some(ScanCandidate { hash, stamp }),
        }
    }

    /// 一个分片（顺序执行时是整份列表，并行时是一个 worker 的那一块）跑完后的
    /// 原始结果：待 clamscan 扫的路径 + 路径→哈希映射（结果回写缓存用）+ 已经
    /// 就地判完（缓存命中/签名可信）的文件数 + 这个分片本地攢下的新缓存记录。
    type PrescanChunkRaw = (
        Vec<PathBuf>,
        HashMap<String, ScanCandidate>,
        usize,
        Vec<CacheWrite>,
    );
    /// `prescan()` 对外的返回类型：`CacheWrite` 已经在 `prescan()` 内部合并写回
    /// 真正的 `ScanCache`，调用方不需要再看到它。
    type PrescanChunkResult = (Vec<PathBuf>, HashMap<String, ScanCandidate>, usize);

    /// 只读预筛一个分片，只依赖不可变的 `&CacheSnapshot`——可以被多个线程各自
    /// 借用同一份快照并发调用，不需要任何锁（单核/小列表时也直接复用这同一份
    /// 实现顺序跑一遍）。
    fn prescan_chunk(
        paths: &[PathBuf],
        snapshot: &cache::CacheSnapshot,
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
        max_filesize: u64,
        defer_hash: bool,
    ) -> PrescanChunkRaw {
        let mut to_scan = Vec::new();
        let mut hash_by_path = HashMap::new();
        let mut scanned = 0usize;
        let mut writes = Vec::new();
        for p in paths {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            match prescan_one(p, snapshot, tx, &mut writes, max_filesize, defer_hash) {
                PrescanOutcome::Resolved => scanned += 1,
                // 消失的文件既没扫也不构成缺口：不计入 scanned。
                PrescanOutcome::Vanished => {}
                PrescanOutcome::NeedsScan { candidate } => {
                    if let Some(candidate) = candidate {
                        hash_by_path.insert(p.display().to_string(), candidate);
                    }
                    to_scan.push(p.clone());
                }
            }
        }
        (to_scan, hash_by_path, scanned, writes)
    }

    /// 预筛最多开这么多个 worker 线程——多了在给 clamscan 阶段留 CPU 之外也没什么
    /// 意义，反而增加调度抖动。
    const PRESCAN_MAX_WORKERS: usize = 8;
    /// 每个 worker 至少要分到这么多文件才值得开线程；闪电扫描枚举到的文件常常
    /// 只有几十到几百个，开线程的调度开销比省下来的时间还多，这时退化为顺序执行。
    const PRESCAN_MIN_FILES_PER_WORKER: usize = 32;

    fn prescan_worker_count(total: usize) -> usize {
        if total < PRESCAN_MIN_FILES_PER_WORKER * 2 {
            return 1;
        }
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let by_workload = total / PRESCAN_MIN_FILES_PER_WORKER;
        cpus.min(by_workload).clamp(1, PRESCAN_MAX_WORKERS)
    }

    /// 预筛这一步的活儿——读盘算哈希（CPU 密集）+ 查缓存（几乎零成本）+ 校验
    /// 可信签名（I/O/子进程等待为主）——天然可并行，单线程串行只用得上一个核。
    ///
    /// 并发模型刻意选择"不共享可变缓存"：`cache.snapshot()` 拷贝一份不可变
    /// 只读快照，多个 worker 用 `thread::scope` 按连续区间分片、各自借用同一份
    /// `&CacheSnapshot`（作用域内借用栈上的 `paths`/`snapshot` 是安全的，
    /// `scope` 保证所有子线程在返回前 join 完，不需要 `Arc`）；每个 worker
    /// 新学到的记录本地攢成 `Vec<CacheWrite>` 随结果一起返回，全部 worker join
    /// 完之后单线程把它们应用到真正的 `cache`。
    ///
    /// 这个设计是为了绕开一次真实死锁（早期版本细粒度锁共享 `ScanCache`，6
    /// worker 实测卡死）——完整事故记录见 `CacheSnapshot` 的文档注释和
    /// `clv3000-scan-engine-pitfalls` skill。**不要**再引入跨 worker 共享的锁
    /// 保护缓存，宁可多付一次快照拷贝的成本。
    fn prescan(
        paths: &[PathBuf],
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
        cache: &mut cache::ScanCache,
        deep_mode: bool,
        defer_hash: bool,
    ) -> PrescanChunkResult {
        let snapshot = cache.snapshot();
        let worker_count = prescan_worker_count(paths.len());
        let max_filesize = max_filesize(deep_mode);

        let (to_scan, hash_by_path, scanned, writes) = if worker_count <= 1 {
            prescan_chunk(paths, &snapshot, tx, cancel, max_filesize, defer_hash)
        } else {
            let chunk_size = paths.len().div_ceil(worker_count).max(1);
            let results: Mutex<Vec<PrescanChunkRaw>> = Mutex::new(Vec::with_capacity(worker_count));

            std::thread::scope(|scope| {
                for chunk in paths.chunks(chunk_size) {
                    let tx = tx.clone();
                    // 用引用重新绑定同名变量再 move：见下方 `results` 的说明。
                    let results = &results;
                    let snapshot = &snapshot;
                    scope.spawn(move || {
                        let local =
                            prescan_chunk(chunk, snapshot, &tx, cancel, max_filesize, defer_hash);
                        // 这里是并行阶段唯一的一次上锁——每个 worker 只在整块
                        // 分片处理完之后才锁一次 `results` 把结果推进去，跟
                        // "每个文件锁几次"完全是两个数量级的竞争强度，不会重现
                        // 上面文档说的那种卡死。
                        results.lock().unwrap().push(local);
                    });
                }
            });

            let mut to_scan = Vec::new();
            let mut hash_by_path = HashMap::new();
            let mut scanned = 0usize;
            let mut writes = Vec::new();
            for (ts, hp, s, w) in results.into_inner().unwrap() {
                to_scan.extend(ts);
                hash_by_path.extend(hp);
                scanned += s;
                writes.extend(w);
            }
            (to_scan, hash_by_path, scanned, writes)
        };

        // 单线程把所有 worker（或顺序路径自己）攢下的新记录写回真正的 `cache`。
        for w in writes {
            match w {
                CacheWrite::PathHash { path, stamp, hash } => {
                    cache.remember_path_hash(&path, stamp, &hash);
                }
            }
        }

        (to_scan, hash_by_path, scanned)
    }

    /// 构造本批扫描要执行的命令。抽成函数便于单测断言参数（尤其是
    /// `clamdscan` 要求 `--config-file` 必须是**第一个**参数这一坑）。
    fn build_engine_command(
        backend: &ClamBackend,
        deep_mode: bool,
        bytecode: bool,
        file_list: &Path,
        selection: &paths::DatabaseSelection,
    ) -> Command {
        match backend {
            ClamBackend::Standalone => {
                let mut cmd = Command::new(paths::clamscan_path());
                cmd.arg("--no-summary")
                    .arg("-v")
                    .arg("--stdout")
                    .arg(format!("--file-list={}", file_list.display()));
                // 逐文件点名：`--database=<目录>` 会把目录里所有库都加载进来，
                // 用户选的档位就失效了。空列表（没装库）时不传，交给 clamscan
                // 自己的默认目录去报错——错误信息比我们猜的更准。
                for db in &selection.files {
                    cmd.arg(format!("--database={}", db.display()));
                }
                apply_scan_flags(&mut cmd, deep_mode, bytecode);
                cmd
            }
            ClamBackend::Clamd { conf } => {
                let mut cmd = Command::new(paths::clamdscan_path());
                // clamdscan 明确要求 --config-file 是第一个参数。
                cmd.arg(format!("--config-file={}", conf.display()));
                cmd.arg("--no-summary")
                    .arg("--stdout")
                    .arg("--fdpass")
                    .arg(format!("--file-list={}", file_list.display()));
                // 注意：`clamdscan` 会**忽略**所有引擎/限制类参数（大小上限、
                // 归档开关都属于 daemon 配置），传了只会制造“我设了限制”的
                // 错觉。限制与病毒库档位由我们生成的 clamd.conf 保证。深度模式
                // 本来就不会走到这里。
                cmd
            }
        }
    }

    /// 扫描结果写回缓存前，确认文件的身份仍是预筛时看到的那一个。
    ///
    /// 预筛算哈希与 clamscan 真正读文件之间有时间窗口（大批量扫描时可能几十
    /// 秒）：文件若在中途被替换，把"扫的是 A"的结论记到 B 的哈希上，之后任何
    /// 内容为 A 的文件（可能是真恶意样本）都会命中这条 clean 记录。宁可不缓存，
    /// 也不能把结果安到错误的内容上。
    fn identity_unchanged(path: &str, candidate: &ScanCandidate) -> bool {
        std::fs::metadata(path)
            .ok()
            .is_some_and(|m| m.is_file() && cache::stamp_of(&m) == candidate.stamp)
    }

    /// 执行一批文件扫描。独立 `clamscan` 每次 spawn 都要重新加载病毒库（约数秒）；
    /// 常驻 `clamd`（`clamdscan`）则把任务提交给已经在内存里持有病毒库的守护进程。
    fn run_clamscan_batch(
        work: ClamscanWork,
        backend: ClamBackend,
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
        selection: &paths::DatabaseSelection,
    ) -> ClamscanOutcome {
        let mut scanned = work.scanned;
        let mut cache = work.cache;
        let to_scan = work.to_scan;
        let hash_by_path = work.hash_by_path;
        let deep_mode = work.deep_mode;
        let bytecode = work.bytecode;
        let pending = to_scan.len();

        let _ = tx.send(ScanEvent::EngineLoading { remaining: pending });

        let temp_path =
            std::env::temp_dir().join(format!("clv3000_scanlist_{}.txt", std::process::id()));
        if let Err(e) = write_path_list(&temp_path, &to_scan) {
            let _ = tx.send(ScanEvent::Error(format!("Failed to write scan list: {e}")));
            return (scanned, cache, None);
        }

        let mut cmd = build_engine_command(&backend, deep_mode, bytecode, &temp_path, selection);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&temp_path);
                let _ = tx.send(ScanEvent::Error(format!(
                    "Failed to start scan engine: {e}"
                )));
                return (scanned, cache, None);
            }
        };

        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = std::fs::remove_file(&temp_path);
                let _ = tx.send(ScanEvent::Error(
                    "Failed to read scan engine stdout".to_string(),
                ));
                return (scanned, cache, None);
            }
        };
        let stderr = child.stderr.take();
        let child = Arc::new(Mutex::new(child));

        let watchdog_cancel = cancel.clone();
        let watchdog_child = Arc::clone(&child);
        let watchdog_done = Arc::new(AtomicBool::new(false));
        let watchdog_done_flag = Arc::clone(&watchdog_done);
        let watchdog = std::thread::spawn(move || {
            while !watchdog_done_flag.load(Ordering::SeqCst) {
                if watchdog_cancel.load(Ordering::SeqCst) {
                    if let Ok(mut c) = watchdog_child.lock() {
                        let _ = c.kill();
                    }
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });

        let stderr_thread = std::thread::spawn(move || -> String {
            let Some(stderr) = stderr else {
                return String::new();
            };
            super::super::collect_lines_skip_invalid_utf8(stderr).join("\n")
        });

        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Some(path) = line.strip_prefix("Scanning ") {
                let path = path.trim();
                if !path.is_empty() {
                    let _ = tx.send(ScanEvent::ScanningFile {
                        path: path.to_string(),
                    });
                }
                continue;
            }
            if let Some((path, status)) = rsplit_result_line(&line) {
                let verdict = parse_verdict(status);
                // 只有真正扫过的文件（干净或检出）才写缓存；`Unscannable`（clamscan
                // 报 "Access denied"/"No such file" 之类，没能真正打开/扫描这个文件）
                // 绝不能被记成"clean"——否则下次遇到同一份内容会直接跳过 ClamAV，
                // 把"没扫成"永久当成"扫过且安全"，缓存 TTL 到期前都揪不出真的威胁。
                if !matches!(verdict, ScanVerdict::Unscannable)
                    && let Some(candidate) = hash_by_path.get(path)
                    && identity_unchanged(path, candidate)
                {
                    let result = match &verdict {
                        ScanVerdict::Infected(name) => name.clone(),
                        _ => "clean".to_string(),
                    };
                    cache.insert(&candidate.hash, &result);
                }
                scanned += 1;
                let (infected, incomplete) = match verdict {
                    ScanVerdict::Infected(name) => (Some(name), None),
                    ScanVerdict::Clean => (None, None),
                    ScanVerdict::Unscannable => (None, Some(IncompleteReason::Inaccessible)),
                };
                let _ = tx.send(ScanEvent::FileScanned {
                    path: path.to_string(),
                    infected,
                    incomplete,
                });
            }
        }

        watchdog_done.store(true, Ordering::SeqCst);
        let _ = watchdog.join();
        let stderr_output = stderr_thread.join().unwrap_or_default();

        let exit_status = match child.lock() {
            Ok(mut c) => c.wait().ok(),
            Err(_) => None,
        };

        let _ = std::fs::remove_file(&temp_path);
        let stderr = if stderr_output.is_empty() {
            None
        } else {
            Some(stderr_output)
        };
        // 退出码 1 是 clamscan 的"发现病毒"，不是失败。其余非 0（含被信号打断）
        // 必须显式上报：此前只在"一个文件都没扫到"时才发 Error，导致批量扫描
        // 中途崩掉后 UI/代理仍把这次扫描当成正常完成，甚至据此清除已知威胁。
        let engine_failed = !cancel.load(Ordering::SeqCst)
            && match &exit_status {
                Some(status) => !status.success() && status.code() != Some(1),
                None => true,
            };
        if engine_failed {
            let detail = stderr.clone().unwrap_or_else(|| match &exit_status {
                Some(status) => format!("scan engine exited with status {status}"),
                None => "scan engine could not be waited for".to_string(),
            });
            let _ = tx.send(ScanEvent::Error(detail));
        }
        (scanned, cache, stderr)
    }

    /// 用 clamd 的 `INSTREAM` 扫描一批文件：**单次读取**，内容一边发给守护
    /// 进程一边算 BLAKE3。
    ///
    /// 旧流程是"预筛读一遍算哈希 → 把路径交给 clamdscan、守护进程再读一遍"，
    /// 全盘首扫（缓存全 miss）会把每个文件的 IO 翻倍。这里把两次读合成一次，
    /// 而且哈希与扫描结论来自同一份字节：不存在"算完哈希、扫描前被替换"的
    /// 窗口，`identity_unchanged` 那套兜底也不需要了。
    ///
    /// 单个文件没拿到明确结论（连接断开、超时、`INSTREAM size limit exceeded`）
    /// 一律上报为 `Inaccessible`：绝不能把"没扫成"记成干净。
    fn run_instream_batch(
        work: ClamscanWork,
        socket: &Path,
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
    ) -> ClamscanOutcome {
        let ClamscanWork {
            to_scan,
            mut cache,
            mut scanned,
            ..
        } = work;
        let _ = tx.send(ScanEvent::EngineLoading {
            remaining: to_scan.len(),
        });
        let timeout = std::time::Duration::from_secs(INSTREAM_TIMEOUT_SECS);
        let mut error_reported = false;

        for path in to_scan {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            let path_str = path.display().to_string();
            let mut file = match std::fs::File::open(&path) {
                Ok(file) => file,
                Err(_) => {
                    scanned += 1;
                    let _ = tx.send(ScanEvent::FileScanned {
                        path: path_str,
                        infected: None,
                        incomplete: Some(IncompleteReason::Inaccessible),
                    });
                    continue;
                }
            };
            // 扫描前后各取一次身份：只有两次一致才把"路径 → 哈希"写进索引；
            // 扫描中途被改写时内容哈希仍然有效（它描述的就是流给 clamd 的
            // 那些字节），但路径映射会指向错误内容，宁可不记。
            let before = file.metadata().ok().map(|m| cache::stamp_of(&m));
            match clamd::scan_reader(socket, &mut file, timeout, cancel) {
                Ok((verdict, hash)) => {
                    let result = match &verdict {
                        clamd::StreamVerdict::Clean => "clean",
                        clamd::StreamVerdict::Infected(virus) => virus.as_str(),
                    };
                    cache.insert(&hash, result);
                    let after = file.metadata().ok().map(|m| cache::stamp_of(&m));
                    if before.is_some()
                        && before == after
                        && !path_str.starts_with("/proc/")
                        && let Some(stamp) = after
                    {
                        cache.remember_path_hash(&path_str, stamp, &hash);
                    }
                    scanned += 1;
                    let infected = match verdict {
                        clamd::StreamVerdict::Clean => None,
                        clamd::StreamVerdict::Infected(virus) => Some(virus),
                    };
                    let _ = tx.send(ScanEvent::FileScanned {
                        path: path_str,
                        infected,
                        incomplete: None,
                    });
                }
                // 用户取消不是错误：直接结束，剩下的文件不再扫。
                Err(_) if cancel.load(Ordering::SeqCst) => break,
                Err(err) => {
                    // 只在第一条上发引擎错误（守护进程挂掉时每个文件都会失败，
                    // 刷屏只会把真正有用的信息淹掉）；每个文件仍然各自记一条
                    // `Inaccessible`，它们在完成页上是可见的"未扫描"清单。
                    if !error_reported {
                        let _ = tx.send(ScanEvent::Error(format!(
                            "Scan engine error on {path_str}: {err}"
                        )));
                        error_reported = true;
                    }
                    scanned += 1;
                    let _ = tx.send(ScanEvent::FileScanned {
                        path: path_str,
                        infected: None,
                        incomplete: Some(IncompleteReason::Inaccessible),
                    });
                }
            }
        }
        (scanned, cache, None)
    }

    /// 先发 `Finished` 让 UI 立刻进入 Done，再在后台线程落盘基因缓存（避免重写
    /// 几十 MB 的 .tsv 阻塞扫描线程、拖慢 Done 页出现）。
    fn finish_scan(
        start: Instant,
        scanned: usize,
        cancel: &CancelFlag,
        tx: &Sender<ScanEvent>,
        cache: cache::ScanCache,
    ) {
        let cancelled = cancel.load(Ordering::SeqCst);
        let _ = tx.send(ScanEvent::Finished {
            scanned,
            elapsed: start.elapsed(),
            cancelled,
        });
        std::thread::spawn(move || {
            let mut cache = cache;
            cache.save();
        });
    }

    /// 把路径列表写入临时文件，每行一个路径（LF 换行，UTF-8 无 BOM）。
    fn write_path_list(path: &Path, paths: &[PathBuf]) -> std::io::Result<()> {
        let mut file = std::fs::File::create(path)?;
        for p in paths {
            writeln!(file, "{}", p.display())?;
        }
        file.flush()?;
        Ok(())
    }

    /// clamscan 一行输出形如 `/path/to/file: OK` 或
    /// `/path/to/file: Win.Test.EICAR_HDB-1 FOUND`。
    /// 用 `rsplit_once(": ")` 找最后一个 "冒号+空格" 作为状态分隔符是安全的：
    /// 路径本身（macOS 用 `/`、Windows 用 `X:\`）不含状态分隔所需的 "colon+space"，
    /// 而 `-v` 的 `Scanning <path>` 提示行没有 ": " 会被过滤掉。
    fn rsplit_result_line(line: &str) -> Option<(&str, &str)> {
        line.rsplit_once(": ")
    }

    /// clamscan 对一个文件给出的三种可能结果。区分 `Unscannable` 是关键——它覆盖
    /// `Access denied`/`Can't open file`/`No such file` 之类"clamscan 没能真正打开
    /// 或扫描这个文件"的状态行，既不是 `OK` 也没有 ` FOUND` 后缀。旧实现把这类
    /// 状态一律并进"没检出"分支，调用点又把"没检出"直接当"clean"写缓存——等于把
    /// "根本没扫"缓存成"扫过且干净"。
    ///
    /// `Empty file` 是唯一的例外：文件里一个字节都没有，不可能携带可执行载荷，
    /// ClamAV 只是报告"没东西可扫"。把它归为 clean，否则每个空文件都会被算成
    /// 一个检测缺口（实测闪电扫描里大量 `.log`/临时文件都是空的）。
    enum ScanVerdict {
        Clean,
        Infected(String),
        Unscannable,
    }

    fn parse_verdict(status: &str) -> ScanVerdict {
        let status = status.trim();
        // `Empty file` 是唯一的良性例外：文件里一个字节都没有，不可能携带可执行
        // 载荷，ClamAV 只是报告"没东西可扫"。归为 clean，否则每个空文件都会被算成
        // 一个检测缺口（实测闪电扫描里大量 `.log`/临时文件都是空的）。
        if status == "OK" || status.eq_ignore_ascii_case("Empty file") {
            ScanVerdict::Clean
        } else if let Some(name) = status.strip_suffix(" FOUND") {
            ScanVerdict::Infected(name.to_string())
        } else {
            ScanVerdict::Unscannable
        }
    }

    /// 速度优化相关的扫描开关。默认只扫 ELF；`deep_mode` 打开全部格式解析与
    /// bytecode/PUA，并放宽大小/单文件超时——用于「深度模式」和自定义目录扫描，
    /// 能覆盖脚本/文档载荷与拆包木马，代价是明显更慢。
    ///
    /// `bytecode`：用户选了启发式病毒库档位。快速模式平时关 bytecode（JIT 编译
    /// 执行是单文件耗时杀手），但启发式档的库里就是 `.cbc` 规则——再关掉等于
    /// 用户选了启发式却一条规则都不跑，所以这一档必须打开。
    fn apply_scan_flags(cmd: &mut Command, deep_mode: bool, bytecode: bool) {
        // ELF 解析：Linux 的可执行文件/共享库就是 ELF，必须开。
        cmd.arg("--scan-elf=yes");

        if deep_mode {
            cmd.arg("--scan-archive=yes")
                .arg("--scan-mail=yes")
                .arg("--scan-pdf=yes")
                .arg("--scan-html=yes")
                .arg("--scan-xmldocs=yes")
                .arg("--scan-swf=yes")
                .arg("--scan-hwp3=yes")
                .arg("--scan-onenote=yes")
                .arg("--scan-image=yes")
                .arg("--scan-image-fuzzy-hash=yes")
                .arg("--phishing-sigs=yes")
                .arg("--phishing-scan-urls=yes")
                .arg("--bytecode=yes")
                .arg("--detect-pua=yes")
                .arg(format!(
                    "--max-filesize={}M",
                    MAX_FILESIZE_DEEP / (1024 * 1024)
                ))
                .arg("--max-scansize=2000M")
                .arg("--max-scantime=60000");
        } else {
            // 关闭 bytecode（单文件耗时杀手：JIT 编译+模拟执行，最多 5s）与 PUA 签名匹配。
            // 启发式档例外：见函数文档。
            cmd.arg("--scan-archive=no") // 目标是独立可执行文件，非自解压包
                .arg("--scan-mail=no")
                .arg("--scan-pdf=no")
                .arg("--scan-html=no")
                .arg("--scan-xmldocs=no")
                .arg("--scan-swf=no")
                .arg("--scan-hwp3=no")
                .arg("--scan-onenote=no")
                .arg("--scan-image=no")
                .arg("--scan-image-fuzzy-hash=no")
                .arg("--phishing-sigs=no")
                .arg("--phishing-scan-urls=no")
                .arg(if bytecode {
                    "--bytecode=yes"
                } else {
                    "--bytecode=no"
                })
                .arg("--detect-pua=no")
                // 大小与超时限制：跳过过大的文件、限制单文件扫描时间。
                .arg(format!(
                    "--max-filesize={}M",
                    MAX_FILESIZE_FAST / (1024 * 1024)
                ))
                .arg("--max-scansize=200M")
                .arg("--max-scantime=5000");
        }

        // Linux 没有 PE，关掉省一次解析开销（ELF 由 ClamAV 的 ELF 解析器处理，
        // 不受 --scan-pe 开关影响）。
        cmd.arg("--scan-pe=no");
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// 造一批临时文件（各自内容不同，保证内容哈希不同），返回它们的完整路径。
        fn make_temp_files(dir: &Path, count: usize) -> Vec<PathBuf> {
            let mut paths = Vec::with_capacity(count);
            for i in 0..count {
                let p = dir.join(format!("f{i}.bin"));
                let mut f = std::fs::File::create(&p).unwrap();
                // 内容跟着索引变化，保证每个文件的 blake3 哈希互不相同。
                write!(f, "clv3000-prescan-test-file-{i}").unwrap();
                paths.push(p);
            }
            paths
        }

        /// 扫描结果回写缓存前必须确认文件身份没变：预筛看到的是 A，扫描前
        /// 被换成 B 时，A 的结论不能记到当前路径上。
        #[test]
        fn cache_write_requires_unchanged_identity() {
            let dir = std::env::temp_dir()
                .join(format!("clv3000-engine-identity-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("sample.bin");
            std::fs::write(&file, b"secure-content").unwrap();

            let meta = std::fs::metadata(&file).unwrap();
            let candidate = ScanCandidate {
                hash: "deadbeef".to_string(),
                stamp: cache::stamp_of(&meta),
            };
            assert!(identity_unchanged(file.to_str().unwrap(), &candidate));

            // 替换成不同长度的内容：身份必然变化。
            std::fs::write(&file, b"different-and-longer").unwrap();
            assert!(
                !identity_unchanged(file.to_str().unwrap(), &candidate),
                "文件已被替换时不得把旧结论写入缓存"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// 并行预筛（`prescan`，走 `thread::scope` 分片）在足够多文件、多核机器
        /// 上会真的分片跑多个 worker——结果必须跟"只读快照 + 单线程顺序处理"
        /// （`prescan_chunk` 一次性喂完整列表）在同样输入下完全一致：冷缓存 +
        /// 未签名的临时文件，两条路径都该把全部文件判定为"需要交给 clamscan"，
        /// 一个不多一个不少。这是这次改动里风险最高的部分（多线程分片处理 +
        /// 结果聚合 + 写回真正的缓存）——早期实现让多个 worker 直接共享一个
        /// `Mutex<ScanCache>`，在这台机器上 6 个 worker 并发下直接卡死（细节
        /// 见 `prescan`/`cache::CacheSnapshot` 的文档），这个测试就是为了盯住
        /// 不要回归到那个设计：必须验证没有死锁、没有路径丢失/重复。
        #[test]
        fn parallel_prescan_matches_sequential_on_cold_cache() {
            let dir = std::env::temp_dir().join("clv3000_engine_test_parallel");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            // 造够多文件、确保触发并行分支（PRESCAN_MIN_FILES_PER_WORKER=32，
            // 总数需 ≥ 64 才会尝试并行；200 个在多核机器上必然分给 >1 个 worker）。
            const N: usize = 200;
            let paths = make_temp_files(&dir, N);

            let (tx, _rx) = std::sync::mpsc::channel();
            let cancel = crate::scan::new_cancel_flag();

            let mut cache_a = cache::ScanCache::open_for_files(&dir.join("cache_a.tsv"), &[]);
            let (to_scan_par, hash_par, scanned_par) =
                prescan(&paths, &tx, &cancel, &mut cache_a, false, false);

            let cache_b = cache::ScanCache::open_for_files(&dir.join("cache_b.tsv"), &[]);
            let snapshot_b = cache_b.snapshot();
            let (to_scan_seq, hash_seq, scanned_seq, _writes) =
                prescan_chunk(&paths, &snapshot_b, &tx, &cancel, MAX_FILESIZE_FAST, false);

            // 冷缓存 + 未签名的临时文件：两条路径都应该把全部文件判定为
            // "需要 clamscan"，没有文件被就地判定。
            assert_eq!(scanned_par, 0, "冷缓存下不该有文件被就地判定");
            assert_eq!(scanned_seq, 0);
            assert_eq!(to_scan_par.len(), N);
            assert_eq!(to_scan_seq.len(), N);

            // 用集合比较而非顺序比较：并行分片之间完成的先后顺序不保证跟输入
            // 顺序一致（每个 chunk 内部顺序保留，chunk 之间谁先 push 进
            // `results` 不确定），但集合内容必须跟输入完全对上。
            let set_par: std::collections::HashSet<_> = to_scan_par.iter().collect();
            let set_seq: std::collections::HashSet<_> = to_scan_seq.iter().collect();
            let input_set: std::collections::HashSet<_> = paths.iter().collect();
            assert_eq!(set_par, input_set, "并行预筛必须覆盖全部输入路径，不丢不重");
            assert_eq!(set_seq, input_set);

            // hash_by_path 要覆盖每一个 to_scan 里的路径——这些文件都很小，
            // 能正常读出内容哈希，clamscan 结果回写缓存需要这份映射。
            for p in &to_scan_par {
                assert!(
                    hash_par.contains_key(&p.display().to_string()),
                    "to_scan 里的路径必须有对应的哈希记录"
                );
            }
            assert_eq!(hash_par.len(), N);
            assert_eq!(hash_seq.len(), N);

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// 端到端验证 `quick_hash`/`remember_path_hash` 接上 `prescan` 之后的
        /// 正确性：第一轮冷缓存全部进 `to_scan`，模拟 clamscan 扫完后把结果
        /// （clean）回写缓存并落盘；第二轮重新打开缓存对同一批文件再跑一次
        /// 预筛，应该全部被缓存就地判定为 clean，一个都不用再交给 clamscan。
        /// I/O 节省本身已经在 `cache.rs` 的单元测试里直接验证过，这里关心的
        /// 是接线正确性——如果 `quick_hash`/`remember_path_hash` 用的 key
        /// 不一致，或者 size/mtime 换算哪里错了，第二轮会退化成又全部落进
        /// `to_scan`，测试会失败。用 `prescan()`（而不是更底层的
        /// `prescan_chunk`）走完整路径，顺带验证 `CacheWrite` 的合并写回逻辑。
        #[test]
        fn prescan_reuses_cache_across_two_passes() {
            let dir = std::env::temp_dir().join("clv3000_engine_test_cache_reuse");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            const N: usize = 10;
            let paths = make_temp_files(&dir, N);
            let (tx, _rx) = std::sync::mpsc::channel();
            let cancel = crate::scan::new_cancel_flag();
            let cache_path = dir.join("cache.tsv");

            // 第一轮：冷缓存，全部落进 to_scan；模拟 clamscan 扫完把结果回写
            // 缓存（跟 `run_clamscan_batch` 里"OK → clean"的逻辑一致）。
            {
                let mut cache = cache::ScanCache::open_for_files(&cache_path, &[]);
                let (to_scan, hash_by_path, scanned) =
                    prescan(&paths, &tx, &cancel, &mut cache, false, false);
                assert_eq!(to_scan.len(), N);
                assert_eq!(scanned, 0);
                for p in &to_scan {
                    let candidate = hash_by_path.get(&p.display().to_string()).unwrap();
                    cache.insert(&candidate.hash, "clean");
                }
                cache.save();
            }

            // 第二轮：重新 open（模拟下一次扫描），缓存里已经有这批文件的记录——
            // 应该全部被就地判定为 clean，不再进 to_scan。
            {
                let mut cache = cache::ScanCache::open_for_files(&cache_path, &[]);
                let (to_scan, _hash_by_path, scanned) =
                    prescan(&paths, &tx, &cancel, &mut cache, false, false);
                assert_eq!(
                    to_scan.len(),
                    0,
                    "第二轮缓存应该全部命中，不需要再交给 clamscan"
                );
                assert_eq!(scanned, N);
            }

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// clamscan 的状态行分类：`Empty file` 必须是 clean（没东西可扫，不是缺口），
        /// 打不开/不存在的必须是缺口，` FOUND` 必须带出病毒名。
        #[test]
        fn verdict_classification_matches_clamscan_statuses() {
            assert!(matches!(parse_verdict("OK"), ScanVerdict::Clean));
            assert!(matches!(parse_verdict("Empty file"), ScanVerdict::Clean));
            assert!(matches!(parse_verdict("empty file"), ScanVerdict::Clean));
            match parse_verdict("Win.Test.EICAR_HDB-1 FOUND") {
                ScanVerdict::Infected(name) => assert_eq!(name, "Win.Test.EICAR_HDB-1"),
                _ => panic!("FOUND 必须判定为感染"),
            }
            assert!(matches!(
                parse_verdict("Access denied"),
                ScanVerdict::Unscannable
            ));
            assert!(matches!(
                parse_verdict("No such file or directory"),
                ScanVerdict::Unscannable
            ));
        }

        /// 超过 `--max-filesize` 的文件 ClamAV 会报 `OK`（假定干净）。预筛必须在
        /// 交给 clamscan 之前就把它标记成"未完整扫描"，否则大文件是静默缺口。
        #[test]
        fn oversize_file_is_reported_incomplete_not_clean() {
            let dir = std::env::temp_dir().join("clv3000_engine_test_oversize");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let db_dir = dir.join("db");
            std::fs::create_dir_all(&db_dir).unwrap();
            let p = dir.join("big.bin");
            std::fs::write(&p, b"some content").unwrap();

            let cache = cache::ScanCache::open_for_files(&dir.join("cache.tsv"), &[]);
            let snapshot = cache.snapshot();
            let (tx, rx) = std::sync::mpsc::channel();
            let mut writes = Vec::new();
            // 阈值设成 4 字节，让 12 字节的文件必然"超限"，不必真的造一个 100MB 文件。
            let outcome = prescan_one(&p, &snapshot, &tx, &mut writes, 4, false);
            assert!(matches!(outcome, PrescanOutcome::Resolved));

            let mut saw_incomplete = false;
            while let Ok(event) = rx.try_recv() {
                if let ScanEvent::FileScanned { incomplete, .. } = event {
                    saw_incomplete = incomplete.is_some();
                }
            }
            assert!(
                saw_incomplete,
                "超限文件必须标记为未完整扫描，而不是静默当作干净"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// 枚举之后文件消失是正常竞态，应当静默跳过：既不交给 clamscan，也不能
        /// 发出一条"未能扫描"把用户吓一跳（闪电扫描里几百条幻影路径的教训）。
        #[test]
        fn vanished_file_is_skipped_without_false_gap() {
            let dir = std::env::temp_dir().join("clv3000_engine_test_vanished");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let db_dir = dir.join("db");
            std::fs::create_dir_all(&db_dir).unwrap();
            let p = dir.join("gone.bin");
            std::fs::write(&p, b"data").unwrap();

            let cache = cache::ScanCache::open_for_files(&dir.join("cache.tsv"), &[]);
            let snapshot = cache.snapshot();
            let (tx, rx) = std::sync::mpsc::channel();
            let mut writes = Vec::new();

            std::fs::remove_file(&p).unwrap();
            let outcome = prescan_one(&p, &snapshot, &tx, &mut writes, MAX_FILESIZE_FAST, false);
            assert!(matches!(outcome, PrescanOutcome::Vanished));

            while let Ok(event) = rx.try_recv() {
                assert!(
                    !matches!(event, ScanEvent::FileScanned { .. }),
                    "消失的文件不应产生 FileScanned（无论 clean 还是缺口）"
                );
            }

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// 独立 clamscan 必须**逐文件**传 `--database=`：档位选了 daily-only
        /// 就不能顺手把同目录的 main 也加载进来（那正是档位想避免的开销）。
        #[test]
        fn standalone_command_passes_selected_db_files_only() {
            let dir = std::env::temp_dir().join("clv3000_engine_test_dbargs");
            let daily = dir.join("daily.cvd");
            let main = dir.join("main.cvd");
            let file_list = dir.join("list.txt");
            let selection = paths::DatabaseSelection {
                dir: Some(dir.clone()),
                files: vec![main.clone(), daily.clone()],
                missing: Vec::new(),
            };

            let cmd = build_engine_command(
                &ClamBackend::Standalone,
                false,
                false,
                &file_list,
                &selection,
            );
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();

            assert!(args.contains(&format!("--database={}", daily.display())));
            assert!(args.contains(&format!("--database={}", main.display())));
            // 没有库文件时不能传 `--database=`（空值会让 clamscan 直接报错）。
            assert!(!args.iter().any(|a| a == "--database="));
            // 默认档不打开 bytecode（启发式档才开，见下一个断言）。
            assert!(args.iter().any(|a| a == "--bytecode=no"));
        }

        /// 启发式档：独立 clamscan 必须打开 bytecode，否则库里的 `.cbc`
        /// 规则一条都不会执行——用户选了启发式却什么都得不到。
        #[test]
        fn heuristic_profile_enables_bytecode_flag() {
            let dir = std::env::temp_dir().join("clv3000_engine_test_bytecode_flag");
            let file_list = dir.join("list.txt");
            let selection = paths::DatabaseSelection {
                dir: Some(dir.clone()),
                files: vec![dir.join("daily.cvd"), dir.join("bytecode.cvd")],
                missing: Vec::new(),
            };

            let cmd = build_engine_command(
                &ClamBackend::Standalone,
                false,
                DatabaseProfile::Bytecode.bytecode(),
                &file_list,
                &selection,
            );
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();

            assert!(args.iter().any(|a| a == "--bytecode=yes"));
            assert!(!args.iter().any(|a| a == "--bytecode=no"));
        }

        /// 真机端到端验证 `INSTREAM` 快速扫描路径（默认 `#[ignore]`）。
        ///
        /// 需要本机装有 `clamd` + 病毒库：
        ///
        /// ```text
        /// XDG_CONFIG_HOME=/tmp/clv-e2e cargo test instream_against_real_clamd -- --ignored --nocapture
        /// ```
        ///
        /// 用 `XDG_CONFIG_HOME` 隔离私有 clamd 的 socket/配置/扫描缓存，避免污染
        /// 开发者真实的 `~/.config/CLV3000`。
        #[test]
        #[ignore = "needs clamd + virus database; run manually (see doc comment)"]
        fn instream_against_real_clamd() {
            use crate::scan::ScanEvent;
            let dir =
                std::env::temp_dir().join(format!("clv3000-instream-e2e-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let clean = dir.join("clean.bin");
            std::fs::write(&clean, b"hello, this file is harmless\n").unwrap();
            let empty = dir.join("empty.bin");
            std::fs::write(&empty, b"").unwrap();
            let eicar = dir.join("eicar.bin");
            std::fs::write(
                &eicar,
                b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            )
            .unwrap();

            let profile = DatabaseProfile::Daily;
            assert!(
                paths::resolve_database(profile).available(),
                "需要先装好病毒库（freshclam）"
            );
            let (tx, rx) = std::sync::mpsc::channel();
            let paths = vec![clean.clone(), empty.clone(), eicar.clone()];
            super::run(
                PathSource::InMemory(paths),
                tx,
                crate::scan::new_cancel_flag(),
                false,
                true,
                profile,
            );

            let mut infected = Vec::new();
            let mut incomplete = Vec::new();
            let mut errors = Vec::new();
            for event in rx.iter() {
                match event {
                    ScanEvent::FileScanned {
                        path,
                        infected: Some(name),
                        ..
                    } => infected.push((path, name)),
                    ScanEvent::FileScanned {
                        path,
                        incomplete: Some(_),
                        ..
                    } => incomplete.push(path),
                    ScanEvent::Error(e) => errors.push(e),
                    ScanEvent::Finished { .. } => break,
                    _ => {}
                }
            }
            assert!(
                infected
                    .iter()
                    .any(|(p, name)| p.ends_with("eicar.bin") && name.contains("Eicar")),
                "EICAR 必须被检出: {infected:?}"
            );
            assert!(
                !infected.iter().any(|(p, _)| p.ends_with("clean.bin")),
                "干净文件不能报毒"
            );
            assert!(incomplete.is_empty(), "不该有未扫描文件: {incomplete:?}");
            assert!(errors.is_empty(), "不该有引擎错误: {errors:?}");

            // 第二轮：路径索引/内容缓存应当全部命中，不再把任何文件交给 clamd
            // （没有 `EngineLoading` 就说明 `pending == 0`，一次文件读取都没发生）。
            // 缓存落盘在 `finish_scan` 的后台线程里（不能拖慢 Done 页出现），
            // 这里先等它写完。增量落盘写的是 `scan_cache.delta`（主文件只在
            // 压缩时重写），两个都认。
            let cache_file = paths::app_data_dir().join("scan_cache.tsv");
            let delta = cache::delta_file(&cache_file);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !cache_file.exists() && !delta.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(
                cache_file.exists() || delta.exists(),
                "扫描缓存必须落盘: {cache_file:?}"
            );
            let (tx2, rx2) = std::sync::mpsc::channel();
            super::run(
                PathSource::InMemory(vec![clean.clone(), empty.clone(), eicar.clone()]),
                tx2,
                crate::scan::new_cancel_flag(),
                false,
                true,
                profile,
            );
            let mut second_events = Vec::new();
            for event in rx2.iter() {
                let finished = matches!(event, ScanEvent::Finished { .. });
                second_events.push(event);
                if finished {
                    break;
                }
            }
            assert!(
                !second_events
                    .iter()
                    .any(|e| matches!(e, ScanEvent::EngineLoading { .. })),
                "缓存全命中时不该再打开扫描引擎: {second_events:?}"
            );
            assert!(
                second_events.iter().any(|e| matches!(
                    e,
                    ScanEvent::FileScanned { path, infected: Some(_), .. } if path.ends_with("eicar.bin")
                )),
                "缓存命中也要报出已知检出: {second_events:?}"
            );
            // 私有 clamd 会常驻（这正是它快的原因），测试结束要收掉，别给
            // 开发机留下一个独立 XDG 下的守护进程。
            let _ = crate::scan::clamd::stop_user_daemon();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
