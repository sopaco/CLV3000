//! 文件基因扫描缓存：用文件内容的 BLAKE3 哈希作为"基因"，
//! 把"这个基因上次扫出来是干净 / 某个病毒名"记到磁盘，下次遇到相同内容直接复用结果，
//! 不浪费 ClamAV 的逐文件扫描时间。
//!
//! 关键安全约束：每条缓存都记了当时的病毒库版本号（db_revision）。
//! freshclam 更新病毒库后 db_revision 会变，旧条目一律按"未命中"处理，
//! 保证"新签名能揪出旧缓存判定为干净的文件"。再叠加一个 TTL 兜底。
//!
//! 容量控制（低端机友好）：
//! - 条目上限 `MAX_ENTRIES`，超过后按"最久未用（last_used）"淘汰，避免无限膨胀占满内存/磁盘。
//! - 每条记录带 TTL（默认 30 天），过期的在每次压缩落盘时物理删除；加载超大旧缓存时也会先裁剪。
//! - 落盘是**脏标记驱动**的：只有真的新增/更新过条目才重写。重写所需的文本
//!   在锁内准备（[`ScanCache::prepare_save`]），磁盘写入在**锁外**完成
//!   （[`CachePersist::write`]），避免长期持锁把并发的执行拦截卡住。
//!
//! 存放位置：由 `paths::app_data_dir()` 决定——Linux 为
//! `~/.config/CLV3000/scan_cache.tsv`。深度模式用独立的 `scan_cache_deep.tsv`
//! （判定范围更广，不与 ELF-only 快扫共用缓存）。
//!
//! 第二张表 `<缓存名>_paths.tsv`（同目录，快速/深度各一份）：路径 → 上次的
//! `(文件身份, 内容哈希)`，身份一致时跳过重新读整个文件算哈希（见 `quick_hash`）。
//! 文件名必须跟着主缓存名走——固定叫 `scan_cache_paths.tsv` 会让快速扫描和
//! 深度扫描互相覆盖对方的路径表，加速效果被静默抵消。这是**启发式**加速而非
//! 安全保证——细节和权衡见 `quick_hash` 的文档注释。

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 缓存结果超过这个时长（秒）就当失效，重新扫一次。默认 30 天。
const TTL_SECS: i64 = 30 * 24 * 3600;
/// 缓存条目上限。超过后按最久未用淘汰，避免低端机内存被撑爆。
/// 估算：每条约 80~130 字节（哈希+结果+整型），20 万条约 16~26 MB。
const MAX_ENTRIES: usize = 200_000;
/// 触发淘汰后保留到这个量，留 20% 余量，避免每次插入都触发淘汰。
const TARGET_ENTRIES: usize = 160_000;
/// `path_index`（路径→哈希 快查表）的容量上限/回收目标，跟主索引用同样的量级：
/// 一次全盘扫描覆盖的可执行文件数通常同一个数量级，没必要单独调一套参数。
const MAX_PATH_ENTRIES: usize = 200_000;
const TARGET_PATH_ENTRIES: usize = 160_000;
/// 增量日志（`*.delta`）累计到这个行数就整份压缩成主文件。增量写入让实时
/// 引擎每轮只追加几行；没有这道上限，delta 会无限增长、拖慢每次启动的加载。
const COMPACT_DELTA_LINES: usize = 20_000;

/// 一条记录是否"新鲜"（dbrev 匹配当前病毒库版本 + 没超 TTL）——`ScanCache::lookup`
/// （会顺手刷新 `last_used`）和 `CacheSnapshot::lookup`（只读快照，不刷新）共用
/// 这同一份判定，避免这条安全相关的逻辑在两个地方各写一份、以后改 TTL/dbrev
/// 规则时漏改一处。
fn is_fresh(dbrev: u64, ts: i64, current_rev: u64) -> bool {
    dbrev == current_rev && now_secs() - ts <= TTL_SECS
}

/// 文件身份快照。`path_index`（路径 → 内容哈希）只在整份快照一致时命中。
///
/// 早期版本只比较 `(size, mtime)`，而这两项用户态都能改（`touch -d`、等长改写），
/// 更常见的是**正常工具**也会造成假命中：`tar`/`unzip` 解包会保留 mtime，FAT/exFAT
/// （默认监听 `/media`、`/run/media`）的时间戳粒度是 2 秒，同长度覆盖后 mtime 可能
/// 完全没变。两处叠加的结果是"拿旧内容的哈希当新内容的判定"。
///
/// 这里补上 `ctime` 与 `(dev, ino)`：
/// - `ctime` 由内核在每次 inode 变更（写、chmod、chown、rename）时写入，**用户态
///   无法任意设置**（`utimensat` 只改 mtime）；写操作一定会让它变化。
/// - `(dev, ino)` 区分"路径没变但底层文件被删掉重建"。
///
/// 仍存在一个理论缺口：`ctime` 在粗粒度时间戳的文件系统上分辨率有限（vfat 通常是
/// 2 秒），同一时间片内的等长覆盖可能看不出变化；这也是所有基于元数据的缓存
/// （包括主流桌面杀软）共同的取舍。执行拦截只在读不到内容哈希时依赖它，最终判定
/// 仍然回到病毒库版本校验过的内容缓存（见 `Shared::scan_for_exec`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl FileStamp {
    /// 进程内按 inode 索引的键：同一份文件（硬链/软链/不同挂载路径）共用一条结论。
    pub fn key(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

/// 从 `metadata()` 结果构造身份快照。调用方本来就要 `stat` 一次判断大小，
/// 这里不增加任何系统调用。
pub fn stamp_of(meta: &std::fs::Metadata) -> FileStamp {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0);
    FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime_ns,
        ctime_ns: meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128,
    }
}

/// `path_index` 落盘用的文件路径：跟主缓存文件同目录，文件名取自主缓存的文件名
/// （`scan_cache.tsv` → `scan_cache_paths.tsv`，`scan_cache_deep.tsv` →
/// `scan_cache_deep_paths.tsv`）。
///
/// **不能**固定叫 `scan_cache_paths.tsv`：快速扫描与深度扫描的缓存文件在同一目录，
/// 用固定名会让两份扫描在每次 `save()` 时互相覆盖对方的路径表，`quick_hash` 的
/// 加速效果被静默抵消（哪份最后落盘就只剩哪份）。
fn path_index_file(main_path: &Path) -> PathBuf {
    let stem = main_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "scan_cache".to_string());
    let name = format!("{stem}_paths.tsv");
    main_path
        .parent()
        .map(|d| d.join(&name))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// 增量日志路径：`scan_cache.tsv` → `scan_cache.delta`（路径表同理
/// `scan_cache_paths.delta`）。加载顺序是主文件在前、delta 在后，同 key 后者
/// 覆盖前者——等价于"追加式更新"，但落盘只需要写新条目。
pub(crate) fn delta_file(main_path: &Path) -> PathBuf {
    main_path.with_extension("delta")
}

/// 读一份主索引文件（5 列：hash/result/ts/dbrev/last_used），返回解析成功的
/// 行数。delta 文件用的是同一种行格式，所以复用这一个解析器。列数不对的行
/// 直接跳过——缓存只是加速层，读不懂就重新扫一次。
fn load_index_file(path: &Path, index: &mut HashMap<String, Record>) -> usize {
    let Ok(f) = File::open(path) else {
        return 0;
    };
    let mut lines = 0usize;
    super::for_each_line_skip_invalid_utf8(f, |line| {
        if line.is_empty() {
            return;
        }
        let parts: Vec<&str> = line.splitn(5, '\t').collect();
        if parts.len() != 5 {
            return;
        }
        let Ok(ts) = parts[2].parse::<i64>() else {
            return;
        };
        let Ok(dbrev) = parts[3].parse::<u64>() else {
            return;
        };
        let Ok(last_used) = parts[4].parse::<i64>() else {
            return;
        };
        index.insert(
            parts[0].to_string(),
            Record {
                result: parts[1].to_string(),
                ts,
                dbrev,
                last_used,
            },
        );
        lines += 1;
    });
    lines
}

/// 读一份路径表文件（8 列），返回解析成功的行数。
///
/// path 放最后一列、用 `splitn(8, ..)` 切：前 7 列（hash/dev/ino/size/
/// mtime_ns/ctime_ns/last_used）都是不含 tab 的数字/哈希，剩下的全部（哪怕
/// 真的含 tab）都归给 path，不会因为路径里偶然出现的字符切错列。
fn load_path_file(path: &Path, path_index: &mut HashMap<String, PathStamp>) -> usize {
    let Ok(f) = File::open(path) else {
        return 0;
    };
    let mut lines = 0usize;
    super::for_each_line_skip_invalid_utf8(f, |line| {
        if line.is_empty() {
            return;
        }
        let parts: Vec<&str> = line.splitn(8, '\t').collect();
        if parts.len() < 8 {
            return;
        }
        let Ok(dev) = parts[1].parse::<u64>() else {
            return;
        };
        let Ok(ino) = parts[2].parse::<u64>() else {
            return;
        };
        let Ok(size) = parts[3].parse::<u64>() else {
            return;
        };
        let Ok(mtime_ns) = parts[4].parse::<i128>() else {
            return;
        };
        let Ok(ctime_ns) = parts[5].parse::<i128>() else {
            return;
        };
        let Ok(last_used) = parts[6].parse::<i64>() else {
            return;
        };
        path_index.insert(
            parts[7].to_string(),
            PathStamp {
                stamp: FileStamp {
                    dev,
                    ino,
                    size,
                    mtime_ns,
                    ctime_ns,
                },
                hash: parts[0].to_string(),
                last_used,
            },
        );
        lines += 1;
    });
    lines
}

#[derive(Clone)]
struct Record {
    result: String, // "clean" 或病毒名
    ts: i64,        // 扫描时刻（unix 秒）
    dbrev: u64,     // 当时的病毒库版本号
    last_used: i64, // 最近一次被查询/写入的时刻，用于 LRU 淘汰
}

impl Record {
    /// 落盘用的一行（5 列）。主文件和增量日志用同一种格式。
    fn line(&self, hash: &str) -> String {
        format!(
            "{hash}\t{}\t{}\t{}\t{}\n",
            self.result, self.ts, self.dbrev, self.last_used
        )
    }
}

/// 路径级别的"上次算出来的内容哈希"记录，配合 [`FileStamp`] 判断文件自那时起
/// 是否可能变过。见 [`ScanCache::quick_hash`] 的安全权衡说明。
#[derive(Clone)]
struct PathStamp {
    stamp: FileStamp,
    hash: String,
    last_used: i64,
}

impl PathStamp {
    /// 落盘用的一行（8 列，path 放最后一列）。
    fn line(&self, path: &str) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.hash,
            self.stamp.dev,
            self.stamp.ino,
            self.stamp.size,
            self.stamp.mtime_ns,
            self.stamp.ctime_ns,
            self.last_used,
            path
        )
    }
}

/// `ScanCache` 在某一时刻的不可变只读快照——`snapshot()` 拷贝出当时的两张表
/// （不含 `last_used`，只读路径不需要它）。多个线程可以各自持有 `&CacheSnapshot`
/// 并发读取，不需要任何锁：这是并行预筛（`engine.rs` 的 `prescan`）刻意选择的
/// 设计，用来彻底避开一个真实踩过的死锁（细粒度锁共享 `Mutex<ScanCache>`，6
/// worker 实测卡死在 `pthread_mutex_firstfit_lock_wait`）——完整事故记录见
/// `clv3000-scan-engine-pitfalls` skill，不要再引入跨 worker 共享的可变锁缓存。
///
/// 因此这里不共享任何可变状态：每个 worker 只读 `&CacheSnapshot`（`lookup`/
/// `quick_hash` 的判定逻辑跟 `ScanCache` 完全一致，只是不刷新 `last_used`——
/// 快照本来就是某一时刻的静态拷贝，晚一点点淘汰无所谓，不影响正确性），新学到
/// 的记录（新哈希、新的路径→哈希映射）由调用方本地攢起来，等所有 worker 都
/// 跑完之后单线程一次性写回真正的 `ScanCache`（见 `engine.rs` 的 `CacheWrite`）。
pub struct CacheSnapshot {
    /// hash → (result, dbrev, ts)
    index: HashMap<String, (String, u64, i64)>,
    /// path → (文件身份, 内容哈希)
    path_index: HashMap<String, (FileStamp, String)>,
    current_rev: u64,
}

impl CacheSnapshot {
    /// 跟 `ScanCache::lookup` 同样的 dbrev/TTL 判定（共用 `is_fresh`），只是
    /// 不可变、不刷新 `last_used`。
    pub fn lookup(&self, hash: &str) -> Option<String> {
        let (result, dbrev, ts) = self.index.get(hash)?;
        if !is_fresh(*dbrev, *ts, self.current_rev) {
            return None;
        }
        Some(result.clone())
    }

    /// 跟 `ScanCache::quick_hash` 同样的判定，见其安全权衡说明（文件身份
    /// `(dev, ino, size, mtime, ctime)` 完整一致才命中）。
    pub fn quick_hash(&self, path_key: &str, stamp: &FileStamp) -> Option<String> {
        let (s, hash) = self.path_index.get(path_key)?;
        if s != stamp {
            return None;
        }
        Some(hash.clone())
    }
}

pub struct ScanCache {
    path: PathBuf,
    index: HashMap<String, Record>,
    /// 路径 → 上次记录的 (文件身份, 内容哈希)，命中时跳过整份文件的 blake3
    /// 读取。跟 `index`（内容哈希 → 扫描结果）是两张独立的表：这张表只加速"算
    /// 哈希"这一步，最终判定"clean/病毒"仍然要经过 `index` 那套 dbrev/TTL 校验，
    /// 不会绕过病毒库版本失效机制。
    path_index: HashMap<String, PathStamp>,
    current_rev: u64,
    disabled: bool,
    /// 自上次落盘以来是否新增/更新过条目。`save()` 只在这个标记为真时落盘——
    /// 实时引擎每 30 秒检查一次，若每次都重写整份 TSV（20 万条约 50 MB），
    /// 一天就是上百 GB 的写入。
    dirty: bool,
    /// 尚未落盘的增量条目：key → 已格式化好的一行。落盘时直接追加到
    /// `*.delta`，不用为了几条新记录重写整个表（见 [`CachePersist`]）。
    pending_index: HashMap<String, String>,
    pending_paths: HashMap<String, String>,
    /// 有删除（LRU 淘汰/TTL 清理）时增量日志表达不了，必须整份压缩。
    compact_needed: bool,
    /// 磁盘上现有 delta 文件的行数，用于决定"继续追加"还是"压缩"。
    delta_index_lines: usize,
    delta_path_lines: usize,
}

impl ScanCache {
    /// 打开（或创建）缓存。病毒库身份由**这次真正要加载的库文件列表**决定，
    /// 而不是整个库目录。
    ///
    /// 为什么不能按目录算：病毒库档位（只加载 daily / 加载 main+daily）是可随时
    /// 切换的，同一目录在不同档位下加载的签名数量差一个数量级。若缓存只按目录
    /// 算版本，用户从「只 daily」切到「完整库」后，旧的"clean"判定会继续命中
    /// ——新加进来的几百万条签名永远没机会检一遍这些文件。
    ///
    /// 任何 IO 错误都退化为空缓存——缓存只是加速，绝不能因为它坏了就阻断扫描。
    pub fn open_for_files(path: &Path, db_files: &[PathBuf]) -> Self {
        Self::load(path, db_revision_of(db_files))
    }

    fn load(path: &Path, current_rev: u64) -> Self {
        let mut index: HashMap<String, Record> = HashMap::new();
        let mut path_index: HashMap<String, PathStamp> = HashMap::new();
        load_index_file(path, &mut index);
        load_path_file(&path_index_file(path), &mut path_index);
        // 增量日志后应用：其中是主文件之后新增/更新的条目，同 key 覆盖旧值。
        let delta_index_lines = load_index_file(&delta_file(path), &mut index);
        let delta_path_lines = load_path_file(&delta_file(&path_index_file(path)), &mut path_index);

        // 加载即剔除：过期(TTL)与病毒库版本不符(dbrev)的条目在 `lookup` 里永远命中不了，
        // 直接丢出内存——纯内存操作、零磁盘写，立刻降低低端机常驻内存。
        // 物理删除（重写 .tsv）仍留到下次 `prepare_save` 落盘时做，不在这里增加启动磁盘 I/O。
        let now = now_secs();
        let before_prune = index.len() + path_index.len();
        index.retain(|_, r| r.dbrev == current_rev && now - r.ts <= TTL_SECS);
        // 加载后先裁剪：历史版本没有容量上限，可能积累超大缓存，先按扫描时间保留最近的，
        // 避免把低端机内存一次性吃满。
        if index.len() > TARGET_ENTRIES {
            let mut items: Vec<(i64, String)> =
                index.iter().map(|(h, r)| (r.ts, h.clone())).collect();
            items.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
            for (_, h) in items.into_iter().skip(TARGET_ENTRIES) {
                index.remove(&h);
            }
        }
        if path_index.len() > TARGET_PATH_ENTRIES {
            let mut items: Vec<(i64, String)> = path_index
                .iter()
                .map(|(p, s)| (s.last_used, p.clone()))
                .collect();
            items.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
            for (_, p) in items.into_iter().skip(TARGET_PATH_ENTRIES) {
                path_index.remove(&p);
            }
        }
        // 加载时剔除过条目（过期/dbrev/LRU）：下次落盘必须整份压缩，增量日志
        // 表达不了"删除"，继续追加只会让过期条目永远留在文件里。没有剔除就
        // 直接沿用现有 delta、继续追加，省掉一次进程启动后的全量重写。
        let compact_needed = index.len() + path_index.len() != before_prune;

        ScanCache {
            path: path.to_path_buf(),
            index,
            path_index,
            current_rev,
            disabled: false,
            dirty: false,
            pending_index: HashMap::new(),
            pending_paths: HashMap::new(),
            compact_needed,
            delta_index_lines,
            delta_path_lines,
        }
    }

    /// 当前缓存对应的病毒库版本号。实时扫描进程长期运行，必须定期与磁盘上的
    /// 库文件指纹比较；freshclam 更新后要重建缓存，否则新签名永远扫不到旧
    /// 文件（见 [`revision_for_files`]）。
    pub fn revision(&self) -> u64 {
        self.current_rev
    }

    /// 快速哈希：路径 + 当前文件身份（[`FileStamp`]）与上次记录的一致时，直接
    /// 返回上次算出的内容哈希，跳过重新读取整个文件——重复扫描（"Run Again"、
    /// 隔天再跑一次全盘扫描）里绝大多数文件都没变过，这一步能省掉最贵的
    /// 那部分开销（读盘 + blake3）。
    ///
    /// ⚠️ 安全权衡（务必读完再决定是否需要关掉）：这是**启发式加速**，跟
    /// `authenticode.rs` 的可信签名预筛属于同一类风险。早期版本只比较
    /// `(size, mtime)`，而这两项用户态都能伪造（`touch -d` + 等长改写），
    /// 甚至正常操作也会踩中：`tar`/`unzip` 解包保留 mtime，FAT/exFAT 的时间戳
    /// 粒度是 2 秒。现在比较的是 `(dev, ino, size, mtime, ctime)`：`ctime` 由
    /// 内核在 inode 变更时写入、用户态无法设置，普通写/替换/改权限一定会让它
    /// 变化，所以"保留 mtime 换内容"不再能命中这条快路径。
    ///
    /// 仍存在的缺口：粗粒度时间戳文件系统（vfat 常见 2 秒）上，同一时间片内
    /// 的等长覆盖可能看不出 `ctime` 变化；这是所有基于元数据的缓存（含主流桌面
    /// 杀软）共同的取舍，靠定期全盘扫描 + 病毒库版本失效兜底（换了库版本后
    /// `index` 那张表照样会重新校验）。如果这个权衡对你的场景不可接受，把调用点
    /// 的 `quick_hash` 短路去掉、永远走 `file_hash` 即可完全禁用，不影响其它
    /// 任何功能。
    ///
    /// 并行预筛走的是只读的 [`CacheSnapshot::quick_hash`]（不能共享可变缓存），
    /// 两者判定逻辑完全一致。
    pub fn quick_hash(&mut self, path_key: &str, stamp: &FileStamp) -> Option<String> {
        if self.disabled {
            return None;
        }
        let rec = self.path_index.get_mut(path_key)?;
        if rec.stamp != *stamp {
            return None;
        }
        rec.last_used = now_secs();
        Some(rec.hash.clone())
    }

    /// `quick_hash` 未命中、真的读了整个文件算出哈希之后，记下这次的
    /// `(文件身份) → hash`，供下次同一路径命中 `quick_hash`。
    pub fn remember_path_hash(&mut self, path_key: &str, stamp: FileStamp, hash: &str) {
        if self.disabled {
            return;
        }
        let ts = now_secs();
        let entry = PathStamp {
            stamp,
            hash: hash.to_string(),
            last_used: ts,
        };
        self.pending_paths
            .insert(path_key.to_string(), entry.line(path_key));
        self.path_index.insert(path_key.to_string(), entry);
        self.dirty = true;
        if self.path_index.len() > MAX_PATH_ENTRIES {
            // 淘汰是删除，增量日志表达不了 → 下次落盘整份压缩。
            self.compact_needed = true;
            let mut order: Vec<(i64, String)> = self
                .path_index
                .iter()
                .map(|(p, s)| (s.last_used, p.clone()))
                .collect();
            order.sort_by_key(|(t, _)| *t);
            let drop = order.len() - TARGET_PATH_ENTRIES;
            for (i, (_, p)) in order.into_iter().enumerate() {
                if i >= drop {
                    break;
                }
                self.path_index.remove(&p);
            }
        }
    }

    /// 拷贝出一份不可变只读快照，供多个线程并发只读共享（见 `CacheSnapshot`
    /// 的文档）。
    pub fn snapshot(&self) -> CacheSnapshot {
        CacheSnapshot {
            index: self
                .index
                .iter()
                .map(|(h, r)| (h.clone(), (r.result.clone(), r.dbrev, r.ts)))
                .collect(),
            path_index: self
                .path_index
                .iter()
                .map(|(p, s)| (p.clone(), (s.stamp, s.hash.clone())))
                .collect(),
            current_rev: self.current_rev,
        }
    }

    /// 命中且未过期且病毒库版本一致 → 返回上次结果（"clean" 或病毒名），否则 None。
    /// 命中时顺手刷新 last_used，供 LRU 淘汰参考。
    ///
    /// 同 `quick_hash`：生产代码走的是只读的 `CacheSnapshot::lookup`，这个
    /// 需要 `&mut self` 的版本保留给单线程调用点和单元测试。
    #[allow(dead_code)]
    pub fn lookup(&mut self, hash: &str) -> Option<String> {
        if self.disabled {
            return None;
        }
        let now = now_secs();
        let rec = self.index.get_mut(hash)?;
        if !is_fresh(rec.dbrev, rec.ts, self.current_rev) {
            return None;
        }
        rec.last_used = now;
        Some(rec.result.clone())
    }

    /// 记录一次扫描结果。失败静默忽略。插入后若超容量则触发 LRU 淘汰。
    ///
    /// 淘汰只改内存、不落盘：落盘由 [`Self::prepare_save`] 统一处理。早期版本
    /// 在插入路径里直接 `compact()` 重写整份文件，而插入可能发生在执行拦截
    /// 路径上（`Shared::record`），等于让一次 `execve` 承担几十 MB 的磁盘写。
    pub fn insert(&mut self, hash: &str, result: &str) {
        if self.disabled {
            return;
        }
        let ts = now_secs();
        let record = Record {
            result: result.to_string(),
            ts,
            dbrev: self.current_rev,
            last_used: ts,
        };
        self.pending_index
            .insert(hash.to_string(), record.line(hash));
        self.index.insert(hash.to_string(), record);
        self.dirty = true;
        self.evict_if_needed();
    }

    /// 超过容量上限时：先丢过期条目，仍超限则按 last_used 升序丢最久未用的。
    fn evict_if_needed(&mut self) {
        if self.index.len() <= MAX_ENTRIES {
            return;
        }
        let now = now_secs();
        self.index.retain(|_, r| now - r.ts <= TTL_SECS);
        if self.index.len() > TARGET_ENTRIES {
            let mut order: Vec<(i64, String)> = self
                .index
                .iter()
                .map(|(h, r)| (r.last_used, h.clone()))
                .collect();
            order.sort_by_key(|(t, _)| *t);
            let drop = order.len() - TARGET_ENTRIES;
            for (i, (_, h)) in order.into_iter().enumerate() {
                if i >= drop {
                    break;
                }
                self.index.remove(&h);
            }
        }
        // 有删除：增量日志表达不了，下次落盘整份压缩。
        self.compact_needed = true;
        self.dirty = true;
    }

    /// 自上次落盘以来是否有新增/更新的条目。
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// 收尾：把内存里的索引整体落盘（跳过已过期条目、其余全量重写），
    /// 保证"文件基因缓存"能真正跨次复用。
    ///
    /// 只在有改动时重写（脏标记）。普通闪电/全盘扫描只碰几百~几千个文件，
    /// 旧逻辑要在每次扫描结束时重写最多 20 万条、几十 MB；实时引擎更是每 30
    /// 秒无条件重写一次——这是桌面端最不值得的磁盘写入来源。现在没有新条目
    /// 就什么都不做。
    pub fn save(&mut self) {
        if let Some(persist) = self.prepare_save() {
            if persist.write() {
                persist.commit(self);
            } else {
                persist.restore(self);
            }
        }
    }

    /// 在**锁内**准备好落盘数据（纯内存操作），返回后缓存锁即可释放，
    /// 由调用方在锁外调用 [`CachePersist::write`] 完成磁盘写入，再调用
    /// [`CachePersist::commit`]（成功）或 [`CachePersist::restore`]（失败）。
    ///
    /// 有删除/淘汰时整份压缩；否则只把本轮新增/更新的条目追加到 `*.delta`。
    /// 实时引擎每 30 秒检查一次，活跃时每轮只有几个新文件——不能让每次落盘
    /// 都重写几十 MB。
    ///
    /// 没有改动或已禁用时返回 `None`。
    pub fn prepare_save(&mut self) -> Option<CachePersist> {
        if self.disabled || !self.dirty {
            return None;
        }
        self.dirty = false;
        let pending_index = std::mem::take(&mut self.pending_index);
        let pending_paths = std::mem::take(&mut self.pending_paths);
        let compact = self.compact_needed
            || self.delta_index_lines + pending_index.len() > COMPACT_DELTA_LINES
            || self.delta_path_lines + pending_paths.len() > COMPACT_DELTA_LINES;

        let (index_text, path_text, index_kept, path_kept) = if compact {
            let now = now_secs();
            // 5 列：hash	result	ts	dbrev	last_used。
            let mut index_text = String::new();
            let mut index_kept = 0usize;
            for (h, rec) in &self.index {
                if now - rec.ts > TTL_SECS {
                    continue;
                }
                index_text.push_str(&rec.line(h));
                index_kept += 1;
            }
            // 8 列：hash	dev	ino	size	mtime_ns	ctime_ns	last_used	路径。
            let mut path_text = String::new();
            let mut path_kept = 0usize;
            for (p, s) in &self.path_index {
                if now - s.last_used > TTL_SECS {
                    continue;
                }
                path_text.push_str(&s.line(p));
                path_kept += 1;
            }
            if index_kept == 0 {
                // 全过期：清掉内存，下次从空缓存开始。
                self.index.clear();
            }
            if path_kept == 0 {
                self.path_index.clear();
            }
            (index_text, path_text, index_kept, path_kept)
        } else {
            // 增量：只写本轮新增/更新的条目。`kept` 在增量模式下没有意义
            // （`append_lines` 不会删文件），保持 0。
            (
                pending_index.values().cloned().collect::<String>(),
                pending_paths.values().cloned().collect::<String>(),
                0,
                0,
            )
        };

        Some(CachePersist {
            main: self.path.clone(),
            path_index: path_index_file(&self.path),
            index_text,
            index_kept,
            path_text,
            path_kept,
            compact,
            pending_index,
            pending_paths,
        })
    }
}

/// 待落盘的缓存内容：文本在缓存锁内生成，[`Self::write`] 在锁外执行。
///
/// 这样即使重写 20 万条、几十 MB，也不会占着实时引擎用来查/写缓存的同一把
/// 锁——否则每 30 秒就有一次执行拦截排在磁盘写入后面。
pub struct CachePersist {
    main: PathBuf,
    path_index: PathBuf,
    index_text: String,
    path_text: String,
    index_kept: usize,
    path_kept: usize,
    /// `true` = 整份重写；`false` = 只把增量追加到 `*.delta`。
    compact: bool,
    /// 本次写出的增量条目，commit/restore 需要它们来决定清空还是并回。
    pending_index: HashMap<String, String>,
    pending_paths: HashMap<String, String>,
}

impl CachePersist {
    /// 写盘。返回 `false` 表示失败，调用方应调用 [`Self::restore`] 等下一轮
    /// 重试——否则这批结论会随进程退出永久丢失。
    pub fn write(&self) -> bool {
        if self.compact {
            let main_ok = write_tsv(&self.main, &self.index_text, self.index_kept);
            let path_ok = write_tsv(&self.path_index, &self.path_text, self.path_kept);
            if main_ok && path_ok {
                // 主文件已经是完整快照，增量日志的内容全部包含在里面。
                let _ = std::fs::remove_file(delta_file(&self.main));
                let _ = std::fs::remove_file(delta_file(&self.path_index));
            }
            main_ok && path_ok
        } else {
            append_lines(&delta_file(&self.main), &self.index_text)
                && append_lines(&delta_file(&self.path_index), &self.path_text)
        }
    }

    /// 写盘成功：清掉本次已落盘的增量，更新 delta 行数。
    pub fn commit(self, cache: &mut ScanCache) {
        if self.compact {
            cache.delta_index_lines = 0;
            cache.delta_path_lines = 0;
        } else {
            cache.delta_index_lines += self.pending_index.len();
            cache.delta_path_lines += self.pending_paths.len();
        }
        cache.compact_needed = false;
        // 写盘期间（缓存锁已释放）worker 可能又写入了新条目：它们不在这份
        // 落盘内容里，必须保持 dirty，等下一轮继续追加。
        cache.dirty = !cache.pending_index.is_empty() || !cache.pending_paths.is_empty();
    }

    /// 写盘失败：把本次没落盘的条目并回 pending（期间新写入的优先），保持 dirty。
    pub fn restore(self, cache: &mut ScanCache) {
        for (k, v) in self.pending_index {
            cache.pending_index.entry(k).or_insert(v);
        }
        for (k, v) in self.pending_paths {
            cache.pending_paths.entry(k).or_insert(v);
        }
        cache.dirty = true;
    }
}

/// 把增量文本追加到 `dest`。空文本表示本轮没有新条目，什么都不做。
fn append_lines(dest: &Path, text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    match OpenOptions::new().create(true).append(true).open(dest) {
        Ok(mut f) => f.write_all(text.as_bytes()).is_ok(),
        Err(_) => false,
    }
}

/// 把一份 TSV 文本原子地写到 `dest`；`kept == 0` 表示没有可保留的条目，
/// 直接删掉旧文件（不能留一份过期内容继续被加载）。
fn write_tsv(dest: &Path, text: &str, kept: usize) -> bool {
    if kept == 0 {
        let _ = std::fs::remove_file(dest);
        return true;
    }
    let tmp = dest.with_extension("compact.tmp");
    // 关键：必须带 `.write(true)`，否则 `create`/`truncate` 会因"无写权限"直接失败、
    // 导致本条缓存永远写不进磁盘（旧代码就漏了这步，缓存从不存在任何落盘）。
    let mut f = match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(_) => return false,
    };
    if f.write_all(text.as_bytes()).is_err() || f.flush().is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    if std::fs::rename(&tmp, dest).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    true
}

/// 一组库文件的版本指纹：`(文件名, 大小, 修改时间)` 排序后拼起来再 BLAKE3。
/// 任一库文件更新或档位切换（文件集合变化）→ 版本号变 → 旧缓存条目自动失效。
///
/// 候选文件里必须包含 `.cud`（增量/自定义签名库）——`src/app/freshclam.rs` 的
/// `database_signature` 判断"freshclam 是否真的更新了库"时看的是
/// `.cvd/.cld/.cud` 三种后缀；这里如果漏掉一种，一次只更新了 `.cud` 的增量
/// 更新就不会改变版本号，旧缓存条目（可能判定为"clean"）会继续被复用到 TTL
/// 到期，新签名扫不出旧文件——两处判据必须一致，否则缓存失效这道安全兜底就
/// 出现了缝隙。
///
/// 读不到（被删/无权限）的文件直接跳过——它本来也不会被引擎加载，跳过等于
/// 把它排除在身份之外，语义一致。
fn db_revision_of(files: &[PathBuf]) -> u64 {
    let mut entries: Vec<(String, u64, u128)> = Vec::new();
    for p in files {
        // `metadata()` 跟随符号链接：库目录里的库文件可能是用户/发行版做的
        // 软链，指纹必须落在真实文件的长度与修改时间上，否则一次库更新都
        // 不会改变版本号。
        let Ok(m) = std::fs::metadata(p) else {
            continue;
        };
        let mtime_ns = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        entries.push((name, m.len(), mtime_ns));
    }
    entries.sort();
    let mut s = String::new();
    for (name, len, mtime) in entries {
        s.push_str(&name);
        s.push(':');
        s.push_str(&len.to_string());
        s.push(':');
        s.push_str(&mtime.to_string());
        s.push('\n');
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(s.as_bytes());
    let h = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&h.as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

/// 按当前磁盘上的库文件计算版本指纹。供长期运行的实时扫描进程判断是否需要
/// 重建缓存；与 [`ScanCache::open_for_files`] 使用同一套 [`db_revision_of`]。
pub fn revision_for_files(files: &[PathBuf]) -> u64 {
    db_revision_of(files)
}

/// 计算文件内容的 BLAKE3 哈希（十六进制）。读不了（被锁/无权限）返回 None，
/// 调用方应退回"交给 ClamAV 扫"。
pub fn file_hash(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(hasher.finalize().to_hex().to_string())
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// 验证修复：insert 后 `save()` 必须真正把索引落盘，且重新打开能命中。
    /// 这正是之前坏掉的行为——旧 `save()` 只在文件 >32MB 或条目 >20 万时才写。
    #[test]
    fn save_persists_and_reload_hits() {
        let dir = std::env::temp_dir().join("clv3000_cache_test");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("scan_cache.tsv");
        let _ = fs::remove_file(&path);

        // 首次：空缓存 → 插入 → 保存
        {
            let mut cache = ScanCache::open_for_files(&path, &[]);
            assert!(!path.exists(), "保存前不应有缓存文件");
            cache.insert("deadbeef", "clean");
            cache.insert("cafebabe", "Win.Test.EICAR_HDB-1");
            cache.save();
        }
        assert!(
            delta_file(&path).exists(),
            "增量落盘必须生成 scan_cache.delta"
        );

        // 二次打开：应能命中上次结果（同一病毒库文件集合 → 同 dbrev）
        let mut cache2 = ScanCache::open_for_files(&path, &[]);
        assert_eq!(cache2.lookup("deadbeef"), Some("clean".to_string()));
        assert_eq!(
            cache2.lookup("cafebabe"),
            Some("Win.Test.EICAR_HDB-1".to_string())
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(delta_file(&path));
        let _ = fs::remove_file(path_index_file(&path));
        let _ = fs::remove_file(delta_file(&path_index_file(&path)));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 病毒库档位切换必须让缓存失效：同一目录下从「只 daily」切到
    /// 「daily + main」，加载的签名数量差一个数量级，旧的 "clean" 判定如果继续
    /// 命中，新加进来的签名永远没机会检一遍这些文件。
    #[test]
    fn changing_db_file_set_invalidates_lookups() {
        let dir = std::env::temp_dir().join("clv3000_cache_test_dbset");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let daily = dir.join("daily.cvd");
        let main = dir.join("main.cvd");
        fs::write(&daily, b"daily").unwrap();
        fs::write(&main, b"main").unwrap();
        let path = dir.join("scan_cache.tsv");

        {
            let mut cache = ScanCache::open_for_files(&path, std::slice::from_ref(&daily));
            cache.insert("deadbeef", "clean");
            cache.save();
        }

        // 同一套 daily：命中。
        let mut same = ScanCache::open_for_files(&path, std::slice::from_ref(&daily));
        assert_eq!(same.lookup("deadbeef"), Some("clean".to_string()));

        // 加了 main：新的文件集合 → 旧判定必须失效。
        let mut expanded = ScanCache::open_for_files(&path, &[daily.clone(), main.clone()]);
        assert_eq!(
            expanded.lookup("deadbeef"),
            None,
            "档位切换后旧的 clean 判定不能继续复用"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// 构造一个测试用的文件身份。
    fn stamp(size: u64, mtime_ns: i128, ctime_ns: i128) -> FileStamp {
        FileStamp {
            dev: 7,
            ino: 42,
            size,
            mtime_ns,
            ctime_ns,
        }
    }

    /// `quick_hash`：完整文件身份 `(dev, ino, size, mtime, ctime)` 匹配才命中；
    /// 任一项变了都必须 miss（否则会拿着旧内容的哈希去查 `index`，把"文件已经
    /// 变了"误判成"还是老样子"）。`ctime` 尤其重要：用户态改不了它，`tar`
    /// 解包保留 mtime 或等长改写都躲不过。
    /// 落盘后重新 `open` 也要能命中——这是 `prepare_save` 要保证的事。
    #[test]
    fn quick_hash_matches_full_identity_and_persists() {
        let dir = std::env::temp_dir().join("clv3000_cache_test_pathidx");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("scan_cache.tsv");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path_index_file(&path));

        let base = stamp(100, 111, 222);
        {
            let mut cache = ScanCache::open_for_files(&path, &[]);
            assert_eq!(
                cache.quick_hash("/fake/a.exe", &base),
                None,
                "从没记过，必须 miss"
            );
            cache.remember_path_hash("/fake/a.exe", base, "deadbeef");
            assert_eq!(
                cache.quick_hash("/fake/a.exe", &base),
                Some("deadbeef".to_string()),
                "身份完全一致，必须命中"
            );
            assert_eq!(
                cache.quick_hash("/fake/a.exe", &stamp(101, 111, 222)),
                None,
                "size 变了，必须 miss——否则会误用旧内容的哈希"
            );
            assert_eq!(
                cache.quick_hash("/fake/a.exe", &stamp(100, 222, 222)),
                None,
                "mtime 变了，必须 miss"
            );
            assert_eq!(
                cache.quick_hash("/fake/a.exe", &stamp(100, 111, 999)),
                None,
                "ctime 变了（内容被改写但 size/mtime 未变）必须 miss"
            );
            let mut other_inode = base;
            other_inode.ino = 43;
            assert_eq!(
                cache.quick_hash("/fake/a.exe", &other_inode),
                None,
                "inode 变了（删掉重建）必须 miss"
            );
            cache.save();
        }

        // 重新打开：落盘的 path_index 应该还能命中。
        let mut cache2 = ScanCache::open_for_files(&path, &[]);
        assert_eq!(
            cache2.quick_hash("/fake/a.exe", &base),
            Some("deadbeef".to_string()),
            "save() 后重新 open 必须还能命中"
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(delta_file(&path));
        let _ = fs::remove_file(path_index_file(&path));
        let _ = fs::remove_file(delta_file(&path_index_file(&path)));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 落盘必须由脏标记驱动：没有新增/更新条目时 `save()` 不产生任何写入。
    /// 实时引擎每 30 秒调用一次，无条件重写 20 万条（几十 MB）在桌面端就是
    /// 每天上百 GB 的 SSD 写入，还会在持锁期间阻塞执行拦截。
    #[test]
    fn save_is_noop_when_nothing_changed() {
        let dir = std::env::temp_dir().join("clv3000_cache_test_dirty");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan_cache.tsv");

        let mut cache = ScanCache::open_for_files(&path, &[]);
        assert!(!cache.is_dirty(), "刚打开的空缓存是干净的");
        assert!(
            cache.prepare_save().is_none(),
            "没有改动时不应该产出落盘任务"
        );

        cache.insert("deadbeef", "clean");
        assert!(cache.is_dirty());
        cache.save();
        assert!(!cache.is_dirty());
        assert!(delta_file(&path).exists(), "新条目写进增量日志");
        assert!(
            cache.prepare_save().is_none(),
            "刚保存过、没有新改动，不应再次重写"
        );

        // 路径索引也是缓存的一部分：更新它必须重新置脏。
        cache.remember_path_hash("/fake/a.exe", stamp(1, 2, 3), "deadbeef");
        assert!(cache.is_dirty());
        let persist = cache.prepare_save().expect("路径索引变更必须触发落盘");
        assert!(!cache.is_dirty(), "落盘任务已经接手脏数据");
        assert!(persist.write());
        assert!(
            delta_file(&path_index_file(&path)).exists(),
            "路径表变更同样走增量日志"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// 增量落盘：第二次保存只追加新条目，不重写主文件；重新打开时主文件 +
    /// delta 合并，两条都能命中。
    #[test]
    fn incremental_saves_append_and_reload_merges_delta() {
        let dir = std::env::temp_dir().join("clv3000_cache_test_delta");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan_cache.tsv");

        {
            let mut cache = ScanCache::open_for_files(&path, &[]);
            cache.insert("aaaa", "clean");
            cache.save();
            assert!(delta_file(&path).exists());
            assert!(!path.exists(), "增量模式不该为了几条新记录重写主文件");
            cache.insert("bbbb", "Win.Test.EICAR_HDB-1");
            cache.save();
        }
        // 两次各自追加一行，没有重复/覆盖写。
        let delta = fs::read_to_string(delta_file(&path)).unwrap();
        assert_eq!(delta.lines().count(), 2);

        let mut cache = ScanCache::open_for_files(&path, &[]);
        assert_eq!(cache.lookup("aaaa"), Some("clean".to_string()));
        assert_eq!(
            cache.lookup("bbbb"),
            Some("Win.Test.EICAR_HDB-1".to_string())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// 需要压缩时（淘汰/TTL 清理，或 delta 过长）必须把增量合并进主文件并
    /// 删掉 delta。增量日志表达不了删除，只追加会让被淘汰的条目永远留在盘上。
    #[test]
    fn compaction_folds_delta_into_main_file() {
        let dir = std::env::temp_dir().join("clv3000_cache_test_compact");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan_cache.tsv");

        {
            let mut cache = ScanCache::open_for_files(&path, &[]);
            cache.insert("aaaa", "clean");
            cache.save();
            cache.insert("bbbb", "clean");
            // 模拟淘汰/清理请求（真实触发条件是 LRU/TTL 删除）。
            cache.compact_needed = true;
            cache.save();
        }
        assert!(path.exists(), "压缩后必须有主文件");
        assert!(
            !delta_file(&path).exists(),
            "压缩完成后 delta 的内容已经并入主文件"
        );
        let main = fs::read_to_string(&path).unwrap();
        assert_eq!(main.lines().count(), 2);

        let mut cache = ScanCache::open_for_files(&path, &[]);
        assert_eq!(cache.lookup("aaaa"), Some("clean".to_string()));
        assert_eq!(cache.lookup("bbbb"), Some("clean".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    /// 落盘失败时条目必须退回 pending，下一次保存成功后才真正落盘——否则这批
    /// 结论会随进程退出永久丢失（内存里看起来是"已保存"的干净状态）。
    #[test]
    fn failed_write_requeues_entries_for_retry() {
        let dir = std::env::temp_dir().join("clv3000_cache_test_retry");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan_cache.tsv");
        let delta = delta_file(&path);
        // 用目录占住 delta 路径：追加必然失败。
        fs::create_dir_all(&delta).unwrap();

        let mut cache = ScanCache::open_for_files(&path, &[]);
        cache.insert("aaaa", "clean");
        cache.save();
        assert!(cache.is_dirty(), "写失败必须保持脏标记");

        // 障碍移除后重试，同一个进程内就能把退回的条目写出去。
        fs::remove_dir_all(&delta).unwrap();
        cache.save();
        assert!(!cache.is_dirty());
        let mut reopened = ScanCache::open_for_files(&path, &[]);
        assert_eq!(reopened.lookup("aaaa"), Some("clean".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    /// 快速扫描与深度扫描的缓存文件同目录，路径索引文件名必须跟主缓存名走，
    /// 否则两份扫描会互相覆盖对方的路径表，`quick_hash` 加速被静默抵消。
    #[test]
    fn path_index_file_is_per_cache_stem() {
        assert_eq!(
            path_index_file(Path::new("/tmp/c/scan_cache.tsv")),
            PathBuf::from("/tmp/c/scan_cache_paths.tsv")
        );
        assert_eq!(
            path_index_file(Path::new("/tmp/c/scan_cache_deep.tsv")),
            PathBuf::from("/tmp/c/scan_cache_deep_paths.tsv")
        );

        let dir = std::env::temp_dir().join("clv3000_cache_test_two_stems");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fast_path = dir.join("scan_cache.tsv");
        let deep_path = dir.join("scan_cache_deep.tsv");
        let fast_stamp = stamp(10, 100, 1000);
        let deep_stamp = stamp(20, 200, 2000);

        {
            let mut fast = ScanCache::open_for_files(&fast_path, &[]);
            fast.remember_path_hash("/fake/fast", fast_stamp, "h-fast");
            fast.save();
        }
        {
            let mut deep = ScanCache::open_for_files(&deep_path, &[]);
            deep.remember_path_hash("/fake/deep", deep_stamp, "h-deep");
            deep.save();
        }

        // 后落盘的深度扫描不能把快速扫描的路径表清掉。
        let mut fast = ScanCache::open_for_files(&fast_path, &[]);
        assert_eq!(
            fast.quick_hash("/fake/fast", &fast_stamp),
            Some("h-fast".to_string()),
            "深度扫描的落盘不得覆盖快速扫描的路径索引"
        );
        let mut deep = ScanCache::open_for_files(&deep_path, &[]);
        assert_eq!(
            deep.quick_hash("/fake/deep", &deep_stamp),
            Some("h-deep".to_string())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
