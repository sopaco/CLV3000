//! 实时防护的新执行引擎：fanotify + inotify + clamd 批量扫描。
//!
//! 为什么不再直接依赖 `clamonacc`：
//!
//! - `clamonacc` 的 prevention 模式只提供 `FAN_OPEN_PERM | FAN_ACCESS_PERM`，
//!   1.5.x 并不处理 `FAN_OPEN_EXEC_PERM`，无法做到"只拦执行、普通打开不阻塞"；
//! - 它对每个 open/close 事件各起一次 clamd 请求，500 个小文件就是 500 次
//!   round-trip；批量 `MULTISCAN` 实测快 4~5 倍；
//! - 它不接受"按目录名排除"，用户项目里的 `target/`、`node_modules/` 只能
//!   逐个写成绝对路径；
//! - 它没有可复用的"扫过就记住"缓存，文件反复打开就反复扫。
//!
//! 本模块用同一个进程完成四件事：
//!
//! 1. **执行同步拦截**：`FAN_OPEN_EXEC_PERM` 事件在放行前同步扫描（fd 直接
//!    `INSTREAM` 给 clamd），检出即 `FAN_DENY`。这是唯一会阻塞用户操作的地方，
//!    而且只阻塞"执行"这一条路径。
//! 2. **打开/写入异步扫描**：`FAN_OPEN` / `FAN_CLOSE_WRITE` 只记录路径，由后台
//!    线程攒批后通过 clamd `INSTREAM` 扫——每个文件只读一遍，边推流边算
//!    BLAKE3，不阻塞任何 `open()`/`write()`/`close()`；没有配置 clamd socket
//!    时才退回 `clamdscan --multiscan`（那条路拿不到内容哈希，需要先读一遍）。
//! 3. **信任缓存**：复用 `scan::cache` 的 BLAKE3 内容缓存（带病毒库版本失效），
//!    同一个文件/同一份内容只真正扫一次。
//! 4. **目录名排除**：`target/`、`node_modules/`、`.git/` 等按名字在任意层级
//!    跳过，见 `config::is_generated_excluded_path`。
//!
//! 运行方式：`clv3000-agent --rtwatch --config=/etc/clv3000/rtwatch.toml`，
//! 由 systemd 以 root 运行。配置由 GUI/代理在用户授权后写入 `/etc/clv3000`。

use crate::config;
use crate::paths;
use crate::scan::cache::{self, ScanCache};
use crate::scan::clamd;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 单个文件的上限。与 `realtime::ON_ACCESS_MAX_FILE_SIZE` 保持一致；超过
/// 这个大小的文件不再交给 clamd（clamd 会直接报 OK，等于假干净），而是明确
/// 记一条 SKIP，由代理提示用户。
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

const DEFAULT_BATCH_WINDOW_MS: u64 = 150;
const DEFAULT_BATCH_SIZE: usize = 256;
const DEFAULT_SCAN_TIMEOUT_SECS: u64 = 300;
/// 执行拦截的等待上限。比批量扫描短得多：clamd 卡住时不能把用户每一次
/// `execve` 都挂满几分钟（按 fail-open 记错误并放行）。配合工作线程池，
/// 单个慢扫描不会再堵住后面的事件读取。
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 10;
/// 执行拦截工作队列上限。超过后立即 fail-open 放行并记错误——让用户进程
/// 先跑起来，比把它挂在队列里更安全（也避免整个系统启动被卡死）。
const EXEC_QUEUE_CAPACITY: usize = 512;
/// 执行拦截工作线程数上限。执行扫描是 I/O 等待为主（读文件 + clamd），
/// 少量线程就能同时推进多个启动；再多只会一起挤 clamd。
const EXEC_WORKERS_MAX: usize = 4;
/// 执行身份缓存（`(dev, ino)` → 结论）的条目上限与 TTL。只在进程内有效，
/// 病毒库更新（`refresh_cache_if_db_changed`）会整体清空。
const IDENTITY_CACHE_CAP: usize = 4096;
const IDENTITY_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// 同一路径+病毒名在日志里的去重窗口（代理侧还有一层去重）。
const DETECTION_DEDUPE: Duration = Duration::from_secs(5);
const SKIP_DEDUPE: Duration = Duration::from_secs(600);
/// 缓存落盘间隔。太频繁会把 20 万条记录反复重写，太稀疏则进程被 systemd
/// 重启后丢失刚学到的结果。
const CACHE_SAVE_INTERVAL: Duration = Duration::from_secs(30);
/// 病毒库指纹检查间隔：freshclam 更新后必须让旧缓存失效。10 秒足够短——每次
/// 只 stat 几个 `.cld`/`.cvd`，比一次漏扫的代价低得多。
const DB_CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// 重试队列的检查节拍。到期粒度是 5 秒，1 秒足够；节流的意义是把"每来一个
/// 事件就扫一遍 retry 表"的开销摊薄，同时保证重试不被事件流量饿死。
const RETRY_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// 事件队列上限（条）。无界队列在 `npm install`/解压这类文件风暴里会吃掉
/// 所有内存；有界 + 丢弃计数 + 补偿扫描是这里唯一可接受的取舍。
const EVENT_QUEUE_CAPACITY: usize = 8192;
/// 新目录队列上限。目录风暴同样必须有界，溢出后由补偿扫描重新挂标记。
const DIR_QUEUE_CAPACITY: usize = 4096;
/// 两次补偿扫描之间的最短间隔。溢出往往成串发生（一次风暴会让队列反复满），
/// 每次溢出都立刻全量重走监听根，等于用 IO 风暴"补偿"事件风暴，反而把
/// 队列压得更满。第一次溢出立即补偿，之后同一分钟内再溢出只置位、等冷却期
/// 结束再补一次——丢事件是极端路径，一分钟的收敛延迟可以接受。
const COMPENSATION_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// 由 `realtime_service::install_script` 以 root 写入的 TOML 配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    /// 监听根目录（只挂这些目录及其子目录，不挂全盘）。
    pub watch: Vec<PathBuf>,
    /// 绝对路径排除（`/proc`、`~/.cache` 等，由代理展开后写入）。
    #[serde(default)]
    pub exclude_paths: Vec<PathBuf>,
    /// 目录名/通配排除（`target`、`node_modules`、`*.egg-info`）。
    #[serde(default)]
    pub exclude_names: Vec<String>,
    /// 隔离区目录。里面的文件本来就是阳性、且原路径已被移走；继续监听只会
    /// 重复告警、并让主进程拿已不存在的原路径再隔离一次。
    #[serde(default)]
    pub quarantine: Option<PathBuf>,
    /// 检出与跳过日志。沿用 clamonacc 的日志路径，代理的读取器不用改。
    pub log: PathBuf,
    /// 系统 clamd 的 Unix socket。执行拦截走 INSTREAM，需要它。
    #[serde(default)]
    pub clamd_socket: Option<PathBuf>,
    /// 批量扫描调用的 clamdscan。
    #[serde(default = "default_clamdscan")]
    pub clamdscan: PathBuf,
    /// 传给 clamdscan 的配置（只含 LocalSocket，避免它去读发行版默认配置）。
    #[serde(default)]
    pub scan_conf: Option<PathBuf>,
    #[serde(default = "default_max_file_size")]
    pub max_file_size: u64,
    #[serde(default = "default_batch_window_ms")]
    pub batch_window_ms: u64,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_scan_timeout_secs")]
    pub scan_timeout_secs: u64,
    /// 执行同步扫描（INSTREAM）的超时；超时按 fail-open 放行并记错误。
    #[serde(default = "default_exec_timeout_secs")]
    pub exec_timeout_secs: u64,
    /// 信任缓存落盘位置（`/var/lib/clv3000/rtcache.tsv`）。
    #[serde(default)]
    pub cache_path: Option<PathBuf>,
    /// 当前 clamd 会加载的病毒库文件。缓存按这些文件的大小+修改时间失效。
    ///
    /// 这是**安装时**解析出的快照。`freshclam` 之后可能在同目录新增/换用
    /// 库文件（例如 daily.cvd → daily.cld、用户新放一份 .hdb），长驻进程必须
    /// 结合 `db_dir` + `db_profile` 重新发现，否则新签名永远不会让旧 clean
    /// 缓存失效（见 `refresh_cache_if_db_changed`）。
    #[serde(default)]
    pub db_files: Vec<PathBuf>,
    /// 病毒库目录（安装时选中的档位目录）。
    #[serde(default)]
    pub db_dir: Option<PathBuf>,
    /// 安装时的病毒库档位，用于重新解析 `db_dir` 里该加载哪些文件。
    #[serde(default)]
    pub db_profile: Option<config::DatabaseProfile>,
}

fn default_clamdscan() -> PathBuf {
    paths::clamdscan_path()
}
fn default_max_file_size() -> u64 {
    MAX_FILE_SIZE
}
fn default_batch_window_ms() -> u64 {
    DEFAULT_BATCH_WINDOW_MS
}
fn default_batch_size() -> usize {
    DEFAULT_BATCH_SIZE
}
fn default_scan_timeout_secs() -> u64 {
    DEFAULT_SCAN_TIMEOUT_SECS
}
fn default_exec_timeout_secs() -> u64 {
    DEFAULT_EXEC_TIMEOUT_SECS
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            watch: Vec::new(),
            exclude_paths: Vec::new(),
            exclude_names: config::default_realtime_exclude_names(),
            quarantine: None,
            log: paths::realtime_system_log(),
            clamd_socket: paths::system_clamd_socket(),
            clamdscan: paths::clamdscan_path(),
            scan_conf: Some(Paths::scan_conf()),
            max_file_size: MAX_FILE_SIZE,
            batch_window_ms: DEFAULT_BATCH_WINDOW_MS,
            batch_size: DEFAULT_BATCH_SIZE,
            scan_timeout_secs: DEFAULT_SCAN_TIMEOUT_SECS,
            exec_timeout_secs: DEFAULT_EXEC_TIMEOUT_SECS,
            cache_path: Some(Paths::cache()),
            db_files: Vec::new(),
            db_dir: None,
            db_profile: None,
        }
    }
}

/// 实时引擎自己的系统路径。集中放在这里，避免 `paths.rs` 与 `config.rs`
/// 互相知道太多细节。
pub struct Paths;

impl Paths {
    pub fn config() -> PathBuf {
        PathBuf::from("/etc/clv3000/rtwatch.toml")
    }
    pub fn scan_conf() -> PathBuf {
        PathBuf::from("/etc/clv3000/clamdscan.conf")
    }
    pub fn cache() -> PathBuf {
        PathBuf::from("/var/lib/clv3000/rtcache.tsv")
    }
    pub fn runtime_dir() -> PathBuf {
        PathBuf::from("/run/clv3000")
    }
    pub fn agent_binary() -> PathBuf {
        PathBuf::from("/usr/lib/clv3000/clv3000-agent")
    }
}

/// 渲染配置文本（纯函数，便于单测）。
///
/// 序列化失败（例如监听路径不是合法 UTF-8，TOML 无法表示）必须作为错误返回：
/// 静默写一份空配置会让 systemd 服务启动失败，而用户只看到"服务没起来"。
pub fn config_text(cfg: &WatchConfig) -> Result<String, String> {
    toml::to_string_pretty(cfg)
        .map_err(|e| format!("could not serialize the real-time watcher config: {e}"))
}

/// 解析配置文本（纯函数，便于单测）。
pub fn parse_config(text: &str) -> Result<WatchConfig, String> {
    toml::from_str(text).map_err(|e| format!("could not parse {}: {e}", Paths::config().display()))
}

/// 当前配置对应的病毒库文件集合。优先按 `db_dir` + 档位**现读磁盘**，这样
/// freshclam 新增/替换库文件（cvd→cld、新的自定义签名）能被重新发现；只有
/// 安装脚本没写这两个字段时才退回 `db_files` 快照。
fn db_files_for(cfg: &WatchConfig) -> Vec<PathBuf> {
    if let (Some(dir), Some(profile)) = (&cfg.db_dir, cfg.db_profile) {
        let files = paths::database_files_in(dir, profile.db_stems());
        if !files.is_empty() {
            return files;
        }
    }
    cfg.db_files.clone()
}

// ───────────────────────────── 入口 ─────────────────────────────

/// `clv3000-agent --rtwatch --config=<path>` 的入口。
pub fn run_file(config_path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("could not read {}: {e}", config_path.display()))?;
    let cfg = parse_config(&text)?;
    run(cfg)
}

pub fn run(cfg: WatchConfig) -> Result<(), String> {
    if cfg.watch.is_empty() {
        return Err("real-time watcher has no watch roots".to_string());
    }

    let fanotify_fd = init_fanotify()?;
    let inotify_fd = init_inotify()?;

    let log = LogSink::open(&cfg.log)?;
    let (batch_tx, batch_rx) = sync_channel(EVENT_QUEUE_CAPACITY);
    let (dir_tx, dir_rx) = sync_channel(DIR_QUEUE_CAPACITY);
    let (exec_tx, exec_rx) = sync_channel::<ExecJob>(EXEC_QUEUE_CAPACITY);
    let initial_db_files = db_files_for(&cfg);
    let cache = match (&cfg.cache_path, initial_db_files.is_empty()) {
        (Some(path), false) => {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            Some(ScanCache::open_for_files(path, &initial_db_files))
        }
        _ => None,
    };

    let shared = Arc::new(Shared {
        self_pid: std::process::id(),
        matcher: Matcher::new(&cfg),
        cfg: cfg.clone(),
        log,
        cache: Mutex::new(cache),
        batch_tx,
        exec_tx,
        inflight: Mutex::new(HashMap::new()),
        identities: Mutex::new(IdentityCache::default()),
        respond_lock: Mutex::new(()),
        dropped_events: AtomicU64::new(0),
        compensation_pending: AtomicBool::new(false),
        compensation_last: Mutex::new(None),
        last_overflow_log: Mutex::new(None),
        detections: Mutex::new(HashMap::new()),
        skips: Mutex::new(HashMap::new()),
        ignore_pids: Mutex::new(HashMap::new()),
        ignore_uid: cfg
            .clamd_socket
            .as_deref()
            .and_then(|socket| std::fs::metadata(socket).ok())
            .map(|meta| meta.uid())
            .filter(|uid| *uid != 0),
        fanotify_fd,
        inotify_fd,
        dir_tx,
        watched: Mutex::new(HashMap::new()),
        wd_dirs: Mutex::new(HashMap::new()),
    });

    // 一个监听根都不存在时直接失败：systemd 会显示 failed，UI 也会提示，不会
    // 出现"服务 active、实际什么都没监听"的假保护。目录出现后用户点一次
    // Apply（或重启服务）即可。
    if !cfg.watch.iter().any(|root| root.is_dir()) {
        return Err(format!(
            "none of the watched folders exist: {}",
            cfg.watch
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // 先挂已存在的目录树，再启动事件循环；新目录由 inotify 线程补挂。
    for root in &cfg.watch {
        if root.is_dir() {
            add_tree(&shared, root, true, false);
        } else {
            shared.log.info(&format!(
                "watch root does not exist yet: {}",
                root.display()
            ));
        }
    }

    // 一个目录都挂不上标记（最常见：fanotify 掩码不合法、权限不足）时不能假装
    // 在保护：直接返回错误，让 systemd 显示 failed、UI 提示用户，而不是出现
    // "服务 active、实际什么都没监听"的假安全状态。
    let marked = shared
        .watched
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len();
    if marked == 0 {
        return Err(format!(
            "could not place a fanotify mark on any watched folder: {}",
            cfg.watch
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("clv3000-rtwatch-dirs".to_string())
            .spawn(move || dir_loop(shared))
            .map_err(|e| format!("could not start directory watcher: {e}"))?;
    }
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("clv3000-rtwatch-batch".to_string())
            .spawn(move || batch_loop(shared, batch_rx))
            .map_err(|e| format!("could not start batch scanner: {e}"))?;
    }
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("clv3000-rtwatch-marks".to_string())
            .spawn(move || mark_loop(shared, dir_rx))
            .map_err(|e| format!("could not start directory marker: {e}"))?;
    }
    {
        // 执行拦截的工作线程池：fanotify 读取线程只负责分发，单个慢扫描不会
        // 再堵住后续事件（见 `Shared::dispatch_exec`）。
        let workers = exec_worker_count();
        let rx = Arc::new(Mutex::new(exec_rx));
        for i in 0..workers {
            let shared = shared.clone();
            let rx = Arc::clone(&rx);
            std::thread::Builder::new()
                .name(format!("clv3000-rtwatch-exec-{i}"))
                .spawn(move || exec_worker_loop(shared, rx))
                .map_err(|e| format!("could not start exec scan worker: {e}"))?;
        }
    }

    shared.log.info(&format!(
        "real-time watcher started (pid {}, {} roots, {} name exclusions)",
        shared.self_pid,
        cfg.watch.len(),
        cfg.exclude_names.len()
    ));

    fanotify_loop(&shared)
}

// ───────────────────────────── 共享状态 ─────────────────────────────

struct Shared {
    self_pid: u32,
    cfg: WatchConfig,
    matcher: Matcher,
    log: LogSink,
    cache: Mutex<Option<ScanCache>>,
    batch_tx: SyncSender<PathBuf>,
    /// 执行拦截的扫描队列：由工作线程池消费（见 [`Shared::dispatch_exec`]）。
    exec_tx: SyncSender<ExecJob>,
    /// 同一文件（完整身份相同）正在被扫描时，并发的 `execve` 等同一个结论，
    /// 不重复哈希/重复请求 clamd。
    inflight: Mutex<HashMap<cache::FileStamp, Arc<Inflight>>>,
    /// 文件身份 → 执行结论。命中时一次 `fstat` 即可放行。
    identities: Mutex<IdentityCache>,
    /// fanotify 回复（16 字节 `write`）会从多个工作线程并发发出，串行化。
    respond_lock: Mutex<()>,
    /// 队列满时丢弃的事件数（只增，补偿扫描启动时清零）。
    dropped_events: AtomicU64,
    /// 需要补偿扫描：有事件/目录因队列满被丢弃。由扫描线程在空闲时消费。
    compensation_pending: AtomicBool,
    /// 上次补偿扫描开始的时刻，用于冷却期判定。
    compensation_last: Mutex<Option<Instant>>,
    /// 溢出日志限流，避免风暴期间每丢一条就写一行。
    last_overflow_log: Mutex<Option<Instant>>,
    detections: Mutex<HashMap<String, Instant>>,
    skips: Mutex<HashMap<String, Instant>>,
    /// 进程判定缓存。`/proc/<pid>` 是每次事件一次系统调用，open/close 风暴下
    /// 会变成可观测开销；同一 PID 的结论在进程生命周期内不会变。
    ignore_pids: Mutex<HashMap<i32, bool>>,
    /// clamd 服务用户的 UID（从 clamd socket 的属主得到）。clamd 扫描时自己
    /// 打开文件会再次触发 fanotify，必须跳过，否则每个文件都被扫第二遍。
    /// `None` 表示 socket 属主是 root（无法区分），退回按进程名判断。
    ignore_uid: Option<u32>,
    fanotify_fd: RawFd,
    inotify_fd: RawFd,
    /// 新目录交给**单个**后台线程递归挂标记。每个目录各起一个线程在
    /// `npm install`/解压这类"瞬间创建上万目录"的场景里会直接把线程数打爆。
    dir_tx: SyncSender<PathBuf>,
    /// 已挂标记的目录 → `(dev, ino)`。用 inode 校验"同一路径是否还是同一个
    /// 目录"：路径被移走、同名目录重建时必须重新挂标记。
    watched: Mutex<HashMap<PathBuf, (u64, u64)>>,
    wd_dirs: Mutex<HashMap<i32, PathBuf>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Trust {
    Clean,
    Infected(String),
    Unknown,
}

fn trust_from_result(result: String) -> Trust {
    if result == "clean" {
        Trust::Clean
    } else {
        Trust::Infected(result)
    }
}

/// 执行拦截的"文件身份"快路径：完整 [`FileStamp`] → 上次的结论。
///
/// 执行是唯一会阻断用户的路径，所以不能只信 `(size, mtime)`（用户态可伪造）。
/// `FileStamp` 里的 `ctime` 由内核在 inode 变更时写入、用户态无法设置，写入 /
/// 替换 / 改权限都会让它变化；`(dev, ino)` 则区分"同名文件被删掉重建"。
/// 命中时一次 `fstat` 就能放行，不必重读并哈希整个可执行文件。
///
/// 只在进程内有效：病毒库更新会清空；TTL 兜底粗粒度时间戳文件系统（vfat 的
/// `ctime` 分辨率通常 2 秒）上的极端情况。
struct IdentityEntry {
    stamp: cache::FileStamp,
    trust: Trust,
    hash: String,
    at: Instant,
}

#[derive(Default)]
struct IdentityCache {
    map: HashMap<(u64, u64), IdentityEntry>,
}

impl IdentityCache {
    fn get(&mut self, stamp: &cache::FileStamp) -> Option<(Trust, String)> {
        let key = stamp.key();
        let expired = self
            .map
            .get(&key)
            .is_some_and(|e| e.at.elapsed() > IDENTITY_TTL);
        if expired {
            self.map.remove(&key);
            return None;
        }
        let entry = self.map.get(&key)?;
        if entry.stamp != *stamp {
            return None;
        }
        Some((entry.trust.clone(), entry.hash.clone()))
    }

    fn put(&mut self, stamp: cache::FileStamp, trust: Trust, hash: &str) {
        self.map.insert(
            stamp.key(),
            IdentityEntry {
                stamp,
                trust,
                hash: hash.to_string(),
                at: Instant::now(),
            },
        );
        if self.map.len() > IDENTITY_CACHE_CAP {
            let now = Instant::now();
            self.map
                .retain(|_, e| now.duration_since(e.at) <= IDENTITY_TTL);
            if self.map.len() > IDENTITY_CACHE_CAP {
                let mut order: Vec<((u64, u64), Instant)> =
                    self.map.iter().map(|(k, e)| (*k, e.at)).collect();
                order.sort_by_key(|(_, at)| *at);
                for (key, _) in order
                    .into_iter()
                    .take(self.map.len().saturating_sub(IDENTITY_CACHE_CAP / 2))
                {
                    self.map.remove(&key);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.map.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// 同一个文件（完整身份相同）正在被扫描时的占位。并发的 `execve` 等待同一个
/// 结论，而不是各自哈希 + 各发一次 clamd 请求。
struct Inflight {
    done: Mutex<Option<bool>>,
    cv: std::sync::Condvar,
}

struct ExecJob {
    fd: RawFd,
    path: PathBuf,
}

impl Shared {
    fn max_file_size(&self) -> u64 {
        self.cfg.max_file_size
    }

    /// 查询信任缓存。返回 `(结论, 已知内容哈希)`；未命中时哈希可能是刚算出来的，
    /// 扫描完成后直接复用，避免再读一遍文件。
    fn trust(
        &self,
        path: &Path,
        stamp: &cache::FileStamp,
        defer_hash: bool,
    ) -> (Trust, Option<String>) {
        let key = path.to_string_lossy().to_string();
        let mut known = None;
        {
            let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let Some(cache) = guard.as_mut() else {
                return (Trust::Unknown, None);
            };
            if let Some(hash) = cache.quick_hash(&key, stamp) {
                if let Some(result) = cache.lookup(&hash) {
                    return (trust_from_result(result), Some(hash));
                }
                known = Some(hash);
            }
        }
        if known.is_none() {
            // 走 clamd `INSTREAM` 时**不在这里读**：扫描阶段打开一次文件、边推流
            // 边算哈希（与执行拦截同一条路径），同一份内容不会读两遍。旧实现先
            // 整份 BLAKE3 再把路径交给 clamdscan，批量扫描的 IO 直接翻倍。
            if defer_hash {
                return (Trust::Unknown, None);
            }
            known = cache::file_hash(path);
            // 读文件期间内容可能已经被替换：新哈希描述的是旧内容，不能拿它
            // 查缓存并宣布当前路径干净（否则替换后的文件会被直接放行）。
            let unchanged = std::fs::metadata(path)
                .ok()
                .is_some_and(|m| m.is_file() && cache::stamp_of(&m) == *stamp);
            if !unchanged {
                return (Trust::Unknown, None);
            }
            if let Some(hash) = &known {
                let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cache) = guard.as_mut() {
                    cache.remember_path_hash(&key, *stamp, hash);
                    if let Some(result) = cache.lookup(hash) {
                        return (trust_from_result(result), known);
                    }
                }
            }
        }
        (Trust::Unknown, known)
    }

    /// 只按**内容哈希**查缓存。执行拦截用它，而不是按路径的快查：路径快查
    /// 依赖文件身份（`ctime` 已经挡掉大部分伪造，但仍受粗粒度时间戳限制），
    /// 执行是唯一会阻断用户的路径，能用真实内容哈希时优先用它。
    fn lookup_hash(&self, hash: &str) -> Trust {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut().and_then(|cache| cache.lookup(hash)) {
            Some(result) => trust_from_result(result),
            None => Trust::Unknown,
        }
    }

    /// 按路径 + 文件身份取上次算出的内容哈希（不读文件）。
    fn path_hash(&self, path: &Path, stamp: &cache::FileStamp) -> Option<String> {
        let key = path.to_string_lossy().to_string();
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_mut()
            .and_then(|cache| cache.quick_hash(&key, stamp))
    }

    fn record(&self, path: &Path, stamp: cache::FileStamp, hash: Option<&str>, result: &str) {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cache) = guard.as_mut() else {
            return;
        };
        if let Some(hash) = hash {
            cache.insert(hash, result);
            cache.remember_path_hash(&path.to_string_lossy(), stamp, hash);
        }
    }

    /// 执行拦截的身份快照查询 / 写入。都只占锁极短时间（纯哈希表操作），
    /// 绝不在这里做 I/O。
    fn identity_get(&self, stamp: &cache::FileStamp) -> Option<(Trust, String)> {
        let mut guard = self.identities.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(stamp)
    }

    fn identity_put(&self, stamp: cache::FileStamp, trust: Trust, hash: &str) {
        let mut guard = self.identities.lock().unwrap_or_else(|e| e.into_inner());
        guard.put(stamp, trust, hash);
    }

    /// 把权限事件交给工作线程池，立刻回到事件循环继续读内核队列。
    ///
    /// 旧实现直接在 `fanotify_loop` 里同步扫描：一个慢扫描（最长
    /// `exec_timeout_secs`）期间**所有** fanotify 事件都不再被读取，其它被
    /// 拦截的 `execve` 一起排队，队列满后还会触发整个监听根的补偿扫描。
    /// 队列满或线程已退出时立即 fail-open 放行并记错误——不能让用户进程
    /// 无限期挂着，也不能把"未扫描"静默当干净。
    fn dispatch_exec(&self, fd: RawFd, path: PathBuf) {
        match self.exec_tx.try_send(ExecJob { fd, path }) {
            Ok(()) => {}
            Err(TrySendError::Full(job)) => {
                self.log.error(&format!(
                    "exec scan queue full; allowed {} unscanned",
                    job.path.display()
                ));
                // 放行不能等于不管：排进异步批量扫描，之后一定会被扫到。
                self.enqueue_path(job.path);
                respond(self, job.fd, libc::FAN_ALLOW);
                close_fd(job.fd);
            }
            Err(TrySendError::Disconnected(job)) => {
                self.log.error(&format!(
                    "exec scan worker stopped; allowed {} unscanned",
                    job.path.display()
                ));
                self.enqueue_path(job.path);
                respond(self, job.fd, libc::FAN_ALLOW);
                close_fd(job.fd);
            }
        }
    }

    /// 扫描完成后才落缓存：先确认文件的完整身份（含 `ctime`）与扫描前一致。
    ///
    /// 扫描与哈希之间存在时间窗口（批量扫描尤其明显）：文件如果在中间被替换，
    /// 把"旧内容的结论"记到"新内容的哈希"上，后续执行就会被错误放行。
    /// 一致性检查失败时宁可不缓存，下次访问重新扫描。
    fn record_if_unchanged(&self, file: &PendingFile, result: &str) {
        let Ok(meta) = std::fs::metadata(&file.path) else {
            return;
        };
        if !meta.is_file() || cache::stamp_of(&meta) != file.stamp {
            return;
        }
        self.record(&file.path, file.stamp, file.hash.as_deref(), result);
    }

    /// 记录一次「扫描本身产出的内容哈希」（`INSTREAM` 路径）。
    ///
    /// 哈希与送给 clamd 的字节来自同一次读取，所以 `hash → 结论` 永远成立：
    /// 文件在扫描期间被替换也不影响这条内容级记录。路径索引（路径 + 身份 →
    /// 哈希）只在身份没变时才写，否则等于把旧内容的哈希挂到新文件上。
    fn record_scanned(
        &self,
        path: &Path,
        stamp: cache::FileStamp,
        hash: &str,
        unchanged: bool,
        result: &str,
    ) {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cache) = guard.as_mut() else {
            return;
        };
        cache.insert(hash, result);
        if unchanged {
            cache.remember_path_hash(&path.to_string_lossy(), stamp, hash);
        }
    }

    /// 落盘：文本在锁内准备、磁盘写入在锁外完成。这样 20 万条、几十 MB 的
    /// 重写不会占着执行拦截要用的同一把锁（旧实现每 30 秒无条件重写一次）。
    fn save_cache(&self) {
        let persist = {
            let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_mut().and_then(|cache| cache.prepare_save())
        };
        let Some(persist) = persist else {
            return;
        };
        // 增量模式下这里只追加几条新记录；只有淘汰/压缩时才重写整份文件。
        let written = persist.write();
        {
            let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cache) = guard.as_mut() {
                if written {
                    persist.commit(cache);
                } else {
                    persist.restore(cache);
                }
            }
        }
        if !written {
            self.log
                .error("could not persist the real-time trust cache; will retry");
        }
    }

    /// freshclam 更新病毒库后，内存里的 `current_rev` 仍是旧的，必须重建。
    ///
    /// 每次都从 `db_dir` 重新发现文件集合：freshclam 会把 `daily.cvd` 换成
    /// 增量更新的 `daily.cld`，用户也可能新放一份自定义签名。只对安装时的
    /// `db_files` 快照算指纹，这些变化都不会被看见，旧 clean 判定会一直复用。
    fn refresh_cache_if_db_changed(&self) {
        let files = db_files_for(&self.cfg);
        if files.is_empty() {
            return;
        }
        let Some(cache_path) = &self.cfg.cache_path else {
            return;
        };
        let current = cache::revision_for_files(&files);
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let stale = guard.as_ref().is_some_and(|c| c.revision() != current);
        if stale {
            *guard = Some(ScanCache::open_for_files(cache_path, &files));
            drop(guard);
            // 身份快照同样绑定病毒库版本：新签名必须有机会重新判定这些文件。
            self.identities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.log
                .info("virus database changed; real-time trust cache reloaded");
        }
    }

    /// 跳过"自己扫自己"的访问：本进程（或它 fork 的子进程）读取文件、以及
    /// clamd 服务读取被扫描文件时都会再次触发 fanotify。
    ///
    /// 判定优先用 **UID**（clamd socket 的属主）而不是进程名：按名字忽略
    /// `clamd`/`clv3000` 会给恶意程序一个改名即绕过的口子。只有 socket 属主
    /// 是 root（clamd 以 root 运行，无法区分目标进程）时才退回名字判断。
    fn ignore_pid(&self, pid: i32) -> bool {
        if pid <= 0 {
            return true;
        }
        if pid as u32 == self.self_pid {
            return true;
        }
        {
            let cache = self.ignore_pids.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(known) = cache.get(&pid) {
                return *known;
            }
        }
        let ignore = match self.ignore_uid {
            Some(uid) => process_uid(pid as u32) == Some(uid),
            None => {
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                matches!(comm.trim(), "clamd" | "clamdscan" | "clamav" | "freshclam")
            }
        };
        let mut cache = self.ignore_pids.lock().unwrap_or_else(|e| e.into_inner());
        // PID 会被复用，但复用后进程 UID 不同时缓存会给出错误结论；系统同时
        // 活跃的进程数远小于 4096，超过就整体清空，靠下一次事件重新判定。
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(pid, ignore);
        ignore
    }

    fn should_skip_path(&self, path: &Path) -> bool {
        self.matcher.is_excluded(path)
    }

    /// 事件读取线程上的排除判定：只查路径前缀（磁盘上的名字规则交给
    /// [`Shared::should_skip_path`] 在批量线程里做，见
    /// [`Matcher::is_under_excluded_path`] 的说明）。
    fn should_skip_event_path(&self, path: &Path) -> bool {
        self.matcher.is_under_excluded_path(path)
    }

    /// 目录版：目录自身命中名字规则时整棵跳过。
    fn should_skip_dir(&self, path: &Path) -> bool {
        self.matcher.is_excluded_dir(path)
    }

    /// 事件线程绝不能阻塞在入队上：队列满就丢弃、计数并请求补偿扫描。
    fn enqueue_path(&self, path: PathBuf) {
        match self.batch_tx.try_send(path) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.note_overflow("file event"),
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// 同上，新目录队列。丢一个目录标记意味着它下面的事件都收不到，必须补偿。
    fn enqueue_dir(&self, path: PathBuf) {
        match self.dir_tx.try_send(path) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.note_overflow("directory event"),
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    fn note_overflow(&self, kind: &str) {
        let dropped = self.dropped_events.fetch_add(1, Ordering::Relaxed) + 1;
        self.compensation_pending.store(true, Ordering::Relaxed);
        let mut last = self
            .last_overflow_log
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let should_log = last.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60));
        if should_log {
            *last = Some(now);
            drop(last);
            self.log.info(&format!(
                "real-time {kind} queue is full; {dropped} event(s) dropped so far \
                 — a compensating scan will run"
            ));
        }
    }

    fn log_detection(&self, path: &Path, virus: &str) {
        let key = format!("{}\u{0}{virus}", path.display());
        if self.is_duplicate(&self.detections, &key, DETECTION_DEDUPE) {
            return;
        }
        // 沿用 clamonacc 的日志格式，代理侧 `realtime::parse_detection` 直接可读。
        let shown = path.to_string_lossy().replace(['\n', '\r'], "?");
        self.log.line(&format!("-> {shown}: {virus} FOUND"));
    }

    fn log_skip(&self, path: &Path, reason: &str) {
        let key = format!("{}\u{0}{reason}", path.display());
        if self.is_duplicate(&self.skips, &key, SKIP_DEDUPE) {
            return;
        }
        let payload = serde_json::json!({
            "path": path.to_string_lossy(),
            "reason": reason,
            // 读取端据此丢弃很久以前的记录：日志是追加式的，代理每次重启
            // 都从开头补读，没有时间戳就会把陈年警告当成当前问题。
            "ts": now_secs(),
        });
        self.log.line(&format!("CLV3000-SKIP {payload}"));
    }

    fn log_error(&self, path: &Path, reason: &str) {
        let payload = serde_json::json!({
            "path": path.to_string_lossy(),
            "reason": reason,
            "ts": now_secs(),
        });
        self.log.line(&format!("CLV3000-ERROR {payload}"));
    }

    fn is_duplicate(
        &self,
        table: &Mutex<HashMap<String, Instant>>,
        key: &str,
        window: Duration,
    ) -> bool {
        let now = Instant::now();
        let mut seen = table.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|_, at| now.duration_since(*at) < window.max(Duration::from_secs(1)) * 2);
        if let Some(at) = seen.get(key)
            && now.duration_since(*at) < window
        {
            return true;
        }
        seen.insert(key.to_string(), now);
        false
    }
}

// ───────────────────────────── 排除匹配 ─────────────────────────────

struct Matcher {
    paths: Vec<PathBuf>,
    names: Vec<String>,
}

impl Matcher {
    fn new(cfg: &WatchConfig) -> Self {
        let mut paths = cfg.exclude_paths.clone();
        if let Some(quarantine) = &cfg.quarantine {
            paths.push(quarantine.clone());
        }
        Self {
            paths,
            names: cfg.exclude_names.clone(),
        }
    }

    /// 文件路径的排除判定：目录规则只匹配父目录，不能因为文件名恰好叫
    /// `target` / `node_modules` 就跳过扫描（恶意程序改名即可绕过）。
    fn is_excluded(&self, path: &Path) -> bool {
        self.paths.iter().any(|excluded| path.starts_with(excluded))
            || config::is_generated_excluded_file(path, &self.names)
    }

    /// 目录路径的排除判定：目录自身命中规则就整棵跳过（含 `node_modules`
    /// 本身和用户追加的名字）。
    fn is_excluded_dir(&self, path: &Path) -> bool {
        self.paths.iter().any(|excluded| path.starts_with(excluded))
            || config::is_generated_excluded_path(path, &self.names)
    }

    /// 事件读取线程专用的排除判定：**只**看路径前缀。
    ///
    /// 目录名规则（`node_modules`/`target`/`bin`…）在 `add_tree` 挂标记时已经
    /// 整棵剪掉，被排除的目录收不到任何事件；需要逐文件复判的只有"标记文件在
    /// 目录挂上之后才出现"这一小段竞态，交给批量线程的 `prepare` 判即可。
    ///
    /// 不能在读取线程上做名字规则：`bin`/`build` 这类"需项目标记才排除"的
    /// 规则要向上逐层 `read_dir`，单次实测约 30 µs，而 `~/bin`、`~/.local/bin`
    /// 正是默认监听根——读取线程是唯一在 drain fanotify 队列的线程，写风暴时
    /// 这些开销会把 `FAN_OPEN_EXEC_PERM` 的响应一起推后。
    fn is_under_excluded_path(&self, path: &Path) -> bool {
        self.paths.iter().any(|excluded| path.starts_with(excluded))
    }
}

/// 读 `/proc/<pid>/status` 里的**真实 UID**（第一列）。读不到说明进程已退出，
/// 这类事件本来也没有扫描价值。
fn process_uid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

// ───────────────────────────── 日志 ─────────────────────────────

struct LogSink {
    file: Mutex<File>,
}

impl LogSink {
    fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(path)
            .map_err(|e| format!("could not open {}: {e}", path.display()))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    fn line(&self, line: &str) {
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(file, "{line}");
        let _ = file.flush();
    }

    fn info(&self, message: &str) {
        self.line(&format!("CLV3000-INFO {message}"));
    }

    /// 严重但仍可继续的错误（比如某个目录挂不上标记）。用 `CLV3000-` 前缀，
    /// 保证日志读取端不会把它误当成检出行；内容会被人工/设置页诊断看到。
    fn error(&self, message: &str) {
        self.line(&format!("CLV3000-ERROR {message}"));
    }
}

// ───────────────────────────── fanotify / inotify ─────────────────────────────

/// 目录标记的掩码：
/// - `FAN_OPEN` / `FAN_CLOSE_WRITE`：异步批量扫描；
/// - `FAN_OPEN_EXEC_PERM`：执行前同步拦截；
/// - `FAN_EVENT_ON_CHILD`：目录标记对直接子项生效（每个目录都挂，等于递归）。
/// - `FAN_ONDIR`：目录自身的 open 事件也上报（用来确认标记生效）。
///
/// **不要**在这里加 `FAN_CREATE` / `FAN_MOVED_TO` / `FAN_DELETE*` /
/// `FAN_MOVE_SELF`：它们属于"目录项事件"，内核要求 fanotify 组以
/// `FAN_REPORT_FID` 初始化（`fanotify_mark` 否则返回 `EINVAL`）。而
/// `FAN_OPEN_EXEC_PERM` 需要普通（非 FID）事件来拿文件 fd 做同步扫描，
/// 两者互斥。新建/移入的目录改由 inotify（`IN_CREATE`/`IN_MOVED_TO`）发现
/// 并补挂标记。
fn watch_mask() -> u64 {
    libc::FAN_OPEN
        | libc::FAN_CLOSE_WRITE
        | libc::FAN_OPEN_EXEC_PERM
        | libc::FAN_EVENT_ON_CHILD
        | libc::FAN_ONDIR
}

fn init_fanotify() -> Result<RawFd, String> {
    let flags = libc::FAN_CLOEXEC
        | libc::FAN_CLASS_PRE_CONTENT
        | libc::FAN_UNLIMITED_QUEUE
        | libc::FAN_UNLIMITED_MARKS;
    let event_flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as u32;
    let fd = unsafe { libc::fanotify_init(flags, event_flags) };
    if fd < 0 {
        return Err(format!(
            "fanotify_init failed: {} (real-time watcher must run as root)",
            std::io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn init_inotify() -> Result<RawFd, String> {
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "inotify_init1 failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn add_dir(shared: &Arc<Shared>, path: &Path) {
    // 用 `(dev, ino)` 而不是路径本身去重：目录可能被移走后又有一个**同名新
    // 目录**建在旧路径上。只按路径去重的话，`add_dir` 会以为"已经挂过"直接
    // 返回，新目录从此完全不受保护。校验 inode 能识别这种情况并重新挂标记。
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let id = (meta.dev(), meta.ino());
    {
        let mut watched = shared.watched.lock().unwrap_or_else(|e| e.into_inner());
        if watched.get(path) == Some(&id) {
            return;
        }
        watched.insert(path.to_path_buf(), id);
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // 不用 `FAN_MARK_DONT_FOLLOW`：监听根本身可能是软链（`~/Downloads ->
    // /mnt/data/Downloads`）。子目录都来自 WalkDir（不跟随软链），所以这里
    // 跟随只影响根路径，不会把任意软链目标意外纳入监听。
    let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR;
    let mark = |mask: u64| unsafe {
        libc::fanotify_mark(
            shared.fanotify_fd,
            flags,
            mask,
            libc::AT_FDCWD,
            cpath.as_ptr(),
        )
    };
    let mut mask = watch_mask();
    let mut rc = mark(mask);
    if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        // 5.0 之前的内核不认识 FAN_OPEN_EXEC_PERM：整条 mask 会被拒绝。降级为
        // 只做异步扫描，至少不要因为一个标志让整个目录完全失去保护。
        mask &= !libc::FAN_OPEN_EXEC_PERM;
        rc = mark(mask);
        if rc == 0 {
            shared.log.info(
                "kernel does not support FAN_OPEN_EXEC_PERM; \
                 execution is scanned asynchronously instead of blocked",
            );
        }
    }
    if rc != 0 {
        shared.log.error(&format!(
            "could not mark {}: {} — files under it are NOT being monitored",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let wd = unsafe {
        libc::inotify_add_watch(
            shared.inotify_fd,
            cpath.as_ptr(),
            libc::IN_CREATE
                | libc::IN_MOVED_TO
                | libc::IN_DELETE_SELF
                | libc::IN_MOVE_SELF
                | libc::IN_ONLYDIR,
        )
    };
    if wd >= 0 {
        shared
            .wd_dirs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(wd, path.to_path_buf());
    }
    if rc != 0 || wd < 0 {
        // 挂标记/加 inotify 监听失败（最常见：目录在事件与处理之间又被删了，
        // 或者 inotify watch 配额满）。必须把它从 `watched` 里移除：否则同名
        // 目录重建后 `add_dir` 会以为"已经挂过"而直接返回，那棵子树从此永久
        // 不受保护——而这正是恶意软件最喜欢的时序窗口。
        shared
            .watched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(path);
    }
}

/// 把一棵已存在的目录树挂上标记。`force_root` 用于用户显式加入的监听根：
/// 即使根目录本身命中"生成目录"规则，也尊重用户的选择。
///
/// `scan_existing` 用于**整棵被移入监听树**的目录：里面的文件在移动前就已
/// 存在，不会再有 `close-write` 事件，只挂标记等于让它们永远不被扫描。新
/// 建/新移入的目录走上限队列，队列满时由补偿扫描兜底。
fn add_tree(shared: &Arc<Shared>, root: &Path, force_root: bool, scan_existing: bool) {
    if !root.is_dir() {
        return;
    }
    if force_root {
        add_dir(shared, root);
    }
    let walker = walkdir::WalkDir::new(root).follow_links(false).into_iter();
    for entry in walker.filter_entry(|e| {
        // 根目录已经单独处理；子目录命中排除规则就整棵跳过。
        if e.depth() == 0 {
            return true;
        }
        if !e.file_type().is_dir() {
            return true;
        }
        !shared.should_skip_dir(e.path())
    }) {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_dir() {
            if scan_existing {
                shared.enqueue_path(entry.into_path());
            }
            continue;
        }
        add_dir(shared, entry.path());
    }
}

fn dir_loop(shared: Arc<Shared>) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = unsafe {
            libc::read(
                shared.inotify_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            shared.log.info(&format!(
                "inotify read failed: {err}; restarting the real-time watcher"
            ));
            // 目录发现线程死掉后，新建目录永远不会被挂标记，进程却还"Active"。
            // 直接退出让 systemd 重启；持续失败会体现为 failed 而不是假保护。
            std::process::exit(1);
        }
        let n = n as usize;
        let mut offset = 0usize;
        while offset + std::mem::size_of::<libc::inotify_event>() <= n {
            let event = unsafe { &*(buf.as_ptr().add(offset) as *const libc::inotify_event) };
            let event_len = std::mem::size_of::<libc::inotify_event>() + event.len as usize;
            if event_len == 0 || offset + event_len > n {
                break;
            }
            if event.mask & libc::IN_Q_OVERFLOW != 0 {
                shared
                    .log
                    .info("inotify queue overflow; rescanning watch roots for new directories");
                // 溢出期间创建的文件/目录都不会再有事件：补偿扫描会重新挂目录
                // 标记并把监听根下的文件过一遍，别让"内核丢事件"变成"文件永远
                // 没扫过"。这里不再单独 enqueue 根目录，避免同一轮扫描两遍。
                shared.note_overflow("inotify overflow");
            } else if event.mask & libc::IN_IGNORED != 0 {
                // 目录被删除/监听被移除时内核会撤销 inotify 监听（进而撤销
                // fanotify 标记）。必须同时把它从 `watched` 里删掉，否则同名
                // 目录重建后 `add_dir` 会以为"已经挂过"而直接返回。
                let gone = shared
                    .wd_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&event.wd);
                if let Some(path) = gone {
                    shared
                        .watched
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&path);
                }
            } else if event.mask & libc::IN_MOVE_SELF != 0 {
                // 目录被移走：inotify 监听跟着 inode 走，但 `wd_dirs` 里记的
                // 还是旧路径。旧路径已经不存在时必须清掉映射，否则同名目录
                // 在原位置重建后会被误判为"已经挂过"。
                //
                // 同时要防和 IN_MOVED_TO 的竞争：如果新位置的映射已经建立，
                // 当前记录会是一个存在的路径，此时什么也不动。
                let path = shared
                    .wd_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&event.wd)
                    .cloned();
                if let Some(path) = path
                    && !path.is_dir()
                {
                    let mut wd_dirs = shared.wd_dirs.lock().unwrap_or_else(|e| e.into_inner());
                    if wd_dirs.get(&event.wd) == Some(&path) {
                        wd_dirs.remove(&event.wd);
                        drop(wd_dirs);
                        shared
                            .watched
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&path);
                    }
                }
            } else if event.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                let parent = shared
                    .wd_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&event.wd)
                    .cloned();
                if let Some(parent) = parent {
                    // inotify 的 `len` 包含 NUL 填充；必须截到第一个 NUL，否则
                    // 拼出来的目录名会带尾随 `\0`，`join` 直接得到不存在的路径
                    // （新目录永远不会被挂上标记）。文件名不保证是 UTF-8，
                    // 所以按 `OsStr` 处理，不做字符串转换。
                    let start = offset + std::mem::size_of::<libc::inotify_event>();
                    let raw = &buf[start..offset + event_len];
                    let name_len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let name = std::ffi::OsStr::from_bytes(&raw[..name_len]);
                    if !name.is_empty() {
                        let child = parent.join(name);
                        // 新建的 `node_modules/`、`target/` 直接跳过：标记它们
                        // 本身也会让每个子文件产生事件，虽然事件阶段还会过滤，
                        // 但白白多一轮内核通知。
                        if event.mask & libc::IN_ISDIR != 0 {
                            if !shared.should_skip_dir(&child) {
                                // 递归挂载可能耗时（大目录被整体 move 进来）：
                                // 交给标记线程，避免堵住 inotify 事件读取。
                                shared.enqueue_dir(child);
                            }
                        } else if event.mask & libc::IN_MOVED_TO != 0 {
                            // 文件被 move 进监听树：不会再有 close-write 事件，
                            // 必须立刻入队扫描（fanotify 的 FAN_MOVED_TO 属于
                            // 需要 FAN_REPORT_FID 的目录项事件，用不了）。
                            shared.enqueue_path(child);
                        }
                    }
                }
            }
            offset += event_len;
        }
    }
}

/// 新目录标记线程：fanotify 的 `FAN_CREATE` 与 inotify 的 `IN_CREATE` 都往这里
/// 丢路径，递归挂标记在工作线程里串行完成。
fn mark_loop(shared: Arc<Shared>, rx: Receiver<PathBuf>) {
    for path in rx {
        add_tree(&shared, &path, false, true);
    }
}

fn fanotify_loop(shared: &Arc<Shared>) -> Result<(), String> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = unsafe {
            libc::read(
                shared.fanotify_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("fanotify read failed: {err}"));
        }
        let n = n as usize;
        let mut offset = 0usize;
        while offset + std::mem::size_of::<libc::fanotify_event_metadata>() <= n {
            let meta =
                unsafe { &*(buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata) };
            if meta.event_len == 0 {
                break;
            }
            handle_metadata(shared, meta);
            offset += meta.event_len as usize;
        }
    }
}

fn handle_metadata(shared: &Arc<Shared>, meta: &libc::fanotify_event_metadata) {
    if meta.mask & libc::FAN_Q_OVERFLOW != 0 {
        shared.log.info(
            "fanotify event queue overflow; some file events were missed — scheduling a compensating scan",
        );
        // 溢出等于内核丢弃了事件：只有补偿扫描能保证被丢掉的文件不是"未扫描"。
        shared.note_overflow("fanotify overflow");
        return;
    }
    let fd = meta.fd;
    if fd < 0 {
        return;
    }

    let perm = meta.mask & libc::FAN_OPEN_EXEC_PERM != 0;
    let path = match path_from_fd(fd) {
        Some(path) => path,
        None => {
            // 权限事件的 fd 读不到路径时也必须回复：内核会一直等这个回复，
            // 不写就直接 close 会让被拦截的进程永远挂住（比放行危险得多）。
            if perm {
                respond(shared, fd, libc::FAN_ALLOW);
            }
            close_fd(fd);
            return;
        }
    };

    if shared.ignore_pid(meta.pid) || shared.should_skip_event_path(&path) {
        if perm {
            respond(shared, fd, libc::FAN_ALLOW);
        }
        close_fd(fd);
        return;
    }

    if perm {
        // 扫描与回复都交给工作线程池（事件 fd 的所有权也随之转移），
        // 读取线程立刻回到内核队列，不再被单个慢扫描堵住。
        shared.dispatch_exec(fd, path);
        return;
    }

    // 异步事件只需要路径；fd 立刻关掉，避免长时间占用文件描述符。
    close_fd(fd);

    let relevant = (meta.mask & (libc::FAN_OPEN | libc::FAN_CLOSE_WRITE)) != 0;
    if !relevant {
        return;
    }
    // 目录本身不扫描（`FAN_OPEN` 只会在 `FAN_ONDIR` 事件上出现）。新建
    // 目录由 inotify 线程发现并补挂标记。
    if meta.mask & libc::FAN_ONDIR != 0 {
        return;
    }
    // 只在"可能已经写入内容"的事件上扫描；普通 open 只对高风险类型立即入队，
    // 其余等 close-write。这样打开一张图片/一段文本不会触发无意义的扫描。
    let is_write = meta.mask & libc::FAN_CLOSE_WRITE != 0;
    if !is_write && !crate::scan::is_risky_file(&path) {
        return;
    }
    shared.enqueue_path(path);
}

fn path_from_fd(fd: RawFd) -> Option<PathBuf> {
    let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let text = link.to_string_lossy();
    let text = text.strip_suffix(" (deleted)").unwrap_or(&text);
    if text.starts_with("/") {
        Some(PathBuf::from(text))
    } else {
        None
    }
}

fn close_fd(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

/// 向 fanotify 内核队列回复放行/拒绝。
///
/// 注意：`fanotify_response.fd` 是**事件 fd**，但回复必须 `write(2)` 到
/// **fanotify 实例 fd**；把两者搞混会让内核永远收不到回复，被拦截的进程
/// 会一直挂住（本文件最早一版就踩过这个坑）。
fn respond(shared: &Shared, event_fd: RawFd, response: u32) {
    // 多个执行工作线程会并发回复；16 字节的 write 串行化，避免交错。
    let _guard = shared
        .respond_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let resp = libc::fanotify_response {
        fd: event_fd,
        response,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&resp as *const libc::fanotify_response).cast::<u8>(),
            std::mem::size_of::<libc::fanotify_response>(),
        )
    };
    let mut written = 0usize;
    while written < bytes.len() {
        let rc = unsafe {
            libc::write(
                shared.fanotify_fd,
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // 回复失败意味着内核会按 `FAN_DENY` 处理，但也不会挂住进程；
            // 这里只记日志，不 panic（`panic = abort` 下崩溃等于中断防护）。
            shared.log.info(&format!(
                "could not answer fanotify permission event: {err}"
            ));
            return;
        }
        written += rc as usize;
    }
}

// ───────────────────────────── 扫描：执行拦截 ─────────────────────────────

/// 执行拦截工作线程数：留一个核给前台，最多 `EXEC_WORKERS_MAX` 个。
fn exec_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_sub(1).clamp(2, EXEC_WORKERS_MAX))
        .unwrap_or(2)
}

fn exec_worker_loop(shared: Arc<Shared>, rx: Arc<Mutex<Receiver<ExecJob>>>) {
    loop {
        // 只在 `recv` 这一小段时间持锁：拿到事件后立刻释放，由当前线程完成
        // 扫描/回复，其它 worker 可以继续取下一个事件。
        let job = {
            let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
            guard.recv()
        };
        let Ok(job) = job else {
            return;
        };
        let allow = scan_for_exec(&shared, job.fd, &job.path);
        respond(
            &shared,
            job.fd,
            if allow {
                libc::FAN_ALLOW
            } else {
                libc::FAN_DENY
            },
        );
        close_fd(job.fd);
    }
}

/// 返回 `true` 表示允许执行。运行在工作线程里，不阻塞 fanotify 读取线程。
fn scan_for_exec(shared: &Arc<Shared>, fd: RawFd, path: &Path) -> bool {
    // 用**事件 fd** 的 fstat，而不是按路径 stat：路径在事件与处理之间可能被
    // 替换/删除（TOCTOU），按路径看到的可能是另一个文件。实际交给 clamd 的
    // 也是这个 fd 的内容。
    let Some(stamp) = fd_stamp(fd) else {
        shared.log_error(path, "could not stat before exec");
        return true;
    };
    if stamp.size == 0 {
        return true;
    }
    if stamp.size > shared.max_file_size() {
        shared.log_skip(
            path,
            &format!(
                "larger than {} MB; not scanned before execution",
                shared.max_file_size() / 1024 / 1024
            ),
        );
        return true;
    }

    // 快路径 1：同一文件身份（含 ctime）已经有结论。命中时一次 fstat 即可放行，
    // 不读文件、不连 clamd——重复执行同一个已扫过的程序走的就是这条路。
    if let Some((trust, _hash)) = shared.identity_get(&stamp) {
        return match trust {
            Trust::Clean => true,
            Trust::Infected(virus) => {
                shared.log_detection(path, &virus);
                false
            }
            Trust::Unknown => true,
        };
    }

    // 快路径 2：异步批量扫描阶段已经给这个路径算过哈希，且文件身份未变。
    // 不读文件就能拿到已知内容哈希，走内容缓存做判定。
    if let Some(hash) = shared.path_hash(path, &stamp) {
        match shared.lookup_hash(&hash) {
            Trust::Clean => {
                shared.identity_put(stamp, Trust::Clean, &hash);
                return true;
            }
            Trust::Infected(virus) => {
                shared.identity_put(stamp, Trust::Infected(virus.clone()), &hash);
                shared.log_detection(path, &virus);
                return false;
            }
            Trust::Unknown => {}
        }
    }

    let Some(socket) = &shared.cfg.clamd_socket else {
        shared.log_error(path, "no clamd socket configured; exec allowed unscanned");
        return true;
    };
    let timeout = Duration::from_secs(shared.cfg.exec_timeout_secs.max(1));

    // 慢路径：只读一遍文件（INSTREAM 流式发送，同时算哈希），并让同身份并发
    // 的 `execve` 等同一个结论。旧实现先整份 BLAKE3 再 INSTREAM，读两遍。
    exec_with_dedupe(shared, stamp, path, || {
        match scan_fd_instream(socket, fd, timeout) {
            // 哈希与交给 clamd 的字节来自同一次读取：记下的 `hash → result`
            // 一定对应真实扫描过的内容（不受扫描期间替换影响）。
            Ok((ScanResult::Clean, hash)) => {
                shared.record(path, stamp, Some(&hash), "clean");
                shared.identity_put(stamp, Trust::Clean, &hash);
                true
            }
            Ok((ScanResult::Infected(virus), hash)) => {
                shared.record(path, stamp, Some(&hash), &virus);
                shared.identity_put(stamp, Trust::Infected(virus.clone()), &hash);
                shared.log_detection(path, &virus);
                false
            }
            Err(err) => {
                shared.log_error(path, &format!("exec scan failed: {err}; allowed"));
                // 失败放行后仍要补扫：把路径交给异步批量扫描，不能就此当干净。
                shared.enqueue_path(path.to_path_buf());
                true
            }
        }
    })
}

/// 同一文件身份只扫描一次：leader 真正扫描，其余并发执行等待它的结论。
///
/// 注意 `Inflight` 以**完整身份**为键：等待者自己的 fstat 必须与 leader 一致
/// 才会加入，文件在期间被改写（ctime 变化）时各自重新扫描，不会共享错误结论。
fn exec_with_dedupe<F>(shared: &Shared, stamp: cache::FileStamp, path: &Path, scan: F) -> bool
where
    F: FnOnce() -> bool,
{
    let (inflight, leader) = {
        let mut map = shared.inflight.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&stamp) {
            Some(existing) => (Arc::clone(existing), false),
            None => {
                let fresh = Arc::new(Inflight {
                    done: Mutex::new(None),
                    cv: std::sync::Condvar::new(),
                });
                map.insert(stamp, Arc::clone(&fresh));
                (fresh, true)
            }
        }
    };

    if !leader {
        let timeout = Duration::from_secs(shared.cfg.exec_timeout_secs.max(1) + 1);
        let started = Instant::now();
        let mut done = inflight.done.lock().unwrap_or_else(|e| e.into_inner());
        while done.is_none() {
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                // 等不到结论：fail-open 放行，但必须留痕，不能假装扫过。
                // 排进异步扫描，保证这个文件最终仍会被扫一遍。
                shared.log_error(
                    path,
                    "timed out waiting for a concurrent exec scan; allowed",
                );
                shared.enqueue_path(path.to_path_buf());
                return true;
            }
            let (guard, _) = inflight
                .cv
                .wait_timeout(done, timeout - elapsed)
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
        }
        return (*done).unwrap_or(true);
    }

    let allow = scan();

    {
        let mut done = inflight.done.lock().unwrap_or_else(|e| e.into_inner());
        *done = Some(allow);
    }
    inflight.cv.notify_all();
    {
        // 只移除自己这一条：期间若同 inode 的新内容重新登记了新的 leader，
        // 不能把别人的占位删掉。
        let mut map = shared.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&stamp).is_some_and(|f| Arc::ptr_eq(f, &inflight)) {
            map.remove(&stamp);
        }
    }
    allow
}

/// 读事件 fd 的文件身份（dev/ino/size/mtime/ctime），只接受普通文件。
/// 用 `fstat` 而不是按路径 `stat`：执行拦截必须判定**真正被打开的那个文件**。
fn fd_stamp(fd: RawFd) -> Option<cache::FileStamp> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return None;
    }
    Some(cache::FileStamp {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: st.st_size as u64,
        mtime_ns: (st.st_mtime as i128) * 1_000_000_000 + st.st_mtime_nsec as i128,
        ctime_ns: (st.st_ctime as i128) * 1_000_000_000 + st.st_ctime_nsec as i128,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScanResult {
    Clean,
    Infected(String),
}

fn scan_fd_instream(
    socket: &Path,
    fd: RawFd,
    timeout: Duration,
) -> Result<(ScanResult, String), String> {
    let mut reader = PreadReader { fd, offset: 0 };
    // 执行拦截没有"用户取消"的概念：超时由 `timeout` 负责。
    static NO_CANCEL: AtomicBool = AtomicBool::new(false);
    let (verdict, hash) = clamd::scan_reader(socket, &mut reader, timeout, &NO_CANCEL)?;
    let result = match verdict {
        clamd::StreamVerdict::Clean => ScanResult::Clean,
        clamd::StreamVerdict::Infected(virus) => ScanResult::Infected(virus),
    };
    Ok((result, hash))
}

/// 从固定偏移顺序读取一个 fd（`pread`），用于把执行事件的文件描述符喂给
/// clamd 的 `INSTREAM`：不移动共享文件偏移，也不受其它读者影响。
struct PreadReader {
    fd: RawFd,
    offset: i64,
}

impl Read for PreadReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = unsafe {
            libc::pread(
                self.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                self.offset,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        self.offset += n as i64;
        Ok(n as usize)
    }
}

// ───────────────────────────── 异步批量扫描 ─────────────────────────────

/// 失败重试队列。条目**不**在到期时移除，而是保留累计次数：只按"待重试"
/// 列表长度限制的话，每个路径每次都从 0 开始计数，`max 3 attempts` 永远不会
/// 生效（文件被删/权限拒绝时就会每 5 秒无限重试）。
struct Retry {
    path: PathBuf,
    at: Instant,
    attempts: u32,
}

const MAX_RETRIES: u32 = 3;

fn schedule_retry(retry: &mut Vec<Retry>, path: &Path) {
    if retry.iter().any(|r| r.path == path) {
        return;
    }
    retry.push(Retry {
        path: path.to_path_buf(),
        at: Instant::now() + Duration::from_secs(5),
        attempts: 0,
    });
}

fn batch_loop(shared: Arc<Shared>, rx: Receiver<PathBuf>) {
    let window = Duration::from_millis(shared.cfg.batch_window_ms.max(20));
    let max_batch = shared.cfg.batch_size.max(1);
    let mut pending: Vec<PathBuf> = Vec::new();
    let mut queued: HashSet<PathBuf> = HashSet::new();
    let mut last_flush = Instant::now();
    let mut last_save = Instant::now();
    let mut last_db_check = Instant::now();
    let mut last_retry_check = Instant::now();
    let mut retry: Vec<Retry> = Vec::new();

    loop {
        let now = Instant::now();
        // 病毒库检查必须与事件流量无关：持续写入（解压/构建）时
        // `recv_timeout` 永远走不到 Timeout 分支，旧的"只在空闲时检查"会让
        // 新签名在整段繁忙期间都不生效。每轮都检查一次（10 秒节流）。
        if now.saturating_duration_since(last_db_check) >= DB_CHECK_INTERVAL {
            last_db_check = now;
            shared.refresh_cache_if_db_changed();
        }
        // 落盘/重试/补偿同样不能挂在 Timeout 分支上：持续事件流会让它永远不
        // 触发（缓存不落盘、重试不到期、丢事件不补偿）。与上面的病毒库检查
        // 对齐，改成循环顶部的定时判断。
        if now.saturating_duration_since(last_save) >= CACHE_SAVE_INTERVAL {
            last_save = now;
            shared.save_cache();
        }
        // 批量窗口到点就扫。事件持续到达时 `recv_timeout` 不会超时，只靠
        // `pending.len() >= max_batch` 会让 150 ms 的窗口在高频小事件下失效
        // （表现为"攒够 256 个才扫一次"）。
        if !pending.is_empty() && now.saturating_duration_since(last_flush) >= window {
            flush(&shared, &mut pending, &mut queued, &mut retry);
            // 从**扫描结束**开始算下一个窗口：否则一次慢批量会让随后的每个
            // 事件都立刻触发一次单文件扫描。
            last_flush = Instant::now();
        }
        // 有事件/目录因队列满被丢弃：补一次扫描。这是"有界队列"的代价，也是
        // 唯一能保证丢弃不等于漏扫的办法。
        //
        // 只在没有待扫文件时做：补偿会重走所有监听根，风暴期间每个空闲周期都
        // 全量遍历，会让补偿本身成为新的负载来源。冷却期内的溢出只保留
        // `compensation_pending`，冷却结束后一次扫掉（丢弃数照常累计）。
        if pending.is_empty() && shared.compensation_pending.load(Ordering::Relaxed) {
            let due = {
                let mut last = shared
                    .compensation_last
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let due = compensation_due(*last, now, COMPENSATION_MIN_INTERVAL);
                if due {
                    *last = Some(now);
                }
                due
            };
            if due {
                shared.compensation_pending.store(false, Ordering::Relaxed);
                let dropped = shared.dropped_events.swap(0, Ordering::Relaxed);
                shared.log.info(&format!(
                    "compensating scan for {dropped} event(s) dropped from the real-time queue"
                ));
                compensate(&shared, &mut pending, &mut queued, &mut retry);
                last_flush = Instant::now();
            }
        }
        // 失败的批量扫描 5 秒后再试一次；超过 3 次的路径放弃（文件已删除/
        // 无权限时重试不会成功，只会刷日志）。1 秒检查一次即可，避免每来一个
        // 事件都扫一遍重试表。
        if now.saturating_duration_since(last_retry_check) >= RETRY_CHECK_INTERVAL {
            last_retry_check = now;
            let mut due = Vec::new();
            let mut dropped = Vec::new();
            retry.retain_mut(|entry| {
                if entry.at > now {
                    return true;
                }
                if entry.attempts >= MAX_RETRIES {
                    dropped.push(entry.path.clone());
                    return false;
                }
                entry.attempts += 1;
                entry.at = now + Duration::from_secs(5);
                due.push(entry.path.clone());
                true
            });
            for path in dropped {
                // 放弃重试必须留痕：这些文件始终没有被扫描，不能当作干净。
                shared.log_error(
                    &path,
                    "scan failed repeatedly (deleted or unreadable); not scanned",
                );
            }
            for path in due {
                if queued.insert(path.clone()) {
                    pending.push(path);
                }
            }
        }
        // 没有待扫文件时没必要每 20ms 醒一次：定时任务（缓存落盘、病毒库
        // 指纹）按秒级即可，1 秒的空转唤醒对功耗/CPU 都更友好。
        let timeout = if pending.is_empty() {
            Duration::from_secs(1)
        } else {
            window
                .saturating_sub(last_flush.elapsed())
                .max(Duration::from_millis(20))
        };
        match rx.recv_timeout(timeout) {
            Ok(path) => {
                // 新事件说明内容可能又变了：放弃旧的重试记录，重新计数。
                retry.retain(|r| r.path != path);
                if queued.insert(path.clone()) {
                    pending.push(path);
                }
                if pending.len() >= max_batch {
                    flush(&shared, &mut pending, &mut queued, &mut retry);
                    last_flush = Instant::now();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if !pending.is_empty() {
                    flush(&shared, &mut pending, &mut queued, &mut retry);
                    last_flush = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                if !pending.is_empty() {
                    flush(&shared, &mut pending, &mut queued, &mut retry);
                }
                shared.save_cache();
                return;
            }
        }
    }
}

/// 冷却期判定：首次溢出（`last == None`）立即补偿，之后必须间隔 `interval`。
fn compensation_due(last: Option<Instant>, now: Instant, interval: Duration) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(t) >= interval)
}

/// 队列溢出后的补偿扫描：重新挂一遍目录标记（溢出期间新建的目录可能没被
/// inotify 看到），再把监听根下所有文件过一遍 `prepare`（缓存命中的直接跳过）。
///
/// 只在队列真的丢过事件时执行，属于"风暴/极端压力"路径；用 `prepare` 而不是
/// 重新触发一次全盘扫描，保证不会把监听目录之外的用户文件卷进来。
fn compensate(
    shared: &Arc<Shared>,
    pending: &mut Vec<PathBuf>,
    queued: &mut HashSet<PathBuf>,
    retry: &mut Vec<Retry>,
) {
    let max_batch = shared.cfg.batch_size.max(1).saturating_mul(4);
    for root in shared.cfg.watch.clone() {
        if !root.is_dir() {
            continue;
        }
        add_tree(shared, &root, false, false);
        let walker = walkdir::WalkDir::new(&root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0 || !e.file_type().is_dir() || !shared.should_skip_dir(e.path())
            });
        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.into_path();
            if queued.insert(path.clone()) {
                pending.push(path);
            }
            // 分批扫描，避免补偿本身又把内存/队列顶爆。
            if pending.len() >= max_batch {
                flush(shared, pending, queued, retry);
            }
        }
    }
    if !pending.is_empty() {
        flush(shared, pending, queued, retry);
    }
}

/// 把路径变成"值得扫描的文件"：过滤目录/空文件/超大文件/排除项/缓存命中。
///
/// `defer_hash`：走 clamd `INSTREAM` 时置 true——未命中缓存的路径不在这一步
/// 算哈希，交给扫描阶段"边扫边算"（单次读取）；只有退回 `clamdscan` 批量路径
/// 时才在这里先算出内容哈希（那条路拿不到哈希）。
fn prepare(shared: &Arc<Shared>, path: &Path, defer_hash: bool) -> Option<PendingFile> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    if meta.len() == 0 {
        return None;
    }
    if meta.len() > shared.max_file_size() {
        shared.log_skip(
            path,
            &format!(
                "larger than {} MB; not scanned",
                shared.max_file_size() / 1024 / 1024
            ),
        );
        return None;
    }
    if shared.should_skip_path(path) {
        return None;
    }
    // clamdscan 的 `--file-list` 逐行解析，带换行的路径无法表达。这里提前
    // 拦下并记录，避免它在重试队列里反复失败。
    if path.to_string_lossy().contains(['\n', '\r']) {
        shared.log_error(path, "path contains a newline; not scanned");
        return None;
    }
    let stamp = cache::stamp_of(&meta);
    let (trust, hash) = shared.trust(path, &stamp, defer_hash);
    match trust {
        Trust::Clean => return None,
        Trust::Infected(virus) => {
            shared.log_detection(path, &virus);
            return None;
        }
        Trust::Unknown => {}
    }
    Some(PendingFile {
        path: path.to_path_buf(),
        stamp,
        hash,
        risky: crate::scan::is_risky_file(path),
    })
}

struct PendingFile {
    path: PathBuf,
    /// 预筛选时看到的文件身份（含 `ctime`）。扫描结束后只有身份没变才允许
    /// 把结果写进缓存。
    stamp: cache::FileStamp,
    hash: Option<String>,
    /// 可执行/脚本/压缩包/文档等"打开就可能中招"的类型。这类文件优先扫描、
    /// 用小批次尽快出结果；其余类型（媒体、数据集、构建中间产物）可以攒成
    /// 更大的批次，把 clamd 的往返开销摊薄。
    risky: bool,
}

fn flush(
    shared: &Arc<Shared>,
    pending: &mut Vec<PathBuf>,
    queued: &mut HashSet<PathBuf>,
    retry: &mut Vec<Retry>,
) {
    let paths = std::mem::take(pending);
    queued.clear();
    if paths.is_empty() {
        return;
    }

    // 有 clamd socket 时走 `INSTREAM`：打开一次文件、边推流边算 BLAKE3（与执行
    // 拦截同一条路径）。只有配置里没有 socket 时才退回 `clamdscan --multiscan`
    // ——那条路拿不到内容哈希，只能在预筛阶段先整份读一遍。
    let instream_socket = shared
        .cfg
        .clamd_socket
        .clone()
        .filter(|socket| clamd::reachable(socket));
    let defer_hash = instream_socket.is_some();

    let mut files = Vec::new();
    for path in paths {
        if let Some(file) = prepare(shared, &path, defer_hash) {
            files.push(file);
        }
    }
    if files.is_empty() {
        return;
    }
    // 文件类型分层：高风险类型先扫、尽快出结论；其余可以攒成更大批次摊薄往返。
    let batch = shared.cfg.batch_size.max(1);
    let (risky, benign): (Vec<_>, Vec<_>) = files.into_iter().partition(|f| f.risky);
    match instream_socket {
        // INSTREAM 每文件一次往返，分层只决定先后顺序（脚本/可执行先出结论）。
        Some(socket) => {
            let ordered: Vec<_> = risky.into_iter().chain(benign).collect();
            flush_instream(shared, &socket, &ordered, retry);
        }
        None => {
            flush_group(shared, &risky, batch, retry);
            flush_group(shared, &benign, batch.saturating_mul(4), retry);
        }
    }
}

/// `INSTREAM` 批量扫描：逐个文件打开一次，边推给 clamd 边算 BLAKE3。
///
/// 与 [`scan_chunk`]（`clamdscan --multiscan --file-list`）相比：
/// - **只读一遍**：`clamdscan` 路径必须先整份哈希、再让 clamd 读一遍；
/// - 不 spawn 进程、不落临时文件，也不受 `clamav` 用户穿越 `/home/<user>`
///   的权限限制（文件由我们以 root 打开后推流）。
///
/// 代价是每文件一次 socket 往返（几十 µs 量级），相对真正扫描时间可以忽略。
fn flush_instream(
    shared: &Arc<Shared>,
    socket: &Path,
    files: &[PendingFile],
    retry: &mut Vec<Retry>,
) {
    // 批量扫描没有"用户取消"的概念。
    static NO_CANCEL: AtomicBool = AtomicBool::new(false);
    let timeout = Duration::from_secs(shared.cfg.scan_timeout_secs.max(5));
    let mut error_logged = false;

    for file in files {
        let mut handle = match File::open(&file.path) {
            Ok(handle) => handle,
            // 排队后被删除/隔离：没有东西可扫，也不该进重试队列——重试三次后
            // 会留下一条"未扫描"的假告警（`scan_error_paths` 就是为这个存在的）。
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                retry.retain(|r| r.path != file.path);
                continue;
            }
            Err(_) => {
                schedule_retry(retry, &file.path);
                continue;
            }
        };
        // 以**打开后**的身份为准：`prepare` 到真正扫描之间文件可能已经变了。
        let Some(before) = handle
            .metadata()
            .ok()
            .filter(|m| m.is_file())
            .map(|m| cache::stamp_of(&m))
        else {
            retry.retain(|r| r.path != file.path);
            continue;
        };
        if before.size == 0 || before.size > shared.max_file_size() {
            // 期间被清空/撑大：不扫、也不落缓存，等下一次事件重新判。
            retry.retain(|r| r.path != file.path);
            continue;
        }

        match clamd::scan_reader(socket, &mut handle, timeout, &NO_CANCEL) {
            Ok((verdict, hash)) => {
                let unchanged = handle
                    .metadata()
                    .ok()
                    .is_some_and(|m| m.is_file() && cache::stamp_of(&m) == before);
                retry.retain(|r| r.path != file.path);
                match verdict {
                    clamd::StreamVerdict::Clean => {
                        shared.record_scanned(&file.path, before, &hash, unchanged, "clean");
                    }
                    clamd::StreamVerdict::Infected(virus) => {
                        shared.record_scanned(&file.path, before, &hash, unchanged, &virus);
                        shared.log_detection(&file.path, &virus);
                    }
                }
            }
            Err(err) => {
                // clamd 挂掉会让整批立刻失败：只记第一条，逐条刷屏只会把有用
                // 信息淹掉（与 `run_instream_batch` 的处理一致）。
                if !error_logged {
                    shared.log_error(
                        Path::new("<batch>"),
                        &format!(
                            "INSTREAM scan failed ({err}); will retry {} file(s)",
                            files.len()
                        ),
                    );
                    error_logged = true;
                }
                schedule_retry(retry, &file.path);
            }
        }
    }
}

fn flush_group(
    shared: &Arc<Shared>,
    files: &[PendingFile],
    chunk_size: usize,
    retry: &mut Vec<Retry>,
) {
    for chunk in files.chunks(chunk_size.max(1)) {
        match scan_chunk(shared, chunk) {
            Ok(results) => {
                for file in chunk {
                    if results.contains_key(&file.path) {
                        retry.retain(|r| r.path != file.path);
                    }
                    match results.get(&file.path) {
                        Some(ScanResult::Clean) => {
                            shared.record_if_unchanged(file, "clean");
                        }
                        Some(ScanResult::Infected(virus)) => {
                            shared.record_if_unchanged(file, virus);
                            shared.log_detection(&file.path, virus);
                        }
                        None => {
                            // 文件已经不存在（典型场景：我们刚把同批里的检出隔离
                            // 掉，或者用户删除了它）：没有任何东西可扫，重试只会
                            // 一直失败并在第 3 次后报"未扫描"的假告警。
                            if std::fs::symlink_metadata(&file.path).is_err() {
                                retry.retain(|r| r.path != file.path);
                            } else {
                                // 没有拿到结果（clamd 忙/文件被替换）：不落缓存，
                                // 交给后续事件或重试队列。
                                schedule_retry(retry, &file.path);
                            }
                        }
                    }
                }
            }
            Err(err) => {
                shared.log_error(
                    Path::new("<batch>"),
                    &format!(
                        "batch scan failed ({err}); will retry {} file(s)",
                        chunk.len()
                    ),
                );
                for file in chunk {
                    schedule_retry(retry, &file.path);
                }
            }
        }
    }
}

fn scan_chunk(
    shared: &Arc<Shared>,
    files: &[PendingFile],
) -> Result<HashMap<PathBuf, ScanResult>, String> {
    if files.is_empty() {
        return Ok(HashMap::new());
    }
    let list = temp_list_path();
    {
        let mut out = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&list)
            .map_err(|e| format!("could not create {}: {e}", list.display()))?;
        for file in files {
            let path = file.path.to_string_lossy();
            if path.contains('\n') || path.contains('\r') {
                // clamdscan 的 --file-list 是逐行解析的，无法表示换行路径。
                shared.log_error(&file.path, "path contains a newline; skipped");
                continue;
            }
            writeln!(out, "{path}").map_err(|e| format!("could not write scan list: {e}"))?;
        }
        out.flush().ok();
    }

    let mut cmd = std::process::Command::new(&shared.cfg.clamdscan);
    if let Some(conf) = &shared.cfg.scan_conf {
        cmd.arg(format!("--config-file={}", conf.display()));
    }
    // `--fdpass` 是必需的：clamd 以 `clamav` 用户运行，通常无法穿过
    // `/home/<user>`（常见 0700/0750），否则每个文件都只会得到
    // `File path check failure: Permission denied` 并以退出码 2 失败。
    // 由 root 打开文件并把 fd 传给 clamd，绕开目录遍历权限。
    cmd.arg("--fdpass")
        .arg("--multiscan")
        .arg("--no-summary")
        .arg("--stdout")
        .arg(format!("--file-list={}", list.display()))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        let _ = std::fs::remove_file(&list);
        format!("could not run {}: {e}", shared.cfg.clamdscan.display())
    })?;
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut stdout) = stdout {
            let _ = stdout.read_to_string(&mut text);
        }
        text
    });
    let stderr = child.stderr.take();
    let err_reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut stderr) = stderr {
            let _ = stderr.read_to_string(&mut text);
        }
        text
    });

    let deadline = Instant::now() + Duration::from_secs(shared.cfg.scan_timeout_secs.max(5));
    let exit = loop {
        match child.try_wait() {
            Ok(Some(exit)) => break exit,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                let _ = err_reader.join();
                let _ = std::fs::remove_file(&list);
                return Err(format!(
                    "clamdscan timed out after {}s",
                    shared.cfg.scan_timeout_secs
                ));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = std::fs::remove_file(&list);
                return Err(format!("clamdscan wait failed: {err}"));
            }
        }
    };
    let text = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    let _ = std::fs::remove_file(&list);

    let mut parsed: HashMap<PathBuf, ScanResult> = HashMap::new();
    for line in text.lines() {
        let Some((path, result)) = parse_clamdscan_line(line) else {
            continue;
        };
        parsed.insert(path, result);
    }
    // 逐文件错误（`ERROR: Can't access file <path>`）写在 **stdout**，stderr
    // 为空、退出码 2。排队后刚被隔离/删除的文件就会走到这里：它们不该把整批
    // 拖进重试队列。
    let (failed, other_errors) = scan_error_paths(&text, files);
    // clamdscan 的退出码约定：0 = 全干净，1 = 有检出，2 = 出错（连不上 clamd、
    // 配置错误…）。出错时不能把"没有任何结果行"当成成功——那样这些文件只会
    // 被静默丢进重试队列，连一条错误都不会记录。把 stderr/逐文件错误的第一行
    // 带上，否则运维只能看到"exit status: 2"（例如 clamd 以非 root 用户跑、
    // 读不了 `/home/<user>` 时的 `Permission denied`）。
    if !matches!(exit.code(), Some(0) | Some(1)) {
        let all_accounted = files
            .iter()
            .all(|f| parsed.contains_key(&f.path) || failed.contains(&f.path));
        if !(exit.code() == Some(2) && all_accounted) {
            let hint = stderr
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_owned)
                .or_else(|| other_errors.first().cloned())
                .unwrap_or_else(|| "no stderr output".to_string());
            let first = files
                .iter()
                .find(|f| !parsed.contains_key(&f.path) && !failed.contains(&f.path));
            let suffix = first
                .map(|f| format!(" (first: {})", f.path.display()))
                .unwrap_or_default();
            return Err(format!("clamdscan exited with {exit}: {hint}{suffix}"));
        }
    }

    Ok(parsed)
}

/// 从 clamdscan 的 stdout 中找出"单个文件失败"的路径。
///
/// 消息文案随 ClamAV 版本变化（`Can't access file`、`Can't open file` 等），
/// 所以用本批次里的真实路径做后缀匹配，而不是依赖固定前缀。无法对应到批次
/// 文件的 `ERROR:` 行单独收集，作为整批失败时的错误提示。
fn scan_error_paths(text: &str, files: &[PendingFile]) -> (HashSet<PathBuf>, Vec<String>) {
    let mut failed = HashSet::new();
    let mut other = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("ERROR:") else {
            continue;
        };
        let rest = rest.trim();
        match files
            .iter()
            .find(|f| rest.ends_with(f.path.to_string_lossy().as_ref()))
        {
            Some(file) => {
                failed.insert(file.path.clone());
            }
            None => other.push(trimmed.to_string()),
        }
    }
    (failed, other)
}

fn parse_clamdscan_line(line: &str) -> Option<(PathBuf, ScanResult)> {
    let line = line.trim_end();
    if line.is_empty()
        || line.starts_with("---")
        || line.starts_with("SCAN SUMMARY")
        || line.starts_with("Infected files:")
        || line.starts_with("Scanned files:")
        || line.starts_with("Time:")
        || line.starts_with("Start Date:")
        || line.starts_with("End Date:")
    {
        return None;
    }
    let idx = line.rfind(": ")?;
    let (path, rest) = line.split_at(idx);
    let rest = rest.strip_prefix(": ")?;
    if rest == "OK" {
        return Some((PathBuf::from(path), ScanResult::Clean));
    }
    if let Some(virus) = rest.strip_suffix(" FOUND") {
        return Some((PathBuf::from(path), ScanResult::Infected(virus.to_string())));
    }
    None
}

fn temp_list_path() -> PathBuf {
    let dir = Paths::runtime_dir();
    // 待扫清单里是用户文件的绝对路径：目录只给 root，文件本来也是 0600。
    let created = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .is_ok();
    if created || dir.is_dir() {
        return dir.join(format!("scan-{}.list", std::process::id()));
    }
    std::env::temp_dir().join(format!("clv3000-rtwatch-{}.list", std::process::id()))
}

// ───────────────────────────── 小工具 ─────────────────────────────

/// 给测试/诊断用：当前时间距 UNIX_EPOCH 的秒数。
#[allow(dead_code)]
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用的占位文件身份。`PendingFile`/`ScanCandidate` 只在真实扫描路径上
    /// 才需要它。
    fn test_stamp() -> cache::FileStamp {
        cache::FileStamp {
            dev: 0,
            ino: 0,
            size: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        }
    }

    /// 构造一个不依赖 fanotify/root 的 `Shared`：只给 `prepare`/日志用。
    fn test_shared() -> (Arc<Shared>, PathBuf) {
        let (shared, dir, _batch_rx, _exec_rx) = test_shared_with(|_| {});
        (shared, dir)
    }

    /// 与 [`test_shared`] 相同，但允许改配置并保留队列接收端，方便断言
    /// "失败放行的路径是否交给了异步批量扫描"。
    fn test_shared_with(
        customize: impl FnOnce(&mut WatchConfig),
    ) -> (Arc<Shared>, PathBuf, Receiver<PathBuf>, Receiver<ExecJob>) {
        // 序号必须进目录名：测试是并行跑的，只用 pid + 秒级时间戳会让同一秒
        // 内启动的多个测试共用目录、互相覆盖 `clamonacc.log`（曾导致日志断言
        // 在整套测试里偶发失败）。
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "clv3000-rtwatch-unit-{}-{}-{}",
            std::process::id(),
            now_secs(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = WatchConfig {
            watch: vec![dir.clone()],
            log: dir.join("clamonacc.log"),
            cache_path: None,
            db_files: Vec::new(),
            ..WatchConfig::default()
        };
        customize(&mut cfg);
        let (batch_tx, batch_rx) = sync_channel(4);
        let (exec_tx, exec_rx) = sync_channel(1);
        let shared = Arc::new(Shared {
            self_pid: std::process::id(),
            matcher: Matcher::new(&cfg),
            log: LogSink::open(&cfg.log).unwrap(),
            cfg,
            cache: Mutex::new(None),
            batch_tx,
            exec_tx,
            inflight: Mutex::new(HashMap::new()),
            identities: Mutex::new(IdentityCache::default()),
            respond_lock: Mutex::new(()),
            dropped_events: AtomicU64::new(0),
            compensation_pending: AtomicBool::new(false),
            compensation_last: Mutex::new(None),
            last_overflow_log: Mutex::new(None),
            detections: Mutex::new(HashMap::new()),
            skips: Mutex::new(HashMap::new()),
            ignore_pids: Mutex::new(HashMap::new()),
            ignore_uid: None,
            fanotify_fd: -1,
            inotify_fd: -1,
            dir_tx: sync_channel(1).0,
            watched: Mutex::new(HashMap::new()),
            wd_dirs: Mutex::new(HashMap::new()),
        });
        (shared, dir, batch_rx, exec_rx)
    }

    /// 批量扫描前的筛选：高风险类型要进小批次、空文件跳过、生成目录排除，
    /// 而超大文件必须留下 SKIP 记录（不是"干净"）。
    #[test]
    fn prepare_classifies_skips_and_excludes() {
        let (shared, dir) = test_shared();

        let script = dir.join("tool.sh");
        std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
        let risky = prepare(&shared, &script, false).expect("script must be scanned");
        assert!(risky.risky, "脚本属于高风险类型");

        let text = dir.join("notes.txt");
        std::fs::write(&text, b"just text\n").unwrap();
        let benign = prepare(&shared, &text, false).expect("text must be scanned");
        assert!(!benign.risky);

        let empty = dir.join("empty.bin");
        std::fs::write(&empty, b"").unwrap();
        assert!(
            prepare(&shared, &empty, false).is_none(),
            "空文件没有扫描价值"
        );

        let generated = dir.join("node_modules");
        std::fs::create_dir_all(&generated).unwrap();
        let dep = generated.join("pkg.js");
        std::fs::write(&dep, b"module.exports = 1;\n").unwrap();
        assert!(
            prepare(&shared, &dep, false).is_none(),
            "生成目录按名字排除"
        );

        // 稀疏文件：大小超过上限，不能当作干净静默吞掉。
        let big = dir.join("huge.iso");
        File::create(&big)
            .unwrap()
            .set_len(shared.max_file_size() + 1)
            .unwrap();
        assert!(prepare(&shared, &big, false).is_none());
        let log = std::fs::read_to_string(&shared.cfg.log).unwrap();
        assert!(
            log.contains("CLV3000-SKIP") && log.contains("huge.iso"),
            "超限文件必须记 SKIP 供 UI 展示: {log}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 事件读取线程的排除判定只看路径前缀：名字规则（要 `read_dir` 找项目
    /// 标记）必须留在批量线程，否则 `~/bin`、`~/.local/bin` 这类默认监听根
    /// 会把唯一在 drain fanotify 队列的线程拖慢。
    #[test]
    fn event_path_check_only_matches_path_prefixes() {
        let (shared, dir, _batch_rx, _exec_rx) = test_shared_with(|cfg| {
            cfg.exclude_paths = vec![PathBuf::from("/home/u/.cache")];
        });
        assert!(shared.should_skip_event_path(Path::new("/home/u/.cache/x.bin")));
        assert!(
            !shared.should_skip_event_path(Path::new("/home/u/proj/node_modules/x.js")),
            "名字规则不能在事件读取线程上判"
        );
        // 批量线程（`prepare`）仍然按名字排除，安全语义不变。
        assert!(shared.should_skip_path(Path::new("/home/u/proj/node_modules/x.js")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `INSTREAM` 记录：哈希与送给 clamd 的字节同源，所以内容级结论永远写入；
    /// 路径索引只在文件身份没变时才写（否则等于把旧内容的哈希挂到新文件上）。
    #[test]
    fn record_scanned_keeps_content_verdict_even_if_identity_changed() {
        let (shared, dir) = test_shared();
        let cache_path = dir.join("rtcache.tsv");
        *shared.cache.lock().unwrap() = Some(ScanCache::open_for_files(&cache_path, &[]));

        let path = dir.join("payload.bin");
        std::fs::write(&path, b"hello").unwrap();
        let stamp = cache::stamp_of(&std::fs::metadata(&path).unwrap());

        shared.record_scanned(&path, stamp, "hash-a", false, "clean");

        let mut guard = shared.cache.lock().unwrap();
        let cache = guard.as_mut().unwrap();
        assert_eq!(cache.lookup("hash-a").as_deref(), Some("clean"));
        assert!(
            cache.quick_hash(&path.to_string_lossy(), &stamp).is_none(),
            "身份变了就不能写路径索引"
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 最小 INSTREAM 服务端：读完客户端推流后回一个以 NUL 结尾的应答。
    fn fake_instream_server(socket: &Path, reply: &'static str) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // 读到 `zINSTREAM\0` 的结束标记（4 个零字节）为止。测试载荷里没有
            // 连续零字节，这个近似足够。
            let mut tail: Vec<u8> = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                tail.push(byte[0]);
                if tail.len() >= 4 && tail[tail.len() - 4..] == [0, 0, 0, 0] {
                    break;
                }
            }
            stream.write_all(reply.as_bytes()).unwrap();
            stream.write_all(&[0]).unwrap();
        })
    }

    /// 批量扫描走 INSTREAM：一次读取同时产出「clamd 结论」和「内容哈希」，
    /// 落缓存后同一路径再 `prepare` 直接命中、不再扫描（双读修复的核心保证）。
    #[test]
    fn flush_instream_records_hash_and_path_index_in_one_read() {
        let (shared, dir) = test_shared();
        let cache_path = dir.join("rtcache.tsv");
        *shared.cache.lock().unwrap() = Some(ScanCache::open_for_files(&cache_path, &[]));

        let socket = dir.join("clamd.sock");
        let server = fake_instream_server(&socket, "stream: OK");

        let path = dir.join("payload.bin");
        std::fs::write(&path, b"hello").unwrap();
        let stamp = cache::stamp_of(&std::fs::metadata(&path).unwrap());
        let mut retry = Vec::new();
        flush_instream(
            &shared,
            &socket,
            &[PendingFile {
                path: path.clone(),
                stamp,
                hash: None,
                risky: false,
            }],
            &mut retry,
        );
        server.join().unwrap();

        assert!(retry.is_empty(), "成功扫描不该进重试队列");
        let hash = cache::file_hash(&path).expect("hash");
        {
            let mut guard = shared.cache.lock().unwrap();
            let cache = guard.as_mut().unwrap();
            assert_eq!(cache.lookup(&hash).as_deref(), Some("clean"));
            assert_eq!(
                cache.quick_hash(&path.to_string_lossy(), &stamp).as_deref(),
                Some(hash.as_str()),
                "身份没变就必须写路径索引，否则下次还要重算哈希"
            );
        }
        // 缓存命中后 `prepare` 不再产出待扫文件：内容没有被读第二遍。
        assert!(prepare(&shared, &path, true).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `flush` 的后端选择：socket 可达时必须走 INSTREAM（否则会退回
    /// `clamdscan` 的"先哈希再读"双读路径）。
    #[test]
    fn flush_uses_instream_when_socket_is_reachable() {
        let dir = std::env::temp_dir().join(format!(
            "clv3000-rtwatch-flush-{}-{}",
            std::process::id(),
            now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("clamd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        // 1 次可达性探测 + 2 次 INSTREAM。探测连接不发命令就关闭，写应答会
        // 得到 EPIPE——忽略即可。
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut tail: Vec<u8> = Vec::new();
                loop {
                    let mut byte = [0u8; 1];
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    tail.push(byte[0]);
                    if tail.len() >= 4 && tail[tail.len() - 4..] == [0, 0, 0, 0] {
                        break;
                    }
                }
                let _ = stream.write_all(b"stream: OK\0");
            }
        });

        let (shared, dir, _batch_rx, _exec_rx) = {
            let socket = socket.clone();
            test_shared_with(move |cfg| cfg.clamd_socket = Some(socket))
        };
        let cache_path = dir.join("rtcache.tsv");
        *shared.cache.lock().unwrap() = Some(ScanCache::open_for_files(&cache_path, &[]));

        let mut paths = Vec::new();
        for (name, body) in [("one.bin", &b"one"[..]), ("two.bin", &b"two"[..])] {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            paths.push(path);
        }
        let mut pending = paths.clone();
        let mut queued: HashSet<PathBuf> = paths.iter().cloned().collect();
        let mut retry = Vec::new();
        flush(&shared, &mut pending, &mut queued, &mut retry);
        server.join().unwrap();

        assert!(pending.is_empty());
        assert!(retry.is_empty(), "INSTREAM 成功不该进重试队列");
        let mut guard = shared.cache.lock().unwrap();
        let cache = guard.as_mut().unwrap();
        for path in &paths {
            let hash = cache::file_hash(path).expect("hash");
            assert_eq!(
                cache.lookup(&hash).as_deref(),
                Some("clean"),
                "{}",
                path.display()
            );
        }
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_detection_and_ok_lines() {
        assert_eq!(
            parse_clamdscan_line("/home/u/a.zip: Eicar-Test-Signature FOUND"),
            Some((
                PathBuf::from("/home/u/a.zip"),
                ScanResult::Infected("Eicar-Test-Signature".to_string())
            ))
        );
        assert_eq!(
            parse_clamdscan_line("/home/u/a b.txt: OK"),
            Some((PathBuf::from("/home/u/a b.txt"), ScanResult::Clean))
        );
        // 路径里本身带 ": " 时按最后一个分隔符切。
        assert_eq!(
            parse_clamdscan_line("/home/u/weird: name.txt: OK"),
            Some((PathBuf::from("/home/u/weird: name.txt"), ScanResult::Clean))
        );
        assert_eq!(
            parse_clamdscan_line("----------- SCAN SUMMARY -----------"),
            None
        );
        assert_eq!(parse_clamdscan_line("/x: Access denied. ERROR"), None);
    }

    /// 排队后被删除/隔离的文件在 clamdscan 的 stdout 里留下 `ERROR: Can't
    /// access file <path>`，stderr 为空且退出码 2。这些路径必须能被识别为
    /// "该文件的失败"，否则一个消失的文件会让整批进入重试队列。
    #[test]
    fn scan_error_lines_map_back_to_batch_files() {
        let files = vec![
            PendingFile {
                path: PathBuf::from("/home/u/a.txt"),
                stamp: test_stamp(),
                hash: None,
                risky: false,
            },
            PendingFile {
                path: PathBuf::from("/home/u/b dir/b.bin"),
                stamp: test_stamp(),
                hash: None,
                risky: true,
            },
        ];
        let (failed, other) = scan_error_paths(
            "/home/u/a.txt: OK\n\
             ERROR: Can't access file /home/u/b dir/b.bin\n\
             ERROR: Can't connect to clamd\n",
            &files,
        );
        assert_eq!(
            failed,
            HashSet::from([PathBuf::from("/home/u/b dir/b.bin")])
        );
        assert_eq!(other, vec!["ERROR: Can't connect to clamd".to_string()]);
    }

    #[test]
    fn config_roundtrips() {
        let cfg = WatchConfig {
            watch: vec![PathBuf::from("/home/u/Downloads")],
            exclude_names: config::default_realtime_exclude_names(),
            ..WatchConfig::default()
        };
        let text = config_text(&cfg).expect("config must serialize");
        let parsed = parse_config(&text).expect("config must roundtrip");
        assert_eq!(parsed.watch, cfg.watch);
        assert_eq!(parsed.exclude_names, cfg.exclude_names);
    }

    #[test]
    fn exclusion_matcher_understands_paths_and_names() {
        let cfg = WatchConfig {
            watch: vec![PathBuf::from("/home/u/Downloads")],
            exclude_paths: vec![PathBuf::from("/home/u/.cache")],
            exclude_names: vec!["node_modules".to_string(), "target".to_string()],
            ..WatchConfig::default()
        };
        let matcher = Matcher::new(&cfg);
        assert!(matcher.is_excluded(Path::new("/home/u/.cache/x")));
        assert!(matcher.is_excluded(Path::new("/home/u/proj/node_modules/x.js")));
        assert!(matcher.is_excluded(Path::new("/home/u/proj/target/debug/app")));
        assert!(!matcher.is_excluded(Path::new("/home/u/Downloads/invoice.pdf")));
        // 文件名恰好叫 target / node_modules 的普通文件不能被当成构建目录。
        assert!(!matcher.is_excluded(Path::new("/home/u/Downloads/target")));
        assert!(matcher.is_excluded_dir(Path::new("/home/u/proj/target")));
    }

    #[test]
    fn identity_cache_rejects_changed_identity() {
        let mut cache = IdentityCache::default();
        let base = cache::FileStamp {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_ns: 4,
            ctime_ns: 5,
        };
        assert!(cache.get(&base).is_none(), "没记录过必须 miss");
        cache.put(base, Trust::Clean, "deadbeef");
        assert_eq!(cache.get(&base).map(|(trust, _)| trust), Some(Trust::Clean));
        assert_eq!(cache.len(), 1);

        // 内容被改写：size/mtime 可以保留，但 ctime 一定变化 → 不能复用结论。
        let mut rewritten = base;
        rewritten.ctime_ns = 6;
        assert!(
            cache.get(&rewritten).is_none(),
            "ctime 变化必须让身份缓存失效"
        );

        // 病毒库更新会整体清空。
        cache.clear();
        assert_eq!(cache.len(), 0);
        assert!(cache.get(&base).is_none());
    }

    /// leader 路径：真正扫描一次，完成后必须清掉占位，后续执行可以重新判定。
    #[test]
    fn exec_dedupe_leader_scans_once_and_clears_entry() {
        let (shared, dir) = test_shared();
        let stamp = cache::FileStamp {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_ns: 4,
            ctime_ns: 5,
        };
        let scans = std::sync::atomic::AtomicUsize::new(0);
        let allow = exec_with_dedupe(&shared, stamp, Path::new("/fake/bin"), || {
            scans.fetch_add(1, Ordering::SeqCst);
            true
        });
        assert!(allow);
        assert_eq!(scans.load(Ordering::SeqCst), 1);
        assert!(
            shared
                .inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&stamp)
                .is_none(),
            "leader 完成后必须清理占位"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 等待者路径：同一身份已经在扫时，后来者直接复用结论，绝不能再扫一遍
    /// （否则一个启动风暴会对同一个二进制发起 N 次 clamd 请求）。
    #[test]
    fn exec_dedupe_waiter_reuses_leader_verdict() {
        let (shared, dir) = test_shared();
        let stamp = cache::FileStamp {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_ns: 4,
            ctime_ns: 5,
        };
        shared.inflight.lock().unwrap().insert(
            stamp,
            Arc::new(Inflight {
                done: Mutex::new(Some(false)),
                cv: std::sync::Condvar::new(),
            }),
        );
        let scanned = std::sync::atomic::AtomicBool::new(false);
        let allow = exec_with_dedupe(&shared, stamp, Path::new("/fake/bin"), || {
            scanned.store(true, Ordering::SeqCst);
            true
        });
        assert!(!allow, "必须复用 leader 的检出结论");
        assert!(!scanned.load(Ordering::SeqCst), "等待者不得重复扫描");
        assert_eq!(
            shared
                .inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            1,
            "等待者不负责移除别人的占位"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fd_stamp_accepts_regular_files_only() {
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!(
            "clv3000-fdstat-{}-{}.bin",
            std::process::id(),
            now_secs()
        ));
        std::fs::write(&path, b"hello").unwrap();
        let file = File::open(&path).unwrap();
        let stamp = fd_stamp(file.as_raw_fd()).expect("regular file has a stamp");
        assert_eq!(stamp.size, 5);
        assert!(stamp.ino != 0, "身份必须带上 inode");
        assert!(stamp.ctime_ns != 0, "身份必须带上 ctime");
        drop(file);
        let _ = std::fs::remove_file(&path);

        // 管道不是普通文件：执行拦截不应把它当成可扫描对象。
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        assert!(fd_stamp(fds[0]).is_none());
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    /// 执行队列满：必须立刻放行、留痕，并把路径交给异步批量扫描。既不能让
    /// 用户进程等着，也不能把"没扫"当成"干净"。
    #[test]
    fn dispatch_exec_full_queue_allows_and_enqueues_for_batch_scan() {
        use std::os::fd::AsRawFd;
        let (shared, dir, batch_rx, _exec_rx) = test_shared_with(|_| {});
        let path = dir.join("burst.sh");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();

        // 容量为 1 且没有 worker 消费：占掉队头，下一次 dispatch 必然 Full。
        let first = File::open(&path).unwrap();
        shared
            .exec_tx
            .try_send(ExecJob {
                fd: first.as_raw_fd(),
                path: path.clone(),
            })
            .unwrap();
        std::mem::forget(first); // fd 的生命周期已交给队列

        let second = File::open(&path).unwrap();
        shared.dispatch_exec(second.as_raw_fd(), path.clone());
        std::mem::forget(second); // dispatch 内部已 close

        let log = std::fs::read_to_string(&shared.cfg.log).unwrap();
        assert!(log.contains("exec scan queue full"), "必须留痕: {log}");
        assert!(
            log.contains(&*path.to_string_lossy()),
            "错误要带路径: {log}"
        );
        assert_eq!(
            batch_rx.try_recv().ok(),
            Some(path),
            "fail-open 的文件必须排进异步扫描"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 执行队列断开（worker 线程已退出）：与队列满同样必须 fail-open + 补扫。
    #[test]
    fn dispatch_exec_disconnected_worker_allows_and_enqueues() {
        use std::os::fd::AsRawFd;
        let (shared, dir, batch_rx, exec_rx) = test_shared_with(|_| {});
        drop(exec_rx);
        let path = dir.join("orphan.sh");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();

        let file = File::open(&path).unwrap();
        shared.dispatch_exec(file.as_raw_fd(), path.clone());
        std::mem::forget(file); // dispatch 内部已 close

        let log = std::fs::read_to_string(&shared.cfg.log).unwrap();
        assert!(log.contains("exec scan worker stopped"), "必须留痕: {log}");
        assert_eq!(
            batch_rx.try_recv().ok(),
            Some(path),
            "worker 不在时也必须排进异步扫描"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 身份快路径：同一文件（含 ctime）已有结论时，不连 clamd 也能判定——
    /// 这是重复执行同一个程序不再被同步拦一次的关键优化。
    #[test]
    fn scan_for_exec_uses_identity_cache_without_clamd() {
        use std::os::fd::AsRawFd;
        let (shared, dir, _batch_rx, _exec_rx) = test_shared_with(|cfg| cfg.clamd_socket = None);
        let path = dir.join("repeat.bin");
        std::fs::write(&path, b"payload").unwrap();
        let file = File::open(&path).unwrap();
        let fd = file.as_raw_fd();
        let stamp = fd_stamp(fd).unwrap();

        shared.identity_put(
            stamp,
            Trust::Infected("Eicar-Test-Signature".to_string()),
            "h",
        );
        assert!(!scan_for_exec(&shared, fd, &path), "已判定恶意必须拦截");
        let log = std::fs::read_to_string(&shared.cfg.log).unwrap();
        assert!(
            log.contains("Eicar-Test-Signature FOUND"),
            "身份命中也要记录检出: {log}"
        );
        assert!(
            !log.contains("no clamd socket"),
            "身份命中不得再连 clamd: {log}"
        );

        // Clean 结论同理：命中直接放行，同样不能去连 clamd。
        shared.identity_put(stamp, Trust::Clean, "h");
        assert!(scan_for_exec(&shared, fd, &path));
        let log = std::fs::read_to_string(&shared.cfg.log).unwrap();
        assert!(
            !log.contains("no clamd socket"),
            "clean 命中不得再连 clamd: {log}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 落盘失败必须重新置脏并留痕：否则这批结论会随进程退出永久丢失，
    /// 而内存里却显示"已保存"（旧实现就是这样静默丢缓存）。
    #[test]
    fn save_cache_write_failure_keeps_cache_dirty() {
        let (shared, dir, _batch_rx, _exec_rx) = test_shared_with(|_| {});
        // 父目录不存在 → tmp 文件创建失败 → `CachePersist::write` 返回 false。
        let cache_path = dir.join("missing").join("rtcache.tsv");
        let mut cache = ScanCache::open_for_files(&cache_path, &[]);
        cache.insert("deadbeef", "clean");
        assert!(cache.is_dirty());
        *shared.cache.lock().unwrap() = Some(cache);

        shared.save_cache();

        assert!(
            shared.cache.lock().unwrap().as_ref().unwrap().is_dirty(),
            "写盘失败后必须重新置脏，等下一轮重试"
        );
        let log = std::fs::read_to_string(&shared.cfg.log).unwrap();
        assert!(log.contains("could not persist"), "写盘失败必须留痕: {log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_uid_reads_the_real_uid() {
        // 自己的真实 UID 一定能读到；不存在的 PID 必须返回 None（进程已退出
        // 的事件本来就不该扫描，也不能把 uid 误判成 0）。
        assert_eq!(
            process_uid(std::process::id()),
            Some(unsafe { libc::getuid() })
        );
        assert_eq!(process_uid(4_000_000_000), None);
    }

    /// 补偿扫描的冷却期：第一次溢出立刻补偿，冷却期内的后续溢出只累计、
    /// 不触发新的全量遍历；冷却期一过再来一次。
    #[test]
    fn compensation_is_throttled_to_one_scan_per_interval() {
        let interval = Duration::from_secs(60);
        let start = Instant::now();
        assert!(
            compensation_due(None, start, interval),
            "第一次溢出必须立即补偿"
        );
        assert!(
            !compensation_due(Some(start), start + Duration::from_secs(1), interval),
            "冷却期内不能反复全量重扫"
        );
        assert!(
            !compensation_due(Some(start), start + Duration::from_secs(59), interval),
            "冷却期未满"
        );
        assert!(
            compensation_due(Some(start), start + interval, interval),
            "冷却期结束后必须再补一次"
        );
    }

    #[test]
    fn schedule_retry_keeps_one_entry_per_path() {
        let mut retry = Vec::new();
        schedule_retry(&mut retry, Path::new("/home/u/a.bin"));
        schedule_retry(&mut retry, Path::new("/home/u/a.bin"));
        schedule_retry(&mut retry, Path::new("/home/u/b.bin"));
        assert_eq!(retry.len(), 2);
        assert!(retry.iter().all(|r| r.attempts == 0));
    }

    #[test]
    fn watch_mask_blocks_exec_but_not_plain_opens() {
        let mask = watch_mask();
        assert_ne!(mask & libc::FAN_OPEN_EXEC_PERM, 0);
        assert_ne!(mask & libc::FAN_OPEN, 0);
        assert_ne!(mask & libc::FAN_CLOSE_WRITE, 0);
        assert_ne!(mask & libc::FAN_ONDIR, 0, "目录事件必须上报");
        assert_eq!(mask & libc::FAN_ACCESS, 0);
        assert_eq!(mask & libc::FAN_OPEN_PERM, 0);
        // 非 FID 组（FAN_OPEN_EXEC_PERM 需要普通事件拿 fd）不能带目录项事件，
        // 否则 fanotify_mark 直接 EINVAL，整棵目录一个标记都挂不上。
        for fid_only in [
            libc::FAN_CREATE,
            libc::FAN_MOVED_FROM,
            libc::FAN_MOVED_TO,
            libc::FAN_DELETE,
            libc::FAN_DELETE_SELF,
            libc::FAN_MOVE_SELF,
        ] {
            assert_eq!(
                mask & fid_only,
                0,
                "FAN_REPORT_FID-only flag leaked into a non-FID mask"
            );
        }
    }
}
