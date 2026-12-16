//! `clv3000-agent`：headless 常驻进程，拥有全部 ClamAV 操作与自动调度。
//!
//! 进程模型：
//! - GUI（`clv3000`）不再直接 spawn `clamscan` / `freshclam` / `clamonacc`；
//!   它通过 [`Request`] 请求代理执行，并通过 `Subscribe` 接收 [`AgentEvent`]。
//! - 代理由 XDG autostart 在登录时拉起（见 `autostart.rs`），GUI 关闭后继续
//!   执行定时扫描、自动更新、实时检出隔离与通知。
//! - 单实例通过绑定 `agent.sock` 实现：绑定成功即拥有代理；已有实例在跑时
//!   [`run`] 直接返回，不会出现第二份扫描/实时监控。
//!
//! 协议：Unix socket 上的逐行 JSON。每条普通连接发一个 [`Request`]、读一个
//! [`Response`] 后关闭；订阅连接在发送 `Subscribe` 后保持打开，代理持续写入
//! [`AgentEvent`] 行。

use crate::auto_scan::{AutoScanKind, AutoScanState};
use crate::clamav_info::ClamAvInfo;
use crate::config::{AppConfig, RealtimeOptions, ScanAction, ScanRecord, ThreatSnapshot};
use crate::freshclam::{self, UpdateOutcome};
use crate::localtime::Timestamp;
use crate::paths;
use crate::realtime::{self, Detection, RealtimeManager, SkipRecord, Status};
use crate::scan::{self, IncompleteReason, ScanEvent, ScanKind, ScanTrigger, Threat};
use crate::selfprotect::{RequestClass, TamperInfo};
use clv3000_security_use::{
    AiEngineConfig, AuditEnvironment, AuditOptions, AuditProgress, AuditReport, ProgressFn, ScanFn,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// 代理日志超过这个大小就在下次启动时清空。
const MAX_AGENT_LOG: u64 = 512 * 1024;
/// 主循环空转间隔；扫描进行中缩短，让进度事件尽快送到 GUI。
const IDLE_TICK: Duration = Duration::from_millis(200);
const SCAN_TICK: Duration = Duration::from_millis(60);
/// 自动更新检查周期（代理常驻，不能像 GUI 那样"每次运行只查一次"）。
const AUTO_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// 代理启动后延迟多久做第一次自动更新检查，避免和开机扫描/登录风暴撞车。
const AUTO_UPDATE_START_DELAY: Duration = Duration::from_secs(30);
/// 自动更新**启动失败**（还没装 freshclam、引擎忙等可恢复问题）后的重试间隔。
/// 不能沿用 24h 周期：用户装好 freshclam 后不该再白等一天。
const AUTO_UPDATE_RETRY: Duration = Duration::from_secs(3600);
/// 实时监控挂载表刷新周期（发现新插入的 U 盘）。
const MOUNT_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// 关键文件完整性校验周期。只读几个小文件 + 两个二进制，60s 足够便宜。
const INTEGRITY_INTERVAL: Duration = Duration::from_secs(60);

// ───────────────────────────── IPC 协议 ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RealtimeAction {
    /// 按当前配置同步（配置变化后调用）。
    Sync,
    /// 用户显式启用/授权后启动。
    Start,
    Stop,
    Restart,
    /// 环境变化（例如刚装完 clamav-daemon）后重新预检。
    Recheck,
    RefreshMounts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Ping,
    Status,
    /// 订阅事件流：连接在发送后保持打开。
    Subscribe,
    StartScan {
        kind: ScanKind,
        trigger: ScanTrigger,
        /// 用户显式点名的目标（自定义扫描 / 文件管理器「打开方式」）。
        target: Option<PathBuf>,
        /// 一批已知路径的复验（威胁复扫 / Retry unscannable）。
        paths: Vec<PathBuf>,
    },
    CancelScan,
    /// 暂停/恢复当前扫描（暂停会把引擎子进程 SIGSTOP，恢复时 SIGCONT）。
    PauseScan {
        paused: bool,
    },
    UpdateDatabase,
    RefreshDatabaseVersion,
    Realtime {
        action: RealtimeAction,
        options: RealtimeOptions,
    },
    /// 手动触发一次 AI 安全审计（配置从代理侧 config.toml/env 解析）。
    StartAiAudit,
    /// 取消正在运行的 AI 审计（工具预算与事件流两处检查）。
    CancelAiAudit,
    /// 设置页「Test connection」：用给定配置探测推理点是否可达。
    ProbeAi {
        config: AiEngineConfig,
    },
    Shutdown,
}

impl Request {
    /// 请求的危险等级，供 IPC 对端鉴权使用（见 `selfprotect::policy`）。
    ///
    /// - 查询/订阅/扫描/更新：同用户即可；
    /// - **停止实时防护 / 关停代理**：要求对端可执行文件受信，避免同用户下
    ///   任意脚本把防护关掉。
    fn class(&self) -> RequestClass {
        match self {
            Request::Ping | Request::Status | Request::Subscribe => RequestClass::ReadOnly,
            Request::Shutdown => RequestClass::Destructive,
            Request::Realtime {
                action: RealtimeAction::Stop,
                ..
            } => RequestClass::Destructive,
            _ => RequestClass::Control,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Ok,
    Busy(String),
    Error(String),
    Status(AgentStatus),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRunning {
    pub kind: ScanKind,
    pub trigger: ScanTrigger,
    /// 用户是否暂停了扫描（仅界面展示；实际暂停由代理对引擎子进程发信号）。
    #[serde(default)]
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    pub scanning: Option<ScanRunning>,
    pub update_running: bool,
    pub db_version: Option<String>,
    /// ClamAV 引擎版本（例如 `1.4.4`）。老版本代理没有该字段，反序列化时保持
    /// `None`，GUI 会再发一次版本刷新请求。
    #[serde(default)]
    pub engine_version: Option<String>,
    /// 关键文件被外部改动的记录。GUI 连接时通过 `Hello` 拿到当前集合。
    #[serde(default)]
    pub tamper: Vec<TamperInfo>,
    /// 正在运行的 AI 审计进度；`None` 表示空闲。GUI 重连后靠它恢复"进行中"状态。
    #[serde(default)]
    pub ai_audit: Option<AuditProgress>,
    /// 代理侧是否解析出了可用的推理点配置。
    ///
    /// GUI 自己的进程环境不一定和代理相同（例如只在 shell 里 export 了
    /// CLV3000_AI_*）：用它判断"能不能跑 AI"，避免误显示未配置引导。
    #[serde(default)]
    pub ai_configured: bool,
}

/// 实时监控的只读快照：代理是唯一持有 `RealtimeManager` 的进程，GUI 通过它
/// 渲染状态条、最近检出与"需要重启"提示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeSnapshot {
    pub status: Status,
    pub recent: Vec<Detection>,
    /// 因超过单文件上限被跳过的文件（不是"干净"，UI 必须提示）。
    #[serde(default)]
    pub skips: Vec<SkipRecord>,
    /// 引擎报告的错误（可能意味着有文件未扫描就放行）。
    #[serde(default)]
    pub errors: Vec<crate::realtime::ErrorRecord>,
    /// 引擎日志路径（设置页「Show log」按钮用）。
    #[serde(default)]
    pub log_path: Option<String>,
    pub total: usize,
    pub needs_restart: bool,
    pub mounts_changed: bool,
}

impl Default for RealtimeSnapshot {
    fn default() -> Self {
        Self {
            status: Status::Off,
            recent: Vec::new(),
            skips: Vec::new(),
            errors: Vec::new(),
            log_path: None,
            total: 0,
            needs_restart: false,
            mounts_changed: false,
        }
    }
}

/// 一次扫描结束后的最终结果（含自动处置后的剩余威胁）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOutcome {
    pub scanned: usize,
    pub elapsed_secs: f64,
    pub cancelled: bool,
    /// 自动处置之后仍需要用户查看的威胁。
    pub threats: Vec<ThreatSnapshot>,
    /// 本次扫描发现（未被忽略）的威胁总数，自动处置前。
    pub found: usize,
    pub auto_handled: usize,
    pub auto_action: Option<ScanAction>,
    pub incomplete_count: usize,
    pub skipped_count: usize,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentEvent {
    /// 订阅建立后代理立即发送的初始快照。
    Hello {
        status: AgentStatus,
        realtime: RealtimeSnapshot,
    },
    Scan {
        kind: ScanKind,
        trigger: ScanTrigger,
        event: ScanEvent,
    },
    ScanFinished {
        kind: ScanKind,
        trigger: ScanTrigger,
        outcome: ScanOutcome,
    },
    UpdateStarted,
    UpdateFinished {
        result: Result<UpdateOutcome, String>,
    },
    DbVersion(String),
    /// ClamAV 引擎版本（设置页 About 展示）。
    EngineVersion(String),
    /// 扫描暂停状态变化（用户点 Pause/Resume）。
    ScanPaused {
        paused: bool,
    },
    Realtime(RealtimeSnapshot),
    /// 代理改写了 `config.toml`（扫描历史、隔离记录、更新时间、授权状态）。
    /// GUI 收到后重新加载，避免内存里的旧副本覆盖代理刚写入的内容。
    ConfigChanged,
    Toast(String),
    /// 代理不可达（GUI 订阅线程会每隔几秒重试）。
    Disconnected,
    /// 关键文件被外部改动（config / autostart / 二进制 / unit 等）。
    TamperDetected {
        items: Vec<TamperInfo>,
    },
    /// AI 审计进度（阶段/最近工具/已用工具次数）。
    AiAudit {
        progress: AuditProgress,
    },
    /// AI 审计完成（报告已写入 config.toml，GUI 随后会收到 ConfigChanged）。
    AiAuditFinished {
        report: AuditReport,
    },
    /// 设置页「Test connection」的结果。
    AiProbeResult {
        result: Result<String, String>,
    },
}

// ───────────────────────────── 进程入口 ─────────────────────────────

/// 代理二进制入口：绑定单实例 socket 并进入主循环。
pub fn run() {
    // 单元测试二进制的 `current_exe` 是测试 harness；不能真的绑定 socket/写 pid。
    if cfg!(test) {
        return;
    }
    set_process_name();
    // pid/log/配置都落在配置目录；先确保它存在，否则最早的启动日志会静默
    // 丢失（socket 在运行时目录，可能已存在，不代表配置目录也建好了）。
    paths::ensure_dir(&paths::app_data_dir());
    let Some(listener) = bind_singleton() else {
        log("another agent is already running; exiting");
        return;
    };
    truncate_log();
    write_pid();
    log(&format!("agent started (pid {})", std::process::id()));

    // 上一个会话可能被注销/崩溃直接杀掉（没走 IPC `Shutdown`），私有 clamd
    // 会留在后台并继续持有旧病毒库；系统 `clamav-freshclam.service` 可能在应用
    // 未运行时更新过库。新会话先收掉残留实例，第一次扫描才会重新加载磁盘上的
    // 最新签名。
    if crate::scan::clamd::stop_user_daemon() {
        log("stopped stale private clamd from a previous session");
    }

    let mut agent = Agent::new(listener);
    agent.run();
    log("agent exiting");
    // 私有 clamd 是代理拉起的，代理退出时要一起收掉：否则会留下一个无人管理
    // 的守护进程，下次启动还可能继续加载旧病毒库。
    if crate::scan::clamd::stop_user_daemon() {
        log("stopped private clamd on shutdown");
    }
    cleanup_state();
}

/// `--rtwatch` 入口：由 systemd 以 root 运行实时防护引擎（见 `src/rtwatch.rs`）。
///
/// 它与普通代理**互斥**：不绑定 `agent.sock`、不碰用户配置目录，只读
/// `/etc/clv3000/rtwatch.toml`。失败时直接以非零码退出，让 systemd 按
/// `Restart=on-failure` 重试，并把原因写进 systemd 日志。
pub fn run_rtwatch(args: &[String]) {
    if cfg!(test) {
        return;
    }
    set_process_name();
    let mut config: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--config=") {
            config = Some(PathBuf::from(value));
        } else if arg == "--config" {
            config = iter.next().map(PathBuf::from);
        }
    }
    let path = config.unwrap_or_else(crate::rtwatch::Paths::config);
    if let Err(err) = crate::rtwatch::run_file(&path) {
        eprintln!("clv3000-agent --rtwatch: {err}");
        std::process::exit(1);
    }
}

fn bind_singleton() -> Option<UnixListener> {
    let dir = paths::app_runtime_dir();
    paths::ensure_dir(&dir);
    let sock = paths::agent_socket();
    if let Ok(listener) = UnixListener::bind(&sock) {
        restrict_socket(&sock);
        let _ = listener.set_nonblocking(true);
        return Some(listener);
    }
    // socket 文件已存在：能连上说明另一个代理活着；连不上就是崩溃残留。
    if UnixStream::connect(&sock).is_ok() {
        return None;
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).ok()?;
    restrict_socket(&sock);
    let _ = listener.set_nonblocking(true);
    Some(listener)
}

/// 把 IPC socket 收紧到 0600：即使 `$XDG_RUNTIME_DIR` 权限异常，其他用户也
/// 连不上代理。只靠目录权限是不够的（见 `selfprotect` 的对端认证）。
fn restrict_socket(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

fn set_process_name() {
    const NAME: &std::ffi::CStr = c"clv3000-agent";
    // SAFETY: `prctl` 只读取该静态 C 字符串，不改进程内存布局。
    unsafe {
        libc::prctl(libc::PR_SET_NAME, NAME.as_ptr(), 0, 0, 0);
    }
}

fn write_pid() {
    let _ = std::fs::write(paths::agent_pid(), std::process::id().to_string());
}

fn cleanup_state() {
    let _ = std::fs::remove_file(paths::agent_pid());
    let _ = std::fs::remove_file(paths::agent_socket());
}

fn truncate_log() {
    if std::fs::metadata(paths::agent_log())
        .map(|meta| meta.len())
        .unwrap_or(0)
        > MAX_AGENT_LOG
    {
        let _ = std::fs::write(paths::agent_log(), b"");
    }
}

/// 代理诊断日志。写入失败一律忽略：日志不该影响保护主流程。
pub fn log(message: &str) {
    paths::ensure_dir(&paths::app_data_dir());
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths::agent_log())
    else {
        return;
    };
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = writeln!(file, "{secs} {message}");
}

/// 代理直接子进程（clamscan/clamdscan）的 PID 列表。用于暂停/恢复扫描：
/// 扫描线程本身不阻塞在计算里，真正耗时的是这些子进程，对它们发 SIGSTOP
/// 就能把整次扫描挂起而不丢进度。
/// 只对**扫描引擎**子进程发暂停/恢复信号。
///
/// 代理的直接子进程不止扫描：`freshclam`、`pkexec`、`systemctl`、`notify-send`
/// 都可能同时存在。过去按"所有直接子进程"发 SIGSTOP 会误伤病毒库更新和桌面
/// 通知（更新进程停在半途还可能损坏库）。按 `comm` 精确限定到引擎。
fn scan_child_pids() -> Vec<i32> {
    const ENGINE_COMMS: &[&str] = &["clamscan", "clamdscan", "clamav"];
    let me = std::process::id() as i32;
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // `pid (comm) state ppid ...`：comm 里可能有空格/括号，取最后一个 ')'
        // 之后的部分才安全。
        let Some(rest) = stat.rfind(')').map(|i| &stat[i + 1..]) else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let _state = fields.next();
        if fields.next().and_then(|s| s.parse::<i32>().ok()) != Some(me) {
            continue;
        }
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if ENGINE_COMMS.contains(&comm.trim()) {
            pids.push(pid);
        }
    }
    pids
}

fn signal_scan_children(signal: i32) {
    for pid in scan_child_pids() {
        // SAFETY: `kill` 只接收 PID/信号编号；PID 来自 /proc，进程可能刚好退出，
        // 那只会返回错误，不会造成内存不安全。
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

// ───────────────────────────── 代理状态机 ─────────────────────────────

/// 一次进行中的 AI 审计：引擎在独立线程里跑，主循环只收进度/最终报告。
struct ActiveAiAudit {
    progress_rx: Receiver<AuditProgress>,
    result_rx: Receiver<AuditReport>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// 最近一次进度（随 `Status`/`Hello` 发给刚连上的 GUI）。
    latest: AuditProgress,
}

struct ActiveScan {
    kind: ScanKind,
    trigger: ScanTrigger,
    target: Option<PathBuf>,
    /// 本次复验/定向扫描的路径批次（用于把已清除的路径移出未处理集合）。
    paths: Vec<PathBuf>,
    rx: Receiver<ScanEvent>,
    cancel: scan::CancelFlag,
    found: Vec<Threat>,
    incomplete_count: usize,
    skipped_count: usize,
    /// 引擎上报的失败（启动失败/非正常退出）。有值时这次扫描不能算"完成"：
    /// 不清除已知威胁、不更新"上次扫描成功"时间戳。
    engine_error: Option<String>,
    /// 扫描开始时配置里未处理威胁的路径集合。只在这个范围内记录"已确认干净"，
    /// 内存开销被待处理威胁数量而不是整盘文件数约束。
    tracked_unresolved: HashSet<String>,
    /// 本次扫描**真正扫过且判为干净**的、原未处理威胁路径。收尾时只按这些
    /// 具体路径清除，不再按目录前缀批量 `retain`（避免把没扫到的文件当干净）。
    clean_paths: HashSet<String>,
    started_at: Instant,
    current: ScanRunning,
    paused: bool,
}

struct Agent {
    listener: UnixListener,
    subscribers: Arc<Mutex<Vec<Sender<AgentEvent>>>>,
    config_cache: ConfigCache,
    scan: Option<ActiveScan>,
    update_rx: Option<Receiver<Result<UpdateOutcome, String>>>,
    /// 这次更新是否由自动调度发起（决定成功/失败是否发桌面通知）。
    update_auto: bool,
    version_rx: Option<Receiver<ClamAvInfo>>,
    db_version: Option<String>,
    engine_version: Option<String>,
    auto_scan: AutoScanState,
    last_auto_update: Option<Instant>,
    /// 自动更新启动失败后的下一次重试时刻；`None` 表示没有待重试。
    auto_update_retry_at: Option<Instant>,
    /// 病毒库更新成功后需要重启私有 clamd，但当时有扫描在跑，等它结束再停。
    clamd_stop_pending: bool,
    started_at: Instant,
    realtime: RealtimeManager,
    realtime_seen: HashMap<String, Instant>,
    last_snapshot: Option<RealtimeSnapshot>,
    last_mount_refresh: Option<Instant>,
    /// 关键文件完整性校验的上次执行时刻；`None` 表示还没有校验过。
    last_integrity_check: Option<Instant>,
    /// 当前确认的篡改记录（随 `Hello`/`Status` 推给 GUI）。
    tamper: Vec<TamperInfo>,
    /// 已经告警过的篡改项，避免每轮重复弹通知。
    tamper_seen: HashSet<String>,
    /// 进行中的 AI 审计。
    ai: Option<ActiveAiAudit>,
    /// 进行中的推理点连通性探测（设置页「Test connection」）。
    probe_rx: Option<Receiver<Result<String, String>>>,
    exit: bool,
}

impl Agent {
    fn new(listener: UnixListener) -> Self {
        // 启动时先核对关键文件是否被外部改过：manifest 缺失会在这里建立基线。
        // 结果随 `Hello` 一起给 GUI，避免用户错过启动阶段的告警。
        let tamper = crate::selfprotect::verify_all();
        if !tamper.is_empty() {
            for item in &tamper {
                log(&format!("integrity: {}", item.describe()));
            }
            crate::notify::send("CLV3000 integrity warning", &tamper[0].describe(), true);
        }
        let tamper_seen = tamper.iter().map(TamperInfo::key).collect();
        Self {
            listener,
            subscribers: Arc::new(Mutex::new(Vec::new())),
            config_cache: ConfigCache::default(),
            scan: None,
            update_rx: None,
            update_auto: false,
            version_rx: None,
            db_version: None,
            engine_version: None,
            auto_scan: AutoScanState::new(),
            last_auto_update: None,
            auto_update_retry_at: None,
            clamd_stop_pending: false,
            started_at: Instant::now(),
            realtime: RealtimeManager::new(),
            realtime_seen: HashMap::new(),
            last_snapshot: None,
            last_mount_refresh: None,
            last_integrity_check: None,
            tamper,
            tamper_seen,
            ai: None,
            probe_rx: None,
            exit: false,
        }
    }

    fn run(&mut self) {
        // 启动后立刻读一次版本，GUI 订阅时就能拿到（避免病毒库页显示空）。
        self.start_version_refresh();
        loop {
            self.accept_requests();
            self.poll_scan();
            self.poll_update();
            self.poll_version();
            self.poll_realtime();
            self.poll_integrity();
            self.poll_ai();
            self.schedule_auto_tasks();
            if self.exit {
                break;
            }
            std::thread::sleep(if self.scan.is_some() {
                SCAN_TICK
            } else {
                IDLE_TICK
            });
        }
        let _ = std::fs::remove_file(paths::agent_socket());
    }

    // ── IPC ──────────────────────────────────────────────────────────

    fn accept_requests(&mut self) {
        // 一次最多处理若干条，避免大量连接把事件轮询饿死。
        for _ in 0..32 {
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(err) => {
                    log(&format!("accept failed: {err}"));
                    return;
                }
            };
            self.handle_connection(stream);
        }
    }

    fn handle_connection(&mut self, stream: UnixStream) {
        // 先认人再读内容：读不到对端凭据的连接直接拒绝，不解析任何请求。
        let Some(peer) = crate::selfprotect::Peer::from_stream(&stream) else {
            log("rejected IPC connection: peer credentials unavailable");
            respond(
                &stream,
                &Response::Error("unauthorized: peer credentials unavailable".to_string()),
            );
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let reader_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        // 单条请求最多 64 KiB：`read_line` 没有上限，恶意的同用户进程可以发一条
        // 几个 GB 的"JSON"把代理内存吃光（IPC 是本地 socket，不受网络层限制）。
        const MAX_REQUEST_LINE: u64 = 64 * 1024;
        let mut reader = BufReader::new(reader_stream.take(MAX_REQUEST_LINE));
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        if line.len() as u64 >= MAX_REQUEST_LINE && !line.ends_with('\n') {
            respond(
                &stream,
                &Response::Error("bad request: line too long".to_string()),
            );
            return;
        }
        let request: Request = match serde_json::from_str(line.trim()) {
            Ok(req) => req,
            Err(err) => {
                respond(&stream, &Response::Error(format!("bad request: {err}")));
                return;
            }
        };
        // 请求分级鉴权：停止实时防护 / 关停代理要求对端可执行文件受信，
        // 挡住同用户下的临时脚本；其他请求只要求同用户。
        if let Err(err) = peer.authorize(request.class()) {
            log(&format!("rejected IPC request: {err}"));
            respond(&stream, &Response::Error(format!("unauthorized: {err}")));
            return;
        }
        if matches!(request, Request::Subscribe) {
            self.handle_subscribe(stream);
            return;
        }
        let response = self.handle_request(request);
        respond(&stream, &response);
    }

    fn handle_request(&mut self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Ok,
            Request::Subscribe => Response::Ok, // 已在 handle_connection 分流
            Request::Status => Response::Status(self.status()),
            Request::StartScan {
                kind,
                trigger,
                target,
                paths,
            } => match self.start_scan(kind, trigger, target, paths) {
                Ok(()) => Response::Ok,
                Err(err) => Response::Busy(err),
            },
            Request::CancelScan => {
                if let Some(scan) = &self.scan {
                    scan.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                // 暂停时引擎子进程处于 SIGSTOP，先恢复才能让取消标志被处理、
                // 进程正常退出。
                signal_scan_children(libc::SIGCONT);
                if let Some(scan) = &mut self.scan {
                    scan.paused = false;
                    scan.current.paused = false;
                }
                Response::Ok
            }
            Request::PauseScan { paused } => {
                let mut changed = false;
                if let Some(scan) = &mut self.scan
                    && scan.paused != paused
                {
                    scan.paused = paused;
                    scan.current.paused = paused;
                    // SIGSTOP/SIGCONT 直接作用于引擎子进程：Rust 扫描线程
                    // 只是读它们的输出，不需要单独暂停。走路（walk）阶段
                    // 没有子进程时，暂停只体现为界面状态。
                    signal_scan_children(if paused { libc::SIGSTOP } else { libc::SIGCONT });
                    changed = true;
                }
                if changed {
                    self.broadcast(AgentEvent::ScanPaused { paused });
                    log(&format!(
                        "scan {}",
                        if paused { "paused" } else { "resumed" }
                    ));
                }
                Response::Ok
            }
            Request::UpdateDatabase => match self.start_update(false) {
                Ok(()) => Response::Ok,
                Err(err) => Response::Error(err),
            },
            Request::RefreshDatabaseVersion => {
                self.start_version_refresh();
                Response::Ok
            }
            Request::Realtime { action, options } => {
                self.apply_realtime_action(action, &options);
                Response::Ok
            }
            Request::StartAiAudit => match self.start_ai_audit() {
                Ok(()) => Response::Ok,
                Err(err) => Response::Busy(err),
            },
            Request::CancelAiAudit => {
                if let Some(ai) = &self.ai {
                    ai.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                Response::Ok
            }
            Request::ProbeAi { config } => {
                self.probe_ai(config);
                Response::Ok
            }
            Request::Shutdown => {
                // 审计线程可能正在等推理端点；置位取消让它尽快退出。
                if let Some(ai) = &self.ai {
                    ai.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                self.exit = true;
                Response::Ok
            }
        }
    }

    fn handle_subscribe(&mut self, stream: UnixStream) {
        // 订阅连接不设上限时，同用户进程可以开成千上万个连接把代理内存/线程
        // 耗光。保留最近 16 个（GUI 正常只有 1 个），超出时丢掉最旧的。
        const MAX_SUBSCRIBERS: usize = 16;
        // 客户端停止读取时，写操作必须能超时退出，否则线程和未发送事件会
        // 无限堆积。
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let (tx, rx) = channel();
        {
            let mut subscribers = self.subscribers.lock().unwrap();
            if subscribers.len() >= MAX_SUBSCRIBERS {
                subscribers.remove(0);
            }
            subscribers.push(tx.clone());
        }
        let hello = AgentEvent::Hello {
            status: self.status(),
            realtime: self.realtime_snapshot(),
        };
        let _ = tx.send(hello);
        std::thread::Builder::new()
            .name("clv3000-agent-subscriber".to_string())
            .spawn(move || {
                let mut stream = stream;
                for event in rx {
                    let Ok(line) = serde_json::to_string(&event) else {
                        continue;
                    };
                    if writeln!(stream, "{line}").is_err() || stream.flush().is_err() {
                        break;
                    }
                }
            })
            .ok();
    }

    fn broadcast(&self, event: AgentEvent) {
        let mut subscribers = self.subscribers.lock().unwrap();
        subscribers.retain(|tx| tx.send(event.clone()).is_ok());
    }

    fn status(&mut self) -> AgentStatus {
        // 先解析配置（会按需重读 config.toml），再构造快照，避免在结构体
        // 字面量里同时持有 `config_cache` 的独占借用。
        let ai_configured = self.config_cache.get().ai.resolved().is_some();
        AgentStatus {
            scanning: self.scan.as_ref().map(|scan| scan.current.clone()),
            update_running: self.update_rx.is_some(),
            db_version: self.db_version.clone(),
            engine_version: self.engine_version.clone(),
            tamper: self.tamper.clone(),
            ai_audit: self.ai.as_ref().map(|ai| ai.latest.clone()),
            ai_configured,
        }
    }

    /// 启动一次 AI 审计。配置与上下文都在代理侧解析/采集，GUI 只发一条请求。
    fn start_ai_audit(&mut self) -> Result<(), String> {
        if self.ai.is_some() {
            return Err("An AI audit is already running".to_string());
        }
        if self.scan.is_some() {
            return Err(
                "Wait for the current ClamAV scan to finish before running an AI audit".to_string(),
            );
        }
        let config = self.config_cache.get().clone();
        let Some(engine) = config.ai.resolved() else {
            return Err(
                "AI analysis is not configured yet. Open Settings → AI and fill in the \
                        endpoint, API key and model."
                    .to_string(),
            );
        };
        let environment = self.ai_environment(&config);
        let options = AuditOptions {
            // 模型可能并行调用多个工具，预算是"软上限"：超出的调用会收到错误并
            // 被要求立即 report_findings，不会无限消耗端点。主流模型上下文在
            // 300K 以上，30 次调用足以覆盖全部攻击面。
            max_tool_calls: 50,
            timeout_secs: config.ai.timeout_secs(),
            max_findings: 40,
            scan_file: Some(clamav_scan_callback(
                config.scan_options.database_profile,
            )),
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let cancel = options.cancelled.clone();
        let (progress_tx, progress_rx) = channel();
        let (result_tx, result_rx) = channel();
        let progress: ProgressFn = std::sync::Arc::new(move |event| {
            let _ = progress_tx.send(event);
        });
        std::thread::Builder::new()
            .name("clv3000-ai-audit".to_string())
            .spawn(move || {
                let report =
                    clv3000_security_use::run_blocking(engine, environment, options, progress);
                let _ = result_tx.send(report);
            })
            .map_err(|e| format!("cannot start the AI audit thread: {e}"))?;
        self.ai = Some(ActiveAiAudit {
            progress_rx,
            result_rx,
            cancel,
            latest: AuditProgress {
                phase: "preparing".to_string(),
                message: "Starting the audit…".to_string(),
                tool_calls: 0,
                steps: Vec::new(),
            },
        });
        log("AI audit started");
        Ok(())
    }

    /// 设置页「Test connection」：探测线程的返回值下一轮轮询时广播给 GUI。
    fn probe_ai(&mut self, config: AiEngineConfig) {
        if self.probe_rx.is_some() {
            return;
        }
        let (tx, rx) = channel();
        std::thread::Builder::new()
            .name("clv3000-ai-probe".to_string())
            .spawn(move || {
                let _ = tx.send(clv3000_security_use::probe_blocking(config, 45));
            })
            .ok();
        self.probe_rx = Some(rx);
    }

    /// 排空 AI 审计/探测的完成结果并广播。报告落盘由代理负责（GUI 只读）。
    fn poll_ai(&mut self) {
        let mut events = Vec::new();
        let mut finished = None;
        if let Some(ai) = &mut self.ai {
            while let Ok(progress) = ai.progress_rx.try_recv() {
                ai.latest = progress.clone();
                events.push(AgentEvent::AiAudit { progress });
            }
            if let Ok(report) = ai.result_rx.try_recv() {
                finished = Some(report);
            }
        }
        for event in events {
            self.broadcast(event);
        }
        if let Some(report) = finished {
            self.ai = None;
            let stored = report.clone();
            AppConfig::update(|config| {
                config.last_ai_audit = Some(stored);
            });
            log(&format!(
                "AI audit finished: status={:?}, findings={}, tool_calls={}",
                report.status,
                report.findings.len(),
                report.tool_calls
            ));
            self.broadcast(AgentEvent::AiAuditFinished { report });
            self.broadcast(AgentEvent::ConfigChanged);
        }

        if let Some(rx) = self.probe_rx.take() {
            match rx.try_recv() {
                Ok(result) => self.broadcast(AgentEvent::AiProbeResult { result }),
                Err(TryRecvError::Empty) => self.probe_rx = Some(rx),
                Err(TryRecvError::Disconnected) => self.broadcast(AgentEvent::AiProbeResult {
                    result: Err("the probe thread stopped unexpectedly".to_string()),
                }),
            }
        }
    }

    /// 采集注入给模型的机器上下文（ClamAV 状态、历史扫描、忽略/隔离路径）。
    fn ai_environment(&self, config: &AppConfig) -> AuditEnvironment {
        let os = std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find(|line| line.starts_with("PRETTY_NAME="))
                    .map(|line| {
                        line.trim_start_matches("PRETTY_NAME=")
                            .trim_matches('"')
                            .to_string()
                    })
            })
            .unwrap_or_else(|| "unknown Linux".to_string());
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let mut ignored_paths: Vec<String> = config
            .ignored
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        ignored_paths.sort();
        ignored_paths.dedup();
        let mut quarantined_paths: Vec<String> = config
            .quarantined
            .iter()
            .map(|entry| entry.original_path.clone())
            .collect();
        quarantined_paths.sort();
        quarantined_paths.dedup();
        let recent_realtime = config
            .realtime_history
            .iter()
            .take(20)
            .map(|item| format!("{} — {}", item.path, item.virus_name))
            .collect();
        let integrity_alerts = crate::selfprotect::verify_all()
            .into_iter()
            .map(|item| item.describe())
            .collect();
        let last_scan = config.scan_history.first().map(|record| {
            format!(
                "{:?} scan at {:02}/{:02} {:02}:{:02}, {} files, {} threats",
                record.kind,
                record.time.month,
                record.time.day,
                record.time.hour,
                record.time.minute,
                record.scanned_count,
                record.threats_found
            )
        });
        AuditEnvironment {
            os,
            kernel,
            hostname,
            current_user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
            clamav_engine: self.engine_version.clone(),
            clamav_db: self.db_version.clone(),
            clamav_db_age: config
                .last_update_check
                .map(|time| time.display_relative_to(&Timestamp::now())),
            last_scan,
            ignored_paths,
            quarantined_paths,
            recent_realtime,
            integrity_alerts,
        }
    }

    /// 周期性核对关键文件。只有「新出现/新变化」的篡改项才告警，避免每轮
    /// 重复弹通知；已修复的项会从去重集合里移除，将来再次被改还能再报。
    fn poll_integrity(&mut self) {
        if self
            .last_integrity_check
            .is_some_and(|at| at.elapsed() < INTEGRITY_INTERVAL)
        {
            return;
        }
        self.last_integrity_check = Some(Instant::now());

        let items = crate::selfprotect::verify_all();
        let current: HashSet<String> = items.iter().map(TamperInfo::key).collect();
        self.tamper_seen.retain(|key| current.contains(key));

        let fresh: Vec<TamperInfo> = items
            .iter()
            .filter(|item| self.tamper_seen.insert(item.key()))
            .cloned()
            .collect();
        self.tamper = items;

        if fresh.is_empty() {
            return;
        }
        for item in &fresh {
            log(&format!("integrity: {}", item.describe()));
        }
        crate::notify::send("CLV3000 integrity warning", &fresh[0].describe(), true);
        self.broadcast(AgentEvent::TamperDetected { items: fresh });
    }

    // ── 配置 ─────────────────────────────────────────────────────────

    fn config(&mut self) -> AppConfig {
        self.config_cache.get().clone()
    }

    // ── 扫描 ─────────────────────────────────────────────────────────

    fn start_scan(
        &mut self,
        kind: ScanKind,
        trigger: ScanTrigger,
        target: Option<PathBuf>,
        paths: Vec<PathBuf>,
    ) -> Result<(), String> {
        if self.scan.is_some() {
            return Err("another scan is already running".to_string());
        }
        let config = self.config();
        let tracked_unresolved: HashSet<String> = config
            .unresolved_threats
            .iter()
            .map(|t| t.path.clone())
            .collect();
        let (tx, rx) = channel();
        let cancel = scan::new_cancel_flag();
        let thread_cancel = cancel.clone();
        let target_for_run = target.clone();
        let paths_for_run = paths.clone();
        let thread = std::thread::Builder::new()
            .name("clv3000-agent-scan".to_string())
            .spawn(move || {
                if !paths_for_run.is_empty() {
                    scan::full_scan::run_paths(
                        tx,
                        thread_cancel,
                        paths_for_run,
                        config.scan_options.deep_mode,
                        config.scan_options.use_clamd,
                        config.scan_options.database_profile,
                    );
                } else if let Some(target) = target_for_run {
                    // 点名目标强制 deep：用户想扫的就是这个文件/目录。
                    scan::full_scan::run_custom_target(
                        tx,
                        thread_cancel,
                        target,
                        true,
                        config.exclude_paths(),
                        config.realtime.exclude_names.clone(),
                        false,
                        config.scan_options.database_profile,
                    );
                } else {
                    match kind {
                        ScanKind::Quick => scan::quick_scan::run(
                            tx,
                            thread_cancel,
                            config.scan_options.deep_mode,
                            config.scan_options.use_clamd,
                            config.scan_options.database_profile,
                        ),
                        ScanKind::Full => scan::full_scan::run(
                            tx,
                            thread_cancel,
                            config.scan_removable_drives,
                            config.scan_options.deep_mode,
                            config.extra_scan_roots(),
                            config.exclude_paths(),
                            config.realtime.exclude_names.clone(),
                            config.scan_options.use_clamd,
                            config.scan_options.database_profile,
                        ),
                    }
                }
            });
        let thread = thread.map_err(|err| format!("failed to start scan thread: {err}"))?;
        drop(thread);
        let current = ScanRunning {
            kind,
            trigger,
            paused: false,
        };
        log(&format!(
            "scan started: {kind:?}/{trigger:?}{}",
            target
                .as_ref()
                .map(|p| format!(" target={}", p.display()))
                .unwrap_or_default()
        ));
        self.scan = Some(ActiveScan {
            kind,
            trigger,
            target,
            paths,
            rx,
            cancel,
            found: Vec::new(),
            incomplete_count: 0,
            skipped_count: 0,
            engine_error: None,
            tracked_unresolved,
            clean_paths: HashSet::new(),
            started_at: Instant::now(),
            current,
            paused: false,
        });
        Ok(())
    }

    fn poll_scan(&mut self) {
        let Some(scan) = self.scan.as_mut() else {
            self.flush_pending_clamd_stop();
            return;
        };
        let kind = scan.kind;
        let trigger = scan.trigger;
        let mut events = Vec::new();
        let mut finished: Option<(usize, Duration, bool)> = None;
        loop {
            match scan.rx.try_recv() {
                Ok(event) => {
                    match &event {
                        ScanEvent::FileScanned {
                            path,
                            infected: Some(name),
                            ..
                        } => {
                            // 与 GUI 旧行为一致：忽略项不进入威胁列表 / 历史。
                            if !self.config_cache.get().is_ignored(path, name) {
                                scan.found.push(Threat {
                                    path: PathBuf::from(path),
                                    virus_name: name.clone(),
                                });
                            }
                        }
                        ScanEvent::FileScanned {
                            incomplete: Some(reason),
                            ..
                        } => match reason {
                            IncompleteReason::Inaccessible => {
                                scan.incomplete_count += 1;
                            }
                            IncompleteReason::TooLarge => scan.skipped_count += 1,
                        },
                        // 真正扫过且干净：只有它原本在待处理集合里才值得记下来。
                        // 收尾时按这些**具体路径**清除，而不是按目录前缀。
                        ScanEvent::FileScanned {
                            path,
                            infected: None,
                            incomplete: None,
                        } => {
                            if scan.tracked_unresolved.contains(path) {
                                scan.clean_paths.insert(path.clone());
                            }
                        }
                        ScanEvent::Error(message) => {
                            scan.engine_error = Some(message.clone());
                        }
                        _ => {}
                    }
                    events.push(event.clone());
                    if let ScanEvent::Finished {
                        scanned,
                        elapsed,
                        cancelled,
                    } = event
                    {
                        finished = Some((scanned, elapsed, cancelled));
                        break;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    finished = Some((0, scan.started_at.elapsed(), true));
                    break;
                }
            }
        }
        for event in events {
            self.broadcast(AgentEvent::Scan {
                kind,
                trigger,
                event,
            });
        }
        if let Some((scanned, elapsed, cancelled)) = finished {
            self.finish_scan(scanned, elapsed, cancelled);
        }
    }

    fn finish_scan(&mut self, scanned: usize, elapsed: Duration, cancelled: bool) {
        let Some(mut scan) = self.scan.take() else {
            return;
        };
        // 防御性恢复：扫描结束/取消时如果还有被暂停的子进程，确保它不会以
        // SIGSTOP 状态留在后台。
        signal_scan_children(libc::SIGCONT);
        let config = AppConfig::load();
        let found_count = scan.found.len();
        let found_snapshots: Vec<ThreatSnapshot> = scan
            .found
            .iter()
            .take(crate::config::MAX_RECORDED_THREATS)
            .map(|t| ThreatSnapshot {
                path: t.path.display().to_string(),
                virus_name: t.virus_name.clone(),
            })
            .collect();
        let mut record = ScanRecord {
            time: Timestamp::now(),
            threats_found: found_count,
            scanned_count: scanned,
            kind: scan.kind,
            trigger: scan.trigger,
            elapsed_secs: elapsed.as_secs_f64(),
            incomplete_count: scan.incomplete_count,
            skipped_count: scan.skipped_count,
            threats: found_snapshots,
            target: scan.target.as_ref().map(|p| p.display().to_string()),
            unresolved: Some(found_count),
            cancelled,
            auto_handled: 0,
        };

        let mut auto_handled = 0usize;
        let mut auto_action = None;
        let mut auto_handled_targets: Vec<ThreatSnapshot> = Vec::new();
        if !cancelled {
            let action = config.scan_options.threat_action;
            if action.applies_to(scan.trigger) && !scan.found.is_empty() {
                auto_action = Some(action);
                let mut remaining = Vec::new();
                let mut entries = Vec::new();
                for threat in std::mem::take(&mut scan.found) {
                    let result = match action {
                        ScanAction::Quarantine => {
                            crate::quarantine::quarantine_file(&threat.path, &threat.virus_name)
                                .map(|entry| entries.push(entry))
                        }
                        ScanAction::Delete => crate::quarantine::delete_file(&threat.path),
                        ScanAction::Report => Ok(()),
                    };
                    match result {
                        Ok(()) => {
                            auto_handled += 1;
                            auto_handled_targets.push(ThreatSnapshot {
                                path: threat.path.display().to_string(),
                                virus_name: threat.virus_name.clone(),
                            });
                        }
                        Err(_) => remaining.push(threat),
                    }
                }
                scan.found = remaining;
                if !entries.is_empty() {
                    AppConfig::update(|cfg| cfg.quarantined.extend(entries));
                }
            }
            record.auto_handled = auto_handled;
        }
        // 记录的是"自动处置之后仍需要用户处理"的数量：首页用它判断 At Risk，
        // 而不是把已经隔离掉的威胁也算在里面。
        record.unresolved = Some(scan.found.len());

        let remaining_snapshots: Vec<ThreatSnapshot> = scan
            .found
            .iter()
            .map(|t| ThreatSnapshot {
                path: t.path.display().to_string(),
                virus_name: t.virus_name.clone(),
            })
            .collect();
        let scanned_scope: Vec<PathBuf> = scan
            .target
            .clone()
            .into_iter()
            .chain(scan.paths.iter().cloned())
            .collect();
        // 一次**完整、无缺口、引擎无错误**、且没有点名目标的全盘扫描才能把旧的
        // 未处理集合整体替换掉。取消、引擎失败、有文件没扫成（过大/无权限）
        // 都不算完整：这些文件仍可能是威胁，不能因为"这次没报"就算干净。
        let engine_failed = scan.engine_error.is_some();
        let complete =
            !cancelled && !engine_failed && scan.incomplete_count == 0 && scan.skipped_count == 0;
        let authoritative_full =
            scan.kind == ScanKind::Full && scanned_scope.is_empty() && complete;

        AppConfig::update(|cfg| {
            if !cancelled {
                // 自动处置成功的条目立刻从待处理集合里消失。
                for t in &auto_handled_targets {
                    cfg.remove_unresolved(&t.path, &t.virus_name);
                }
                if authoritative_full {
                    cfg.unresolved_threats.clear();
                } else {
                    // 其它扫描只按**本次确认扫过且干净的具体路径**清除。不能按
                    // `starts_with(scope)` 批量清：目录里可能有被跳过/没能扫描的
                    // 文件，把它们的旧告警一起抹掉等于制造"假干净"。
                    cfg.unresolved_threats
                        .retain(|t| !scan.clean_paths.contains(&t.path));
                }
                for t in &remaining_snapshots {
                    if !cfg
                        .unresolved_threats
                        .iter()
                        .any(|e| e.path == t.path && e.virus_name == t.virus_name)
                    {
                        cfg.unresolved_threats.push(t.clone());
                    }
                }
                // 失败/不完整的扫描不能更新"上次成功扫描"：否则首页会把一次没
                // 跑完的扫描展示成已完成，计划扫描也不会重试。历史里仍保留这条
                // 记录（含漏扫计数），只是不作为成功结论。
                if complete {
                    cfg.unresolved_known = true;
                    cfg.last_activity = Some(record.clone());
                    if scan.trigger == ScanTrigger::Scheduled {
                        cfg.last_scheduled_scan = Some(record.time);
                    }
                    if matches!(
                        scan.trigger,
                        ScanTrigger::Manual | ScanTrigger::Boot | ScanTrigger::Scheduled
                    ) {
                        if scan.kind == ScanKind::Quick {
                            cfg.last_quick_scan = Some(record.clone());
                        } else {
                            cfg.last_full_scan = Some(record.clone());
                        }
                    }
                }
            } else {
                // 取消的扫描不更新"上次扫描"状态，但**已经扫到的威胁是真的**：
                // 把它们并入待处理集合，避免取消后半截结果被当成"机器干净"。
                if !remaining_snapshots.is_empty() {
                    for t in &remaining_snapshots {
                        if !cfg
                            .unresolved_threats
                            .iter()
                            .any(|e| e.path == t.path && e.virus_name == t.virus_name)
                        {
                            cfg.unresolved_threats.push(t.clone());
                        }
                    }
                    cfg.unresolved_known = true;
                }
                if scan.trigger == ScanTrigger::Scheduled {
                    // 取消的定时扫描也算"已执行过这一档"，否则代理会每 10 秒重新
                    // 触发同一个被用户取消的计划。
                    cfg.last_scheduled_scan = Some(Timestamp::now());
                }
            }
            // 取消/失败的扫描也进历史（保留已扫到的结果），但不更新"上次扫描"
            // 成功状态。
            cfg.record_scan(record);
        });
        self.broadcast(AgentEvent::ConfigChanged);
        log(&format!(
            "scan finished: {:?}/{:?} scanned={scanned} found={found_count} handled={auto_handled} cancelled={cancelled}",
            scan.kind, scan.trigger
        ));

        let outcome = ScanOutcome {
            scanned,
            elapsed_secs: elapsed.as_secs_f64(),
            cancelled,
            threats: scan
                .found
                .iter()
                .map(|t| ThreatSnapshot {
                    path: t.path.display().to_string(),
                    virus_name: t.virus_name.clone(),
                })
                .collect(),
            found: found_count,
            auto_handled,
            auto_action,
            incomplete_count: scan.incomplete_count,
            skipped_count: scan.skipped_count,
            target: scan.target.as_ref().map(|p| p.display().to_string()),
        };
        self.broadcast(AgentEvent::ScanFinished {
            kind: scan.kind,
            trigger: scan.trigger,
            outcome: outcome.clone(),
        });

        // 手动扫描的自动处置结果也弹一条 toast（与旧 GUI 行为一致）；
        // 结果页本身会展示剩余威胁，但"已隔离几个"值得即时告知。
        if let Some(action) = auto_action {
            let plural = if auto_handled == 1 { "" } else { "s" };
            let verb = match action {
                ScanAction::Quarantine => "Quarantined",
                ScanAction::Delete => "Deleted",
                ScanAction::Report => "Reported",
            };
            let mut msg = format!("{verb} {auto_handled} threat{plural}");
            let failed = scan.found.len();
            if failed > 0 {
                msg.push_str(&format!(
                    "; {failed} could not be handled — review them in the list"
                ));
            }
            self.broadcast(AgentEvent::Toast(msg));
        }

        // 自动扫描（开机/定时）在后台跑完时发桌面通知；手动扫描不打扰。
        if scan.trigger != ScanTrigger::Manual && !cancelled {
            let label = match scan.kind {
                ScanKind::Quick => "Quick scan",
                ScanKind::Full => "Full scan",
            };
            let mut msg = format!("{label} finished: {} threat(s)", outcome.found);
            if outcome.incomplete_count > 0 {
                msg.push_str(&format!(
                    ", {} file(s) could not be scanned",
                    outcome.incomplete_count
                ));
            }
            if outcome.skipped_count > 0 {
                msg.push_str(&format!(
                    ", {} large file(s) skipped",
                    outcome.skipped_count
                ));
            }
            crate::notify::send("CLV3000 scan finished", &msg, outcome.found > 0);
            self.broadcast(AgentEvent::Toast(msg));
        }
    }

    // ── 病毒库更新 ────────────────────────────────────────────────────

    fn start_update(&mut self, automatic: bool) -> Result<(), String> {
        if self.update_rx.is_some() {
            return Err("a database update is already running".to_string());
        }
        if !paths::freshclam_available() {
            return Err("freshclam is not installed".to_string());
        }
        // apt 安装的 freshclam 写入 /var/lib/clamav 需要管理员授权。自动检查
        // 不能在登录时静默弹 polkit 密码框：这种情况交给系统
        // `clamav-freshclam` 服务，用户在界面上手动点更新时再提权。
        if automatic {
            match detect_auto_update_mode() {
                AutoUpdateMode::Run => {}
                AutoUpdateMode::Delegated => {
                    log("auto update delegated to clamav-freshclam.service");
                    return Ok(());
                }
                AutoUpdateMode::RequiresElevation => {
                    // 服务只是"装了"不代表在跑：被停用/停掉时自动更新根本不会
                    // 发生，日志必须点明这一点，方便用户去启用服务。
                    log(
                        "auto update skipped: clamav-freshclam.service is not running \
                         (starting it needs administrator rights)",
                    );
                    return Ok(());
                }
            }
        }
        let (tx, rx) = channel();
        self.update_rx = Some(rx);
        self.update_auto = automatic;
        self.broadcast(AgentEvent::UpdateStarted);
        std::thread::spawn(move || {
            let result =
                std::panic::catch_unwind(freshclam::run_freshclam).unwrap_or_else(|payload| {
                    let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                        (*s).to_string()
                    } else if let Some(s) = payload.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "unknown panic payload".to_string()
                    };
                    Err(format!("Update thread panicked: {msg}"))
                });
            let _ = tx.send(result);
        });
        Ok(())
    }

    fn poll_update(&mut self) {
        let Some(rx) = &self.update_rx else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                Err("Update thread stopped unexpectedly".to_string())
            }
        };
        let automatic = self.update_auto;
        self.update_rx = None;
        if result.is_ok() {
            // 私有 clamd 只在启动时读一次病毒库；确实有新签名时必须让它退出，
            // 下一次扫描的 `ensure_for_scan` 才会用新签名重新拉起。否则自动
            // 更新"成功"了，扫描仍在使用内存里的旧库。
            if matches!(&result, Ok(UpdateOutcome::Updated)) {
                self.restart_clamd_after_update();
            }
            AppConfig::update(|cfg| cfg.last_update_check = Some(Timestamp::now()));
            self.broadcast(AgentEvent::ConfigChanged);
            self.start_version_refresh();
            log("database update finished");
        } else {
            log(&format!("database update failed: {result:?}"));
            if automatic {
                // 网络/镜像源故障等运行期失败：一小时后重试，而不是等满 24 小时。
                self.auto_update_retry_at = Some(Instant::now() + AUTO_UPDATE_RETRY);
            }
        }
        if automatic {
            let msg = match &result {
                Ok(UpdateOutcome::Updated) => "Virus database updated".to_string(),
                Ok(UpdateOutcome::AlreadyUpToDate) => {
                    "Virus database already up to date".to_string()
                }
                Err(e) => format!("Database update failed: {e}"),
            };
            crate::notify::send("CLV3000 database update", &msg, result.is_err());
        }
        self.broadcast(AgentEvent::UpdateFinished { result });
    }

    /// 病毒库更新成功后重启私有 clamd，让它下次扫描时加载新签名。
    ///
    /// clamd 只在启动时读库；如果此刻有扫描在用它，立刻停掉会打断扫描，
    /// 所以改为等扫描结束（`poll_scan` 发现没有活动扫描时）再停。
    fn restart_clamd_after_update(&mut self) {
        if self.scan.is_some() {
            self.clamd_stop_pending = true;
        } else {
            Self::stop_private_clamd();
        }
    }

    fn flush_pending_clamd_stop(&mut self) {
        if std::mem::take(&mut self.clamd_stop_pending) {
            Self::stop_private_clamd();
        }
    }

    fn stop_private_clamd() {
        if crate::scan::clamd::stop_user_daemon() {
            log("stopped private clamd so the next scan loads updated signatures");
        }
    }

    fn start_version_refresh(&mut self) {
        if self.version_rx.is_some() {
            return;
        }
        let (tx, rx) = channel();
        self.version_rx = Some(rx);
        std::thread::spawn(move || {
            // 一次 `clamscan -V` 同时拿到引擎与病毒库版本；GUI 的 About 页
            // 两个都要显示。
            let _ = tx.send(ClamAvInfo::gather());
        });
    }

    fn poll_version(&mut self) {
        let Some(rx) = &self.version_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(info) => {
                self.version_rx = None;
                // 每次都广播（即使值没变）：GUI 用它清掉「已请求、等回复」标记，
                // 否则一次返回相同版本的刷新会让 GUI 永远不再重试。
                self.db_version = Some(info.database.clone());
                self.engine_version = Some(info.engine.clone());
                self.broadcast(AgentEvent::DbVersion(info.database));
                self.broadcast(AgentEvent::EngineVersion(info.engine));
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => self.version_rx = None,
        }
    }

    // ── 实时监控 ─────────────────────────────────────────────────────

    fn apply_realtime_action(&mut self, action: RealtimeAction, options: &RealtimeOptions) {
        match action {
            RealtimeAction::Sync => self.realtime.sync(options),
            RealtimeAction::Start => self.realtime.request_start(options),
            RealtimeAction::Stop => self.realtime.request_stop(),
            RealtimeAction::Restart => self.realtime.request_restart(options),
            RealtimeAction::Recheck => self.realtime.recheck_environment(),
            RealtimeAction::RefreshMounts => self.realtime.refresh_mounts_now(),
        }
        self.broadcast_realtime_if_changed(options);
    }

    fn poll_realtime(&mut self) {
        let config = self.config();
        self.realtime.sync(&config.realtime);
        let hits = self.realtime.poll();
        for hit in hits {
            self.handle_detection(&hit);
        }
        // 授权被拒绝（用户取消 polkit 密码框）：把 authorized 退回 false，
        // 否则下次启动又会静默弹一次密码框。其它失败保留授权，等待重试。
        if let Status::Failed(msg) = self.realtime.status()
            && config.realtime.authorized
            && realtime::failure_clears_authorization(msg)
        {
            AppConfig::update(|cfg| cfg.realtime.authorized = false);
            self.broadcast(AgentEvent::ConfigChanged);
        }
        // 代理常驻，"插上 U 盘"不再依赖窗口获得焦点：定期核对挂载表。
        if self
            .last_mount_refresh
            .is_none_or(|at| at.elapsed() >= MOUNT_REFRESH_INTERVAL)
        {
            self.last_mount_refresh = Some(Instant::now());
            self.realtime.refresh_mounts_now();
        }
        self.broadcast_realtime_if_changed(&config.realtime);
    }

    fn handle_detection(&mut self, hit: &Detection) {
        if realtime::is_duplicate_detection(&mut self.realtime_seen, &hit.key(), Instant::now()) {
            return;
        }
        let config = AppConfig::load();
        // 用户逐条忽略过的、或落在排除目录里的：后台同样不告警、不隔离。
        if config.suppresses_detection(&hit.path, &hit.virus) {
            self.realtime.forget(hit);
            return;
        }
        // 路径已不存在（GUI/上一个代理已隔离过）：补读旧日志时会反复遇到。
        if std::fs::symlink_metadata(&hit.path).is_err() {
            return;
        }
        let shown = crate::notify::shorten_path(&hit.path);
        match crate::quarantine::quarantine_file(std::path::Path::new(&hit.path), &hit.virus) {
            Ok(entry) => {
                // 隔离记录和"实时检出历史"是同一次检出产生的两条持久化数据：
                // 前者进隔离区（可还原/删除），后者进历史页（只读审计）。
                AppConfig::update(|cfg| {
                    cfg.quarantined.push(entry);
                    cfg.record_realtime_detection(&hit.virus, &hit.path, true);
                });
                self.broadcast(AgentEvent::ConfigChanged);
                let msg = format!("Blocked and quarantined: {shown} — {}", hit.virus);
                crate::notify::send("CLV3000 blocked a threat", &msg, true);
                self.broadcast(AgentEvent::Toast(msg));
                log(&format!("quarantined {shown}: {}", hit.virus));
            }
            Err(err) => {
                // 隔离失败也要留痕：用户需要知道"拦下了但文件还在"。
                AppConfig::update(|cfg| {
                    cfg.record_realtime_detection(&hit.virus, &hit.path, false);
                });
                self.broadcast(AgentEvent::ConfigChanged);
                let msg = format!(
                    "Blocked but could not quarantine: {shown} — {} ({err})",
                    hit.virus
                );
                crate::notify::send("CLV3000 blocked a threat", &msg, true);
                self.broadcast(AgentEvent::Toast(msg));
                log(&format!("quarantine failed for {shown}: {err}"));
            }
        }
    }

    fn realtime_snapshot(&mut self) -> RealtimeSnapshot {
        let cfg = self.config();
        RealtimeSnapshot {
            status: self.realtime.status().clone(),
            recent: self.realtime.recent().to_vec(),
            skips: self.realtime.recent_skips().to_vec(),
            errors: self.realtime.recent_errors().to_vec(),
            log_path: Some(realtime::active_log_path().display().to_string()),
            total: self.realtime.total_detections(),
            needs_restart: self.realtime.needs_restart(&cfg.realtime),
            mounts_changed: self.realtime.mounts_changed(),
        }
    }

    fn broadcast_realtime_if_changed(&mut self, _options: &RealtimeOptions) {
        let snapshot = self.realtime_snapshot();
        if self.last_snapshot.as_ref() != Some(&snapshot) {
            self.last_snapshot = Some(snapshot.clone());
            self.broadcast(AgentEvent::Realtime(snapshot));
        }
    }

    // ── 自动调度 ─────────────────────────────────────────────────────

    fn schedule_auto_tasks(&mut self) {
        let config = self.config();
        self.schedule_auto_scan(&config);
        self.schedule_auto_update(&config);
    }

    fn schedule_auto_scan(&mut self, config: &AppConfig) {
        if self.scan.is_some() {
            // 忙碌时不要提交档位：下一个循环仍会判定为到点，等当前扫描结束后补扫。
            return;
        }
        let Some(kind) = self.auto_scan.due(config) else {
            return;
        };
        let trigger = match kind {
            AutoScanKind::Boot => ScanTrigger::Boot,
            AutoScanKind::Scheduled => ScanTrigger::Scheduled,
        };
        let scan_kind = match kind {
            AutoScanKind::Boot => ScanKind::Quick,
            AutoScanKind::Scheduled => {
                if config.scheduled_scan.map(|s| s.scan_full).unwrap_or(false) {
                    ScanKind::Full
                } else {
                    ScanKind::Quick
                }
            }
        };
        match self.start_scan(scan_kind, trigger, None, Vec::new()) {
            Ok(()) => {
                self.auto_scan.mark_started(kind);
                self.broadcast(AgentEvent::Toast(format!("{} started", kind.label())));
            }
            Err(err) => log(&format!("could not start {}: {err}", kind.label())),
        }
    }

    fn schedule_auto_update(&mut self, config: &AppConfig) {
        if !config.auto_update_definitions || self.update_rx.is_some() {
            return;
        }
        // 启动失败的重试优先：到点就再试，不受 24h 周期约束。
        if let Some(at) = self.auto_update_retry_at {
            if Instant::now() < at {
                return;
            }
            self.auto_update_retry_at = None;
            match self.start_update(true) {
                Ok(()) => self.last_auto_update = Some(Instant::now()),
                Err(err) => {
                    log(&format!("auto update retry did not start: {err}"));
                    self.auto_update_retry_at = Some(Instant::now() + AUTO_UPDATE_RETRY);
                }
            }
            return;
        }
        let due = match self.last_auto_update {
            Some(at) => at.elapsed() >= AUTO_UPDATE_INTERVAL,
            // 代理每次登录都会重启，进程内的 `last_auto_update` 也随之清空。
            // 只用它会把"24 小时内只检查一次"退化成"每个登录会话检查一次"，
            // 所以首次调度还要参考持久化的 `last_update_check`。
            None => {
                self.started_at.elapsed() >= AUTO_UPDATE_START_DELAY
                    && update_check_due(config.last_update_check.as_ref(), &Timestamp::now())
            }
        };
        if !due {
            return;
        }
        match self.start_update(true) {
            Ok(()) => self.last_auto_update = Some(Instant::now()),
            Err(err) => {
                // 可恢复的启动失败（如 freshclam 尚未安装）不压满 24 小时，
                // 安排一小时后重试。
                log(&format!("auto update did not start: {err}"));
                self.auto_update_retry_at = Some(Instant::now() + AUTO_UPDATE_RETRY);
            }
        }
    }
}

/// 常驻代理做自动更新时的执行方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoUpdateMode {
    /// 代理自己执行 `freshclam`（root，或非 apt 管理的用户级安装）。
    Run,
    /// apt 安装且系统 `clamav-freshclam.service` 正在运行：交给系统服务。
    Delegated,
    /// apt 安装但系统服务没在跑：自动更新需要提权，登录时不能弹密码框。
    RequiresElevation,
}

/// 纯判定，便于单测覆盖各种系统组合。
fn auto_update_mode(
    is_root: bool,
    apt_managed: bool,
    service_present: bool,
    service_active: bool,
) -> AutoUpdateMode {
    if !apt_managed || is_root {
        AutoUpdateMode::Run
    } else if service_present && service_active {
        AutoUpdateMode::Delegated
    } else {
        AutoUpdateMode::RequiresElevation
    }
}

fn detect_auto_update_mode() -> AutoUpdateMode {
    let detection = crate::system_setup::Detection::detect();
    let apt_managed = detection
        .freshclam
        .as_deref()
        .map(crate::system_setup::is_apt_managed)
        .unwrap_or(false);
    // 服务状态必须现查：用户可能在代理运行期间启停了服务。
    let service_active =
        detection.freshclam_service && crate::system_setup::freshclam_service_active();
    auto_update_mode(
        detection.is_root,
        apt_managed,
        detection.freshclam_service,
        service_active,
    )
}

/// 距上次成功的病毒库检查是否已满 [`AUTO_UPDATE_INTERVAL`]。
///
/// `last_update_check` 是写在 `config.toml` 里的墙钟时间，因此代理重启（每次
/// 登录）后仍然有效；没有记录时视为到期。时间戳落在"未来"（系统时钟被回拨）
/// 也视为到期，否则自动更新会一直停到时钟追上为止。
fn update_check_due(last: Option<&Timestamp>, now: &Timestamp) -> bool {
    let Some(last) = last else {
        return true;
    };
    let elapsed = now.stamp() - last.stamp();
    elapsed < 0 || elapsed >= AUTO_UPDATE_INTERVAL.as_secs() as i64
}

/// 给 AI 的 ClamAV 单文件扫描回调：复用代理自己的扫描引擎（文件基因缓存 +
/// clamd/clamscan），与按需扫描保持同一套病毒库档位与错误口径。
fn clamav_scan_callback(profile: crate::config::DatabaseProfile) -> ScanFn {
    std::sync::Arc::new(move |path: &std::path::Path, audit_cancel: &Arc<std::sync::atomic::AtomicBool>| {
        let (tx, rx) = channel();
        let cancel = crate::scan::new_cancel_flag();
        // 枚举扫描事件前先跑完扫描；审计取消/超时标志在扫描期间也要透传，
        // 否则用户点了 Cancel 仍会阻塞在长扫描上。
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scan_cancel = cancel.clone();
        let audit_cancel = audit_cancel.clone();
        let watcher_done = done.clone();
        let watcher = std::thread::spawn(move || {
            while !watcher_done.load(std::sync::atomic::Ordering::SeqCst) {
                if audit_cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    scan_cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(120));
            }
        });
        crate::scan::engine::run(
            crate::scan::PathSource::InMemory(vec![path.to_path_buf()]),
            tx,
            cancel,
            false,
            true,
            profile,
        );
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = watcher.join();
        let mut infected = None;
        let mut incomplete = None;
        let mut error = None;
        let mut saw_result = false;
        while let Ok(event) = rx.try_recv() {
            match event {
                ScanEvent::FileScanned {
                    infected: Some(name),
                    ..
                } => {
                    infected = Some(name);
                    saw_result = true;
                }
                ScanEvent::FileScanned {
                    incomplete: Some(reason),
                    ..
                } => {
                    incomplete = Some(reason);
                    saw_result = true;
                }
                ScanEvent::FileScanned { .. } => saw_result = true,
                ScanEvent::Error(message) => error = Some(message),
                _ => {}
            }
        }
        if let Some(name) = infected {
            Ok(format!("INFECTED: {name}"))
        } else if let Some(message) = error {
            Err(format!("scan engine error: {message}"))
        } else if let Some(reason) = incomplete {
            Ok(format!("not fully scanned: {reason:?}"))
        } else if saw_result {
            Ok("clean: no signature matched".to_string())
        } else {
            Err("the scan engine produced no result".to_string())
        }
    })
}

fn respond(mut stream: &UnixStream, response: &Response) {
    if let Ok(line) = serde_json::to_string(response) {
        let _ = writeln!(stream, "{line}");
        let _ = stream.flush();
    }
}

/// 只在文件真正变化时重新解析配置。代理每 200ms 轮询，不能每次都读 TOML。
#[derive(Default)]
struct ConfigCache {
    stamp: Option<(SystemTime, u64)>,
    config: Option<AppConfig>,
}

impl ConfigCache {
    fn get(&mut self) -> &AppConfig {
        let path = paths::config_file_path();
        let stamp = std::fs::metadata(&path)
            .ok()
            .and_then(|meta| Some((meta.modified().ok()?, meta.len())));
        if stamp.is_some() && (stamp != self.stamp || self.config.is_none()) {
            self.config = Some(AppConfig::load());
            self.stamp = stamp;
        } else if self.config.is_none() {
            self.config = Some(AppConfig::load());
        }
        self.config.as_ref().expect("config initialized above")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: u16, month: u16, day: u16, hour: u16, minute: u16) -> Timestamp {
        Timestamp {
            year,
            month,
            day,
            hour,
            minute,
        }
    }

    /// 自动更新的 24h 周期必须跨代理重启有效：代理每次登录都会重启，
    /// `last_auto_update` 清空后要回落到持久化的 `last_update_check`。
    #[test]
    fn update_check_due_spans_agent_restarts() {
        let now = at(2026, 12, 11, 12, 0);
        // 从没检查过：启动延迟后立刻检查。
        assert!(update_check_due(None, &now));
        // 11:00 刚检查过：不到 24 小时，不重复检查。
        assert!(!update_check_due(Some(&at(2026, 12, 11, 11, 0)), &now));
        // 24 小时前检查过：到期。
        assert!(update_check_due(Some(&at(2026, 12, 10, 12, 0)), &now));
        // 系统时钟被回拨（记录在未来）：不能把自动更新永久卡死。
        assert!(update_check_due(Some(&at(2026, 12, 12, 12, 0)), &now));
    }

    /// apt 安装的 freshclam 只有在系统更新服务**真的在跑**时才交给它。
    /// 只装了服务单元但没启动时，静默"委托"等于让病毒库永远不更新。
    #[test]
    fn auto_update_delegates_only_to_a_running_service() {
        use AutoUpdateMode::{Delegated, RequiresElevation, Run};

        // 非 apt 安装（用户级/随包）：代理自己跑。
        assert_eq!(auto_update_mode(false, false, false, false), Run);
        // root 不需要提权，自己跑。
        assert_eq!(auto_update_mode(true, true, true, false), Run);
        // apt + 服务正在跑：交给系统服务。
        assert_eq!(auto_update_mode(false, true, true, true), Delegated);
        // apt + 服务没跑：自动更新需要提权，不能静默当成已委托。
        assert_eq!(
            auto_update_mode(false, true, true, false),
            RequiresElevation
        );
        assert_eq!(
            auto_update_mode(false, true, false, false),
            RequiresElevation
        );
    }
}
