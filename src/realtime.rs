//! 实时监控：通过 ClamAV 的 `clamonacc`（fanotify）监听文件访问并即时扫描。
//!
//! 现实约束（决定了这里的实现方式）：
//! - `clamonacc` 必须以 root 运行（fanotify + 读取任意用户文件）；应用自身不是
//!   root，所以用 `pkexec` 提权，把 clamonacc 作为子进程拉起。
//! - 它必须连到一个**系统 clamd**（Ubuntu `clamav-daemon`），且该 daemon 以
//!   `clamav` 用户运行——因为 `OnAccessExcludeUname` 要把 daemon 自己排除掉，
//!   否则 clamd 读文件会再次触发 fanotify，形成自我扫描的风暴。用户级 clamd
//!   解决不了这个问题（它和当前用户同 uid），所以实时监控不拿它凑数。
//! - 用户不是 root 时**杀不掉** root 进程：停止也必须走 `pkexec kill <pid>`。
//!
//! 线程模型：一个后台 worker 独占 `Child` / 日志游标，UI 侧只通过 channel
//! 收发命令与事件，避免把阻塞的 pkexec（等用户输密码）放进渲染帧。

use crate::config::RealtimeOptions;
use crate::paths;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

/// 实时监控的对外状态（设置页/仪表盘展示用）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Status {
    /// 没装 clamonacc / 系统 clamd。
    NotInstalled,
    /// 装了但当前环境不满足（例如没有系统 clamd、没有 pkexec）。
    Unavailable(String),
    Off,
    /// 已发起启动，正在等 polkit 授权 / 进程稳定。
    Starting,
    Running {
        pid: u32,
    },
    /// 服务已授权、但当前没有在跑（systemd 正在重启，或已放弃重试）。
    /// 与 `Failed` 区分：不要把用户的 `authorized` 清掉，否则下一次应用启动
    /// 又会把已经恢复的服务当成"未授权"去停掉。
    Degraded(String),
    Failed(String),
}

impl Status {
    /// 给用户看的一句话状态。
    pub fn summary(&self) -> &str {
        match self {
            Self::NotInstalled => "Not available — install the ClamAV daemon package",
            Self::Unavailable(_) => "Unavailable",
            Self::Off => "Off",
            Self::Starting => "Starting…",
            Self::Running { .. } => "Active — watching for threats",
            Self::Degraded(_) => "Protection interrupted",
            Self::Failed(_) => "Could not start",
        }
    }
}

/// 一次实时检出。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Detection {
    pub path: String,
    pub virus: String,
}

impl Detection {
    /// 去重键：`path|virus`。NUL 分隔，路径里不可能出现 NUL，拼不出歧义。
    ///
    /// GUI（`AppCore`）与后台代理（`clv3000-agent`）共用同一个键，避免两边
    /// 各自拼一个"看起来一样"的字符串、去重语义却不同。
    pub(crate) fn key(&self) -> String {
        format!("{}\u{0}{}", self.path, self.virus)
    }
}

/// 实时引擎主动跳过的文件（目前只有"超过单文件上限"）。
///
/// 与检出分开记录：跳过**不是**"干净"，必须在 UI 里明确告诉用户"这个文件
/// 没有被扫描"，否则又回到"假干净"的老问题。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SkipRecord {
    pub path: String,
    pub reason: String,
    /// 写入时刻（unix 秒）。代理重启后会从日志开头补读（为了不丢停机期间的
    /// 检出），没有时间戳就无法把上周的"未扫描"和刚才的失败区分开——设置页
    /// 会永远挂着一条早就无关的警告。读取端按这个字段丢弃过期记录。
    #[serde(default)]
    pub ts: i64,
}

/// 实时引擎报告的错误（`CLV3000-ERROR`）。
///
/// 这些错误意味着**某些文件没有被扫描就放行了**（执行扫描失败/超时、队列满、
/// 目录挂不上标记）。旧实现把它们全部丢弃，UI 只显示"正在保护"，与项目
/// "绝不假干净"的立场冲突——至少要让用户看到最近一条。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ErrorRecord {
    /// 相关文件或阶段（`<batch>`/`<exec>` 表示整批/执行拦截级别）。`None`
    /// 只可能来自没有 JSON 结构的旧式纯文本行。
    #[serde(default)]
    pub path: Option<String>,
    pub reason: String,
    /// 写入时刻（unix 秒），用途同 [`SkipRecord::ts`]。
    #[serde(default)]
    pub ts: i64,
}

impl ErrorRecord {
    /// UI 展示用的一行文本：`path: reason`（没有 path 时只有 reason）。
    pub fn display(&self) -> String {
        match &self.path {
            Some(path) => format!("{path}: {}", self.reason),
            None => self.reason.clone(),
        }
    }
}

/// worker → UI 的事件。
#[derive(Debug)]
enum Event {
    Status(Status),
    Detection(Detection),
    /// 命中文件大小上限等原因被引擎跳过、没有真正扫描。
    Skipped(SkipRecord),
    /// 引擎报告的错误（扫描失败、队列满、目录挂不上标记等）。
    Error(ErrorRecord),
    /// worker 已经读到日志的哪个字节偏移。UI 退出时用这个游标把"已读但还没
    /// 轮询到"之后的行交给后台代理，避免从头重读整份日志（历史行会被重复
    /// 隔离/通知，尤其是用户从隔离区恢复过的文件）。
    Cursor(u64),
}

/// UI → worker 的命令。
#[derive(Debug)]
enum Cmd {
    Start {
        watch: Vec<PathBuf>,
        excludes: Vec<PathBuf>,
    },
    /// 停止并按新列表重新拉起（用户在列表里加了/删了目录后点「Apply」）。
    Restart {
        watch: Vec<PathBuf>,
        excludes: Vec<PathBuf>,
    },
    Stop,
}

/// 最近一次向 worker 下发的期望状态，用于避免每帧重复发命令。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Desired {
    enabled: bool,
    watch: Vec<PathBuf>,
    excludes: Vec<PathBuf>,
}

pub struct RealtimeManager {
    tx: Sender<Cmd>,
    rx: Receiver<Event>,
    status: Status,
    desired: Option<Desired>,
    /// 最近一次**真正下发给 worker** 的监听/排除列表。配置里的列表跟它不一致，
    /// 说明用户改了目录但 clamonacc 还在用旧列表，UI 要提示重启。
    started_with: Option<Desired>,
    /// 启动时"监听根下已挂载的文件系统"快照，用来发现新插入/拔出的可移动盘。
    /// `None` 表示当前没有在跑（或还没启动）。
    started_mounts: Option<MountSnapshot>,
    /// 挂载布局是否已和启动时不同：clamonacc 的 fanotify 标记绑定在启动时的
    /// 挂载实例上，启动后才插上的 U 盘不会被自动覆盖，需要重启。
    mounts_changed: bool,
    /// 上次读挂载表的时刻；`None` 表示刷新过（或从没刷新），下次一定重读。
    last_mount_check: Option<Instant>,
    /// 最近检出的威胁（新的在前，限长，供设置页展示）。
    recent: Vec<Detection>,
    /// 最近被引擎跳过（超上限）的文件，供设置页提示"这些文件没有被扫描"。
    recent_skips: Vec<SkipRecord>,
    /// 最近被引擎报告的错误（执行扫描失败/超时、队列满等）。
    recent_errors: Vec<ErrorRecord>,
    /// 累计检出次数（不随列表淘汰）。
    total_detections: usize,
    /// worker 已经读到日志的字节偏移（见 [`Event::Cursor`]）。
    log_cursor: u64,
}

/// 设置页最多回显多少条实时检出。
const MAX_RECENT: usize = 8;

/// 两次挂载表检查的最小间隔。刷新只在设置页的实时监控 tab 可见时发生，可能
/// 每帧都调一次（鼠标划过就会重绘）；限流避免同一次停留里反复读
/// `/proc/self/mountinfo`。
const MOUNT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// `(mount ID, mountpoint)`。mount ID 每次挂载/重挂载都会变，能识别
/// "同一个挂载点拔下再插回"——只比较路径会漏掉这种替换。
type MountSnapshot = Vec<(u32, PathBuf)>;

impl RealtimeManager {
    pub fn new() -> Self {
        let (cmd_tx, cmd_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        std::thread::Builder::new()
            .name("clv3000-realtime".to_string())
            .spawn(move || worker(cmd_rx, ev_tx))
            .ok();
        let status = preflight_status();
        Self {
            tx: cmd_tx,
            rx: ev_rx,
            status,
            desired: None,
            started_with: None,
            started_mounts: None,
            mounts_changed: false,
            last_mount_check: None,
            recent: Vec::new(),
            recent_skips: Vec::new(),
            recent_errors: Vec::new(),
            total_detections: 0,
            log_cursor: 0,
        }
    }

    /// 测试用：只接事件接收端的 manager，不启动 worker 线程。用来验证
    /// `poll()` 对事件通道的处理（挂载/状态都无关）。
    #[cfg(test)]
    fn with_events(tx: Sender<Cmd>, rx: Receiver<Event>) -> Self {
        Self {
            tx,
            rx,
            status: Status::Off,
            desired: None,
            started_with: None,
            started_mounts: None,
            mounts_changed: false,
            last_mount_check: None,
            recent: Vec::new(),
            recent_skips: Vec::new(),
            recent_errors: Vec::new(),
            total_detections: 0,
            log_cursor: 0,
        }
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    /// 启动后挂载布局发生了变化（典型场景：插上 U 盘/移动硬盘）。变更本身
    /// 不能静默生效——必须提示用户重启 clamonacc。
    pub fn mounts_changed(&self) -> bool {
        self.mounts_changed
    }

    /// 记录"这次启动到底覆盖了哪些挂载实例"。
    fn remember_mounts(&mut self, desired: &Desired) {
        self.started_mounts = Some(current_mounts(&desired.watch, &desired.excludes));
        self.mounts_changed = false;
    }

    fn forget_mounts(&mut self) {
        self.started_mounts = None;
        self.mounts_changed = false;
    }

    pub fn recent(&self) -> &[Detection] {
        &self.recent
    }

    /// 最近被引擎跳过、没有真正扫描的文件。
    pub fn recent_skips(&self) -> &[SkipRecord] {
        &self.recent_skips
    }

    /// 最近被引擎报告的错误（可能意味着有文件未扫描就放行）。
    pub fn recent_errors(&self) -> &[ErrorRecord] {
        &self.recent_errors
    }

    /// 撤回一条刚轮询到的、被用户忽略/排除的检出。
    ///
    /// 日志在应用启动时会从头补读旧行；如果只跳过通知而不清理，设置页的
    /// 「最近检出」和累计计数仍会显示用户明确排除过的路径，等于"仍然报出来"。
    pub fn forget(&mut self, hit: &Detection) {
        if let Some(idx) = self
            .recent
            .iter()
            .position(|d| d.path == hit.path && d.virus == hit.virus)
        {
            self.recent.remove(idx);
        }
        self.total_detections = self.total_detections.saturating_sub(1);
    }

    pub fn total_detections(&self) -> usize {
        self.total_detections
    }

    /// 环境变化后（例如刚装完 `clamav-daemon`）重跑一次预检。
    ///
    /// 只更新"当前不可用"的状态；已经在跑/正在启动/失败的状态保留——不能因为
    /// 一次重探把用户看到的失败原因或运行中的 pid 覆盖掉。
    pub fn recheck_environment(&mut self) {
        if matches!(
            self.status,
            Status::NotInstalled | Status::Unavailable(_) | Status::Off
        ) {
            self.status = preflight_status();
        }
    }

    /// 按配置同步 worker：配置没变就什么都不做（本方法每帧都会被调用）。
    ///
    /// 只有用户**授权过**才允许自动拉起；否则 `enabled = true` 只表示"想要"，
    /// 需要用户在设置页点一次「Enable」，避免每次开应用都弹密码框。
    pub fn sync(&mut self, cfg: &RealtimeOptions) {
        let want_start = cfg.enabled && cfg.authorized;
        let configured = configured_lists(cfg);
        let desired = Desired {
            enabled: want_start,
            watch: configured.0.clone(),
            excludes: configured.1.clone(),
        };
        if self.desired.as_ref() == Some(&desired) {
            return;
        }
        let was_enabled = self.desired.as_ref().map(|d| d.enabled).unwrap_or(false);
        self.desired = Some(desired.clone());
        if !want_start {
            // 已经因为启动失败（polkit 拒绝/守护进程没起来）而停止时，不要再发
            // Stop 把 Failed 覆盖成 Off——用户需要看到失败原因，而不是一帧之后
            // 变成一句轻描淡写的 "Off"。
            if was_enabled && !matches!(self.status, Status::Failed(_)) {
                let _ = self.tx.send(Cmd::Stop);
            }
            self.started_with = None;
            self.forget_mounts();
            if !cfg.enabled && !matches!(self.status, Status::Failed(_)) {
                self.status = Status::Off;
            }
        } else if !was_enabled {
            // 只有"从未运行 → 运行"这一跳才自动拉起。已经在跑时改列表不去
            // 自动重启：杀 root 进程要再输一次密码，用户可能只是想连改多项，
            // 由 `needs_restart` 提示后点「Apply」统一生效。
            let applied = applied_lists(cfg);
            let applied = Desired {
                enabled: true,
                watch: applied.0,
                excludes: applied.1,
            };
            self.status = Status::Starting;
            self.remember_mounts(&applied);
            let _ = self.tx.send(Cmd::Start {
                watch: desired.watch.clone(),
                excludes: desired.excludes.clone(),
            });
            self.started_with = Some(applied);
        }
    }

    /// 配置里的监听/排除列表是否与正在运行的实例不一致。
    ///
    /// 比较的是集合而不是顺序：systemd 服务的清单文件与配置里的目录顺序
    /// 可能不同（用户重排过列表），但 clamonacc 的行为完全一样，不该因此
    /// 永远提示"需要重启"。
    pub fn needs_restart(&self, cfg: &RealtimeOptions) -> bool {
        let Some(applied) = &self.started_with else {
            return false;
        };
        let (watch, excludes) = configured_lists(cfg);
        !same_paths(&applied.watch, &watch) || !same_paths(&applied.excludes, &excludes)
    }

    /// 用当前配置重启（列表改动后由用户显式触发）。
    pub fn request_restart(&mut self, cfg: &RealtimeOptions) {
        let (watch, excludes) = configured_lists(cfg);
        let desired = Desired {
            enabled: true,
            watch,
            excludes,
        };
        self.status = Status::Starting;
        self.desired = Some(desired.clone());
        self.started_with = Some(desired.clone());
        self.remember_mounts(&desired);
        let _ = self.tx.send(Cmd::Restart {
            watch: desired.watch,
            excludes: desired.excludes,
        });
    }

    /// 用户点了「Enable」并已写好配置、完成了授权：开始监听。
    pub fn request_start(&mut self, cfg: &RealtimeOptions) {
        let (watch, excludes) = configured_lists(cfg);
        let desired = Desired {
            enabled: true,
            watch,
            excludes,
        };
        self.status = Status::Starting;
        self.desired = Some(desired.clone());
        self.started_with = Some(desired.clone());
        self.remember_mounts(&desired);
        let _ = self.tx.send(Cmd::Start {
            watch: desired.watch,
            excludes: desired.excludes,
        });
    }

    pub fn request_stop(&mut self) {
        self.desired = None;
        self.started_with = None;
        self.forget_mounts();
        self.status = Status::Off;
        let _ = self.tx.send(Cmd::Stop);
    }

    /// 排空 worker 事件。返回本次轮询新发现的检出（调用方负责 toast/通知）。
    ///
    /// 这里**不**顺手检查挂载表：那是一次没人看的后台轮询。挂载变化只在
    /// [`refresh_mounts`](Self::refresh_mounts) 被调用时计算，由设置页的实时
    /// 监控 tab 在可见时触发。
    pub fn poll(&mut self) -> Vec<Detection> {
        let mut fresh = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(Event::Status(s)) => self.status = s,
                Ok(Event::Cursor(pos)) => self.log_cursor = pos,
                Ok(Event::Detection(d)) => {
                    self.total_detections += 1;
                    self.recent.insert(0, d.clone());
                    self.recent.truncate(MAX_RECENT);
                    fresh.push(d);
                }
                Ok(Event::Skipped(skip)) => {
                    // 同一路径可能被多次访问/多次上报，按 path+reason 去重。
                    let duplicate = self
                        .recent_skips
                        .iter()
                        .any(|s| s.path == skip.path && s.reason == skip.reason);
                    if !duplicate {
                        self.recent_skips.insert(0, skip);
                        self.recent_skips.truncate(MAX_RECENT);
                    }
                }
                Ok(Event::Error(err)) => {
                    // 同一路径的同类错误（例如反复"batch scan failed"）只保留
                    // 最近一条；不同路径的失败必须分别展示，否则一个刷日志的
                    // 坏文件会把其它未扫描的文件挤掉。
                    let duplicate = self
                        .recent_errors
                        .iter()
                        .any(|e| e.path == err.path && e.reason == err.reason);
                    if !duplicate {
                        self.recent_errors.insert(0, err);
                        self.recent_errors.truncate(MAX_RECENT);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        fresh
    }

    /// worker 最近一次读日志的位置（字节偏移）。
    ///
    /// 只在退出交接时使用：必须**先** [`poll`](Self::poll) 排空事件，否则
    /// worker 已读、事件还在通道里的行会被这里当成"已处理"跳过。
    pub fn log_cursor(&self) -> u64 {
        self.log_cursor
    }

    /// 按需对比挂载表：可移动盘在 clamonacc 启动之后才挂载时，fanotify 标记
    /// 不会自动跟过去，必须提示用户重启。
    ///
    /// 为什么不在 `poll` 里定时轮询：读 `/proc/self/mountinfo` 只服务一个 UI
    /// 提示，后台每 2 秒读一次纯属白烧 CPU——应用空转时没人看这个布尔值。
    /// 改成"设置页的实时监控 tab 可见时才刷新"：提示出现的位置（Restart 按钮
    /// 就在同一张卡片里）与检测时机重合，用户看到提示时正好能立刻处理。
    ///
    /// `mounts_changed` 一旦置位会保留到重启/停止，所以首页状态条读取的是
    /// 上一次检查的结论，不需要自己再读挂载表。
    ///
    /// 限流只针对"渲染帧里反复调用"这一种情况；窗口重获焦点这类一次性事件
    /// 走 [`refresh_mounts_now`](Self::refresh_mounts_now)。
    pub fn refresh_mounts(&mut self) {
        if self
            .last_mount_check
            .is_some_and(|t| t.elapsed() < MOUNT_CHECK_INTERVAL)
        {
            return;
        }
        self.refresh_mounts_now();
    }

    /// 无视限流，立刻核对一次挂载表。窗口重获焦点时调用——用户切回应用正是
    /// "插上盘/拔掉盘之后"最可能的时刻，这一次读取必须真读。
    pub fn refresh_mounts_now(&mut self) {
        self.last_mount_check = Some(Instant::now());
        // 只和**实际下发给 clamonacc 的**监听清单比较：用户刚改了设置但还没
        // Apply 时，挂载快照仍是旧清单的，不能拿新配置去比。
        let (Some(applied), Some(started)) = (&self.started_with, &self.started_mounts) else {
            return;
        };
        let current = current_mounts(&applied.watch, &applied.excludes);
        self.mounts_changed = current != *started;
    }
}

impl Default for RealtimeManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 只保留真实存在的目录：clamonacc 对不存在的 `--watch-list` 条目可能直接
/// 报错退出；默认监听清单里有些目录（如 `~/Applications`）并不是每台机器都有。
fn existing_dirs(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter(|p| p.is_dir()).cloned().collect()
}

/// 当前配置真正会交给 clamonacc 的清单（已解析 `~`、去掉不存在的目录）。
fn configured_lists(cfg: &RealtimeOptions) -> (Vec<PathBuf>, Vec<PathBuf>) {
    (
        existing_dirs(&cfg.resolved_watch()),
        existing_dirs(&cfg.resolved_excludes()),
    )
}

/// 两个路径清单是否表示同一组目录（忽略顺序）。
fn same_paths(a: &[PathBuf], b: &[PathBuf]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut a: Vec<&PathBuf> = a.iter().collect();
    let mut b: Vec<&PathBuf> = b.iter().collect();
    a.sort();
    b.sort();
    a == b
}

fn read_path_list(path: &Path) -> Option<Vec<PathBuf>> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(PathBuf::from)
            .collect(),
    )
}

/// 实际下发给引擎的清单。
///
/// 应用重启后内存里的 `started_with` 已经丢了，但服务可能还在用上一次的配置
/// 运行。systemd 模式下从 `/etc/clv3000/rtwatch.toml` 读回真实清单，
/// `needs_restart` 才不会在用户改过目录后误报"已经生效"。（旧安装仍可能只有
/// clamonacc 的 `watch.txt`/`exclude.txt`，依次回退。）
fn applied_lists(cfg: &RealtimeOptions) -> (Vec<PathBuf>, Vec<PathBuf>) {
    if crate::realtime_service::supported() && crate::realtime_service::query().is_active() {
        if let Some(watcher) = std::fs::read_to_string(crate::rtwatch::Paths::config())
            .ok()
            .and_then(|text| crate::rtwatch::parse_config(&text).ok())
        {
            return (watcher.watch, watcher.exclude_paths);
        }
        if let (Some(watch), Some(excludes)) = (
            read_path_list(&paths::realtime_system_watch_list()),
            read_path_list(&paths::realtime_system_exclude_list()),
        ) {
            return (watch, excludes);
        }
    }
    configured_lists(cfg)
}

/// 从 `/proc/self/mountinfo` 中挑出落在监听根下的挂载点。
///
/// 只看挂载点是否 `starts_with` 某个监听根：默认监听根（家目录子目录、
/// `/media`、`/run/media`）本身通常就在根文件系统上，真正会变化的是挂在这些
/// 目录下的 U 盘/移动硬盘。排除目录里的挂载点直接忽略（用户明确不看的目录）。
fn mounts_under(text: &str, watch: &[PathBuf], excludes: &[PathBuf]) -> MountSnapshot {
    let mut mounts: MountSnapshot = text
        .lines()
        .filter_map(parse_mountinfo_line)
        .filter(|(_, mountpoint)| watch.iter().any(|root| mountpoint.starts_with(root)))
        .filter(|(_, mountpoint)| {
            !excludes
                .iter()
                .any(|excluded| mountpoint.starts_with(excluded))
        })
        .collect();
    mounts.sort();
    mounts.dedup();
    mounts
}

/// 解析一行 mountinfo。格式：
/// `ID parent major:minor root mountpoint options optional… - fstype source …`
/// 挂载点在第 5 个字段（空格分隔），路径里的空格被转义成 `\040`。
fn parse_mountinfo_line(line: &str) -> Option<(u32, PathBuf)> {
    let mut fields = line.split_whitespace();
    let id: u32 = fields.next()?.parse().ok()?;
    let mountpoint = fields.nth(3)?;
    Some((
        id,
        PathBuf::from(crate::scan::decode_proc_escapes(mountpoint)),
    ))
}

fn current_mounts(watch: &[PathBuf], excludes: &[PathBuf]) -> MountSnapshot {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|text| mounts_under(&text, watch, excludes))
        .unwrap_or_default()
}

/// 不启动任何东西，只判断"能不能用"。
pub fn preflight_status() -> Status {
    // systemd 路径用的是我们自己的 watcher：只需要 clamd（INSTREAM 执行拦截）
    // 与 clamdscan（批量扫描）。clamonacc 只在非 systemd 回退路径里还需要。
    if !paths::clamd_available() {
        return Status::NotInstalled;
    }
    if crate::realtime_service::supported() {
        if !paths::clamdscan_available() {
            return Status::NotInstalled;
        }
    } else if !paths::clamonacc_available() {
        return Status::NotInstalled;
    }
    // 服务由 systemd 托管且在跑：即使配置里的 `authorized` 被改坏/清掉，也要
    // 如实显示"正在保护"，不能谎报 Off（否则用户会以为没有保护）。
    if crate::realtime_service::supported()
        && let Some(pid) = crate::realtime_service::query().pid()
    {
        return Status::Running { pid };
    }
    if paths::system_clamd_socket().is_none() {
        return Status::Unavailable(
            "The system ClamAV daemon is not running (start clamav-daemon).".to_string(),
        );
    }
    // 服务已经由 systemd 拉起时不需要 pkexec：应用只读状态/日志，停止操作才
    // 需要授权。没有 systemd 时仍然依赖 pkexec 每次拉起。
    if !paths::command_exists("pkexec") && !crate::system_setup::is_root() {
        return Status::Unavailable("pkexec is required to run the real-time scanner.".to_string());
    }
    Status::Off
}

/// 启动失败时，是否应该把配置里的 `authorized` 退回 `false`。
///
/// 只有"用户拒绝/取消授权，或提权工具不可用"才需要退回：否则下次开应用又会
/// 静默弹一次密码框。守护进程暂时没起来、服务正在重试、clamonacc 还没装好
/// 之类的失败不应清掉授权——等到下次启动或 systemd 重试后会自动恢复。
pub fn failure_clears_authorization(message: &str) -> bool {
    let text = message.to_ascii_lowercase();
    text.contains("denied")
        || text.contains("not authorized")
        || text.contains("dismissed")
        || text.contains("pkexec is required")
        || text.contains("authorization")
}

/// 实时监控允许单个文件有多大。`clamonacc` 与系统 `clamd` 两处上限取较小值
/// 生效：这里写 100M，系统 `clamd.conf` 的 `MaxFileSize` 也必须抬到 100M 以上
/// （见 `realtime_service::raise_clamd_limits`，安装/应用配置时由 root 写入），
/// 否则 clamd 会把 25M 以上的文件当成"不用扫"直接报 OK。
pub const ON_ACCESS_MAX_FILE_SIZE: &str = "100M";

/// 渲染用的配置文本：只放 clamonacc 需要的键。
///
/// `OnAccessPrevention yes` 是**真正的拦截**：clamonacc 用 fanotify 的
/// permission 事件（`FAN_OPEN_PERM`）held 住打开文件的进程，等 clamd 扫完；
/// 判定为感染时回 `FAN_DENY`，这次 `open()` 直接失败，进程拿不到文件内容。
/// 这里曾是 `no`（只告警放行），等于"检出即放行"——恶意文件在被通知的同时
/// 就已经跑完了。开着它的代价是所有被监控目录里的文件打开都要等一次扫描，
/// 所以默认监听范围只覆盖用户内容目录与可移动盘（见 `config::default_realtime_watch`）。
///
/// 注意：clamonacc 在 prevention 模式下还会加 `FAN_ACCESS_PERM`，内核会对
/// **每一次 `read()`** 都发权限事件并要求整文件重扫——复制/解压大文件会退化成
/// O(读取次数 × 扫描时间)。这里的 `OnAccessPrevention yes` 仍表示"检出即拒绝
/// 打开"。
///
/// 文件被拒绝访问后，CLV3000 主进程还会把它移进隔离区（`app/core/mod.rs`），
/// 让"拒绝一次"变成"从原地移除"，即使 CLV3000 没在运行，fanotify 的拒绝也仍然生效。
///
/// `quarantine` 是隔离区目录：必须排除在扫描之外。用户如果把 `~` 加进监听，
/// 隔离区就落在监听范围内——刚移进去的感染文件会被再扫一次、再报一次，主进程
/// 还会拿已经不存在的原路径去隔离。排除它不降低防护（里面本来就是已隔离的
/// 阳性文件），只避免重复告警。
pub fn generate_clamonacc_conf(socket: &Path, clamd_user: &str, quarantine: &Path) -> String {
    format!(
        "# Generated by CLV3000 — do not edit.\n\
         LocalSocket {socket}\n\
         OnAccessPrevention yes\n\
         OnAccessExtraScanning yes\n\
         OnAccessExcludeRootUID yes\n\
         OnAccessExcludeUname {clamd_user}\n\
         OnAccessExcludePath {quarantine}\n\
         OnAccessMaxFileSize {ON_ACCESS_MAX_FILE_SIZE}\n\
         OnAccessMaxThreads 8\n",
        socket = socket.display(),
        quarantine = quarantine.display(),
    )
}

/// 从日志行里解析 `"<path>: <virus> FOUND"`。
pub fn parse_detection(line: &str) -> Option<Detection> {
    let idx = line.rfind(": ")?;
    let (path_part, status) = line.split_at(idx);
    let virus = status.trim_start_matches(": ").strip_suffix(" FOUND")?;
    // clamonacc 的日志前缀形如 `-> /path`，把箭头也去掉。
    let path = path_part.rsplit("-> ").next().unwrap_or(path_part).trim();
    if path.is_empty() || virus.is_empty() {
        return None;
    }
    Some(Detection {
        path: path.to_string(),
        virus: virus.to_string(),
    })
}

/// 解析引擎写下的跳过记录：`CLV3000-SKIP {"path": "...", "reason": "..."}`。
///
/// 引擎用 JSON 而不是纯文本，是因为路径里可能有空格/冒号（clamdscan 的
/// `path: OK` 格式无法表达）。
pub fn parse_skip(line: &str) -> Option<SkipRecord> {
    let payload = line.trim().strip_prefix("CLV3000-SKIP ")?;
    serde_json::from_str(payload).ok()
}

/// 解析引擎写下的错误行：`CLV3000-ERROR {"path": "...", "reason": "..."}`。
///
/// 这类行意味着某个文件**没有被扫描**（执行扫描失败/超时、队列满放行、目录
/// 挂不上标记）。旧读取端把所有 `CLV3000-` 行一律丢弃，UI 无法知道发生过
/// 这些失败——与"绝不假干净"的立场冲突。
///
/// 兼容没有 JSON 结构的纯文本行（只作为 reason 展示）。
pub fn parse_error(line: &str) -> Option<ErrorRecord> {
    let payload = line.trim().strip_prefix("CLV3000-ERROR ")?.trim();
    if payload.is_empty() {
        return None;
    }
    if payload.starts_with('{') {
        serde_json::from_str(payload).ok()
    } else {
        Some(ErrorRecord {
            path: None,
            reason: payload.to_string(),
            ts: 0,
        })
    }
}

/// 跳过/错误记录在 UI 上的保留时长。日志是追加式的，代理每次重启都从开头
/// 补读（为了不丢停机期间的检出）；没有这道过滤，几天前的失败会一直挂在
/// 设置页，用户无法判断哪些是"现在仍然成立"的问题。
const RECORD_RETENTION_SECS: i64 = 24 * 3600;

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `ts == 0` 表示没有时间戳（旧格式/测试构造），保留而不是丢弃。
fn record_is_recent(ts: i64) -> bool {
    ts == 0 || now_secs() - ts <= RECORD_RETENTION_SECS
}

/// 同一条实时检出的去重窗口。
///
/// 一次 `open()` 可能被 clamonacc 扫描多次（fanotify permission 事件 +
/// `OnAccessExtraScanning` 的 close/inotify 事件），日志里因此会出现同一
/// `path` + 病毒名连续几十行。逐行告警/隔离会变成通知风暴，而且第一次隔离
/// 成功后，后续行再操作原路径必然失败。5 秒窗口足够覆盖一次访问的重复上报，
/// 又不妨碍用户隔一会儿再次触发时得到新告警。
pub(crate) const DETECTION_DEDUPE_WINDOW: Duration = Duration::from_secs(5);

/// 去重表的保留时长（超过的条目在下次检查时清掉，防止长期运行无限增长）。
const DETECTION_DEDUPE_RETAIN: Duration = Duration::from_secs(600);

/// 实时检出是否在去重窗口内重复出现。
///
/// `key` 由调用方拼成 `path|virus`。返回 `true` 表示这条检出应当跳过；返回
/// `false` 表示已记录本次时间，调用方应继续处理。
pub(crate) fn is_duplicate_detection(
    seen: &mut HashMap<String, Instant>,
    key: &str,
    now: Instant,
) -> bool {
    seen.retain(|_, at| now.duration_since(*at) < DETECTION_DEDUPE_RETAIN);
    if let Some(at) = seen.get(key)
        && now.duration_since(*at) < DETECTION_DEDUPE_WINDOW
    {
        return true;
    }
    seen.insert(key.to_string(), now);
    false
}

/// clamonacc 的启动参数（不含程序路径本身）。
///
/// 选项名必须是 `--watch-list`：`--include-list` 从来不存在，clamonacc 的
/// optparse 会直接以 exit code 2 退出（`Unknown option passed`），启动失败
/// 时还看不到任何 fanotify/clamd 相关日志。单测锁住这个拼写。
pub(crate) fn clamonacc_args(
    conf: &Path,
    log: &Path,
    watch_list: &Path,
    exclude_list: &Path,
) -> Vec<String> {
    vec![
        "--foreground".to_string(),
        "--fdpass".to_string(),
        format!("--config-file={}", conf.display()),
        format!("--log={}", log.display()),
        format!("--watch-list={}", watch_list.display()),
        format!("--exclude-list={}", exclude_list.display()),
    ]
}

// ───────────────────────────── worker ─────────────────────────────

struct Runner {
    child: Option<Child>,
    log_path: PathBuf,
    log_pos: u64,
    pid: Option<u32>,
    /// 当前实例是否由 systemd 托管。托管时没有 `child`，停止要走 `systemctl`。
    systemd: bool,
    /// systemd 状态查询限流（`systemctl show` 是子进程，不能每 300ms 一次）。
    last_service_check: Option<Instant>,
    /// 上次上报的 systemd 状态，避免重复发送同一个 `Running`/`Degraded`。
    reported_state: Option<crate::realtime_service::ServiceState>,
    /// `systemctl show` 连续失败次数。偶发的超时不该让界面立刻变红，但连续
    /// 失败说明**根本无法确认保护是否在跑**，继续显示 Running 就是假保护。
    unknown_checks: u32,
    /// 配置已经写好、服务已经 enable，但这次还没等到 MainPID（clamd 启动慢、
    /// systemd 正在重试）。这不是授权失败，不能清掉 `authorized`。
    pending_degraded: Option<String>,
}

/// systemd 模式下多久核对一次服务状态。systemd 自己会重启失败进程，这个轮询
/// 只负责把"已恢复/已停止"反馈到 UI。
const SERVICE_CHECK_INTERVAL: Duration = Duration::from_secs(3);

impl Runner {
    fn new() -> Self {
        Self {
            child: None,
            log_path: paths::realtime_log(),
            log_pos: 0,
            pid: None,
            systemd: false,
            last_service_check: None,
            reported_state: None,
            unknown_checks: 0,
            pending_degraded: None,
        }
    }

    fn start(&mut self, watch: &[PathBuf], excludes: &[PathBuf], ev: &Sender<Event>) -> Status {
        let _ = ev.send(Event::Status(Status::Starting));
        self.reported_state = None;
        self.pending_degraded = None;
        if let Err(e) = self.start_inner(watch, excludes, false) {
            self.child = None;
            self.pid = None;
            self.systemd = false;
            return Status::Failed(e);
        }
        if let Some(msg) = self.pending_degraded.take() {
            return Status::Degraded(msg);
        }
        let pid = self.pid.unwrap_or(0);
        self.pid = Some(pid);
        Status::Running { pid }
    }

    /// 列表变更后强制重写配置并重启服务（systemd 模式下一次授权完成所有事）。
    fn restart(&mut self, watch: &[PathBuf], excludes: &[PathBuf], ev: &Sender<Event>) -> Status {
        let _ = ev.send(Event::Status(Status::Starting));
        self.reported_state = None;
        self.pending_degraded = None;
        if let Err(e) = self.start_inner(watch, excludes, true) {
            self.child = None;
            self.pid = None;
            self.systemd = false;
            return Status::Failed(e);
        }
        if let Some(msg) = self.pending_degraded.take() {
            return Status::Degraded(msg);
        }
        let pid = self.pid.unwrap_or(0);
        self.pid = Some(pid);
        Status::Running { pid }
    }

    fn start_inner(
        &mut self,
        watch: &[PathBuf],
        excludes: &[PathBuf],
        force_systemd_install: bool,
    ) -> Result<(), String> {
        // 隔离目录得先存在：配置里的 `OnAccessExcludePath` 指向它，clamonacc 对
        // 不存在的路径只会打一行 `can't exclude` 就继续——用户若把 `~/.local/share`
        // 加进监听，隔离区会被反复扫到。以当前用户身份创建（不能由 root 安装
        // 脚本建，否则属主变成 root，之后隔离时用户写不进去）。
        paths::ensure_dir(&paths::quarantine_dir());
        if crate::realtime_service::supported() {
            return self.start_systemd(watch, excludes, force_systemd_install);
        }
        self.start_pkexec(watch, excludes)
    }

    /// 由 systemd 托管：已激活就接管，否则写 `/etc/clv3000` 配置并
    /// `enable --now`。首次安装/修改清单会弹一次 polkit；之后开机由 systemd
    /// 直接启动，CLV3000 是否运行都不影响保护。
    fn start_systemd(
        &mut self,
        watch: &[PathBuf],
        excludes: &[PathBuf],
        force_install: bool,
    ) -> Result<(), String> {
        self.systemd = true;
        self.log_path = paths::realtime_system_log();
        self.last_service_check = None;
        self.reported_state = None;
        self.child = None;
        self.pid = None;

        let state = crate::realtime_service::query();
        if !force_install {
            if let Some(pid) = state.pid() {
                self.child = None;
                self.pid = Some(pid);
                // 从头读日志：应用没运行期间 clamonacc 仍在拦截并记录检出，
                // 不能因为"启动前的日志"就把它们当成已处理。AppCore 会去重、
                // 只处理仍在原地的文件（已隔离的路径自然不存在）。
                self.log_pos = 0;
                return Ok(());
            }
            if state.is_activating()
                && let Some(pid) = wait_for_service_pid(Duration::from_secs(6))
            {
                self.child = None;
                self.pid = Some(pid);
                self.log_pos = 0;
                return Ok(());
            }
            // 服务已经装好但当前没在跑（开机时 clamd 还没起来、进程刚退出正在
            // 退避重试等）：不要重走安装流程。重装需要 clamd socket，而且每次
            // 都会再弹一次 polkit 密码框。unit 由 systemd 按 RestartSec 继续
            // 重试，这里只报告可恢复的 Degraded，等 tick 发现恢复后自动转回
            // Running。用户也可以用设置页的「Restart protection」强制重装。
            if crate::realtime_service::installed() {
                // 服务稍后会自动恢复；期间的旧检出同样要补报，不能静默跳过。
                self.log_pos = 0;
                let detail = match &state {
                    crate::realtime_service::ServiceState::Activating => "it is still starting",
                    crate::realtime_service::ServiceState::Inactive => "the service is inactive",
                    crate::realtime_service::ServiceState::Failed { detail } => detail.as_str(),
                    _ => "it is not running yet",
                };
                self.pending_degraded = Some(format!(
                    "Real-time protection is installed and starts automatically, but \
                     {detail}. Check: systemctl status clv3000-clamonacc.service"
                ));
                return Ok(());
            }
        }

        let socket = paths::system_clamd_socket().ok_or_else(|| {
            "The system ClamAV daemon is not running. Start clamav-daemon first.".to_string()
        })?;
        // watcher 由我们自己的二进制运行：优先用与 GUI 并列的 `clv3000-agent`
        // （打包时同为 `/usr/bin`，开发构建则是 `target/{debug,release}`，永远是
        // 本次构建的版本）。回退到 `/usr/bin`，避免把开发构建误当成已安装版本。
        // 安装脚本会把它复制到 root 拥有的 `/usr/lib/clv3000`，service 不从
        // 用户可写路径执行。
        let agent_src = {
            let sibling = paths::agent_exe_path();
            if sibling.is_file() {
                sibling
            } else {
                PathBuf::from("/usr/bin/clv3000-agent")
            }
        };
        if !agent_src.is_file() {
            return Err("clv3000-agent is missing; reinstall CLV3000.".to_string());
        }
        // 安装脚本以 root 运行并复制这个文件：先确认它来自可信路径（绝对、
        // 常规文件、属主是 root/当前用户、父目录不可被他人写）。
        crate::realtime_service::verify_agent_source(&agent_src)?;

        let watch = existing_dirs(watch);
        if watch.is_empty() {
            return Err(
                "None of the monitored folders exist. Add an existing folder in Settings."
                    .to_string(),
            );
        }
        let excludes = existing_dirs(excludes);

        // 信任缓存按"当前档位实际加载的库文件"失效：freshclam 更新后，旧的
        // clean 结论不能再复用，否则新签名扫不到旧文件。
        let app_config = crate::config::AppConfig::load();
        let db = paths::resolve_database(app_config.scan_options.database_profile);
        let watcher = crate::rtwatch::WatchConfig {
            watch: watch.clone(),
            exclude_paths: excludes.clone(),
            exclude_names: app_config.realtime.exclude_names.clone(),
            // 与旧 clamonacc 的 `OnAccessExcludePath` 等价：隔离区不参与监听。
            quarantine: Some(paths::quarantine_dir()),
            log: paths::realtime_system_log(),
            clamd_socket: Some(socket.clone()),
            clamdscan: paths::clamdscan_path(),
            scan_conf: Some(crate::rtwatch::Paths::scan_conf()),
            cache_path: Some(crate::rtwatch::Paths::cache()),
            db_files: db.files.clone(),
            db_dir: db.dir.clone(),
            db_profile: Some(app_config.scan_options.database_profile),
            ..crate::rtwatch::WatchConfig::default()
        };
        let watcher_conf = crate::rtwatch::config_text(&watcher)?;

        let start_pos = file_len(&self.log_path);
        let script = crate::realtime_service::install_script(
            &agent_src,
            &watcher_conf,
            &socket,
            // 系统 clamd 默认 `MaxFileSize 25M`，比实时监控的 100M 还低：
            // 不改的话 25M 以上的文件会被 clamd 直接判 OK（等于没扫）。
            crate::realtime_service::plan_clamd_limits().as_deref(),
        );
        let plan = crate::realtime_service::plan(
            script,
            format!(
                "sudo systemctl enable --now {}",
                crate::realtime_service::SERVICE_NAME
            ),
        )?;
        run_plan(&plan)
            .map_err(|e| format!("Could not install the real-time protection service: {e}"))?;

        // 这两个文件刚由（提权的）安装脚本写入。把它们纳入/刷新完整性基线，
        // 否则下一次后台校验会把它们当成「外部创建」误报。
        crate::selfprotect::record_written(&paths::realtime_service_unit());
        crate::selfprotect::record_written(&crate::rtwatch::Paths::config());

        match wait_for_service_pid(Duration::from_secs(8)) {
            Some(pid) => {
                self.pid = Some(pid);
                // 从"安装前"的位置开始读：启动期间的检出也要报出来；旧日志仍然跳过。
                self.log_pos = start_pos;
            }
            None => {
                // 配置/unit 已经写好了，systemd 会继续重试。这里返回可恢复的
                // Degraded 而不是 Failed：Failed 会被上层当成失败处理，用户
                // 看到的是"配置错误"，实际上再等几秒就会起来。
                self.log_pos = start_pos;
                let tail = log_tail(&self.log_path);
                self.pending_degraded = Some(if tail.is_empty() {
                    "The real-time protection service is installed but not running yet. \
                     It will keep retrying; check: systemctl status clv3000-clamonacc.service"
                        .to_string()
                } else {
                    format!("The real-time protection service is not running yet: {tail}")
                });
            }
        }
        // systemd 自己维护 MainPID，旧的 pid 文件已经没有意义。
        let _ = std::fs::remove_file(paths::realtime_pid());
        Ok(())
    }

    /// 没有 systemd 时的回退：用 pkexec 把 clamonacc 作为子进程拉起。
    fn start_pkexec(&mut self, watch: &[PathBuf], excludes: &[PathBuf]) -> Result<(), String> {
        self.systemd = false;
        self.log_path = paths::realtime_log();
        self.last_service_check = None;
        self.reported_state = None;

        // 复用还在跑的实例，避免"用户重启应用 → 又多一个 root clamonacc"。
        if let Some(pid) = self.adopt_pkexec_instance() {
            self.pid = Some(pid);
            // 应用关闭期间可能产生过检出，从头补读（AppCore 会去重、并跳过
            // 已被隔离/删除的路径）。
            self.log_pos = 0;
            return Ok(());
        }
        let socket = paths::system_clamd_socket().ok_or_else(|| {
            "The system ClamAV daemon is not running. Start clamav-daemon first.".to_string()
        })?;
        let clamonacc = absolute_program("clamonacc", paths::clamonacc_path())
            .ok_or_else(|| "clamonacc is not installed (clamav-daemon package).".to_string())?;
        let pkexec = absolute_program("pkexec", PathBuf::from("pkexec"))
            .ok_or_else(|| "pkexec is required for real-time protection.".to_string())?;

        paths::ensure_dir(&paths::app_data_dir());
        let clamd_user = system_clamd_user().unwrap_or_else(|| "clamav".to_string());

        // 只把**真实存在**的目录交给 clamonacc：默认排除清单里有些目录（如
        // `~/.kube`、`/var/lib/docker`）在未安装对应软件时并不存在，而 clamonacc
        // 对不存在的 include/exclude 路径可能在启动检查阶段直接报错退出。
        // 过滤掉的条目仍然留在配置里，等目录出现后下次启动就会生效。
        let watch = existing_dirs(watch);
        if watch.is_empty() {
            return Err(
                "None of the monitored folders exist. Add an existing folder in Settings."
                    .to_string(),
            );
        }
        let excludes = existing_dirs(excludes);

        // 配置文件与监听/排除清单都由**当前用户**写；clamonacc 以 root 读取。
        // 内容里只有 socket 路径与 OnAccess 选项，没有病毒库、没有 VirusEvent，
        // 不存在"root 执行用户可控配置里的命令"这条路径。
        crate::scan::clamd::write_private(
            &paths::realtime_conf(),
            &generate_clamonacc_conf(&socket, &clamd_user, &paths::quarantine_dir()),
        )?;
        write_lines(&paths::realtime_include_list(), &watch)?;
        write_lines(&paths::realtime_exclude_list(), &excludes)?;

        // 日志永远从零开始：旧日志里的 FOUND 不该在重启后重新弹一遍。
        let _ = std::fs::remove_file(&self.log_path);
        self.log_pos = 0;

        // stderr 直接追加到日志文件，而不是接一根管道：clamonacc 是长期运行的
        // 进程，管道没人读就会在写满后把进程阻塞住；而 polkit 的报错又必须留下
        // 来，退出时才能告诉用户到底是"拒绝授权"还是"命令找不到"。
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .map_err(|e| format!("Failed to open {}: {e}", self.log_path.display()))?;

        let mut cmd = Command::new(&pkexec);
        cmd.arg(&clamonacc)
            .args(clamonacc_args(
                &paths::realtime_conf(),
                &self.log_path,
                &paths::realtime_include_list(),
                &paths::realtime_exclude_list(),
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::from(log));
        let child = cmd
            .spawn()
            .map_err(|e| format!("Failed to launch clamonacc: {e}"))?;
        let pid = child.id();
        let _ = std::fs::write(paths::realtime_pid(), pid.to_string());
        self.child = Some(child);
        self.pid = Some(pid);
        Ok(())
    }

    /// 若上次退出应用时 pkexec 实例还在跑（pid 文件有效），返回它。
    /// 只认 `/proc/<pid>/comm == clamonacc`：PID 会被系统复用，仅凭"这个号码
    /// 还活着"就接管，可能会在停止时用 root 杀掉一个完全无关的进程。
    fn adopt_pkexec_instance(&mut self) -> Option<u32> {
        let pid_text = std::fs::read_to_string(paths::realtime_pid()).ok()?;
        let pid: u32 = pid_text.trim().parse().ok()?;
        if is_clamonacc_pid(pid) {
            Some(pid)
        } else {
            let _ = std::fs::remove_file(paths::realtime_pid());
            None
        }
    }

    /// 找到当前真正在跑的实例：优先 systemd 服务，其次 pkexec 子进程的 pid 文件。
    fn adopt_running(&mut self) -> Option<u32> {
        if crate::realtime_service::supported()
            && let Some(pid) = crate::realtime_service::query().pid()
        {
            self.systemd = true;
            self.log_path = paths::realtime_system_log();
            self.pid = Some(pid);
            return Some(pid);
        }
        if let Some(pid) = self.adopt_pkexec_instance() {
            self.systemd = false;
            self.log_path = paths::realtime_log();
            self.pid = Some(pid);
            return Some(pid);
        }
        None
    }

    /// 每轮调用：检查子进程/服务是否还活着，并读日志里的新检出。
    fn tick(&mut self, ev: &Sender<Event>) -> Option<Status> {
        if self.systemd {
            return self.tick_systemd(ev);
        }
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    self.pid = None;
                    let _ = std::fs::remove_file(paths::realtime_pid());
                    // 退出码 126/127 基本就是 polkit 拒绝授权 / 命令找不到；
                    // 具体原因写在日志末尾（我们把 stderr 追加到了同一份日志）。
                    let tail = log_tail(&self.log_path);
                    let msg = if tail.is_empty() {
                        format!("clamonacc exited ({status})")
                    } else {
                        format!("clamonacc exited ({status}): {tail}")
                    };
                    return Some(Status::Failed(msg));
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }

        let log = read_new_events(&self.log_path, &mut self.log_pos);
        for d in log.detections {
            let _ = ev.send(Event::Detection(d));
        }
        for skip in log.skips {
            let _ = ev.send(Event::Skipped(skip));
        }
        for err in log.errors {
            let _ = ev.send(Event::Error(err));
        }
        let _ = ev.send(Event::Cursor(self.log_pos));
        None
    }

    fn tick_systemd(&mut self, ev: &Sender<Event>) -> Option<Status> {
        // 检出读取不受状态查询限流：日志是顺序文件，读完即可。
        let log = read_new_events(&self.log_path, &mut self.log_pos);
        for d in log.detections {
            let _ = ev.send(Event::Detection(d));
        }
        for skip in log.skips {
            let _ = ev.send(Event::Skipped(skip));
        }
        for err in log.errors {
            let _ = ev.send(Event::Error(err));
        }
        let _ = ev.send(Event::Cursor(self.log_pos));
        if self
            .last_service_check
            .is_some_and(|t| t.elapsed() < SERVICE_CHECK_INTERVAL)
        {
            return None;
        }
        self.last_service_check = Some(Instant::now());

        let state = crate::realtime_service::query();
        // systemctl 查询失败（PATH 被裁剪、dbus 卡住等）时不能假装没变化：
        // 连续失败意味着我们**无法确认**保护是否在跑，必须降级显示。
        if let crate::realtime_service::ServiceState::Unknown(detail) = &state {
            let detail = detail.clone();
            self.unknown_checks = self.unknown_checks.saturating_add(1);
            if self.unknown_checks < 3 {
                return None;
            }
            if self.reported_state.as_ref() == Some(&state) {
                return None;
            }
            self.reported_state = Some(state);
            return Some(Status::Degraded(format!(
                "Could not verify real-time protection status ({detail})."
            )));
        }
        self.unknown_checks = 0;
        let status = match &state {
            crate::realtime_service::ServiceState::Active { pid } => {
                if self.pid != Some(*pid) {
                    self.pid = Some(*pid);
                    // systemd 重启过：不重置读取位置。重启前最后几条检出可能
                    // 还没被读到，跳过就等于漏报；重复行由 AppCore 去重。
                }
                Status::Running { pid: *pid }
            }
            crate::realtime_service::ServiceState::Activating => Status::Starting,
            crate::realtime_service::ServiceState::Inactive => Status::Degraded(
                "Real-time protection is not running (systemd service inactive).".to_string(),
            ),
            crate::realtime_service::ServiceState::Failed { detail } => {
                Status::Degraded(format!("Real-time protection stopped ({detail})."))
            }
            crate::realtime_service::ServiceState::Unknown(_) => return None,
        };
        if self.reported_state.as_ref() == Some(&state) {
            return None;
        }
        self.reported_state = Some(state);
        Some(status)
    }

    /// 停止监听。返回 false 表示授权被拒绝/命令失败。
    fn stop(&mut self) -> bool {
        // systemd 服务：必须 `systemctl disable --now`，否则下次开机又起来。
        if self.systemd
            || (crate::realtime_service::supported() && crate::realtime_service::installed())
        {
            let script = crate::realtime_service::stop_script();
            let plan = match crate::realtime_service::plan(
                script,
                format!(
                    "sudo systemctl disable --now {}",
                    crate::realtime_service::SERVICE_NAME
                ),
            ) {
                Ok(plan) => plan,
                Err(_) => return false,
            };
            if run_plan(&plan).is_err() {
                return false;
            }
            // unit 已被 stop 脚本移除：同步基线，避免校验把「缺失」误报成篡改。
            crate::selfprotect::record_written(&paths::realtime_service_unit());
            self.pid = None;
            self.child = None;
            self.systemd = false;
            self.last_service_check = None;
            self.reported_state = None;
            let _ = std::fs::remove_file(paths::realtime_pid());
            return true;
        }

        let Some(pid) = self.pid.take() else {
            // 没有在跑的实例就不要碰 pid 文件：非 root 的测试/预览进程也会走到
            // 这里，误删真实用户的 pid 文件会让下一次启动失去"接管"能力。
            return true;
        };
        // 非 root 无法直接给 root 进程发信号，必须同样借 pkexec。
        let killed = Command::new("pkexec")
            .arg("kill")
            .arg(pid.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !killed {
            self.pid = Some(pid);
            let _ = std::fs::write(paths::realtime_pid(), pid.to_string());
            return false;
        }
        if let Some(mut child) = self.child.take() {
            // 收尸（pkexec 被 kill 后由我们 wait，避免僵尸进程）。
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(paths::realtime_pid());
        true
    }
}

/// 当前真正在写的 clamonacc 日志。
///
/// systemd 托管时日志在 `/var/log/clv3000`（root 写，用户只读）；没有 systemd
/// （或服务还没装好）时退回旧的 `~/.config/CLV3000/clamonacc.log`。代理的
/// worker 与 GUI 必须选同一份文件，否则会盯着一份永远不更新的日志空转。
pub fn active_log_path() -> PathBuf {
    if crate::realtime_service::supported() && crate::realtime_service::installed() {
        paths::realtime_system_log()
    } else {
        paths::realtime_log()
    }
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// 轮询等待 systemd 服务拿到 MainPID（启动/重启是异步 job）。
fn wait_for_service_pid(timeout: Duration) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(pid) = crate::realtime_service::query().pid() {
            return Some(pid);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// 执行提权命令并收集输出。`pkexec` 的密码框/拒绝信息都在 stderr 里，失败时
/// 必须带回去，否则用户只看到一句 "Could not install"。
fn run_plan(plan: &crate::system_setup::CommandPlan) -> Result<(), String> {
    let output = plan
        .command()
        .output()
        .map_err(|e| format!("failed to run the privileged command: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        let hint = match output.status.code() {
            Some(126) => " (authorization denied)",
            Some(127) => " (command not found)",
            _ => "",
        };
        Err(format!(
            "privileged command exited ({}){hint}",
            output.status
        ))
    } else {
        Err(stderr)
    }
}

fn worker(cmd_rx: Receiver<Cmd>, ev: Sender<Event>) {
    let mut runner = Runner::new();
    loop {
        match cmd_rx.recv_timeout(Duration::from_millis(300)) {
            Ok(Cmd::Start { watch, excludes }) => {
                let status = runner.start(&watch, &excludes, &ev);
                let _ = ev.send(Event::Status(status));
            }
            Ok(Cmd::Restart { watch, excludes }) => {
                if crate::realtime_service::supported() {
                    // systemd 模式：一次授权里重写配置 + restart，避免先 stop
                    // 再 install 弹两次密码框。
                    let status = runner.restart(&watch, &excludes, &ev);
                    let _ = ev.send(Event::Status(status));
                } else {
                    if runner.pid.is_none() {
                        runner.adopt_running();
                    }
                    // 旧实例没停掉就不要再起一个（会同时有两份 root 监听）。
                    if runner.stop() {
                        let status = runner.start(&watch, &excludes, &ev);
                        let _ = ev.send(Event::Status(status));
                    } else {
                        let _ = ev.send(Event::Status(Status::Failed(
                            "Could not stop the running on-access scanner. Authorization was denied."
                                .to_string(),
                        )));
                    }
                }
            }
            Ok(Cmd::Stop) => {
                if runner.pid.is_none() {
                    // 先看有没有现存实例（可能是上一次运行留下的）。
                    runner.adopt_running();
                }
                let stopped = runner.stop();
                let _ = ev.send(Event::Status(if stopped {
                    Status::Off
                } else {
                    Status::Failed(
                        "Could not stop the on-access scanner. Authorization was denied."
                            .to_string(),
                    )
                }));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // 应用退出：不主动杀 clamonacc。systemd 服务会继续运行；旧式
                // pkexec 实例也会继续跑，下次启动通过 pid 文件接管。
                return;
            }
        }
        if (runner.systemd || runner.pid.is_some())
            && let Some(status) = runner.tick(&ev)
        {
            let _ = ev.send(Event::Status(status));
        }
    }
}

/// 日志最后几行（用于退出时给出简短的失败原因）。
fn log_tail(path: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let mut lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines.drain(..lines.len().saturating_sub(2));
    lines.join(" | ")
}

/// 一次日志增量里的三类记录。
pub(crate) struct NewLog {
    pub detections: Vec<Detection>,
    pub skips: Vec<SkipRecord>,
    pub errors: Vec<ErrorRecord>,
}

/// 读日志里自 `pos` 之后新增的内容，按行解析检出与跳过记录。
///
/// 只消费到最后一个完整行（见函数体注释）。代理（`clv3000-agent`）也用这个
/// 读取器持续推进日志游标，两边对"半行"的处理必须一致。
pub(crate) fn read_new_events(path: &Path, pos: &mut u64) -> NewLog {
    let mut out = NewLog {
        detections: Vec::new(),
        skips: Vec::new(),
        errors: Vec::new(),
    };
    let Ok(mut file) = std::fs::File::open(path) else {
        return out;
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len < *pos {
        // 日志被轮转/截断：从头读。
        *pos = 0;
    }
    if file.seek(SeekFrom::Start(*pos)).is_err() {
        return out;
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return out;
    }
    // 只消费到最后一个完整行：引擎写日志时可能刚好写到一半，把半行
    // 解析掉并跳过，会永久漏掉这条检出。路径也可能不是 UTF-8，所以按字节
    // 找换行、再做 lossy 解码（`pos` 始终是字节偏移）。
    let Some(end) = bytes.iter().rposition(|&b| b == b'\n') else {
        return out;
    };
    *pos += (end + 1) as u64;
    for line in String::from_utf8_lossy(&bytes[..=end]).lines() {
        // 先认带前缀的引擎行：`CLV3000-SKIP` 的 reason 里理论上可能出现
        // `... FOUND` 之类的字样，不能让它先被当成检出解析。
        if let Some(s) = parse_skip(line) {
            // 日志是追加式的，可能包含早已删除的文件（包括测试残留）。文件
            // 都不在了，"未扫描"就不再是风险；不过滤的话，代理重启读全量
            // 日志时设置页会一直挂着幽灵条目。时间戳同理：停机期间补读历史
            // 是有意义的，但几天前的失败不该被当成当前问题。
            if record_is_recent(s.ts) && std::path::Path::new(&s.path).exists() {
                out.skips.push(s);
            }
        } else if let Some(e) = parse_error(line) {
            if record_is_recent(e.ts) {
                out.errors.push(e);
            }
        } else if line.starts_with("CLV3000-") {
            continue;
        } else if let Some(d) = parse_detection(line) {
            out.detections.push(d);
        }
    }
    out
}

/// 只取检出（保留旧接口给测试）。
#[cfg(test)]
pub(crate) fn read_new_detections(path: &Path, pos: &mut u64) -> Vec<Detection> {
    read_new_events(path, pos).detections
}

/// 把整份日志读到最后一个完整行，返回检出与游标（字节偏移）。
///
/// 只在测试里用来复现"从日志开头读到结尾"的场景；生产路径用
/// [`read_new_detections`]（GUI 退出交接走 worker 游标，后台代理走传入游标）。
#[cfg(test)]
fn snapshot_detections(path: &Path) -> (Vec<Detection>, u64) {
    let Ok(bytes) = std::fs::read(path) else {
        return (Vec::new(), 0);
    };
    let Some(end) = bytes.iter().rposition(|&b| b == b'\n') else {
        // 还没有完整行：游标停在 0，代理从行首重新读。
        return (Vec::new(), 0);
    };
    let cursor = (end + 1) as u64;
    let hits = String::from_utf8_lossy(&bytes[..=end])
        .lines()
        .filter_map(parse_detection)
        .collect();
    (hits, cursor)
}

fn write_lines(path: &Path, lines: &[PathBuf]) -> Result<(), String> {
    let mut text = String::new();
    for line in lines {
        text.push_str(&line.display().to_string());
        text.push('\n');
    }
    crate::scan::clamd::write_private(path, &text)
}

/// `clamd.conf` 里的 `User` 指令：clamonacc 要排除这个用户的访问，否则
/// clamd 自己读文件会反复触发 fanotify。
fn system_clamd_user() -> Option<String> {
    for conf in ["/etc/clamav/clamd.conf", "/etc/clamd.conf"] {
        let Ok(text) = std::fs::read_to_string(conf) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("User") {
                let value = rest.trim().trim_start_matches('=').trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// 把可能是相对命令名的路径解析成绝对路径（pkexec 不会走 PATH 查找，且
/// `PATH` 在提权时会被清洗）。
/// `/proc/<pid>/comm` 是否就是 clamonacc。
fn is_clamonacc_pid(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim() == "clamonacc")
        .unwrap_or(false)
}

fn absolute_program(name: &str, preferred: PathBuf) -> Option<PathBuf> {
    if preferred.is_absolute() && preferred.is_file() {
        return Some(preferred);
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clamonacc_log_lines() {
        let d = parse_detection(
            "Thu Dec  4 10:00:00 2026 -> /home/u/Downloads/evil.exe: Win.Trojan.X-1 FOUND",
        )
        .expect("应解析出检出");
        assert_eq!(d.path, "/home/u/Downloads/evil.exe");
        assert_eq!(d.virus, "Win.Trojan.X-1");

        assert!(parse_detection("Thu Dec  4 10:00:00 2026 -> /home/u/a.txt: OK").is_none());
        assert!(parse_detection("clamonacc started").is_none());

        // ClamAV 1.5.x 的 clamonacc `--log` 实际写的是不带时间戳、不带 `->`
        // 的 `path: virus FOUND`（见真实日志）。这种行也必须能解析——否则
        // 应用会"服务在跑、日志有检出，但界面永远静默"。
        let real =
            parse_detection("/home/u/Downloads/EICAR/eicar (Copy).com: Eicar-Test-Signature FOUND")
                .expect("真实 clamonacc 日志行必须能解析");
        assert_eq!(real.path, "/home/u/Downloads/EICAR/eicar (Copy).com");
        assert_eq!(real.virus, "Eicar-Test-Signature");

        // 启动横幅/扫描错误不能被当成检出。
        assert!(
            parse_detection("ClamInotif: watching '/home/u/Downloads' (and all sub-directories)")
                .is_none()
        );
        assert!(parse_detection("/home/u/a.part: Not a regular file ERROR").is_none());
    }

    /// 日志读取器只消费完整行：clamonacc 可能正写到一半，若把半行解析掉（失败）
    /// 并推进游标，这条检出就永久丢了。这里用临时文件复现"先写半行、再补完"。
    #[test]
    fn log_reader_only_consumes_complete_lines() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "clv3000-log-reader-{}-{:?}.txt",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(
            &path,
            "--------------------------------------\nClamInotif: watching '/home/u'\n\
             /home/u/a.txt: Eicar-Test-Signature FOUND\n/home/u/half",
        )
        .unwrap();
        let mut pos = 0u64;
        let first = read_new_detections(&path, &mut pos);
        assert_eq!(first.len(), 1, "只有完整的一行检出");
        assert_eq!(first[0].path, "/home/u/a.txt");
        assert_eq!(first[0].virus, "Eicar-Test-Signature");
        // 半行没有被消费：下次补完还能读到。
        assert!(read_new_detections(&path, &mut pos).is_empty());

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b".com: Win.Trojan.X FOUND\n").unwrap();
        drop(file);
        let second = read_new_detections(&path, &mut pos);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].path, "/home/u/half.com");
        assert_eq!(second[0].virus, "Win.Trojan.X");
        assert!(read_new_detections(&path, &mut pos).is_empty());

        // 截断/轮转：游标超过文件长度时必须从头读，而不是一直空转。
        std::fs::write(
            &path,
            "--------------------------------------\n/x: Y FOUND\n",
        )
        .unwrap();
        let after_rotate = read_new_detections(&path, &mut pos);
        assert_eq!(after_rotate.len(), 1, "日志被截断后必须从头补读");
        assert_eq!(after_rotate[0].path, "/x");

        let _ = std::fs::remove_file(&path);
    }

    /// 退出时的日志快照：游标必须停在最后一个完整行之后。半行留给后台代理
    /// 从游标处继续读，否则它从半行中间开始就再也拼不出那条检出。
    #[test]
    fn snapshot_stops_at_last_complete_line() {
        let dir = std::env::temp_dir().join(format!("clv3000-snap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clamonacc.log");
        let complete = "/home/u/a.com: Eicar-Test-Signature FOUND\n\
                        /home/u/b.com: Win.Trojan.X FOUND\n";
        std::fs::write(&path, format!("{complete}/home/u/half")).unwrap();

        let (hits, cursor) = snapshot_detections(&path);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "/home/u/a.com");
        assert_eq!(hits[1].path, "/home/u/b.com");
        assert_eq!(
            cursor,
            complete.len() as u64,
            "游标必须停在最后一条完整行之后，半行交给代理"
        );

        // 代理从该游标继续读：半行补完后能读到，且不会重复前面的行。
        let mut pos = cursor;
        assert!(read_new_detections(&path, &mut pos).is_empty());
        std::fs::write(
            &path,
            format!("{complete}/home/u/half.com: Win.Trojan.Half FOUND\n"),
        )
        .unwrap();
        let tail = read_new_detections(&path, &mut pos);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].path, "/home/u/half.com");

        // 没有完整行时游标为 0，代理从头读。
        std::fs::write(&path, "no newline yet").unwrap();
        let (empty, cursor) = snapshot_detections(&path);
        assert!(empty.is_empty());
        assert_eq!(cursor, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GUI 与后台代理共用同一个去重键，路径/病毒名任一不同都不能串。
    #[test]
    fn detection_key_is_shared_and_unambiguous() {
        let a = Detection {
            path: "/home/u/a".to_string(),
            virus: "X".to_string(),
        };
        let b = Detection {
            path: "/home/u/a".to_string(),
            virus: "Y".to_string(),
        };
        assert_ne!(a.key(), b.key());
        assert_eq!(a.key(), a.clone().key());
    }

    /// 同一文件一次 open 会被重复记录多行；去重窗口内只处理第一条。
    #[test]
    fn deduplicates_repeated_detections_within_window() {
        let mut seen = HashMap::new();
        let now = Instant::now();
        let key = "/home/u/Downloads/eicar.com|Eicar-Test-Signature";
        assert!(!is_duplicate_detection(&mut seen, key, now));
        assert!(is_duplicate_detection(&mut seen, key, now));
        assert!(is_duplicate_detection(
            &mut seen,
            key,
            now + Duration::from_secs(4)
        ));
        // 窗口外再次触发应当重新告警。
        assert!(!is_duplicate_detection(
            &mut seen,
            key,
            now + DETECTION_DEDUPE_WINDOW + Duration::from_millis(1)
        ));
        // 不同文件/病毒互不影响。
        let other = "/home/u/Downloads/other.com|Eicar-Test-Signature";
        assert!(!is_duplicate_detection(&mut seen, other, now));
    }

    #[test]
    fn clamonacc_conf_excludes_daemon_user_and_blocks_on_detection() {
        let conf = generate_clamonacc_conf(
            Path::new("/run/clamav/clamd.ctl"),
            "clamav",
            Path::new("/home/u/.local/share/CLV3000/quarantine"),
        );
        assert!(conf.contains("LocalSocket /run/clamav/clamd.ctl"));
        assert!(conf.contains("OnAccessExcludeUname clamav"));
        // 隔离区排除在扫描之外：刚移进去的阳性文件不该再触发一轮告警。
        assert!(conf.contains("OnAccessExcludePath /home/u/.local/share/CLV3000/quarantine"));
        // 真正的拦截：检测到即拒绝这次 open，而不是"告警 + 放行"。
        assert!(
            conf.contains("OnAccessPrevention yes"),
            "实时监控必须阻断访问，不能只告警: {conf}"
        );
        // clamonacc 与系统 clamd 的上限必须一致，否则大文件会被 clamd 静默跳过。
        assert!(conf.contains(&format!("OnAccessMaxFileSize {ON_ACCESS_MAX_FILE_SIZE}")));
        assert!(
            ON_ACCESS_MAX_FILE_SIZE.eq_ignore_ascii_case("100M"),
            "需求是单文件上限 100MB"
        );
        assert!(
            !conf.contains("VirusEvent"),
            "绝不能引入 root 执行命令的钩子"
        );
    }

    #[test]
    fn launch_args_use_clamonacc_watch_list_option() {
        let args = clamonacc_args(
            Path::new("/home/u/.config/CLV3000/clamonacc.conf"),
            Path::new("/home/u/.config/CLV3000/clamonacc.log"),
            Path::new("/home/u/.config/CLV3000/clamonacc-include.txt"),
            Path::new("/home/u/.config/CLV3000/clamonacc-exclude.txt"),
        );
        assert!(args.iter().any(|a| a == "--foreground"));
        assert!(args.iter().any(|a| a == "--fdpass"));
        assert!(
            args.iter()
                .any(|a| a == "--watch-list=/home/u/.config/CLV3000/clamonacc-include.txt"),
            "clamonacc 只认 --watch-list，--include-list 会被 optparse 拒绝: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.starts_with("--include-list")),
            "--include-list 不是 clamonacc 的合法选项: {args:?}"
        );
        assert!(
            args.iter()
                .any(|a| a == "--exclude-list=/home/u/.config/CLV3000/clamonacc-exclude.txt")
        );
    }

    #[test]
    fn status_summaries_are_non_empty() {
        for status in [
            Status::NotInstalled,
            Status::Unavailable("x".into()),
            Status::Off,
            Status::Starting,
            Status::Running { pid: 1 },
            Status::Degraded("x".into()),
            Status::Failed("x".into()),
        ] {
            assert!(!status.summary().is_empty());
        }
    }

    #[test]
    fn log_reader_waits_for_complete_lines() {
        let dir = std::env::temp_dir().join(format!("clv3000-logtest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clamonacc.log");
        // 前半行还没写完：这一轮不能解析出半条检出，也不能把游标推过去。
        std::fs::write(&path, "-> /home/u/Downloads/evil.exe: Win.Trojan.").unwrap();
        let mut pos = 0;
        assert!(read_new_detections(&path, &mut pos).is_empty());
        assert_eq!(pos, 0);
        // 补上剩余内容：下一轮读到完整检出。
        std::fs::write(
            &path,
            "-> /home/u/Downloads/evil.exe: Win.Trojan.X-1 FOUND\n",
        )
        .unwrap();
        let hits = read_new_detections(&path, &mut pos);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].virus, "Win.Trojan.X-1");
        // 读完不重复。
        assert!(read_new_detections(&path, &mut pos).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_authorization_failures_clear_authorization() {
        // 用户取消 polkit：应退回未授权，否则下次启动又弹密码框。
        assert!(failure_clears_authorization(
            "privileged command exited (exit status: 126) (authorization denied)"
        ));
        assert!(failure_clears_authorization(
            "Error executing command as another user: Not authorized"
        ));
        assert!(failure_clears_authorization(
            "Could not stop the on-access scanner. Authorization was denied."
        ));
        // 临时性失败不能清授权：clamd 还没起来、服务正在退避重试。
        assert!(!failure_clears_authorization(
            "The system ClamAV daemon is not running. Start clamav-daemon first."
        ));
        assert!(!failure_clears_authorization(
            "The real-time protection service is installed and starts automatically"
        ));
    }

    /// 挂载快照只收监听根下的挂载点；mount ID 参与比较，所以同一个挂载点
    /// 拔下再插回（路径不变、实例变了）也会被识别成变化。
    #[test]
    fn mount_snapshot_tracks_removable_mounts() {
        let text = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
35 22 8:17 / /media rw,relatime - ext4 /dev/sdb1 rw
36 35 8:33 / /media/user/USB\\040Stick rw,nosuid - vfat /dev/sdc1 rw
37 22 0:5 / /home rw,relatime - ext4 /dev/sda2 rw
";
        let watch = [PathBuf::from("/media")];
        let mounts = mounts_under(text, &watch, &[]);
        assert!(
            mounts
                .iter()
                .any(|(id, p)| *id == 35 && p == Path::new("/media")),
            "监听根本身的挂载实例也要记录"
        );
        assert!(
            mounts
                .iter()
                .any(|(id, p)| *id == 36 && p == Path::new("/media/user/USB Stick")),
            "挂载点里的 \\040 空格必须还原"
        );
        assert!(
            !mounts.iter().any(|(_, p)| p.starts_with("/home")),
            "监听根之外的挂载点不应进快照"
        );

        // 用户排除的目录即使有挂载也不记录。
        let excluded = mounts_under(text, &watch, &[PathBuf::from("/media/user/USB Stick")]);
        assert!(!excluded.iter().any(|(id, _)| *id == 36));

        // 同一个路径换了挂载实例（拔插）→ 快照不同。
        let reinserted = text.replace("36 35", "41 35");
        assert_ne!(mounts, mounts_under(&reinserted, &watch, &[]));
    }

    /// 退出交接依赖 worker 上报的游标：`poll()` 必须把 `Event::Cursor` 收进
    /// `log_cursor()`，否则 GUI 只能从头重读整份日志，把历史检出再处理一遍
    /// （典型症状：用户刚恢复的文件在退出瞬间又被隔离）。
    #[test]
    fn poll_records_worker_cursor() {
        let (cmd_tx, _cmd_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let mut m = RealtimeManager::with_events(cmd_tx, ev_rx);
        assert_eq!(m.log_cursor(), 0, "没有读到任何事件时游标为 0");

        ev_tx.send(Event::Cursor(4096)).unwrap();
        ev_tx.send(Event::Cursor(8192)).unwrap();
        let _ = m.poll();
        assert_eq!(m.log_cursor(), 8192, "以最后一次上报的偏移为准");
    }

    /// 引擎错误必须进入 `recent_errors`：同一路径的重复错误只保留一条，
    /// 不同路径的失败必须分别保留（否则一个刷日志的坏文件会把别的未扫描
    /// 文件挤掉）。旧实现把这些行全部丢弃，UI 完全看不到"没扫就放行"。
    #[test]
    fn poll_collects_engine_errors_per_path() {
        let (cmd_tx, _cmd_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let mut m = RealtimeManager::with_events(cmd_tx, ev_rx);
        let err = ErrorRecord {
            path: Some("/home/u/a.sh".to_string()),
            reason: "exec scan failed: timeout; allowed".to_string(),
            ts: 0,
        };
        ev_tx.send(Event::Error(err.clone())).unwrap();
        ev_tx.send(Event::Error(err.clone())).unwrap();
        let mut other = err.clone();
        other.path = Some("/home/u/b.sh".to_string());
        ev_tx.send(Event::Error(other)).unwrap();
        let _ = m.poll();
        assert_eq!(m.recent_errors().len(), 2, "不同路径必须分别保留");
        assert!(
            m.recent_errors()
                .iter()
                .any(|e| e.display() == "/home/u/a.sh: exec scan failed: timeout; allowed")
        );
    }

    /// 被忽略/排除的检出即使已经进入「最近检出」，也要能撤回并扣减计数，
    /// 否则设置页仍会把用户明确忽略的路径当成检出展示。
    #[test]
    fn forget_removes_recent_detection_and_count() {
        let mut m = RealtimeManager::new();
        let hit = Detection {
            path: "/home/u/Downloads/private/a.zip".to_string(),
            virus: "Eicar-Test-Signature".to_string(),
        };
        m.recent.insert(0, hit.clone());
        m.total_detections = 1;
        m.forget(&hit);
        assert!(m.recent().is_empty());
        assert_eq!(m.total_detections(), 0);
    }

    fn manager_with_fake_start(applied: Desired, started: MountSnapshot) -> RealtimeManager {
        let mut m = RealtimeManager::new();
        m.started_with = Some(applied);
        m.started_mounts = Some(started);
        m.last_mount_check = None;
        m
    }

    /// 监听目录的**顺序**不是行为差异：服务清单与配置里的目录只是排列不同时，
    /// 不能一直提示"需要重启"（否则用户会看到一个永远消不掉的 Apply）。
    #[test]
    fn needs_restart_ignores_path_order() {
        let cfg = RealtimeOptions {
            watch_paths: vec!["/usr".to_string(), "/etc".to_string()],
            exclude_paths: Vec::new(),
            ..RealtimeOptions::default()
        };
        let (watch, excludes) = configured_lists(&cfg);
        assert_eq!(watch.len(), 2, "测试前提：两个监听目录都存在");

        let mut reordered = watch.clone();
        reordered.reverse();
        let m = manager_with_fake_start(
            Desired {
                enabled: true,
                watch: reordered,
                excludes: excludes.clone(),
            },
            Vec::new(),
        );
        assert!(!m.needs_restart(&cfg), "同一组目录换个顺序不需要重启");

        let mut missing = watch;
        missing.pop();
        let m = manager_with_fake_start(
            Desired {
                enabled: true,
                watch: missing,
                excludes,
            },
            Vec::new(),
        );
        assert!(m.needs_restart(&cfg), "真的少了目录必须提示重启");
    }

    /// 挂载表改成按需刷新：`poll()`（每帧都会调）绝不能再读挂载表，否则
    /// "只在打开设置页时检查"就退化回后台轮询。
    #[test]
    fn poll_does_not_check_mounts() {
        let applied = Desired {
            enabled: true,
            watch: vec![PathBuf::from("/clv3000-no-such-root")],
            excludes: Vec::new(),
        };
        // 快照与当前实际挂载必然不同，但 poll 不该去算这个差异。
        let mut m = manager_with_fake_start(applied, vec![(1, PathBuf::from("/clv3000-gone"))]);
        let _ = m.poll();
        assert!(
            !m.mounts_changed(),
            "poll() 不允许后台轮询挂载表，只有 refresh_mounts() 会算"
        );
    }

    /// 显式刷新才比较快照；没在跑（没有下发给 clamonacc 的清单）时不报变更。
    #[test]
    fn refresh_mounts_compares_only_while_running() {
        let applied = Desired {
            enabled: true,
            watch: vec![PathBuf::from("/clv3000-no-such-root")],
            excludes: Vec::new(),
        };
        let mut m = manager_with_fake_start(applied, vec![(1, PathBuf::from("/clv3000-gone"))]);
        m.refresh_mounts();
        assert!(m.mounts_changed(), "启动后挂载布局变了必须提示重启");

        // 停止后 pending 状态清空；再刷新也不能凭旧快照报变更。
        m.request_stop();
        m.last_mount_check = None;
        m.refresh_mounts();
        assert!(!m.mounts_changed());
    }

    /// 焦点事件走强制刷新：限流窗口内也必须真的重读，否则"切回应用立刻发现
    /// 新插的盘"会退化成"等一秒再说"。
    #[test]
    fn forced_refresh_bypasses_throttle() {
        let applied = Desired {
            enabled: true,
            watch: vec![PathBuf::from("/clv3000-no-such-root")],
            excludes: Vec::new(),
        };
        let mut m = manager_with_fake_start(applied, vec![(1, PathBuf::from("/clv3000-gone"))]);
        m.refresh_mounts();
        assert!(m.mounts_changed());

        // 快照改成"和当前实际挂载一致"（该监听根下没有任何挂载）。
        m.started_mounts = Some(Vec::new());
        m.refresh_mounts();
        assert!(m.mounts_changed(), "限流内的普通刷新不应读表");
        m.refresh_mounts_now();
        assert!(!m.mounts_changed(), "强制刷新必须无视限流重算");
    }

    /// 引擎的超大文件跳过记录必须被解析成独立事件，不能混进检出、也不能
    /// 当成"干净"静默吞掉。
    #[test]
    fn reads_skip_records_separately_from_detections() {
        let dir = std::env::temp_dir().join(format!(
            "clv3000-skip-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("clamonacc.log");
        // 跳过记录只对**仍然存在**的文件有意义；同一份日志里再放一条早已
        // 删除的幽灵记录，必须被过滤掉。
        let big = dir.join("big.iso");
        std::fs::write(&big, b"x").unwrap();
        std::fs::write(
            &log,
            format!(
                "CLV3000-INFO watcher started\n\
                 CLV3000-SKIP {{\"path\":\"{}\",\"reason\":\"larger than 100 MB; not scanned\",\"ts\":{}}}\n\
                 CLV3000-SKIP {{\"path\":\"{}/gone.iso\",\"reason\":\"larger than 100 MB; not scanned\",\"ts\":{}}}\n\
                 CLV3000-SKIP {{\"path\":\"{}\",\"reason\":\"stale; not scanned\",\"ts\":1}}\n\
                 CLV3000-ERROR {{\"path\":\"<exec>\",\"reason\":\"exec scan failed: timed out; allowed\",\"ts\":{}}}\n\
                 CLV3000-ERROR {{\"path\":\"<batch>\",\"reason\":\"ancient failure\",\"ts\":1}}\n\
                 -> /home/u/evil.sh: Eicar-Test-Signature FOUND\n",
                big.display(),
                now_secs(),
                dir.display(),
                now_secs(),
                big.display(),
                now_secs(),
            ),
        )
        .unwrap();

        let mut pos = 0;
        let events = read_new_events(&log, &mut pos);
        assert_eq!(events.skips.len(), 1, "过期/幽灵跳过记录都要过滤");
        assert_eq!(events.skips[0].path, big.to_string_lossy());
        assert!(events.skips[0].reason.contains("100 MB"));
        assert_eq!(events.detections.len(), 1);
        assert_eq!(events.detections[0].path, "/home/u/evil.sh");
        // 引擎错误不能被 "CLV3000-" 前缀当成未知行丢掉；过期的要过滤。
        assert_eq!(events.errors.len(), 1);
        assert_eq!(events.errors[0].path.as_deref(), Some("<exec>"));
        assert!(events.errors[0].reason.contains("allowed"));
        assert_eq!(
            events.errors[0].display(),
            "<exec>: exec scan failed: timed out; allowed"
        );
        // 读完整个文件：游标停在末尾，重复读取不会重复上报。
        assert_eq!(pos, std::fs::metadata(&log).unwrap().len());
        assert!(read_new_events(&log, &mut pos).detections.is_empty());
        assert!(read_new_events(&log, &mut pos).skips.is_empty());
        assert!(read_new_events(&log, &mut pos).errors.is_empty());

        assert!(parse_skip("garbage").is_none());
        assert!(parse_skip("CLV3000-SKIP not json").is_none());
        assert!(parse_error("CLV3000-INFO nothing to see").is_none());
        assert!(parse_error("CLV3000-ERROR ").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
