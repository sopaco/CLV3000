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
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

/// 实时监控的对外状态（设置页/仪表盘展示用）。
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub path: String,
    pub virus: String,
}

/// worker → UI 的事件。
#[derive(Debug)]
enum Event {
    Status(Status),
    Detection(Detection),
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
    /// 累计检出次数（不随列表淘汰）。
    total_detections: usize,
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
            total_detections: 0,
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
    pub fn needs_restart(&self, cfg: &RealtimeOptions) -> bool {
        let Some(applied) = &self.started_with else {
            return false;
        };
        let (watch, excludes) = configured_lists(cfg);
        applied.watch != watch || applied.excludes != excludes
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
                Ok(Event::Detection(d)) => {
                    self.total_detections += 1;
                    self.recent.insert(0, d.clone());
                    self.recent.truncate(MAX_RECENT);
                    fresh.push(d);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        fresh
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

/// 实际下发给 clamonacc 的清单。
///
/// 应用重启后内存里的 `started_with` 已经丢了，但服务可能还在用上一次的配置
/// 运行。systemd 模式下从 `/etc/clv3000/*.txt` 读回真实清单，`needs_restart`
/// 才不会在用户改过目录后误报"已经生效"。
fn applied_lists(cfg: &RealtimeOptions) -> (Vec<PathBuf>, Vec<PathBuf>) {
    if crate::realtime_service::supported()
        && crate::realtime_service::query().is_active()
        && let (Some(watch), Some(excludes)) = (
            read_path_list(&paths::realtime_system_watch_list()),
            read_path_list(&paths::realtime_system_exclude_list()),
        )
    {
        return (watch, excludes);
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
    if !paths::clamonacc_available() || !paths::clamd_available() {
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

/// 渲染用的配置文本：只放 clamonacc 需要的键。
pub fn generate_clamonacc_conf(socket: &Path, clamd_user: &str) -> String {
    format!(
        "# Generated by CLV3000 — do not edit.\n\
         LocalSocket {socket}\n\
         OnAccessPrevention no\n\
         OnAccessExtraScanning yes\n\
         OnAccessExcludeRootUID yes\n\
         OnAccessExcludeUname {clamd_user}\n\
         OnAccessMaxFileSize 50M\n\
         OnAccessMaxThreads 8\n",
        socket = socket.display(),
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
                self.log_pos = file_len(&self.log_path);
                return Ok(());
            }
            if state.is_activating()
                && let Some(pid) = wait_for_service_pid(Duration::from_secs(6))
            {
                self.child = None;
                self.pid = Some(pid);
                self.log_pos = file_len(&self.log_path);
                return Ok(());
            }
            // 服务已经装好但当前没在跑（开机时 clamd 还没起来、进程刚退出正在
            // 退避重试等）：不要重走安装流程。重装需要 clamd socket，而且每次
            // 都会再弹一次 polkit 密码框。unit 由 systemd 按 RestartSec 继续
            // 重试，这里只报告可恢复的 Degraded，等 tick 发现恢复后自动转回
            // Running。用户也可以用设置页的「Restart protection」强制重装。
            if crate::realtime_service::installed() {
                // 旧日志里的检出不要重放，只从现在开始读。
                self.log_pos = file_len(&self.log_path);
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
        let clamonacc = absolute_program("clamonacc", paths::clamonacc_path())
            .ok_or_else(|| "clamonacc is not installed (clamav-daemon package).".to_string())?;
        let clamd_user = system_clamd_user().unwrap_or_else(|| "clamav".to_string());

        let watch = existing_dirs(watch);
        if watch.is_empty() {
            return Err(
                "None of the monitored folders exist. Add an existing folder in Settings."
                    .to_string(),
            );
        }
        let excludes = existing_dirs(excludes);

        // 升级前由 pkexec 拉起、现在还在跑的那个实例。传入安装脚本是为了避免
        // 同一时间存在两个 root 监听；脚本执行时会再确认 `/proc/<pid>/comm`。
        let legacy_pid = self.adopt_legacy().filter(|pid| Some(*pid) != state.pid());

        let conf = generate_clamonacc_conf(&socket, &clamd_user);
        let start_pos = file_len(&self.log_path);
        let script = crate::realtime_service::install_script(
            &clamonacc, &conf, &watch, &excludes, legacy_pid,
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
        if let Some(pid) = self.adopt_legacy() {
            self.pid = Some(pid);
            self.log_pos = file_len(&self.log_path);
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
            &generate_clamonacc_conf(&socket, &clamd_user),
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

    /// 若上次退出应用时旧式 pkexec 实例还在跑（pid 文件有效），返回它。
    /// 只认 `/proc/<pid>/comm == clamonacc`：PID 会被系统复用，仅凭"这个号码
    /// 还活着"就接管，可能会在停止时用 root 杀掉一个完全无关的进程。
    fn adopt_legacy(&mut self) -> Option<u32> {
        let pid_text = std::fs::read_to_string(paths::realtime_pid()).ok()?;
        let pid: u32 = pid_text.trim().parse().ok()?;
        if is_clamonacc_pid(pid) {
            Some(pid)
        } else {
            let _ = std::fs::remove_file(paths::realtime_pid());
            None
        }
    }

    /// 找到当前真正在跑的实例：优先 systemd 服务，其次旧式 pid 文件。
    fn adopt_running(&mut self) -> Option<u32> {
        if crate::realtime_service::supported()
            && let Some(pid) = crate::realtime_service::query().pid()
        {
            self.systemd = true;
            self.log_path = paths::realtime_system_log();
            self.pid = Some(pid);
            return Some(pid);
        }
        if let Some(pid) = self.adopt_legacy() {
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

        for d in read_new_detections(&self.log_path, &mut self.log_pos) {
            let _ = ev.send(Event::Detection(d));
        }
        None
    }

    fn tick_systemd(&mut self, ev: &Sender<Event>) -> Option<Status> {
        // 检出读取不受状态查询限流：日志是顺序文件，读完即可。
        for d in read_new_detections(&self.log_path, &mut self.log_pos) {
            let _ = ev.send(Event::Detection(d));
        }
        if self
            .last_service_check
            .is_some_and(|t| t.elapsed() < SERVICE_CHECK_INTERVAL)
        {
            return None;
        }
        self.last_service_check = Some(Instant::now());

        let state = crate::realtime_service::query();
        let status = match &state {
            crate::realtime_service::ServiceState::Active { pid } => {
                if self.pid != Some(*pid) {
                    self.pid = Some(*pid);
                    // systemd 重启过：跳过旧日志，只报新实例的检出。
                    self.log_pos = file_len(&self.log_path);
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

/// 读日志里自 `pos` 之后新增的内容，按行解析检出。
fn read_new_detections(path: &Path, pos: &mut u64) -> Vec<Detection> {
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len < *pos {
        // 日志被轮转/截断：从头读。
        *pos = 0;
    }
    if file.seek(SeekFrom::Start(*pos)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    // 只消费到最后一个完整行：clamonacc 写日志时可能刚好写到一半，把半行
    // 解析掉并跳过，会永久漏掉这条检出。路径也可能不是 UTF-8，所以按字节
    // 找换行、再做 lossy 解码（`pos` 始终是字节偏移）。
    let Some(end) = bytes.iter().rposition(|&b| b == b'\n') else {
        return Vec::new();
    };
    *pos += (end + 1) as u64;
    String::from_utf8_lossy(&bytes[..=end])
        .lines()
        .filter_map(parse_detection)
        .collect()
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
    }

    #[test]
    fn clamonacc_conf_excludes_daemon_user() {
        let conf = generate_clamonacc_conf(Path::new("/run/clamav/clamd.ctl"), "clamav");
        assert!(conf.contains("LocalSocket /run/clamav/clamd.ctl"));
        assert!(conf.contains("OnAccessExcludeUname clamav"));
        assert!(conf.contains("OnAccessPrevention no"));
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

    fn manager_with_fake_start(applied: Desired, started: MountSnapshot) -> RealtimeManager {
        let mut m = RealtimeManager::new();
        m.started_with = Some(applied);
        m.started_mounts = Some(started);
        m.last_mount_check = None;
        m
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
}
