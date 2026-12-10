//! 后台隔离代理（headless）：CLV3000 关闭后继续处理 clamonacc 日志。
//!
//! 为什么需要它：`clv3000-clamonacc.service` 由 systemd 托管，关闭 GUI 后
//! fanotify 的拒绝（`OnAccessPrevention yes`）继续生效——恶意文件打不开。但
//! "把文件移进隔离区"和"弹桌面通知"跑在 GUI 进程里，进程一退就停了。结果是
//! 文件虽然打不开，却仍然躺在原地、也没有告警，用户会以为实时防护"停了"。
//!
//! 做法：
//! 1. GUI 退出前把日志读到最后一个完整行，补处理游标之前还没处理过的检出；
//! 2. 以 `--realtime-agent --cursor=<字节偏移>` 拉起本模块的代理进程（`setsid`
//!    脱离 GUI 的会话/进程组）；
//! 3. 代理继续从游标读日志 → 隔离 → 桌面通知；
//! 4. 下次启动 GUI 时先请代理退出（[`stop_running`]），避免两个进程同时写
//!    `config.toml` 互相覆盖。
//!
//! 边界：只在**同一登录会话**内有效。注销/重启后代理随会话结束，但 systemd
//! 托管的 clamonacc 仍在拦截；下一次打开 CLV3000 会从头补读日志、补做隔离与
//! 通知（与代理接管前的行为一致）。
//!
//! 安全：不做任何提权操作，也绝不执行日志里的内容——日志行只当数据解析成
//! 路径 + 病毒名，隔离走与 GUI 相同的 `quarantine::quarantine_file`。

use crate::config::AppConfig;
use crate::paths;
use crate::realtime::{self, Detection};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

/// 子进程识别标记。必须在 `main` 的最前面检查：代理要在 GUI 的单实例锁之外
/// 运行，否则会被"已经在运行"直接挡掉。
pub const AGENT_FLAG: &str = "--realtime-agent";

/// 轮询间隔。日志是本地文件，0.7 秒足够及时，也不会让常驻代理空转烧 CPU。
const POLL_INTERVAL: Duration = Duration::from_millis(700);

/// 代理日志超过这个大小就在下次启动时清空（只记启动/退出/检出结果，正常情况
/// 长不到这么大）。
const MAX_AGENT_LOG: u64 = 256 * 1024;

/// 等待代理自行退出的上限；超时后退回 SIGTERM/SIGKILL。
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// 当前进程是不是被 GUI 以代理模式拉起的。
pub fn is_agent_invocation() -> bool {
    std::env::args().any(|arg| arg == AGENT_FLAG)
}

/// GUI 退出时是否要留下代理：实时防护开着，并且要么用户已授权、要么系统服务
/// 已经装好（开机由 systemd 启动，跟应用里的 `authorized` 标记无关）。
///
/// 第二种情况很重要：服务装好后重启机器，clamonacc 会在登录前就运行；此时
/// 即使 `config.toml` 里的 `authorized` 被重置为 `false`，拦截仍在生效，
/// 后台隔离也必须继续，否则用户会看到"文件打不开、但没人隔离也没告警"。
pub fn should_run(cfg: &crate::config::RealtimeOptions) -> bool {
    should_run_with(
        cfg,
        crate::realtime_service::supported() && crate::realtime_service::installed(),
    )
}

/// [`should_run`] 的纯决策部分：把"服务是否已安装"作为输入，便于单测（不依赖
/// 测试机是否真的装了 systemd unit）。
pub fn should_run_with(cfg: &crate::config::RealtimeOptions, service_installed: bool) -> bool {
    cfg.enabled && (cfg.authorized || service_installed)
}

/// GUI 退出时调用：拉起代理，从 `cursor` 字节偏移开始读日志。
///
/// 已经在跑一个代理时不重复拉起（重复启动会让两个进程从不同游标各处理一遍，
/// 产生重复通知）。正常流程里 GUI 启动时会先 [`stop_running`]，所以这里遇到
/// 存活代理只可能是上一次退出还没完成交接，交给它继续即可。
pub fn spawn(cursor: u64) {
    // 单元测试二进制的 `current_exe` 是测试 harness，不是 clv3000；误拉起的
    // 进程既不受管控也没有意义。测试一律不产生真实后台进程。
    if cfg!(test) {
        let _ = cursor;
        return;
    }
    if let Some(pid) = running_pid() {
        log(&format!(
            "agent already running (pid {pid}); not spawning another"
        ));
        return;
    }
    let _ = std::fs::remove_file(paths::realtime_agent_stop());
    truncate_log();
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg(AGENT_FLAG)
        .arg(format!("--cursor={cursor}"))
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // setsid：与 GUI 的会话/进程组脱钩。否则从终端启动的 GUI 退出时 SIGHUP
    // 会把代理一起带走，等于什么都没做。
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    match cmd.spawn() {
        Ok(child) => log(&format!("spawned agent pid {}", child.id())),
        Err(err) => log(&format!("failed to spawn agent: {err}")),
    }
}

/// GUI 启动时调用：请上次退出留下的代理结束，并等它真正退出。
///
/// 必须发生在 `AppConfig::load()` 之前：代理可能正在读改写 `config.toml`
/// （新增隔离记录），两边同时整文件保存会互相覆盖。
pub fn stop_running() {
    let pid_path = paths::realtime_agent_pid();
    let Some(pid) = running_pid() else {
        let _ = std::fs::remove_file(&pid_path);
        let _ = std::fs::remove_file(paths::realtime_agent_stop());
        return;
    };
    // 先礼后兵：写停止标记，代理每轮检查后自行收尾（会先把当前一批检出处理完）。
    let _ = std::fs::write(paths::realtime_agent_stop(), b"");
    if wait_for_exit(pid, STOP_TIMEOUT) {
        cleanup_state();
        return;
    }
    // 卡在系统调用里（例如网络盘上的隔离操作）不响应标记：同用户进程，直接发
    // 信号。SIGTERM 仍不走清理逻辑，但游标是内存态，最坏只丢"正在处理的这一条"，
    // 下次启动 GUI 会从头补读。
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    if !wait_for_exit(pid, Duration::from_secs(2)) {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = wait_for_exit(pid, Duration::from_secs(1));
    }
    cleanup_state();
}

/// 代理主循环（`main` 在识别到 [`AGENT_FLAG`] 后直接进入，不初始化 UI）。
pub fn run(start_cursor: u64) -> ! {
    set_process_name();
    let pid = std::process::id();
    let _ = std::fs::write(paths::realtime_agent_pid(), pid.to_string());
    truncate_log();
    log(&format!("agent started (pid {pid}, cursor {start_cursor})"));

    let mut cursor = start_cursor;
    let mut seen: HashMap<String, Instant> = HashMap::new();
    let mut cache = ConfigCache::default();
    let exit_reason = loop {
        if paths::realtime_agent_stop().exists() {
            break "stop requested";
        }
        let Some(cfg) = cache.get() else {
            // 配置暂时读不到（磁盘忙/权限抖动）：继续守着重试，不主动放弃保护。
            std::thread::sleep(POLL_INTERVAL);
            continue;
        };
        if !should_run(&cfg.realtime) {
            break "real-time protection is off";
        }
        let log_path = realtime::active_log_path();
        for hit in realtime::read_new_detections(&log_path, &mut cursor) {
            handle_detection(cfg, &hit, &mut seen);
        }
        std::thread::sleep(POLL_INTERVAL);
    };

    cleanup_state();
    log(&format!("agent exiting: {exit_reason}"));
    std::process::exit(0);
}

/// 处理一条后台检出：与 GUI 相同的过滤与处置顺序。
fn handle_detection(cfg: &AppConfig, hit: &Detection, seen: &mut HashMap<String, Instant>) {
    if realtime::is_duplicate_detection(seen, &hit.key(), Instant::now()) {
        return;
    }
    // 用户逐条忽略过的、或落在排除目录里的：后台同样不告警、不隔离。
    if cfg.suppresses_detection(&hit.path, &hit.virus) {
        return;
    }
    // 路径已经不存在：最常见的是 GUI 或上一个代理已经隔离/删除过；补读旧日志时
    // 会反复遇到，不能每次都说"隔离失败"。
    if std::fs::symlink_metadata(&hit.path).is_err() {
        return;
    }
    let shown = crate::notify::shorten_path(&hit.path);
    match crate::quarantine::quarantine_file(Path::new(&hit.path), &hit.virus) {
        Ok(entry) => {
            // 重新读一次配置再合并：代理运行期间用户可能已经重新打开/关闭过
            // CLV3000 并改了设置，不能拿启动时那份旧副本整文件覆盖回去。
            let mut fresh = AppConfig::load();
            fresh.add_quarantined(entry);
            let msg = format!("Blocked and quarantined: {shown} — {}", hit.virus);
            crate::notify::send("CLV3000 blocked a threat", &msg, true);
            log(&format!("quarantined {shown}: {}", hit.virus));
        }
        Err(err) => {
            let msg = format!(
                "Blocked but could not quarantine: {shown} — {} ({err})",
                hit.virus
            );
            crate::notify::send("CLV3000 blocked a threat", &msg, true);
            log(&format!("quarantine failed for {shown}: {err}"));
        }
    }
}

/// 只在文件真正变化时重新解析配置。代理每秒轮询日志，不能每轮都读 TOML。
#[derive(Default)]
struct ConfigCache {
    stamp: Option<(SystemTime, u64)>,
    config: Option<AppConfig>,
}

impl ConfigCache {
    fn get(&mut self) -> Option<&AppConfig> {
        let path = paths::config_file_path();
        if let Ok(meta) = std::fs::metadata(&path) {
            let stamp = (meta.modified().ok()?, meta.len());
            if self.stamp != Some(stamp) || self.config.is_none() {
                self.config = Some(AppConfig::load());
                self.stamp = Some(stamp);
            }
        } else if self.config.is_none() {
            // 配置还没落盘（极少见）：按默认配置判断，默认 `authorized = false`
            // 会让代理安静退出，而不是拿旧副本乱动文件。
            self.config = Some(AppConfig::load());
        }
        self.config.as_ref()
    }
}

/// 读取 pid 文件并确认它确实还是本程序的代理进程。
///
/// PID 会被系统复用：只凭"这个号码还活着"就发信号，可能杀掉一个完全无关的
/// 用户进程。`/proc/<pid>/cmdline` 里带 `--realtime-agent` 才算数。
fn running_pid() -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(paths::realtime_agent_pid())
        .ok()?
        .trim()
        .parse()
        .ok()?;
    is_agent_pid(pid).then_some(pid)
}

fn is_agent_pid(pid: u32) -> bool {
    let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    bytes
        .split(|byte| *byte == 0)
        .any(|arg| arg == AGENT_FLAG.as_bytes())
}

/// 把进程名改成 `clv3000-agent`，避免和前台 GUI 在 `ps`/`pgrep -x clv3000`
/// 里混在一起。只影响显示名，`/proc/<pid>/cmdline` 仍带 `--realtime-agent`
/// （[`is_agent_pid`] 依赖后者）。
fn set_process_name() {
    const NAME: &std::ffi::CStr = c"clv3000-agent";
    unsafe {
        libc::prctl(libc::PR_SET_NAME, NAME.as_ptr(), 0, 0, 0);
    }
}

fn wait_for_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_agent_pid(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !is_agent_pid(pid)
}

fn cleanup_state() {
    let _ = std::fs::remove_file(paths::realtime_agent_pid());
    let _ = std::fs::remove_file(paths::realtime_agent_stop());
}

fn truncate_log() {
    let path = paths::realtime_agent_log();
    if std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0) > MAX_AGENT_LOG {
        let _ = std::fs::write(&path, b"");
    }
}

/// 代理自己的诊断日志。写入失败一律忽略：日志不该影响隔离主流程。
fn log(message: &str) {
    let dir = paths::app_data_dir();
    paths::ensure_dir(&dir);
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths::realtime_agent_log())
    else {
        return;
    };
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = writeln!(file, "{secs} {message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RealtimeOptions;

    /// 退出时必须留下代理的条件：实时防护开着，并且用户已授权或系统服务已装好。
    /// 关掉实时防护后再退出，不该有一个后台进程继续读日志、动文件。
    #[test]
    fn agent_runs_only_for_active_protection() {
        let cfg = RealtimeOptions {
            enabled: true,
            authorized: false,
            ..Default::default()
        };
        assert!(
            !should_run_with(&cfg, false),
            "未授权且服务未安装：不该拉起后台代理"
        );
        assert!(
            should_run_with(&cfg, true),
            "服务已安装（开机会自动运行）时必须接管隔离"
        );

        let mut authorized = cfg.clone();
        authorized.authorized = true;
        assert!(should_run_with(&authorized, false));

        let mut disabled = authorized.clone();
        disabled.enabled = false;
        assert!(
            !should_run_with(&disabled, true),
            "用户关闭实时防护后退出不该留下代理"
        );
    }

    /// 无法读取/不可能是代理的 pid 必须返回 false（不能因为"号码存在"就误杀
    /// 一个无关进程）。
    #[test]
    fn invalid_pids_are_not_agents() {
        assert!(!is_agent_pid(0));
        assert!(!is_agent_pid(u32::MAX));
    }

    /// 通知里的路径截断只保留尾部；短路径原样返回。
    #[test]
    fn notification_path_is_shortened() {
        assert_eq!(crate::notify::shorten_path("/a/b"), "/a/b");
        let long = format!("/home/u/{}", "x".repeat(120));
        let short = crate::notify::shorten_path(&long);
        assert!(short.starts_with('…'));
        assert!(short.chars().count() <= 60);
        assert!(short.ends_with("xxx"));
    }
}
