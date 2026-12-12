//! 代理存活保障（P0-2）：`clv3000-agent --supervise` 的守护/自动复活逻辑。
//!
//! 背景：用户级 `clv3000-agent` 不在 systemd 下，被 `kill` 之后不会自动回来；
//! 以前只有「下次登录 autostart」或「GUI 主动 ensure_running」两条恢复路径。
//! 这里引入一个极轻量的监督进程：
//!
//! - 由 XDG autostart / GUI 的 `ensure_running` 以 `--supervise` 拉起；
//! - 用 `flock` 保证全机只有一个 supervisor；
//! - 循环 spawn 真正的代理（无参数）；代理因信号/崩溃退出就按退避策略重启；
//! - 代理**正常退出**（退出码 0，例如 IPC `Shutdown`、或已有实例占用 socket）
//!   时 supervisor 也退出，不做无意义的重启；
//! - 短时间连续崩溃超过阈值就放弃，避免配置损坏时形成重启风暴。
//!
//! 边界：`SIGKILL` 两个进程（supervisor + worker）或 root 操作仍然能停掉防护。
//! 这是用户态监督进程的固有上限；真正的抗 root 需要内核态组件。

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// 崩溃重启的最小退避。
const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// 崩溃重启的最大退避。
const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// 一次运行超过这个时长视为「稳定」，重置连续崩溃计数。
const STABLE_AFTER: Duration = Duration::from_secs(60);
/// 连续快速崩溃超过这个次数就放弃（大概率是配置/环境坏了，重启也没用）。
const MAX_FAST_FAILURES: u32 = 8;

/// 监督进程入口。由 `clv3000-agent --supervise` 调用。
pub fn run() {
    // 单测二进制不能真的 spawn 进程或抢锁。
    if cfg!(test) {
        return;
    }
    let Some(_lock) = acquire_lock() else {
        crate::agent::log("another supervisor is already running; exiting");
        return;
    };

    // 已有代理在跑（例如升级前直接启动的旧进程）：先等它退出再接管，
    // 避免立刻拉一个会和它抢 socket 的 worker。
    //
    // `socket_held` 覆盖「进程还占着 socket 但不响应 ping」的病态情况（挂死、
    // 正在处理长请求）。这种时候反复拉起 worker 只会得到「绑定失败 → 正常
    // 退出」，形成无意义的重启风暴；等 socket 真正空出来再接管更安全。
    while agent_alive() || socket_held() {
        std::thread::sleep(Duration::from_secs(2));
    }

    let Ok(exe) = std::env::current_exe() else {
        crate::agent::log("supervisor cannot resolve its own executable");
        return;
    };
    crate::agent::log(&format!("supervisor started (pid {})", std::process::id()));

    let mut policy = RestartPolicy::default();
    loop {
        let started = Instant::now();
        let mut cmd = Command::new(&exe);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .current_dir("/");
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                crate::agent::log(&format!("supervisor could not spawn the agent: {err}"));
                return;
            }
        };

        let clean = child.wait().map(|status| status.success()).unwrap_or(false);
        match policy.on_exit(clean, started.elapsed()) {
            Decision::Stop => {
                crate::agent::log("supervisor stopping");
                break;
            }
            Decision::RestartAfter(delay) => {
                crate::agent::log(&format!(
                    "agent exited unexpectedly; restarting in {}s",
                    delay.as_secs()
                ));
                std::thread::sleep(delay);
            }
        }
    }
}

/// 重启决策。抽成纯函数便于单测。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Stop,
    RestartAfter(Duration),
}

#[derive(Debug, Default)]
struct RestartPolicy {
    fast_failures: u32,
}

impl RestartPolicy {
    /// 每次 worker 退出后调用。`clean` = 退出码 0（正常退出），`ran_for` =
    /// 本次 worker 存活时长。
    fn on_exit(&mut self, clean: bool, ran_for: Duration) -> Decision {
        if clean {
            return Decision::Stop;
        }
        if ran_for >= STABLE_AFTER {
            self.fast_failures = 0;
        }
        self.fast_failures = self.fast_failures.saturating_add(1);
        if self.fast_failures > MAX_FAST_FAILURES {
            return Decision::Stop;
        }
        // 指数退避：1s, 2s, 4s, 8s, 10s, 10s...
        let exp = (self.fast_failures - 1).min(5);
        let secs = (1u64 << exp)
            .max(MIN_BACKOFF.as_secs())
            .min(MAX_BACKOFF.as_secs());
        Decision::RestartAfter(Duration::from_secs(secs))
    }
}

/// supervisor 单实例锁：`flock(LOCK_EX | LOCK_NB)`，拿不到就说明已有 supervisor。
fn acquire_lock() -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;

    crate::paths::ensure_dir(&crate::paths::app_data_dir());
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(crate::paths::supervisor_lock())
        .ok()?;
    // SAFETY: file 在返回后由调用方持有，flock 只操作其 fd。
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 { Some(file) } else { None }
}

fn agent_alive() -> bool {
    matches!(
        crate::agent_client::send(&crate::agent::Request::Ping),
        Ok(crate::agent::Response::Ok)
    )
}

/// socket 是否被某个进程监听（不判断它是否响应）。用于区分「没有代理」和
/// 「代理在，但 ping 没回」——后者不该再拉新 worker。
fn socket_held() -> bool {
    std::os::unix::net::UnixStream::connect(crate::paths::agent_socket()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_exit_stops_the_supervisor() {
        let mut policy = RestartPolicy::default();
        assert_eq!(policy.on_exit(true, Duration::from_secs(1)), Decision::Stop);
    }

    #[test]
    fn crash_restarts_with_capped_exponential_backoff() {
        let mut policy = RestartPolicy::default();
        let delays: Vec<u64> = (0..6)
            .map(|_| match policy.on_exit(false, Duration::from_secs(1)) {
                Decision::RestartAfter(d) => d.as_secs(),
                Decision::Stop => panic!("should not stop yet"),
            })
            .collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 10, 10]);
    }

    #[test]
    fn stable_run_resets_the_failure_budget() {
        let mut policy = RestartPolicy::default();
        for _ in 0..MAX_FAST_FAILURES {
            assert!(matches!(
                policy.on_exit(false, Duration::from_secs(1)),
                Decision::RestartAfter(_)
            ));
        }
        // 一次长时间运行把计数器清零，之后还能继续重启。
        assert_eq!(
            policy.on_exit(false, STABLE_AFTER + Duration::from_secs(1)),
            Decision::RestartAfter(Duration::from_secs(1))
        );
    }

    #[test]
    fn gives_up_after_too_many_fast_failures() {
        let mut policy = RestartPolicy::default();
        for _ in 0..MAX_FAST_FAILURES {
            let _ = policy.on_exit(false, Duration::from_secs(1));
        }
        assert_eq!(
            policy.on_exit(false, Duration::from_secs(1)),
            Decision::Stop
        );
    }
}
