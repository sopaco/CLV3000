//! GUI 侧的代理客户端：发送 [`Request`]、订阅 [`AgentEvent`] 事件流。
//!
//! GUI 不直接执行任何 ClamAV 操作；所有动作都是一条 Unix socket 消息。代理
//! 不可达时发送会返回可展示的错误，UI 照常打开，不会崩。

use crate::agent::{AgentEvent, Request, Response};
use crate::config::RealtimeOptions;
use crate::paths;
use crate::scan::{ScanKind, ScanTrigger};
use serde_json;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

fn connect_stream(read_timeout: Option<Duration>) -> Result<UnixStream, String> {
    let stream = UnixStream::connect(paths::agent_socket())
        .map_err(|e| format!("CLV3000 background agent is not running ({e})"))?;
    let _ = stream.set_read_timeout(read_timeout);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    Ok(stream)
}

fn connect() -> Result<UnixStream, String> {
    connect_stream(Some(Duration::from_secs(5)))
}

/// 订阅是**长连接**：事件可能稀疏（空闲时几分钟没有一条），不能套用请求/响应
/// 的 5 秒读超时。否则读超时会被当成"代理断开"→ 触发重连，并让 GUI 把正在
/// 进行的扫描误判为中断。不设读超时，代理真正退出时 `read` 会返回 EOF。
fn connect_subscription() -> Result<UnixStream, String> {
    connect_stream(None)
}

/// 发一条请求并等待响应。订阅连接不走这里（见 [`subscribe`]）。
pub fn send(request: &Request) -> Result<Response, String> {
    if cfg!(test) {
        // UI 测试不能碰真实 socket/代理；返回 Ok 让纯渲染测试不进入错误态。
        return Ok(Response::Ok);
    }
    let mut stream = connect()?;
    let line = serde_json::to_string(request).map_err(|e| format!("encode request: {e}"))?;
    writeln!(stream, "{line}").map_err(|e| format!("send request: {e}"))?;
    stream.flush().map_err(|e| format!("send request: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader
        .read_line(&mut response)
        .map_err(|e| format!("read response: {e}"))?;
    if response.trim().is_empty() {
        return Err("agent closed the connection without a response".to_string());
    }
    serde_json::from_str(response.trim()).map_err(|e| format!("decode response: {e}"))
}

/// 订阅代理事件流。返回的 receiver 在 GUI 退出（receiver 被 drop）后，发送端
/// 会因 send 失败退出线程。
pub fn subscribe() -> Receiver<AgentEvent> {
    let (tx, rx) = channel();
    if cfg!(test) {
        return rx;
    }
    std::thread::Builder::new()
        .name("clv3000-agent-events".to_string())
        .spawn(move || {
            loop {
                let stream = match connect_subscription() {
                    Ok(stream) => stream,
                    Err(_) => {
                        // GUI 可能先于代理启动；每 2 秒重试，直到 GUI 退出。
                        if tx.send(AgentEvent::Disconnected).is_err() {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    }
                };
                let mut writer = match stream.try_clone() {
                    Ok(writer) => writer,
                    Err(_) => continue,
                };
                let subscribe = Request::Subscribe;
                let Ok(line) = serde_json::to_string(&subscribe) else {
                    continue;
                };
                if writeln!(writer, "{line}").is_err() || writer.flush().is_err() {
                    continue;
                }
                let reader = BufReader::new(stream);
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    let Ok(event) = serde_json::from_str::<AgentEvent>(line.trim()) else {
                        continue;
                    };
                    if tx.send(event).is_err() {
                        return;
                    }
                    // 代理事件可能在任何时刻到达（后台自动扫描、更新完成、
                    // 实时检出）。不唤醒的话 eframe 在闲置时会一直睡，事件要
                    // 等用户动鼠标才显示。
                    crate::wakeup::wake();
                }
                // 代理退出/重启：重新连接（Hello 会带来新状态）。
                if tx.send(AgentEvent::Disconnected).is_err() {
                    return;
                }
                crate::wakeup::wake();
                std::thread::sleep(Duration::from_secs(1));
            }
        })
        .ok();
    rx
}

/// 旧版本代理不认识新增的 AI 请求时，serde 会把 `unknown variant ...` 原样
/// 塞回响应。GUI 在这里做一次自愈：干净地关掉旧代理（supervisor 对正常退出
/// 也会退出），再从 GUI 同目录拉起新代理并重试一次。这样"升级了 GUI 但旧代理
/// 还在跑"不需要用户手动 kill 进程。
const STALE_AGENT_HINT: &str = "The background agent is an older build that does not support \
     AI audits. Update CLV3000 (or run the agent binary that matches this GUI) and try again.";

fn is_stale_agent_error(message: &str) -> bool {
    message.contains("unknown variant")
        && (message.contains("ProbeAi")
            || message.contains("StartAiAudit")
            || message.contains("CancelAiAudit"))
}

fn restart_stale_agent() -> Result<(), String> {
    if cfg!(test) {
        return Ok(());
    }
    // 旧代理支持 Shutdown；supervisor 在 worker 正常退出（exit 0）后会一起退出，
    // 不会把旧二进制再拉起来。
    let _ = send(&Request::Shutdown);
    let socket = paths::agent_socket();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !socket.exists() && !socket_bound() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // supervisor 退出与 flock 释放有一小段窗口；第一次 ensure 可能抢不到锁。
    ensure_running().or_else(|_| {
        std::thread::sleep(Duration::from_millis(800));
        ensure_running()
    })
}

/// 发送 AI 相关请求；遇到旧代理时自动重启并重试一次。
pub fn send_ai(request: &Request) -> Result<Response, String> {
    match send(request) {
        Ok(Response::Error(message)) | Ok(Response::Busy(message))
            if is_stale_agent_error(&message) =>
        {
            restart_stale_agent()?;
            match send(request) {
                Ok(Response::Error(message)) | Ok(Response::Busy(message))
                    if is_stale_agent_error(&message) =>
                {
                    Err(STALE_AGENT_HINT.to_string())
                }
                other => other,
            }
        }
        other => other,
    }
}

/// 确保代理在运行；没有就拉起同目录的 `clv3000-agent`。
///
/// 用 `--supervise` 启动监督进程：代理之后崩溃/被杀会被它自动拉起来（见
/// `supervisor.rs`）。若已有代理在跑，`supervisor` 会先等它退出再接管。
pub fn ensure_running() -> Result<(), String> {
    if cfg!(test) {
        return Ok(());
    }
    if ping() {
        return Ok(());
    }
    // socket 正被某个进程占着但不响应 ping（挂死/长请求）：再拉 supervisor
    // 也抢不到 socket，等它自己恢复或退出，别制造进程风暴。
    if socket_bound() {
        return Err("background agent is not responding".to_string());
    }
    let exe = paths::agent_exe_path();
    if !exe.is_file() {
        return Err(format!("background agent not found at {}", exe.display()));
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--supervise")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .current_dir("/");
    // setsid：与 GUI 的会话/进程组脱钩，GUI 退出后代理继续运行。
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| format!("failed to start {}: {e}", exe.display()))?;
    // 等 socket 就绪（supervisor 会拉起真正的代理，要读配置/起实时监控 manager）。
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if ping() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("background agent did not become ready".to_string())
}

/// 启动 GUI 侧看门狗：代理被同用户进程 kill、或 supervisor 自身也挂了时，
/// 只要 GUI 还在就能把防护拉回来。进程级只启动一次。
///
/// 这不是唯一恢复路径：autostart 会在下次登录用 supervisor 拉起；supervisor
/// 负责 GUI 关闭时的自动复活。两者叠加覆盖「GUI 开/关」两种场景。
pub fn start_watchdog() {
    if cfg!(test) {
        return;
    }
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("clv3000-watchdog".to_string())
            .spawn(|| {
                loop {
                    std::thread::sleep(Duration::from_secs(3));
                    if ping() {
                        continue;
                    }
                    // 代理不在了：尝试（重新）拉起 supervisor。它内部会先
                    // ping，避免和正在重启的实例互相竞争。
                    let _ = ensure_running();
                    crate::wakeup::wake();
                }
            });
    });
}

fn ping() -> bool {
    matches!(send(&Request::Ping), Ok(Response::Ok))
}

/// socket 是否被某个进程监听（不判断它是否响应）。
fn socket_bound() -> bool {
    UnixStream::connect(paths::agent_socket()).is_ok()
}

pub fn request_scan(
    kind: ScanKind,
    trigger: ScanTrigger,
    target: Option<PathBuf>,
    paths: Vec<PathBuf>,
) -> Result<(), String> {
    match send(&Request::StartScan {
        kind,
        trigger,
        target,
        paths,
    })? {
        Response::Ok => Ok(()),
        Response::Busy(msg) | Response::Error(msg) => Err(msg),
        Response::Status(_) => Ok(()),
    }
}

pub fn cancel_scan() {
    let _ = send(&Request::CancelScan);
}

/// 暂停/恢复当前扫描。
pub fn pause_scan(paused: bool) {
    let _ = send(&Request::PauseScan { paused });
}

pub fn update_database() -> Result<(), String> {
    match send(&Request::UpdateDatabase)? {
        Response::Ok => Ok(()),
        Response::Busy(msg) | Response::Error(msg) => Err(msg),
        Response::Status(_) => Ok(()),
    }
}

pub fn refresh_database_version() {
    let _ = send(&Request::RefreshDatabaseVersion);
}

pub fn realtime(
    action: crate::agent::RealtimeAction,
    options: &RealtimeOptions,
) -> Result<(), String> {
    match send(&Request::Realtime {
        action,
        options: options.clone(),
    })? {
        Response::Ok => Ok(()),
        Response::Busy(msg) | Response::Error(msg) => Err(msg),
        Response::Status(_) => Ok(()),
    }
}

/// 手动启动一次 AI 安全审计。未配置推理点时代理会返回可读的引导文案。
pub fn start_ai_audit() -> Result<(), String> {
    match send_ai(&Request::StartAiAudit)? {
        Response::Ok => Ok(()),
        Response::Busy(msg) | Response::Error(msg) => Err(msg),
        Response::Status(_) => Ok(()),
    }
}

pub fn cancel_ai_audit() {
    let _ = send(&Request::CancelAiAudit);
}

/// 设置页「Test connection」：结果通过 `AgentEvent::AiProbeResult` 异步返回。
pub fn probe_ai(config: clv3000_security_use::AiEngineConfig) -> Result<(), String> {
    match send_ai(&Request::ProbeAi { config })? {
        Response::Ok => Ok(()),
        Response::Busy(msg) | Response::Error(msg) => Err(msg),
        Response::Status(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_stale_agent_errors_for_new_ai_requests() {
        let probe = "bad request: unknown variant `ProbeAi`, expected one of `Ping`, `Status`";
        let start = "bad request: unknown variant `StartAiAudit`, expected one of `Ping`";
        assert!(is_stale_agent_error(probe));
        assert!(is_stale_agent_error(start));
        // 其它错误不能被误判成"旧代理"而触发重启。
        assert!(!is_stale_agent_error("AI analysis is not configured yet"));
        assert!(!is_stale_agent_error("unknown variant `Foo`"));
        assert!(!is_stale_agent_error(""));
    }
}
