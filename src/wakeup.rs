//! 事件驱动的 UI 唤醒：让 eframe/winit 事件循环在闲置时真正睡死，而不是靠
//! `request_repaint_after` 定时心跳硬撑。
//!
//! Linux 没有系统托盘，这里只保留跨进程请求通道：
//! - `SCAN_REQUESTS`：第二个实例通过 Unix socket 转发过来的 `--scan-path`。
//! - `SHOW_REQUESTS`：第二个实例转发过来的「显示主窗口」请求。
//!
//! 单实例的 accept 线程把请求推进队列后调用 `ping()`，通过当前注册的
//! `egui::Context` 调 `request_repaint()`，egui-winit 会把请求投递成 winit
//! user event，立刻唤醒事件循环跑一帧。UI 帧里再从队列 `try_recv` 消费。
//!
//! 用全局静态而不是 `App` 字段的原因：请求可能在 eframe 创建之前到达
//! （`main` 里先 `start_request_listeners`，再 `run_native`），先入队、后消费，
//! 不会因为会话尚未建立而丢失。

use egui::Context;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, mpsc};

/// 当前活跃的 `egui::Context`（每帧结束后的重绘请求都发给它）。
/// 会话建立时注册、销毁时清空；未注册时事件照样进队列，等下一会话的帧来消费。
static REPAINT_CTX: Mutex<Option<Context>> = Mutex::new(None);

// std mpsc 的 Receiver 不是 Sync，套一层 Mutex 才能放静态里；接收端只有 UI 线程
// 一个消费者，锁永远无竞争。
static SCAN_REQUESTS: OnceLock<(mpsc::Sender<PathBuf>, Mutex<mpsc::Receiver<PathBuf>>)> =
    OnceLock::new();
static SHOW_REQUESTS: OnceLock<(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>)> = OnceLock::new();

/// 建请求队列（幂等，重复调用直接返回）。必须在 `main` 开头、单实例监听线程启动之前调用。
pub fn init() {
    if SCAN_REQUESTS.get().is_some() {
        return;
    }
    let (scan_tx, scan_rx) = mpsc::channel();
    let _ = SCAN_REQUESTS.set((scan_tx, Mutex::new(scan_rx)));
    let (show_tx, show_rx) = mpsc::channel();
    let _ = SHOW_REQUESTS.set((show_tx, Mutex::new(show_rx)));
}

/// 唤醒 UI 跑一帧（若当前有注册中的 egui Context）。
/// 没有注册时静默丢弃唤醒——事件已在队列里，下个会话的第一帧会消费。
fn ping() {
    if let Some(ctx) = &*REPAINT_CTX.lock().unwrap() {
        ctx.request_repaint();
    }
}

/// 后台线程（例如代理事件订阅）有新数据时调用：唤醒 UI 立即取走。
/// 没有注册中的会话时静默丢弃，事件会在下一次帧里被读到。
pub fn wake() {
    ping();
}

/// 由 `App::new` 调用：注册当前 eframe 会话的 Context，之后事件才能唤醒它。
pub fn register_ctx(ctx: &Context) {
    *REPAINT_CTX.lock().unwrap() = Some(ctx.clone());
}

/// 由 `App::drop` 调用：会话结束，清掉 Context 槽位。
pub fn unregister_ctx() {
    *REPAINT_CTX.lock().unwrap() = None;
}

/// 由 `single_instance` 的 accept 线程调用：把收到的扫描请求推进队列并唤醒 UI。
pub fn push_scan_request(path: PathBuf) {
    if let Some((tx, _)) = SCAN_REQUESTS.get() {
        let _ = tx.send(path);
        ping();
    }
}

/// UI 帧里轮询转发过来的扫描请求。
pub fn scan_requests() -> &'static Mutex<mpsc::Receiver<PathBuf>> {
    &SCAN_REQUESTS.get().expect("wakeup::init not called").1
}

/// 由 `single_instance` 的 accept 线程调用：推进「显示主窗口」请求并唤醒 UI。
pub fn push_show_request() {
    if let Some((tx, _)) = SHOW_REQUESTS.get() {
        let _ = tx.send(());
        ping();
    }
}

/// UI 帧里轮询转发过来的 `--show` 请求。
pub fn show_requests() -> &'static Mutex<mpsc::Receiver<()>> {
    &SHOW_REQUESTS.get().expect("wakeup::init not called").1
}
