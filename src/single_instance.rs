//! 单实例保护 + 跨进程请求转发。
//!
//! 在 `app_data_dir` 下绑定 Unix 域 socket `clv3000.sock`：
//! - 绑定成功即拿到锁；
//! - 若文件已存在，先尝试连一下——连得上说明上一个实例还活着（本实例应退出），
//!   连不上说明是崩溃残留的僵尸 socket，删掉重绑。
//!
//! 同一个 socket 也承担请求转发（`forward_scan_request` / `forward_show_request`）：
//! 第二个进程把扫描路径或 `__CLV3000_SHOW__` 魔数写进 socket，主实例的 accept
//! 循环收到后推进 `wakeup` 的全局队列并唤醒 UI。这样桌面文件管理器的「打开方式」
//! 与重复点击图标都能落到同一个实例上，而不是静默退出。

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

const SOCK_NAME: &str = "clv3000.sock";
/// Unix socket 上区分 `--show` 与 `--scan-path` 的魔数标记（不是合法路径）。
const SHOW_MARKER: &str = "__CLV3000_SHOW__";

/// 绑定成功后的监听 socket，长期保活。
static LISTENER: OnceLock<UnixListener> = OnceLock::new();
/// 本进程是否拥有 `clv3000.sock`（`acquire()` 绑定成功）。正常退出时据此清理，
/// 避免误删别的实例的 socket（开发调试的 `CLV3000_ALLOW_MULTIPLE_INSTANCES`）。
static OWNS_SOCKET: AtomicBool = AtomicBool::new(false);

fn sock_path() -> std::path::PathBuf {
    crate::paths::app_data_dir().join(SOCK_NAME)
}

/// 如果已经有一个实例在跑，返回 `false`（调用者应该直接退出并提示用户）。
pub fn acquire() -> bool {
    // 开发调试用：设置 `CLV3000_ALLOW_MULTIPLE_INSTANCES` 可绕过单实例锁，
    // 强制启一个新实例（方便对比/测试新构建，而不必先揪出旧实例）。
    if std::env::var_os("CLV3000_ALLOW_MULTIPLE_INSTANCES").is_some() {
        return true;
    }
    let dir = crate::paths::app_data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let sock = sock_path();

    match UnixListener::bind(&sock) {
        Ok(listener) => {
            let _ = LISTENER.set(listener);
            OWNS_SOCKET.store(true, Ordering::SeqCst);
            true
        }
        Err(_) => {
            // socket 文件已存在：连一下判断上一个实例是否还活着。
            if UnixStream::connect(&sock).is_ok() {
                return false; // 上一个实例还活着 → 本实例退出
            }
            // 连不上 = 僵尸 socket（崩溃残留）→ 删掉重绑一次。
            let _ = std::fs::remove_file(&sock);
            match UnixListener::bind(&sock) {
                Ok(listener) => {
                    let _ = LISTENER.set(listener);
                    OWNS_SOCKET.store(true, Ordering::SeqCst);
                    true
                }
                Err(_) => false,
            }
        }
    }
}

/// 主实例正常退出时删除 socket 文件。`main` 在 `run_native` 返回后调用。
///
/// 不删的话每次重开都要走一遍「bind 失败 → connect 探测 → 判定僵尸 → 删除重绑」；
/// 功能上没错，但在慢速磁盘/网络家目录上这段探测会明显拖慢启动，而且残留文件
/// 会让「到底还有没有实例在跑」这件事变得更难判断。
pub fn cleanup() {
    if OWNS_SOCKET.swap(false, Ordering::SeqCst) {
        let _ = std::fs::remove_file(sock_path());
    }
}

/// 副实例调用：单独发起一次连接，写入路径字节后关闭（关闭即 EOF，主实例的
/// accept 循环读到 EOF 就知道这条消息发完了）。
pub fn forward_scan_request(path: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(sock_path()) else {
        return false;
    };
    stream.write_all(path.to_string_lossy().as_bytes()).is_ok()
}

/// 副实例调用：经 Unix socket 发送 `--show` 魔数标记。
pub fn forward_show_request() -> bool {
    let Ok(mut stream) = UnixStream::connect(sock_path()) else {
        return false;
    };
    stream.write_all(SHOW_MARKER.as_bytes()).is_ok()
}

/// 主实例调用：从 `acquire()` 绑定好的监听 socket 起一个 accept 循环线程。
pub fn start_request_listeners() {
    let Some(listener) = LISTENER.get() else {
        return;
    };
    let Ok(listener) = listener.try_clone() else {
        return;
    };
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = String::new();
            if stream.read_to_string(&mut buf).is_ok() {
                let trimmed = buf.trim();
                if trimmed == SHOW_MARKER {
                    crate::wakeup::push_show_request();
                } else if !trimmed.is_empty() {
                    crate::wakeup::push_scan_request(std::path::PathBuf::from(trimmed));
                }
            }
        }
    });
}

/// 第二个实例启动且转发失败时调用：至少告诉用户「已经在运行」，避免静默退出
/// 让人误以为启动没生效、反复点到旧实例上。
pub fn notice_already_running() {
    eprintln!(
        "CLV3000 is already running. Run `clv3000 --show` to bring the existing window to front."
    );
}
