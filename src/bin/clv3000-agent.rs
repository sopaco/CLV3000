//! `clv3000-agent`：headless 常驻进程入口。
//!
//! 由 XDG autostart 在登录时拉起；GUI（`clv3000`）启动时如果发现它没在运行，
//! 也会补拉一次。它拥有全部 ClamAV 操作（扫描、病毒库更新、clamd/clamonacc
//! 生命周期、实时检出处置）与自动扫描/自动更新调度。
//!
//! 同一个二进制还承载**实时防护引擎**（`--rtwatch`）：由 systemd 以 root
//! 运行，使用 fanotify 拦截执行、异步批量扫描打开/写入的文件。见 `src/rtwatch.rs`。

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--rtwatch") {
        clv3000::agent::run_rtwatch(&args);
        return;
    }
    // 监督进程：拉起真正的代理并在其崩溃/被杀后自动重启（见 `supervisor.rs`）。
    if args.iter().any(|arg| arg == "--supervise") {
        clv3000::supervisor::run();
        return;
    }
    clv3000::agent::run();
}
