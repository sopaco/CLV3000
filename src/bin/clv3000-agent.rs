//! `clv3000-agent`：headless 常驻进程入口。
//!
//! 由 XDG autostart 在登录时拉起；GUI（`clv3000`）启动时如果发现它没在运行，
//! 也会补拉一次。它拥有全部 ClamAV 操作（扫描、病毒库更新、clamd/clamonacc
//! 生命周期、实时检出处置）与自动扫描/自动更新调度。

fn main() {
    clv3000::agent::run();
}
