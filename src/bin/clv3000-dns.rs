//! `clv3000-dns`：SecureNet 的 root 小服务。
//!
//! 由 systemd 以 root 常驻运行（`clv3000-dns serve`），用 osdns 持有系统 DNS
//! 的 lease；GUI 通过 `pkexec` 调 `set` 写入用户选择，并读取状态文件展示实际
//! 状态。安装/升级由 GUI 生成的 root 脚本完成（见 `src/dnsd.rs`）。

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = clv3000::dnsd::run_cli(&args) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
