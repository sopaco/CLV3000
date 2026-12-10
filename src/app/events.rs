//! 跨进程请求轮询：`--scan-path` / `--show` 由单实例转发线程写入
//! `wakeup` 的全局队列后，在这里被 UI 帧消费。
//!
//! Linux 没有托盘，窗口始终可见，因此「显示窗口」退化成「把窗口叫到前台」；
//! 扫描请求则直接切到全盘扫描页开始扫描。

use super::Page;
use super::app_shell::App;
use eframe::egui;
use egui::ViewportCommand;

impl App {
    /// 排空转发过来的扫描/显示请求。`ctx` 用于把窗口提到前台。
    pub(super) fn poll_forwarded_requests(&mut self, ctx: &egui::Context) {
        let mut got_request = false;

        while let Ok(path) = crate::wakeup::scan_requests().lock().unwrap().try_recv() {
            got_request = true;
            self.begin_path_scan(path);
        }

        while crate::wakeup::show_requests()
            .lock()
            .unwrap()
            .try_recv()
            .is_ok()
        {
            got_request = true;
        }

        if got_request {
            // 先把窗口从最小化/隐藏状态拉回来，再请求焦点。
            //
            // 只发 `Focus` 不够：Wayland 下合成器可能忽略焦点请求（协议限制），
            // 而且窗口若被最小化，`Focus` 也不会把它恢复——第二次启动就表现为
            // 「新进程转发完立刻退出，但老窗口仍然不出现」。
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            ctx.request_repaint();
        }
    }

    fn begin_path_scan(&mut self, path: std::path::PathBuf) {
        if self.core.any_scan_running() {
            self.toast("Finish the current scan before starting another");
            return;
        }
        self.core.page = Page::FullScan;
        let config = self.core.config.clone();
        self.core.full.start_path(path, &config);
    }
}
