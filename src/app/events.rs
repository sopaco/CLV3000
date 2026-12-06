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
            // `Focus` 在 X11 上有效；Wayland 下合成器可能忽略它（协议限制），
            // 此时至少保证窗口不是最小化/隐藏状态。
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
        self.core.full.start_path(path);
    }
}
