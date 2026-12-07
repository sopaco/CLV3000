//! `App` 结构体、资源管理与 `eframe::App` 实现。

use super::Page;
use super::core::AppCore;
use crate::sysmon::{self, ResourceSample, SysMonHandle};
use crate::theme::{self, colors};
use crate::widgets::Toast;
use eframe::egui;
use std::time::Duration;

pub struct App {
    pub(super) core: AppCore,
    pub(super) sysmon: Option<SysMonHandle>,
    pub(super) last_sample: ResourceSample,
    pub(super) toasts: Vec<Toast>,
    pub(super) app_icon_texture: Option<egui::TextureHandle>,
    pub(super) titlebar_icon_texture: Option<egui::TextureHandle>,
}

fn load_texture(
    ctx: &egui::Context,
    name: &str,
    (rgba, w, h): (Vec<u8>, u32, u32),
) -> egui::TextureHandle {
    let color_image = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    ctx.load_texture(name, color_image, egui::TextureOptions::LINEAR)
}

impl App {
    /// `ctx` 而不是 `CreationContext`：UI 不依赖 eframe 即可构造，
    /// egui_kittest 测试可以直接建 App 驱动 `run_logic`/`run_ui`（见 AGENTS.md
    /// 「UI 代码验证流程」）。`main.rs` 传 `&cc.egui_ctx`。
    ///
    /// `initial_scan` 来自 `--scan-path`：启动后直接切到全盘扫描页扫描该路径。
    pub fn new(ctx: &egui::Context, initial_scan: Option<std::path::PathBuf>) -> Self {
        theme::apply(ctx);
        crate::wakeup::register_ctx(ctx);

        let mut core = AppCore::new();
        if let Some(path) = initial_scan {
            core.page = Page::FullScan;
            core.full.start_path(path);
        }

        Self {
            core,
            sysmon: None,
            last_sample: ResourceSample::default(),
            toasts: Vec::new(),
            app_icon_texture: None,
            titlebar_icon_texture: None,
        }
    }

    pub(super) fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast::new(text));
    }

    pub(super) fn navigate(&mut self, page: Page) {
        self.core.page = page;
    }

    pub(super) fn ensure_ui_resources(&mut self, ctx: &egui::Context) {
        if self.sysmon.is_none() {
            self.sysmon = Some(sysmon::spawn(ctx.clone()));
        }
        if self.app_icon_texture.is_none() {
            const LOGO_DISPLAY_PT: f32 = 90.0;
            self.app_icon_texture = Some(load_texture(
                ctx,
                "app_icon",
                crate::icon_data::load_app_icon_for_display(
                    LOGO_DISPLAY_PT,
                    ctx.pixels_per_point(),
                ),
            ));
        }
        if self.titlebar_icon_texture.is_none() {
            self.titlebar_icon_texture = Some(load_texture(
                ctx,
                "titlebar_icon",
                crate::icon_data::load_tray_icon(64),
            ));
        }
    }

    pub(super) fn poll_background(&mut self, ctx: &egui::Context) {
        let toasts = self.core.poll_background(ctx);
        for msg in toasts {
            self.toast(msg);
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        crate::wakeup::unregister_ctx();
    }
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        colors::BG_APP.to_normalized_gamma_f32()
    }

    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.run_logic(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.run_ui(ui);
    }
}

impl App {
    /// 帧逻辑（排空 IPC 请求、更新后台状态），与 eframe 解耦，可在 egui_kittest 里驱动。
    pub(crate) fn run_logic(&mut self, ctx: &egui::Context) {
        self.poll_forwarded_requests(ctx);
        self.poll_background(ctx);

        if let Some(sysmon) = &self.sysmon
            && let Ok(sample) = sysmon.rx.try_recv()
        {
            self.last_sample = sample;
        }

        let scanning = self.core.quick.is_running() || self.core.full.is_running();
        let visible = ctx.input(|i| i.viewport().visible().unwrap_or(true));
        if scanning {
            ctx.request_repaint_after(Duration::from_millis(if visible { 250 } else { 500 }));
        }
        // 安装进行中持续重绘，及时把 apt 的日志刷到弹窗里。
        if self.core.virus_db.is_installing() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }

    /// 帧绘制（纯绘制，不碰 eframe 类型），可在 egui_kittest 里驱动。
    /// 测试驱动方式：`Harness::builder().build_ui(|ui| app.run_ui(ui))`。
    pub(crate) fn run_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();

        self.ensure_ui_resources(&ctx);
        self.toasts.retain(|t| !t.expired());

        if let Some(tex) = self.titlebar_icon_texture.clone() {
            super::chrome::title_bar(ui, &ctx, &tex);
        }

        egui::Panel::bottom("resource_bar")
            .exact_size(crate::widgets::RESOURCE_BAR_HEIGHT)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::default()
                    .fill(colors::BG_APP)
                    .inner_margin(egui::Margin::symmetric(20, 10)),
            )
            .show(ui, |ui| super::chrome::resource_bar(ui, self.last_sample));

        // 侧栏形态按窗口宽度自适应（宽窗口带文字，窄窗口纯图标保内容区）。
        let window_w = ctx.input(|i| i.viewport_rect()).width();
        let sidebar_w = super::chrome::sidebar_width(window_w);
        egui::Panel::left("sidebar")
            .exact_size(sidebar_w)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::default()
                    .fill(colors::BG_SIDEBAR)
                    // 侧栏内容左右各留 8px：导航行/版本号不贴着窗口边缘，
                    // active 行的左缘指示条才不会像被窗框裁掉一半。
                    .inner_margin(egui::Margin::symmetric(super::chrome::SIDEBAR_INSET, 0)),
            )
            .show(ui, |ui| super::chrome::sidebar(ui, &ctx, self));

        egui::CentralPanel::default()
            .frame(egui::Frame::default().fill(colors::BG_APP))
            .show(ui, |ui| {
                let page = self.core.page;
                match page {
                    Page::Dashboard => super::pages::dashboard_page(ui, &ctx, self),
                    Page::QuickScan => super::pages::quick_scan_page(ui, self),
                    Page::VirusDb => super::pages::virus_db_page(ui, self),
                    Page::FullScan => super::pages::full_scan_page(ui, self),
                    Page::Settings => super::settings::settings_page(ui, self),
                }
            });

        crate::widgets::show_toasts(&ctx, &self.toasts);
    }
}
