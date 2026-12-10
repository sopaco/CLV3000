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
    /// 上一帧窗口是否有焦点：只在"无 → 有"的那一帧核对挂载表，检测插拔盘。
    pub(super) window_focused: bool,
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
            let config = core.config.clone();
            core.full.start_path(path, &config);
        }

        Self {
            core,
            sysmon: None,
            last_sample: ResourceSample::default(),
            toasts: Vec::new(),
            app_icon_texture: None,
            titlebar_icon_texture: None,
            // 首帧即视为"获得焦点"：应用刚起来时核对一次，成本只有一次读表。
            window_focused: false,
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
        // 设置页发起的原生目录选择可能在用户离开设置页之后才返回，所以在这里
        // 统一收口，而不是只在设置页渲染时轮询。
        super::settings::poll_pending_pick(self);
        let toasts = self.core.poll_background(ctx);
        for msg in toasts {
            self.toast(msg);
        }
    }

    /// 窗口重新拿到焦点时核对一次挂载表。
    ///
    /// "插上 U 盘 → 切回 CLV3000" 是最常见的顺序，此刻读一次
    /// `/proc/self/mountinfo` 最值；两种替代方案都不如它：
    /// - 定时轮询：应用空转时也在读，正是要去掉的东西；
    /// - 只在设置页检查：用户可能一直停在首页，看不到"新盘没被保护"的提示。
    ///
    /// 只在焦点**从无到有**的那一帧触发，聚焦期间不重复读。
    fn check_mounts_on_focus_gain(&mut self, ctx: &egui::Context) {
        // 平台不报焦点（`None`）时按"有焦点"处理：宁可多查一次，也不能在
        // 某些窗口管理器下永远不查。
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if focus_gain(self.window_focused, focused) {
            self.core.realtime.refresh_mounts_now();
        }
        self.window_focused = focused;
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // 关闭窗口不等于关闭实时防护：先把日志尾部的检出补处理掉，再把后续
        // 工作交给 headless 代理；systemd 的 clamonacc 继续拦截。
        self.core.shutdown();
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

/// 焦点变化是否需要核对挂载表：只有"无 → 有"那一帧需要。
///
/// 抽成纯函数是为了让"不能每帧都查"这条约束有可执行断言（见文件末尾测试），
/// 而不是散落在 `run_logic` 的 if 里。
fn focus_gain(was_focused: bool, focused: bool) -> bool {
    focused && !was_focused
}

impl App {
    /// 帧逻辑（排空 IPC 请求、更新后台状态），与 eframe 解耦，可在 egui_kittest 里驱动。
    pub(crate) fn run_logic(&mut self, ctx: &egui::Context) {
        self.poll_forwarded_requests(ctx);
        self.poll_background(ctx);
        self.check_mounts_on_focus_gain(ctx);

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
        // 实时监控的启动/停止在后台 worker 里异步完成（等 polkit 授权时可能拖几秒），
        // 状态变化要尽快刷到设置页。
        if matches!(
            self.core.realtime.status(),
            crate::realtime::Status::Starting | crate::realtime::Status::Degraded(_)
        ) {
            ctx.request_repaint_after(Duration::from_millis(300));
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
                    Page::History => super::pages::history_page(ui, self),
                    Page::Settings => super::settings::settings_page(ui, self),
                }
            });

        // 系统自检/安装引导画在所有页面之上：启动自检可能在任何页面弹出，
        // 用户也可能从首页或病毒库页打开它。
        super::pages::setup_modal(&ctx, self);

        crate::widgets::show_toasts(&ctx, &self.toasts);
    }
}

#[cfg(test)]
mod tests {
    use super::focus_gain;

    /// 挂载表检查必须由"焦点从无到有"触发；持续聚焦时每帧都读就等于把
    /// 定时轮询换个说法又加回来了。
    #[test]
    fn mount_check_triggers_only_on_focus_gain() {
        assert!(focus_gain(false, true), "获得焦点必须检查一次");
        assert!(!focus_gain(true, true), "持续聚焦不能每帧检查");
        assert!(!focus_gain(true, false), "失去焦点不需要检查");
        assert!(!focus_gain(false, false), "一直没焦点不需要检查");
    }
}
