//! `App` 结构体、资源管理与 `eframe::App` 实现。

use super::Page;
use super::core::AppCore;
use crate::icons;
use crate::sysmon::{self, ResourceSample, SysMonHandle};
use crate::theme::{self, colors};
use crate::widgets::{self, Toast};
use eframe::egui;
use std::time::{Duration, Instant};

/// 窗口尺寸/最大化状态的落盘节流：拖动缩放时每帧都会变，不能每帧写 config。
const WINDOW_SAVE_INTERVAL: Duration = Duration::from_secs(2);

pub struct App {
    pub(super) core: AppCore,
    pub(super) sysmon: Option<SysMonHandle>,
    pub(super) last_sample: ResourceSample,
    pub(super) toasts: Vec<Toast>,
    pub(super) app_icon_texture: Option<egui::TextureHandle>,
    pub(super) titlebar_icon_texture: Option<egui::TextureHandle>,
    /// 上一帧窗口是否有焦点：只在"无 → 有"的那一帧核对挂载表，检测插拔盘。
    pub(super) window_focused: bool,
    /// 关闭窗口前是否弹出"实时防护未开启"提示（用户点了关闭按钮）。
    pub(super) close_prompt_open: bool,
    /// 用户已经确认"仍然关闭"：`close_requested` 的拦截逻辑据此放行。
    allow_close: bool,
    /// 最近一次观察到的窗口尺寸/最大化状态（退出时兜底落盘用）。
    window_last: Option<([f32; 2], bool)>,
    window_saved_at: Instant,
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
            close_prompt_open: false,
            allow_close: false,
            window_last: None,
            window_saved_at: Instant::now() - WINDOW_SAVE_INTERVAL,
        }
    }

    /// 用户显式授权实时防护：这次点击就是一次授权（之后启动应用可以静默拉起，
    /// 不必每次再弹 polkit 密码框），并立即请求代理启动。
    pub(super) fn enable_realtime(&mut self) {
        self.core.config.realtime.authorized = true;
        self.core.config.setup.realtime_prompt_dismissed = true;
        self.core.config.save();
        self.core.realtime.request_start(&self.core.config.realtime);
        self.toast("Starting real-time protection…");
    }

    /// 关闭窗口前是否需要提醒"现在关掉就没有实时防护"。
    ///
    /// 用户主动关掉实时防护（`enabled = false`）或系统没装守护进程时不唠叨；
    /// 配置开着但还没授权/启动失败/服务掉线时才提醒——这正是用户以为"开着"
    /// 但实际没受保护的情形。
    fn realtime_off_at_close(&self) -> bool {
        use crate::realtime::Status;
        if !self.core.config.realtime.enabled {
            return false;
        }
        match self.core.realtime.status() {
            Status::Running { .. } | Status::Starting | Status::NotInstalled => false,
            Status::Off | Status::Degraded(_) | Status::Failed(_) | Status::Unavailable(_) => true,
        }
    }

    /// 用户点关闭：防护正常时直接退出；否则先给出一个明确的提醒与授权入口。
    fn request_close(&mut self, ctx: &egui::Context) {
        if self.realtime_off_at_close() {
            self.close_prompt_open = true;
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// 记录窗口尺寸/最大化状态并落盘（拖动缩放时节流，最大化切换立即保存）。
    fn persist_window(&mut self, ctx: &egui::Context) {
        let (size, maximized) = ctx.input(|i| {
            let vp = i.viewport();
            (
                vp.inner_rect.map(|r| [r.width(), r.height()]),
                vp.maximized.unwrap_or(false),
            )
        });
        let Some(size) = size else {
            return;
        };
        self.window_last = Some((size, maximized));
        let cfg = &self.core.config.window;
        let changed = cfg.maximized != maximized
            || (!maximized
                && ((cfg.size[0] - size[0]).abs() > 1.0 || (cfg.size[1] - size[1]).abs() > 1.0));
        if !changed {
            return;
        }
        // 最大化切换是离散动作，立即落盘；普通缩放等用户停手（节流窗口）。
        let maximize_changed = cfg.maximized != maximized;
        if !maximize_changed && self.window_saved_at.elapsed() < WINDOW_SAVE_INTERVAL {
            return;
        }
        // 最大化时 inner_rect 是全屏尺寸：不能拿它覆盖"还原后"的窗口大小。
        if !maximized {
            self.core.config.window.size = size;
        }
        self.core.config.window.maximized = maximized;
        self.core.config.save();
        self.window_saved_at = Instant::now();
    }

    fn close_prompt(&mut self, ctx: &egui::Context) {
        if !self.close_prompt_open {
            return;
        }
        let mut close = false;
        let mut enable_and_close = false;

        // 用 Modal 而不是固定尺寸的 Window：旧实现把窗口钉死 440×230，
        // 内容比窗口高，按钮会被画到窗框外面（看起来像"背景透明、布局错乱"）。
        // Modal 按内容自适应高度，并自带遮罩、挡住背景交互。
        let modal = egui::Modal::new(egui::Id::new("close_prompt"))
            .backdrop_color(egui::Color32::from_black_alpha(120))
            .frame(
                egui::Frame::default()
                    .fill(colors::BG_CARD)
                    .stroke(egui::Stroke::new(1.0, colors::AMBER))
                    .corner_radius(crate::theme::radius::LG)
                    .inner_margin(egui::Margin::same(24)),
            )
            .show(ctx, |ui| {
                // 定宽保证说明在 400px 处换行；高度由内容自然撑开。
                ui.set_width(400.0);
                widgets::bold_label(
                    ui,
                    "Real-time protection is not active",
                    17.0,
                    colors::TEXT_PRIMARY,
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "Closing CLV3000 will leave files unchecked as they open. Your existing \
                         scans and settings are kept — only on-access protection is off.",
                    )
                    .color(colors::TEXT_SECONDARY),
                );
                ui.add_space(18.0);
                if widgets::primary_button(ui, "Enable protection and close", |p, r, s| {
                    icons::shield(p, r, s, None)
                }) {
                    enable_and_close = true;
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if widgets::ghost_button(ui, "Close anyway", true) {
                        close = true;
                    }
                    ui.add_space(10.0);
                    if widgets::ghost_button(ui, "Keep CLV3000 open", false) {
                        self.close_prompt_open = false;
                    }
                });
            });

        // 点遮罩或按 Esc 视同"继续使用"；程序内直接 Close 不算取消。
        if modal.should_close() {
            self.close_prompt_open = false;
        }

        if enable_and_close {
            self.enable_realtime();
            self.allow_close = true;
            close = true;
        }
        if close {
            self.close_prompt_open = false;
            self.allow_close = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    pub(super) fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast::new(text));
    }

    pub(super) fn navigate(&mut self, page: Page) {
        self.core.page = page;
        // SecureNet 不保存开关：每次进入页面都以系统实际 DNS 为准，
        // 避免网络管理器把配置改回去后界面还显示"已开启"。
        if page == Page::SecureNet {
            self.core.securenet.refresh();
        }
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
        // 关闭窗口不等于关闭防护：实时监控、定时扫描、自动更新都归常驻代理，
        // GUI 退出只是断开事件流。这里只需要注销重绘上下文。
        // 退出前把最后一次观察到的窗口尺寸补存一次（节流窗口内可能还没落盘）。
        if let Some((size, maximized)) = self.window_last {
            let cfg = &self.core.config.window;
            let dirty = cfg.maximized != maximized
                || (!maximized
                    && ((cfg.size[0] - size[0]).abs() > 1.0
                        || (cfg.size[1] - size[1]).abs() > 1.0));
            if dirty {
                if !maximized {
                    self.core.config.window.size = size;
                }
                self.core.config.window.maximized = maximized;
                self.core.config.save();
            }
        }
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
        // SecureNet 页开着时跟随 DNS 服务的实时状态：VPN/DHCP 换掉 DNS 后，
        // 界面必须显示"部分生效/失败"，不能停在进入页面时的快照。
        if self.core.page == Page::SecureNet {
            self.core.securenet.tick();
            ctx.request_repaint_after(crate::app::core::REFRESH_INTERVAL);
        }
        // 安装进行中持续重绘，及时把 apt 的日志刷到弹窗里。
        if self.core.virus_db.is_installing() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }

        // 允许用户缩放/最大化窗口后，把尺寸记下来，下次启动还原。
        self.persist_window(ctx);

        // 窗口管理器/Alt+F4 的关闭请求也要经过"防护是否在运行"的确认：
        // 自绘标题栏的关闭按钮已走 `request_close`，但 WM 的关闭不经过它。
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            if self.realtime_off_at_close() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.close_prompt_open = true;
            } else {
                self.allow_close = true;
            }
        }
    }

    /// 帧绘制（纯绘制，不碰 eframe 类型），可在 egui_kittest 里驱动。
    /// 测试驱动方式：`Harness::builder().build_ui(|ui| app.run_ui(ui))`。
    pub(crate) fn run_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();

        self.ensure_ui_resources(&ctx);
        self.toasts.retain(|t| !t.expired());

        let close_clicked = if let Some(tex) = self.titlebar_icon_texture.clone() {
            super::chrome::title_bar(ui, &ctx, &tex)
        } else {
            false
        };
        if close_clicked {
            self.request_close(&ctx);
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
                    Page::SecureNet => super::pages::securenet_page(ui, self),
                    Page::QuickScan => super::pages::quick_scan_page(ui, self),
                    Page::VirusDb => super::pages::virus_db_page(ui, self),
                    Page::AiAudit => super::pages::ai_audit_page(ui, self),
                    Page::FullScan => super::pages::full_scan_page(ui, self),
                    Page::History => super::pages::history_page(ui, self),
                    Page::Settings => super::settings::settings_page(ui, self),
                }
            });

        // 系统自检/安装引导画在所有页面之上：启动自检可能在任何页面弹出，
        // 用户也可能从首页或病毒库页打开它。
        super::pages::setup_modal(&ctx, self);

        // 关闭前提提醒：实时防护没在运行时，关窗会让机器失去按访问防护。
        self.close_prompt(&ctx);

        // 无边框窗口没有系统缩放手柄：在四边/四角叠一层透明的拖拽热区，
        // 拖动时交给窗口管理器做真正的 resize。
        super::chrome::resize_grips(&ctx);

        crate::widgets::show_toasts(&ctx, &self.toasts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt_harness() -> egui_kittest::Harness<'static, Option<App>> {
        let mut harness = egui_kittest::Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.close_prompt_open = true;
                        app
                    });
                    app.close_prompt(ui.ctx());
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();
        harness
    }

    /// 退出提醒的三个动作必须完整可见且互不重叠。旧实现把窗口钉死
    /// 440×230，内容比窗口高，按钮被画到窗框外（看起来背景透明、布局错乱）。
    #[test]
    fn close_prompt_actions_are_fully_visible() {
        use egui_kittest::kittest::Queryable;

        let harness = prompt_harness();
        let screen = harness.ctx.input(|i| i.viewport_rect());
        let primary = harness.get_by_label("Enable protection and close").rect();
        let close_anyway = harness.get_by_label("Close anyway").rect();
        let keep = harness.get_by_label("Keep CLV3000 open").rect();
        for (name, rect) in [
            ("Enable protection and close", primary),
            ("Close anyway", close_anyway),
            ("Keep CLV3000 open", keep),
        ] {
            assert!(
                rect.top() >= screen.top() && rect.bottom() <= screen.bottom(),
                "{name} 超出窗口可见区域：{rect:?}"
            );
        }
        assert!(
            primary.bottom() <= close_anyway.top(),
            "主按钮与次按钮行重叠：primary.bottom={:.1} ghost.top={:.1}",
            primary.bottom(),
            close_anyway.top()
        );
        assert!(
            (close_anyway.center().y - keep.center().y).abs() < 1.0,
            "两个次按钮不在同一行"
        );
    }

    #[test]
    fn close_prompt_can_be_cancelled() {
        use egui_kittest::kittest::Queryable;

        let mut harness = prompt_harness();
        harness.get_by_label("Keep CLV3000 open").click();
        harness.run();
        assert!(
            !harness
                .state()
                .as_ref()
                .expect("App 已创建")
                .close_prompt_open,
            "点击 Keep CLV3000 open 后应关闭提醒"
        );
    }

    #[test]
    fn escape_dismisses_close_prompt() {
        let mut harness = prompt_harness();
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert!(
            !harness
                .state()
                .as_ref()
                .expect("App 已创建")
                .close_prompt_open,
            "按 Esc 应关闭提醒"
        );
    }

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
