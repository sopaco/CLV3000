//! 设置页：六个 tab——General（应用级开关）、AI（推理点配置）、Real-time（实时监控）、
//! Quarantine（隔离区）、Ignored（忽略列表）和 About（版本 / 系统规格 / 链接）。
//! 日常会调的开关排在最前；隔离区/忽略列表是出事后才去翻的管理型内容，
//! About 是只读信息页，放最后，且各自单独一页——两类条目字段和动作都不一样，
//! 挤在同一页只能左右分栏，宽窗口下按钮被压到独立一行，留白很难看。
//! 跟仪表盘/扫描页那种"内容居中"的视觉语言不同：这里是列表/开关为主的工具型
//! 页面，走常规的顶部对齐布局（标题 → tab 栏 → 内容），不套 `vertically_centered`。

use super::App;
use super::core::{PathListTarget, PendingPick, QuarantineConfirm, SettingsTab};
use crate::config::{DatabaseProfile, IgnoredEntry, QuarantineEntry, ScanAction};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets::{self, PillTone};
use eframe::egui;
use egui::{Stroke, Vec2};

pub(super) fn settings_page(ui: &mut egui::Ui, app: &mut App) {
    // 先把上一帧发起、已经返回的原生目录选择结果收进来（用户可能停在对话框里
    // 很久，不能阻塞渲染帧）。
    poll_pending_pick(app);

    // 页头跟其他四个页面同一套（图标砖 + 标题 + 副标题），取代原来孤零零一行
    // 20px 标题——五个页面的头部锚点统一，页面各自的差异化在页内做。
    ui.add_space(20.0);
    widgets::page_header(
        ui,
        icons::gear,
        "Settings",
        "Preferences, real-time protection, quarantine and app info",
        |_| {},
    );
    ui.add_space(14.0);

    let tab = app.core.settings.tab;
    // 窄窗口（最小 440px）下五个 tab 一行放不下：wrapped 让 About 换到第二行，
    // 而不是被右缘裁掉、变成点不到的死 tab。
    ui.horizontal_wrapped(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        // 应用级开关与实时监控是用户最常调整的两项，排在最前；隔离区/忽略
        // 列表属于"出事后才去翻"的管理型内容，放最后。
        if widgets::tab_button(ui, "General", tab == SettingsTab::General) {
            app.core.settings.tab = SettingsTab::General;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "AI", tab == SettingsTab::Ai) {
            app.core.settings.tab = SettingsTab::Ai;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "Real-time", tab == SettingsTab::Realtime) {
            app.core.settings.tab = SettingsTab::Realtime;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "Quarantine", tab == SettingsTab::Quarantine) {
            app.core.settings.tab = SettingsTab::Quarantine;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "Ignored", tab == SettingsTab::Ignored) {
            app.core.settings.tab = SettingsTab::Ignored;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "About", tab == SettingsTab::About) {
            app.core.settings.tab = SettingsTab::About;
        }
    });
    ui.add_space(20.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add_space(widgets::PAGE_INSET);
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - widgets::PAGE_INSET).max(200.0));
                match app.core.settings.tab {
                    SettingsTab::General => general_tab(ui, app),
                    SettingsTab::Ai => ai_tab(ui, app),
                    SettingsTab::Realtime => realtime_tab(ui, app),
                    SettingsTab::Quarantine => quarantine_tab(ui, app),
                    SettingsTab::Ignored => ignored_tab(ui, app),
                    SettingsTab::About => about_tab(ui, app),
                }
            });
        });
    });
    if app.core.settings.manual_entry.is_some() {
        manual_entry_modal(ui.ctx(), app);
    }
    if app.core.settings.quarantine_confirm.is_some() {
        quarantine_confirm_modal(ui.ctx(), app);
    }
}

/// 「Quarantine」tab：隔离区列表。一个 tab 只放一类条目，行卡可以横向铺满，
/// 动作按钮（Restore/Delete）放到行尾，跟 `widgets::threat_card` 同一套布局——
/// 不再让按钮单独占一行，宽窗口下就不会一片空白。
///
/// 列表按隔离日期分组：每天一个小标题，条目行里不再重复显示时间。
/// 组内与组间都按时间倒序（最新的一天、当天最晚隔离的排最前）。
fn quarantine_tab(ui: &mut egui::Ui, app: &mut App) {
    let today = Timestamp::now();
    let mut pending_action: Option<(usize, RowAction)> = None;

    if app.core.config.quarantined.is_empty() {
        empty_list_label(ui, "No quarantined files yet.");
        return;
    }

    let mut order: Vec<usize> = (0..app.core.config.quarantined.len()).collect();
    order
        .sort_by_key(|&i| std::cmp::Reverse(app.core.config.quarantined[i].quarantined_at.stamp()));
    let mut last_day: Option<i64> = None;
    for i in order {
        let entry = &app.core.config.quarantined[i];
        let day = entry.quarantined_at.days_since_epoch();
        if last_day != Some(day) {
            if last_day.is_some() {
                ui.add_space(12.0);
            }
            ui.label(
                egui::RichText::new(day_label(&entry.quarantined_at, &today))
                    .color(colors::TEXT_SECONDARY)
                    .size(12.5),
            );
            ui.add_space(6.0);
            last_day = Some(day);
        }
        let action = quarantine_row(ui, entry);
        if !matches!(action, RowAction::None) {
            pending_action = Some((i, action));
        }
        ui.add_space(8.0);
    }

    // 动作统一在渲染结束后落地（渲染闭包里同时在借用 `app` 的字段）。
    // Restore/Delete 尤其不能在点下按钮的同一帧就执行：还原会把文件重新暴露给
    // 系统，永久删除不可撤销，两者都先弹确认框。
    if let Some((i, action)) = pending_action {
        let confirm = match action {
            RowAction::Restore => Some(QuarantineConfirm::Restore),
            RowAction::Delete => Some(QuarantineConfirm::Delete),
            RowAction::None => None,
        };
        if let Some(confirm) = confirm
            && i < app.core.config.quarantined.len()
        {
            app.core.settings.quarantine_confirm = Some((i, confirm));
        }
    }
}

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// 隔离列表的日期分组标题：Today / Yesterday / 「October 26」/「October 26, 2025」。
/// 跨年的日期必须带上年份，否则同一个 "October 26" 会出现两组，用户分不清。
fn day_label(at: &Timestamp, today: &Timestamp) -> String {
    let day = at.days_since_epoch();
    let today_day = today.days_since_epoch();
    if day == today_day {
        "Today".to_string()
    } else if day == today_day - 1 {
        "Yesterday".to_string()
    } else {
        // 配置是外部 JSON，月份可能被手改成越界值；宁可按一月显示也不 panic
        // （panic = abort，整个应用会退出）。
        let month = MONTH_NAMES[(at.month.saturating_sub(1) as usize).min(11)];
        if at.year == today.year {
            format!("{month} {}", at.day)
        } else {
            format!("{month} {}, {}", at.day, at.year)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowAction {
    None,
    Restore,
    Delete,
}

/// 空列表提示：统一小号次级色，避免两个 tab 各写一份样式还写歪。
fn empty_list_label(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).color(colors::TEXT_MUTED).small());
}

/// 行卡左侧文字块：标题 + 次级路径行。日期不在行内显示（隔离列表按天分组，
/// 忽略列表不需要日期），两行都按 `text_w` 做像素截断。
fn entry_text_block(ui: &mut egui::Ui, title: &str, subtitle: &str, text_w: f32) {
    ui.vertical(|ui| {
        ui.set_width(text_w);
        widgets::bold_label(
            ui,
            &widgets::truncate_middle_to_px(ui, title, 13.0, text_w),
            13.0,
            colors::TEXT_PRIMARY,
        );
        ui.label(
            egui::RichText::new(widgets::truncate_middle_to_px(ui, subtitle, 12.5, text_w))
                .color(colors::TEXT_SECONDARY)
                .small(),
        );
    });
}

/// 行尾按钮区总宽（按钮 + 按钮间距）。文本列预算要先扣掉它，否则长路径会把
/// 按钮挤出卡外（同 `widgets::threat_card` 的说明）。
fn buttons_width(ui: &egui::Ui, labels: &[&str]) -> f32 {
    labels
        .iter()
        .map(|l| widgets::pill_button_width(ui, l))
        .sum::<f32>()
        + 8.0 * labels.len().saturating_sub(1) as f32
}

fn quarantine_row(ui: &mut egui::Ui, entry: &QuarantineEntry) -> RowAction {
    let mut action = RowAction::None;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            // 吃满内容宽：不设的话卡会缩成内容宽，长路径短路径的行卡宽窄不一。
            let card_w = ui.available_width();
            ui.set_min_width(card_w);
            let text_w = (card_w - buttons_width(ui, &["Restore", "Delete"]) - 12.0).max(80.0);
            ui.horizontal(|ui| {
                entry_text_block(ui, &entry.virus_name, &entry.original_path, text_w);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // 每行常驻一颗实心红按钮太抢眼。Delete 改为红色描边文字按钮，
                    // 悬停才加深；点击后仍有二次确认弹窗兜底。
                    if widgets::pill_button_tone(ui, "Delete", false, PillTone::Danger) {
                        action = RowAction::Delete;
                    }
                    ui.add_space(8.0);
                    if widgets::pill_button_tone(ui, "Restore", false, PillTone::Primary) {
                        action = RowAction::Restore;
                    }
                });
            });
        });
    action
}

/// 「Ignored」tab：忽略列表。解除忽略只是把条目从配置里删掉，不碰文件系统，
/// 所以行尾是单个 Remove 按钮，也不需要确认弹窗。
fn ignored_tab(ui: &mut egui::Ui, app: &mut App) {
    let mut pending_remove: Option<usize> = None;

    if app.core.config.ignored.is_empty() {
        empty_list_label(ui, "No ignored threats yet.");
        return;
    }
    for (i, entry) in app.core.config.ignored.iter().enumerate() {
        if ignored_row(ui, entry) {
            pending_remove = Some(i);
        }
        ui.add_space(8.0);
    }

    if let Some(i) = pending_remove {
        let entry = app.core.config.ignored[i].clone();
        app.core
            .config
            .remove_ignored(&entry.path, &entry.virus_name);
        app.toast("Removed from ignore list");
    }
}

fn ignored_row(ui: &mut egui::Ui, entry: &IgnoredEntry) -> bool {
    let mut clicked = false;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            // 吃满内容宽（同 quarantine_row 的说明）。
            let card_w = ui.available_width();
            ui.set_min_width(card_w);
            let text_w = (card_w - buttons_width(ui, &["Remove"]) - 12.0).max(80.0);
            ui.horizontal(|ui| {
                entry_text_block(ui, &entry.virus_name, &entry.path, text_w);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::pill_button_tone(ui, "Remove", false, PillTone::Neutral) {
                        clicked = true;
                    }
                });
            });
        });
    clicked
}

/// 「About」tab：应用版本、ClamAV 版本、系统规格与项目链接。只读，没有可保存
/// 的开关，所以整页由三张信息卡组成（品牌卡 → 引擎/系统规格 → 链接）。
///
/// 引擎/病毒库版本不在这里直接跑 `clamscan`：GUI 进程不执行 ClamAV 命令
/// （进程边界见 `lib.rs`）。这里只向代理要一次刷新，值由代理事件流推回来；
/// 还没收到时显示 "Checking…"，而不是谎报一个版本号。
fn about_tab(ui: &mut egui::Ui, app: &mut App) {
    let virus_db = &mut app.core.virus_db;
    if virus_db.engine_version.is_none() || virus_db.db_version.is_none() {
        virus_db.refresh_db_version(ui.ctx().clone());
    }
    let engine = virus_db
        .engine_version
        .clone()
        .unwrap_or_else(|| "Checking…".to_string());
    let database = virus_db
        .db_version
        .clone()
        .unwrap_or_else(|| "Checking…".to_string());

    about_content(ui, &engine, &database, crate::system_info::cached());
}

/// About 页的纯渲染主体：所有取值由调用方传入，kittest 可以喂固定版本号驱动，
/// 不需要起 clamscan 子进程、也不依赖本机装没装 ClamAV。
fn about_content(
    ui: &mut egui::Ui,
    engine: &str,
    database: &str,
    system: &crate::system_info::SystemInfo,
) {
    // 这一页都是只读信息：文本不做可选中处理，否则悬停到版本号/系统规格上
    // 会变成文本编辑的 I-beam 光标，和"可点击的链接行"的指向手光标混在一起。
    ui.style_mut().interaction.selectable_labels = false;

    about_hero(ui);

    settings_section(ui, "ClamAV", |ui| {
        info_row(ui, "Engine version", engine);
        ui.add_space(12.0);
        row_divider(ui);
        ui.add_space(12.0);
        info_row(ui, "Virus database", database);
    });

    settings_section(ui, "System", |ui| {
        info_row(ui, "Operating system", &system.os);
        ui.add_space(12.0);
        row_divider(ui);
        ui.add_space(12.0);
        info_row(ui, "Processor", &system.cpu);
        ui.add_space(12.0);
        row_divider(ui);
        ui.add_space(12.0);
        info_row(ui, "Memory", &system.memory_summary());
        ui.add_space(12.0);
        row_divider(ui);
        ui.add_space(12.0);
        info_row(ui, "Storage", &system.storage_summary());
    });

    settings_section(ui, "Links", |ui| {
        link_row(
            ui,
            icons::globe,
            "GitHub",
            "Source code, releases and issue tracker",
            GITHUB_URL,
        );
        ui.add_space(12.0);
        row_divider(ui);
        ui.add_space(12.0);
        link_row(
            ui,
            icons::globe,
            "Website",
            "Downloads and project information",
            WEBSITE_URL,
        );
    });
}

const GITHUB_URL: &str = "https://github.com/sopaco/CLV3000";
const WEBSITE_URL: &str = "https://clv3000.netlify.app/";

/// 品牌卡：logo + 名称 + 版本 + 一句定位。信息卡都用同一套圆角/描边，
/// 这张卡只是内边距更松、logo 更大，作为页面的视觉锚点。
///
/// 整张卡是「打开官网」的入口：点击 logo / 名称 / 任何空白处都直接跳转官网，
/// 不用用户去下面 Links 区再找一次。鼠标、键盘（聚焦后 Enter/Space）都支持。
fn about_hero(ui: &mut egui::Ui) {
    const LOGO_PT: f32 = 72.0;

    let logo = crate::icon_data::app_icon_texture(ui.ctx(), LOGO_PT);
    let frame = egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(
                    egui::Image::new((logo.id(), logo.size_vec2()))
                        .fit_to_exact_size(Vec2::splat(LOGO_PT))
                        .corner_radius(crate::theme::radius::LG),
                );
                ui.add_space(18.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    widgets::bold_label(ui, "CLV3000", 22.0, colors::TEXT_PRIMARY);
                    ui.label(
                        egui::RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION")))
                            .color(colors::TEXT_SECONDARY)
                            .size(12.5),
                    );
                    ui.add_space(3.0);
                    ui.label(
                        egui::RichText::new("Fast, reliable virus protection for even older PCs.")
                            .color(colors::TEXT_MUTED)
                            .small(),
                    );
                });
            });
        });

    let response = ui
        .interact(
            frame.response.rect,
            ui.id().with("about_hero_open_website"),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    response.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Link,
            true,
            "Open official website in browser",
        )
    });
    if response.clicked() {
        ui.ctx().open_url(egui::OpenUrl::new_tab(WEBSITE_URL));
    }
    ui.add_space(18.0);
}

/// 标签列宽度：够放 "Operating system"（最长的标签），又不会把取值挤到
/// 卡片右半边的窄条里。
const ABOUT_LABEL_W: f32 = 150.0;

/// 一条「标签 → 取值」。取值可能多行（Storage 每个挂载点一行），用
/// `horizontal_top` + 固定宽标签列保证标签与取值首行顶对齐；取值按可用宽度
/// 自动换行（长 CPU 型号在窄窗口下不会溢出卡片）。
fn info_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(ABOUT_LABEL_W);
            ui.label(
                egui::RichText::new(label)
                    .color(colors::TEXT_SECONDARY)
                    .size(12.5),
            );
        });
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for line in value.lines() {
                ui.label(
                    egui::RichText::new(line)
                        .color(colors::TEXT_PRIMARY)
                        .size(13.0),
                );
            }
        });
    });
}

/// 链接行：图标砖 + 名称/说明 + 可点击的完整 URL。**整行**都是点击目标
/// （图标、标题、说明、URL 任点一处都会打开），比"只有 12px 高的 URL 文字能点"
/// 好按得多；悬停时只切换指向手光标，不再叠描边。
fn link_row(
    ui: &mut egui::Ui,
    icon: fn(&egui::Painter, egui::Rect, Stroke),
    title: &str,
    subtitle: &str,
    url: &str,
) {
    let row = ui.horizontal(|ui| {
        let (response, painter) = ui.allocate_painter(Vec2::splat(32.0), egui::Sense::hover());
        painter.rect_filled(
            response.rect,
            crate::theme::radius::SM,
            colors::ACCENT_BLUE_BG,
        );
        (icon)(
            &painter,
            response.rect.shrink(8.0),
            Stroke::new(1.6, colors::ACCENT_BLUE),
        );
        ui.add_space(10.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            widgets::bold_label(ui, title, 13.0, colors::TEXT_PRIMARY);
            ui.label(
                egui::RichText::new(subtitle)
                    .color(colors::TEXT_MUTED)
                    .small(),
            );
            ui.label(
                egui::RichText::new(url)
                    .color(colors::ACCENT_BLUE)
                    .size(12.5)
                    .underline(),
            );
        });
    });

    // 点击区域铺满整行（水平布局只占内容宽，右侧留白点不到）。
    let row_rect = egui::Rect::from_min_max(
        row.response.rect.min,
        egui::pos2(ui.max_rect().right(), row.response.rect.max.y),
    );
    let response = ui
        .interact(
            row_rect,
            ui.id().with(("about_link", title)),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    response.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Link,
            true,
            format!("Open {title} in browser"),
        )
    });
    if response.clicked() {
        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
    }
}
/// 「General」tab：应用级开关的统一分组——一张卡片，里面是一行一行的设置项，
/// General tab 的四个分组：启动与后台 / 检测 / 扫描引擎 / 扫描位置。
fn general_tab(ui: &mut egui::Ui, app: &mut App) {
    // 之前所有开关堆在一张长卡片里，靠细分隔线分段，滚到底很难分清"哪一段是
    // 启动行为、哪一段是检测策略"。按用途拆成四组，每组自带标题与小卡片。
    settings_section(ui, "Startup & background", |ui| {
        autostart_row(ui, app);
        ui.add_space(14.0);
        row_divider(ui);
        ui.add_space(14.0);
        auto_scan_rows(ui, app);
    });
    settings_section(ui, "Detection", |ui| {
        removable_drives_row(ui, app);
        ui.add_space(14.0);
        row_divider(ui);
        ui.add_space(14.0);
        deep_scan_row(ui, app);
        ui.add_space(14.0);
        row_divider(ui);
        ui.add_space(14.0);
        scan_action_row_ui(ui, app);
        ui.add_space(14.0);
        row_divider(ui);
        ui.add_space(14.0);
        database_profile_row_ui(ui, app);
    });
    settings_section(ui, "Scan engine", |ui| {
        clamd_row(ui, app);
    });
    settings_section(ui, "Scan locations", |ui| {
        scan_paths_row(ui, app);
    });
}

/// 带标题的分组卡片。标题在卡外（小号次级色），让"组"比"行"高一层级；
/// 组与组之间留白大于组内行距，扫视时先分组再找开关。
/// 「AI」tab：OpenAI 兼容推理点配置。
///
/// 文本字段不能每帧写 `config.toml`（会把磁盘写爆，也会让用户打字到一半被
/// 代理读到半截 key），所以编辑先落在 `settings.ai_draft`，点 Save 才提交。
/// 「Test connection」走代理异步探测：GUI 进程不直接发 HTTP 请求，保持
/// "网络与引擎操作都在代理侧"的进程边界。
fn ai_tab(ui: &mut egui::Ui, app: &mut App) {
    let saved = app.core.config.ai.clone();
    let mut draft = app
        .core
        .settings
        .ai_draft
        .clone()
        .unwrap_or_else(|| saved.clone());
    let env_fallback = draft.has_env_fallback();

    settings_section(ui, "Reasoning endpoint", |ui| {
        ui.label(
            egui::RichText::new(
                "CLV3000 sends the audit prompt and a compact evidence summary to an \
                 OpenAI-compatible endpoint. No data leaves the machine until you run an audit.",
            )
            .color(colors::TEXT_SECONDARY)
            .size(12.5),
        );
        ui.add_space(14.0);
        ai_text_field(
            ui,
            "Base URL",
            "https://host/v1",
            &mut draft.base_url,
            false,
        );
        ui.add_space(12.0);
        ai_text_field(
            ui,
            "API key",
            "sk-…",
            &mut draft.api_key,
            !app.core.settings.ai_show_key,
        );
        if ui
            .checkbox(&mut app.core.settings.ai_show_key, "Show API key")
            .changed()
        {
            // 仅切换可见性，不改变草稿。
        }
        ui.add_space(12.0);
        ai_text_field(ui, "Model", "model-name", &mut draft.model, false);
        ui.add_space(14.0);
        row_divider(ui);
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("Audit timeout")
                        .color(colors::TEXT_PRIMARY)
                        .size(13.0),
                );
                ui.label(
                    egui::RichText::new(
                        "Upper bound for one audit, including model reasoning and tool calls",
                    )
                    .color(colors::TEXT_SECONDARY)
                    .small(),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::DragValue::new(&mut draft.timeout_minutes)
                        .range(1..=60)
                        .suffix(" min"),
                );
            });
        });
        if env_fallback {
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new(
                    "Empty fields fall back to CLV3000_AI_URL / CLV3000_AI_K / \
                     CLV3000_AI_MODELNAME from the agent's environment.",
                )
                .color(colors::TEXT_MUTED)
                .small(),
            );
        }
    });

    settings_section(ui, "What the audit does", |ui| {
        for line in [
            "Runs only when you press Run audit — there is no background AI scanning.",
            "Read-only tools inspect processes, sockets, autostart entries, cron, shell profiles, \
             sudoers, kernel modules, logs, SUID files, package integrity, credential stores, \
             exfiltration surfaces and any readable file on the host.",
            "Credentials in command lines and files are redacted before evidence is sent to the \
             reasoning endpoint.",
            "ClamAV can be asked to scan suspicious files, so signatures and reasoning complement \
             each other.",
            "The model cannot delete, quarantine or modify anything; you confirm each action in \
             the audit result.",
        ] {
            ui.label(
                egui::RichText::new(format!("• {line}"))
                    .color(colors::TEXT_SECONDARY)
                    .size(12.5),
            );
            ui.add_space(4.0);
        }
    });

    // 先把最新草稿存回状态（即使没点 Save，切换 tab 后也不丢输入）。
    app.core.settings.ai_draft = Some(draft.clone());

    ui.horizontal(|ui| {
        if widgets::primary_button(ui, "Save AI settings", icons::spark) {
            let mut options = draft.clone();
            options.base_url = options.base_url.trim().trim_end_matches('/').to_string();
            options.api_key = options.api_key.trim().to_string();
            options.model = options.model.trim().to_string();
            options.timeout_minutes = options.timeout_minutes.clamp(1, 60);
            app.core.config.ai = options.clone();
            app.core.config.save();
            app.core.settings.ai_draft = Some(options);
            app.core.settings.ai_probe = None;
            app.toast("AI settings saved");
        }
        ui.add_space(10.0);
        if widgets::ghost_button(ui, "Test connection", false) {
            match draft.clone().resolved() {
                None => {
                    app.core.settings.ai_probe_pending = false;
                    app.core.settings.ai_probe = Some(Err(
                        "Fill in the base URL, API key and model (or set the CLV3000_AI_* \
                         environment variables) before testing."
                            .to_string(),
                    ));
                }
                Some(config) => {
                    match crate::agent_client::ensure_running()
                        .and_then(|()| crate::agent_client::probe_ai(config))
                    {
                        Ok(()) => {
                            app.core.settings.ai_probe_pending = true;
                            app.core.settings.ai_probe = None;
                        }
                        Err(error) => {
                            app.core.settings.ai_probe_pending = false;
                            app.core.settings.ai_probe = Some(Err(error));
                        }
                    }
                }
            }
        }
    });

    ui.add_space(10.0);
    if app.core.settings.ai_probe_pending {
        ui.label(
            egui::RichText::new("Contacting the endpoint…")
                .color(colors::TEXT_MUTED)
                .small(),
        );
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    } else if let Some(result) = app.core.settings.ai_probe.clone() {
        match result {
            Ok(message) => {
                ui.label(egui::RichText::new(message).color(colors::GREEN).small());
            }
            Err(error) => {
                ui.label(egui::RichText::new(error).color(colors::RED).small());
            }
        }
    }

    // 草稿与已保存配置不一致时给一个轻提示，避免用户以为已经生效。
    // 用实时 config 比较（而不是进入函数时的快照），否则点完 Save 的这一帧
    // 会短暂显示"Unsaved changes"。
    if app.core.settings.ai_draft.as_ref() != Some(&app.core.config.ai) {
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new("Unsaved changes")
                .color(colors::AMBER)
                .small(),
        );
    }
}

/// AI 配置的单行文本框：标签 + 输入 + 可选密码遮罩。
fn ai_text_field(ui: &mut egui::Ui, label: &str, hint: &str, value: &mut String, password: bool) {
    ui.label(
        egui::RichText::new(label)
            .color(colors::TEXT_PRIMARY)
            .size(13.0),
    );
    ui.add_space(4.0);
    let mut edit = egui::TextEdit::singleline(value)
        .hint_text(hint)
        .desired_width(f32::INFINITY);
    if password {
        edit = edit.password(true);
    }
    ui.add(edit);
}

fn settings_section(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    ui.label(
        egui::RichText::new(title)
            .color(colors::TEXT_SECONDARY)
            .size(12.5),
    );
    ui.add_space(6.0);
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            // 吃满列宽（同 quarantine/ignored 行卡；原来的 CARD_WIDTH=560 固定宽
            // 在宽窗口下右侧留一大条空白，跟其它页满宽的卡片不搭）。
            ui.set_min_width(ui.available_width());
            body(ui);
        });
    ui.add_space(18.0);
}

/// 自动扫描两件套：开机扫描 / 定时扫描（周内天 + 固定时刻）。
fn auto_scan_rows(ui: &mut egui::Ui, app: &mut App) {
    let mut boot = app.core.config.auto_scan_on_boot;
    if widgets::toggle_setting_row(
        ui,
        &mut boot,
        "Scan at startup",
        "Runs a quick scan when the background agent starts",
        true,
    ) {
        app.core.config.auto_scan_on_boot = boot;
        app.core.config.save();
    }

    ui.add_space(14.0);
    row_divider(ui);
    ui.add_space(14.0);

    let mut schedule_on = app.core.config.scheduled_scan.is_some();
    if widgets::toggle_setting_row(
        ui,
        &mut schedule_on,
        "Scheduled scan",
        "Runs on the days and time you pick — the background agent keeps running when the window is closed",
        true,
    ) {
        app.core.config.scheduled_scan = if schedule_on {
            Some(app.core.config.scheduled_scan.unwrap_or_default())
        } else {
            None
        };
        app.core.config.save();
    }
    // 开关打开时展开计划编辑器（星期几 / 时刻 / 扫哪种）——设置项的细节就地展开，
    // 不用再开一个子页面。
    if let Some(mut sched) = app.core.config.scheduled_scan
        && schedule_editor(ui, &mut sched)
    {
        app.core.config.scheduled_scan = Some(sched);
        app.core.config.save();
    }
}

/// 星期缩写 + 全称（无障碍名）。可见文字用单字母是紧凑排布的老做法，但两个
/// "T"、两个 "S" 会撞名，所以无障碍名用全称。
const WEEKDAYS: [(&str, &str); 7] = [
    ("M", "Monday"),
    ("T", "Tuesday"),
    ("W", "Wednesday"),
    ("T", "Thursday"),
    ("F", "Friday"),
    ("S", "Saturday"),
    ("S", "Sunday"),
];

/// 定时扫描的计划编辑器：每天/星期几多选 + 时刻 + 扫描类型 + 下次运行。
/// 返回是否有改动。
fn schedule_editor(ui: &mut egui::Ui, sched: &mut crate::config::ScheduleConfig) -> bool {
    let mut changed = false;
    // 下拉框（小时/分钟）直接写 `sched`，没有返回值可判断；用前后快照兜底，
    // 否则选完时间后 `changed` 仍为 false，调用方不会把本地副本写回配置，
    // 下一帧重绘又显示旧值（看起来像"选了没反应"）。
    let before = (
        sched.days_mask,
        sched.hour,
        sched.minute,
        sched.scan_full,
        sched.daily,
    );
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            // "Runs on" + 「每天」预设 + 星期多选放在同一行：把星期 chips 单独
            // 换行会让卡片中间空出一大块，看起来像漏了内容。用
            // `horizontal_wrapped` 是为了窄窗口下自然折行，而不是横向溢出。
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("Runs on")
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                );
                // 「每天」是绝大多数人的选择：把它做成独立 chip，选中后不再需要
                // 逐个点亮七个字母（也不会有"两个 T / 两个 S"的选择困难）。
                if widgets::toggle_chip(ui, "Every day", "Every day", sched.daily) {
                    sched.daily = !sched.daily;
                    changed = true;
                }
                if !sched.daily {
                    ui.add_space(6.0);
                    for (i, (short, name)) in WEEKDAYS.iter().enumerate() {
                        if widgets::toggle_chip(ui, short, name, sched.includes_day(i as u8)) {
                            sched.days_mask ^= 1 << i;
                            changed = true;
                        }
                    }
                }
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("At")
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                );
                // ── 让两个时间下拉框垂直对齐 ─────────────────────────────
                //
                // 现象：小时框比分钟框高 7px（肉眼就是"没对齐"）。
                //
                // 根因：egui 的 ComboBox 不是"按内容定高"的控件——它取
                // 「所在行当前可用高度」与 `interact_size.y` 的**较大者**作为
                // 自身高度（egui-0.36 `containers/combo_box.rs` 的 `button_frame`：
                // `outer_rect.set_height(outer_rect.height().at_least(interact_size.y))`）。
                // 本主题把 `button_padding` 调成了 (14, 8)，但没动 `interact_size`，
                // 它还是 egui 默认的 18px；而下拉框的实际内容高
                // （按钮文字行高 + 2×8px 内边距）约 32px。于是同一行里两个
                // 下拉框按不同的基准参与行的交叉轴对齐，越靠后的偏得越多
                // （实测两框中心相差 7px）。
                //
                // 修法：把这一行的基准高度 `interact_size.y` 提到下拉框的实际
                // 内容高度，"行基准"与"控件高"一致，两个框的垂直中心就对齐了
                // （实测偏差 0）。这个 `Ui` 里只有两个下拉框是交互控件，
                // 标签/chip 不受影响。
                let combo_h = ui
                    .text_style_height(&egui::TextStyle::Button)
                    .max(ui.spacing().icon_width)
                    + 2.0 * ui.spacing().button_padding.y;
                if ui.spacing().interact_size.y < combo_h {
                    ui.spacing_mut().interact_size.y = combo_h;
                }
                egui::ComboBox::from_id_salt("schedule_hour")
                    .selected_text(format!("{:02}", sched.hour))
                    .width(52.0)
                    .show_ui(ui, |ui| {
                        for h in 0..24u8 {
                            ui.selectable_value(&mut sched.hour, h, format!("{h:02}"));
                        }
                    });
                ui.label(egui::RichText::new(":").color(colors::TEXT_SECONDARY));
                egui::ComboBox::from_id_salt("schedule_minute")
                    .selected_text(format!("{:02}", sched.minute))
                    .width(52.0)
                    .show_ui(ui, |ui| {
                        for m in (0..60u8).step_by(5) {
                            ui.selectable_value(&mut sched.minute, m, format!("{m:02}"));
                        }
                    });
                ui.add_space(20.0);
                ui.label(
                    egui::RichText::new("Scan")
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                );
                ui.add_space(4.0);
                if widgets::toggle_chip(ui, "Quick", "Quick scan", !sched.scan_full) {
                    sched.scan_full = false;
                    changed = true;
                }
                ui.add_space(6.0);
                if widgets::toggle_chip(ui, "Full", "Full scan", sched.scan_full) {
                    sched.scan_full = true;
                    changed = true;
                }
            });
        });
    if (
        sched.days_mask,
        sched.hour,
        sched.minute,
        sched.scan_full,
        sched.daily,
    ) != before
    {
        changed = true;
    }
    // 一天都没选（且不是每天模式）时计划永远不触发（`ScheduleConfig::is_valid`
    // 会拒绝）。开关看着是开着的却什么都不做，必须就地说明，而不是让用户等一个
    // 不会发生的扫描。
    if !sched.daily && sched.days_mask == 0 {
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new("Select at least one day, or this scan never runs.")
                .color(colors::AMBER)
                .small(),
        );
    } else if sched.is_valid() {
        // 把"下次什么时候跑"直接算出来：只显示星期几 + 时刻，用户仍要自己
        // 对照日历推下一次是几号，等于没说。
        let now = Timestamp::now();
        if let Some(next) = crate::auto_scan::next_occurrence(sched, &now) {
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(format!("Next run: {}", next_run_label(&next, &now)))
                    .color(colors::TEXT_MUTED)
                    .small(),
            );
        }
    }
    changed
}

/// 「今天 09:00」/「明天 09:00」/「周三 09:00」/「11/02 09:00」。
fn next_run_label(next: &Timestamp, now: &Timestamp) -> String {
    const DAYS: [&str; 7] = [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ];
    let delta = next.days_since_epoch() - now.days_since_epoch();
    let day = match delta {
        0 => "today".to_string(),
        1 => "tomorrow".to_string(),
        2..=6 => DAYS[next.weekday() as usize].to_string(),
        _ => format!("{:02}/{:02}", next.month, next.day),
    };
    let time = format!("{:02}:{:02}", next.hour, next.minute);
    if delta <= 6 {
        format!("{day} at {time}")
    } else {
        format!("{day} {time}")
    }
}

/// 全盘扫描是否包含可移动盘（U 盘等）。扫描页的覆盖清单里承诺了「在设置里
/// 开启」，但之前设置页根本没有这个开关——config 字段存在、引擎也支持，
/// 却没有任何入口能把它打开。
fn removable_drives_row(ui: &mut egui::Ui, app: &mut App) {
    let mut include = app.core.config.scan_removable_drives;
    if widgets::toggle_setting_row(
        ui,
        &mut include,
        "Include removable drives",
        "Full scans also cover USB sticks and other removable media",
        true,
    ) {
        app.core.config.scan_removable_drives = include;
        app.core.config.save();
    }
}

/// 深度扫描模式：打开 bytecode / PUA / 归档 / 文档解析并放宽大小/超时限制，
/// 能覆盖脚本/文档载荷与压缩包木马，代价是明显更慢。
fn deep_scan_row(ui: &mut egui::Ui, app: &mut App) {
    let mut deep = app.core.config.scan_options.deep_mode;
    if widgets::toggle_setting_row(
        ui,
        &mut deep,
        "Deep scan mode",
        "Also scan scripts, documents and archives — slower, but catches more threats",
        true,
    ) {
        app.core.config.scan_options.deep_mode = deep;
        app.core.config.save();
    }
}

/// 手动扫描检出后的处置方式：隔离（默认）/ 永久删除 / 只报告。
///
/// 纯渲染 + 返回选择，落盘由调用方负责——kittest 可以点选 chip 验证状态，
/// 而不会写测试机真实的 config.toml。
fn scan_action_row(ui: &mut egui::Ui, current: ScanAction) -> Option<ScanAction> {
    let mut chosen = None;

    widgets::bold_label(ui, "When a scan finds a threat", 14.0, colors::TEXT_PRIMARY);
    ui.add_space(2.0);
    ui.label(
        egui::RichText::new("Applies to quick, full and custom scans you start yourself")
            .color(colors::TEXT_SECONDARY)
            .small(),
    );
    ui.add_space(10.0);
    ui.horizontal_wrapped(|ui| {
        for option in ScanAction::ALL {
            if widgets::toggle_chip(
                ui,
                option.chip_label(),
                option.accessible_label(),
                option == current,
            ) {
                chosen = Some(option);
            }
        }
    });
    ui.add_space(8.0);
    ui.label(
        egui::RichText::new(current.description())
            .color(colors::TEXT_MUTED)
            .small(),
    );
    chosen.filter(|a| *a != current)
}

fn scan_action_row_ui(ui: &mut egui::Ui, app: &mut App) {
    let current = app.core.config.scan_options.threat_action;
    if let Some(action) = scan_action_row(ui, current) {
        app.core.config.scan_options.threat_action = action;
        app.core.config.save();
        app.toast(format!("Scan action set to {}", action.chip_label()));
    }
}

/// 病毒库档位：daily-only（默认，快）/ main+daily（全）/ daily+bytecode（启发式）。
///
/// 拆成「纯渲染 + 返回选择」的小函数，`general_tab` 只负责落盘：这样 kittest
/// 可以点选 chip 验证状态机，而不会触发写 config 的副作用。
fn database_profile_row(ui: &mut egui::Ui, current: DatabaseProfile) -> Option<DatabaseProfile> {
    let mut chosen: Option<DatabaseProfile> = None;

    widgets::bold_label(ui, "Virus database", 14.0, colors::TEXT_PRIMARY);
    ui.add_space(2.0);
    ui.label(
        egui::RichText::new("Which ClamAV definitions scans load")
            .color(colors::TEXT_SECONDARY)
            .small(),
    );
    ui.add_space(10.0);

    // 三个档位并排；窄窗口自动换行，不把第三个选项挤出卡片。
    ui.horizontal_wrapped(|ui| {
        for profile in DatabaseProfile::ALL {
            if widgets::toggle_chip(
                ui,
                profile.chip_label(),
                profile.accessible_label(),
                profile == current,
            ) {
                chosen = Some(profile);
            }
        }
    });

    ui.add_space(8.0);
    ui.label(
        egui::RichText::new(current.description())
            .color(colors::TEXT_MUTED)
            .small(),
    );

    // 选了「完整库」却只装了 daily 时必须当场说清楚：否则界面写着完整，
    // 实际扫描仍是 daily 的检测能力，用户不会知道。
    let selection = crate::paths::resolve_database(current);
    if !selection.missing.is_empty() && selection.dir.is_some() {
        let files = selection
            .missing
            .iter()
            .map(|s| format!("{s}.cvd"))
            .collect::<Vec<_>>()
            .join(", ");
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(format!(
                "{files} is not installed — update the database to use this mode."
            ))
            .color(colors::AMBER)
            .small(),
        );
    }

    ui.add_space(4.0);
    ui.label(
        egui::RichText::new(
            "Applies to scans started from CLV3000. Real-time protection follows your \
             system clamd configuration.",
        )
        .color(colors::TEXT_MUTED)
        .small(),
    );

    chosen.filter(|p| *p != current)
}

/// 把 [`database_profile_row`] 的选择落地。
///
/// 不在这里直接停私有 clamd：用户可能正好在扫描，杀掉守护进程会让这一批扫描
/// 失败。下一次扫描开始时 `clamd::ensure_for_scan` 会发现配置里的库目录/档位
/// 跟常驻实例不一致，自己重启——空闲期多占一点内存，换掉"改设置打断扫描"。
fn database_profile_row_ui(ui: &mut egui::Ui, app: &mut App) {
    let current = app.core.config.scan_options.database_profile;
    if let Some(profile) = database_profile_row(ui, current) {
        app.core.config.scan_options.database_profile = profile;
        app.core.config.save();
        app.toast(format!("Virus database set to {}", profile.summary()));
    }
}

/// 是否走常驻 clamd（`clamdscan`）。守护进程把病毒库常驻内存，重复扫描不用
/// 每次重新加载几秒；没装 `clamav-daemon` 时开关置灰并给出安装提示——否则用户
/// 打开开关却毫无效果，比不给开关更糟。
fn clamd_row(ui: &mut egui::Ui, app: &mut App) {
    let available = crate::scan::clamd::installed();
    let mut use_clamd = app.core.config.scan_options.use_clamd;
    if widgets::toggle_setting_row(
        ui,
        &mut use_clamd,
        "Use the background scanner",
        "Keeps the virus database loaded so repeat scans start instantly (clamd)",
        available,
    ) {
        app.core.config.scan_options.use_clamd = use_clamd;
        app.core.config.save();
    }
    if !available {
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(
                "Requires the ClamAV daemon package: sudo apt install clamav-daemon",
            )
            .color(colors::TEXT_MUTED)
            .small(),
        );
    }
}

/// 用户自定义扫描范围：额外根目录（如 `/mnt/data`）+ 排除目录。
///
/// 之前是「一行逗号分隔的文本框」——用户得自己记得分隔符、手打绝对路径、还得
/// 猜格式对不对。现在改成列表：每条路径一行，行尾「−」删除，列表下方「+」
/// 直接弹系统原生的选文件夹对话框。
fn scan_paths_row(ui: &mut egui::Ui, app: &mut App) {
    path_list_editor(
        ui,
        app,
        PathListTarget::ScanInclude,
        "Add folders you want extra scans to cover.",
    );
    ui.add_space(14.0);
    path_list_editor(
        ui,
        app,
        PathListTarget::ScanExclude,
        "Folders that scans always skip (caches, containers, private data).",
    );
}

/// 一张「路径列表」编辑卡：标题 + 说明 + 每行一条路径 + 底部的「+」。
fn path_list_editor(ui: &mut egui::Ui, app: &mut App, target: PathListTarget, description: &str) {
    let (title, list) = match target {
        PathListTarget::ScanInclude => (
            "Scan these folders",
            &app.core.config.scan_options.extra_roots,
        ),
        PathListTarget::ScanExclude => (
            "Skip these folders",
            &app.core.config.scan_options.exclude_paths,
        ),
        PathListTarget::RealtimeWatch => (
            "Monitor these folders",
            &app.core.config.realtime.watch_paths,
        ),
        PathListTarget::RealtimeExclude => (
            "Ignore these folders",
            &app.core.config.realtime.exclude_paths,
        ),
    };
    let mut list = list.clone();

    ui.horizontal(|ui| {
        widgets::bold_label(ui, title, 13.5, colors::TEXT_PRIMARY);
    });
    ui.add_space(2.0);
    ui.label(
        egui::RichText::new(description)
            .color(colors::TEXT_SECONDARY)
            .small(),
    );
    ui.add_space(8.0);

    if list.is_empty() {
        ui.label(
            egui::RichText::new("No folders yet.")
                .color(colors::TEXT_MUTED)
                .small(),
        );
        ui.add_space(6.0);
    }

    let mut remove: Option<usize> = None;
    for (i, path) in list.iter().enumerate() {
        egui::Frame::default()
            .fill(colors::BG_APP)
            .stroke(Stroke::new(1.0, colors::BORDER))
            .corner_radius(crate::theme::radius::SM)
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let minus = widgets::icon_button(ui, icons::minus, "Remove this folder");
                    ui.add_space(2.0);
                    // 路径可能很长：占满剩余宽度，超出部分由 Label 截断（保留
                    // 开头，方便看清是哪个根目录下的路径）。
                    let text = egui::RichText::new(path).color(colors::TEXT_PRIMARY);
                    ui.add(egui::Label::new(text).truncate().halign(egui::Align::LEFT));
                    if minus {
                        remove = Some(i);
                    }
                });
            });
        ui.add_space(4.0);
    }

    if let Some(i) = remove {
        list.remove(i);
        commit_path_list(app, target, list);
        return;
    }

    ui.horizontal(|ui| {
        if widgets::icon_button(ui, icons::plus, "Add a folder…") {
            begin_pick(app, target);
        }
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("Add a folder")
                .color(colors::TEXT_SECONDARY)
                .small(),
        );
    });
}

/// 打开原生目录选择；没有可用选择器时退回手输弹窗。
fn begin_pick(app: &mut App, target: PathListTarget) {
    if !app.core.settings.picker_available() {
        app.core.settings.manual_entry = Some((target, String::new()));
        return;
    }
    let initial = crate::config::expand_home("~");
    app.core.settings.picker = Some(PendingPick {
        target,
        rx: crate::folder_picker::spawn(initial),
    });
}

/// 收上一帧发起的目录选择结果。绝不阻塞渲染帧：用户可能把对话框开着很久。
pub(super) fn poll_pending_pick(app: &mut App) {
    let Some(pending) = app.core.settings.picker.as_ref() else {
        return;
    };
    let outcome = match pending.rx.try_recv() {
        Ok(result) => result,
        Err(std::sync::mpsc::TryRecvError::Empty) => return,
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            Err("The folder picker closed unexpectedly.".to_string())
        }
    };
    let PendingPick { target, .. } = app.core.settings.picker.take().unwrap();
    match outcome {
        Ok(Some(path)) => {
            let mut list = list_for(app, target).to_vec();
            let entry = path.display().to_string();
            if !list.iter().any(|p| p == &entry) {
                list.push(entry);
                commit_path_list(app, target, list);
            }
        }
        Ok(None) => {} // 用户取消：不是错误。
        Err(msg) => {
            app.toast(msg);
            // 选择器坏了（装了但打不开）也要让用户能继续配置。
            app.core.settings.manual_entry = Some((target, String::new()));
        }
    }
}

fn list_for(app: &App, target: PathListTarget) -> &[String] {
    match target {
        PathListTarget::ScanInclude => &app.core.config.scan_options.extra_roots,
        PathListTarget::ScanExclude => &app.core.config.scan_options.exclude_paths,
        PathListTarget::RealtimeWatch => &app.core.config.realtime.watch_paths,
        PathListTarget::RealtimeExclude => &app.core.config.realtime.exclude_paths,
    }
}

fn commit_path_list(app: &mut App, target: PathListTarget, list: Vec<String>) {
    match target {
        PathListTarget::ScanInclude => app.core.config.scan_options.extra_roots = list,
        PathListTarget::ScanExclude => app.core.config.scan_options.exclude_paths = list,
        PathListTarget::RealtimeWatch => app.core.config.realtime.watch_paths = list,
        PathListTarget::RealtimeExclude => app.core.config.realtime.exclude_paths = list,
    }
    app.core.config.save();
}

/// 没有原生目录选择器时的兜底输入框（窗口而不是内联输入框：它只在校验失败/
/// 环境缺失时出现，不该在正常流程里占空间）。
fn manual_entry_modal(ctx: &egui::Context, app: &mut App) {
    let Some((target, mut text)) = app.core.settings.manual_entry.clone() else {
        return;
    };
    let mut close = false;
    let mut submit = false;
    egui::Window::new("Add a folder")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_width(380.0);
            ui.label(
                egui::RichText::new("Type an absolute path (or one starting with ~/).")
                    .color(colors::TEXT_SECONDARY)
                    .small(),
            );
            ui.add_space(6.0);
            let resp = ui.add(
                egui::TextEdit::singleline(&mut text)
                    .hint_text("/home/you/Downloads")
                    .desired_width(f32::INFINITY),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if widgets::pill_button_tone(ui, "Add", true, PillTone::Primary) {
                    submit = true;
                }
                if widgets::pill_button_tone(ui, "Cancel", false, PillTone::Neutral) {
                    close = true;
                }
            });
        });

    app.core.settings.manual_entry = Some((target, text.clone()));
    if close {
        app.core.settings.manual_entry = None;
        return;
    }
    if submit {
        match crate::config::expand_home(text.trim()) {
            Some(path) if path.is_absolute() => {
                let mut list = list_for(app, target).to_vec();
                let entry = path.display().to_string();
                if !list.iter().any(|p| p == &entry) {
                    list.push(entry);
                    commit_path_list(app, target, list);
                }
                app.core.settings.manual_entry = None;
            }
            _ => app.toast("Enter an absolute path (or one starting with ~/)."),
        }
    }
}

/// 「Restore / Delete」二次确认。还原会把文件重新放回原位置（重新可执行/可打开），
/// 永久删除不可撤销——两者都必须明确点一次确认。
fn quarantine_confirm_modal(ctx: &egui::Context, app: &mut App) {
    let Some((index, kind)) = app.core.settings.quarantine_confirm else {
        return;
    };
    let Some(entry) = app.core.config.quarantined.get(index).cloned() else {
        app.core.settings.quarantine_confirm = None;
        return;
    };
    let (title, body, confirm_label) = match kind {
        QuarantineConfirm::Restore => (
            "Restore this file?",
            "The file will be moved back to its original location and will be usable \
             again. Only restore files you trust — if it was falsely detected, add it to \
             exclusions afterwards.",
            "Restore file",
        ),
        QuarantineConfirm::Delete => (
            "Delete permanently?",
            "The quarantined copy will be erased from disk. This cannot be undone.",
            "Delete permanently",
        ),
    };
    let mut cancel = false;
    let mut confirm = false;
    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(
                egui::RichText::new(widgets::truncate_middle_to_px(
                    ui,
                    &entry.original_path,
                    12.5,
                    410.0,
                ))
                .color(colors::TEXT_SECONDARY)
                .small(),
            );
            ui.add_space(8.0);
            ui.label(egui::RichText::new(body).color(colors::TEXT_SECONDARY));
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                // 删除是不可撤销的破坏性动作（红），还原是恢复性动作（蓝）。
                let tone = match kind {
                    QuarantineConfirm::Delete => PillTone::Danger,
                    QuarantineConfirm::Restore => PillTone::Primary,
                };
                if widgets::pill_button_tone(ui, confirm_label, true, tone) {
                    confirm = true;
                }
                ui.add_space(8.0);
                if widgets::pill_button_tone(ui, "Cancel", false, PillTone::Neutral) {
                    cancel = true;
                }
            });
        });

    if cancel || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.core.settings.quarantine_confirm = None;
        return;
    }
    if confirm {
        app.core.settings.quarantine_confirm = None;
        match kind {
            QuarantineConfirm::Restore => match crate::quarantine::restore_file(&entry) {
                Ok(()) => {
                    app.core.config.remove_quarantined(&entry.stored_name);
                    app.toast("File restored to its original location");
                }
                Err(e) => app.toast(e),
            },
            QuarantineConfirm::Delete => match crate::quarantine::delete_permanently(&entry) {
                Ok(()) => {
                    app.core.config.remove_quarantined(&entry.stored_name);
                    app.toast("Quarantined file deleted");
                }
                Err(e) => app.toast(e),
            },
        }
    }
}

/// 「Real-time」tab：实时监控开关 + 状态 + 监听/排除目录。检出记录不在这里
/// 展示——统一收进历史页的「Real-time」标签（同一份数据只在一个地方出现）。
fn realtime_tab(ui: &mut egui::Ui, app: &mut App) {
    // 挂载表只在"要看这个提示的时候"才读：这一页是唯一会展示可移动盘变更的
    // 地方（首页状态条读的是这里算出的结论），所以刷新放在这里，而不是每帧
    // 后台轮询 /proc/self/mountinfo。
    app.core.realtime.refresh_mounts();

    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            let status = app.core.realtime.status().clone();
            let installed = !matches!(status, crate::realtime::Status::NotInstalled);
            let systemd = crate::realtime_service::supported();
            let mut enabled = app.core.config.realtime.enabled;
            let description = if systemd {
                "Scans files as they are opened or changed. Runs as a background \
                 system service, so blocking continues after CLV3000 is closed; a \
                 small background helper keeps quarantining new detections and \
                 sending alerts until you reopen the app."
            } else {
                "Scans files as they are opened or changed (ClamAV on-access, clamonacc)."
            };
            let changed = widgets::toggle_setting_row(
                ui,
                &mut enabled,
                "Real-time protection",
                description,
                installed,
            );
            if changed {
                app.core.config.realtime.enabled = enabled;
                if enabled {
                    // 用户这次点击就是一次显式授权：之后启动应用才能静默拉起，
                    // 不必每次再弹 polkit 密码框。
                    app.core.config.realtime.authorized = true;
                    app.core.config.save();
                    app.core.realtime.request_start(&app.core.config.realtime);
                } else {
                    app.core.config.realtime.authorized = false;
                    app.core.config.save();
                    app.core.realtime.request_stop();
                }
            }

            ui.add_space(10.0);
            realtime_status_row(ui, &status, enabled);

            let authorized = app.core.config.realtime.authorized;
            // 默认 `enabled = true` 但还没授权过：给出一个明确的「启用」动作，
            // 而不是只显示一句"等待授权"让用户自己猜怎么授权。
            //
            // 服务已经在跑（systemd 在应用外拉起、或配置里的 `authorized` 丢了）
            // 时不要再要一次授权：上面状态行已经写着 Active，这里再出现
            // "Enable protection" 就是自相矛盾的。
            let already_running = matches!(
                status,
                crate::realtime::Status::Running { .. } | crate::realtime::Status::Starting
            );
            if installed && enabled && !authorized && !already_running {
                ui.add_space(8.0);
                if widgets::pill_button_tone(ui, "Enable protection", true, PillTone::Primary) {
                    app.core.config.realtime.authorized = true;
                    app.core.config.save();
                    app.core.realtime.request_start(&app.core.config.realtime);
                }
                ui.add_space(4.0);
                let note = if systemd {
                    "You will be asked for your password once to install the \
                     background service. After that it starts automatically at boot."
                } else {
                    "You will be asked for your password to start the on-access scanner."
                };
                ui.label(egui::RichText::new(note).color(colors::TEXT_MUTED).small());
            }
            // systemd 托管时进程异常退出会自动重启；如果 systemd 已放弃
            // （配置错误等），给用户一个显式重试入口。
            if installed && enabled && matches!(status, crate::realtime::Status::Degraded(_)) {
                ui.add_space(8.0);
                if widgets::pill_button_tone(ui, "Restart protection", false, PillTone::Neutral) {
                    // 点击即视为一次显式授权：安装脚本会用 polkit 提权，
                    // 失败时 `failure_clears_authorization` 会把标记撤掉。
                    app.core.config.realtime.authorized = true;
                    app.core.config.save();
                    app.core.realtime.request_restart(&app.core.config.realtime);
                }
            }
            // 列表改动后需要重启才会生效；不自动重启（杀 root 进程要再输密码），
            // 由用户显式确认一次。
            let needs_restart = app.core.realtime.needs_restart(&app.core.config.realtime);
            let mounts_changed = app.core.realtime.mounts_changed();
            if installed && enabled && (needs_restart || mounts_changed) {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let message = if needs_restart && mounts_changed {
                        "Folder and drive changes apply after a restart."
                    } else if mounts_changed {
                        "A drive was mounted or removed — restart to include it."
                    } else {
                        "Folder changes apply after a restart."
                    };
                    ui.label(egui::RichText::new(message).color(colors::AMBER).small());
                    if widgets::pill_button_tone(ui, "Apply", false, PillTone::Neutral) {
                        // 同上：点 Apply 就是用户对这次提权操作的明确同意。
                        app.core.config.realtime.authorized = true;
                        app.core.config.save();
                        app.core.realtime.request_restart(&app.core.config.realtime);
                    }
                });
            }

            if matches!(status, crate::realtime::Status::NotInstalled) {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Real-time protection needs the ClamAV daemon package: \
                         sudo apt install clamav-daemon",
                    )
                    .color(colors::AMBER)
                    .small(),
                );
            }

            // 超上限被跳过的文件不是"干净"：必须明确告诉用户，否则等于假干净。
            // 展示最近几条，完整清单在日志里（这类事件常常成批出现，只显示
            // 一条会让用户以为只有那一个文件没扫）。
            let skips = app.core.realtime.recent_skips();
            if !skips.is_empty() {
                ui.add_space(8.0);
                if skips.len() > 1 {
                    ui.label(
                        egui::RichText::new(format!("Not scanned ({} files):", skips.len()))
                            .color(colors::AMBER)
                            .small(),
                    );
                }
                for skip in skips.iter().take(3) {
                    ui.label(
                        egui::RichText::new(format!(
                            "Not scanned: {} ({})",
                            skip.path, skip.reason
                        ))
                        .color(colors::AMBER)
                        .small(),
                    );
                }
                if skips.len() > 3 {
                    ui.label(
                        egui::RichText::new(format!(
                            "…and {} more in the real-time log",
                            skips.len() - 3
                        ))
                        .color(colors::AMBER)
                        .small(),
                    );
                }
            }

            // 引擎报告的扫描失败/队列满意味着有文件未扫描就放行了，同样必须
            // 让用户看到（旧读取端把这些行全部丢弃）。
            let errors = app.core.realtime.recent_errors();
            if !errors.is_empty() {
                ui.add_space(8.0);
                if errors.len() > 1 {
                    ui.label(
                        egui::RichText::new(format!("Real-time scan errors ({}):", errors.len()))
                            .color(colors::RED)
                            .small(),
                    );
                }
                for err in errors.iter().take(3) {
                    ui.label(
                        egui::RichText::new(format!("Real-time scan error: {}", err.display()))
                            .color(colors::RED)
                            .small(),
                    );
                }
                if errors.len() > 3 {
                    ui.label(
                        egui::RichText::new(format!(
                            "…and {} more in the real-time log",
                            errors.len() - 3
                        ))
                        .color(colors::RED)
                        .small(),
                    );
                }
            }

            // 问题条目本身可能被截断（路径很长、reason 很长）；给一个直接打开
            // 日志的入口，用户不用去猜日志路径。
            if (!skips.is_empty() || !errors.is_empty())
                && let Some(log) = app.core.realtime.log_path()
                && widgets::pill_button_tone(ui, "Show log", false, PillTone::Neutral)
            {
                let _ = crate::paths::open_with_default(std::path::Path::new(log));
            }

            ui.add_space(14.0);
            row_divider(ui);
            ui.add_space(14.0);
            path_list_editor(
                ui,
                app,
                PathListTarget::RealtimeWatch,
                "Watched by default: Downloads, Desktop, Documents, your applications \
                 and removable drives. Add extra folders here.",
            );
            ui.add_space(14.0);
            row_divider(ui);
            ui.add_space(14.0);
            path_list_editor(
                ui,
                app,
                PathListTarget::RealtimeExclude,
                "Folders that must never be scanned on access, even inside a watched \
                 folder (pseudo-filesystems, caches, private data).",
            );
        });
}

fn realtime_status_row(ui: &mut egui::Ui, status: &crate::realtime::Status, enabled: bool) {
    use crate::realtime::Status;
    let (color, detail) = match status {
        Status::Running { pid } => (colors::GREEN, format!("Running (pid {pid})")),
        Status::Starting => (colors::ACCENT_BLUE, "Starting…".to_string()),
        Status::Off if enabled => (
            colors::AMBER,
            "Waiting for your approval — click Enable protection below".to_string(),
        ),
        Status::Off => (colors::TEXT_MUTED, "Off".to_string()),
        Status::Degraded(msg) => (colors::AMBER, msg.clone()),
        Status::Failed(msg) => (colors::RED, msg.clone()),
        Status::Unavailable(msg) => (colors::AMBER, msg.clone()),
        Status::NotInstalled => (colors::TEXT_MUTED, "Not installed".to_string()),
    };
    ui.horizontal(|ui| {
        let (dot, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
        ui.painter().circle_filled(dot.center(), 4.0, color);
        ui.add_space(2.0);
        ui.label(egui::RichText::new(status.summary()).color(color).small());
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(detail)
                .color(colors::TEXT_MUTED)
                .small(),
        );
    });
}

/// 行间细分割线：跟卡片描边同色（`BORDER`），比 egui 默认 `ui.separator()` 更淡，
/// 只在这一张卡片内部区分"两条设置"，不是 `Panel` 级的硬分割线（design skill
/// 坑 4 说的是面板边缘那种，这里是同一张卡片里主动想要的行间分隔，两者不矛盾）。
fn row_divider(ui: &mut egui::Ui) {
    widgets::row_divider(ui);
}

/// 开机自启动开关：写/删 XDG autostart 条目（见 `autostart.rs`）。
fn autostart_row(ui: &mut egui::Ui, app: &mut App) {
    let cached = *app
        .core
        .settings
        .autostart_enabled
        .get_or_insert_with(crate::autostart::is_enabled);
    let mut checked = cached;
    // 自启动的是后台代理，不是 GUI：登录后不弹窗口，直接开始实时防护、
    // 定时扫描与自动更新。
    let changed = widgets::toggle_setting_row(
        ui,
        &mut checked,
        "Start protection automatically at login",
        "Runs the CLV3000 background agent at login: real-time protection, \
         scheduled scans and database updates keep working without opening a window.",
        true,
    );
    if changed {
        match crate::autostart::set_enabled(checked) {
            Ok(()) => app.core.settings.autostart_enabled = Some(checked),
            Err(e) => app.toast(e),
        }
    }
}

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动**真实**组件的 UI 测试（见 AGENTS.md「UI 代码验证流程」）。

    use super::{
        RowAction, about_content, ai_tab, database_profile_row, day_label, ignored_row,
        next_run_label, quarantine_confirm_modal, quarantine_row, realtime_status_row,
        realtime_tab, scan_action_row, schedule_editor, settings_page,
    };
    use crate::app::App;
    use crate::app::core::{QuarantineConfirm, SettingsTab};
    use crate::config::{
        DatabaseProfile, IgnoredEntry, QuarantineEntry, ScanAction, ScheduleConfig,
    };
    use crate::localtime::Timestamp;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    /// AI tab：三个字段与两个动作按钮必须在树上。这里不点 Save（会写真实
    /// config.toml），也不点 Test connection（会走 IPC/网络）；保存与探测的
    /// 分支由 `AiOptions` 单测和代理侧联调覆盖。
    #[test]
    fn ai_tab_renders_fields_and_actions() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 800.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app
                    });
                    ai_tab(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        for label in [
            "Base URL",
            "API key",
            "Model",
            "Audit timeout",
            "Save AI settings",
            "Test connection",
            "Show API key",
        ] {
            assert!(
                harness.query_by_label(label).is_some(),
                "AI 设置页缺少控件：{label}"
            );
        }
        assert!(
            harness
                .query_by_label("No data leaves the machine until you run an audit.")
                .is_some()
                || harness
                    .query_by_label_contains("No data leaves the machine until you run an audit.")
                    .is_some(),
            "应说明审计是手动触发、默认不外发数据"
        );
    }

    /// 病毒库档位选择器：三个 chip 都要在树上（读屏/键盘可达），点一下就要
    /// 返回新档位——这是"选中了但没生效"最容易出错的地方。只驱动纯渲染函数，
    /// 不触碰 `general_tab` 的保存/停守护进程副作用。
    #[test]
    fn database_profile_chips_select_and_return_new_value() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(700.0, 400.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut (DatabaseProfile, Option<DatabaseProfile>)| {
                    if let Some(selected) = database_profile_row(ui, state.0) {
                        state.1 = Some(selected);
                    }
                },
                (DatabaseProfile::Daily, None),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        for profile in DatabaseProfile::ALL {
            assert!(
                harness.query_by_label(profile.accessible_label()).is_some(),
                "档位 {:?} 必须出现在选择器里",
                profile
            );
        }
        // 默认档位下点自己：不产生变更（避免每次重绘都写一次配置）。
        harness
            .get_by_label(DatabaseProfile::Daily.accessible_label())
            .click();
        harness.run();
        assert_eq!(harness.state().1, None);

        // 点「完整库」：必须返回 Full，而不是悄悄忽略。
        harness
            .get_by_label(DatabaseProfile::Full.accessible_label())
            .click();
        harness.run();
        assert_eq!(harness.state().1, Some(DatabaseProfile::Full));
    }

    /// 结果页里的处置方式选择器：三个 chip 都要可查询，点击必须返回新值；
    /// 只驱动纯渲染函数，不触碰 `scan_action_row_ui` 的 `config.save()` 副作用。
    #[test]
    fn scan_action_chips_select_and_return_new_value() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(700.0, 400.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut (ScanAction, Option<ScanAction>)| {
                    if let Some(selected) = scan_action_row(ui, state.0) {
                        state.1 = Some(selected);
                    }
                },
                (ScanAction::Quarantine, None),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        for action in ScanAction::ALL {
            assert!(
                harness.query_by_label(action.accessible_label()).is_some(),
                "处置方式 {action:?} 必须出现在选择器里"
            );
        }
        // 点自己不算变更，避免每次重绘都写一次配置。
        harness
            .get_by_label(ScanAction::Quarantine.accessible_label())
            .click();
        harness.run();
        assert_eq!(harness.state().1, None);

        harness
            .get_by_label(ScanAction::Delete.accessible_label())
            .click();
        harness.run();
        assert_eq!(harness.state().1, Some(ScanAction::Delete));

        harness
            .get_by_label(ScanAction::Report.accessible_label())
            .click();
        harness.run();
        assert_eq!(harness.state().1, Some(ScanAction::Report));
    }

    /// 超过单文件上限被跳过的文件必须显式出现在设置页：跳过不是"干净"，
    /// 静默吞掉等于假干净。
    #[test]
    fn realtime_tab_reports_skipped_files() {
        let skip = crate::realtime::SkipRecord {
            path: "/home/u/big.iso".to_string(),
            reason: "larger than 100 MB; not scanned".to_string(),
            ts: 0,
        };
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.realtime.set_skips_for_test(vec![skip.clone()]);
                        app
                    });
                    realtime_tab(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness
                .query_by_label("Not scanned: /home/u/big.iso (larger than 100 MB; not scanned)")
                .is_some(),
            "被跳过的文件必须出现在实时监控设置页"
        );
    }

    /// 引擎上报的扫描错误（执行扫描失败/超时、队列满放行）必须出现在设置页：
    /// 这些文件是"没扫就放行"，静默丢弃等于假保护。旧读取端把 `CLV3000-`
    /// 前缀的行全部丢掉，这里补上回归保护。多条不同路径的错误必须都显示，
    /// 而不是只有最近一条。
    #[test]
    fn realtime_tab_reports_engine_errors() {
        let errors = vec![
            crate::realtime::ErrorRecord {
                path: Some("<exec>".to_string()),
                reason: "exec scan failed: timed out; allowed".to_string(),
                ts: 0,
            },
            crate::realtime::ErrorRecord {
                path: Some("/home/u/a.sh".to_string()),
                reason: "exec scan queue full; allowed unscanned".to_string(),
                ts: 0,
            },
        ];
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.realtime.set_errors_for_test(errors.clone());
                        app
                    });
                    realtime_tab(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        // 最新的在前。
        assert!(
            harness
                .query_by_label(
                    "Real-time scan error: /home/u/a.sh: exec scan queue full; allowed unscanned"
                )
                .is_some(),
            "队列满放行的文件必须出现在实时监控设置页"
        );
        assert!(
            harness
                .query_by_label(
                    "Real-time scan error: <exec>: exec scan failed: timed out; allowed"
                )
                .is_some(),
            "执行扫描失败必须出现在实时监控设置页"
        );
        assert!(
            harness
                .query_by_label("Real-time scan errors (2):")
                .is_some(),
            "多条错误要显示总数，而不是只显示最近一条"
        );
    }

    /// 服务已经在跑时，设置页不能再显示 "Enable protection"：状态行写着
    /// Active，下面再要一次授权自相矛盾。真实场景是 systemd 在 CLV3000 之外
    /// 拉起服务、或配置里的 `authorized` 被清掉/改坏。
    #[test]
    fn realtime_tab_hides_enable_button_while_running() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        assert!(
                            !app.core.config.realtime.authorized,
                            "本用例的前提是配置里尚未授权"
                        );
                        app.core
                            .realtime
                            .apply_snapshot(crate::agent::RealtimeSnapshot {
                                status: crate::realtime::Status::Running { pid: 4242 },
                                ..Default::default()
                            });
                        app
                    });
                    realtime_tab(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness
                .query_by_label("Active — watching for threats")
                .is_some(),
            "运行中必须如实显示 Active"
        );
        assert!(
            harness.query_by_label("Enable protection").is_none(),
            "已经在运行时不应再要一次授权（Enable protection）"
        );
    }

    /// 实时监控 tab：两个路径列表都必须渲染成「每行路径 + 行尾 −」+ 底部「+」，
    /// 而不是旧的逗号分隔文本框。只做只读断言，不点任何会落盘 config 的按钮。
    #[test]
    fn realtime_tab_renders_editable_folder_lists() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app
                    });
                    realtime_tab(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness.query_by_label("Real-time protection").is_some(),
            "实时监控开关必须存在"
        );
        // 路径本身是标准 `egui::Label`，会进 accesskit 树；`bold_label` 是自绘
        // 文本（不进树），所以这里断言"列表里有真实路径条目"而不是标题。
        assert!(
            harness.query_by_label("~/Downloads").is_some(),
            "默认监听目录 ~/Downloads 必须以一行路径的形式出现"
        );
        assert!(
            harness.query_by_label("/proc").is_some(),
            "默认排除目录 /proc 必须出现在列表里"
        );

        // 默认监听清单 + 默认排除清单，每行一个「−」按钮。
        let remove_buttons = harness.get_all_by_label("Remove this folder").count();
        let expected = crate::config::RealtimeOptions::default().watch_paths.len()
            + crate::config::RealtimeOptions::default()
                .exclude_paths
                .len();
        assert_eq!(remove_buttons, expected, "每一条路径都应该有一个删除按钮");
        // 每个列表下方一个「+」。
        assert_eq!(
            harness.get_all_by_label("Add a folder…").count(),
            2,
            "监听与排除两个列表各需要一个添加按钮"
        );
    }

    /// 服务中断（systemd 正在退避重试 / 已放弃）时，状态行必须显示"保护中断"
    /// 和具体原因，而不是笼统的 Off——用户需要知道保护当前没生效。
    #[test]
    fn realtime_status_row_shows_degraded_reason() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 200.0))
            .with_max_steps(10)
            .build_ui(|ui| {
                realtime_status_row(
                    ui,
                    &crate::realtime::Status::Degraded(
                        "Real-time protection stopped (systemd result: exit-code).".to_string(),
                    ),
                    true,
                );
            });
        crate::theme::apply(&harness.ctx);
        harness.run();
        assert!(
            harness.query_by_label("Protection interrupted").is_some(),
            "中断状态必须显示总览文案"
        );
        assert!(
            harness
                .query_by_label("Real-time protection stopped (systemd result: exit-code).")
                .is_some(),
            "中断状态必须带上具体原因，便于用户/支持人员定位"
        );
    }

    /// 计划编辑器里"小时 / 分钟"两个下拉框必须上下对齐。
    ///
    /// 2026-10 用户反馈"时间选择区域的小时和分钟没有对齐"（实测两个下拉框的
    /// 垂直中心相差 7px）。
    ///
    /// 根因不是"两个文案宽度不同"（那只影响宽度，不影响高度），而是 egui 的
    /// ComboBox 不是"按内容定高"的控件：它取「所在行当前可用高度」与
    /// `interact_size.y` 的**较大者**作为自身高度（egui-0.36
    /// `containers/combo_box.rs` 的 `button_frame`）。本主题把 `button_padding`
    /// 调成 (14, 8) 但没动 `interact_size`，它还是 egui 默认的 18px，而下拉框
    /// 的实际内容高约 32px——同一行里两个下拉框按不同基准参与行的交叉轴
    /// 对齐，越靠后偏得越多。
    ///
    /// 修法见 `schedule_editor`：把该行的 `interact_size.y` 提到下拉框的实际
    /// 内容高度。
    ///
    /// 判据：两个下拉框的**垂直中心**必须一致（允许 1px 的取整误差）。
    #[test]
    fn schedule_hour_minute_dropdowns_are_aligned() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, sched: &mut ScheduleConfig| {
                    schedule_editor(ui, sched);
                },
                ScheduleConfig {
                    days_mask: 0b0100_1010,
                    hour: 9,
                    minute: 30,
                    scan_full: false,
                    daily: false,
                },
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        // ComboBox 在 accesskit 树里是 `Role::ComboBox`，值就是选中的文本。
        let hour = harness.get_by_value("09").rect();
        let minute = harness.get_by_value("30").rect();

        let hour_center = hour.center().y;
        let minute_center = minute.center().y;
        assert!(
            (hour_center - minute_center).abs() <= 1.0,
            "小时/分钟下拉框未上下对齐：小时中心 y={hour_center:.1}，分钟中心 y={minute_center:.1}，\
             相差 {:.1}px（小时 {:?}，分钟 {:?}）",
            (hour_center - minute_center).abs(),
            hour,
            minute
        );
    }

    /// 「每天」chip：选中后忽略星期选择，星期 chip 不再占位；再点一次恢复。
    /// 纯渲染状态测试，不落盘 config。
    #[test]
    fn schedule_daily_toggle_hides_weekday_chips() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, sched: &mut ScheduleConfig| {
                    schedule_editor(ui, sched);
                },
                ScheduleConfig {
                    days_mask: 1 << 0,
                    hour: 9,
                    minute: 0,
                    scan_full: false,
                    daily: false,
                },
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness.query_by_label("Monday").is_some(),
            "未开启每天时，星期选择必须可见"
        );
        harness.get_by_label("Every day").click();
        harness.run();
        assert!(harness.state().daily, "点击 Every day 后计划应切换为每天");
        assert!(
            harness.query_by_label("Monday").is_none(),
            "每天模式下不再显示星期 chip"
        );

        // 再点一次恢复为按星期。
        harness.get_by_label("Every day").click();
        harness.run();
        assert!(!harness.state().daily);
        assert!(harness.query_by_label("Monday").is_some());
    }

    /// 布局回归：「每天」预设与周一到周日必须在同一行，不再各占一行留下
    /// 一大块空白。
    #[test]
    fn schedule_preset_and_weekdays_share_one_row() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, sched: &mut ScheduleConfig| {
                    schedule_editor(ui, sched);
                },
                ScheduleConfig {
                    days_mask: 1 << 0,
                    hour: 9,
                    minute: 0,
                    scan_full: false,
                    daily: false,
                },
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let every = harness.get_by_label("Every day").rect();
        let monday = harness.get_by_label("Monday").rect();
        assert!(
            (every.center().y - monday.center().y).abs() <= 1.0,
            "「Every day」与星期 chip 应同一行：every y={:.1}，monday y={:.1}",
            every.center().y,
            monday.center().y
        );
        assert!(
            monday.left() >= every.right(),
            "星期 chip 应紧跟在「Every day」右侧，而不是另起一行"
        );
        for name in [
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
        ] {
            let rect = harness.get_by_label(name).rect();
            assert!(
                (rect.center().y - monday.center().y).abs() <= 1.0,
                "{name} 应与其他星期在同一行，实际 y={:.1}",
                rect.center().y
            );
        }
    }

    /// 回归：用下拉框改小时/分钟后，`schedule_editor` 必须报告"有改动"，
    /// 否则调用方不会写回配置，重绘时又显示旧值（用户看到"选了没反应"）。
    #[test]
    fn schedule_time_dropdown_changes_are_reported() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut (ScheduleConfig, bool)| {
                    // latch：`run()` 会推进多帧，点击那一帧返回 true，之后几帧
                    // 没有变化返回 false；测试要累计观察。
                    state.1 |= schedule_editor(ui, &mut state.0);
                },
                (
                    ScheduleConfig {
                        days_mask: 1 << 0,
                        hour: 9,
                        minute: 0,
                        scan_full: false,
                        daily: false,
                    },
                    false,
                ),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        // 打开小时下拉框并选择 01（靠近顶部，弹窗项在可视区内；分钟选项是
        // 5 的倍数，不会撞 "01"）。
        harness.get_by_value("09").click();
        harness.run();
        harness.get_by_label("01").click();
        harness.run();
        assert_eq!(harness.state().0.hour, 1, "小时选择必须写回状态");
        assert!(harness.state().1, "小时变化必须报告 changed，才能落盘");

        // 分钟下拉框：选 05。
        harness.get_by_value("00").click();
        harness.run();
        harness.get_by_label("05").click();
        harness.run();
        assert_eq!(harness.state().0.minute, 5, "分钟选择必须写回状态");
        assert!(harness.state().1, "分钟变化必须报告 changed");
    }

    /// 设置页的「下次运行」文案：今天/明天/本周内星期几/更远日期。
    #[test]
    fn next_run_label_is_human_readable() {
        fn at(day: u16, hour: u16, minute: u16) -> Timestamp {
            Timestamp {
                year: 2026,
                month: 10,
                day,
                hour,
                minute,
            }
        }
        // 2026-10-26 是周一。
        let now = at(26, 8, 0);
        assert_eq!(next_run_label(&at(26, 9, 0), &now), "today at 09:00");
        assert_eq!(next_run_label(&at(27, 9, 0), &now), "tomorrow at 09:00");
        assert_eq!(next_run_label(&at(28, 9, 0), &now), "Wednesday at 09:00");
        // 7 天以后不再写星期几（用户还要自己数日历），直接给日期。
        assert_eq!(
            next_run_label(
                &Timestamp {
                    year: 2026,
                    month: 11,
                    day: 2,
                    hour: 9,
                    minute: 0,
                },
                &now
            ),
            "11/02 09:00"
        );
    }

    /// 隔离区确认弹窗：Restore/Delete 都先确认；点 Cancel 关闭且不动文件。
    #[test]
    fn quarantine_actions_require_confirmation() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.quarantined = vec![QuarantineEntry {
                            original_path: "/home/you/Downloads/sample.exe".to_string(),
                            virus_name: "Eicar-Test-Signature".to_string(),
                            quarantined_at: Timestamp::now(),
                            stored_name: "sample.exe.quarantined".to_string(),
                        }];
                        app.core.settings.quarantine_confirm = Some((0, QuarantineConfirm::Delete));
                        app
                    });
                    quarantine_confirm_modal(ui.ctx(), app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness.query_by_label("Delete permanently?").is_some(),
            "删除必须先弹出确认弹窗"
        );
        harness.get_by_label("Cancel").click();
        harness.run();
        assert!(
            harness
                .state()
                .as_ref()
                .unwrap()
                .core
                .settings
                .quarantine_confirm
                .is_none(),
            "Cancel 应关闭确认弹窗"
        );
        assert_eq!(
            harness
                .state()
                .as_ref()
                .unwrap()
                .core
                .config
                .quarantined
                .len(),
            1,
            "取消后隔离条目必须保持不变"
        );
    }

    fn sample_quarantine_entry() -> QuarantineEntry {
        QuarantineEntry {
            original_path: "/home/you/Downloads/sample.exe".to_string(),
            virus_name: "Eicar-Test-Signature".to_string(),
            quarantined_at: Timestamp::now(),
            stored_name: "sample.exe.quarantined".to_string(),
        }
    }

    /// 回归：隔离区与忽略列表拆成两个 tab，同一时刻只渲染当前 tab 的列表
    /// （曾经两列塞在一页，窗口一窄按钮就被挤到单独一行）。
    #[test]
    fn quarantine_and_ignored_are_separate_tabs() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.quarantined = vec![sample_quarantine_entry()];
                        app.core.config.ignored = vec![IgnoredEntry {
                            path: "/home/you/Tools/eicar.com".to_string(),
                            virus_name: "Eicar-Test-Signature".to_string(),
                            ignored_at: Some(Timestamp::now()),
                        }];
                        app.core.settings.tab = SettingsTab::Quarantine;
                        app
                    });
                    settings_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness.query_by_label("Restore").is_some(),
            "Quarantine tab 必须渲染隔离区列表"
        );
        assert!(
            harness.query_by_label("Remove").is_none(),
            "忽略列表不能和隔离区同页渲染"
        );

        harness.get_by_label("Ignored").click();
        harness.run();
        assert_eq!(
            harness.state().as_ref().unwrap().core.settings.tab,
            SettingsTab::Ignored
        );
        assert!(
            harness.query_by_label("Remove").is_some(),
            "Ignored tab 必须渲染忽略列表"
        );
        assert!(
            harness.query_by_label("Restore").is_none(),
            "隔离区列表不能出现在 Ignored tab"
        );
    }

    /// 行卡布局回归：Restore/Delete 放在文字块右侧的**同一行**（不再各自占一
    /// 行把卡撑高），并分别返回对应动作。
    #[test]
    fn quarantine_row_actions_are_inline_and_clickable() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 240.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut (QuarantineEntry, RowAction)| {
                    let action = quarantine_row(ui, &state.0);
                    if !matches!(action, RowAction::None) {
                        state.1 = action;
                    }
                },
                (sample_quarantine_entry(), RowAction::None),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let restore = harness.get_by_label("Restore").rect();
        let delete = harness.get_by_label("Delete").rect();
        let path = harness
            .get_by_label("/home/you/Downloads/sample.exe")
            .rect();
        assert!(
            (restore.center().y - delete.center().y).abs() < 2.0,
            "Restore/Delete 必须在同一行，不能各占一行"
        );
        assert!(
            restore.min.x > path.max.x,
            "按钮必须在文字块右侧（不能折到下一行）"
        );
        assert!(delete.min.x > restore.max.x, "Delete 应位于最右侧");
        let overlaps_y = |a: egui::Rect, b: egui::Rect| a.min.y < b.max.y && b.min.y < a.max.y;
        assert!(
            overlaps_y(restore, path),
            "按钮行应与路径行在垂直方向重叠，说明按钮内嵌在行卡里"
        );

        harness.get_by_label("Restore").click();
        harness.run();
        assert_eq!(harness.state().1, RowAction::Restore);

        harness.get_by_label("Delete").click();
        harness.run();
        assert_eq!(harness.state().1, RowAction::Delete);
    }

    /// 忽略列表行卡：Remove 与文字块同一行、点一下返回 true。
    #[test]
    fn ignored_row_remove_is_inline_and_clickable() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 240.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut (IgnoredEntry, bool)| {
                    if ignored_row(ui, &state.0) {
                        state.1 = true;
                    }
                },
                (
                    IgnoredEntry {
                        path: "/home/you/Tools/eicar.com".to_string(),
                        virus_name: "Eicar-Test-Signature".to_string(),
                        ignored_at: Some(Timestamp::now()),
                    },
                    false,
                ),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let remove = harness.get_by_label("Remove").rect();
        let path = harness.get_by_label("/home/you/Tools/eicar.com").rect();
        assert!(remove.min.x > path.max.x, "Remove 必须在文字块右侧");
        let overlaps_y = |a: egui::Rect, b: egui::Rect| a.min.y < b.max.y && b.min.y < a.max.y;
        assert!(
            overlaps_y(remove, path),
            "Remove 应与路径行在垂直方向重叠（内嵌在行卡里）"
        );

        harness.get_by_label("Remove").click();
        harness.run();
        assert!(harness.state().1, "点击 Remove 必须上报解除忽略");
    }

    /// 分组标题文案：今天/昨天/今年内日期（月名 + 日）/跨年日期（带年份）。
    #[test]
    fn day_label_is_human_readable() {
        let today = Timestamp {
            year: 2026,
            month: 12,
            day: 13,
            hour: 12,
            minute: 0,
        };
        let at = |year, month, day| Timestamp {
            year,
            month,
            day,
            hour: 9,
            minute: 0,
        };
        assert_eq!(day_label(&at(2026, 12, 13), &today), "Today");
        assert_eq!(day_label(&at(2026, 12, 12), &today), "Yesterday");
        assert_eq!(day_label(&at(2026, 10, 26), &today), "October 26");
        assert_eq!(day_label(&at(2025, 10, 26), &today), "October 26, 2025");
        // 月份被手改成越界值也不能 panic（panic=abort）。
        assert_eq!(day_label(&at(2026, 99, 1), &today), "December 1");
    }

    /// 隔离列表按天分组：同一天的条目共用一个日期标题，条目行内不再出现
    /// 日期/时刻（回归"日期右对齐在每行里忽长忽短"的错位问题）。
    #[test]
    fn quarantine_list_is_grouped_by_day_without_per_item_dates() {
        let today = Timestamp::now();
        let yesterday = Timestamp::from_days(today.days_since_epoch() - 1, 10, 3);
        let older = Timestamp::from_days(today.days_since_epoch() - 40, 8, 30);
        let entry_at = |name: &str, path: &str, at: Timestamp| QuarantineEntry {
            original_path: path.to_string(),
            virus_name: name.to_string(),
            quarantined_at: at,
            stored_name: format!("{name}.quarantined"),
        };
        let old_heading = day_label(&older, &today);

        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        // 故意乱序：分组渲染必须自己按时间倒序排。
                        app.core.config.quarantined = vec![
                            entry_at("Old.Threat", "/home/you/Downloads/old.exe", older),
                            entry_at(
                                "Today.First",
                                "/home/you/Downloads/today-first.exe",
                                Timestamp {
                                    hour: 8,
                                    minute: 10,
                                    ..today
                                },
                            ),
                            entry_at(
                                "Yesterday.Threat",
                                "/home/you/Downloads/yesterday.exe",
                                yesterday,
                            ),
                            entry_at(
                                "Today.Second",
                                "/home/you/Downloads/today-second.exe",
                                Timestamp {
                                    hour: 11,
                                    minute: 45,
                                    ..today
                                },
                            ),
                        ];
                        app.core.settings.tab = SettingsTab::Quarantine;
                        app
                    });
                    settings_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness.query_by_label("Today").is_some(),
            "当天的隔离条目必须有 Today 分组标题"
        );
        assert!(
            harness.query_by_label("Yesterday").is_some(),
            "昨天的隔离条目必须有 Yesterday 分组标题"
        );
        assert!(
            harness.query_by_label(&old_heading).is_some(),
            "更早的隔离条目必须有日期分组标题"
        );
        // 行内不再画时刻：旧实现是 "Today 08:10" / "12/13 11:45" 这类标签。
        assert!(
            harness.query_by_label("Today 08:10").is_none()
                && harness.query_by_label("12/13 11:45").is_none(),
            "条目行内不应再显示日期/时刻"
        );
        // 当天两个条目共用一个标题（标题只出现一次）。
        assert_eq!(
            harness.get_all_by_label("Today").count(),
            1,
            "同一天的条目必须共用一个小标题"
        );
    }

    /// About tab 必须把需求里点名的信息都渲染出来：应用版本、ClamAV 引擎/病毒库
    /// 版本、系统规格、两个项目链接。喂固定值驱动纯渲染函数，不碰真实 clamscan。
    ///
    /// 注意 `bold_label`（品牌名/链接标题）是自绘文本、不进 accesskit 树，
    /// 所以这里断言标准 `Label`，品牌文字靠肉眼/预览图覆盖。
    #[test]
    fn about_tab_shows_versions_system_specs_and_links() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 1200.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, _: &mut ()| {
                    let system = crate::system_info::SystemInfo::gather();
                    about_content(ui, "1.4.4", "28167 (Sat Oct 28 09:32:57 2026)", &system);
                },
                (),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let version = format!("Version {}", env!("CARGO_PKG_VERSION"));
        for label in [
            version.as_str(),
            "Engine version",
            "1.4.4",
            "Virus database",
            "28167 (Sat Oct 28 09:32:57 2026)",
            "Operating system",
            "Processor",
            "Memory",
            "Storage",
            "https://github.com/sopaco/CLV3000",
            "https://clv3000.netlify.app/",
        ] {
            assert!(
                harness.query_by_label(label).is_some(),
                "About 页缺少 {label:?}"
            );
        }
    }

    /// 品牌卡整块、Links 两行整行都必须可点，并各自打开正确地址。
    ///
    /// 只断言 egui 产出的 `OpenUrl` 命令，不真的拉起浏览器——测试机没有桌面
    /// 会话也不会弹窗，同时能精确验证"点哪块打开哪个 URL"。
    #[test]
    fn about_hero_and_link_rows_open_urls() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 1200.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, _: &mut ()| {
                    let system = crate::system_info::SystemInfo::gather();
                    about_content(ui, "1.4.4", "28167", &system);
                },
                (),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let click_and_collect = |harness: &mut Harness<'_, ()>, label: &str| -> Vec<String> {
            harness.get_by_label(label).click();
            harness.step();
            harness
                .output()
                .platform_output
                .commands
                .iter()
                .filter_map(|command| match command {
                    egui::OutputCommand::OpenUrl(open) => Some(open.url.clone()),
                    _ => None,
                })
                .collect()
        };

        assert_eq!(
            click_and_collect(&mut harness, "Open official website in browser"),
            vec![super::WEBSITE_URL.to_string()],
            "点品牌卡必须打开官网"
        );
        assert_eq!(
            click_and_collect(&mut harness, "Open GitHub in browser"),
            vec![super::GITHUB_URL.to_string()],
            "GitHub 链接必须打开仓库地址"
        );
        assert_eq!(
            click_and_collect(&mut harness, "Open Website in browser"),
            vec![super::WEBSITE_URL.to_string()],
            "Website 链接必须打开官网"
        );
    }

    /// About 页是只读信息页：普通文字悬停不能出现文本编辑的 I-beam 光标；
    /// 可点的品牌卡/链接行悬停则必须是手型光标。
    #[test]
    fn about_page_text_has_no_text_cursor_and_links_use_pointer() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 1200.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, _: &mut ()| {
                    let system = crate::system_info::SystemInfo::gather();
                    about_content(ui, "1.4.4", "28167", &system);
                },
                (),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        harness.get_by_label("1.4.4").hover();
        harness.run();
        assert_ne!(
            harness.output().platform_output.cursor_icon,
            egui::CursorIcon::Text,
            "只读版本号悬停不能出现文本编辑光标"
        );

        harness.get_by_label("Open GitHub in browser").hover();
        harness.run();
        assert_eq!(
            harness.output().platform_output.cursor_icon,
            egui::CursorIcon::PointingHand,
            "GitHub 链接行悬停应显示手型光标"
        );
    }

    /// 设置页 tab 栏必须能点到 About，并且真的渲染了 About 内容——不是只加了
    /// 一个枚举变体却忘了接分支。
    #[test]
    fn settings_page_has_reachable_about_tab() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        // 预置版本串：About 页打开时不会向代理发 IPC。
                        app.core.virus_db.engine_version = Some("1.4.4".to_string());
                        app.core.virus_db.db_version = Some("28167".to_string());
                        app
                    });
                    settings_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        harness.get_by_label("About").click();
        harness.run();

        let app = harness.state().as_ref().expect("App 已创建");
        assert_eq!(app.core.settings.tab, SettingsTab::About);
        assert!(
            harness
                .query_by_label("https://github.com/sopaco/CLV3000")
                .is_some(),
            "About tab 打开后必须显示 GitHub 链接"
        );
    }
}
