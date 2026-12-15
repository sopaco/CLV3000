//! 设置页：五个 tab——General（应用级开关）、AI（推理点配置）、Quarantine（隔离区）、
//! Ignored（忽略列表）和 About（版本 / 系统规格 / 链接）。
//! 日常会调的开关排在最前；隔离区/忽略列表是出事后才去翻的管理型内容，
//! About 是只读信息页，放最后，且各自单独一页——两类条目字段和动作都不一样，
//! 挤在同一页只能左右分栏，宽窗口下按钮被压到独立一行，留白很难看。
//! 跟仪表盘/扫描页那种"内容居中"的视觉语言不同：这里是列表/开关为主的工具型
//! 页面，走常规的顶部对齐布局（标题 → tab 栏 → 内容），不套 `vertically_centered`。

use super::App;
use super::core::{QuarantineConfirm, SettingsTab};
use crate::config::{IgnoredEntry, QuarantineEntry};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets::{self, PillTone};
use eframe::egui;
use egui::{Stroke, Vec2};

pub(super) fn settings_page(ui: &mut egui::Ui, app: &mut App) {
    // 页头跟其他页面同一套（图标砖 + 标题 + 副标题），页面头部锚点统一。
    ui.add_space(20.0);
    widgets::page_header(
        ui,
        icons::gear,
        "Settings",
        "Preferences, quarantine and app info",
        |_| {},
    );
    ui.add_space(14.0);

    let tab = app.core.settings.tab;
    // 窄窗口（最小 440px）下五个 tab 一行放不下：wrapped 让后面的 tab 换到第二行，
    // 而不是被右缘裁掉、变成点不到的死 tab。
    ui.horizontal_wrapped(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        // 应用级开关最常调，排最前；隔离区/忽略列表属于"出事后才去翻"的
        // 管理型内容，放最后。
        if widgets::tab_button(ui, "General", tab == SettingsTab::General) {
            app.core.settings.tab = SettingsTab::General;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "AI", tab == SettingsTab::Ai) {
            app.core.settings.tab = SettingsTab::Ai;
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
                    SettingsTab::Quarantine => quarantine_tab(ui, app),
                    SettingsTab::Ignored => ignored_tab(ui, app),
                    SettingsTab::About => about_tab(ui, app),
                }
            });
        });
    });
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
        // 配置是外部 JSON，月份可能被手改成越界值；宁可按十二月显示也不 panic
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
                    // 还原/删除里只有删除是破坏性动作：还原用蓝色描边（恢复性），
                    // 删除才发红（不可撤销）。
                    if widgets::pill_button(ui, "Delete", true) {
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

    about_content(ui, &engine, &database, crate::system_info::SystemInfo::cached());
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

/// 「General」tab：应用级开关的统一分组。按用途拆成「启动与后台」「检测」
/// 两组，每组自带标题与小卡片；扫视时先分组再找开关。
fn general_tab(ui: &mut egui::Ui, app: &mut App) {
    settings_section(ui, "Startup & background", |ui| {
        autostart_row(ui, app);
        ui.add_space(14.0);
        row_divider(ui);
        ui.add_space(14.0);
        auto_scan_rows(ui, app);
    });
    settings_section(ui, "Detection", |ui| {
        removable_drives_row(ui, app);
        #[cfg(windows)]
        {
            ui.add_space(14.0);
            row_divider(ui);
            ui.add_space(14.0);
            context_menu_row(ui, app);
        }
        #[cfg(not(windows))]
        {
            ui.add_space(14.0);
            row_divider(ui);
            ui.add_space(14.0);
            context_menu_row(ui, app);
        }
    });
}

/// 带标题的分组卡片。标题在卡外（小号次级色），让"组"比"行"高一层级；
/// 组与组之间留白大于组内行距，扫视时先分组再找开关。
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
            // 吃满列宽（同 quarantine/ignored 行卡；固定宽在宽窗口下右侧留一大条
            // 空白，跟其它页满宽的卡片不搭）。
            ui.set_min_width(ui.available_width());
            body(ui);
        });
    ui.add_space(18.0);
}

/// 「AI」tab：OpenAI 兼容推理点配置。
///
/// 文本字段不能每帧写 `config.toml`（会把磁盘写爆，也会让用户打字到一半被
/// 后台线程读到半截 key），所以编辑先落在 `settings.ai_draft`，点 Save 才提交。
/// 「Test connection」走后台线程异步探测，结果由 `poll_background` 回填。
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
        ui.add_space(8.0);
        // 自绘复选框（跟 General 页同款），而不是 egui 内置 ui.checkbox：
        // 内置控件的方框/文字颜色走 visuals 默认值，在深色卡片上对比失调。
        widgets::toggle_checkbox_labeled(
            ui,
            &mut app.core.settings.ai_show_key,
            true,
            "Show API key",
        );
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
                timeout_stepper(ui, &mut draft.timeout_minutes);
            });
        });
        if env_fallback {
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new(
                    "Empty fields fall back to CLV3000_AI_URL / CLV3000_AI_K / \
                     CLV3000_AI_MODELNAME from the process environment.",
                )
                .color(colors::TEXT_MUTED)
                .small(),
            );
        }
    });

    settings_section(ui, "What the audit does", |ui| {
        for line in [
            "Runs only when you press Run audit — there is no background AI scanning.",
            "Read-only tools inspect processes, sockets, autostart entries, launch agents and \
             registry Run keys, shell profiles and file metadata.",
            "ClamAV can be asked to scan a specific suspicious file, so signatures and reasoning \
             complement each other.",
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
                    app.core.start_ai_probe(config);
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
///
/// 容器自己画（BG_APP 底 + BORDER 描边的小圆角框），TextEdit 只负责文本本身
/// （`frame(false)`）。egui 内置 TextEdit 的框用 `visuals.extreme_bg_color`
/// 与默认内边距，在深色卡片上是一块生硬的贴片，高度/圆角也跟自绘控件对不上。
fn ai_text_field(ui: &mut egui::Ui, label: &str, hint: &str, value: &mut String, password: bool) {
    ui.label(
        egui::RichText::new(label)
            .color(colors::TEXT_PRIMARY)
            .size(13.0),
    );
    ui.add_space(6.0);
    let frame = egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(12, 9));
    let mut edit_response = None;
    let shown = frame.show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let mut edit = egui::TextEdit::singleline(value)
            .hint_text(egui::RichText::new(hint).color(colors::TEXT_MUTED))
            .desired_width(f32::INFINITY)
            .text_color(colors::TEXT_PRIMARY)
            .font(egui::TextStyle::Body)
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::ZERO);
        if password {
            edit = edit.password(true);
        }
        edit_response = Some(ui.add(edit));
    });
    // 聚焦（或鼠标悬停）时叠一圈更亮的描边，给出输入焦点反馈。
    // 焦点状态在渲染后才拿得到，所以画在 frame 之上，而不是重建 frame。
    let response = edit_response.expect("frame body always renders the text edit");
    let rect = shown.response.rect;
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect,
            crate::theme::radius::MD_PX,
            Stroke::new(1.0, colors::ACCENT_BLUE),
            egui::epaint::StrokeKind::Inside,
        );
    } else if ui.rect_contains_pointer(rect) {
        ui.painter().rect_stroke(
            rect,
            crate::theme::radius::MD_PX,
            Stroke::new(1.0, colors::BORDER_STRONG),
            egui::epaint::StrokeKind::Inside,
        );
    }
}

/// 审计超时的步进器：`− 15 min +`。替掉难看的 egui DragValue（浅色系统主题下
/// 是一块白底输入框；深色下又跟卡片同色）。范围 1..=60 分钟，到边界时按钮变灰。
fn timeout_stepper(ui: &mut egui::Ui, minutes: &mut u32) {
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(6, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if stepper_button(ui, "−", "Decrease audit timeout", *minutes > 1) {
                    *minutes = minutes.saturating_sub(1).max(1);
                }
                ui.allocate_ui_with_layout(
                    Vec2::new(58.0, 22.0),
                    egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                    |ui| {
                        ui.label(
                            egui::RichText::new(format!("{minutes} min"))
                                .color(colors::TEXT_PRIMARY)
                                .size(13.0),
                        );
                    },
                );
                if stepper_button(ui, "+", "Increase audit timeout", *minutes < 60) {
                    *minutes = (*minutes + 1).min(60);
                }
            });
        });
}

/// 步进器的小方按钮（24×24）：自绘圆角底 + 居中符号，补 widget_info 以便
/// 屏幕阅读器与 kittest 能按名字找到。
fn stepper_button(ui: &mut egui::Ui, glyph: &str, accessible: &str, enabled: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(
        Vec2::splat(24.0),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let interact = if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    };
    interact.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, accessible.to_owned())
    });
    let hot = enabled && interact.hovered();
    let fill = if hot {
        colors::ACCENT_BLUE_BG
    } else {
        colors::BG_CARD
    };
    let stroke = Stroke::new(
        1.0,
        if enabled {
            if hot { colors::BORDER_STRONG } else { colors::BORDER }
        } else {
            colors::BORDER
        },
    );
    let painter = ui.painter();
    painter.rect_filled(rect, crate::theme::radius::SM_PX, fill);
    painter.rect_stroke(
        rect,
        crate::theme::radius::SM_PX,
        stroke,
        egui::epaint::StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        glyph,
        egui::FontId::proportional(14.0),
        if enabled {
            if hot {
                colors::TEXT_PRIMARY
            } else {
                colors::TEXT_SECONDARY
            }
        } else {
            colors::TEXT_MUTED
        },
    );
    enabled && interact.clicked()
}

/// 自动扫描两件套：开机扫描 / 定时扫描（周内天 + 固定时刻）。
fn auto_scan_rows(ui: &mut egui::Ui, app: &mut App) {
    let mut boot = app.core.config.auto_scan_on_boot;
    if widgets::toggle_setting_row(
        ui,
        &mut boot,
        "Scan at startup",
        "Runs a quick scan when CLV3000 starts",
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
        "Runs automatically on the days and time you pick",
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

    ui.add_space(14.0);
    row_divider(ui);
    ui.add_space(14.0);

    let mut after_update = app.core.config.auto_scan_after_update;
    if widgets::toggle_setting_row(
        ui,
        &mut after_update,
        "Scan after database update",
        "Runs a quick scan when new virus definitions are installed",
        true,
    ) {
        app.core.config.auto_scan_after_update = after_update;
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

/// 定时扫描的计划编辑器：星期几多选 + 时刻 + 扫描类型。返回是否有改动。
fn schedule_editor(ui: &mut egui::Ui, sched: &mut crate::config::ScheduleConfig) -> bool {
    let mut changed = false;
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Runs on")
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                );
                for (i, (short, name)) in WEEKDAYS.iter().enumerate() {
                    if widgets::toggle_chip(ui, short, name, sched.includes_day(i as u8)) {
                        sched.days_mask ^= 1 << i;
                        changed = true;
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
                        for h in (0..60u8).step_by(5) {
                            ui.selectable_value(&mut sched.minute, h, format!("{h:02}"));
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
    changed
}

/// 行间细分割线：跟卡片描边同色（`BORDER`），比 egui 默认 `ui.separator()` 更淡，
/// 只在这一张卡片内部区分"两条设置"，不是 `Panel` 级的硬分割线。
fn row_divider(ui: &mut egui::Ui) {
    widgets::row_divider(ui);
}

/// 一行设置项：checkbox + 标题 + 说明文字。`enabled=false` 时整行变灰且 checkbox
/// 不可交互（当前平台不支持这个功能——目前只有右键菜单的非 Windows 分支），但
/// 布局跟正常行完全一致，不会因为"不可用"而错位。返回是否被用户切换。
fn toggle_row(
    ui: &mut egui::Ui,
    checked: &mut bool,
    title: &str,
    description: &str,
    enabled: bool,
) -> bool {
    widgets::toggle_setting_row(ui, checked, title, description, enabled)
}

/// 全盘扫描是否包含可移动盘（U 盘等）。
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

fn autostart_row(ui: &mut egui::Ui, app: &mut App) {
    let cached = *app
        .core
        .settings
        .autostart_enabled
        .get_or_insert_with(crate::autostart::is_enabled);
    let mut checked = cached;
    let changed = toggle_row(
        ui,
        &mut checked,
        "Start CLV3000 automatically at login",
        "Launches minimized to the tray when system log in (starting with --tray-only).",
        true,
    );
    if changed {
        match crate::autostart::set_enabled(checked) {
            Ok(()) => app.core.settings.autostart_enabled = Some(checked),
            Err(e) => app.toast(e),
        }
    }
}

#[cfg(windows)]
fn context_menu_row(ui: &mut egui::Ui, app: &mut App) {
    let cached = *app
        .core
        .settings
        .context_menu_enabled
        .get_or_insert_with(crate::context_menu::is_enabled);
    let mut checked = cached;
    let changed = toggle_row(
        ui,
        &mut checked,
        "Add \"Scan with CLV3000\" to the right-click menu",
        "Right-click a file or folder in File Explorer and choose \"Scan with CLV3000\" to scan it directly.",
        true,
    );
    if changed {
        match crate::context_menu::set_enabled(checked) {
            Ok(()) => app.core.settings.context_menu_enabled = Some(checked),
            Err(e) => app.toast(e),
        }
    }
}

/// 非 Windows：这一行永远关闭且不可交互，只是让"General"分组卡片里始终能看到
/// 这项功能存在（灰态说明"暂不支持"），而不是干脆从卡片里消失。
#[cfg(not(windows))]
fn context_menu_row(ui: &mut egui::Ui, _app: &mut App) {
    let mut dummy = false;
    toggle_row(
        ui,
        &mut dummy,
        "Add \"Scan with CLV3000\" to the right-click menu",
        "Not available on this platform yet.",
        false,
    );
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

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动**真实**组件的 UI 测试（见 AGENTS.md「UI 代码验证流程」）。

    use super::{
        RowAction, about_content, ai_tab, day_label, ignored_row, quarantine_confirm_modal,
        quarantine_row, schedule_editor, settings_page,
    };
    use crate::app::App;
    use crate::app::core::{QuarantineConfirm, SettingsTab};
    use crate::config::{IgnoredEntry, QuarantineEntry, ScheduleConfig};
    use crate::lifecycle::InitialMode;
    use crate::localtime::Timestamp;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    /// AI tab：三个字段与两个动作按钮必须在树上。这里不点 Save（会写真实
    /// config.toml），也不点 Test connection（会起网络线程）；保存与探测的
    /// 分支由 `AiOptions` 单测和后台线程轮询覆盖。
    #[test]
    fn ai_tab_renders_fields_and_actions() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 800.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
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

    /// AI 标签页的自绘控件要真的可交互：步进器改 timeout、带标签复选框切
    /// 显示/隐藏 API key。
    #[test]
    fn ai_timeout_stepper_and_key_toggle_are_interactive() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 800.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        app
                    });
                    ai_tab(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let start_timeout = harness
            .state()
            .as_ref()
            .unwrap()
            .core
            .settings
            .ai_draft
            .as_ref()
            .unwrap()
            .timeout_minutes;
        harness.get_by_label("Increase audit timeout").click();
        harness.run();
        let after_increase = harness
            .state()
            .as_ref()
            .unwrap()
            .core
            .settings
            .ai_draft
            .as_ref()
            .unwrap()
            .timeout_minutes;
        assert_eq!(after_increase, start_timeout + 1);

        harness.get_by_label("Decrease audit timeout").click();
        harness.run();
        let after_decrease = harness
            .state()
            .as_ref()
            .unwrap()
            .core
            .settings
            .ai_draft
            .as_ref()
            .unwrap()
            .timeout_minutes;
        assert_eq!(after_decrease, start_timeout);

        let before_toggle = harness
            .state()
            .as_ref()
            .unwrap()
            .core
            .settings
            .ai_show_key;
        harness.get_by_label("Show API key").click();
        harness.run();
        let after_toggle = harness
            .state()
            .as_ref()
            .unwrap()
            .core
            .settings
            .ai_show_key;
        assert_ne!(before_toggle, after_toggle, "点复选框应切换 API key 可见性");
    }

    /// 计划编辑器里"小时 / 分钟"两个下拉框必须上下对齐。
    ///
    /// 2026-10 用户反馈"时间选择区域的小时和分钟没有对齐"（实测两个下拉框的
    /// 垂直中心相差 7px）。修法见 `schedule_editor`：把该行的
    /// `interact_size.y` 提到下拉框的实际内容高度。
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

    /// 隔离区确认弹窗：Restore/Delete 都先确认；点 Cancel 关闭且不动文件。
    #[test]
    fn quarantine_actions_require_confirmation() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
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
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.quarantined = vec![sample_quarantine_entry()];
                        app.core.config.ignored = vec![IgnoredEntry {
                            path: "/home/you/Tools/eicar.com".to_string(),
                            virus_name: "Eicar-Test-Signature".to_string(),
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
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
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
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        // 预置版本串：About 页打开时不会起 clamscan 子进程。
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
