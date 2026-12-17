//! 仪表盘页面：页头 + 状态英雄卡（状态环 + 主操作）+ 三张信息卡。
//!
//! 2026-10 结构改版：原来只有"居中一坨"（环 + 标题 + 两个按钮），页面大半
//! 空白、和扫描页长得一样。现在仪表盘是"信息首页"：英雄卡给状态与主操作，
//! 信息卡行汇总上次扫描/病毒库状态，整页信息密度对标主流 AV 产品的首页。

use super::super::core::ScanPhase;
use super::super::{App, Page};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets::{self, PillTone, action_button_named_sized, primary_button_named_sized};
use eframe::egui;
use egui::{Color32, Stroke, Vec2};

/// 页面内相邻区块（页头/英雄卡/状态条/信息卡行）之间的竖向间距。
///
/// 单一常量而不是每处各写 8/10/14：间距不一致是仪表盘最显眼的"不整齐"
/// （2026-12 用户反馈"缝隙太大且间隔都不一样"）。
const SECTION_GAP: f32 = 12.0;

pub(in crate::app) fn dashboard_page(ui: &mut egui::Ui, ctx: &egui::Context, app: &mut App) {
    let today = Timestamp::now();

    // 信息卡要展示病毒库版本；None 时请代理刷新一次（版本由代理跑
    // `clamscan -V` 解析后推回；预览/测试里会预置 Some 跳过，见 ui_preview 公共底座）。
    if app.core.virus_db.db_version.is_none() {
        app.core.virus_db.refresh_db_version(ctx.clone());
    }

    // 窗口很窄时（MIN_INNER_SIZE 440）页头+英雄卡+三张卡的总高会超出内容区，
    // 包一层滚动兜底；正常尺寸下不出现滚动条。
    egui::ScrollArea::vertical().show(ui, |ui| {
        // 2026-12 收紧竖向节奏：默认 900×600 窗口的内容区只有 ~506px（44 标题栏
        // + 50 资源条），旧版 20/18/14 的页间距叠上 244px 高的英雄卡后，信息卡
        // 一打开就被资源条切掉、必须先滚动。页首留 10，区块之间统一 SECTION_GAP。
        ui.add_space(10.0);
        widgets::page_header(
            ui,
            |p, r, s| icons::shield(p, r, s, None),
            "Dashboard",
            "Current protection status",
            |_| {},
        );
        section_gap(ui);

        // 首次使用引导：实时防护还没授权时先讲清楚它是什么、给一次授权动作。
        // 展示期间不再重复画下面的实时状态条（同一件事说两遍）。
        //
        // 注意：条件不满足时**不要**调用 `inset_row`。`inset_row` 里有一句
        // `ui.add_space(PAGE_INSET)`，即使内容闭包什么都不画，这个横向行仍会
        // 留下约 30px 的高度——之前缺组件/已授权时，英雄卡与状态条之间会白出
        // 一大截，而且有没有这两条时间距还不一样（2026-12 截图实测：
        // 英雄卡→状态条 58px，状态条→信息卡 19px）。可选行先判条件，再画。
        let onboarding = onboarding_wanted(app);
        if onboarding {
            inset_row(ui, |ui| onboarding_card(ui, app));
            section_gap(ui);
        }

        // 英雄卡/信息卡行统一：左右各留 PAGE_INSET 的整行容器（Frame 默认只包
        // 内容那么大，不撞满宽度的话卡片会收缩成内容宽，也吃不到页边距）。
        inset_row(ui, |ui| hero_card(ui, app));
        section_gap(ui);

        // 依赖自检条：缺组件时排在英雄卡下方，比设置页深处的开关更容易发现。
        // 组件齐全时整行跳过（原因同上：空行会占位、把间距撑得忽大忽小）。
        let missing = missing_components(app);
        if !missing.is_empty() {
            inset_row(ui, |ui| setup_strip(ui, app, &missing));
            section_gap(ui);
        }

        if !onboarding {
            inset_row(ui, |ui| realtime_strip(ui, app));
            section_gap(ui);
        }
        inset_row(ui, |ui| stat_cards(ui, app, &today));
    });
}

/// 区块间距：父布局在相邻子控件之间已经自动插入 `item_spacing.y`（主题里 10），
/// 这里只补到 `SECTION_GAP`，避免"显式 add_space + 隐含间距"叠成两倍。
fn section_gap(ui: &mut egui::Ui) {
    let extra = (SECTION_GAP - ui.spacing().item_spacing.y).max(0.0);
    ui.add_space(extra);
}

/// 整行容器：左右各留 `PAGE_INSET`，内容（Frame 卡片等）撞满中间宽度。
fn inset_row<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        ui.vertical(|ui| {
            ui.set_width((ui.available_width() - widgets::PAGE_INSET).max(200.0));
            add_contents(ui)
        })
        .inner
    })
    .inner
}

/// 依赖自检条：当前配置需要的 ClamAV 组件缺失时，明确列出缺什么并给一个
/// "Review" 入口打开安装引导。是否展示由调用方先用 `missing_components` 判断。
fn setup_strip(ui: &mut egui::Ui, app: &mut App, missing: &[&'static str]) {
    let mut review = false;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        // 整框琥珀描边过于抢眼，像错误警报；改成中性描边，仅圆点保留琥珀色。
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(16, 4))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // 动作固定在右缘；左侧状态内容在剩余区域里**左对齐**。整行都用
            // right_to_left 会把"点 + 标题 + 说明"一起推到右边，左边留出一大块
            // 空白，看着比实际间距大得多（仪表盘状态条的同一处修正）。
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // 中性入口，不是破坏性动作——红色描边会读成"删掉什么"。
                if widgets::pill_button_tone(ui, "Review", false, PillTone::Neutral) {
                    review = true;
                }
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 5.0, colors::AMBER);
                    ui.add_space(8.0);
                    widgets::bold_label(ui, "ClamAV components", 13.5, colors::TEXT_PRIMARY);
                    ui.add_space(8.0);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!(
                                "Missing: {}",
                                missing.join(", ")
                            ))
                            .color(colors::TEXT_SECONDARY)
                            .small(),
                        )
                        .truncate(),
                    );
                });
            });
        });
    if review {
        app.core.virus_db.open_install();
    }
}

/// 当前配置需要、但实际上缺失的 ClamAV 组件（空表示组件齐全，不必画自检条）。
fn missing_components(app: &mut App) -> Vec<&'static str> {
    let needs = crate::system_setup::Needs::from_config(&app.core.config);
    app.core
        .virus_db
        .setup()
        .components(needs)
        .into_iter()
        .filter(crate::system_setup::Component::needs_attention)
        .map(|c| c.label)
        .collect()
}

/// 实时监控状态条：把"有没有在实时拦截"从设置页深处的开关提升到首页可见。
/// 不能只看 `enabled`——配置开着但 clamonacc 没起来（没装包 / 没授权 / 启动
/// 失败）时必须如实显示，否则用户会以为自己在受保护。
fn realtime_strip(ui: &mut egui::Ui, app: &mut App) {
    use crate::realtime::Status;

    let status = app.core.realtime.status().clone();
    let enabled = app.core.config.realtime.enabled;
    // 目录/挂载变化不会自动重启（要再输一次 polkit 密码），首页必须如实提示
    // "改了但还没生效"，否则用户会以为新插的 U 盘已经在保护范围内。
    //
    // 挂载部分读的是**上一次检查的结论**（不在这里读 `/proc/self/mountinfo`）：
    // 检查发生在窗口重获焦点、以及设置页实时监控 tab 可见时；之后这个状态会
    // 一直保留到重启，所以首页提示不会漏、也不用自己轮询。
    let restart_pending = app.core.realtime.mounts_changed()
        || app.core.realtime.needs_restart(&app.core.config.realtime);
    let (color, text): (Color32, String) = match &status {
        Status::Running { .. } if restart_pending => (
            colors::AMBER,
            "Active — restart in Settings to apply folder or drive changes".to_string(),
        ),
        Status::Running { .. } => (
            colors::GREEN,
            "Active — files are scanned as they are opened".to_string(),
        ),
        Status::Starting => (colors::ACCENT_BLUE, "Starting…".to_string()),
        Status::Off if enabled => (
            colors::AMBER,
            "Enabled, waiting for authorization in Settings".to_string(),
        ),
        Status::Off => (colors::TEXT_MUTED, "Off".to_string()),
        Status::Degraded(msg) => (colors::AMBER, msg.clone()),
        Status::Failed(msg) => (colors::RED, msg.clone()),
        Status::Unavailable(msg) => (colors::AMBER, msg.clone()),
        Status::NotInstalled => (
            colors::TEXT_MUTED,
            "Not available — install the ClamAV daemon package".to_string(),
        ),
    };

    // 默认配置 `enabled = true` 但没授权过：首页直接给 "Enable now"，不要让
    // 用户自己钻进设置页找授权按钮。
    //
    // 已经在跑（systemd 在应用外拉起、或配置里的 `authorized` 被清掉/改坏）时
    // 不要再给授权入口：一边显示 Active 一边问"要授权吗"自相矛盾，点下去只是
    // 又请求一次启动。`preflight_status` 对这种情况也明确要求"如实显示正在保护"。
    let needs_authorization = enabled
        && !app.core.config.realtime.authorized
        && !matches!(
            status,
            Status::NotInstalled | Status::Running { .. } | Status::Starting
        );
    let mut goto_settings = false;
    let mut enable_now = false;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(16, 4))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // 动作固定在右缘；左侧状态内容在剩余区域里**左对齐**（整行都用
            // right_to_left 会把点/标题/说明一起推到右边，左侧空出一大块——
            // 用户看到的"缝隙大"有一半来自这里）。
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if needs_authorization {
                    if widgets::pill_button_tone(ui, "Enable now", true, PillTone::Primary) {
                        enable_now = true;
                    }
                } else if widgets::pill_button_tone(ui, "Configure", false, PillTone::Neutral) {
                    goto_settings = true;
                }
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 5.0, color);
                    ui.add_space(8.0);
                    widgets::bold_label(ui, "Real-time protection", 13.5, colors::TEXT_PRIMARY);
                    ui.add_space(8.0);
                    // 说明文字吃掉剩余宽度并截断，长路径/错误信息不会把按钮挤出去。
                    ui.add(
                        egui::Label::new(egui::RichText::new(text).color(color).small()).truncate(),
                    );
                });
            });
        });
    if enable_now {
        app.enable_realtime();
    }
    if goto_settings {
        app.navigate(Page::Settings);
        app.core.settings.tab = crate::app::core::SettingsTab::Realtime;
    }
}

/// 是否展示首次使用引导。条件单独抽出来给页面判断用：不满足时页面直接跳过
/// `inset_row`，否则空行仍会占位（见 `dashboard_page` 里的间距说明）。
fn onboarding_wanted(app: &App) -> bool {
    use crate::realtime::Status;

    let status = app.core.realtime.status();
    let cfg = &app.core.config;
    !matches!(status, Status::NotInstalled)
        && cfg.realtime.enabled
        && !cfg.realtime.authorized
        && !cfg.setup.realtime_prompt_dismissed
        && !matches!(status, Status::Running { .. } | Status::Starting)
}

/// 首次使用引导卡：把"实时防护还没授权"这件事讲清楚，并给出一次性动作。
/// 调用前请先用 `onboarding_wanted` 判断，避免条件不满足时画出一个空行。
fn onboarding_card(ui: &mut egui::Ui, app: &mut App) {
    if !onboarding_wanted(app) {
        return;
    }

    let mut enable = false;
    let mut dismiss = false;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::ACCENT_BLUE))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(16, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::pill_button_tone(ui, "Enable now", true, PillTone::Primary) {
                    enable = true;
                }
                ui.add_space(8.0);
                if widgets::pill_button_tone(ui, "Not now", false, PillTone::Neutral) {
                    dismiss = true;
                }
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                    widgets::bold_label(
                        ui,
                        "Finish setting up protection",
                        15.0,
                        colors::TEXT_PRIMARY,
                    );
                    ui.add_space(3.0);
                    ui.label(
                        egui::RichText::new(
                            "Real-time protection checks files as they open. It needs your \
                             authorization once; after that it starts automatically.",
                        )
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                    );
                });
            });
        });

    if enable {
        app.enable_realtime();
    }
    if dismiss {
        app.core.config.setup.realtime_prompt_dismissed = true;
        app.core.config.save();
    }
}

/// 英雄卡状态：首次使用 / 安全 / 有威胁 / 扫描进行中。共用一张卡的骨架，
/// 只换颜色、文案与按钮——用户扫一眼颜色就知道现在是什么局面。
enum HeroFlavor {
    /// 还没有任何扫描记录。首次使用不能声称 "Secure"（还没验证过），也不再用
    /// "Never / Not run yet" 反复强调空白，而是直接给出下一步。
    FirstRun,
    /// 有过扫描、当前没有待处理威胁，但还没有一次**干净完整的全盘扫描**。
    /// 闪电扫描/自定义扫描干净只能说明"这一小片没发现"，不足以宣称整机安全。
    NoBaseline,
    Secure,
    AtRisk,
    /// 最近一次扫描有未完整扫描的文件——不能显示 Secure。
    Incomplete,
    Running {
        /// 扫描进行中的是全盘扫描时，中心图形换主机图标（闪电扫描用闪电）。
        full: bool,
    },
}

fn hero_card(ui: &mut egui::Ui, app: &mut App) {
    let quick_running = app.core.quick.is_running();
    let full_running = app.core.full.is_running();
    let running = quick_running || full_running;
    let config = &app.core.config;
    // "最近一次"取任意来源的扫描（含自定义/文件管理器「打开方式」）。只看
    // last_quick/last_full 会把自定义扫描当成没发生过。
    let first_run = config.latest_activity().is_none();
    // At Risk 以"仍未处理的威胁集合"为准，而不是某次扫描发现过多少：
    // 自动隔离/手动处置后必须恢复安全，干净的快速扫描也不能把旧威胁洗白。
    let outstanding = config.outstanding_threats();
    let latest_incomplete = config
        .latest_activity()
        .map(|r| r.incomplete_count)
        .unwrap_or(0);

    let flavor = if running {
        HeroFlavor::Running { full: full_running }
    } else if outstanding > 0 {
        HeroFlavor::AtRisk
    } else if first_run {
        HeroFlavor::FirstRun
    } else if latest_incomplete > 0 {
        // 最近一次有文件没扫成，不能声称 "Secure"——那是虚假安全感。
        HeroFlavor::Incomplete
    } else if !config.has_clean_full_scan() {
        HeroFlavor::NoBaseline
    } else {
        HeroFlavor::Secure
    };

    let (color, title, sub): (Color32, String, String) = match &flavor {
        HeroFlavor::Running { .. } => {
            let state = if quick_running {
                &app.core.quick
            } else {
                &app.core.full
            };
            let kind = if quick_running { "Quick" } else { "Full" };
            let progress = match &state.phase {
                ScanPhase::Enumerating { done, total, .. } => {
                    format!("{done} / {total} processes enumerated")
                }
                ScanPhase::Scanning { total, scanned, .. } => match total {
                    Some(t) => format!("{scanned} / {t} files scanned"),
                    None => format!("{scanned} files scanned"),
                },
                _ => "Preparing…".to_string(),
            };
            (
                colors::ACCENT_BLUE,
                format!("{kind} Scan in progress"),
                progress,
            )
        }
        HeroFlavor::AtRisk => (
            colors::RED,
            if outstanding == 1 {
                "1 threat needs review".to_string()
            } else {
                format!("{outstanding} threats need review")
            },
            "Quarantine or ignore them to restore protection.".to_string(),
        ),
        HeroFlavor::Incomplete => (
            colors::AMBER,
            "Partially scanned".to_string(),
            "Some files could not be scanned in the last run. Results are not conclusive."
                .to_string(),
        ),
        HeroFlavor::FirstRun => (
            colors::ACCENT_BLUE,
            "Start with a full scan".to_string(),
            "Build your protection baseline".to_string(),
        ),
        HeroFlavor::NoBaseline => (
            colors::ACCENT_BLUE,
            "No threats detected".to_string(),
            // 快速/自定义扫描干净不等于整机安全：明确下一步，而不是给绿灯。
            "Run a full scan to confirm that your whole system is clean.".to_string(),
        ),
        HeroFlavor::Secure => {
            // 副标题只给"结论"，不给"时间"——上次扫描的具体时间在下面 FULL SCAN
            // 信息卡里已经有一份，英雄卡再写一遍就是同一件事说两次。
            (
                colors::GREEN,
                "You're protected".to_string(),
                "No threats in your last scan".to_string(),
            )
        }
    };

    let card = egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::LG)
        .inner_margin(egui::Margin::symmetric(20, 12))
        .show(ui, |ui| {
            // Frame 只包内容那么大——主动撞满可用宽度，英雄卡才能铺满整行。
            ui.set_min_width(ui.available_width());
            let inner_w = ui.available_width();
            // 英雄卡原来只有"环 + 文字 + 按钮"靠左一坨，右半张卡空着（实测内容
            // 只占 635px 卡里的 390px，右侧留下 200 多像素的空白，看着像没排
            // 完）。改成"状态在左、动作在右"的三栏：状态环 | 标题/副标题 | 动作。
            // 三栏都显式定宽，整行宽度恰好等于卡内宽——右缘跟下面三张信息卡
            // 严丝合缝对齐，不会像之前那样把卡片撑出内容列。
            let spec = hero_actions_spec(running, first_run);
            let actions_w = hero_actions_width(ui, &spec);
            // 128 = 80px 环 + 两侧各 24px 光晕留白。旧版 200（120px 环）让英雄
            // 卡高达 244px，窗口略矮时下面的信息卡必然被资源条切掉。
            const RING_BOX: f32 = 128.0;
            const GAP: f32 = 10.0;
            // 横向布局会在两个子控件之间自动插入 item_spacing.x（主题里 10），
            // 宽度预算里必须算进去，否则整行会宽出 2×10 而把卡片撑破。
            let spacing_x = ui.spacing().item_spacing.x;
            let gap_extra = (GAP - spacing_x).max(0.0);
            let text_w = inner_w - RING_BOX - GAP - actions_w - GAP;
            if text_w >= 180.0 {
                // 纵向对齐：三栏（环 / 文字 / 动作）各自算好内容高度，再按同一个
                // 中线排布——之前用 `ui.horizontal` 的 cross-align 想让它们自动
                // 居中，但 egui 的横向布局 cross-align 只在"同一行的 cell 之间"
                // 生效，cell 内部的 `ui.vertical` 仍是从顶部开始排（实测标题顶
                // 端 y=175、环中心 y=269，差了 94px，看着全靠上）。这里改成显式
                // 计算：环占固定高 RING_BOX，文字块与动作列各自算出内容高度，
                // 上下各补 (RING_BOX - 内容高)/2 的空白，三者共享同一条中线。
                let text_h = widgets::measure_text_height(ui, &title, 20.0)
                    + 6.0
                    + widgets::measure_wrapped_text_height(ui, &sub, 14.0, text_w);
                let actions_h = hero_actions_height(ui, &spec);
                ui.horizontal_top(|ui| {
                    hero_ring(ui, &flavor, color);
                    ui.add_space(gap_extra);
                    ui.vertical(|ui| {
                        // 文字列定宽：不定的话长副标题会一路顶到右缘、把右侧
                        // 动作列压到文字底下（看着像两列叠在一起）。
                        ui.set_width(text_w);
                        ui.add_space(((RING_BOX - text_h) / 2.0).max(0.0));
                        hero_text(ui, &flavor, &title, &sub);
                    });
                    ui.add_space(gap_extra);
                    ui.vertical(|ui| {
                        ui.set_width(actions_w);
                        ui.add_space(((RING_BOX - actions_h) / 2.0).max(0.0));
                        hero_actions(ui, app, &spec);
                    });
                });
            } else {
                // 窄窗口：横排会挤爆文字块，退化为竖排居中。
                ui.vertical_centered(|ui| {
                    hero_ring(ui, &flavor, color);
                    hero_text(ui, &flavor, &title, &sub);
                    ui.add_space(16.0);
                    hero_actions(ui, app, &spec);
                });
            }
        });
    // 英雄卡是一个语义分组：屏幕阅读器可以整体朗读，UI 测试也能拿它的矩形
    // 校验上下区块的间距（可选行缺席时不能多出空行）。
    card.response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Other, true, "Protection status")
    });
}

/// 英雄卡的标题 + 副标题。
fn hero_text(ui: &mut egui::Ui, flavor: &HeroFlavor, title: &str, sub: &str) {
    let color = match flavor {
        HeroFlavor::FirstRun | HeroFlavor::NoBaseline | HeroFlavor::Running { .. } => {
            colors::ACCENT_BLUE
        }
        HeroFlavor::Secure => colors::GREEN,
        HeroFlavor::AtRisk => colors::RED,
        HeroFlavor::Incomplete => colors::AMBER,
    };
    let title_resp = widgets::bold_label(ui, title, 20.0, color);
    // 自绘标题默认不进 accesskit 树；首页结论是这一屏最重要的信息，补个
    // Label 语义让屏幕阅读器/UI 测试都能读到。
    title_resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, title));
    ui.add_space(6.0);
    ui.label(egui::RichText::new(sub).color(colors::TEXT_SECONDARY));
}

/// 英雄卡的动作列（竖排两颗按钮；扫描中只有一颗"View Progress"）。
fn hero_actions(ui: &mut egui::Ui, app: &mut App, spec: &HeroActions) {
    let (primary_label, primary_page) = spec.primary;
    // 动作列里的按钮**统一宽度**：实底主操作天生比描边次操作每侧多 4px 内边距
    // （`primary_button` 的 H_PAD = ACTION_BTN_H_PAD + 4），两个文案宽度也不同
    // （"Quick Scan" 比 "Full Scan" 宽），两者叠在一起宽度必然不等——实测实底
    // 按钮比描边按钮宽 ~18px，左边缘对齐、右边缘参差，看着不协调。
    //
    // 统一成列宽后，图标 + 文字在按钮内居中，两颗按钮的左右边缘严格对齐；
    // 实底按钮仍然是实底（主次之分靠填充/描边区分，不靠宽度）。
    let col_w = hero_actions_width(ui, spec);
    // 无障碍名跟可见文字区分开：跟侧栏同名导航项撞名会让 kittest
    // `get_by_label` 多匹配 panic；"Start …" 仍包含可见文字（WCAG 2.5.3）。
    let primary_accessible = format!("Start {primary_label}");
    if spec.primary_is_secondary {
        // 扫描进行中：唯一可点的是"去看进度"（次要操作，描边形态）——真正的
        // 取消按钮在扫描页页头，这里不重复。
        let target = if app.core.quick.is_running() {
            Page::QuickScan
        } else {
            Page::FullScan
        };
        if action_button_named_sized(
            ui,
            primary_label,
            &primary_accessible,
            |p, r, s| icons::shield(p, r, s, None),
            col_w,
        ) {
            app.navigate(target);
        }
        return;
    }
    // 显示顺序固定（Quick 在上、Full 在下），主次形态独立决定：首次使用时
    // Full Scan 仍是实底主操作，但排在描边的 Quick Scan 下面。
    let mut buttons: [Option<(&str, Page, bool)>; 2] = [None, None];
    if spec.secondary_on_top {
        buttons[0] = spec.secondary.map(|(label, page)| (label, page, false));
        buttons[1] = Some((primary_label, primary_page, true));
    } else {
        buttons[0] = Some((primary_label, primary_page, true));
        buttons[1] = spec.secondary.map(|(label, page)| (label, page, false));
    }
    let mut first = true;
    for (label, page, is_primary) in buttons.into_iter().flatten() {
        if !first {
            ui.add_space(12.0);
        }
        first = false;
        let accessible = format!("Start {label}");
        let icon: fn(&egui::Painter, egui::Rect, Stroke) = match page {
            Page::FullScan => icons::computer,
            _ => |p, r, s| icons::bolt(p, r, s.color),
        };
        let clicked = if is_primary {
            primary_button_named_sized(ui, label, &accessible, icon, col_w)
        } else {
            action_button_named_sized(ui, label, &accessible, icon, col_w)
        };
        if clicked {
            start_from_dashboard(app, page);
        }
    }
}

/// 从 Dashboard 启动扫描：先跳页，再检查是否已有扫描在跑。
fn start_from_dashboard(app: &mut App, page: Page) {
    app.navigate(page);
    if app.core.any_scan_running() {
        app.toast("Finish the current scan before starting another");
        return;
    }
    let config = app.core.config.clone();
    match page {
        Page::QuickScan => app.core.quick.start(&config),
        Page::FullScan => app.core.full.start(&config),
        _ => unreachable!("只有扫描页能从这里启动"),
    }
}

/// 英雄卡右侧的动作列规格：按钮文字 + 目标页面 + 是否主操作。
/// 宽度/高度/绘制三处共用同一份规格，避免"量宽用一套、画出来是另一套"。
struct HeroActions {
    primary: (&'static str, Page),
    secondary: Option<(&'static str, Page)>,
    /// 次操作是否排在主操作上面。按钮显示顺序恒为 Quick Scan 在上、Full Scan
    /// 在下——首次使用以 Full Scan 为主操作时，就在上面先画描边的 Quick Scan。
    secondary_on_top: bool,
    /// 扫描进行中时只有一个"View Progress"按钮，它是次要操作（描边），不是主操作。
    primary_is_secondary: bool,
}

fn hero_actions_spec(running: bool, first_run: bool) -> HeroActions {
    if running {
        return HeroActions {
            primary: ("View Progress", Page::QuickScan),
            secondary: None,
            secondary_on_top: false,
            primary_is_secondary: true,
        };
    }
    // 首次使用：主行动是 Full Scan（先建立保护基线）；之后主行动回到 Quick Scan。
    // 主次会随首次使用状态变化，但显示顺序固定：Quick 在上、Full 在下。
    let (primary, secondary) = if first_run {
        (
            ("Full Scan", Page::FullScan),
            ("Quick Scan", Page::QuickScan),
        )
    } else {
        (
            ("Quick Scan", Page::QuickScan),
            ("Full Scan", Page::FullScan),
        )
    };
    HeroActions {
        primary,
        secondary: Some(secondary),
        secondary_on_top: first_run,
        primary_is_secondary: false,
    }
}

/// 动作列的宽度（最宽的那颗按钮）。按钮本体宽度要自己量——不能拿"含外侧
/// item_spacing"的估算值，否则列会比实际宽 20px。
fn hero_actions_width(ui: &egui::Ui, spec: &HeroActions) -> f32 {
    let primary = if spec.primary_is_secondary {
        widgets::action_button_width(ui, spec.primary.0)
    } else {
        widgets::primary_button_body_width(ui, spec.primary.0)
    };
    match spec.secondary {
        Some((label, _)) => primary.max(widgets::action_button_width(ui, label)),
        None => primary,
    }
}

/// 动作列的总高度（纵向居中预算用）。
fn hero_actions_height(ui: &egui::Ui, spec: &HeroActions) -> f32 {
    let primary = if spec.primary_is_secondary {
        widgets::action_button_height(ui, spec.primary.0)
    } else {
        widgets::primary_button_body_height(ui, spec.primary.0)
    };
    match spec.secondary {
        Some((label, _)) => primary + 12.0 + widgets::action_button_height(ui, label),
        None => primary,
    }
}

/// 英雄卡左侧的状态环：80px 圆 + 光晕 + 中心图形。安全=盾牌打勾、有威胁=
/// 警告三角、扫描中=对应扫描类型的图标（闪电/主机），跟标题文字同色。
fn hero_ring(ui: &mut egui::Ui, flavor: &HeroFlavor, color: Color32) {
    const DIAMETER: f32 = 80.0;
    const GLOW_MARGIN: f32 = 24.0;
    let (response, painter) = ui.allocate_painter(
        Vec2::splat(DIAMETER + GLOW_MARGIN * 2.0),
        egui::Sense::hover(),
    );
    let center = response.rect.center();
    let radius = DIAMETER / 2.0 - 4.0;
    widgets::paint_glow(&painter, center, radius, color);
    painter.circle_filled(center, radius, colors::BG_CARD);
    painter.circle_stroke(center, radius, Stroke::new(3.0, color));
    let glyph_rect = egui::Rect::from_center_size(center, Vec2::splat(DIAMETER * 0.46));
    match flavor {
        HeroFlavor::FirstRun | HeroFlavor::NoBaseline => {
            icons::shield(&painter, glyph_rect, Stroke::new(2.4, color), None)
        }
        HeroFlavor::Secure => icons::status_glyph_secure(&painter, glyph_rect, color),
        HeroFlavor::AtRisk => icons::status_glyph_at_risk(&painter, glyph_rect, color),
        HeroFlavor::Incomplete => {
            icons::warning_triangle(&painter, glyph_rect, Stroke::new(2.4, color), None)
        }
        HeroFlavor::Running { full } => {
            if *full {
                icons::computer(&painter, glyph_rect, Stroke::new(2.4, color));
            } else {
                icons::bolt(&painter, glyph_rect, color);
            }
        }
    }
}

/// 一张信息卡的展示数据。先把数据从 `app` 里读出来（全 owned），渲染闭包里
/// 不再借用 app，点击后的 navigate 攒到渲染结束后统一处理——借用检查器友好。
struct CardSpec {
    icon: fn(&egui::Painter, egui::Rect, Stroke),
    label: &'static str,
    value: String,
    detail: String,
    value_color: Color32,
    detail_color: Color32,
    page: Page,
}

/// 三张信息卡：上次闪电扫描 / 上次全盘扫描 / 病毒库。整卡可点跳转对应页面；
/// 宽窗口三张并排，窄窗口纵向堆叠（ScrollArea 兜底滚动）。
fn stat_cards(ui: &mut egui::Ui, app: &mut App, today: &Timestamp) {
    // 自定义扫描 / 文件管理器「打开方式」不写 last_quick/last_full，但它们是
    // 用户真实做过的扫描：没有对应类型的记录时，回退到最近活动，避免首页把
    // 刚扫过的结果显示成"还没扫过"。
    let custom_activity = |kind: crate::scan::ScanKind| {
        app.core.config.last_activity.as_ref().filter(|r| {
            r.kind == kind
                && matches!(
                    r.trigger,
                    crate::scan::ScanTrigger::Custom | crate::scan::ScanTrigger::FileManager
                )
        })
    };
    let scan_spec = |icon: fn(&egui::Painter, egui::Rect, Stroke),
                     label: &'static str,
                     page: Page,
                     record: Option<&crate::config::ScanRecord>,
                     fallback: Option<&crate::config::ScanRecord>| {
        let (record, from_custom) = match record {
            Some(r) => (Some(r), false),
            None => (fallback, fallback.is_some()),
        };
        let (value, detail, detail_color) = match record {
            Some(r) if r.cancelled => (
                "Cancelled".to_string(),
                format!("{} · partial results", r.time.display_relative_to(today)),
                colors::TEXT_MUTED,
            ),
            Some(r) => {
                let open = r.unresolved_count();
                let base = if r.incomplete_count > 0 {
                    format!("{} not scanned", r.incomplete_count)
                } else if r.skipped_count > 0 {
                    format!(
                        "{} files · {} skipped",
                        crate::config::format_count(r.scanned_count),
                        r.skipped_count
                    )
                } else if r.threats_found > 0 {
                    // 自动处置成功的威胁不再算"待处理"，但仍如实说明发现过。
                    if open > 0 {
                        format!("{open} need review")
                    } else {
                        format!("{} handled", r.threats_found)
                    }
                } else {
                    format!(
                        "{} files · clean",
                        crate::config::format_count(r.scanned_count)
                    )
                };
                let detail = if from_custom {
                    format!("Custom · {base}")
                } else {
                    base
                };
                let color = if r.incomplete_count > 0 {
                    colors::AMBER
                } else if open > 0 {
                    colors::RED
                } else {
                    colors::TEXT_MUTED
                };
                (r.time.display_relative_to(today), detail, color)
            }
            // 空状态给"这项扫描能做什么 + 预计多久"，不再写 Never / Run a scan
            // to see results here——新用户需要的是下一步，而不是被提醒什么都没做。
            // 说明行控制在 ~13 字以内：信息卡内文宽只有 ~156px，写长了会被
            // 中间省略成 "Running processe…t a minute" 这种半截话。
            None => (
                match page {
                    Page::QuickScan => "Fast first check".to_string(),
                    Page::FullScan => "Build your baseline".to_string(),
                    _ => unreachable!("只有两种扫描信息卡"),
                },
                match page {
                    Page::QuickScan => "About a minute".to_string(),
                    Page::FullScan => "About 10–30 min".to_string(),
                    _ => unreachable!("只有两种扫描信息卡"),
                },
                colors::TEXT_MUTED,
            ),
        };
        CardSpec {
            icon,
            label,
            value,
            detail,
            value_color: colors::TEXT_PRIMARY,
            detail_color,
            page,
        }
    };

    let db_version = app.core.virus_db.db_version.clone();
    let engine_ok = app.core.virus_db.engine_probe().available;
    // 版本串的生产形态是 `28088 (Sat Oct 25 09:32:57 2026)`
    // （clamav_info::parse_database_from_clamscan_v）。整个塞进信息卡的 16px 主值位
    // 必然被中间省略成 `2808…2026` 这种没用的碎片——拆成"库编号当主值、日期当
    // 说明行"，两个字段都完整可读。
    let (db_value, db_date) = match &db_version {
        Some(v) => {
            let (build, date) = crate::clamav_info::split_version(v);
            // 版本号保持原始数字形态（`28170`）——它是 ClamAV 每日签名库的版本号，
            // 不是数量，加千分位会被读成"数量"。
            (build, date)
        }
        None => ("Checking…".to_string(), None),
    };
    // 病毒库超过一周没更新就明确提示：过期签名会让新威胁漏检，这比"版本号
    // 是多少"更重要。
    let db_stale_days = db_date
        .as_deref()
        .and_then(|d| crate::clamav_info::days_old(d, today));
    let db_outdated = db_stale_days.is_some_and(|days| days >= 7);
    let db_detail = match (engine_ok, db_date) {
        (false, _) => "Scan engine not found".to_string(),
        (true, Some(date)) if db_outdated => {
            format!("Out of date · {date}")
        }
        (true, Some(date)) => date,
        (true, None) => "Built-in engine ready".to_string(),
    };
    let db_spec = CardSpec {
        icon: icons::database,
        label: "VIRUS DATABASE",
        value: db_value,
        detail: db_detail,
        value_color: colors::TEXT_PRIMARY,
        detail_color: if !engine_ok {
            colors::RED
        } else if db_outdated {
            colors::AMBER
        } else {
            colors::TEXT_MUTED
        },
        page: Page::VirusDb,
    };

    let specs = vec![
        scan_spec(
            |p, r, s| icons::bolt(p, r, s.color),
            "QUICK SCAN",
            Page::QuickScan,
            app.core.config.last_quick_scan.as_ref(),
            custom_activity(crate::scan::ScanKind::Quick),
        ),
        scan_spec(
            icons::computer,
            "FULL SCAN",
            Page::FullScan,
            app.core.config.last_full_scan.as_ref(),
            custom_activity(crate::scan::ScanKind::Full),
        ),
        db_spec,
    ];

    let mut goto: Option<Page> = None;
    if ui.available_width() >= 560.0 {
        // 三张卡等宽并排。两个关键点（都是 2026-10 预览探针踩过的坑）：
        // 1. 不用 ui.columns（它在首列前也吞一个 item_spacing，三张卡的左右边距
        //    会不对称）；
        // 2. 用 horizontal_top 而不是 horizontal——后者的 cross-align 是 Center，
        //    卡片一旦变高，后续卡会在被撑大的行里垂直居中，顶就不再对齐。
        //
        // 宽度预算还要算上 egui 在横向布局的两个子控件之间自动插入的
        // item_spacing.x（主题里 10）：只算自己加的 GAP 的话，一行三张卡实际
        // 比内容列宽出 2×10=20px，右缘被窗口裁掉（实测卡右缘 x=887，内容列
        // 右缘 x=867）。
        const GAP: f32 = 12.0;
        let avail = ui.available_width();
        let spacing_x = ui.spacing().item_spacing.x;
        let card_w = ((avail - GAP * 2.0) / 3.0).max(120.0);
        ui.horizontal_top(|ui| {
            for (i, spec) in specs.into_iter().enumerate() {
                if i > 0 {
                    // 隐含的 item_spacing 已经在两卡之间，这里只补足到 GAP。
                    ui.add_space((GAP - spacing_x).max(0.0));
                }
                // 卡自己分配高度（内容决定），外层 cell 只负责给宽度。
                if widgets::stat_card(
                    ui,
                    card_w,
                    spec.icon,
                    spec.label,
                    &spec.value,
                    &spec.detail,
                    spec.value_color,
                    spec.detail_color,
                ) {
                    goto = Some(spec.page);
                }
            }
        });
    } else {
        ui.vertical(|ui| {
            for spec in specs {
                if widgets::stat_card(
                    ui,
                    ui.available_width(),
                    spec.icon,
                    spec.label,
                    &spec.value,
                    &spec.detail,
                    spec.value_color,
                    spec.detail_color,
                ) {
                    goto = Some(spec.page);
                }
                ui.add_space(8.0);
            }
        });
    }

    if let Some(page) = goto {
        app.navigate(page);
    }
}

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动**真实**仪表盘的 UI 测试（见 AGENTS.md「UI 代码验证流程」）。
    //! 注意：App::new 会读真实 config.toml（只读），这里覆写成默认值保证确定性；
    //! db_version 预置 Some 跳过 clamscan -V 子进程（AGENTS.md 禁止 harness 起子进程）。

    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    /// 默认窗口（900×600）打开 Dashboard 时整页必须一屏可见，不能要求滚动。
    ///
    /// 2026-12 用户反馈：启动后信息卡被底部资源条切掉，必须滚一下才看得到。
    /// 页面可用高 = 600 − 44（标题栏）− 50（资源条）= 506；这里直接把
    /// dashboard_page 放进同高的 harness（内容区坐标从 0 起算），断言最后一行
    /// 信息卡的底边没有越过 506。用最拥挤的配置（依赖提示条 + 实时防护条
    /// 同时出现）做判据，留出正常配置的余量。
    #[test]
    fn dashboard_fits_default_window_without_scrolling() {
        const CONTENT_HEIGHT: f32 = 506.0;
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, CONTENT_HEIGHT))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.virus_db.force_setup_probe(
                            crate::system_setup::Detection::fixture(true, true, false),
                        );
                        app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                        app
                    });
                    let ctx = ui.ctx().clone();
                    dashboard_page(ui, &ctx, app);
                },
                None,
            );
        harness.run();

        let bottom = harness.get_by_label("Open VIRUS DATABASE").rect().bottom();
        assert!(
            bottom <= CONTENT_HEIGHT,
            "Dashboard 最后一行信息卡底边 y={bottom:.1} 超出默认窗口内容区 {CONTENT_HEIGHT:.0}px，首屏会需要滚动"
        );
    }

    /// 信息卡整卡可点、且无障碍名不与侧栏同名项撞车（"Open …" 句式）。
    #[test]
    fn dashboard_stat_cards_navigate_on_click() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        // 组件探测固定为"全部已安装"：首页不该出现依赖提示条，
                        // 布局也不随本机是否装了 ClamAV 漂移。
                        app.core.virus_db.force_setup_probe(
                            crate::system_setup::Detection::fixture(true, true, true),
                        );
                        app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                        app
                    });
                    let ctx = ui.ctx().clone();
                    dashboard_page(ui, &ctx, app);
                },
                None,
            );
        harness.run();

        harness.get_by_label("Open QUICK SCAN").click();
        harness.run();
        let app = harness.state().as_ref().expect("App 已在首帧创建");
        assert!(
            matches!(app.core.page, Page::QuickScan),
            "点击信息卡应跳转对应页面"
        );
    }

    /// 英雄卡动作列：主操作（实底）与次操作（描边）必须**等宽**。
    ///
    /// 2026-10 用户反馈"Dashboard 中的 Quick Scan 和 Full Scan 按钮宽度没有
    /// 一致，看起来不和谐"（实测实底按钮比描边按钮宽 ~18px）。
    ///
    /// 根因：实底主按钮每侧多 4px 内边距（`primary_button` 的
    /// `H_PAD = ACTION_BTN_H_PAD + 4`），加上两个文案宽度也不同（"Quick Scan"
    /// 比 "Full Scan" 宽），两颗按钮的宽度必然不等。
    ///
    /// 判据：两个按钮的宽度必须一致（允许 0.5px 的取整误差）。
    #[test]
    fn dashboard_scan_buttons_have_equal_width() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        // 组件探测固定为"全部已安装"：首页不该出现依赖提示条，
                        // 布局也不随本机是否装了 ClamAV 漂移。
                        app.core.virus_db.force_setup_probe(
                            crate::system_setup::Detection::fixture(true, true, true),
                        );
                        app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                        app
                    });
                    let ctx = ui.ctx().clone();
                    dashboard_page(ui, &ctx, app);
                },
                None,
            );
        harness.run();

        let quick = harness.get_by_label("Start Quick Scan").rect();
        let full = harness.get_by_label("Start Full Scan").rect();
        assert!(
            (quick.width() - full.width()).abs() <= 0.5,
            "Quick Scan / Full Scan 按钮宽度不一致：{:.1} vs {:.1}（相差 {:.1}px）",
            quick.width(),
            full.width(),
            (quick.width() - full.width()).abs()
        );
    }

    /// 动作列按钮的垂直顺序必须恒定：Quick Scan 在上、Full Scan 在下。
    ///
    /// 2026-12 用户反馈首次使用（"Start with a full scan"）时 Full Scan 排在上面，
    /// 扫描过一次后又变成 Quick Scan 排在上面，位置来回跳。主次（实底/描边）可以
    /// 随首次使用状态变化，但显示顺序不能变。
    #[test]
    fn dashboard_quick_scan_is_always_above_full_scan() {
        fn assert_order(first_run: bool) {
            let mut harness = Harness::builder()
                .with_size(egui::Vec2::new(900.0, 600.0))
                .with_max_steps(10)
                .build_ui_state(
                    move |ui, app| {
                        let app = app.get_or_insert_with(|| {
                            let mut app = App::new(ui.ctx(), None);
                            app.core.config = crate::config::AppConfig::default();
                            // 组件探测固定为"全部已安装"：首页不该出现依赖提示条，
                            // 布局也不随本机是否装了 ClamAV 漂移。
                            app.core.virus_db.force_setup_probe(
                                crate::system_setup::Detection::fixture(true, true, true),
                            );
                            if !first_run {
                                app.core.config.last_quick_scan = Some(crate::config::ScanRecord {
                                    time: Timestamp::now(),
                                    threats_found: 0,
                                    scanned_count: 1,
                                    ..Default::default()
                                });
                            }
                            app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                            app
                        });
                        let ctx = ui.ctx().clone();
                        dashboard_page(ui, &ctx, app);
                    },
                    None,
                );
            harness.run();

            let quick = harness.get_by_label("Start Quick Scan").rect();
            let full = harness.get_by_label("Start Full Scan").rect();
            assert!(
                quick.top() < full.top(),
                "Quick Scan 必须在 Full Scan 之上（first_run={first_run}）：quick.top={:.1}, full.top={:.1}",
                quick.top(),
                full.top()
            );
        }

        assert_order(true);
        assert_order(false);
    }

    /// 依赖自检条：缺组件时列出缺的是什么，Review 打开系统自检弹窗；
    /// 组件齐全时不占位。两条路径都用固定探测结果，不依赖本机环境。
    #[test]
    fn dashboard_system_check_strip_opens_install_modal() {
        // 组件齐全：没有自检条（只剩实时监控状态条）。
        let mut clean = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.virus_db.force_setup_probe(
                            crate::system_setup::Detection::fixture(true, true, true),
                        );
                        app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                        app
                    });
                    let ctx = ui.ctx().clone();
                    dashboard_page(ui, &ctx, app);
                },
                None,
            );
        clean.run();
        assert!(
            clean.query_by_label("Review").is_none(),
            "组件齐全时不应出现依赖提示条（Review 入口）"
        );

        // 缺 clamav-daemon（默认配置启用快速扫描 + 实时监控）：列出缺失项，
        // Review 打开系统自检弹窗。
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.virus_db.force_setup_probe(
                            crate::system_setup::Detection::fixture(true, true, false),
                        );
                        app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                        app
                    });
                    let ctx = ui.ctx().clone();
                    dashboard_page(ui, &ctx, app);
                },
                None,
            );
        harness.run();
        harness.get_by_label("Review").click();
        harness.run();
        let app = harness.state().as_ref().expect("App 已创建");
        assert_eq!(
            app.core.virus_db.install_phase,
            crate::app::core::InstallPhase::Confirm,
            "Review 应打开系统自检安装弹窗"
        );
    }

    /// 首页结论必须与"是否真的验证过整机"一致：
    /// - 只有干净的快速扫描 → 不能喊 Secure；
    /// - 干净完整全盘扫描 → Secure；
    /// - 有未处置威胁（即使最近一次扫描干净）→ At Risk。
    #[test]
    fn dashboard_hero_reflects_real_protection_state() {
        fn hero_label(config: crate::config::AppConfig) -> String {
            let mut harness = Harness::builder()
                .with_size(egui::Vec2::new(900.0, 700.0))
                .with_max_steps(10)
                .build_ui_state(
                    move |ui, app| {
                        let app = app.get_or_insert_with(|| {
                            let mut app = App::new(ui.ctx(), None);
                            app.core.config = config.clone();
                            app.core.virus_db.force_setup_probe(
                                crate::system_setup::Detection::fixture(true, true, true),
                            );
                            app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                            app
                        });
                        let ctx = ui.ctx().clone();
                        dashboard_page(ui, &ctx, app);
                    },
                    None,
                );
            harness.run();
            for label in [
                "You're protected",
                "1 threat needs review",
                "No threats detected",
                "Start with a full scan",
                "Partially scanned",
            ] {
                if harness.query_by_label(label).is_some() {
                    return label.to_string();
                }
            }
            panic!("首页英雄卡没有出现任何已知结论");
        }

        fn clean_record(kind: crate::scan::ScanKind) -> crate::config::ScanRecord {
            crate::config::ScanRecord {
                time: Timestamp::now(),
                scanned_count: 10,
                kind,
                ..Default::default()
            }
        }

        // 只有一次干净的快速扫描：不能声称整机安全。
        let mut quick_only = crate::config::AppConfig::default();
        quick_only.last_quick_scan = Some(clean_record(crate::scan::ScanKind::Quick));
        assert_eq!(hero_label(quick_only), "No threats detected");

        // 干净完整的全盘扫描：可以 Secure。
        let mut full_clean = crate::config::AppConfig::default();
        full_clean.last_full_scan = Some(clean_record(crate::scan::ScanKind::Full));
        assert_eq!(hero_label(full_clean), "You're protected");

        // 全盘扫描干净，但旧威胁仍未处置（新配置格式的显式集合）：仍 At Risk。
        let mut outstanding = crate::config::AppConfig::default();
        outstanding.last_full_scan = Some(clean_record(crate::scan::ScanKind::Full));
        outstanding.unresolved_known = true;
        outstanding.unresolved_threats = vec![crate::config::ThreatSnapshot {
            path: "/tmp/evil".to_string(),
            virus_name: "Eicar-Test-Signature".to_string(),
        }];
        assert_eq!(hero_label(outstanding), "1 threat needs review");
    }

    /// 实时防护已经在跑时，首页不能再问一次"要授权吗"。
    ///
    /// 真实场景：systemd 服务在 CLV3000 之外被拉起（或配置里的 `authorized`
    /// 被清掉/改坏），`preflight_status` 如实返回 `Running`。旧实现在这里
    /// 同时渲染 "Active — files are scanned as they are opened" 和 "Enable now"，
    /// 自相矛盾；点 "Enable now" 只是又一次请求启动。
    #[test]
    fn dashboard_running_realtime_does_not_ask_for_authorization() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        assert!(
                            !app.core.config.realtime.authorized,
                            "本用例的前提是配置里尚未授权"
                        );
                        app.core.virus_db.force_setup_probe(
                            crate::system_setup::Detection::fixture(true, true, true),
                        );
                        app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                        app.core
                            .realtime
                            .apply_snapshot(crate::agent::RealtimeSnapshot {
                                status: crate::realtime::Status::Running { pid: 4242 },
                                ..Default::default()
                            });
                        app
                    });
                    let ctx = ui.ctx().clone();
                    dashboard_page(ui, &ctx, app);
                },
                None,
            );
        harness.run();

        assert!(
            harness.query_by_label("Enable now").is_none(),
            "实时防护正在运行时不应再出现授权入口（Enable now）"
        );
        assert!(
            harness.query_by_label("Configure").is_some(),
            "运行中应给 Configure 入口，而不是授权入口"
        );
    }

    /// 区块间距必须与"有没有可选状态条"无关。
    ///
    /// 2026-12 用户反馈：仪表盘的卡片/行之间缝隙太大，而且各处间隔不一样。
    /// 根因是可选行（首次引导、依赖自检）不存在时仍调用了 `inset_row`——里面
    /// 那句 `ui.add_space(PAGE_INSET)` 让空行占了约 30px，实测英雄卡→状态条
    /// 58px、状态条→信息卡 19px。这里分别测量"缺组件（多一条自检条）"和
    /// "组件齐全（没有自检条）"两种布局，英雄卡到实时状态条的距离必须一致。
    #[test]
    fn dashboard_section_gaps_stay_consistent_when_optional_rows_are_absent() {
        fn measure(missing_daemon: bool) -> (f32, f32) {
            let mut harness = Harness::builder()
                .with_size(egui::Vec2::new(700.0, 700.0))
                .with_max_steps(10)
                .build_ui_state(
                    move |ui, app| {
                        let app = app.get_or_insert_with(|| {
                            let mut app = App::new(ui.ctx(), None);
                            app.core.config = crate::config::AppConfig::default();
                            // 已授权：展示实时状态条（Configure），不展示首次引导。
                            app.core.config.realtime.authorized = true;
                            app.core.config.last_quick_scan = Some(crate::config::ScanRecord {
                                time: Timestamp::now(),
                                scanned_count: 10,
                                ..Default::default()
                            });
                            app.core.virus_db.force_setup_probe(
                                crate::system_setup::Detection::fixture(
                                    true,
                                    true,
                                    !missing_daemon,
                                ),
                            );
                            app.core.virus_db.db_version = Some("ClamAV 1.4.4/28088".to_string());
                            app
                        });
                        let ctx = ui.ctx().clone();
                        dashboard_page(ui, &ctx, app);
                    },
                    None,
                );
            harness.run();
            let hero = harness.get_by_label("Protection status").rect();
            let strip = harness.get_by_label("Configure").rect();
            let cards = harness.get_by_label("Open QUICK SCAN").rect();
            // 英雄卡下方紧邻的行：缺组件时是自检条（Review），组件齐全时是
            // 实时状态条（Configure）。无论哪种，英雄卡到这一行的距离必须一致。
            let next = if missing_daemon {
                harness.get_by_label("Review").rect()
            } else {
                strip
            };
            (next.top() - hero.bottom(), cards.top() - strip.bottom())
        }

        let (hero_to_row_without, strip_to_cards_without) = measure(true);
        let (hero_to_row_with, strip_to_cards_with) = measure(false);
        assert!(
            (hero_to_row_without - hero_to_row_with).abs() <= 0.5,
            "有没有依赖自检条不应改变英雄卡→下一行的间距：{hero_to_row_without:.1} vs {hero_to_row_with:.1}"
        );
        assert!(
            (strip_to_cards_without - strip_to_cards_with).abs() <= 0.5,
            "有没有依赖自检条不应改变状态条→信息卡的间距：{strip_to_cards_without:.1} vs {strip_to_cards_with:.1}"
        );
        // 兜底阈值：英雄卡底 → 下一行按钮顶只应包含 12px 区块间距 + 行内 4px
        // 内边距（约 16px）；空行占位时会直接涨到 40 以上。
        assert!(
            hero_to_row_without <= 30.0,
            "英雄卡到下一行的间距过大（{hero_to_row_without:.1}），可能又出现了可选行空占位"
        );
        assert!(
            strip_to_cards_without <= 30.0,
            "状态条到信息卡的间距过大（{strip_to_cards_without:.1}）"
        );
    }
}
