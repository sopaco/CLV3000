//! 设置页：三个 tab——General（应用级开关）、Real-time（实时监控）和
//! Quarantine & Ignore（隔离区/忽略列表）。前两个是日常会调的开关，排在最前；
//! 隔离区/忽略列表是出事后才去翻的管理型内容，放在最后。
//! 跟仪表盘/扫描页那种"内容居中"的视觉语言不同：这里是列表/开关为主的工具型
//! 页面，走常规的顶部对齐布局（标题 → tab 栏 → 内容），不套 `vertically_centered`。

use super::App;
use super::core::{PathListTarget, PendingPick, QuarantineConfirm, SettingsTab};
use crate::config::{DatabaseProfile, IgnoredEntry, QuarantineEntry, ScanAction};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets;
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
        "Preferences, real-time protection, quarantine and ignore lists",
        |_| {},
    );
    ui.add_space(14.0);

    let tab = app.core.settings.tab;
    ui.horizontal(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        // 应用级开关与实时监控是用户最常调整的两项，排在最前；隔离区/忽略
        // 列表属于"出事后才去翻"的管理型内容，放最后。
        if tab_button(ui, "General", tab == SettingsTab::General) {
            app.core.settings.tab = SettingsTab::General;
        }
        ui.add_space(4.0);
        if tab_button(ui, "Real-time", tab == SettingsTab::Realtime) {
            app.core.settings.tab = SettingsTab::Realtime;
        }
        ui.add_space(4.0);
        if tab_button(
            ui,
            "Quarantine & Ignore",
            tab == SettingsTab::QuarantineIgnore,
        ) {
            app.core.settings.tab = SettingsTab::QuarantineIgnore;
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
                    SettingsTab::Realtime => realtime_tab(ui, app),
                    SettingsTab::QuarantineIgnore => quarantine_ignore_tab(ui, app),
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

/// tab 栏的文字胶囊按钮：当前 tab 用 `ACCENT_BLUE_BG` 填充高亮，跟侧栏 active 态
/// 同一个视觉语言。用"量尺寸 + `allocate_ui_with_layout` + 占位 Shape 回填"这套
/// （design skill 坑 1），不直接用 `Frame`/`ui.horizontal`——虽然这里没有外层
/// `Align::Center` 要满足，但这套写法本身就是这个项目里"自定义可点击胶囊"的
/// 标准实现（跟 `pages.rs::action_button`、`widgets.rs::pill_button` 一致），
/// 沿用统一风格。
fn tab_button(ui: &mut egui::Ui, label: &str, active: bool) -> bool {
    const H_PAD: f32 = 16.0;
    const V_PAD: f32 = 8.0;

    let text_color = if active {
        colors::TEXT_PRIMARY
    } else {
        colors::TEXT_SECONDARY
    };
    let text_size = Vec2::new(
        widgets::measure_text_width(ui, label, 14.0),
        ui.text_style_height(&egui::TextStyle::Body),
    );
    let desired = Vec2::new(H_PAD * 2.0 + text_size.x, V_PAD * 2.0 + text_size.y);

    let bg_idx = ui.painter().add(egui::Shape::Noop);
    let response = ui
        .allocate_ui_with_layout(
            desired,
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.add_space(H_PAD);
                ui.label(egui::RichText::new(label).color(text_color));
                ui.add_space(H_PAD);
            },
        )
        .response;

    let bg_rect = response.rect;
    let interact = ui
        .interact(
            bg_rect,
            response.id.with("settings_tab"),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let fill = if active {
        colors::ACCENT_BLUE_BG
    } else if interact.hovered() {
        colors::BG_CARD
    } else {
        egui::Color32::TRANSPARENT
    };
    let shape = egui::epaint::RectShape::new(
        bg_rect,
        crate::theme::radius::MD,
        fill,
        Stroke::new(1.0, colors::BORDER),
        egui::epaint::StrokeKind::Inside,
    );
    ui.painter().set(bg_idx, egui::Shape::Rect(shape));

    interact.clicked()
}

fn quarantine_ignore_tab(ui: &mut egui::Ui, app: &mut App) {
    let today = Timestamp::now();
    // 两列等宽：不用 ui.columns（它在首列前也吞一个 item_spacing，两列卡片
    // 左右边距不对称；且列宽会互相拉扯，一边内容多就把另一边折得很难看）。
    // 跟 dashboard::stat_cards 同款：horizontal_top + 逐列 allocate_ui_with_layout。
    // 宽度预算同样要把 egui 自动插入的 item_spacing.x 算进去，否则两列合起来
    // 比内容列宽出 10px，右缘被窗口裁掉（实测卡右缘 x=877，内容列右缘 x=867）。
    const GAP: f32 = 14.0;
    let avail = ui.available_width();
    let spacing_x = ui.spacing().item_spacing.x;
    let col_w = ((avail - GAP) / 2.0).max(160.0);
    let mut pending_action: Option<(usize, RowAction)> = None;
    let mut pending_remove: Option<usize> = None;
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(col_w, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_width(col_w);
                quarantine_column(ui, app, &today, &mut pending_action);
            },
        );
        // 隐含的 item_spacing 已经在两列之间，这里只补足到 GAP。
        ui.add_space((GAP - spacing_x).max(0.0));
        ui.allocate_ui_with_layout(
            Vec2::new(col_w, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_width(col_w);
                ignored_column(ui, app, &mut pending_remove);
            },
        );
    });

    // 动作统一在渲染结束后落地（渲染闭包里同时借用 app 的两个字段会打架）。
    // 两个列表的待处理动作必须**各自独立**判断：原来用 `let Some(...) = pending_action
    // else { return }` 提前返回，导致「Ignored」列的 Remove 只要同帧没有隔离区
    // 动作就永远不生效（点了没反应）。
    //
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
    if let Some(i) = pending_remove {
        let entry = app.core.config.ignored[i].clone();
        app.core
            .config
            .remove_ignored(&entry.path, &entry.virus_name);
        app.toast("Removed from ignore list");
    }
}

#[derive(Clone, Copy)]
enum RowAction {
    None,
    Restore,
    Delete,
}

fn quarantine_column(
    ui: &mut egui::Ui,
    app: &mut App,
    today: &Timestamp,
    pending: &mut Option<(usize, RowAction)>,
) {
    widgets::bold_label(ui, "Quarantine", 15.0, colors::TEXT_PRIMARY);
    ui.add_space(10.0);
    if app.core.config.quarantined.is_empty() {
        ui.label(
            egui::RichText::new("No quarantined files yet.")
                .color(colors::TEXT_MUTED)
                .small(),
        );
        return;
    }

    for (i, entry) in app.core.config.quarantined.iter().enumerate() {
        let action = quarantine_row(ui, entry, today);
        if !matches!(action, RowAction::None) {
            *pending = Some((i, action));
        }
        ui.add_space(8.0);
    }
}

fn quarantine_row(ui: &mut egui::Ui, entry: &QuarantineEntry, today: &Timestamp) -> RowAction {
    let mut action = RowAction::None;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            // 吃满列宽：不设的话卡会缩成内容宽，右列同样内容少的卡就窄一截，
            // 两列并排一看就不整齐（set_min_* 必须在内容之前调，见 design skill 坑 10）。
            ui.set_min_width(ui.available_width());
            // 路径按卡内像素宽截断（字符数版在窄列会溢出）。
            let text_w = (ui.available_width() - 8.0).max(40.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    widgets::bold_label(
                        ui,
                        &widgets::truncate_middle_to_px(ui, &entry.virus_name, 13.0, text_w),
                        13.0,
                        colors::TEXT_PRIMARY,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(entry.quarantined_at.display_relative_to(today))
                                .color(colors::TEXT_MUTED)
                                .small(),
                        );
                    });
                });
                ui.label(
                    egui::RichText::new(widgets::truncate_middle_to_px(
                        ui,
                        &entry.original_path,
                        12.5,
                        text_w,
                    ))
                    .color(colors::TEXT_SECONDARY)
                    .small(),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if widgets::pill_button(ui, "Restore", false) {
                        action = RowAction::Restore;
                    }
                    ui.add_space(8.0);
                    if widgets::pill_button(ui, "Delete", true) {
                        action = RowAction::Delete;
                    }
                });
            });
        });
    action
}

fn ignored_column(ui: &mut egui::Ui, app: &mut App, pending: &mut Option<usize>) {
    widgets::bold_label(ui, "Ignored", 15.0, colors::TEXT_PRIMARY);
    ui.add_space(10.0);
    if app.core.config.ignored.is_empty() {
        ui.label(
            egui::RichText::new("No ignored threats yet.")
                .color(colors::TEXT_MUTED)
                .small(),
        );
        return;
    }

    for (i, entry) in app.core.config.ignored.iter().enumerate() {
        if ignored_row(ui, entry) {
            *pending = Some(i);
        }
        ui.add_space(8.0);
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
            // 吃满列宽（同 quarantine_row 的说明）。
            ui.set_min_width(ui.available_width());
            // 路径按卡内像素宽截断（字符数版在窄列会溢出）。
            let text_w = (ui.available_width() - 8.0).max(40.0);
            // 结构跟 quarantine_row 一致：病毒名一行、路径一行、动作按钮一行。
            // 两列的行卡长得不一样（这边把按钮塞在右侧、那边在下面）会让整个
            // 设置页看着像两个页面拼的。
            ui.vertical(|ui| {
                widgets::bold_label(
                    ui,
                    &widgets::truncate_middle_to_px(ui, &entry.virus_name, 13.0, text_w),
                    13.0,
                    colors::TEXT_PRIMARY,
                );
                ui.label(
                    egui::RichText::new(widgets::truncate_middle_to_px(
                        ui,
                        &entry.path,
                        12.5,
                        text_w,
                    ))
                    .color(colors::TEXT_SECONDARY)
                    .small(),
                );
                ui.add_space(6.0);
                if widgets::pill_button(ui, "Remove", false) {
                    clicked = true;
                }
            });
        });
    clicked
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
            ui.horizontal(|ui| {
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
                ui.add_space(6.0);
            });
            if !sched.daily {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add_space(widgets::measure_text_width(ui, "Runs on", 12.5) + 8.0);
                    for (i, (short, name)) in WEEKDAYS.iter().enumerate() {
                        if widgets::toggle_chip(ui, short, name, sched.includes_day(i as u8)) {
                            sched.days_mask ^= 1 << i;
                            changed = true;
                        }
                    }
                });
            }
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
                if widgets::pill_button(ui, "Add", true) {
                    submit = true;
                }
                if widgets::pill_button(ui, "Cancel", false) {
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
                if widgets::pill_button(ui, confirm_label, true) {
                    confirm = true;
                }
                ui.add_space(8.0);
                if widgets::pill_button(ui, "Cancel", false) {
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

/// 「Real-time」tab：实时监控开关 + 状态 + 监听/排除目录 + 最近检出。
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
            if installed && enabled && !authorized {
                ui.add_space(8.0);
                if widgets::pill_button(ui, "Enable protection", true) {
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
                if widgets::pill_button(ui, "Restart protection", false) {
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
            let upgrade_pending = app.core.realtime.pending_upgrade();
            if installed && enabled && (needs_restart || mounts_changed || upgrade_pending) {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let message = if upgrade_pending {
                        // 旧版服务仍在"只告警"或只扫 25M：必须重装一次才会
                        // 真正拦截大文件，不能靠应用重启自动生效。
                        "Restart protection to enable blocking and 100 MB scanning."
                    } else if needs_restart && mounts_changed {
                        "Folder and drive changes apply after a restart."
                    } else if mounts_changed {
                        "A drive was mounted or removed — restart to include it."
                    } else {
                        "Folder changes apply after a restart."
                    };
                    ui.label(egui::RichText::new(message).color(colors::AMBER).small());
                    if widgets::pill_button(ui, "Apply", false) {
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

            if !app.core.realtime.recent().is_empty() {
                ui.add_space(14.0);
                row_divider(ui);
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    widgets::bold_label(
                        ui,
                        "Recent real-time detections",
                        13.5,
                        colors::TEXT_PRIMARY,
                    );
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "{} total",
                            app.core.realtime.total_detections()
                        ))
                        .color(colors::TEXT_MUTED)
                        .small(),
                    );
                });
                ui.add_space(6.0);
                for hit in app.core.realtime.recent() {
                    ui.label(
                        egui::RichText::new(format!("{} — {}", hit.virus, hit.path))
                            .color(colors::RED)
                            .small(),
                    );
                }
            }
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
        database_profile_row, next_run_label, quarantine_confirm_modal, realtime_status_row,
        realtime_tab, scan_action_row, schedule_editor,
    };
    use crate::app::App;
    use crate::app::core::QuarantineConfirm;
    use crate::config::{DatabaseProfile, QuarantineEntry, ScanAction, ScheduleConfig};
    use crate::localtime::Timestamp;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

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
                        app.core.settings.quarantine_confirm =
                            Some((0, QuarantineConfirm::Delete));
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
            harness.state().as_ref().unwrap().core.settings.quarantine_confirm.is_none(),
            "Cancel 应关闭确认弹窗"
        );
        assert_eq!(
            harness.state().as_ref().unwrap().core.config.quarantined.len(),
            1,
            "取消后隔离条目必须保持不变"
        );
    }
}
