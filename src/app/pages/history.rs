//! 历史页面：按时间倒序列出每次扫描的摘要，点某条展开当次威胁快照。
//!
//! 数据来自 `config.scan_history`（FIFO，上限 `MAX_HISTORY`），是"事后审计"
//! 的落点，不引用当前 threats。

use super::super::App;
use crate::config::{ScanRecord, format_count};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets;
use eframe::egui;
use egui::Stroke;

pub(in crate::app) fn history_page(ui: &mut egui::Ui, app: &mut App) {
    ui.add_space(20.0);
    widgets::page_header(
        ui,
        icons::clock,
        "History",
        "Threat records from past scans",
        |_| {},
    );
    ui.add_space(14.0);

    ui.horizontal(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        let _ = widgets::tab_button(ui, "Scans", true);
        if !app.core.config.scan_history.is_empty() {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(widgets::PAGE_INSET);
                if widgets::pill_button_tone(ui, "Clear scans", false, widgets::PillTone::Neutral) {
                    app.core.history_clear_confirm = true;
                }
            });
        }
    });
    ui.add_space(20.0);

    // 用与设置页相同的"整行容器 + ScrollArea"工具型布局，不走居中。
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add_space(widgets::PAGE_INSET);
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - widgets::PAGE_INSET).max(200.0));
                scan_history_content(ui, app);
            });
        });
    });

    history_clear_modal(ui.ctx(), app);
}

/// 清理历史记录的二次确认。删除日志不可撤销，且用户常把"清理日志"和
/// "解除隔离"混为一谈，所以文案必须明确说明不碰隔离区/忽略表。
fn history_clear_modal(ctx: &egui::Context, app: &mut App) {
    if !app.core.history_clear_confirm {
        return;
    }
    let mut cancel = false;
    let mut confirm = false;
    egui::Window::new("Clear scan history?")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(
                egui::RichText::new(
                    "All scan records will be removed from this list. Quarantine and ignored \
                     files are not affected. This cannot be undone.",
                )
                .color(colors::TEXT_SECONDARY),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if widgets::pill_button_tone(ui, "Clear all", true, widgets::PillTone::Danger) {
                    confirm = true;
                }
                ui.add_space(8.0);
                if widgets::pill_button_tone(ui, "Cancel", false, widgets::PillTone::Neutral) {
                    cancel = true;
                }
            });
        });

    if cancel || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.core.history_clear_confirm = false;
        return;
    }
    if confirm {
        app.core.history_clear_confirm = false;
        app.core.config.clear_scan_history();
        app.core.history_expanded = None;
        app.toast("Scan history cleared");
    }
}

fn scan_history_content(ui: &mut egui::Ui, app: &mut App) {
    let records = &app.core.config.scan_history;
    if records.is_empty() {
        empty_state(
            ui,
            "No scans recorded yet",
            "Run a scan or enable automatic scanning — results will appear here.",
        );
        return;
    }

    let expanded = app.core.history_expanded;
    let today = Timestamp::now();
    let mut clicked: Option<Option<usize>> = None;

    for (i, record) in records.iter().enumerate() {
        let is_expanded = expanded == Some(i);
        // 只有真能展开出内容的记录才可点、才画 chevron。Clean 记录没有威胁/
        // 未扫描/跳过的明细，展开后是一片空白——看起来像"点了没反应"。
        let expandable = has_details(record);
        let row = history_row(ui, record, &today, is_expanded, expandable);

        // 点击热区必须限制在这张卡**自己的** rect 上（取 Frame 的 response），
        // 不能用 `ui.min_rect()`：那是"本 Ui 至今画过的所有内容"，第 N 行的热区
        // 会覆盖第 1..N-1 行，而 egui 命中测试优先最后一个 widget——结果是点
        // 第一条记录，展开的却是下一条。
        if expandable {
            let resp = row
                .response
                .interact(egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            // 自绘热区不会自动进 accesskit 树（AGENTS.md 规则 3）；顺带让
            // 屏幕阅读器/键盘（Space/Enter）也能展开这一行。
            resp.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,
                    true,
                    row_a11y_label(record, &today, is_expanded),
                )
            });
            if resp.hovered() {
                // 深色主题里不整卡提亮，只把描边提一档：暗示"这张卡可以点"。
                ui.painter().rect_stroke(
                    row.response.rect,
                    crate::theme::radius::MD,
                    Stroke::new(1.0, colors::BORDER_STRONG),
                    egui::epaint::StrokeKind::Inside,
                );
            }
            if resp.clicked() {
                clicked = Some(if is_expanded { None } else { Some(i) });
            }
        }

        if is_expanded && expandable {
            // 明细和摘要卡之间留一点缝，否则两块卡片贴在一起像同一张卡。
            ui.add_space(6.0);
            threat_snapshot(ui, record);
        }
        ui.add_space(8.0);
    }
    if let Some(next) = clicked {
        app.core.history_expanded = next;
    }
}

fn empty_state(ui: &mut egui::Ui, title: &str, body: &str) {
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::same(24))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            widgets::bold_label(ui, title, 16.0, colors::TEXT_PRIMARY);
            ui.add_space(8.0);
            ui.label(egui::RichText::new(body).color(colors::TEXT_SECONDARY));
        });
}

fn history_row(
    ui: &mut egui::Ui,
    r: &ScanRecord,
    today: &Timestamp,
    expanded: bool,
    expandable: bool,
) -> egui::InnerResponse<()> {
    let (badge_text, badge_color) = status_badge(r);

    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    widgets::bold_label(
                        ui,
                        &r.time.display_relative_to(today),
                        14.0,
                        colors::TEXT_PRIMARY,
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "{} scan · {} · {}",
                            kind_label(r),
                            r.trigger.label(),
                            format_duration(r.elapsed_secs)
                        ))
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                    );
                    if let Some(target) = &r.target {
                        let shown = widgets::truncate_middle_to_px(
                            ui,
                            target,
                            12.0,
                            (ui.available_width() - 40.0).max(60.0),
                        );
                        let resp = ui.label(
                            egui::RichText::new(&shown)
                                .color(colors::TEXT_MUTED)
                                .small(),
                        );
                        // 截断只是布局手段，全文仍要能看：hover 出完整目标路径。
                        if shown != *target {
                            resp.on_hover_text(target);
                        }
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if expandable {
                        chevron(ui, expanded);
                        ui.add_space(8.0);
                    }
                    ui.label(egui::RichText::new(&badge_text).color(badge_color));
                });
            });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(if r.cancelled {
                    format!(
                        "{} files scanned · stopped early",
                        format_count(r.scanned_count)
                    )
                } else {
                    format!("{} files scanned", format_count(r.scanned_count))
                })
                .color(colors::TEXT_MUTED)
                .small(),
            );
        })
}

/// 右侧状态徽标（"Clean" / "3 threats" / "1 not scanned" …）。
fn status_badge(r: &ScanRecord) -> (String, egui::Color32) {
    if r.cancelled {
        // 取消的扫描只覆盖了一部分：既不能打 "Clean"，也不该像发现威胁那样
        // 标红——用中性色明确标注"结果不完整"。
        ("Cancelled".to_string(), colors::AMBER)
    } else if r.threats_found > 0 {
        (
            format!(
                "{} threat{}",
                r.threats_found,
                if r.threats_found == 1 { "" } else { "s" }
            ),
            colors::RED,
        )
    } else if r.incomplete_count > 0 {
        (format!("{} not scanned", r.incomplete_count), colors::AMBER)
    } else if r.skipped_count > 0 {
        (format!("{} skipped", r.skipped_count), colors::TEXT_MUTED)
    } else {
        ("Clean".to_string(), colors::GREEN)
    }
}

/// 可展开行的无障碍名：时间 + 状态徽标 + 当前动作（展开/收起）。
fn row_a11y_label(r: &ScanRecord, today: &Timestamp, expanded: bool) -> String {
    let (badge, _) = status_badge(r);
    format!(
        "{} · {} · {}",
        r.time.display_relative_to(today),
        badge,
        if expanded {
            "hide details"
        } else {
            "show details"
        }
    )
}

/// 展开/收起箭头。自绘折线而不是用 `▾`/`▸` 字形——那两个字形在部分字体里
/// 缺失，会渲染成豆腐块，整行看起来像乱码。
fn chevron(ui: &mut egui::Ui, expanded: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    let c = rect.center();
    let (a, b, d) = if expanded {
        // 向下：∨
        (
            c + egui::vec2(-4.0, -2.0),
            c + egui::vec2(0.0, 2.5),
            c + egui::vec2(4.0, -2.0),
        )
    } else {
        // 向右：>
        (
            c + egui::vec2(-2.0, -4.0),
            c + egui::vec2(2.5, 0.0),
            c + egui::vec2(-2.0, 4.0),
        )
    };
    ui.painter().add(egui::Shape::line(
        vec![a, b, d],
        Stroke::new(1.6, colors::TEXT_MUTED),
    ));
}

/// 这条记录展开后是否有内容可看。与 `threat_snapshot` 的渲染条件共用，
/// 保证"有 chevron / 可点击"和"展开后有东西"永远一致。
fn has_details(r: &ScanRecord) -> bool {
    !r.threats.is_empty() || r.incomplete_count > 0 || r.skipped_count > 0
}

fn threat_snapshot(ui: &mut egui::Ui, r: &ScanRecord) {
    if !has_details(r) {
        return;
    }
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if !r.threats.is_empty() {
                widgets::bold_label(ui, "Threats found", 13.0, colors::TEXT_PRIMARY);
                ui.add_space(6.0);
                for t in &r.threats {
                    ui.label(
                        egui::RichText::new(&t.virus_name)
                            .color(colors::RED)
                            .small(),
                    );
                    ui.label(
                        egui::RichText::new(&t.path)
                            .color(colors::TEXT_SECONDARY)
                            .small(),
                    );
                    ui.add_space(4.0);
                }
            }
            if r.incomplete_count > 0 {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} file(s) could not be scanned — results are not a clean bill of health.",
                        r.incomplete_count
                    ))
                    .color(colors::AMBER)
                    .small(),
                );
            }
            if r.skipped_count > 0 {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} large file(s) skipped (over the size limit).",
                        r.skipped_count
                    ))
                    .color(colors::TEXT_MUTED)
                    .small(),
                );
            }
        });
}

fn kind_label(r: &ScanRecord) -> &'static str {
    match r.kind {
        crate::scan::ScanKind::Quick => "Quick",
        crate::scan::ScanKind::Full => "Full",
    }
}

/// 秒数 → `1m 23s` / `42s`（历史里只存 f64，没有 Duration，单独格式化）。
fn format_duration(secs: f64) -> String {
    if secs < 60.0 {
        format!("{:.0}s", secs)
    } else if secs < 3600.0 {
        format!("{:.0}m {:.0}s", (secs / 60.0) as u64, secs as u64 % 60)
    } else {
        format!("{:.1}h", secs / 3600.0)
    }
}

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动**真实**历史页的 UI 测试（见 AGENTS.md「UI 代码验证流程」）。
    //! `App::new` 会读真实 config.toml（只读），这里覆写成默认值保证确定性。

    use super::*;
    use crate::lifecycle::InitialMode;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn sample_scan() -> ScanRecord {
        ScanRecord {
            time: Timestamp {
                year: 2026,
                month: 12,
                day: 10,
                hour: 9,
                minute: 12,
            },
            threats_found: 1,
            scanned_count: 342,
            threats: vec![crate::config::ThreatSnapshot {
                path: "/home/saw/Downloads/keygen".to_string(),
                virus_name: "Win.Trojan.Scan-1".to_string(),
            }],
            ..Default::default()
        }
    }

    /// 历史页回归测试：点哪条就展开哪条。
    ///
    /// 旧实现用 `ui.min_rect()` 当点击热区——那是"本 Ui 至今画过的全部内容"，
    /// 第 N 行的热区把前面所有行都盖住；egui 命中测试优先最后一个 widget，于是
    /// 点第一条记录实际展开的是第二条（"点了没反应/展开的却是别的记录"）。
    #[test]
    fn clicking_a_scan_row_expands_that_row_only() {
        let mut first = sample_scan();
        first.time = Timestamp::now();
        first.threats = vec![crate::config::ThreatSnapshot {
            path: "/home/saw/Downloads/first".to_string(),
            virus_name: "Win.Trojan.First".to_string(),
        }];
        first.threats_found = 1;

        // 第二条改成 2 个威胁：徽标不同，两条记录的无障碍名才可区分。
        let mut second = first.clone();
        second.threats = vec![
            crate::config::ThreatSnapshot {
                path: "/home/saw/Downloads/second-a".to_string(),
                virus_name: "Win.Trojan.Second-A".to_string(),
            },
            crate::config::ThreatSnapshot {
                path: "/home/saw/Downloads/second-b".to_string(),
                virus_name: "Win.Trojan.Second-B".to_string(),
            },
        ];
        second.threats_found = 2;

        let scans = vec![first.clone(), second.clone()];
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                move |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.scan_history = scans.clone();
                        app
                    });
                    history_page(ui, app);
                },
                None,
            );
        harness.run();

        let label_first = row_a11y_label(&first, &Timestamp::now(), false);
        let label_second = row_a11y_label(&second, &Timestamp::now(), false);
        assert_ne!(
            label_first, label_second,
            "两条可展开行的无障碍名必须能区分"
        );

        // 可展开行 hover 显示手型光标（与全应用其他按钮一致）。
        harness.get_by_label(&label_first).hover();
        harness.run();
        assert_eq!(
            harness.output().platform_output.cursor_icon,
            egui::CursorIcon::PointingHand,
            "可展开的扫描行 hover 应显示手型光标"
        );

        harness.get_by_label(&label_first).click();
        harness.run();
        assert_eq!(
            harness.state().as_ref().expect("app").core.history_expanded,
            Some(0),
            "点第一条必须展开第一条，而不是被下一条的热区抢走"
        );
        assert!(
            harness.query_by_label("Win.Trojan.First").is_some(),
            "展开后要看到第一条记录的威胁明细"
        );
        assert!(
            harness.query_by_label("Win.Trojan.Second-A").is_none(),
            "展开第一条时第二条必须保持收起"
        );

        // 再点一次收起（标签跟着变成 hide details）。
        let label_first_expanded = row_a11y_label(&first, &Timestamp::now(), true);
        harness.get_by_label(&label_first_expanded).click();
        harness.run();
        assert_eq!(
            harness.state().as_ref().expect("app").core.history_expanded,
            None
        );
        assert!(harness.query_by_label("Win.Trojan.First").is_none());

        // 点第二条必须展开第二条。
        harness.get_by_label(&label_second).click();
        harness.run();
        assert_eq!(
            harness.state().as_ref().expect("app").core.history_expanded,
            Some(1)
        );
        assert!(harness.query_by_label("Win.Trojan.Second-A").is_some());
        assert!(harness.query_by_label("Win.Trojan.First").is_none());
    }

    /// Clean 记录没有明细可展开：不该画 chevron、也不该进 accesskit 树变成
    /// 一个点了没反应的按钮。
    #[test]
    fn clean_scan_rows_have_no_expander() {
        let mut clean = sample_scan();
        clean.time = Timestamp::now();
        clean.threats.clear();
        clean.threats_found = 0;

        let scans = vec![clean.clone()];
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                move |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.scan_history = scans.clone();
                        app
                    });
                    history_page(ui, app);
                },
                None,
            );
        harness.run();

        assert!(harness.query_by_label("Clean").is_some());
        assert!(
            harness
                .query_by_label(&row_a11y_label(&clean, &Timestamp::now(), false))
                .is_none(),
            "Clean 记录没有可展开明细，不应出现展开按钮"
        );
    }

    /// 清理按钮先弹确认——日志删除不可撤销。这里只走到"确认框打开 / 取消"就停：
    /// 真正确认会走 `AppConfig::clear_scan_history` 落盘，测试里不能碰真实
    /// config.toml（见 AGENTS.md 禁止事项）。
    #[test]
    fn clear_button_asks_for_confirmation() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.scan_history = vec![sample_scan()];
                        app
                    });
                    history_page(ui, app);
                },
                None,
            );
        harness.run();

        harness.get_by_label("Clear scans").click();
        harness.run();
        let state = harness.state().as_ref().expect("app");
        assert!(
            state.core.history_clear_confirm,
            "点清理必须先弹确认框，而不是直接删"
        );
        assert_eq!(
            state.core.config.scan_history.len(),
            1,
            "确认之前不得改动记录"
        );

        harness.get_by_label("Cancel").click();
        harness.run();
        let state = harness.state().as_ref().expect("app");
        assert!(!state.core.history_clear_confirm);
        assert_eq!(
            state.core.config.scan_history.len(),
            1,
            "取消后记录必须原样保留"
        );
    }

    /// 空列表没有可清的内容，不显示清理按钮（避免"清空空气"的空动作）。
    #[test]
    fn clear_button_hides_when_empty() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None, InitialMode::ShowWindow);
                        app.core.config = crate::config::AppConfig::default();
                        app
                    });
                    history_page(ui, app);
                },
                None,
            );
        harness.run();
        assert!(harness.query_by_label("Clear scans").is_none());
        // 空态标题用 `bold_label`（galley 直画，不进 accesskit 树），断言正文即可。
        assert!(harness.query_by_label_contains("Run a scan").is_some());
    }
}
