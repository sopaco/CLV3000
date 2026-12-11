//! 历史页面：两个标签——扫描结果与实时监控检出。
//!
//! 扫描标签按时间倒序列出每次扫描的摘要，点某条展开当次威胁快照；实时监控
//! 标签列出被按访问拦截的风险文件（含隔离成功/失败）。两者都是"事后审计"
//! 的落点：数据来自 `config.scan_history` / `config.realtime_history`
//! （FIFO，分别上限 `MAX_HISTORY` / `MAX_REALTIME_HISTORY`），不引用当前 threats。

use super::super::App;
use super::super::core::HistoryTab;
use crate::config::{RealtimeDetection, ScanRecord, format_count};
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
        "Threats found by scans and real-time protection",
        |_| {},
    );
    ui.add_space(14.0);

    let tab = app.core.history_tab;
    ui.horizontal(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        if widgets::tab_button(ui, "Scans", tab == HistoryTab::Scans) {
            app.core.history_tab = HistoryTab::Scans;
        }
        ui.add_space(4.0);
        if widgets::tab_button(ui, "Real-time", tab == HistoryTab::Realtime) {
            app.core.history_tab = HistoryTab::Realtime;
        }
        // 清理按钮只清当前标签自己的日志，所以文案带上作用域（"Clear scans"
        // / "Clear real-time"），避免用户以为是一键清空全部历史。
        let (label, has_records) = match tab {
            HistoryTab::Scans => ("Clear scans", !app.core.config.scan_history.is_empty()),
            HistoryTab::Realtime => (
                "Clear real-time",
                !app.core.config.realtime_history.is_empty(),
            ),
        };
        if has_records {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(widgets::PAGE_INSET);
                if widgets::pill_button_tone(ui, label, false, widgets::PillTone::Neutral) {
                    app.core.history_clear_confirm = Some(tab);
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
                match app.core.history_tab {
                    HistoryTab::Scans => scan_history_content(ui, app),
                    HistoryTab::Realtime => realtime_history_content(ui, app),
                }
            });
        });
    });

    history_clear_modal(ui.ctx(), app);
}

/// 清理历史记录的二次确认。删除日志不可撤销，且用户常把"清理日志"和
/// "解除隔离"混为一谈，所以文案必须明确说明不碰隔离区/忽略表。
fn history_clear_modal(ctx: &egui::Context, app: &mut App) {
    let Some(tab) = app.core.history_clear_confirm else {
        return;
    };
    let (title, body, confirm_label) = match tab {
        HistoryTab::Scans => (
            "Clear scan history?",
            "All scan records will be removed from this list. Quarantine and ignored \
             files are not affected. This cannot be undone.",
            "Clear all",
        ),
        HistoryTab::Realtime => (
            "Clear real-time history?",
            "All real-time detection records will be removed from this list. Quarantined \
             files are not affected. This cannot be undone.",
            "Clear all",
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
            ui.label(egui::RichText::new(body).color(colors::TEXT_SECONDARY));
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if widgets::pill_button_tone(ui, confirm_label, true, widgets::PillTone::Danger) {
                    confirm = true;
                }
                ui.add_space(8.0);
                if widgets::pill_button_tone(ui, "Cancel", false, widgets::PillTone::Neutral) {
                    cancel = true;
                }
            });
        });

    if cancel || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.core.history_clear_confirm = None;
        return;
    }
    if confirm {
        app.core.history_clear_confirm = None;
        match tab {
            HistoryTab::Scans => {
                app.core.config.clear_scan_history();
                app.core.history_expanded = None;
                app.toast("Scan history cleared");
            }
            HistoryTab::Realtime => {
                app.core.config.clear_realtime_history();
                app.toast("Real-time history cleared");
            }
        }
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
    let mut clicked: Option<Option<usize>> = None;

    for (i, record) in records.iter().enumerate() {
        let is_expanded = expanded == Some(i);
        history_row(ui, record, is_expanded);
        // 点击展开/收起：靠透明按钮的 sense 覆盖整卡，按钮本体不画。
        let rect = ui.min_rect();
        let resp = ui.interact(
            rect,
            egui::Id::new("history_row").with(i),
            egui::Sense::click(),
        );
        if resp.clicked() {
            clicked = Some(if is_expanded { None } else { Some(i) });
        }
        if is_expanded {
            threat_snapshot(ui, record);
        }
        ui.add_space(8.0);
    }
    if let Some(next) = clicked {
        app.core.history_expanded = next;
    }
}

fn realtime_history_content(ui: &mut egui::Ui, app: &mut App) {
    let records = &app.core.config.realtime_history;
    if records.is_empty() {
        empty_state(
            ui,
            "No real-time detections yet",
            "Files blocked by real-time protection will appear here — even when no \
             scan is running.",
        );
        return;
    }

    let today = Timestamp::now();
    for record in records {
        realtime_row(ui, record, &today);
        ui.add_space(8.0);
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

fn history_row(ui: &mut egui::Ui, r: &ScanRecord, expanded: bool) {
    let (badge_text, badge_color) = if r.cancelled {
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
    };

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
                        &r.time.display_relative_to(&Timestamp::now()),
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
                        ui.label(
                            egui::RichText::new(widgets::truncate_middle_to_px(
                                ui,
                                target,
                                12.0,
                                (ui.available_width() - 40.0).max(60.0),
                            ))
                            .color(colors::TEXT_MUTED)
                            .small(),
                        );
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    chevron(ui, expanded);
                    ui.add_space(8.0);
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
        });
}

/// 实时监控检出的一行：时间 + 病毒名 + 路径 + 处置结果。
fn realtime_row(ui: &mut egui::Ui, r: &RealtimeDetection, today: &Timestamp) {
    // 路径截断要避开右侧的处置徽标（"Quarantined" 约 80px + 间距）。
    const BADGE_BUDGET: f32 = 130.0;
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let text_w = (ui.available_width() - BADGE_BUDGET).max(80.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    widgets::bold_label(
                        ui,
                        &r.time.display_relative_to(today),
                        14.0,
                        colors::TEXT_PRIMARY,
                    );
                    ui.label(
                        egui::RichText::new(widgets::truncate_middle_to_px(
                            ui,
                            &r.virus_name,
                            13.0,
                            text_w,
                        ))
                        .color(colors::RED)
                        .small(),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(widgets::truncate_middle_to_px(
                            ui, &r.path, 12.0, text_w,
                        ))
                        .color(colors::TEXT_MUTED)
                        .small(),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // 隔离失败的记录必须显眼：文件被拦下但仍在原处，用户可能
                    // 需要自己处理（权限/只读挂载等）。
                    let (text, color) = if r.quarantined {
                        ("Quarantined", colors::GREEN)
                    } else {
                        ("Left in place", colors::AMBER)
                    };
                    ui.label(egui::RichText::new(text).color(color).small());
                });
            });
        });
}

/// 展开/收起箭头。自绘折线而不是用 `▾`/`▸` 字形——那两个字形在部分 Linux
/// 字体里缺失，会渲染成豆腐块（`□`），整行看起来像乱码。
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

fn threat_snapshot(ui: &mut egui::Ui, r: &ScanRecord) {
    if r.threats.is_empty() && r.incomplete_count == 0 && r.skipped_count == 0 {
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

    fn sample_realtime() -> RealtimeDetection {
        RealtimeDetection {
            time: Timestamp {
                year: 2026,
                month: 12,
                day: 10,
                hour: 9,
                minute: 41,
            },
            virus_name: "Linux.Coinminer-Real-1".to_string(),
            path: "/home/saw/.cache/miner".to_string(),
            quarantined: false,
        }
    }

    /// 两个标签必须各自只展示自己的数据源：切换后旧标签的记录要消失，否则
    /// "扫描历史里混进实时检出"会让处置闭环的审计口径失真。
    #[test]
    fn tabs_switch_between_scan_and_realtime_history() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.scan_history = vec![sample_scan()];
                        app.core.config.realtime_history = vec![sample_realtime()];
                        // 默认展开唯一一条扫描记录，威胁快照才会进 accesskit 树。
                        app.core.history_expanded = Some(0);
                        app
                    });
                    history_page(ui, app);
                },
                None,
            );
        harness.run();

        // 默认 Scans：扫描威胁可见，实时检出不在树里。
        assert!(
            harness.query_by_label("Win.Trojan.Scan-1").is_some(),
            "Scans 标签应展示扫描记录里的威胁"
        );
        assert!(
            harness.query_by_label("Linux.Coinminer-Real-1").is_none(),
            "Scans 标签不应混入实时检出"
        );

        harness.get_by_label("Real-time").click();
        harness.run();

        assert!(
            harness.query_by_label("Linux.Coinminer-Real-1").is_some(),
            "Real-time 标签应展示实时检出"
        );
        assert!(
            harness.query_by_label("Left in place").is_some(),
            "隔离失败的检出必须显式标注，不能让用户以为已经处理"
        );
        assert!(
            harness.query_by_label("Win.Trojan.Scan-1").is_none(),
            "Real-time 标签不应混入扫描威胁"
        );

        harness.get_by_label("Scans").click();
        harness.run();
        assert!(
            harness.query_by_label("Win.Trojan.Scan-1").is_some(),
            "切回 Scans 后扫描记录要恢复"
        );
        assert!(
            harness.query_by_label("Linux.Coinminer-Real-1").is_none(),
            "切回 Scans 后实时检出要消失"
        );
    }

    /// 清理按钮必须按标签分域，并且先弹确认——日志删除不可撤销。
    /// 这里只走到"确认框打开 / 取消"就停：真正确认会走 `AppConfig::commit`
    /// 落盘，测试里不能碰真实 config.toml（见 AGENTS.md 禁止事项）。
    #[test]
    fn clear_buttons_are_scoped_and_ask_for_confirmation() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.config.scan_history = vec![sample_scan()];
                        app.core.config.realtime_history = vec![sample_realtime()];
                        app
                    });
                    history_page(ui, app);
                },
                None,
            );
        harness.run();

        // Scans 标签只提供"Clear scans"；实时记录的清理入口不能同时出现。
        assert!(harness.query_by_label("Clear scans").is_some());
        assert!(
            harness.query_by_label("Clear real-time").is_none(),
            "Scans 标签不应出现实时记录的清理按钮"
        );

        harness.get_by_label("Clear scans").click();
        harness.run();
        let state = harness.state().as_ref().expect("app");
        assert_eq!(
            state.core.history_clear_confirm,
            Some(HistoryTab::Scans),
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
        assert_eq!(state.core.history_clear_confirm, None);
        assert_eq!(
            state.core.config.scan_history.len(),
            1,
            "取消后记录必须原样保留"
        );

        harness.get_by_label("Real-time").click();
        harness.run();
        assert!(harness.query_by_label("Clear real-time").is_some());
        assert!(
            harness.query_by_label("Clear scans").is_none(),
            "Real-time 标签不应出现扫描记录的清理按钮"
        );

        harness.get_by_label("Clear real-time").click();
        harness.run();
        let state = harness.state().as_ref().expect("app");
        assert_eq!(
            state.core.history_clear_confirm,
            Some(HistoryTab::Realtime),
            "清理目标要跟随当前标签"
        );
        assert_eq!(
            state.core.config.realtime_history.len(),
            1,
            "确认之前不得改动实时记录"
        );
    }

    /// 空列表没有可清的内容，不显示清理按钮（避免"清空空气"的空动作）。
    #[test]
    fn clear_button_hides_when_tab_is_empty() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(690.0, 900.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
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
