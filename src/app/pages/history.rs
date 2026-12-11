//! 扫描历史页面：按时间倒序列出每次扫描的摘要，点某条展开当次威胁快照。
//!
//! 历史是自动扫描"用户不在场时也留痕"的载体，也是处置闭环里"事后审计"的落点。
//! 数据来自 `config.scan_history`（FIFO，上限 `MAX_HISTORY`），不引用当前 threats。

use super::super::App;
use crate::config::{ScanRecord, format_count};
use crate::icons;
use crate::theme::colors;
use crate::widgets;
use eframe::egui;
use egui::Stroke;

pub(in crate::app) fn history_page(ui: &mut egui::Ui, app: &mut App) {
    ui.add_space(20.0);
    widgets::page_header(
        ui,
        icons::clock,
        "Scan History",
        "Results of past scans, including automatic ones",
        |_| {},
    );
    ui.add_space(14.0);

    // 用与设置页相同的"整行容器 + ScrollArea"工具型布局，不走居中。
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add_space(widgets::PAGE_INSET);
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - widgets::PAGE_INSET).max(200.0));
                history_content(ui, app);
            });
        });
    });
}

fn history_content(ui: &mut egui::Ui, app: &mut App) {
    let records = &app.core.config.scan_history;
    if records.is_empty() {
        egui::Frame::default()
            .fill(colors::BG_CARD)
            .stroke(Stroke::new(1.0, colors::BORDER))
            .corner_radius(crate::theme::radius::MD)
            .inner_margin(egui::Margin::same(24))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                widgets::bold_label(ui, "No scans recorded yet", 16.0, colors::TEXT_PRIMARY);
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "Run a scan or enable automatic scanning — results will appear here.",
                    )
                    .color(colors::TEXT_SECONDARY),
                );
            });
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
                        &r.time
                            .display_relative_to(&crate::localtime::Timestamp::now()),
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
