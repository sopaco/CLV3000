//! SecureNet 页面：用系统 DNS 预设过滤恶意网站。
//!
//! 页面本身不保存开关：状态每帧来自 `SecureNetState.snapshot`，而它在进入页面
//! 和每次修改完成后从 `/etc/resolv.conf` 重新读取。选择级别后立即生效（没有
//! 单独的 Save 按钮），需要 root 时由 `pkexec` 弹出系统授权框。

use super::super::App;
use super::super::core::{SecureNetMessage, status_headline};
use crate::securenet::{DnsStatus, Preset};
use crate::theme::colors;
use crate::widgets;
use eframe::egui;
use egui::{Color32, RichText, Stroke, Vec2};

pub(in crate::app) fn securenet_page(ui: &mut egui::Ui, app: &mut App) {
    ui.add_space(20.0);
    widgets::page_header(
        ui,
        crate::icons::globe,
        "SecureNet",
        "Block malicious websites with security-aware DNS",
        |_| {},
    );
    ui.add_space(14.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add_space(widgets::PAGE_INSET);
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - widgets::PAGE_INSET).max(200.0));
                status_card(ui, app);
                ui.add_space(18.0);
                settings_section(ui, "Protection level", |ui| level_choices(ui, app));
                ui.add_space(18.0);
                about_section(ui);
            });
        });
    });
}

/// 当前系统 DNS 状态卡：读取结果、正在进行的操作、失败后的手动命令。
fn status_card(ui: &mut egui::Ui, app: &mut App) {
    let snapshot = app.core.securenet.snapshot.clone();
    let busy = app.core.securenet.busy;
    let message = app.core.securenet.message.clone();
    let manual = app.core.securenet.manual_command.clone();
    let headline = status_headline(&snapshot.status);
    let headline_color = match &snapshot.status {
        DnsStatus::Active { .. } => colors::GREEN,
        DnsStatus::Disabled { .. } => colors::TEXT_SECONDARY,
        DnsStatus::Mixed { .. } | DnsStatus::Unknown { .. } => colors::AMBER,
    };
    let nameservers = if snapshot.status.nameservers().is_empty() {
        "No nameservers reported".to_string()
    } else {
        snapshot.status.nameservers().join(", ")
    };
    let status_error = match &snapshot.status {
        DnsStatus::Unknown { message } => Some(message.clone()),
        DnsStatus::Mixed { .. } => Some(
            "Other DNS servers are also in use; some lookups can bypass SecureNet filtering."
                .to_string(),
        ),
        DnsStatus::Active { .. } | DnsStatus::Disabled { .. } => None,
    };
    let mut copy_command = false;
    let mut copy_dns = false;

    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::LG)
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (tile, painter) = ui.allocate_painter(Vec2::splat(44.0), egui::Sense::hover());
                painter.rect_filled(tile.rect, crate::theme::radius::MD, colors::ACCENT_BLUE_BG);
                crate::icons::globe(
                    &painter,
                    tile.rect.shrink(10.0),
                    Stroke::new(1.8, headline_color),
                );
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    widgets::bold_label(ui, &headline, 18.0, headline_color);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "SecureNet changes the DNS resolver used by the whole system. \
                             Select a level below to apply it immediately.",
                        )
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                    );
                });
            });

            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Current DNS")
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(&nameservers)
                        .monospace()
                        .color(colors::TEXT_PRIMARY)
                        .small(),
                );
                if !snapshot.status.nameservers().is_empty() {
                    ui.add_space(10.0);
                    // 内联文字操作，不用 30px 高的描边按钮：同一行里小号文字 +
                    // 大按钮会让按钮明显下沉、视觉重心偏下。文字链接与
                    // "Current DNS" 共享同一行高，天然中线对齐。
                    let resp = ui
                        .add(
                            egui::Label::new(
                                RichText::new("Copy DNS")
                                    .color(colors::ACCENT_BLUE)
                                    .small(),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text("Copy DNS servers");
                    if resp.clicked() {
                        copy_dns = true;
                    }
                }
            });

            if let Some(error) = &status_error {
                ui.add_space(8.0);
                ui.label(RichText::new(error).color(colors::RED).small());
            }

            if busy {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("Waiting for administrator authorization…")
                            .color(colors::AMBER),
                    );
                });
            }

            if let Some(SecureNetMessage { error, text }) = &message {
                ui.add_space(12.0);
                let color = if *error {
                    colors::RED
                } else if busy {
                    colors::AMBER
                } else {
                    colors::GREEN
                };
                ui.label(RichText::new(text).color(color));
            }

            if let Some(command) = &manual {
                ui.add_space(12.0);
                ui.label(
                    RichText::new("Run this command in a terminal:")
                        .color(colors::TEXT_SECONDARY)
                        .small(),
                );
                ui.add_space(6.0);
                egui::Frame::default()
                    .fill(colors::BG_APP)
                    .stroke(Stroke::new(1.0, colors::BORDER))
                    .corner_radius(crate::theme::radius::SM)
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(command)
                                    .monospace()
                                    .small()
                                    .color(colors::TEXT_PRIMARY),
                            )
                            .selectable(true),
                        );
                    });
                ui.add_space(8.0);
                if widgets::ghost_button(ui, "Copy command", false) {
                    copy_command = true;
                }
            }
        });

    if copy_command && let Some(command) = manual {
        ui.ctx().copy_text(command);
    }
    if copy_dns {
        ui.ctx().copy_text(nameservers);
        app.toast("DNS servers copied");
    }
}

/// 四个级别行：关闭 + 三个固定预设。整行可点，点完立即发起一次提权修改。
fn level_choices(ui: &mut egui::Ui, app: &mut App) {
    let status = app.core.securenet.snapshot.status.clone();
    let busy = app.core.securenet.busy;
    let enabled = !busy;
    let mut requested: Option<Option<Preset>> = None;

    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::MD)
        .inner_margin(egui::Margin::symmetric(6, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let off_selected = matches!(status, DnsStatus::Disabled { .. });
            if level_row(
                ui,
                "Turn off SecureNet",
                "Off",
                "Use your network's DNS servers.",
                None,
                off_selected,
                enabled,
            ) {
                requested = Some(None);
            }

            for preset in Preset::ALL {
                widgets::row_divider(ui);
                let selected = status.active_preset() == Some(preset);
                if level_row(
                    ui,
                    &level_accessible_name(preset),
                    preset.label(),
                    preset.description(),
                    Some(preset.nameserver()),
                    selected,
                    enabled,
                ) {
                    requested = Some(Some(preset));
                }
            }
        });

    if let Some(level) = requested {
        app.core.securenet.request(level);
    }
}

/// 无障碍名跟可见文字刻意不同：可见的长标题会作为独立文本节点进入 accesskit
/// 树，行本身再叫同一个名字会让 kittest 查询多匹配；这里用 "Level: …" 前缀。
fn level_accessible_name(preset: Preset) -> String {
    format!("Level: {}", preset.label())
}

fn level_row(
    ui: &mut egui::Ui,
    accessible: &str,
    title: &str,
    detail: &str,
    nameserver: Option<&str>,
    selected: bool,
    enabled: bool,
) -> bool {
    let row_w = ui.available_width();
    // 固定行高：内容只有一行，行高由设计决定，而不是让各子布局互相撑高。
    // 曾经 11px 上下留白 + 布局累积实际得到 57px，视觉上过于松散。
    const ROW_H: f32 = 36.0;
    // 标题列宽（含标题与说明之间的间距）。取最长的 "Strict" 再加约 14px。
    const TITLE_COL_W: f32 = 48.0;
    let (row_rect, _) = ui.allocate_exact_size(Vec2::new(row_w, ROW_H), egui::Sense::hover());
    let bg_idx = ui.painter().add(egui::Shape::Noop);

    // 圆点直接画在行的垂直中线上。不能用水平布局里先分配的 18px rect：
    // 该 rect 不会随行高变化重新居中（实测行高 57px 时圆点偏上 8px）。
    let dot_center = egui::pos2(row_rect.left() + 14.0 + 9.0, row_rect.center().y);
    let dot_color = if selected {
        colors::ACCENT_BLUE
    } else {
        colors::BORDER_STRONG
    };
    ui.painter()
        .circle_stroke(dot_center, 8.0, Stroke::new(1.5, dot_color));
    if selected {
        ui.painter().circle_filled(dot_center, 4.0, dot_color);
    }

    // 右侧 DNS 地址按实际字宽预留，标题+说明吃掉剩下的空间。
    let ns_w = nameserver.map_or(0.0, |ip| {
        let font = egui::TextStyle::Small.resolve(ui.style());
        ui.ctx().fonts_mut(|f| {
            f.layout_no_wrap(ip.to_owned(), font, colors::ACCENT_BLUE)
                .size()
                .x
        })
    });
    let reserved = if nameserver.is_some() {
        ns_w + 12.0 + 16.0
    } else {
        16.0
    };
    let text_rect = egui::Rect::from_min_max(
        egui::pos2(row_rect.left() + 14.0 + 18.0 + 10.0, row_rect.top()),
        egui::pos2(row_rect.right() - reserved, row_rect.bottom()),
    );

    // 标题与说明同一行：标题列宽固定，说明和右侧 IP 的起点因此每行都对齐。
    let mut text_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(text_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let title_color = if enabled {
        colors::TEXT_PRIMARY
    } else {
        colors::TEXT_MUTED
    };
    let title_resp = widgets::bold_label(&mut text_ui, title, 14.0, title_color);
    // 固定标题列宽，让每行说明从同一竖线开始（标题宽度各不相同）。
    text_ui.add_space((TITLE_COL_W - title_resp.rect.width()).max(8.0));
    text_ui.add(
        egui::Label::new(
            RichText::new(detail)
                .color(if enabled {
                    colors::TEXT_SECONDARY
                } else {
                    colors::TEXT_MUTED
                })
                .small(),
        )
        .wrap(),
    );

    if let Some(ip) = nameserver {
        let ns_rect = egui::Rect::from_min_max(
            egui::pos2(text_rect.right(), row_rect.top()),
            egui::pos2(row_rect.right() - 16.0, row_rect.bottom()),
        );
        let mut ns_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(ns_rect)
                .layout(egui::Layout::right_to_left(egui::Align::Center)),
        );
        ns_ui.label(
            RichText::new(ip)
                .monospace()
                .color(colors::ACCENT_BLUE)
                .small(),
        );
    }

    let interact = ui.interact(
        row_rect,
        ui.id().with(("securenet_level", accessible)),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let interact = if enabled {
        interact.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        interact
    };
    interact.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::RadioButton,
            enabled,
            selected,
            accessible.to_owned(),
        )
    });

    let fill = if selected {
        colors::ACCENT_BLUE_BG
    } else if enabled && interact.hovered() {
        colors::BG_APP
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().set(
        bg_idx,
        egui::Shape::Rect(egui::epaint::RectShape::new(
            row_rect,
            crate::theme::radius::MD,
            fill,
            Stroke::NONE,
            egui::epaint::StrokeKind::Inside,
        )),
    );

    enabled && interact.clicked()
}

fn about_section(ui: &mut egui::Ui) {
    settings_section(ui, "How it works", |ui| {
        bullet(
            ui,
            "DNS filtering stops known malicious domains before your browser connects.",
        );
        ui.add_space(8.0);
        bullet(
            ui,
            "Selecting a level applies it immediately. Choosing Off restores the DNS \
             settings that were in place before SecureNet.",
        );
        ui.add_space(8.0);
        bullet(
            ui,
            "SecureNet does not scan files and does not replace real-time protection. \
             It is an extra layer for web browsing.",
        );
        ui.add_space(8.0);
        bullet(
            ui,
            "CLV3000 does not monitor or reapply DNS after the change. Reopen this tab \
             whenever you want to verify the current setting.",
        );
        ui.add_space(12.0);
        ui.label(
            RichText::new(
                "Administrator rights are required to change system DNS. CLV3000 uses the \
                 system authorization dialog and never runs as root itself.",
            )
            .color(colors::TEXT_MUTED)
            .small(),
        );
    });
}

fn bullet(ui: &mut egui::Ui, text: &str) {
    ui.horizontal_top(|ui| {
        ui.label(RichText::new("•").color(colors::ACCENT_BLUE));
        ui.add_space(4.0);
        ui.label(RichText::new(text).color(colors::TEXT_SECONDARY));
    });
}

fn settings_section(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    ui.label(
        RichText::new(title)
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
            ui.set_min_width(ui.available_width());
            body(ui);
        });
}

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动真实 SecureNet 页面。状态全部用固定快照，不读本机
    //! `/etc/resolv.conf`，也不点会 spawn pkexec 的路径（点击只进入
    //! `SecureNetState.requested`，由 `AppCore` 的帧逻辑统一执行）。

    use super::*;
    use crate::app::Page;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};

    fn page_harness() -> Harness<'static, Option<App>> {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.page = Page::SecureNet;
                        app.core.securenet.snapshot = crate::securenet::Snapshot {
                            status: DnsStatus::Disabled {
                                nameservers: vec!["192.168.1.1".to_string()],
                            },
                            symlink: false,
                        };
                        app.core.securenet.busy = false;
                        app.core.securenet.message = None;
                        app.core.securenet.manual_command = None;
                        app.core.securenet.requested = None;
                        app
                    });
                    securenet_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();
        harness
    }

    #[test]
    fn page_lists_off_and_three_fixed_levels() {
        let harness = page_harness();
        for label in [
            "Turn off SecureNet",
            "Level: Fast",
            "Level: Daily",
            "Level: Strict",
        ] {
            let node = harness
                .query_by_label(label)
                .unwrap_or_else(|| panic!("页面上应能找到级别行 {label:?}"));
            // 回归：整行必须吃满卡片宽度。曾经 `allocate_ui_with_layout` 只按
            // 内容缩宽，选中底色只铺到文字下方（322px vs 卡片 604px）。
            assert!(
                node.rect().width() > 500.0,
                "级别行 {label:?} 宽度只有 {:.1}px，没有铺满卡片",
                node.rect().width()
            );
            // 回归：说明/地址曾经各占一行，行高约 90px，右侧大片留白。
            // 现在固定 36px 行高，标题、说明、DNS 同一行垂直居中。
            assert!(
                node.rect().height() < 40.0,
                "级别行 {label:?} 高度 {:.1}px，留白过多",
                node.rect().height()
            );
        }
    }

    /// Copy DNS 必须与 Current DNS 在同一水平中线上：之前用 ghost_button
    /// （30px 高）混排小号文字行，按钮视觉重心比文字低一截。
    #[test]
    fn copy_dns_aligns_with_current_dns_row() {
        let harness = page_harness();
        let label = harness.get_by_label("Current DNS").rect();
        let copy = harness.get_by_label("Copy DNS").rect();
        assert!(
            (copy.center().y - label.center().y).abs() < 1.0,
            "Copy DNS 未与 Current DNS 对齐：copy.center={:.1} label.center={:.1}",
            copy.center().y,
            label.center().y
        );
    }

    #[test]
    fn descriptions_fit_inside_their_rows() {
        let harness = page_harness();
        let cases = [
            ("Turn off SecureNet", "Use your network's DNS servers."),
            ("Level: Fast", Preset::Fast.description()),
            ("Level: Daily", Preset::Daily.description()),
            ("Level: Strict", Preset::Strict.description()),
        ];
        let mut lefts = Vec::new();
        for (row_label, detail) in cases {
            let row = harness
                .query_by_label(row_label)
                .unwrap_or_else(|| panic!("缺少行 {row_label:?}"))
                .rect();
            let text = harness
                .query_by_label(detail)
                .unwrap_or_else(|| panic!("缺少行说明 {detail:?}"))
                .rect(); // 回归：说明曾在水平布局里按"无限宽"排版，被卡片右边缘裁掉。
            assert!(
                text.right() <= row.right() + 0.5,
                "{row_label:?} 的说明超出卡片右边界：text.right={:.1} row.right={:.1}",
                text.right(),
                row.right()
            );
            assert!(
                text.width() <= row.width(),
                "{row_label:?} 的说明比行还宽：{:.1}px",
                text.width()
            );
            // 圆点按行中线绘制，说明也必须在同一中线上：偏差超过 1px 就是
            // "radio 与文字没对齐"的回归。
            assert!(
                (text.center().y - row.center().y).abs() < 1.0,
                "{row_label:?} 的说明未垂直居中：text.center={:.1} row.center={:.1}",
                text.center().y,
                row.center().y
            );
            lefts.push(text.left());
        }
        // 说明列必须对齐：标题长短不同，但说明起点不能跟着漂。
        let min = lefts.iter().copied().fold(f32::INFINITY, f32::min);
        let max = lefts.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        assert!(
            max - min < 1.0,
            "说明列没有对齐：起点从 {min:.1} 到 {max:.1}"
        );
    }

    #[test]
    fn clicking_a_level_records_a_request_without_spawning() {
        let mut harness = page_harness();
        harness.get_by_label("Level: Fast").click();
        harness.run();
        let app = harness.state().as_ref().expect("App 已创建");
        assert_eq!(app.core.securenet.requested, Some(Some(Preset::Fast)));
    }

    #[test]
    fn clicking_off_records_a_disable_request() {
        let mut harness = page_harness();
        harness.get_by_label("Turn off SecureNet").click();
        harness.run();
        let app = harness.state().as_ref().expect("App 已创建");
        assert_eq!(app.core.securenet.requested, Some(None));
    }

    #[test]
    fn active_level_is_marked_selected() {
        let mut harness = page_harness();
        harness
            .state_mut()
            .as_mut()
            .unwrap()
            .core
            .securenet
            .snapshot = crate::securenet::Snapshot {
            status: DnsStatus::Active {
                preset: Preset::Daily,
                nameservers: vec![Preset::Daily.nameserver().to_string()],
            },
            symlink: false,
        };
        harness.run();
        // 选中态进入 accesskit 的 toggled 属性（WidgetInfo::selected 映射成
        // Toggled），文本标题仍然只出现一次。
        let label = level_accessible_name(Preset::Daily);
        let node = harness.get_by_label(&label);
        assert_eq!(
            node.accesskit_node().toggled(),
            Some(egui::accesskit::Toggled::True),
            "当前启用的级别应被标记为 selected"
        );
    }

    /// 只应用了一部分时界面必须说"部分生效"，不能显示成"已开启"：还有别的
    /// DNS 在生效，过滤会被绕过。
    #[test]
    fn mixed_dns_is_reported_as_partial_not_on() {
        let mut harness = page_harness();
        harness
            .state_mut()
            .as_mut()
            .unwrap()
            .core
            .securenet
            .snapshot = crate::securenet::Snapshot {
            status: DnsStatus::Mixed {
                nameservers: vec![
                    Preset::Daily.nameserver().to_string(),
                    "8.8.8.8".to_string(),
                ],
            },
            symlink: false,
        };
        harness.run();
        assert!(
            harness
                .query_by_label(
                    "Other DNS servers are also in use; some lookups can bypass SecureNet filtering."
                )
                .is_some(),
            "Mixed 状态必须解释绕过风险"
        );
        // 两个 nameserver 都要展示出来，不能只显示第一个（用户看不到被混入的 DNS）。
        assert!(
            harness
                .query_by_label(&format!("{}, 8.8.8.8", Preset::Daily.nameserver()))
                .is_some(),
            "Mixed 状态必须列出全部生效的 DNS"
        );
    }

    #[test]
    fn missing_elevation_shows_manual_command() {
        let mut harness = page_harness();
        {
            let app = harness.state_mut().as_mut().unwrap();
            app.core.securenet.message = Some(SecureNetMessage {
                error: true,
                text: "Administrator privileges are required.".to_string(),
            });
            app.core.securenet.manual_command = Some(crate::securenet::manual_apply_command(
                std::path::Path::new("/etc/resolv.conf"),
                "nameserver 192.168.1.1\n",
                Preset::Fast,
            ));
        }
        harness.run();
        assert!(harness.query_by_label("Copy command").is_some());
    }
}
