//! 闪电扫描 / 全盘扫描页面与共用的 `scan_page` 渲染。

use super::super::App;
use super::super::core::{AppCore, ScanPageState, ScanPhase};
use super::super::util::format_duration;
use crate::config::{AppConfig, ScanAction};
use crate::icons;
use crate::localtime::Timestamp;
use crate::scan::ScanKind;
use crate::theme::colors;
use crate::widgets::{self, ThreatAction, Toast};
use eframe::egui;
use egui::{Color32, Stroke, Vec2};
use std::time::Duration;

pub(in crate::app) fn quick_scan_page(ui: &mut egui::Ui, app: &mut App) {
    let other_running = app.core.full.is_running();
    let AppCore { quick, config, .. } = &mut app.core;
    scan_page(
        ui,
        quick,
        config,
        &mut app.toasts,
        "Quick Scan",
        // 副标题讲"能解决什么问题"，不列扫描项——具体扫哪三样由下面的覆盖
        // 清单展开，两处说同一件事就是冗余。原文案里的 "startup items, and
        // memory" 与实现不符（闪电扫描枚举的是运行中进程及其加载的模块，
        // 见 scan/quick_scan.rs），一并改准。
        "Finds threats hiding in what you are running right now",
        |p, r, s| icons::bolt(p, r, s.color),
        other_running,
    );
}

pub(in crate::app) fn full_scan_page(ui: &mut egui::Ui, app: &mut App) {
    let other_running = app.core.quick.is_running();
    let AppCore { full, config, .. } = &mut app.core;
    scan_page(
        ui,
        full,
        config,
        &mut app.toasts,
        "Full Scan",
        // 同上：副标题说收益，覆盖清单说范围，两边不重复。
        "Finds threats hiding anywhere on your local disks",
        icons::computer,
        other_running,
    );
}

#[allow(clippy::too_many_arguments)]
fn scan_page(
    ui: &mut egui::Ui,
    state: &mut ScanPageState,
    config: &mut AppConfig,
    toasts: &mut Vec<Toast>,
    title: &str,
    subtitle: &str,
    icon: fn(&egui::Painter, egui::Rect, Stroke),
    other_running: bool,
) {
    // 拖放文件/文件夹到页面上即可扫描（与「Scan a file or folder…」等价）。
    // 空闲态才接收，扫描中拖进来只会让人以为打断了当前扫描。
    handle_dropped_targets(ui.ctx(), state, toasts);
    // 速度/ETA 采样：每帧推进一次，进入 Done 后自动清空。
    state.update_progress_metrics();

    // 页头：标题/副标题常驻，扫描中右侧挂 Cancel——取消是页级动作，
    // 放页头比放在居中内容底部更有"随时可退"的把握感（原来是个 ui.link）。
    ui.add_space(20.0);
    widgets::page_header(ui, icon, title, subtitle, |ui| {
        if state.is_running() && widgets::ghost_button(ui, "Cancel Scan", true) {
            state.request_cancel();
        }
    });
    ui.add_space(4.0);

    // 页面主体套 ScrollArea 兜底：原来用 widgets::vertically_centered 纯居中，
    // 内容一旦超过可视高度（idle 加了简报卡后、或窗口变矮）就直接裁掉底部。
    // ScrollArea 内 available_height 是无穷大，不能直接喂 vertically_centered，
    // 改用「外层可视高度 − 上帧内容高」手算 top_pad：短内容时同样居中，
    // 内容变高时 top_pad 归零、页面自然滚动（和仪表盘同为可滚页面）。
    let avail_h = ui.available_height();
    let top_pad = ((avail_h - state.content_height) * 0.5).max(0.0);
    let mut measured = 0.0;
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(top_pad);
        ui.vertical_centered(|ui| {
            match &state.phase {
                ScanPhase::Idle => {
                    // 空闲态版式（2026-10 重排）：原来是"120px 大圆环 + 一行标题
                    // + 一个按钮"，内容全挤在中间、四周大片空白，像 landing page
                    // 而不是功能页；标题还跟页头重复了一遍。
                    // 现在：覆盖清单卡（视觉重心）→ 上次扫描/耗时一行 → 主操作按钮。
                    // 页头已经有图标、标题与副标题，这里不再画 64px 大图标（同一个
                    // 闪电/电脑图标重复两遍既冗余又抢覆盖清单卡的视觉重心）。
                    // 覆盖清单卡：限宽 560 居中（与病毒库页英雄卡同一套 scaffold：
                    // 外层 cell 定宽 + 卡片吃满 cell）。
                    const CARD_W: f32 = 560.0;
                    let avail = ui.available_width();
                    let card_w = CARD_W.min(avail);
                    let left = ((avail - card_w) / 2.0).max(0.0);
                    ui.horizontal_top(|ui| {
                        ui.add_space(left);
                        ui.allocate_ui_with_layout(
                            Vec2::new(card_w, 10.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_min_width(card_w);
                                ui.set_max_width(card_w);
                                widgets::coverage_card(ui, &coverage_rows(state.kind));
                            },
                        );
                    });
                    ui.add_space(14.0);

                    // 上次扫描结果 / 首次扫描的耗时预期。一行说完，不重复"没扫过"。
                    let today = Timestamp::now();
                    let (last_label, record) = match state.kind {
                        ScanKind::Quick => ("Last quick scan", config.last_quick_scan.as_ref()),
                        ScanKind::Full => ("Last full scan", config.last_full_scan.as_ref()),
                    };
                    let summary = match record {
                        Some(r) => {
                            let threats = if r.threats_found == 0 {
                                "no threats found".to_string()
                            } else {
                                format!(
                                    "{} threat{} found",
                                    r.threats_found,
                                    if r.threats_found == 1 { "" } else { "s" }
                                )
                            };
                            format!(
                                "{} · {} · {} files · {}",
                                last_label,
                                r.time.display_relative_to(&today),
                                crate::config::format_count(r.scanned_count),
                                threats
                            )
                        }
                        // 没扫过的时候给"大概要多久"这个有用信息，而不是"没扫过"。
                        None => first_run_hint(state.kind).to_string(),
                    };
                    ui.label(
                        egui::RichText::new(summary)
                            .color(colors::TEXT_SECONDARY)
                            .small(),
                    );
                    ui.add_space(16.0);

                    // Start 是这一页唯一的推进动作，用主操作实底按钮（原来跟其他
                    // 按钮一样是卡片底描边，没有主次）。
                    let label = format!("Start {title}");
                    // 量**本体**宽度：`primary_button_width` 多含两道 item_spacing，
                    // 用它居中会让按钮偏左 10px（实测按钮中心比内容区中心左 10）。
                    let btn_w = widgets::primary_button_body_width(ui, &label);
                    let left = (ui.available_width() - btn_w) / 2.0;
                    ui.horizontal(|ui| {
                        ui.add_space(left.max(0.0));
                        if widgets::primary_button(ui, &label, icon) {
                            if other_running {
                                toasts.push(Toast::new(
                                    "Finish the current scan before starting another",
                                ));
                            } else {
                                state.start(config);
                            }
                        }
                    });
                    // 自定义目标入口：应用内直接指定文件/文件夹，无需离开 App 去
                    // 文件管理器走「打开方式」。扫描所有文件类型 + 强制 deep mode。
                    ui.add_space(10.0);
                    ui.vertical_centered(|ui| {
                        if widgets::ghost_button(ui, "Scan a file or folder…", false) {
                            state.custom_target_dialog_open = true;
                        }
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new("You can also drop a file or folder here")
                                .color(colors::TEXT_MUTED)
                                .small(),
                        );
                    });
                }
                ScanPhase::Enumerating {
                    done,
                    total,
                    files_found,
                } => {
                    // 与全盘扫描的磁盘遍历阶段同构：进度环 + 数据胶囊（标题在页头）。
                    widgets::progress_ring(
                        ui,
                        220.0,
                        None,
                        colors::ACCENT_BLUE,
                        "Enumerating",
                        &format!("{done}/{total} processes"),
                    );
                    ui.add_space(16.0);
                    widgets::centered_stat_pills(
                        ui,
                        &[
                            (format!("{done} / {total}"), "processes"),
                            (files_found.to_string(), "files"),
                        ],
                    );
                }
                ScanPhase::Scanning {
                    total,
                    scanned,
                    current_path,
                } => {
                    let disk_walking = state.kind == ScanKind::Full
                        && total.is_none()
                        && *scanned == 0
                        && current_path.is_empty();

                    let percent = if disk_walking {
                        None
                    } else {
                        total.map(|t| {
                            if t == 0 {
                                1.0
                            } else {
                                *scanned as f32 / t as f32
                            }
                        })
                    };

                    let title_text = if disk_walking {
                        if state.walk_files_found > 0 {
                            state.walk_files_found.to_string()
                        } else {
                            "…".to_string()
                        }
                    } else {
                        percent
                            .map(|p| format!("{:.0}%", p * 100.0))
                            .unwrap_or_else(|| format!("{scanned}"))
                    };

                    widgets::progress_ring(
                        ui,
                        220.0,
                        percent,
                        colors::ACCENT_BLUE,
                        &title_text,
                        if disk_walking {
                            "inspect files"
                        } else if *scanned == 0 && current_path.is_empty() && state.engine_loading {
                            "scan engine"
                        } else {
                            ""
                        },
                    );
                    ui.add_space(4.0);
                    // 状态行按内容区全宽做像素截断：路径里没有空格，label 的 wrap
                    // 帮不上忙；按字符数拍脑袋又会宽屏浪费/窄屏溢出。
                    let line_w = ui.available_width() - 8.0;
                    let status_line = if state.paused {
                        "Paused — resume to continue".to_string()
                    } else if let Some(p) = &state.engine_scanning_path {
                        widgets::truncate_middle_to_px(ui, p, 12.5, line_w)
                    } else if disk_walking {
                        if state.walk_files_found > 0 {
                            format!(
                                "Finding files to scan… {n} found",
                                n = state.walk_files_found
                            )
                        } else {
                            "Finding files to scan…".to_string()
                        }
                    } else if state.engine_loading && state.engine_loading_remaining > 0 {
                        format!(
                            "Loading scan engine ({remaining} files)…",
                            remaining = state.engine_loading_remaining
                        )
                    } else if state.engine_loading && !current_path.is_empty() {
                        // 路径 + 后缀一起预算：后缀先量宽，剩下的额度才留给路径。
                        let suffix = " — loading engine…";
                        let path_w = line_w - widgets::measure_text_width(ui, suffix, 12.5);
                        format!(
                            "{}{suffix}",
                            widgets::truncate_middle_to_px(ui, current_path, 12.5, path_w)
                        )
                    } else if state.engine_loading {
                        "Loading scan engine…".to_string()
                    } else if current_path.is_empty() {
                        "Scanning…".to_string()
                    } else {
                        widgets::truncate_middle_to_px(ui, current_path, 12.5, line_w)
                    };
                    ui.label(
                        egui::RichText::new(status_line)
                            .color(colors::TEXT_SECONDARY)
                            .small(),
                    );
                    ui.add_space(12.0);
                    // 已扫文件 / 耗时 / 威胁数收进同一行胶囊（原来 Elapsed 是
                    // 单独一行小字，和 Done 阶段的三胶囊节奏不一致）。
                    let first_pill = if disk_walking {
                        (state.walk_files_found.to_string(), "to scan")
                    } else {
                        match total {
                            Some(t) => (format!("{scanned} / {t}"), "files"),
                            None => (scanned.to_string(), "scanned"),
                        }
                    };
                    let mut pills = vec![first_pill];
                    if let Some(started) = state.started_at.as_ref() {
                        pills.push((format_duration(started.elapsed()), "elapsed"));
                    }
                    // 速度 / 剩余时间：只在采样到有效值后出现，避免一开扫就
                    // 显示 "0 files/s" 制造噪音。
                    if !state.paused && state.speed_per_sec > 0.5 {
                        pills.push((format!("{:.0}/s", state.speed_per_sec), "files"));
                    }
                    if !state.paused && let Some(eta) = state.eta {
                        pills.push((format_duration(eta), "left"));
                    }
                    // 有威胁时数量已经写在下面的入口按钮上（"N threats found ·
                    // View list"），胶囊行再来一颗就是相邻两行说同一句话；只在还
                    // 没扫出威胁时保留 "0 threats" 这颗读数。
                    if state.threats.is_empty() {
                        pills.push((state.threats.len().to_string(), "threats"));
                    }
                    widgets::centered_stat_pills(ui, &pills);
                    ui.add_space(10.0);
                    ui.vertical_centered(|ui| {
                        let label = if state.paused { "Resume" } else { "Pause" };
                        if widgets::ghost_button(ui, label, false) {
                            state.request_pause(!state.paused);
                        }
                        if state.paused {
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new("The scan engine is suspended")
                                    .color(colors::TEXT_MUTED)
                                    .small(),
                            );
                        }
                    });
                    if !state.threats.is_empty() {
                        ui.add_space(12.0);
                        if threats_entry_button(ui, state.threats.len()) {
                            state.threats_modal_open = true;
                        }
                    }
                    ui.ctx().request_repaint_after(Duration::from_millis(33));
                }
                ScanPhase::Done {
                    scanned,
                    elapsed,
                    cancelled,
                } => {
                    let has_threats = !state.threats.is_empty();
                    let has_incomplete = state.incomplete_count > 0;
                    let has_skipped = state.skipped_count > 0;
                    let color = if *cancelled {
                        // 取消不是"完成且干净"：绿色会让人以为整机已验证过。
                        colors::AMBER
                    } else if has_threats || has_incomplete {
                        colors::RED
                    } else {
                        colors::GREEN
                    };
                    // 结果环比 hero/idle 环大一档（140 vs 120）：完成时刻是全页的视觉
                    // 主体；但发光呼吸位收窄到 26——600px 高的窗口里下面还有标题/胶囊/
                    // 入口按钮/再扫按钮四层要排，实测 50 会把最后一级按钮顶出可视区。
                    const DIAMETER: f32 = 140.0;
                    const GLOW_MARGIN: f32 = 26.0;
                    let (response, painter) = ui.allocate_painter(
                        Vec2::splat(DIAMETER + GLOW_MARGIN * 2.0),
                        egui::Sense::hover(),
                    );
                    let center = response.rect.center();
                    let radius = DIAMETER / 2.0 - 4.0;
                    widgets::paint_glow(&painter, center, radius, color);
                    painter.circle_filled(center, radius, colors::BG_CARD);
                    painter.circle_stroke(center, radius, Stroke::new(3.0, color));
                    let glyph_rect =
                        egui::Rect::from_center_size(center, Vec2::splat(DIAMETER * 0.46));
                    if has_threats || has_incomplete || *cancelled {
                        icons::status_glyph_at_risk(&painter, glyph_rect, color);
                    } else {
                        icons::status_glyph_secure(&painter, glyph_rect, color);
                    }
                    ui.add_space(10.0);
                    let auto_handled = state.auto_handled;
                    let auto_verb = match state.auto_action {
                        Some(ScanAction::Delete) => "deleted",
                        _ => "quarantined",
                    };
                    // 结果页的结论与下一步分开：标题只陈述结果，主操作按钮给出
                    // 最有价值的下一步。有威胁时主 CTA 是 "Review N threats"（打开
                    // 弹窗处理），再次扫描降为次要 ghost 按钮；没有威胁时才把
                    // "Run ... Again" 作为主操作。取消扫描的结论必须保留
                    // "Scan cancelled"，威胁入口留在胶囊行下方。
                    let has_heading_threats = has_threats && !*cancelled;
                    let heading = if *cancelled {
                        "Scan cancelled".to_string()
                    } else if has_threats {
                        format!(
                            "{} threat{} found",
                            state.threats.len(),
                            if state.threats.len() == 1 { "" } else { "s" }
                        )
                    } else if auto_handled > 0 {
                        // 威胁已被自动处置、列表清空：不能谎报"未发现威胁"。
                        format!(
                            "{} threat{} {}",
                            auto_handled,
                            if auto_handled == 1 { "" } else { "s" },
                            auto_verb
                        )
                    } else if has_incomplete {
                        "Partially scanned".to_string()
                    } else {
                        "No threats found".to_string()
                    };
                    // 自绘标题默认不进 accesskit 树。结果标题是这一页唯一的结论，
                    // 补一个 Label 语义让屏幕阅读器/UI 测试能读到；只在局部加，
                    // 全局给 `bold_label` 加会与同名标准控件（如开关名）撞车。
                    let heading_resp =
                        widgets::bold_label(ui, &heading, 20.0, colors::TEXT_PRIMARY);
                    heading_resp.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Label, true, heading.clone())
                    });
                    ui.add_space(10.0);
                    // 结果摘要用胶囊行（原来是一行小字，扫了多少文件/花了多久读不出
                    // 层级）。
                    let mut pills = vec![
                        (scanned.to_string(), "files scanned"),
                        (format_duration(*elapsed), "duration"),
                    ];
                    // 数量已经写在标题里时不再重复 "N threats" 胶囊；无威胁
                    // （0 threats）或取消时保留读数。
                    if !has_heading_threats {
                        pills.push((state.threats.len().to_string(), "threats"));
                    }
                    if auto_handled > 0 {
                        pills.push((auto_handled.to_string(), auto_verb));
                    }
                    if has_incomplete {
                        pills.push((state.incomplete_count.to_string(), "not scanned"));
                    }
                    if has_skipped {
                        pills.push((state.skipped_count.to_string(), "skipped"));
                    }
                    widgets::centered_stat_pills(ui, &pills);
                    if *cancelled {
                        ui.add_space(8.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new(
                                    "Partial results — the scan was stopped before it finished. \
                                     This run is kept in History.",
                                )
                                .color(colors::AMBER)
                                .small(),
                            );
                        });
                    }
                    if auto_handled > 0 && has_threats {
                        // 部分处置失败（正在运行的程序删不掉、只读挂载等）：如实
                        // 说明已处理多少、剩下多少需要用户决定。
                        ui.add_space(8.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{auto_handled} threat(s) {auto_verb}; {} still need attention.",
                                    state.threats.len()
                                ))
                                .color(colors::AMBER)
                                .small(),
                            );
                        });
                    }
                    if has_incomplete {
                        ui.add_space(8.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} file(s) could not be scanned (access denied / read errors / timeout). \
                                     Results are not a clean bill of health.",
                                    state.incomplete_count
                                ))
                                .color(colors::AMBER)
                                .small(),
                            );
                            if !state.incomplete_paths.is_empty()
                                && widgets::ghost_button(ui, "Retry unscannable", false)
                            {
                                for p in &state.incomplete_paths {
                                    state.retry_queue.push(std::path::PathBuf::from(p));
                                }
                            }
                        });
                    }
                    if has_skipped {
                        ui.add_space(8.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} large file(s) were skipped (over the scan size limit). \
                                     Deep scan mode in Settings raises the limit to 1 GB.",
                                    state.skipped_count
                                ))
                                .color(colors::TEXT_MUTED)
                                .small(),
                            );
                        });
                    }
                    if has_heading_threats {
                        // 有威胁时最有价值的下一步是处理它们，而不是马上再扫一遍：
                        // Review 作为唯一实底主按钮，再次扫描降为 ghost。
                        ui.add_space(12.0);
                        let review_label = format!(
                            "Review {} threat{}",
                            state.threats.len(),
                            if state.threats.len() == 1 { "" } else { "s" }
                        );
                        if widgets::primary_button(ui, &review_label, |p, r, s| {
                            icons::warning_triangle(p, r, s, None)
                        }) {
                            state.threats_modal_open = true;
                        }
                        ui.add_space(8.0);
                        if widgets::ghost_button(ui, &format!("Run {title} Again"), false) {
                            if other_running {
                                toasts.push(Toast::new(
                                    "Finish the current scan before starting another",
                                ));
                            } else {
                                state.start(config);
                            }
                        }
                    } else {
                        if has_threats {
                            // 取消失败仍有威胁：标题让给了 "Scan cancelled"，入口按钮
                            // 留在这里。
                            ui.add_space(10.0);
                            if threats_entry_button(ui, state.threats.len()) {
                                state.threats_modal_open = true;
                            }
                            ui.add_space(10.0);
                        } else {
                            ui.add_space(12.0);
                        }
                        if widgets::primary_button(ui, &format!("Run {title} Again"), icon) {
                            if other_running {
                                toasts.push(Toast::new(
                                    "Finish the current scan before starting another",
                                ));
                            } else {
                                state.start(config);
                            }
                        }
                    }
                }
            }

            if let Some(err) = &state.last_error {
                ui.add_space(10.0);
                ui.label(egui::RichText::new(err).color(colors::RED));
            }
            // 净内容高（不含 top_pad / 底部呼吸位），下一帧的居中偏移用它。
            measured = ui.min_rect().height();
        });
        // 底部呼吸位：内容滚到底时不贴边；不计入 content_height。
        ui.add_space(24.0);
    });
    state.content_height = measured;

    // 威胁列表不再内嵌页面：原来只占页面剩余高度的一小条滚动区，看不全也点不准。
    // 页面里只留「数量 + View list」入口按钮（见上方各 phase 分支），点开在
    // 居中模态弹窗里查看完整列表并直接处理隔离/忽略。
    if state.threats_modal_open {
        threats_modal(ui.ctx(), state, config, toasts);
    }
    if state.custom_target_dialog_open {
        custom_target_dialog(ui.ctx(), state, toasts);
    }
}

/// 扫描覆盖清单：三行"图标 + 说明"，回答"这次扫描到底扫什么"。
///
/// 文案必须跟引擎实际做的事一致——闪电扫描枚举的是**运行中进程及其加载的
/// 模块**（见 `scan/quick_scan.rs`），并不扫描启动项、也不做内存扫描，所以
/// 这里不能写"startup items""memory"这类没实现的承诺。
fn coverage_rows(kind: ScanKind) -> Vec<widgets::CoverageRow> {
    match kind {
        ScanKind::Quick => vec![
            ("Every running process on this PC", icons::process_window),
            (
                "The libraries and drivers each one loaded",
                icons::library_chip,
            ),
            (
                "Each executable file, checked against the virus database",
                |p, r, s| icons::shield(p, r, s, None),
            ),
        ],
        ScanKind::Full => vec![
            ("Every risky file on all local fixed disks", icons::computer),
            (
                "Programs, scripts, documents and archives in every folder",
                icons::folder,
            ),
            (
                "Removable drives too, when you enable them in Settings",
                icons::disk,
            ),
        ],
    }
}

/// 还没扫过时显示的一行：给"大概要多久"的预期，而不是"你没扫过"的事实陈述。
fn first_run_hint(kind: ScanKind) -> &'static str {
    match kind {
        ScanKind::Quick => "Your first quick scan usually takes under a minute",
        ScanKind::Full => "Your first full scan takes about 10–30 minutes",
    }
}

/// 主页面上的威胁入口按钮：红色警示「⚠ N threats found · View list」，
/// 点击打开威胁列表弹窗（`threats_modal`）。沿用项目里"量尺寸 + 占位 Shape
/// 回填"的自定义按钮标准实现（同 `widgets::pill_button`、`tab_button`）。
fn threats_entry_button(ui: &mut egui::Ui, count: usize) -> bool {
    const H_PAD: f32 = 16.0;
    const V_PAD: f32 = 9.0;
    const ICON_SIZE: f32 = 17.0;
    const ICON_GAP: f32 = 9.0;
    const HINT_GAP: f32 = 12.0;
    const FONT: f32 = 14.0;

    let label = format!("{count} threat{} found", if count == 1 { "" } else { "s" });
    let hint = "View list";
    // 无障碍名在内容入树前拼好：名称带上可见文字（"N threats found · View list"），
    // 与下面的文本节点不同名，kittest 按 label 查询时不会多匹配。
    let accessible_name = format!("{label} · {hint}");
    // 文字走 galley 直画（不用 `ui.label`）：横向布局会在每个子控件之间自动插入
    // `item_spacing.x`，4 道共 40px 全叠在 desired 之外，内容右溢、按钮在
    // `vertical_centered` 里整体右偏一个间距（坑 18 的横向版）。
    let label_galley = ui.ctx().fonts_mut(|f| {
        f.layout_no_wrap(
            label,
            egui::FontId::proportional(FONT),
            colors::TEXT_PRIMARY,
        )
    });
    let hint_galley = ui.ctx().fonts_mut(|f| {
        f.layout_no_wrap(
            hint.to_owned(),
            egui::FontId::proportional(FONT),
            colors::RED,
        )
    });
    let label_size = label_galley.size();
    let hint_size = hint_galley.size();
    let row_h = label_size.y.max(hint_size.y).max(ICON_SIZE);
    let desired = Vec2::new(
        H_PAD * 2.0 + ICON_SIZE + ICON_GAP + label_size.x + HINT_GAP + hint_size.x,
        V_PAD * 2.0 + row_h,
    );

    let bg_idx = ui.painter().add(egui::Shape::Noop);
    let (bg_rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    let interact = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    // 自绘按钮不会自动进 accesskit 树，补 Button 语义（屏幕阅读器 / kittest）。
    interact.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, accessible_name.clone())
    });

    let fill = if interact.hovered() {
        Color32::from_rgb(56, 27, 30)
    } else {
        colors::RED_BG
    };
    let shape = egui::epaint::RectShape::new(
        bg_rect,
        // 跟其它按钮同一档圆角（MD）：同页上方的 "Cancel Scan"、"Run Quick
        // Scan Again" 都是 4px 圆角矩形，这个入口要是还保持药丸形，一页里
        // 就出现两套按钮形态。
        crate::theme::radius::MD,
        fill,
        Stroke::new(1.0, colors::RED_BORDER),
        egui::epaint::StrokeKind::Inside,
    );
    ui.painter().set(bg_idx, egui::Shape::Rect(shape));

    // 固定矩形里手工定位：图标与两段文字共享同一条中线。用 `ui.painter()`
    // 而不是 `allocate_painter` 的画笔——后者的裁剪框只有那一小块（坑 9）。
    let line_y = |h: f32| bg_rect.center().y - h / 2.0;
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(bg_rect.left() + H_PAD + ICON_SIZE / 2.0, bg_rect.center().y),
        Vec2::splat(ICON_SIZE),
    );
    icons::warning_triangle(ui.painter(), icon_rect, Stroke::new(1.7, colors::RED), None);
    let label_pos = egui::pos2(icon_rect.right() + ICON_GAP, line_y(label_size.y));
    let hint_pos = egui::pos2(label_pos.x + label_size.x + HINT_GAP, line_y(hint_size.y));
    ui.painter().add(egui::epaint::TextShape::new(
        label_pos,
        label_galley,
        colors::TEXT_PRIMARY,
    ));
    ui.painter().add(egui::epaint::TextShape::new(
        hint_pos,
        hint_galley,
        colors::RED,
    ));

    interact.clicked()
}

/// 威胁列表弹窗：把原先内嵌在扫描页底部的威胁卡片挪进居中模态窗，卡片占满
/// 弹窗宽度、列表内部滚动，空间比页面内嵌列表宽裕得多。隔离/忽略操作直接在
/// 弹窗内完成；列表清空（全部处理完）、点关闭或按 Esc 时自动收起。
///
/// 不做"独立原生窗口"（`show_viewport_deferred` 子视口）的原因同 `about_dialog.rs`：
/// eframe 在根视口隐藏等场景下对子视口的支持不可靠；居中模态弹窗同样能给出
/// "单独查看完整列表"的观感，且实现稳定。
fn threats_modal(
    ctx: &egui::Context,
    state: &mut ScanPageState,
    config: &mut AppConfig,
    toasts: &mut Vec<Toast>,
) {
    if state.threats.is_empty() {
        // 威胁已全部处理（隔离/忽略），自动收起。
        state.threats_modal_open = false;
        return;
    }

    let mut close_requested = false;
    let mut ignore_target: Option<usize> = None;
    let mut quarantine_target: Option<usize> = None;
    let mut quarantine_all = false;
    let mut rescan_all = false;
    let mut rescan_target: Option<usize> = None;

    // 弹窗尺寸随屏幕自适应：约占 72%，同时限制上下限——小屏不裁切、大屏不空旷。
    // egui 0.36 里 `Context::screen_rect` 已移到 `InputState::viewport_rect`。
    let screen = ctx.input(|i| i.viewport_rect());
    let size = Vec2::new(
        (screen.width() * 0.72).clamp(420.0, 720.0),
        (screen.height() * 0.72).clamp(320.0, 580.0),
    );

    let count = state.threats.len();
    let heading = format!("{count} threat{} found", if count == 1 { "" } else { "s" });

    egui::Window::new("Threats Found")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .fixed_size(size)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(
            egui::Frame::default()
                .fill(colors::BG_CARD)
                .stroke(Stroke::new(1.0, colors::BORDER))
                .corner_radius(crate::theme::radius::LG),
        )
        .show(ctx, |ui| {
            // ── 头部：中性表面 + 红色警示图标 + 标题/副标题 + 右侧关闭按钮。
            //    整窗红底+红框会让界面像"警报故障"，红色只保留在图标/徽标/
            //    危险按钮上，层级反而更清楚。
            egui::Frame::default()
                .fill(colors::BG_CARD)
                .corner_radius(crate::theme::radius::HEADER)
                .inner_margin(egui::Margin::symmetric(20, 14))
                .show(ui, |ui| {
                    // 显式撑满弹窗内容宽度：红色底纹必须覆盖弹窗完整横向区域，
                    // 不依赖内部行的自然宽度（否则内容窄时红色区域会缩成一条）。
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        const ICON_BG: f32 = 36.0;
                        let (icon_resp, painter) =
                            ui.allocate_painter(Vec2::splat(ICON_BG), egui::Sense::hover());
                        painter.rect_filled(icon_resp.rect, crate::theme::radius::SM, colors::RED);
                        icons::warning_triangle(
                            &painter,
                            icon_resp.rect.shrink(ICON_BG * 0.25),
                            Stroke::new(2.0, Color32::WHITE),
                            None,
                        );
                        ui.add_space(12.0);
                        ui.vertical(|ui| {
                            widgets::bold_label(ui, &heading, 17.0, colors::TEXT_PRIMARY);
                            ui.label(
                                egui::RichText::new(
                                    "Quarantine suspicious files, or ignore false positives.",
                                )
                                .color(colors::TEXT_SECONDARY)
                                .small(),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (resp, painter) =
                                ui.allocate_painter(Vec2::splat(30.0), egui::Sense::click());
                            let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                            // 自绘按钮不会自动进 accesskit 树（egui 只为标准控件调
                            // widget_info）——补上无障碍信息：屏幕阅读器能读出它，
                            // egui_kittest 也能 get_by_label 查到它（见 AGENTS.md
                            // 「UI 代码验证流程」）。取名 "Close window"（与 egui 内置
                            // 窗口关闭按钮同名）以区别于底部 "Close"，避免查询歧义。
                            resp.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::WidgetType::Button,
                                    true,
                                    "Close window",
                                )
                            });
                            if resp.hovered() {
                                painter.rect_filled(
                                    resp.rect,
                                    crate::theme::radius::SM,
                                    colors::BG_APP,
                                );
                            }
                            icons::close(
                                &painter,
                                resp.rect.shrink(9.0),
                                Stroke::new(1.5, colors::TEXT_SECONDARY),
                            );
                            if resp.clicked() {
                                close_requested = true;
                            }
                        });
                    });
                });
            // 头部与列表之间用一条细线分隔，替代原来的整块红底。
            widgets::row_divider(ui);

            // ── 列表 + 底部关闭按钮。ScrollArea 必须预留出底部按钮的高度，
            //    否则会占满剩余空间把按钮顶出弹窗外（按钮实际高度是文字高
            //    + 全局 button_padding，比 32 略高，预留量取 52 留出余量）。
            egui::Frame::default()
                .inner_margin(egui::Margin::symmetric(20, 12))
                .show(ui, |ui| {
                    const FOOTER_RESERVE: f32 = 12.0 + 40.0;
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .max_height((ui.available_height() - FOOTER_RESERVE).max(60.0))
                        .show(ui, |ui| {
                            for (i, threat) in state.threats.iter().enumerate() {
                                ui.vertical(|ui| {
                                    ui.set_width(ui.available_width());
                                    let path_str = threat.path.display().to_string();
                                    let action =
                                        widgets::threat_card(ui, &threat.virus_name, &path_str);
                                    match action {
                                        ThreatAction::Ignore => ignore_target = Some(i),
                                        ThreatAction::Quarantine => quarantine_target = Some(i),
                                        ThreatAction::Rescan => rescan_target = Some(i),
                                        ThreatAction::None => {}
                                    }
                                });
                                ui.add_space(8.0);
                            }
                        });
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if widgets::ghost_button(ui, "Re-scan all", false) {
                            rescan_all = true;
                        }
                        ui.add_space(8.0);
                        if widgets::ghost_button(ui, "Close", false) {
                            close_requested = true;
                        }
                        // 批量处理：主操作钉在右缘，一次处理全部威胁，不必逐条点击。
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let label = format!(
                                "Quarantine all ({count})"
                            );
                            if widgets::pill_button_tone(
                                ui,
                                &label,
                                true,
                                widgets::PillTone::Danger,
                            ) {
                                quarantine_all = true;
                            }
                        });
                    });
                });
        });

    if close_requested || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        state.threats_modal_open = false;
    }

    if let Some(i) = ignore_target {
        let t = state.threats.remove(i);
        config.add_ignored(t.path.display().to_string(), t.virus_name);
    }
    if let Some(i) = quarantine_target {
        let t = &state.threats[i];
        match crate::quarantine::quarantine_file(&t.path, &t.virus_name) {
            Ok(entry) => {
                config.add_quarantined(entry);
                let path = state.threats[i].path.clone();
                state.threats.remove(i);
                // 隔离后自动把原路径排进验证队列：文件被 rename 掉但进程仍可能
                // 映射着旧 inode，必须复扫确认威胁已清除（见威胁处置闭环设计）。
                state.verification_queue.push(path);
                toasts.push(Toast::new("File moved to quarantine — verifying…"));
            }
            Err(e) => {
                toasts.push(Toast::new(e));
            }
        }
    }
    if quarantine_all {
        let pending = std::mem::take(&mut state.threats);
        let mut moved = 0usize;
        let mut failed = Vec::new();
        for t in pending {
            match crate::quarantine::quarantine_file(&t.path, &t.virus_name) {
                Ok(entry) => {
                    config.add_quarantined(entry);
                    state.verification_queue.push(t.path);
                    moved += 1;
                }
                Err(e) => {
                    toasts.push(Toast::new(e));
                    failed.push(t);
                }
            }
        }
        state.threats = failed;
        if moved > 0 {
            toasts.push(Toast::new(format!(
                "{moved} file{} moved to quarantine — verifying…",
                if moved == 1 { "" } else { "s" }
            )));
        }
        if state.threats.is_empty() {
            state.threats_modal_open = false;
        }
    }
    if rescan_all {
        for t in &state.threats {
            state.verification_queue.push(t.path.clone());
        }
        state.threats_modal_open = false;
    }
    if let Some(i) = rescan_target {
        let path = state.threats[i].path.clone();
        state.verification_queue.push(path);
        state.threats_modal_open = false;
    }
}

/// 把拖放到窗口里的文件/文件夹转成一次自定义扫描。
fn handle_dropped_targets(ctx: &egui::Context, state: &mut ScanPageState, toasts: &mut Vec<Toast>) {
    if state.is_running() || state.custom_scan_request.is_some() {
        return;
    }
    let dropped: Vec<std::path::PathBuf> = ctx.input(|i| {
        i.raw
            .dropped_files
            .iter()
            .map(|f| f.path().to_path_buf())
            .collect()
    });
    let Some(first) = dropped.first().cloned() else {
        return;
    };
    if dropped.len() > 1 {
        toasts.push(Toast::new("Scanning the first dropped item"));
    }
    state.custom_scan_request = Some(first);
}

/// 自定义扫描目标弹窗。优先给原生文件/文件夹选择器（zenity/kdialog），
/// 同时保留文本输入作为兜底——没装选择器工具、或用户想直接粘贴路径时仍可用。
fn custom_target_dialog(ctx: &egui::Context, state: &mut ScanPageState, toasts: &mut Vec<Toast>) {
    let mut close = false;
    let mut submit = false;

    // 收上一帧发起的原生选择结果（用户可能在对话框里停留很久）。
    if let Some(rx) = state.target_pick.take() {
        match rx.try_recv() {
            Ok(Ok(Some(path))) => {
                state.custom_target_input = path.display().to_string();
            }
            Ok(Ok(None)) => {}
            Ok(Err(e)) => toasts.push(Toast::new(e)),
            Err(std::sync::mpsc::TryRecvError::Empty) => state.target_pick = Some(rx),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                toasts.push(Toast::new("File picker stopped unexpectedly"));
            }
        }
        ctx.request_repaint_after(Duration::from_millis(120));
    }

    let picker_available = crate::folder_picker::available();
    let mut pick_file = false;
    let mut pick_folder = false;
    egui::Window::new("Scan a file or folder")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(440.0);
            ui.label(
                egui::RichText::new(
                    "Choose a file or folder, or paste an absolute path. This scans all file \
                     types (scripts, documents, archives) with deep detection.",
                )
                .color(colors::TEXT_SECONDARY)
                .small(),
            );
            ui.add_space(10.0);
            if picker_available {
                ui.horizontal(|ui| {
                    if widgets::action_button(ui, "Choose File…", |p, r, s| {
                        icons::folder(p, r, s)
                    }) {
                        pick_file = true;
                    }
                    ui.add_space(8.0);
                    if widgets::action_button(ui, "Choose Folder…", |p, r, s| {
                        icons::folder(p, r, s)
                    }) {
                        pick_folder = true;
                    }
                });
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new("Or enter a path manually")
                        .color(colors::TEXT_MUTED)
                        .small(),
                );
            }
            ui.add_space(6.0);
            let response = ui.text_edit_singleline(&mut state.custom_target_input);
            if response.lost_focus() && ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            ui.add_space(8.0);
            if !state.custom_target_input.trim().is_empty() {
                let path = std::path::Path::new(state.custom_target_input.trim());
                if !path.is_absolute() {
                    ui.label(
                        egui::RichText::new("Please enter an absolute path (starting with /).")
                            .color(colors::AMBER)
                            .small(),
                    );
                } else if !path.exists() {
                    ui.label(
                        egui::RichText::new("Path does not exist.")
                            .color(colors::AMBER)
                            .small(),
                    );
                }
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if widgets::primary_button(ui, "Start Scan", |p, r, s| icons::bolt(p, r, s.color)) {
                    submit = true;
                }
                ui.add_space(8.0);
                if widgets::ghost_button(ui, "Cancel", false) {
                    close = true;
                }
            });
        });

    if pick_file {
        state.target_pick = Some(crate::folder_picker::spawn_kind(
            crate::folder_picker::PickKind::File,
            None,
        ));
        ctx.request_repaint_after(Duration::from_millis(120));
    }
    if pick_folder {
        state.target_pick = Some(crate::folder_picker::spawn_kind(
            crate::folder_picker::PickKind::Folder,
            None,
        ));
        ctx.request_repaint_after(Duration::from_millis(120));
    }
    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        state.custom_target_dialog_open = false;
    }
    if submit {
        let path = std::path::PathBuf::from(state.custom_target_input.trim());
        if !path.is_absolute() || !path.exists() {
            toasts.push(Toast::new("Enter a valid absolute path that exists"));
        } else {
            state.custom_scan_request = Some(path);
            state.custom_target_dialog_open = false;
            state.custom_target_input.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动**真实** `threats_modal` 的 UI 测试（见 AGENTS.md
    //! 「UI 代码验证流程」）。迁移自旧的"复刻 UI 结构"式测试——那种测试在测试里
    //! 手抄一遍弹窗布局，真实弹窗改了它照样绿，没有回归保护。

    use super::threats_modal;
    use crate::app::core::ScanPageState;
    use crate::config::AppConfig;
    use crate::scan::{ScanKind, Threat};
    use crate::widgets::Toast;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::path::PathBuf;

    /// 构造带两条假威胁、弹窗打开的扫描页状态。
    fn threats_state() -> ScanPageState {
        let mut state = ScanPageState::new(ScanKind::Quick);
        state.threats = (0..2)
            .map(|i| Threat {
                path: PathBuf::from(format!("C:\\Users\\x\\Downloads\\EICAR\\E{i}.exe")),
                virus_name: "Eicar-Test-Signature".to_string(),
            })
            .collect();
        state.threats_modal_open = true;
        state
    }

    /// 驱动真实 `threats_modal` 的 harness。状态由 harness 持有（元组），
    /// 测试用 `harness.state()` 断言交互结果。
    ///
    /// 屏幕尺寸沿用旧测试的 1121×747：弹窗尺寸公式据此取到 clamp 上限 720。
    /// `build_ui_state` 会立刻跑一帧（此时还是 egui 默认样式），所以 build 后先
    /// `theme::apply` 再 `run()` 重绘到稳定；max_steps 默认 4 帧对"锚定居中 +
    /// 主题切换"的稳定过程偏紧，放宽到 10。
    fn modal_harness(
        state: ScanPageState,
    ) -> Harness<'static, (ScanPageState, AppConfig, Vec<Toast>)> {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(1121.0, 747.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, (state, config, toasts)| threats_modal(ui.ctx(), state, config, toasts),
                (state, AppConfig::default(), Vec::new()),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();
        harness
    }

    /// 回归测试：威胁弹窗的两个关闭入口（头部 × 图标按钮 + 底部 Close 按钮）
    /// hover 时必须切换为手型光标，与全应用其他按钮（`action_button`、
    /// `pill_button`、标题栏/侧边栏按钮）的交互惯例一致。
    ///
    /// egui 标准 `Button` 默认不改光标，自定义 `allocate_painter` 按钮的
    /// `on_hover_cursor` 依赖 hit-test 注册，两者都可能悄悄失效——这里驱动真实
    /// 弹窗、模拟 hover，直接断言帧输出里的 `cursor_icon`。
    #[test]
    fn threats_modal_close_buttons_show_pointing_hand_cursor() {
        let mut harness = modal_harness(threats_state());

        harness.get_by_label("Close window").hover();
        harness.run();
        assert_eq!(
            harness.output().platform_output.cursor_icon,
            egui::CursorIcon::PointingHand,
            "头部 × 按钮 hover 应显示手型光标"
        );

        harness.get_by_label("Close").hover();
        harness.run();
        assert_eq!(
            harness.output().platform_output.cursor_icon,
            egui::CursorIcon::PointingHand,
            "底部 Close 按钮 hover 应显示手型光标"
        );
    }

    /// 回归测试：威胁卡片必须等宽对齐、弹窗保持 fixed_size 不被内容撑宽。
    ///
    /// 历史缺陷：`pill_button` 用 13px 量宽却按 Body 字号渲染 label，实际内容
    /// 比申请的 `desired` 宽 ~13px 并在 right_to_left 布局里向右溢出，级联后果
    /// 是每张卡比上一张宽（按钮错位）、ScrollArea 内容变宽、窗口从 720 被撑到
    /// 746+。
    #[test]
    fn threats_modal_cards_equal_width_and_window_not_stretched() {
        let harness = modal_harness(threats_state());

        // 弹窗（egui::Window 以标题 "Threats Found" 进 accesskit 树）不被撑宽：
        // 1121×747 屏幕下 fixed_size 公式的 clamp 上限是 720。
        let window = harness.get_by_label("Threats Found");
        assert!(
            window.rect().width() <= 720.5,
            "modal window stretched to {} (fixed_size = 720)",
            window.rect().width()
        );

        // 每张卡里的 "High Risk" 徽标作为卡的定位锚点：左缘对齐 + 等宽。
        // （pill_button 溢出时卡片逐张变宽，锚点的左缘对齐与等宽性被破坏。）
        let badges: Vec<_> = harness.get_all_by_label("High Risk").collect();
        assert_eq!(badges.len(), 2, "两张威胁卡各有且仅有一个 High Risk 徽标");
        let (a, b) = (badges[0].rect(), badges[1].rect());
        assert!(
            (a.min.x - b.min.x).abs() < 0.5,
            "threat cards misaligned: left edges {} vs {}",
            a.min.x,
            b.min.x
        );
        assert!(
            (a.width() - b.width()).abs() < 0.5,
            "threat cards differ in width: {} vs {}",
            a.width(),
            b.width()
        );
    }

    /// 交互测试：两个关闭入口点击后真的关掉弹窗；Escape 同样生效。
    ///
    /// 注意：不要在 harness 里点击 "Quarantine"/"Ignore"——`quarantine_file`
    /// 动文件系统、`config.add_ignored` 会把测试机的真实 config.toml 落盘
    /// （`AppConfig::save` 没有测试隔离）。涉及文件系统/落盘副作用的路径不
    /// 在无头 UI 测试的覆盖范围。
    #[test]
    fn threats_modal_close_interactions() {
        let mut harness = modal_harness(threats_state());
        harness.get_by_label("Close").click();
        harness.run();
        assert!(
            !harness.state().0.threats_modal_open,
            "点击底部 Close 后弹窗应关闭"
        );

        let mut harness = modal_harness(threats_state());
        harness.get_by_label("Close window").click();
        harness.run();
        assert!(
            !harness.state().0.threats_modal_open,
            "点击头部 × 按钮后弹窗应关闭"
        );

        let mut harness = modal_harness(threats_state());
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert!(!harness.state().0.threats_modal_open, "Escape 应关闭弹窗");
    }

    /// 扫描中暂停后：状态行改为 Paused、按钮变为 Resume，且速度/ETA 不再显示。
    /// 只驱动真实渲染函数，不点击 Pause/Resume（会走 IPC 请求代理）。
    #[test]
    fn paused_scan_page_shows_resume_state() {
        let mut state = ScanPageState::new(ScanKind::Quick);
        state.phase = crate::app::core::ScanPhase::Scanning {
            total: Some(100),
            scanned: 40,
            current_path: "/usr/lib/libfoo.so".to_string(),
        };
        state.paused = true;

        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, (state, config, toasts)| {
                    super::scan_page(
                        ui,
                        state,
                        config,
                        toasts,
                        "Quick Scan",
                        "Finds threats hiding in what you are running right now",
                        |p, r, s| crate::icons::bolt(p, r, s.color),
                        false,
                    )
                },
                (state, AppConfig::default(), Vec::new()),
            );
        crate::theme::apply(&harness.ctx);
        // 扫描中每 33ms 主动 request_repaint（进度环），`run()` 会因超步数失败；
        // 这里只推进固定帧数。
        harness.run_steps(4);
        assert!(
            harness.query_by_label("Resume").is_some(),
            "暂停时按钮应为 Resume"
        );
        assert!(
            harness.query_by_label("Pause").is_none(),
            "暂停时不应同时出现 Pause"
        );
        assert!(
            harness
                .query_by_label("Paused — resume to continue")
                .is_some(),
            "暂停时状态行应明确说明已暂停"
        );
    }

    /// 空闲扫描页要提示可以拖放文件/文件夹（不点走原生选择器，避免子进程）。
    #[test]
    fn idle_scan_page_advertises_drag_and_drop() {
        let state = ScanPageState::new(ScanKind::Full);
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, (state, config, toasts)| {
                    super::scan_page(
                        ui,
                        state,
                        config,
                        toasts,
                        "Full Scan",
                        "Finds threats hiding anywhere on your local disks",
                        crate::icons::computer,
                        false,
                    )
                },
                (state, AppConfig::default(), Vec::new()),
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        assert!(
            harness
                .query_by_label("You can also drop a file or folder here")
                .is_some(),
            "空闲页应提示支持拖放扫描"
        );
    }

    /// 全盘扫描空闲页：覆盖清单必须如实描述扩大后的收集范围（脚本/单元/压缩包/
    /// 文档都在内），否则用户会以为还是"只扫 ELF"。不点 Start，不触发真实扫描。
    #[test]
    fn full_scan_idle_describes_expanded_scope() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = crate::app::App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app
                    });
                    super::super::full_scan_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        harness.get_by_label("Every risky file on all local fixed disks");
        harness.get_by_label("Programs, scripts, documents and archives in every folder");
        harness.get_by_label("Removable drives too, when you enable them in Settings");
        harness.get_by_label("Your first full scan takes about 10–30 minutes");
    }

    /// 驱动真实 quick_scan_page（Idle 阶段）的 harness：App 由 harness 持有，
    /// config 覆写成默认值保证确定性（同 dashboard 测试的隔离手法；不点
    /// Start，不触发任何真实扫描/落盘副作用）。
    fn quick_idle_harness() -> Harness<'static, Option<crate::app::App>> {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = crate::app::App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app
                    });
                    super::super::quick_scan_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();
        harness
    }

    /// 空闲页（2026-10 重排后）：覆盖清单卡 + 上次扫描行 + 明确的耗时预期。
    /// 三条覆盖项必须都在 accesskit 树里可查（这是页面信息的主体）。
    #[test]
    fn quick_scan_idle_shows_coverage_list_and_time_expectation() {
        // 无记录：显示"第一次扫大概多久"，不显示"Not run yet"。
        let mut harness = quick_idle_harness();
        harness.get_by_label("Every running process on this PC");
        harness.get_by_label("The libraries and drivers each one loaded");
        harness.get_by_label("Each executable file, checked against the virus database");
        assert!(
            harness.query_by_label("Not run yet").is_none(),
            "空状态不应再显示 \"Not run yet\""
        );
        harness.get_by_label("Your first quick scan usually takes under a minute");

        // 有记录（威胁 0）：摘要行走"无威胁"；覆盖清单仍在且限宽居中。
        {
            let app = harness.state_mut().as_mut().unwrap();
            app.core.config.last_quick_scan = Some(crate::config::ScanRecord {
                time: crate::localtime::Timestamp::now(),
                threats_found: 0,
                scanned_count: 342,
                ..Default::default()
            });
        }
        harness.run();
        assert!(
            harness
                .query_by_label("Your first quick scan usually takes under a minute")
                .is_none(),
            "有扫描记录后不应再显示首次扫描提示"
        );
        let bullet = harness.get_by_label("Every running process on this PC");
        assert!(
            bullet.rect().min.x > 100.0,
            "覆盖清单应限宽居中，实际左缘 {}",
            bullet.rect().min.x
        );
    }

    /// 结果页：威胁被自动处置后列表为空，不能谎报"No threats found"。
    ///
    /// `auto_handled = 2`（隔离成功）+ 空 `threats`，驱动真实
    /// `quick_scan_page`：标题必须是"2 threats quarantined"，且不再出现
    /// "未发现威胁"。只渲染 Done 阶段，不触发任何扫描或隔离副作用。
    #[test]
    fn quick_done_reports_auto_handled_threats() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = crate::app::App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.quick.phase = crate::app::core::ScanPhase::Done {
                            scanned: 42,
                            elapsed: std::time::Duration::from_secs(3),
                            cancelled: false,
                        };
                        app.core.quick.auto_handled = 2;
                        app.core.quick.auto_action = Some(crate::config::ScanAction::Quarantine);
                        app
                    });
                    super::super::quick_scan_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        harness.get_by_label("2 threats quarantined");
        assert!(
            harness.query_by_label("No threats found").is_none(),
            "自动隔离成功后不能显示\"未发现威胁\""
        );
    }

    /// 回归测试：结果页有威胁时，标题只陈述结果，主 CTA 是 Review threats。
    ///
    /// 旧版把入口按钮塞在标题位、主按钮却是 "Run ... Again"——用户看到威胁后
    /// 最自然的下一步被降成了次操作。现在：
    /// - 标题明确写 "2 threats found"，且不再重复 "N threats" 胶囊；
    /// - 实底主按钮是 "Review 2 threats"（打开弹窗处理）；
    /// - 再次扫描降为 ghost 次按钮。
    #[test]
    fn quick_done_offers_review_as_primary_action() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = crate::app::App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.quick.phase = crate::app::core::ScanPhase::Done {
                            scanned: 342,
                            elapsed: std::time::Duration::from_secs(63),
                            cancelled: false,
                        };
                        app.core.quick.threats = (0..2)
                            .map(|i| Threat {
                                path: PathBuf::from(format!("C:\\Users\\x\\E{i}.exe")),
                                virus_name: "Eicar-Test-Signature".to_string(),
                            })
                            .collect();
                        app
                    });
                    super::super::quick_scan_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        // 标题明确给出结论；"N threats" 胶囊不再重复。
        let heading = harness.get_by_label("2 threats found");
        assert!(
            harness.query_by_label("threats").is_none(),
            "标题已写威胁数，不应再有 \"N threats\" 胶囊"
        );

        // 主 CTA 是 Review，再次扫描是次按钮并排在它下面。
        let review = harness.get_by_label("Review 2 threats");
        let rerun = harness.get_by_label("Run Quick Scan Again");
        let pills = harness.get_by_label("files scanned");
        assert!(
            heading.rect().center().y < pills.rect().min.y,
            "结论标题应在摘要胶囊上方"
        );
        assert!(
            review.rect().min.y > pills.rect().max.y,
            "Review 按钮应在摘要胶囊下方"
        );
        assert!(
            review.rect().bottom() <= rerun.rect().top() + 0.5,
            "Review 主按钮应排在再次扫描之上，不重叠"
        );

        review.click();
        harness.run();
        assert!(
            harness
                .state()
                .as_ref()
                .unwrap()
                .core
                .quick
                .threats_modal_open,
            "点击 Review 应打开威胁列表弹窗"
        );
    }

    /// 威胁弹窗必须提供批量隔离入口（处理多条威胁不必逐条点击），且按钮
    /// 不超出弹窗右边界。这里只断言存在与几何，不点击（会动文件系统）。
    #[test]
    fn threats_modal_offers_batch_quarantine() {
        let harness = modal_harness(threats_state());
        let batch = harness.get_by_label("Quarantine all (2)").rect();
        let window = harness.get_by_label("Threats Found").rect();
        assert!(
            batch.right() <= window.right() + 0.5,
            "批量隔离按钮超出弹窗右边界：button.right={:.1} window.right={:.1}",
            batch.right(),
            window.right()
        );
        assert!(
            batch.bottom() <= window.bottom() + 0.5,
            "批量隔离按钮超出弹窗底边界"
        );
    }

    /// 扫描进行中也一样：有威胁时胶囊行不再重复 "N threats"——数量已经在
    /// 下方的入口按钮上（两者只隔一个 Pause）。
    #[test]
    fn quick_scanning_does_not_repeat_threat_count_in_pills() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = crate::app::App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        app.core.quick.phase = crate::app::core::ScanPhase::Scanning {
                            total: Some(342),
                            scanned: 128,
                            current_path: "/tmp/setup_helper.so".to_string(),
                        };
                        app.core.quick.started_at =
                            Some(std::time::Instant::now() - std::time::Duration::from_secs(47));
                        app.core.quick.threats = vec![Threat {
                            path: PathBuf::from("C:\\Users\\x\\E0.exe"),
                            virus_name: "Eicar-Test-Signature".to_string(),
                        }];
                        app
                    });
                    super::super::quick_scan_page(ui, app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        // 扫描中每帧请求重绘（进度环动画），不能用 `run()`（会判定超步）。
        harness.run_steps(4);

        harness.get_by_label("1 threat found · View list");
        harness.get_by_label("elapsed");
        assert!(
            harness.query_by_label("threats").is_none(),
            "入口按钮已显示威胁数，胶囊行不应再来一颗 \"N threats\""
        );
    }
}
