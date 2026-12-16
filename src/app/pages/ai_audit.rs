//! AI 安全审计页面：手动触发、进度、风险卡片与处置确认。
//!
//! 交互刻意不做成聊天：页面是"运行一次分析 → 看结构化结论 → 对具体风险做
//! 决策"。模型本身没有执行权，所有动作都要在这里经过用户确认。

use super::super::App;
use super::super::core::{AiAuditState, AiStep, FindingAction};
use super::super::{Page, core::SettingsTab};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets;
use clv3000_security_use::{AuditStatus, Finding, Severity};
use eframe::egui;
use egui::{Color32, Stroke, Vec2};

/// 页面动作：由页面返回，外层 `ai_audit_page` 负责真正调后台线程/落盘。
/// 这样 UI 渲染函数可以脱离 `App` 做无头测试。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AiPageAction {
    Run,
    Cancel,
    Configure,
    /// 用户在确认弹窗里确认了某条 finding 的处置。
    Confirm(usize, FindingAction),
}

pub(in crate::app) fn ai_audit_page(ui: &mut egui::Ui, app: &mut App) {
    let configured = app.core.config.ai.resolved().is_some();
    let actions = ai_audit_ui(ui, configured, &mut app.core.ai);
    for action in actions {
        match action {
            AiPageAction::Run => {
                if app.core.config.ai.resolved().is_none() {
                    app.core.ai.guide_open = true;
                } else if let Err(error) = app.core.start_ai_audit() {
                    app.toast(error);
                }
            }
            AiPageAction::Cancel => app.core.cancel_ai_audit(),
            AiPageAction::Configure => {
                app.navigate(Page::Settings);
                app.core.settings.tab = SettingsTab::Ai;
            }
            AiPageAction::Confirm(index, action) => {
                match app.core.run_ai_action(index, action) {
                    Ok(message) => app.toast(message),
                    Err(error) => app.toast(error),
                }
                app.core.ai.confirm = None;
            }
        }
    }
    // 审计进行中：进度里的已运行时长每秒都在变，由页面自己维持重绘。
    if app.core.ai.running {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(500));
    }
}

/// 纯渲染 + 动作收集。`configured` 由调用方从配置/环境变量解析后传入。
pub(crate) fn ai_audit_ui(
    ui: &mut egui::Ui,
    configured: bool,
    state: &mut AiAuditState,
) -> Vec<AiPageAction> {
    let mut actions = Vec::new();

    // 页头固定在顶部，不进滚动区：时间线/报告再长，"AI Audit" 与
    // Run/Cancel 也始终可见。
    ui.add_space(10.0);
    widgets::page_header(
        ui,
        icons::spark,
        "AI Audit",
        "Reasoning-based intrusion analysis",
        |ui| {
            if state.running {
                if widgets::ghost_button(ui, "Cancel", true) {
                    actions.push(AiPageAction::Cancel);
                }
            } else if widgets::primary_button(ui, "Run audit", icons::spark) {
                // 即使本进程看不到配置也照常发起：后台解析配置时会回退
                // 环境变量端点；确实未配置时返回可读错误，外层再弹引导。
                actions.push(AiPageAction::Run);
            }
        },
    );
    section_gap(ui);

    if configured && state.running {
        // 运行态：进度卡的头部（转圈 + "Analyzing the system…" + 阶段摘要）
        // 固定不动，只有下面的步骤时间线滚动——页头 + 进度头部始终置顶。
        // 直接用一块固定高度的矩形承载进度面板：嵌套在 horizontal 里的
        // vertical 的 available_height 是 0（卡片会被压成只看得见一行），
        // 所以先把剩余高度量出来传给面板。左右留白与 inset_row 对齐。
        let full = ui.available_rect_before_wrap();
        let content = egui::Rect::from_min_max(
            egui::pos2(full.left() + widgets::PAGE_INSET, full.top()),
            egui::pos2(full.right() - widgets::PAGE_INSET, full.bottom()),
        );
        ui.scope_builder(egui::UiBuilder::new().max_rect(content), |ui| {
            progress_panel(ui, state, content.height());
        });
    } else {
        egui::ScrollArea::vertical().show(ui, |ui| {
            if !configured {
                inset_row(ui, |ui| not_configured_card(ui, &mut actions));
                section_gap(ui);
            }
            if let Some(notice) = state.last_attempt_notice.clone() {
                inset_row(ui, |ui| attempt_notice_card(ui, &notice));
                section_gap(ui);
            }

            match &state.report.clone() {
                Some(report) => {
                    inset_row(ui, |ui| report_card(ui, report));
                    section_gap(ui);
                    if !state.steps.is_empty() {
                        inset_row(ui, |ui| {
                            if timeline_button(ui, state.steps.len()) {
                                state.timeline_open = true;
                            }
                        });
                        section_gap(ui);
                    }
                    if !report.findings.is_empty() {
                        inset_row(ui, |ui| findings_header(ui, report));
                        section_gap(ui);
                        let findings = report.findings.clone();
                        for (index, finding) in findings.iter().enumerate() {
                            inset_row(ui, |ui| {
                                finding_card(
                                    ui,
                                    index,
                                    finding,
                                    &mut state.selected,
                                    &mut state.confirm,
                                )
                            });
                            section_gap(ui);
                        }
                    }
                }
                None if configured => {
                    inset_row(ui, first_run_card);
                    section_gap(ui);
                }
                _ => {}
            }
            // 上一次尝试失败/取消但还没有完成报告时，仍保留它的时间线入口。
            if state.report.is_none() && !state.steps.is_empty() {
                inset_row(ui, |ui| {
                    if timeline_button(ui, state.steps.len()) {
                        state.timeline_open = true;
                    }
                });
                section_gap(ui);
            }
        });
    }

    detail_modal(ui.ctx(), state);
    confirm_modal(ui.ctx(), state, &mut actions);
    guide_modal(ui.ctx(), state, &mut actions);
    timeline_modal(ui.ctx(), state);
    actions
}

fn section_gap(ui: &mut egui::Ui) {
    let extra = (12.0 - ui.spacing().item_spacing.y).max(0.0);
    ui.add_space(extra);
}

fn inset_row(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.add_space(widgets::PAGE_INSET);
        ui.vertical(|ui| {
            ui.set_width((ui.available_width() - widgets::PAGE_INSET).max(220.0));
            add(ui);
        });
    });
}

fn card_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::LG)
        .inner_margin(egui::Margin::symmetric(18, 16))
}

/// 内容区标题：用标准 `ui.label`（而不是 `bold_label` 的手绘文字），这样它
/// 会进 accesskit 树——屏幕阅读器能读到，egui_kittest 也能按 label 查询。
fn title(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(15.0)
            .strong()
            .color(colors::TEXT_PRIMARY),
    );
}

fn muted(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .color(colors::TEXT_SECONDARY)
            .small(),
    );
}

fn not_configured_card(ui: &mut egui::Ui, actions: &mut Vec<AiPageAction>) {
    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            let (resp, painter) = ui.allocate_painter(Vec2::splat(34.0), egui::Sense::hover());
            painter.rect_filled(resp.rect, crate::theme::radius::SM, colors::AMBER);
            icons::spark(
                &painter,
                resp.rect.shrink(8.0),
                Stroke::new(1.8, colors::BG_APP),
            );
            ui.add_space(12.0);
            ui.vertical(|ui| {
                title(ui, "AI analysis is not configured");
                muted(
                    ui,
                    "Add an OpenAI-compatible endpoint, API key and model in Settings → AI.",
                );
            });
        });
        ui.add_space(10.0);
        muted(
            ui,
            "The audit reads processes, network connections, persistence entries and file \
             metadata through read-only tools. Nothing is changed without your confirmation.",
        );
        ui.add_space(12.0);
        if widgets::primary_button(ui, "Configure AI", icons::gear) {
            actions.push(AiPageAction::Configure);
        }
    });
}

fn first_run_card(ui: &mut egui::Ui) {
    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        title(ui, "Run a reasoning-based security audit");
        ui.add_space(4.0);
        muted(
            ui,
            "The AI engine inspects processes, network connections, autostart entries and \
             system configuration for signs a signature scanner can miss. It runs only when \
             you ask, and complements — not replaces — ClamAV.",
        );
    });
}

fn attempt_notice_card(ui: &mut egui::Ui, notice: &str) {
    card_frame()
        .stroke(Stroke::new(1.0, colors::AMBER))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new(notice).color(colors::TEXT_PRIMARY).small());
        });
}

/// 结果态的时间线入口：一整行可点的次级按钮。点开后在独立弹窗里看完整
/// 时间线——不再把嵌套列表压进页面卡片里的小滚动区（高度小、体验差）。
fn timeline_button(ui: &mut egui::Ui, step_count: usize) -> bool {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 40.0), egui::Sense::click());
    let interact = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    interact.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Audit timeline")
    });

    let hovered = interact.hovered();
    let painter = ui.painter();
    painter.rect(
        rect,
        crate::theme::radius::LG,
        colors::BG_CARD,
        Stroke::new(
            1.0,
            if hovered {
                colors::BORDER_STRONG
            } else {
                colors::BORDER
            },
        ),
        egui::StrokeKind::Inside,
    );

    // 左侧时钟图标，与时间线的"过往步骤"语义对应。
    icons::clock(
        painter,
        egui::Rect::from_center_size(
            egui::pos2(rect.left() + 22.0, rect.center().y),
            Vec2::splat(16.0),
        ),
        Stroke::new(1.4, colors::TEXT_SECONDARY),
    );
    painter.text(
        egui::pos2(rect.left() + 40.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        "Audit timeline",
        egui::FontId::proportional(13.5),
        colors::TEXT_PRIMARY,
    );

    // 右侧从外到内：进入箭头 → 步骤数。
    let mut right = rect.right() - 18.0;
    paint_chevron_right(painter, egui::pos2(right, rect.center().y));
    right -= 14.0;
    let count = format!(
        "{step_count} step{}",
        if step_count == 1 { "" } else { "s" }
    );
    painter.text(
        egui::pos2(right, rect.center().y),
        egui::Align2::RIGHT_CENTER,
        &count,
        egui::FontId::proportional(11.5),
        colors::TEXT_MUTED,
    );

    interact.clicked()
}

/// 结果态的时间线弹窗：完整列出本次审计的每一步（由近到远），单行可展开
/// 看输入参数与输出结果。尺寸随窗口自适应，列表独立滚动。
fn timeline_modal(ctx: &egui::Context, state: &mut AiAuditState) {
    if !state.timeline_open {
        return;
    }
    if state.steps.is_empty() {
        state.timeline_open = false;
        return;
    }

    // 与威胁弹窗同一尺寸语言：宽约 60%（上限 620），列表区高度约 62%
    // （下限 200 / 上限 500）——小屏不溢出、大屏能把时间线摊开看。
    let screen = ctx.input(|i| i.viewport_rect());
    let width = (screen.width() * 0.60).clamp(320.0, 620.0);
    let list_height = (screen.height() * 0.62).clamp(200.0, 500.0);

    let mut close = false;
    let mut toggled = None;
    let modal = egui::Modal::new(egui::Id::new("ai_audit_timeline"))
        .backdrop_color(egui::Color32::from_black_alpha(120))
        .frame(
            egui::Frame::default()
                .fill(colors::BG_CARD)
                .stroke(Stroke::new(1.0, colors::BORDER))
                .corner_radius(crate::theme::radius::LG)
                .inner_margin(egui::Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.horizontal(|ui| {
                title(ui, "Audit timeline");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    muted(
                        ui,
                        &format!(
                            "{} step{}",
                            state.steps.len(),
                            if state.steps.len() == 1 { "" } else { "s" }
                        ),
                    );
                });
            });
            ui.add_space(4.0);
            muted(
                ui,
                "Tool calls and parameters from this audit (secrets are redacted before display).",
            );
            ui.add_space(8.0);
            egui::ScrollArea::vertical()
                .id_salt("ai_audit_timeline_modal")
                .max_height(list_height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    for (position, step) in state.steps.iter().rev().enumerate() {
                        if position > 0 {
                            ui.add_space(6.0);
                        }
                        if step_row(ui, step) {
                            toggled = Some(step.id);
                        }
                    }
                    ui.add_space(2.0);
                });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if widgets::ghost_button(ui, "Close", true) {
                    close = true;
                }
            });
        });
    if let Some(id) = toggled {
        state.toggle_step(id);
    }
    if close || modal.should_close() {
        state.timeline_open = false;
    }
}

/// 运行中的进度面板：头部固定（转圈 + "Analyzing the system…" + 阶段摘要），
/// 下面的步骤时间线单独滚动，卡片撑满页面剩余高度。
fn progress_panel(ui: &mut egui::Ui, state: &mut AiAuditState, max_height: f32) {
    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            // 转圈 spinner 取代静态 AI 图标 + 横向进度条：egui::Spinner 自己每帧
            // request_repaint，动画是连续的；也不再拿一条来回扫动的进度条假装
            // 知道总进度。
            ui.add_sized(
                Vec2::splat(34.0),
                egui::Spinner::new().size(28.0).color(colors::ACCENT_BLUE),
            );
            ui.add_space(12.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                title(ui, "Analyzing the system…");
                muted(
                    ui,
                    &format!(
                        "{} · {} tool call(s) · {}",
                        phase_label(&state.progress.phase),
                        state.progress.tool_calls,
                        elapsed_label(state.elapsed_secs())
                    ),
                );
            });
        });

        if state.steps.is_empty() {
            ui.add_space(10.0);
            muted(ui, "Waiting for the first model response…");
            return;
        }

        ui.add_space(12.0);
        let width = ui.available_width();
        let (line, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), egui::Sense::hover());
        ui.painter().rect_filled(line, 0.0, colors::BORDER);
        ui.add_space(10.0);

        // 时间线独立滚动：占满卡片剩余高度。`auto_shrink(false)` 让它稳定吃满
        // 可用空间，而不是内容短时缩成一条、内容长时把页头挤出去。
        // 卡片已消耗的固定高度：上下内边距 32 + 头部 ~40 + 间距/分割线 23 + 尾部 2。
        const CARD_CHROME_HEIGHT: f32 = 100.0;
        let desired = (max_height - CARD_CHROME_HEIGHT).max(140.0);
        // 卡片内部实际剩余高度（scope_builder 布局下是准的）；取两者较小值，
        // 保证不越过卡片下缘。量不到（<=0）时退回按外部高度估算的值。
        let inside = ui.available_height();
        let scroll_height = if inside > 0.0 {
            desired.min(inside - 2.0).max(140.0)
        } else {
            desired
        };
        let mut toggled = None;
        let steps = &state.steps;
        egui::ScrollArea::vertical()
            .id_salt("ai_audit_steps")
            .max_height(scroll_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                // 由近到远：最新发生的步骤排在最上面，用户不用滚到底追进度。
                for (position, step) in steps.iter().rev().enumerate() {
                    if position > 0 {
                        ui.add_space(6.0);
                    }
                    if step_row(ui, step) {
                        toggled = Some(step.id);
                    }
                }
                ui.add_space(2.0);
            });
        if let Some(id) = toggled {
            state.toggle_step(id);
        }
    });
}

/// 一条活动步骤：整行可点（展开/收起）。左侧状态图标 + 语义标签，右侧耗时与
/// 折叠箭头。整行合并成一个 Button 语义节点（标签由 painter 绘制，不再生成
/// 同名文本节点），屏幕阅读器与 kittest 都能按语义标签定位这一行。
fn step_row(ui: &mut egui::Ui, step: &AiStep) -> bool {
    let mut clicked = false;
    let frame = egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(
            1.0,
            if step.expanded {
                colors::BORDER_STRONG
            } else {
                colors::BORDER
            },
        ))
        .corner_radius(crate::theme::radius::SM_PX)
        .inner_margin(egui::Margin::symmetric(12, 9));
    frame.show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let width = ui.available_width();
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, 22.0), egui::Sense::click());
        let interact = response.on_hover_cursor(egui::CursorIcon::PointingHand);
        interact.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, true, step.label.clone())
        });

        paint_step_glyph(ui, egui::pos2(rect.left() + 9.0, rect.center().y), step);

        let painter = ui.painter();
        // 右侧从外到内：折叠箭头 → 耗时。
        let mut right = rect.right() - 4.0;
        paint_chevron(
            painter,
            egui::pos2(right - 4.0, rect.center().y),
            step.expanded,
        );
        right -= 18.0;
        if step.duration_ms > 0 && !step.is_running() {
            let text = format_duration(step.duration_ms);
            painter.text(
                egui::pos2(right, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                &text,
                egui::FontId::proportional(11.5),
                colors::TEXT_MUTED,
            );
            right -= widgets::measure_text_width(ui, &text, 11.5) + 10.0;
        }

        let label_left = rect.left() + 26.0;
        let label_width = (right - label_left).max(40.0);
        let label = widgets::truncate_middle_to_px(ui, &step.label, 13.0, label_width);
        painter.text(
            egui::pos2(label_left, rect.center().y),
            egui::Align2::LEFT_CENTER,
            &label,
            egui::FontId::proportional(13.0),
            if step.is_error() {
                colors::RED
            } else {
                colors::TEXT_PRIMARY
            },
        );

        if interact.clicked() {
            clicked = true;
        }

        if step.expanded {
            ui.add_space(8.0);
            let width = ui.available_width();
            let (line, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), egui::Sense::hover());
            ui.painter().rect_filled(line, 0.0, colors::BORDER);
            ui.add_space(10.0);
            let reasoning = step.kind == "reasoning";
            // 推理步骤没有工具参数，不展示空的 Input 区块。
            if !reasoning {
                step_detail_block(ui, "Input", &step.input, "No input parameters.", false);
                ui.add_space(8.0);
            }
            let empty_text = if reasoning {
                "No text was returned for this turn."
            } else if step.is_error() {
                "No error detail was recorded."
            } else {
                "No output was recorded."
            };
            step_detail_block(
                ui,
                if reasoning { "Model output" } else { "Result" },
                &step.output,
                empty_text,
                step.is_error(),
            );
        }
    });
    clicked
}

/// 步骤左侧的状态图标：进行中是转圈动画，完成是绿圈对勾，失败是红圈叉。
fn paint_step_glyph(ui: &egui::Ui, center: egui::Pos2, step: &AiStep) {
    if step.is_running() {
        egui::Spinner::new().size(16.0).color(colors::ACCENT_BLUE).paint_at(
            ui,
            egui::Rect::from_center_size(center, Vec2::splat(16.0)),
        );
        return;
    }
    let color = if step.is_error() {
        colors::RED
    } else {
        colors::GREEN
    };
    let painter = ui.painter();
    painter.circle_stroke(center, 6.5, Stroke::new(1.5, color));
    if step.is_error() {
        painter.line_segment(
            [
                center + Vec2::new(-2.6, -2.6),
                center + Vec2::new(2.6, 2.6),
            ],
            Stroke::new(1.5, color),
        );
        painter.line_segment(
            [
                center + Vec2::new(2.6, -2.6),
                center + Vec2::new(-2.6, 2.6),
            ],
            Stroke::new(1.5, color),
        );
    } else {
        painter.add(egui::Shape::line(
            vec![
                center + Vec2::new(-3.0, 0.2),
                center + Vec2::new(-0.8, 2.4),
                center + Vec2::new(3.2, -2.2),
            ],
            egui::epaint::PathStroke::from(Stroke::new(1.6, color)),
        ));
    }
}

/// 折叠箭头：收起朝下，展开朝上。自绘两条线，不依赖字体里的符号字形。
fn paint_chevron(painter: &egui::Painter, center: egui::Pos2, expanded: bool) {
    let dir = if expanded { -1.0 } else { 1.0 };
    let points = vec![
        center + Vec2::new(-4.0, -2.0 * dir),
        center + Vec2::new(0.0, 2.0 * dir),
        center + Vec2::new(4.0, -2.0 * dir),
    ];
    painter.add(egui::Shape::line(
        points,
        egui::epaint::PathStroke::from(Stroke::new(1.5, colors::TEXT_MUTED)),
    ));
}

/// 指向右侧的箭头：表示"点开后还有内容"，用于打开弹窗的入口按钮。
fn paint_chevron_right(painter: &egui::Painter, center: egui::Pos2) {
    let points = vec![
        center + Vec2::new(-2.0, -4.0),
        center + Vec2::new(2.0, 0.0),
        center + Vec2::new(-2.0, 4.0),
    ];
    painter.add(egui::Shape::line(
        points,
        egui::epaint::PathStroke::from(Stroke::new(1.5, colors::TEXT_MUTED)),
    ));
}

fn format_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

/// 展开区里的一个文本块（Input / Result）：小标题 + 深色代码块（等宽、自动换行）。
fn step_detail_block(ui: &mut egui::Ui, heading: &str, body: &str, empty: &str, error: bool) {
    ui.label(
        egui::RichText::new(heading)
            .color(colors::TEXT_MUTED)
            .size(11.5),
    );
    ui.add_space(4.0);
    egui::Frame::default()
        .fill(colors::BG_SIDEBAR)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::SM_PX)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if body.trim().is_empty() {
                ui.label(
                    egui::RichText::new(empty)
                        .color(colors::TEXT_MUTED)
                        .size(11.5)
                        .italics(),
                );
            } else {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(body.trim())
                            .monospace()
                            .size(11.5)
                            .color(if error {
                                colors::RED
                            } else {
                                colors::TEXT_SECONDARY
                            }),
                    )
                    .wrap(),
                );
            }
        });
}

fn phase_label(phase: &str) -> &'static str {
    match phase {
        "preparing" => "Preparing",
        "thinking" => "Reasoning",
        "tool" => "Collecting evidence",
        "reporting" => "Writing the report",
        "done" => "Finished",
        _ => "Working",
    }
}

fn elapsed_label(elapsed: Option<u64>) -> String {
    match elapsed {
        Some(secs) if secs >= 60 => format!("{}m {:02}s", secs / 60, secs % 60),
        Some(secs) => format!("{secs}s"),
        None => "running".to_string(),
    }
}

fn report_card(ui: &mut egui::Ui, report: &clv3000_security_use::AuditReport) {
    let (accent, label) = match report.status {
        AuditStatus::Completed => (colors::GREEN, "Completed"),
        AuditStatus::Failed => (colors::RED, "Failed"),
        AuditStatus::Cancelled => (colors::AMBER, "Cancelled"),
    };
    card_frame()
        .stroke(Stroke::new(1.0, accent))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // 头部只放标题与状态徽标；时间/工具次数单独一行并允许换行，
            // 避免窄窗口下右侧元信息在横向布局里被裁掉。
            ui.horizontal_wrapped(|ui| {
                title(ui, "Last audit");
                ui.add_space(8.0);
                status_badge(ui, accent, label);
                if report.partial {
                    ui.add_space(6.0);
                    status_badge(ui, colors::AMBER, "Partial coverage");
                }
            });
            ui.add_space(4.0);
            muted(
                ui,
                &format!(
                    "{} · {} tool calls · {:.0}s",
                    finish_time(report),
                    report.tool_calls,
                    report.elapsed_secs
                ),
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(if report.summary.trim().is_empty() {
                    "No summary was returned."
                } else {
                    report.summary.trim()
                })
                .color(colors::TEXT_PRIMARY),
            );
            if let Some(error) = &report.error {
                ui.add_space(8.0);
                ui.label(egui::RichText::new(error).color(colors::RED).small());
            }
            if let Some(reason) = &report.partial_reason {
                ui.add_space(8.0);
                ui.label(egui::RichText::new(reason).color(colors::AMBER).small());
            }
            if !report.coverage_gaps.is_empty() {
                ui.add_space(6.0);
                for gap in &report.coverage_gaps {
                    muted(ui, &format!("Coverage gap: {gap}"));
                }
            }
            ui.add_space(6.0);
            muted(ui, &format!("Model: {}", report.model));
            if !report.tools_used.is_empty() {
                muted(
                    ui,
                    &format!(
                        "Surfaces probed: {}{}",
                        report.tools_used.join(", "),
                        if report.truncated_results {
                            " · some results were truncated"
                        } else {
                            ""
                        }
                    ),
                );
            }
            muted(
                ui,
                &format!(
                    "Audited {}. Evidence may be stale if files changed afterwards.",
                    finish_time(report)
                ),
            );
            if report.findings.is_empty() {
                ui.add_space(4.0);
                muted(
                    ui,
                    if report.partial {
                        "No findings were returned, but coverage was incomplete — do not \
                         treat this as a clean result."
                    } else {
                        "No findings were reported for the surfaces probed above; unprobed \
                         surfaces were not assessed."
                    },
                );
            }
        });
}

fn finish_time(report: &clv3000_security_use::AuditReport) -> String {
    Timestamp::from_unix(report.finished_unix)
        .map(|time| time.display_relative_to(&Timestamp::now()))
        .unwrap_or_else(|| "just now".to_string())
}

fn status_badge(ui: &mut egui::Ui, color: Color32, text: &str) {
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, color))
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).small().strong());
        });
}

fn findings_header(ui: &mut egui::Ui, report: &clv3000_security_use::AuditReport) {
    // 说明文字较长：用可换行的横向布局，窄窗口下不会把内容顶出页面。
    ui.horizontal_wrapped(|ui| {
        title(
            ui,
            &format!(
                "{} risk{}",
                report.findings.len(),
                if report.findings.len() == 1 { "" } else { "s" }
            ),
        );
        ui.add_space(8.0);
        muted(ui, "Only file findings offer quarantine/delete actions.");
    });
}

fn finding_card(
    ui: &mut egui::Ui,
    index: usize,
    finding: &Finding,
    selected: &mut Option<usize>,
    confirm: &mut Option<(usize, FindingAction)>,
) {
    let accent = severity_color(finding.severity);
    card_frame()
        .stroke(Stroke::new(1.0, accent))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // 标题不能放在 `ui.horizontal` 里直接 `ui.label`：横向布局的默认
            // wrap_mode 是 Extend，长标题会被当成单行无限展宽，把整张卡片撑出
            // 窗口（正文随后按被撑宽的宽度排版，也被裁掉）。这里把徽标/分类
            // 放一行，标题独占一行并显式换行。
            ui.horizontal(|ui| {
                status_badge(ui, accent, finding.severity.label());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    muted(ui, finding.category.label());
                });
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(&finding.title)
                        .color(colors::TEXT_PRIMARY)
                        .strong(),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            if !finding.detail.trim().is_empty() {
                ui.label(egui::RichText::new(finding.detail.trim()).color(colors::TEXT_SECONDARY));
            }
            if let Some(path) = finding.primary_path() {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(path)
                        .monospace()
                        .color(colors::TEXT_MUTED)
                        .small(),
                );
            }
            if !finding.pids.is_empty() {
                let pids: Vec<String> = finding.pids.iter().map(u32::to_string).collect();
                muted(ui, &format!("PID {}", pids.join(", ")));
            }
            if !finding.grounded {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("Unverified · actions disabled")
                        .color(colors::AMBER)
                        .small(),
                );
            }
            ui.add_space(8.0);
            // 最小窗口 440px（内容区 ~256px）下四个按钮放不下一行：wrapped 让
            // Delete/Ignore 换行，而不是被裁到卡片外点不到。
            ui.horizontal_wrapped(|ui| {
                if widgets::ghost_button(ui, "Details", false) {
                    *selected = Some(index);
                }
                if finding.supports_file_action() {
                    ui.add_space(8.0);
                    if widgets::ghost_button(ui, "Quarantine", false) {
                        *confirm = Some((index, FindingAction::Quarantine));
                    }
                    ui.add_space(6.0);
                    if widgets::ghost_button(ui, "Delete", true) {
                        *confirm = Some((index, FindingAction::Delete));
                    }
                    ui.add_space(6.0);
                    if widgets::ghost_button(ui, "Ignore", false) {
                        *confirm = Some((index, FindingAction::Ignore));
                    }
                }
            });
        });
}

fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Critical | Severity::High => colors::RED,
        Severity::Medium => colors::AMBER,
        Severity::Low => colors::ACCENT_BLUE,
        Severity::Info => colors::TEXT_MUTED,
    }
}

fn detail_modal(ctx: &egui::Context, state: &mut AiAuditState) {
    let Some(index) = state.selected else {
        return;
    };
    let Some(finding) = state
        .report
        .as_ref()
        .and_then(|r| r.findings.get(index))
        .cloned()
    else {
        state.selected = None;
        return;
    };
    let mut close = false;
    let modal = egui::Modal::new(egui::Id::new("ai_finding_detail"))
        .backdrop_color(egui::Color32::from_black_alpha(120))
        .frame(
            egui::Frame::default()
                .fill(colors::BG_CARD)
                .stroke(Stroke::new(1.0, severity_color(finding.severity)))
                .corner_radius(crate::theme::radius::LG)
                .inner_margin(egui::Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(380.0);
            // 证据可能有多条长文本：限制高度并滚动，避免在 512px 高的最小窗口
            // 下把关闭按钮顶出窗框。
            egui::ScrollArea::vertical()
                .max_height(340.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        status_badge(
                            ui,
                            severity_color(finding.severity),
                            finding.severity.label(),
                        );
                    });
                    ui.add_space(6.0);
                    // 标题可能很长：独占一行按弹窗宽度换行（bold_label 是
                    // layout_no_wrap，横向并排会溢出 380px 的弹窗）。
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&finding.title)
                                .size(16.0)
                                .strong()
                                .color(colors::TEXT_PRIMARY),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    muted(
                        ui,
                        &format!(
                            "{} · review the evidence below before acting",
                            finding.category.label()
                        ),
                    );
                    if finding.observed_unix > 0 {
                        let when = Timestamp::from_unix(finding.observed_unix)
                            .map(|time| time.display_relative_to(&Timestamp::now()))
                            .unwrap_or_else(|| "at audit time".to_string());
                        muted(
                            ui,
                            &format!(
                                "Evidence observed {when} · may be stale if the file changed"
                            ),
                        );
                    }
                    if !finding.grounded {
                        muted(
                            ui,
                            "Unverified · paths, PIDs or evidence could not be matched to \
                             this audit's tool output; file actions are disabled.",
                        );
                    }
                    ui.add_space(10.0);
                    if !finding.detail.trim().is_empty() {
                        ui.label(
                            egui::RichText::new(finding.detail.trim()).color(colors::TEXT_PRIMARY),
                        );
                        ui.add_space(10.0);
                    }
                    if !finding.evidence.is_empty() {
                        widgets::bold_label(ui, "Evidence", 13.0, colors::TEXT_SECONDARY);
                        ui.add_space(4.0);
                        for item in &finding.evidence {
                            ui.label(
                                egui::RichText::new(format!("• {item}"))
                                    .monospace()
                                    .color(colors::TEXT_SECONDARY)
                                    .small(),
                            );
                        }
                        ui.add_space(10.0);
                    }
                    if !finding.paths.is_empty() {
                        widgets::bold_label(ui, "Related paths", 13.0, colors::TEXT_SECONDARY);
                        for path in &finding.paths {
                            ui.label(
                                egui::RichText::new(path)
                                    .monospace()
                                    .color(colors::TEXT_MUTED)
                                    .small(),
                            );
                        }
                        ui.add_space(10.0);
                    }
                    if !finding.recommendation.trim().is_empty() {
                        widgets::bold_label(ui, "Recommendation", 13.0, colors::TEXT_SECONDARY);
                        ui.label(
                            egui::RichText::new(finding.recommendation.trim())
                                .color(colors::TEXT_PRIMARY),
                        );
                    }
                });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if widgets::ghost_button(ui, "Close", true) {
                    close = true;
                }
            });
        });
    if close || modal.should_close() {
        state.selected = None;
    }
}

fn confirm_modal(ctx: &egui::Context, state: &mut AiAuditState, actions: &mut Vec<AiPageAction>) {
    let Some((index, action)) = state.confirm else {
        return;
    };
    let Some(finding) = state
        .report
        .as_ref()
        .and_then(|r| r.findings.get(index))
        .cloned()
    else {
        state.confirm = None;
        return;
    };
    let path = finding.primary_path().unwrap_or("(no path)").to_string();
    let mut confirm = false;
    let mut cancel = false;
    let modal = egui::Modal::new(egui::Id::new("ai_finding_confirm"))
        .backdrop_color(egui::Color32::from_black_alpha(120))
        .frame(
            egui::Frame::default()
                .fill(colors::BG_CARD)
                .stroke(Stroke::new(
                    1.0,
                    if action == FindingAction::Delete {
                        colors::RED
                    } else {
                        colors::AMBER
                    },
                ))
                .corner_radius(crate::theme::radius::LG)
                .inner_margin(egui::Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(380.0);
            widgets::bold_label(
                ui,
                &format!("{} this file?", action.label()),
                17.0,
                colors::TEXT_PRIMARY,
            );
            ui.add_space(8.0);
            ui.label(egui::RichText::new(action.description()).color(colors::TEXT_SECONDARY));
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(&path)
                    .monospace()
                    .color(colors::TEXT_PRIMARY)
                    .small(),
            );
            ui.add_space(4.0);
            muted(ui, &format!("Finding: {}", finding.title));
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let label = match action {
                    FindingAction::Quarantine => "Confirm quarantine",
                    FindingAction::Delete => "Confirm delete",
                    FindingAction::Ignore => "Confirm ignore",
                };
                if widgets::ghost_button(ui, label, action == FindingAction::Delete) {
                    confirm = true;
                }
                ui.add_space(10.0);
                if widgets::ghost_button(ui, "Cancel", false) {
                    cancel = true;
                }
            });
        });
    if confirm {
        actions.push(AiPageAction::Confirm(index, action));
        state.confirm = None;
    } else if cancel || modal.should_close() {
        state.confirm = None;
    }
}

fn guide_modal(ctx: &egui::Context, state: &mut AiAuditState, actions: &mut Vec<AiPageAction>) {
    if !state.guide_open {
        return;
    }
    let mut open_settings = false;
    let mut dismiss = false;
    let modal = egui::Modal::new(egui::Id::new("ai_configure_guide"))
        .backdrop_color(egui::Color32::from_black_alpha(120))
        .frame(
            egui::Frame::default()
                .fill(colors::BG_CARD)
                .stroke(Stroke::new(1.0, colors::AMBER))
                .corner_radius(crate::theme::radius::LG)
                .inner_margin(egui::Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(380.0);
            widgets::bold_label(
                ui,
                "Connect an AI endpoint first",
                17.0,
                colors::TEXT_PRIMARY,
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "CLV3000 uses an OpenAI-compatible endpoint for reasoning. Open Settings → \
                     AI and enter the base URL, API key and model, then test the connection.",
                )
                .color(colors::TEXT_SECONDARY),
            );
            ui.add_space(8.0);
            muted(
                ui,
                "The key is stored locally in your CLV3000 config (config.toml). Empty fields \
                 fall back to CLV3000_AI_URL / CLV3000_AI_K / CLV3000_AI_MODELNAME from the \
                 process environment if present.",
            );
            ui.add_space(16.0);
            if widgets::primary_button(ui, "Open AI settings", icons::gear) {
                open_settings = true;
            }
            ui.add_space(10.0);
            if widgets::ghost_button(ui, "Not now", false) {
                dismiss = true;
            }
        });
    if open_settings {
        actions.push(AiPageAction::Configure);
        state.guide_open = false;
    } else if dismiss || modal.should_close() {
        state.guide_open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clv3000_security_use::{
        AuditProgress, AuditReport, AuditStatus, AuditStep, Category, Finding, Severity,
        SuggestedAction,
    };
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::sync::{Arc, Mutex};

    fn finding(category: Category, action: SuggestedAction) -> Finding {
        Finding {
            id: "f1".to_string(),
            severity: Severity::High,
            category,
            title: "Downloaded script in /tmp".to_string(),
            detail: "The file was created minutes ago and starts with a shell shebang.".to_string(),
            evidence: vec!["mtime: 2 minutes ago".to_string()],
            paths: vec!["/tmp/dropper.sh".to_string()],
            pids: vec![4242],
            recommendation: "Quarantine the file.".to_string(),
            action,
            fingerprint: None,
            observed_unix: 1_700_000_020,
            grounded: true,
        }
    }

    fn report(findings: Vec<Finding>) -> AuditReport {
        AuditReport {
            status: AuditStatus::Completed,
            summary: "One suspicious file was found in /tmp.".to_string(),
            findings,
            model: "test-model".to_string(),
            tool_calls: 4,
            elapsed_secs: 12.0,
            started_unix: 1_700_000_000,
            finished_unix: 1_700_000_020,
            error: None,
            tools_used: vec!["inspect_file".to_string()],
            truncated_results: false,
            trail: Vec::new(),
            partial: false,
            partial_reason: None,
            coverage_gaps: Vec::new(),
        }
    }

    struct Collected(Arc<Mutex<Vec<AiPageAction>>>);

    fn harness(
        state: AiAuditState,
        configured: bool,
    ) -> (
        Harness<'static, AiAuditState>,
        Arc<Mutex<Vec<AiPageAction>>>,
    ) {
        let actions: Arc<Mutex<Vec<AiPageAction>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = actions.clone();
        let collected = Collected(actions.clone());
        // Harness 需要持有 state；动作收集用 Arc 共享，闭包里 extend。
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(10)
            .build_ui_state(
                move |ui, state: &mut AiAuditState| {
                    let out = ai_audit_ui(ui, configured, state);
                    collected.0.lock().unwrap().extend(out);
                },
                state,
            );
        crate::theme::apply(&harness.ctx);
        // 进行中的页面里有 Spinner（每帧都会 request_repaint），`run()` 会一直
        // 等到稳定而超步数 panic；这里按固定帧数推进。
        harness.run_steps(4);
        (harness, sink)
    }

    #[test]
    fn unconfigured_state_guides_to_settings() {
        let (mut harness, actions) = harness(AiAuditState::new(None), false);
        assert!(
            harness
                .query_by_label("AI analysis is not configured")
                .is_some(),
            "未配置时应展示引导卡"
        );
        harness.get_by_label("Configure AI").click();
        harness.run();
        assert!(
            actions.lock().unwrap().contains(&AiPageAction::Configure),
            "点 Configure 应产生导航动作"
        );
    }

    #[test]
    fn configured_without_report_offers_run() {
        let (mut harness, actions) = harness(AiAuditState::new(None), true);
        assert!(
            harness
                .query_by_label("Run a reasoning-based security audit")
                .is_some()
        );
        harness.get_by_label("Run audit").click();
        harness.run();
        assert!(actions.lock().unwrap().contains(&AiPageAction::Run));
    }

    #[test]
    fn file_finding_actions_require_confirmation() {
        let state = AiAuditState::new(Some(report(vec![finding(
            Category::File,
            SuggestedAction::QuarantineFile,
        )])));
        let (mut harness, actions) = harness(state, true);

        assert!(
            harness
                .query_by_label("Downloaded script in /tmp")
                .is_some()
        );
        harness.get_by_label("Quarantine").click();
        harness.run();
        assert!(
            harness.state().confirm.is_some(),
            "点 Quarantine 应先弹确认，而不是直接执行"
        );
        assert!(actions.lock().unwrap().is_empty());

        harness.get_by_label("Confirm quarantine").click();
        harness.run();
        assert_eq!(
            actions.lock().unwrap().as_slice(),
            &[AiPageAction::Confirm(0, FindingAction::Quarantine)]
        );
        assert!(harness.state().confirm.is_none());
    }

    #[test]
    fn ungrounded_finding_is_marked_unverified_without_action_buttons() {
        let mut unverified = finding(Category::File, SuggestedAction::QuarantineFile);
        unverified.grounded = false;
        let state = AiAuditState::new(Some(report(vec![unverified])));
        let (harness, _actions) = harness(state, true);
        assert!(harness.query_by_label("Unverified · actions disabled").is_some());
        assert_eq!(harness.query_all_by_label("Quarantine").count(), 0);
        assert_eq!(harness.query_all_by_label("Delete").count(), 0);
        assert!(harness.query_by_label("Details").is_some());
    }

    #[test]
    fn partial_report_shows_coverage_warning_and_not_clean_message() {
        let mut partial = report(Vec::new());
        partial.partial = true;
        partial.partial_reason = Some("Some tool results were truncated.".to_string());
        partial.coverage_gaps = vec!["3 of 12 sockets have no owning PID".to_string()];
        let state = AiAuditState::new(Some(partial));
        let (harness, _actions) = harness(state, true);
        assert!(
            harness
                .query_by_label("Partial coverage")
                .is_some(),
            "部分覆盖必须在报告卡上标注"
        );
        assert!(
            harness
                .query_by_label("Coverage gap: 3 of 12 sockets have no owning PID")
                .is_some(),
            "覆盖缺口必须单独展示"
        );
        assert!(harness.query_by_label("Some tool results were truncated.").is_some());
        assert!(
            harness
                .query_by_label(
                    "No findings were returned, but coverage was incomplete — do not treat this as a clean result."
                )
                .is_some()
        );
    }

    #[test]
    fn non_file_finding_has_no_destructive_buttons() {
        let state = AiAuditState::new(Some(report(vec![finding(
            Category::Process,
            SuggestedAction::None,
        )])));
        let (harness, _actions) = harness(state, true);
        assert_eq!(harness.query_all_by_label("Quarantine").count(), 0);
        assert_eq!(harness.query_all_by_label("Delete").count(), 0);
        assert!(harness.query_by_label("Details").is_some());
    }

    #[test]
    fn running_state_shows_progress_and_cancel() {
        let mut state = AiAuditState::new(None);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: "Running list_processes…".to_string(),
            tool_calls: 3,
        });
        let (harness, _actions) = harness(state, true);
        assert!(harness.query_by_label("Analyzing the system…").is_some());
        assert!(harness.query_by_label("Cancel").is_some());
        // 旧设计的"最新进展文字 + 横向进度条"已移除：没有事件时显示等待提示。
        assert!(
            harness
                .query_by_label("Waiting for the first model response…")
                .is_some()
        );
    }

    fn step(
        id: usize,
        kind: &str,
        label: &str,
        status: &str,
        input: &str,
        output: &str,
    ) -> AuditStep {
        AuditStep {
            id,
            kind: kind.to_string(),
            tool: if kind == "reasoning" {
                String::new()
            } else {
                "list_processes".to_string()
            },
            label: label.to_string(),
            status: status.to_string(),
            input: input.to_string(),
            output: output.to_string(),
            duration_ms: if status == "running" { 0 } else { 420 },
        }
    }

    /// 时间线按"由近到远"排：最新发生的步骤在最上面。
    #[test]
    fn steps_are_listed_newest_first() {
        let mut state = AiAuditState::new(None);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: String::new(),
            tool_calls: 2,
        });
        state.apply_step(step(
            1,
            "tool",
            "Listing running processes",
            "done",
            "",
            "{}",
        ));
        state.apply_step(step(
            2,
            "tool",
            "Checking network connections",
            "done",
            "",
            "{}",
        ));
        let (harness, _actions) = harness(state, true);
        let newer = harness
            .get_by_label("Checking network connections")
            .rect();
        let older = harness.get_by_label("Listing running processes").rect();
        assert!(
            newer.top() < older.top(),
            "最新步骤应排在上面：newer.top={} older.top={}",
            newer.top(),
            older.top()
        );
    }

    /// 滚动时间线时，页头（AI Audit）与进度头部（Analyzing the system…）必须
    /// 停在原地不动，只有步骤列表滚动——这是"始终置顶"的回归测试。
    #[test]
    fn page_header_and_progress_header_stay_pinned_while_steps_scroll() {
        let mut state = AiAuditState::new(None);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: String::new(),
            tool_calls: 12,
        });
        for id in 1..=12 {
            state.apply_step(step(
                id,
                "tool",
                &format!("Scenario step number {id:02}"),
                "done",
                "{\"limit\": 10}",
                "{}",
            ));
        }
        let (mut harness, _actions) = harness(state, true);

        let page_header_before = harness
            .get_by_label("Reasoning-based intrusion analysis")
            .rect();
        let progress_header_before = harness.get_by_label("Analyzing the system…").rect();
        let newest_before = harness
            .get_by_label("Scenario step number 12")
            .rect();

        // 指针放到时间线里再滚轮向下（内容上移，露出更早的步骤）。
        harness.event(egui::Event::PointerMoved(newest_before.center()));
        harness.step();
        harness.event(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -400.0),
            phase: egui::TouchPhase::Move,
            modifiers: egui::Modifiers::default(),
        });
        harness.step();
        harness.step();

        let page_header_after = harness
            .get_by_label("Reasoning-based intrusion analysis")
            .rect();
        let progress_header_after = harness.get_by_label("Analyzing the system…").rect();
        assert_eq!(
            page_header_before, page_header_after,
            "滚动时间线时页头（标题/副标题）不应跟着滚走"
        );
        assert_eq!(
            progress_header_before, progress_header_after,
            "滚动时间线时 Analyzing the system… 头部不应跟着滚走"
        );
        let newest_after = harness
            .get_by_label("Scenario step number 12")
            .rect();
        assert!(
            newest_after.top() < newest_before.top() - 1.0,
            "时间线应确实滚动了：before={} after={}",
            newest_before.top(),
            newest_after.top()
        );
    }

    /// 进行中的活动时间线：语义化标签一行一条，点击某行展开输入参数与输出结果，
    /// 再点收起。验证的是真实渲染函数 + 真实交互，而不是手抄布局。
    #[test]
    fn activity_steps_expand_to_show_input_and_output() {
        let mut state = AiAuditState::new(None);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: String::new(),
            tool_calls: 1,
        });
        state.apply_step(step(
            1,
            "reasoning",
            "Analyzing the system snapshot",
            "done",
            "",
            "I will inspect the process list first.",
        ));
        state.apply_step(step(
            2,
            "tool",
            "Listing running processes",
            "running",
            "{\n  \"limit\": 50\n}",
            "",
        ));
        state.apply_step(step(
            2,
            "tool",
            "Listing running processes",
            "done",
            "",
            "{\n  \"count\": 12\n}",
        ));
        let (mut harness, _actions) = harness(state, true);

        assert!(
            harness
                .query_by_label("Analyzing the system snapshot")
                .is_some(),
            "推理步骤应以语义化标签出现在时间线上"
        );
        assert!(
            harness.query_by_label_contains("\"limit\": 50").is_none(),
            "未展开时不应显示输入参数"
        );

        harness.get_by_label("Listing running processes").click();
        // 第一帧处理点击并翻转 expanded，第二帧才把展开内容渲染出来。
        harness.step();
        harness.step();
        assert!(
            harness.state().steps[1].expanded,
            "点击步骤行应展开该步骤"
        );
        assert!(
            harness
                .query_by_label_contains("\"limit\": 50")
                .is_some(),
            "展开后应显示输入参数"
        );
        assert!(
            harness
                .query_by_label_contains("\"count\": 12")
                .is_some(),
            "展开后应显示输出结果"
        );

        harness.get_by_label("Listing running processes").click();
        harness.step();
        harness.step();
        assert!(!harness.state().steps[1].expanded, "再点一次应收起");
        assert!(
            harness.query_by_label_contains("\"limit\": 50").is_none(),
            "收起后不再显示参数"
        );
    }

    /// 结果态不再内嵌时间线列表：只显示 "Audit timeline" 按钮，点击后在独立
    /// 弹窗里展示完整时间线，弹窗里仍可展开步骤看输入/输出。
    #[test]
    fn completed_audit_opens_timeline_in_modal_from_button() {
        let mut saved = report(vec![finding(
            Category::File,
            SuggestedAction::QuarantineFile,
        )]);
        saved.trail = vec![
            step(
                1,
                "tool",
                "Listing running processes",
                "done",
                "{\"limit\": 50}",
                "{\"count\": 12}",
            ),
            step(
                2,
                "tool",
                "Checking network connections",
                "done",
                "{}",
                "{}",
            ),
        ];
        let state = AiAuditState::new(Some(saved));
        let (mut harness, _actions) = harness(state, true);

        assert!(
            harness.query_by_label("Audit timeline").is_some(),
            "结果态应显示 Audit timeline 按钮"
        );
        assert!(
            harness.query_by_label("Listing running processes").is_none(),
            "结果态不应把时间线步骤内嵌在页面里"
        );

        harness.get_by_label("Audit timeline").click();
        harness.run();
        assert!(harness.state().timeline_open, "点按钮应打开时间线弹窗");
        assert!(
            harness.query_by_label("Listing running processes").is_some(),
            "弹窗里应列出时间线步骤"
        );
        assert!(
            harness
                .query_by_label(
                    "Tool calls and parameters from this audit (secrets are redacted before display)."
                )
                .is_some(),
            "弹窗应保留脱敏说明"
        );

        // 弹窗内同样由近到远排列。
        let newer = harness.get_by_label("Checking network connections").rect();
        let older = harness.get_by_label("Listing running processes").rect();
        assert!(
            newer.top() < older.top(),
            "弹窗里最新步骤应排在上面：newer.top={} older.top={}",
            newer.top(),
            older.top()
        );

        // 弹窗里展开步骤仍能看输入/输出。
        harness.get_by_label("Listing running processes").click();
        harness.step();
        harness.step();
        assert!(harness.state().steps[0].expanded);
        assert!(
            harness.query_by_label_contains("\"limit\": 50").is_some(),
            "弹窗里展开步骤应显示输入参数"
        );

        // 展开后弹窗高度变化，等位置动画稳定再点 Close（真实用户也点不到残影）。
        harness.run();
        harness.get_by_label("Close").click();
        harness.run();
        assert!(!harness.state().timeline_open, "点 Close 应关闭弹窗");
        assert!(
            harness.query_by_label("Listing running processes").is_none(),
            "关闭弹窗后步骤不再显示"
        );
    }

    /// 失败/取消且还没有完成报告时，时间线入口同样只显示按钮并可打开弹窗。
    #[test]
    fn failed_attempt_without_report_still_offers_timeline_button() {
        let mut state = AiAuditState::new(None);
        state.apply_attempt_failed("The audit was cancelled.".to_string());
        state.apply_step(step(
            1,
            "tool",
            "Listing running processes",
            "done",
            "{}",
            "{}",
        ));
        let (mut harness, _actions) = harness(state, true);

        assert!(harness.query_by_label("Audit timeline").is_some());
        assert!(harness.query_by_label("Listing running processes").is_none());

        harness.get_by_label("Audit timeline").click();
        harness.run();
        assert!(harness.state().timeline_open);
        assert!(harness.query_by_label("Listing running processes").is_some());

        // Esc 关闭弹窗。
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert!(!harness.state().timeline_open, "按 Esc 应关闭时间线弹窗");
    }

    #[test]
    fn completed_report_renders_summary_and_one_risk() {
        let state = AiAuditState::new(Some(report(vec![finding(
            Category::File,
            SuggestedAction::QuarantineFile,
        )])));
        let (harness, _actions) = harness(state, true);
        assert!(harness.query_by_label("Last audit").is_some());
        assert!(harness.query_by_label("Completed").is_some());
        assert!(harness.query_by_label("1 risk").is_some());
    }

    /// 长标题/长正文必须换行并留在页面宽度内（之前标题在 horizontal 里不换行，
    /// 会把整张卡片撑出窗口，正文也被裁掉）。
    #[test]
    fn long_finding_text_wraps_inside_the_page() {
        let mut long = finding(Category::Process, SuggestedAction::None);
        long.title = "Unknown agentic gateway binary with LaunchAgent persistence and \
                      unrestricted runtime permissions across multiple local endpoints"
            .to_string();
        long.detail = format!(
            "The binary /Users/someone/QuickBins/zeroclaw runs with an unusually long \
             command line and configuration override list: {}",
            "/Users/someone/.zeroclaw/config.toml allowed_commands=[\"*\"] ".repeat(4)
        );
        let state = AiAuditState::new(Some(report(vec![long])));
        let width = 300.0;
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(width, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut AiAuditState| {
                    ai_audit_ui(ui, true, state);
                },
                state,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        let title = harness.get_by_label(
            "Unknown agentic gateway binary with LaunchAgent persistence and unrestricted \
             runtime permissions across multiple local endpoints",
        );
        assert!(
            title.rect().right() <= width + 1.0,
            "标题右边缘 {} 超出 {width}px 页面（长标题未换行）",
            title.rect().right()
        );
        let detail_text = format!(
            "The binary /Users/someone/QuickBins/zeroclaw runs with an unusually long \
             command line and configuration override list: {}",
            "/Users/someone/.zeroclaw/config.toml allowed_commands=[\"*\"] ".repeat(4)
        );
        let detail = harness.get_by_label(detail_text.trim());
        assert!(
            detail.rect().right() <= width + 1.0,
            "正文右边缘 {} 超出 {width}px 页面（正文未换行）",
            detail.rect().right()
        );
    }

    /// 最小窗口 440px 时内容区只有 ~256px：四个动作按钮必须换行而不是被裁掉。
    #[test]
    fn narrow_layout_keeps_action_buttons_inside_the_page() {
        let state = AiAuditState::new(Some(report(vec![finding(
            Category::File,
            SuggestedAction::QuarantineFile,
        )])));
        let width = 300.0;
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(width, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, state: &mut AiAuditState| {
                    ai_audit_ui(ui, true, state);
                },
                state,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        for label in ["Details", "Quarantine", "Delete", "Ignore"] {
            let node = harness.get_by_label(label);
            let rect = node.rect();
            assert!(
                rect.right() <= width + 1.0,
                "{label} 的右边缘 {} 超出 {width}px 的页面（按钮被裁切）",
                rect.right()
            );
        }
    }
}
