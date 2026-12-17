//! AI 安全审计页面：手动触发、进度、风险卡片与处置确认。
//!
//! 交互刻意不做成聊天：页面是"运行一次分析 → 看结构化结论 → 对具体风险做
//! 决策"。模型本身没有执行权，所有动作都要在这里经过用户确认。

use super::super::App;
use super::super::core::{AiAuditState, FindingAction};
use super::super::{Page, core::SettingsTab};
use crate::icons;
use crate::localtime::Timestamp;
use crate::theme::colors;
use crate::widgets;
use clv3000_security_use::{AuditStatus, Finding, Severity};
use eframe::egui;
use egui::{Color32, Stroke, Vec2};

/// 页面动作：由页面返回，外层 `ai_audit_page` 负责真正调代理/落盘。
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
    let configured = app.core.config.ai.resolved().is_some() || app.core.ai_agent_configured;
    let actions = ai_audit_ui(ui, configured, &mut app.core.ai);
    for action in actions {
        match action {
            AiPageAction::Run => {
                let result = crate::agent_client::ensure_running()
                    .and_then(|()| crate::agent_client::start_ai_audit());
                match result {
                    Ok(()) => {
                        app.core.ai.running = true;
                        app.core.ai.started_at = Some(std::time::Instant::now());
                        app.core.ai.progress = clv3000_security_use::AuditProgress {
                            phase: "preparing".to_string(),
                            message: "Starting the audit…".to_string(),
                            tool_calls: 0,
                            steps: Vec::new(),
                        };
                    }
                    Err(error) => {
                        if error.to_ascii_lowercase().contains("not configured") {
                            app.core.ai.guide_open = true;
                        } else {
                            app.toast(error);
                        }
                    }
                }
            }
            AiPageAction::Cancel => crate::agent_client::cancel_ai_audit(),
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
    egui::ScrollArea::vertical().show(ui, |ui| {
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
                    // 即使本进程看不到配置也把请求发给代理：代理侧可能通过
                    // 环境变量拿到了端点；未配置时它会返回可读错误，外层再弹引导。
                    actions.push(AiPageAction::Run);
                }
            },
        );
        section_gap(ui);

        if !configured {
            inset_row(ui, |ui| not_configured_card(ui, &mut actions));
            section_gap(ui);
        } else if state.running {
            inset_row(ui, |ui| progress_card(ui, state));
            section_gap(ui);
        }

        match (&state.report.clone(), state.running) {
            (Some(report), _) => {
                inset_row(ui, |ui| report_card(ui, report));
                section_gap(ui);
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
            (None, false) if configured => {
                inset_row(ui, first_run_card);
                section_gap(ui);
            }
            _ => {}
        }
    });

    detail_modal(ui.ctx(), state);
    confirm_modal(ui.ctx(), state, &mut actions);
    guide_modal(ui.ctx(), state, &mut actions);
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

fn progress_card(ui: &mut egui::Ui, state: &AiAuditState) {
    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            // 转圈进度：egui 自带的 Spinner 每帧请求重绘，节奏稳定；不再用
            // 自绘横条假装知道总进度。
            ui.add(egui::Spinner::new().size(28.0).color(colors::ACCENT_BLUE));
            ui.add_space(12.0);
            ui.vertical(|ui| {
                title(ui, "Analyzing the system…");
                muted(ui, &progress_meta(state));
            });
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        if state.progress.steps.is_empty() {
            // 还没有第一条活动记录：用阶段文案兜底，避免空列表让人以为卡住。
            muted(
                ui,
                if state.progress.message.is_empty() {
                    "Waiting for the first step…"
                } else {
                    &state.progress.message
                },
            );
            return;
        }
        // 时间线按发生顺序排列；每条都可展开看输入参数与输出摘要。
        // 不套内层 ScrollArea：页面本身就是滚动容器，审计步骤多了直接往下长，
        // 不用维护嵌套滚动的可视高度。
        for step in &state.progress.steps {
            step_row(ui, step);
        }
    });
}

/// 标题右侧的副标题：阶段 + 已用时长 + 工具调用次数。
fn progress_meta(state: &AiAuditState) -> String {
    let calls = state.progress.tool_calls;
    let calls = match calls {
        1 => "1 tool call".to_string(),
        other => format!("{other} tool calls"),
    };
    format!(
        "{} · {calls} · {}",
        phase_label(&state.progress.phase),
        elapsed_label(state.elapsed_secs())
    )
}

/// 一条活动记录：默认折叠成一句语意化标签，点开看工具入参与返回摘要。
///
/// 没有可展开内容的步骤（例如刚发起、入参为空且尚未返回的工具）只显示一行，
/// 进行中的那一行带一个小转圈，用户能一眼看到"现在走到哪一步"。
fn step_row(ui: &mut egui::Ui, step: &clv3000_security_use::AuditStep) {
    use clv3000_security_use::{AuditStepKind, AuditStepStatus};
    // 颜色区分"模型推理"与"工具取证"：推理是灰白的叙述句，工具是蓝色的动宾短语。
    let color = match step.kind {
        AuditStepKind::Reasoning => colors::TEXT_SECONDARY,
        AuditStepKind::Tool => colors::ACCENT_BLUE,
    };
    let suffix = match step.status {
        AuditStepStatus::Running => "…",
        AuditStepStatus::Failed => " — failed",
        AuditStepStatus::Succeeded => "",
    };
    let color = if step.status == AuditStepStatus::Failed {
        colors::RED
    } else {
        color
    };
    let text = format!("{}{suffix}", step.label);
    let running = step.status == AuditStepStatus::Running;
    if step.input.is_none() && step.output.is_none() {
        // 没有可展开的内容：只占一行，进行中时右侧带小转圈。
        ui.horizontal(|ui| {
            ui.add_space(ui.spacing().indent);
            ui.add(egui::Label::new(egui::RichText::new(text).size(12.5).color(color)).truncate());
            if running {
                ui.add(egui::Spinner::new().size(13.0).color(colors::ACCENT_BLUE));
            }
        });
        return;
    }
    let id = ui.make_persistent_id(("ai-step", step.seq));
    let mut collapsing =
        egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
    // 手搓 header 而不是 `CollapsingHeader::new`：默认实现把整行放在水平布局里，
    // 长句会横向溢出；这里用可点击 + truncate 的 Label，窄窗口下自动省略号，
    // 完整内容在展开区里看。
    let header = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            collapsing.show_toggle_button(ui, egui::collapsing_header::paint_default_icon);
            let response = ui.add(
                egui::Label::new(egui::RichText::new(text.clone()).size(12.5).color(color))
                    .truncate()
                    // 只要点击、不要焦点：label 获得焦点会画一条下划线，
                    // 看起来像超链接，和"展开一行日志"的语义不符。键盘用户
                    // 仍可通过左侧三角按钮聚焦展开。
                    .sense(egui::Sense::CLICK),
            );
            response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::Button, true, text.clone())
            });
            if running {
                ui.add_space(6.0);
                ui.add(egui::Spinner::new().size(13.0).color(colors::ACCENT_BLUE));
            }
            if response.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if response.clicked() {
                collapsing.toggle(ui);
            }
            response
        })
        .response;
    collapsing.show_body_indented(&header, ui, |ui| {
        if let Some(input) = &step.input {
            detail_block(ui, "Input", input);
        }
        if let Some(output) = &step.output {
            detail_block(ui, "Output", output);
        }
    });
}

/// 折叠面板里的等宽详情块：JSON/长文本自动换行，不把卡片撑破。
fn detail_block(ui: &mut egui::Ui, label: &str, text: &str) {
    ui.add_space(4.0);
    ui.label(
        egui::RichText::new(label)
            .size(11.0)
            .strong()
            .color(colors::TEXT_MUTED),
    );
    egui::Frame::default()
        .fill(colors::BG_APP)
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            // 撑满可用宽度：短内容（如一句摘要）不会缩成一个孤零零的小方块。
            ui.set_min_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    egui::RichText::new(text)
                        .monospace()
                        .small()
                        .color(colors::TEXT_SECONDARY),
                )
                .wrap(),
            );
        });
    ui.add_space(4.0);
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
        // 卡片本身保持中性，状态色只用于 Completed/Failed 徽标——整张绿框
        // 会把长段报告文字夹在"警告"感很强的边框里，反而不利阅读。
        .stroke(Stroke::new(1.0, colors::BORDER))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                title(ui, "Last audit");
                ui.add_space(8.0);
                status_badge(ui, accent, label);
            });
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!(
                        "{} · {} tool calls · {:.0}s",
                        finish_time(report),
                        report.tool_calls,
                        report.elapsed_secs
                    ))
                    .color(colors::TEXT_SECONDARY)
                    .small(),
                )
                .wrap(),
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
            if !report.coverage.is_empty() {
                ui.add_space(8.0);
                widgets::bold_label(ui, "Coverage notes", 12.0, colors::TEXT_SECONDARY);
                for note in report.coverage.iter().take(8) {
                    ui.label(
                        egui::RichText::new(format!("• {note}"))
                            .color(colors::TEXT_MUTED)
                            .small(),
                    );
                }
            }
            ui.add_space(6.0);
            muted(ui, &format!("Model: {}", report.model));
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
    // 说明文字单独一行并自动换行：放在水平布局里不换行，会把整个内容区撑宽，
    // 连带把下面的风险卡片一起推出窗口。
    title(
        ui,
        &format!(
            "{} risk{}",
            report.findings.len(),
            if report.findings.len() == 1 { "" } else { "s" }
        ),
    );
    ui.add_space(2.0);
    ui.add(
        egui::Label::new(
            egui::RichText::new("Only file findings offer quarantine/delete actions.")
                .color(colors::TEXT_SECONDARY)
                .small(),
        )
        .wrap(),
    );
}

/// 按可用宽度自动折行的段落。`break_anywhere` 保证没有空格的长标题/长路径
/// 也能在卡片边界内换行，而不是把卡片撑出窗口。
fn wrapped_paragraph(
    ui: &mut egui::Ui,
    text: &str,
    font_id: egui::FontId,
    color: Color32,
    break_anywhere: bool,
    max_width: f32,
) {
    let width = ui.available_width().min(max_width).max(60.0);
    let mut job = egui::text::LayoutJob::default();
    job.wrap = egui::text::TextWrapping {
        max_width: width,
        break_anywhere,
        ..Default::default()
    };
    job.append(
        text,
        0.0,
        egui::TextFormat {
            font_id,
            color,
            ..Default::default()
        },
    );
    ui.add(egui::Label::new(job));
}

fn finding_card(
    ui: &mut egui::Ui,
    index: usize,
    finding: &Finding,
    selected: &mut Option<usize>,
    confirm: &mut Option<(usize, FindingAction)>,
) {
    let accent = severity_color(finding.severity);
    // 卡片内边距左右各 18px：内层内容宽度必须扣除它们，否则卡片整体会超出窗口。
    let inner_width = (ui.available_width() - 36.0).max(120.0);
    card_frame()
        .stroke(Stroke::new(1.0, accent))
        .show(ui, |ui| {
            ui.set_min_width(inner_width);
            ui.set_max_width(inner_width);
            // 标题单独占一行并自动换行：与徽章/类别放在同一个水平布局里时，
            // 长标题（或没有空格的长串）会把卡片撑出窗口右边界。
            ui.horizontal(|ui| {
                status_badge(ui, accent, finding.severity.label());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    muted(ui, finding.category.label());
                });
            });
            ui.add_space(4.0);
            wrapped_paragraph(
                ui,
                &finding.title,
                egui::FontId::proportional(15.0),
                colors::TEXT_PRIMARY,
                true,
                inner_width,
            );
            ui.add_space(6.0);
            if !finding.detail.trim().is_empty() {
                wrapped_paragraph(
                    ui,
                    finding.detail.trim(),
                    egui::FontId::proportional(13.5),
                    colors::TEXT_SECONDARY,
                    false,
                    inner_width,
                );
            }
            if let Some(path) = finding.primary_path() {
                ui.add_space(4.0);
                wrapped_paragraph(
                    ui,
                    path,
                    egui::FontId::monospace(11.5),
                    colors::TEXT_MUTED,
                    true,
                    inner_width,
                );
            }
            if !finding.pids.is_empty() {
                let pids: Vec<String> = finding.pids.iter().map(u32::to_string).collect();
                muted(ui, &format!("PID {}", pids.join(", ")));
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
    // 详情弹层按窗口尺寸放宽：旧版固定 380px 宽，证据/路径/建议全被挤成窄条，
    // 阅读负担很重。现在桌面窗口下约占 2/3 宽（上限 720px），小窗自动收缩。
    let screen = ctx.input(|i| i.viewport_rect());
    let content_w = (screen.width() * 0.68)
        .clamp(440.0, 720.0)
        .min((screen.width() - 92.0).max(240.0));
    let total_h = (screen.height() * 0.8)
        .clamp(300.0, 620.0)
        .min((screen.height() - 48.0).max(240.0));
    // 扣掉内边距 44、底部间距 12 与关闭按钮行 ~36，剩余高度给内容滚动区。
    let body_max_h = (total_h - 44.0 - 12.0 - 36.0).max(120.0);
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
            ui.set_width(content_w);
            // 证据可能有多条长文本：限制高度并滚动，避免在 512px 高的最小窗口
            // 下把关闭按钮顶出窗框。
            egui::ScrollArea::vertical()
                .max_height(body_max_h)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        status_badge(
                            ui,
                            severity_color(finding.severity),
                            finding.severity.label(),
                        );
                    });
                    ui.add_space(4.0);
                    // 标题单独成行并允许在任意字符处折行，避免长标题把弹窗撑宽。
                    wrapped_paragraph(
                        ui,
                        &finding.title,
                        egui::FontId::proportional(16.0),
                        colors::TEXT_PRIMARY,
                        true,
                        content_w,
                    );
                    ui.add_space(6.0);
                    wrapped_paragraph(
                        ui,
                        &format!(
                            "{} · confidence follows the evidence below",
                            finding.category.label()
                        ),
                        egui::FontId::proportional(12.0),
                        colors::TEXT_SECONDARY,
                        false,
                        content_w,
                    );
                    ui.add_space(10.0);
                    if !finding.detail.trim().is_empty() {
                        wrapped_paragraph(
                            ui,
                            finding.detail.trim(),
                            egui::FontId::proportional(14.0),
                            colors::TEXT_PRIMARY,
                            true,
                            content_w,
                        );
                        ui.add_space(10.0);
                    }
                    if !finding.evidence.is_empty() {
                        widgets::bold_label(ui, "Evidence", 13.0, colors::TEXT_SECONDARY);
                        ui.add_space(4.0);
                        for item in &finding.evidence {
                            wrapped_paragraph(
                                ui,
                                &format!("• {item}"),
                                egui::FontId::monospace(11.5),
                                colors::TEXT_SECONDARY,
                                true,
                                content_w,
                            );
                        }
                        ui.add_space(10.0);
                    }
                    if !finding.paths.is_empty() {
                        widgets::bold_label(ui, "Related paths", 13.0, colors::TEXT_SECONDARY);
                        for path in &finding.paths {
                            wrapped_paragraph(
                                ui,
                                path,
                                egui::FontId::monospace(11.5),
                                colors::TEXT_MUTED,
                                true,
                                content_w,
                            );
                        }
                        ui.add_space(10.0);
                    }
                    if !finding.recommendation.trim().is_empty() {
                        widgets::bold_label(ui, "Recommendation", 13.0, colors::TEXT_SECONDARY);
                        wrapped_paragraph(
                            ui,
                            finding.recommendation.trim(),
                            egui::FontId::proportional(14.0),
                            colors::TEXT_PRIMARY,
                            true,
                            content_w,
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
                "The key is stored locally in config.toml (permissions 0600). Empty fields fall \
                 back to CLV3000_AI_URL / CLV3000_AI_K / CLV3000_AI_MODELNAME if present.",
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
        AuditProgress, AuditReport, AuditStatus, Category, Finding, Severity, SuggestedAction,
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
            coverage: Vec::new(),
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
        let (mut harness, actions) = build_harness(state, configured);
        harness.run();
        (harness, actions)
    }

    /// 运行中的页面里有 `Spinner`，它每帧都会请求重绘；`run()` 会一直跑到
    /// "不再请求重绘"为止，因此必然撞上 max_steps。这里改成固定跑几帧。
    fn animated_harness(
        state: AiAuditState,
        configured: bool,
    ) -> (
        Harness<'static, AiAuditState>,
        Arc<Mutex<Vec<AiPageAction>>>,
    ) {
        let (mut harness, actions) = build_harness(state, configured);
        harness.run_steps(6);
        (harness, actions)
    }

    fn build_harness(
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
        let harness = Harness::builder()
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
    fn running_state_shows_progress_timeline_and_cancel() {
        use clv3000_security_use::{AuditStep, AuditStepKind, AuditStepStatus};
        let mut state = AiAuditState::new(None);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: "Scan the running process list…".to_string(),
            tool_calls: 3,
            steps: vec![
                AuditStep {
                    seq: 1,
                    kind: AuditStepKind::Reasoning,
                    label: "Start with the process list and listening sockets".to_string(),
                    status: AuditStepStatus::Succeeded,
                    input: None,
                    output: Some("I'll start by checking processes and sockets.".to_string()),
                },
                AuditStep {
                    seq: 2,
                    kind: AuditStepKind::Tool,
                    label: "Review network connections".to_string(),
                    status: AuditStepStatus::Succeeded,
                    input: Some("{\n  \"limit\": 150\n}".to_string()),
                    output: Some("Reviewed 87 of 87 sockets".to_string()),
                },
                AuditStep {
                    seq: 3,
                    kind: AuditStepKind::Tool,
                    label: "Scan the running process list".to_string(),
                    status: AuditStepStatus::Running,
                    input: None,
                    output: None,
                },
            ],
        });
        let (mut harness, _actions) = animated_harness(state, true);
        assert!(harness.query_by_label("Analyzing the system…").is_some());
        assert!(harness.query_by_label("Cancel").is_some());
        assert!(
            harness
                .query_by_label_contains("Review network connections")
                .is_some(),
            "时间线里应出现语意化的工具步骤"
        );
        assert!(
            harness
                .query_by_label_contains("Start with the process list")
                .is_some(),
            "时间线里应出现推理步骤"
        );

        // 点开工具步骤：能看到入参与输出摘要。
        harness
            .get_by_label_contains("Review network connections")
            .click();
        harness.run_steps(6);
        assert!(harness.query_by_label("Input").is_some());
        assert!(harness.query_by_label("Output").is_some());
        assert!(
            harness
                .query_by_label_contains("Reviewed 87 of 87 sockets")
                .is_some()
        );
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

    /// 很长的标题（含无空格长串）必须换行留在卡片内，不能把卡片撑出窗口。
    #[test]
    fn long_finding_title_wraps_inside_the_page() {
        let long_title = "LONGTITLE".repeat(30);
        let mut item = finding(Category::File, SuggestedAction::None);
        item.title = long_title.clone();
        let state = AiAuditState::new(Some(report(vec![item])));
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

        let title = harness.get_by_label_contains("LONGTITLE");
        let rect = title.rect();
        assert!(
            rect.right() <= width + 1.0,
            "长标题右边缘 {} 超出 {width}px 页面（标题被裁切或撑破卡片）",
            rect.right()
        );
    }

    /// 详情弹窗里的长标题同样必须换行留在窗口内，不能把弹窗撑出屏幕。
    #[test]
    fn long_detail_modal_title_stays_inside_the_window() {
        let mut item = finding(Category::File, SuggestedAction::None);
        item.title = "MODALLONGTITLE".repeat(30);
        item.evidence = vec!["EVIDENCE".repeat(60)];
        item.paths = vec!["/tmp/".to_string() + &"very-long-path/".repeat(20)];
        let mut state = AiAuditState::new(Some(report(vec![item])));
        state.selected = Some(0);
        let width = 440.0;
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(width, 512.0))
            .with_max_steps(12)
            .build_ui_state(
                |ui, state: &mut AiAuditState| {
                    ai_audit_ui(ui, true, state);
                },
                state,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        for title in harness.get_all_by_label_contains("MODALLONGTITLE") {
            let rect = title.rect();
            assert!(
                rect.right() <= width + 1.0,
                "详情弹窗标题右边缘 {} 超出窗口 {width}px",
                rect.right()
            );
        }
        for evidence in harness.get_all_by_label_contains("EVIDENCE") {
            let rect = evidence.rect();
            assert!(
                rect.right() <= width + 1.0,
                "详情弹窗证据右边缘 {} 超出窗口 {width}px",
                rect.right()
            );
        }
    }

    /// 桌面窗口下详情弹层应利用窗口宽度：旧版固定 380px 宽，长文本被挤成
    /// 窄条；现在内容区至少 ~440px 宽（900px 窗口下约 612px）。
    #[test]
    fn detail_modal_uses_wide_layout_on_desktop() {
        let mut item = finding(Category::File, SuggestedAction::None);
        item.title = "WIDEDETAIL".to_string() + &"x".repeat(300);
        let mut state = AiAuditState::new(Some(report(vec![item])));
        state.selected = Some(0);
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 600.0))
            .with_max_steps(12)
            .build_ui_state(
                |ui, state: &mut AiAuditState| {
                    ai_audit_ui(ui, true, state);
                },
                state,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        // 长标题会被拆成多个文本节点：取并集包围盒衡量内容区宽度。
        let rects: Vec<egui::Rect> = harness
            .get_all_by_label_contains("WIDEDETAIL")
            .map(|n| n.rect())
            .collect();
        assert!(!rects.is_empty(), "详情弹层标题未进入无障碍树");
        let left = rects.iter().map(|r| r.left()).fold(f32::INFINITY, f32::min);
        let right = rects
            .iter()
            .map(|r| r.right())
            .fold(f32::NEG_INFINITY, f32::max);
        assert!(
            right - left > 560.0,
            "详情弹层内容宽度偏窄：{:.1}px（期望 > 560px）",
            right - left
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
