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
            let (resp, painter) = ui.allocate_painter(Vec2::splat(34.0), egui::Sense::hover());
            painter.rect_filled(resp.rect, crate::theme::radius::SM, colors::ACCENT_BLUE_BG);
            icons::spark(
                &painter,
                resp.rect.shrink(8.0),
                Stroke::new(1.8, colors::ACCENT_BLUE),
            );
            ui.add_space(12.0);
            ui.vertical(|ui| {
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
        ui.add_space(10.0);
        muted(
            ui,
            if state.progress.message.is_empty() {
                "Waiting for the first model response…"
            } else {
                state.progress.message.as_str()
            },
        );
        ui.add_space(6.0);
        // 进度条不假装知道总步数：用不确定态（来回扫动的填充）表达"正在进行"。
        let width = ui.available_width();
        let (bar, painter) = ui.allocate_painter(Vec2::new(width, 4.0), egui::Sense::hover());
        let t = ui.input(|i| i.time) as f32;
        let motion = (t * 0.6).sin() * 0.5 + 0.5;
        let filled = bar.rect.shrink2(Vec2::new((width * 0.45) * motion, 0.0));
        painter.rect_filled(bar.rect, 2.0, colors::BORDER);
        painter.rect_filled(filled, 2.0, colors::ACCENT_BLUE);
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
            ui.horizontal(|ui| {
                title(ui, "Last audit");
                ui.add_space(8.0);
                status_badge(ui, accent, label);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    muted(
                        ui,
                        &format!(
                            "{} · {} tool calls · {:.0}s",
                            finish_time(report),
                            report.tool_calls,
                            report.elapsed_secs
                        ),
                    );
                });
            });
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
    ui.horizontal(|ui| {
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
            ui.horizontal(|ui| {
                status_badge(ui, accent, finding.severity.label());
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(&finding.title)
                        .color(colors::TEXT_PRIMARY)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    muted(ui, finding.category.label());
                });
            });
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
                        ui.add_space(8.0);
                        widgets::bold_label(ui, &finding.title, 16.0, colors::TEXT_PRIMARY);
                    });
                    ui.add_space(6.0);
                    muted(
                        ui,
                        &format!(
                            "{} · confidence follows the evidence below",
                            finding.category.label()
                        ),
                    );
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
        harness.run();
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
    fn running_state_shows_progress_and_cancel() {
        let mut state = AiAuditState::new(None);
        state.apply_progress(AuditProgress {
            phase: "tool".to_string(),
            message: "Running list_processes…".to_string(),
            tool_calls: 3,
        });
        let (harness, _actions) = harness(state, true);
        assert!(harness.query_by_label("Analyzing the system…").is_some());
        assert!(harness.query_by_label("Running list_processes…").is_some());
        assert!(harness.query_by_label("Cancel").is_some());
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
