//! 病毒库页面：页头 + 单张居中英雄卡（版本 + 引擎状态 + 更新/打开按钮）。
//!
//! 2026-10 结构改版：原来是两栏（左病毒库状态、右 About 介绍块）——About 信息
//! 跟病毒库无关，且侧栏底部已有版本号、托盘菜单有独立 About 弹窗，右栏整个
//! 删掉；病毒库信息收进一张卡，一眼看完。
//!
//! 布局坑（2026-10 预览探针实测）：不要在 Frame 闭包里 `set_min_width` 给卡定
//! 宽——egui 0.36 的 `set_min_*` 是"从 cursor 当前位置再申请一块"的语义，放在
//! 内容之前会把后续内容（如 Definitions 路径行）的可用宽挤到只剩边角，label
//! 反向溢出把 Frame 撑到 755px 宽（右缘 1025，超出窗口 125px）。定宽一律由
//! 外层 cell `allocate_ui_with_layout` + 闭包开头 `set_min_size` 完成（同
//! `widgets::stat_card` 的修复模式），Frame 只负责描边/底色/圆角。

use super::super::App;
use super::super::core::InstallPhase;
use crate::config::DatabaseProfile;
use crate::icons;
use crate::localtime::Timestamp;
use crate::paths;
use crate::system_setup;
use crate::theme::colors;
use crate::widgets::{self, action_button, primary_button};
use eframe::egui;
use egui::{RichText, Stroke, Vec2};

/// 英雄卡的目标宽度（窄窗口时退化为全宽减页边距）。
const CARD_W: f32 = 560.0;

pub(in crate::app) fn virus_db_page(ui: &mut egui::Ui, app: &mut App) {
    ui.add_space(20.0);
    widgets::page_header(
        ui,
        icons::database,
        "Virus Database",
        "Signature definitions and scan engine",
        |_| {},
    );

    // 引擎缺失时展示 apt 安装引导卡；debian/ubuntu 上一键安装，其它发行版
    // 给出可复制的安装命令。
    let engine_missing = app.core.virus_db.setup().clamscan.is_none();
    let mut content_height = app.core.virus_db.content_height;
    widgets::vertically_centered(ui, &mut content_height, |ui| {
        let avail = ui.available_width();
        let card_w = CARD_W.min(avail);
        let left = ((avail - card_w) / 2.0).max(0.0);
        ui.horizontal_top(|ui| {
            ui.add_space(left);
            // 外层 cell 定宽（期望高度给个宽松值，真实高度由内容决定——
            // allocate_ui_with_layout 只保证"至少这么大"，不裁内容）。
            ui.allocate_ui_with_layout(
                Vec2::new(card_w, 100.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_min_width(card_w);
                    ui.set_max_width(card_w);
                    if engine_missing {
                        setup_card(ui, app);
                    } else {
                        db_card(ui, app);
                    }
                },
            );
        });
    });
    app.core.virus_db.content_height = content_height;
}

/// 当前配置需要哪些 ClamAV 组件（决定自检清单里哪些是"必需"）。
fn needs_for(app: &App) -> system_setup::Needs {
    system_setup::Needs::from_config(&app.core.config)
}

/// 引擎缺失时的引导卡：说明 ClamAV 的作用、列出 apt 包状态，并提供
/// 「一键安装」与「复制命令」两个入口。
fn setup_card(ui: &mut egui::Ui, app: &mut App) {
    let detection = app.core.virus_db.setup().clone();
    let needs = needs_for(app);
    let mut pending: Option<SetupAction> = None;

    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::LG)
        .inner_margin(egui::Margin::same(24))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                // 警示图标砖：引擎缺失是"当前不可用"的状态，用琥珀色比红色
                // 更贴切（不是发现了威胁，而是还没装好）。
                let (tile, painter) = ui.allocate_painter(Vec2::splat(64.0), egui::Sense::hover());
                painter.rect_filled(tile.rect, crate::theme::radius::LG, colors::RED_BG);
                icons::warning_triangle(
                    &painter,
                    tile.rect.shrink(14.0),
                    Stroke::new(2.0, colors::AMBER),
                    None,
                );
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    widgets::bold_label(ui, "ClamAV is not installed", 20.0, colors::TEXT_PRIMARY);
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "CLV3000 uses the system ClamAV engine for detection and its \
                             freshclam updater for virus definitions.",
                        )
                        .color(colors::TEXT_SECONDARY),
                    );
                    ui.add_space(12.0);
                    for component in detection.components(needs) {
                        component_row(ui, &component);
                        ui.add_space(4.0);
                    }
                    ui.add_space(10.0);

                    if detection.can_install(needs) {
                        if widgets::primary_button_named(
                            ui,
                            "Install with apt",
                            "Install ClamAV with apt",
                            |p, r, s| icons::database(p, r, s),
                        ) {
                            pending = Some(SetupAction::Install);
                        }
                        ui.add_space(10.0);
                        if action_button(ui, "Copy Command", |p, r, s| icons::folder(p, r, s)) {
                            pending = Some(SetupAction::Copy);
                        }
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "Administrator privileges are required — a system \
                                 authentication prompt will appear.",
                            )
                            .color(colors::TEXT_MUTED)
                            .small(),
                        );
                    } else if detection.apt_get.is_some() {
                        // apt 在、但没有 pkexec（精简桌面/无 polkit 认证代理）：
                        // 给出可复制的命令，用户自己在终端里执行。
                        ui.label(
                            RichText::new(
                                "One-click installation needs pkexec (polkit). Run this \
                                 command in a terminal, then click Recheck:",
                            )
                            .color(colors::TEXT_SECONDARY)
                            .small(),
                        );
                        ui.add_space(6.0);
                        command_box(ui, &detection.install_display_command(needs));
                        ui.add_space(10.0);
                        if action_button(ui, "Copy Command", |p, r, s| icons::folder(p, r, s)) {
                            pending = Some(SetupAction::Copy);
                        }
                        ui.add_space(8.0);
                        if action_button(ui, "Recheck", |p, r, s| icons::shield(p, r, s, None)) {
                            pending = Some(SetupAction::Recheck);
                        }
                    } else {
                        ui.label(
                            RichText::new(
                                "Automatic installation needs apt (Debian/Ubuntu). Install \
                                 ClamAV with your distribution's package manager, then click \
                                 Recheck.",
                            )
                            .color(colors::AMBER)
                            .small(),
                        );
                        ui.add_space(10.0);
                        if action_button(ui, "Recheck", |p, r, s| icons::shield(p, r, s, None)) {
                            pending = Some(SetupAction::Recheck);
                        }
                    }
                });
            });
        });

    match pending {
        Some(SetupAction::Install) => app.core.virus_db.open_install(),
        Some(SetupAction::Copy) => {
            ui.ctx().copy_text(detection.install_display_command(needs));
            app.toast("Install command copied");
        }
        Some(SetupAction::Recheck) => {
            app.core.virus_db.recheck_environment(ui.ctx());
            app.toast("Rechecking ClamAV installation…");
        }
        None => {}
    }
}

#[derive(Clone, Copy)]
enum SetupAction {
    Install,
    Copy,
    Recheck,
}

/// 分步安装引导弹窗：确认 → 安装中（实时日志）→ 成功/失败。
///
/// 这是一份**系统自检**结果：列出当前配置依赖的所有 ClamAV 组件与各自状态，
/// 缺哪些就装哪些（包括 `clamav-daemon`）。由 `app_shell::run_ui` 统一渲染，
/// 因此启动自检时无论在哪个页面都能弹出。
pub(in crate::app) fn install_modal(ctx: &egui::Context, app: &mut App) {
    if app.core.virus_db.install_phase == InstallPhase::Idle {
        return;
    }
    let detection = app.core.virus_db.setup().clone();
    let needs = needs_for(app);
    let phase = app.core.virus_db.install_phase;
    let error = app.core.virus_db.install_error.clone();
    let mut action: Option<ModalAction> = None;

    if phase != InstallPhase::Installing && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        action = Some(ModalAction::Close);
    }

    // 弹窗尺寸参考威胁弹窗：占屏幕约 62%，限制上下限，小屏不被裁切。
    // 高度给得比旧版大一些（自检清单有 4 个组件），同时内容区可滚动，
    // 保证 512px 高的最小窗口里按钮仍然可见。
    let screen = ctx.input(|i| i.viewport_rect());
    let size = Vec2::new(
        (screen.width() * 0.62).clamp(440.0, 640.0),
        (screen.height() * 0.86).clamp(380.0, 620.0),
    );
    let confirm_scroll_h = (size.y - 176.0).max(120.0);

    {
        let state = &app.core.virus_db;
        egui::Window::new("Install ClamAV")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .fixed_size(size)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(
                egui::Frame::default()
                    .fill(colors::BG_CARD)
                    .stroke(Stroke::new(1.0, colors::ACCENT_BLUE))
                    .corner_radius(crate::theme::radius::LG),
            )
            .show(ctx, |ui| {
                // ── 头部：品牌蓝底纹 + 标题 + 右侧关闭按钮（安装中不可关）。
                egui::Frame::default()
                    .fill(colors::ACCENT_BLUE_BG)
                    .corner_radius(crate::theme::radius::HEADER)
                    .inner_margin(egui::Margin::symmetric(20, 14))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            const ICON_BG: f32 = 36.0;
                            let (icon_resp, painter) =
                                ui.allocate_painter(Vec2::splat(ICON_BG), egui::Sense::hover());
                            painter.rect_filled(
                                icon_resp.rect,
                                crate::theme::radius::SM,
                                colors::ACCENT_BLUE,
                            );
                            icons::database(
                                &painter,
                                icon_resp.rect.shrink(ICON_BG * 0.24),
                                Stroke::new(2.0, colors::ACCENT_BLUE_BG),
                            );
                            ui.add_space(12.0);
                            ui.vertical(|ui| {
                                widgets::bold_label(
                                    ui,
                                    "Install ClamAV",
                                    17.0,
                                    colors::TEXT_PRIMARY,
                                );
                                ui.label(
                                    RichText::new("System check — required ClamAV components")
                                        .color(colors::TEXT_SECONDARY)
                                        .small(),
                                );
                            });
                            if phase != InstallPhase::Installing {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let (resp, painter) = ui.allocate_painter(
                                            Vec2::splat(30.0),
                                            egui::Sense::click(),
                                        );
                                        let resp =
                                            resp.on_hover_cursor(egui::CursorIcon::PointingHand);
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
                                                colors::ACCENT_BLUE,
                                            );
                                        }
                                        icons::close(
                                            &painter,
                                            resp.rect.shrink(9.0),
                                            Stroke::new(1.5, colors::TEXT_SECONDARY),
                                        );
                                        if resp.clicked() {
                                            action = Some(ModalAction::Close);
                                        }
                                    },
                                );
                            }
                        });
                    });

                egui::Frame::default()
                    .inner_margin(egui::Margin::symmetric(20, 16))
                    .show(ui, |ui| match phase {
                        InstallPhase::Confirm => {
                            confirm_body(ui, &detection, needs, confirm_scroll_h, &mut action);
                        }
                        InstallPhase::Installing => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new(
                                        "Installing… This may take a few minutes while apt \
                                         downloads the packages.",
                                    )
                                    .color(colors::TEXT_SECONDARY),
                                );
                            });
                            ui.add_space(10.0);
                            log_box(ui, &state.install_log, ui.available_height() - 12.0);
                        }
                        InstallPhase::Succeeded => {
                            widgets::bold_label(
                                ui,
                                "ClamAV components installed",
                                16.0,
                                colors::GREEN,
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "The components CLV3000 depends on are now available. The \
                                     clamav-freshclam service downloads virus definitions in the \
                                     background; use \"Update Database\" if you want to trigger \
                                     it now.",
                                )
                                .color(colors::TEXT_SECONDARY),
                            );
                            ui.add_space(16.0);
                            if widgets::primary_button_named(
                                ui,
                                "Done",
                                "Finish ClamAV installation",
                                |p, r, s| icons::shield(p, r, s, None),
                            ) {
                                action = Some(ModalAction::Close);
                            }
                        }
                        InstallPhase::Failed => {
                            widgets::bold_label(
                                ui,
                                "Installation did not complete",
                                16.0,
                                colors::RED,
                            );
                            ui.add_space(6.0);
                            if let Some(err) = &error {
                                ui.label(RichText::new(err).color(colors::TEXT_SECONDARY).small());
                            }
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("You can run this command manually:")
                                    .color(colors::TEXT_MUTED)
                                    .small(),
                            );
                            ui.add_space(4.0);
                            command_box(ui, &detection.install_display_command(needs));
                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                if widgets::primary_button_named(
                                    ui,
                                    "Try Again",
                                    "Try installing ClamAV again",
                                    |p, r, s| icons::database(p, r, s),
                                ) {
                                    action = Some(ModalAction::Retry);
                                }
                                ui.add_space(10.0);
                                if action_button(ui, "Copy Command", |p, r, s| {
                                    icons::folder(p, r, s)
                                }) {
                                    action = Some(ModalAction::Copy);
                                }
                            });
                            ui.add_space(10.0);
                            if widgets::ghost_button(ui, "Close", false) {
                                action = Some(ModalAction::Close);
                            }
                        }
                        InstallPhase::Idle => {}
                    });
            });
    }

    match action {
        Some(ModalAction::Start | ModalAction::Retry) => app.core.virus_db.start_install(needs),
        Some(ModalAction::Copy) => {
            ctx.copy_text(detection.install_display_command(needs));
            app.toast("Install command copied");
        }
        Some(ModalAction::Close) => {
            let was_success = phase == InstallPhase::Succeeded;
            let auto_opened = app.core.virus_db.auto_opened;
            app.core.virus_db.close_install();
            // 用户关掉**启动自检自动弹出**的引导（还没装 / 装失败）才记住
            // "别再自动弹"；手动打开的、或安装成功的都不该改变这个标记。
            if !was_success && auto_opened && !app.core.config.setup.auto_install_dismissed {
                app.core.config.setup.auto_install_dismissed = true;
                app.core.config.save();
            }
        }
        None => {}
    }
}

#[derive(Clone, Copy)]
enum ModalAction {
    Start,
    Retry,
    Copy,
    Close,
}

/// 确认步骤：展示自检清单（哪些组件已装、哪些要装）、安装命令与授权提示。
fn confirm_body(
    ui: &mut egui::Ui,
    detection: &system_setup::Detection,
    needs: system_setup::Needs,
    max_scroll_h: f32,
    action: &mut Option<ModalAction>,
) {
    let missing = detection.missing_packages(needs);
    if missing.is_empty() {
        // 防御性分支：组件已经被别的途径装上（用户在终端里手动 apt install、
        // 或安装完成后残留的旧弹窗）。此时"Install now"只会立刻失败，给出
        // 明确结论而不是让用户撞进 Failed 死循环。
        ui.label(
            RichText::new("All required ClamAV components are already installed.")
                .color(colors::GREEN),
        );
        ui.add_space(12.0);
        if widgets::primary_button_named(ui, "Done", "Close system check", |p, r, s| {
            icons::shield(p, r, s, None)
        }) {
            *action = Some(ModalAction::Close);
        }
        return;
    }

    let can_install = detection.can_install(needs);
    let has_apt = detection.apt_get.is_some();

    egui::ScrollArea::vertical()
        .max_height(max_scroll_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.label(
                RichText::new(
                    "CLV3000 checked the components it depends on. Installed pieces are left \
                     untouched; only the missing packages are added:",
                )
                .color(colors::TEXT_SECONDARY),
            );
            ui.add_space(10.0);
            for component in detection.components(needs) {
                component_row(ui, &component);
                ui.add_space(4.0);
            }
            if !can_install && has_apt {
                // 自动安装不可用（没有 pkexec）时，命令是用户唯一的出路，必须
                // 直接可见；能一键装时不重复展示，避免把清单挤出可视区。
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Command to run:")
                        .color(colors::TEXT_MUTED)
                        .small(),
                );
                ui.add_space(4.0);
                command_box(ui, &detection.install_display_command(needs));
            }
            ui.add_space(10.0);
            let hint = if can_install {
                "A system authentication prompt (polkit / pkexec) will ask for your \
                 administrator password. Nothing is installed without your approval."
            } else if has_apt {
                "One-click installation needs pkexec (polkit). Run the command in a \
                 terminal, then reopen this check."
            } else {
                "Automatic installation needs apt (Debian/Ubuntu). Install the packages \
                 with your distribution's package manager, then reopen this check."
            };
            ui.label(RichText::new(hint).color(colors::TEXT_MUTED).small());
        });
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if can_install {
            if widgets::primary_button_named(ui, "Install now", "Install ClamAV now", |p, r, s| {
                icons::database(p, r, s)
            }) {
                *action = Some(ModalAction::Start);
            }
            ui.add_space(10.0);
        }
        if has_apt {
            if action_button(ui, "Copy Command", |p, r, s| icons::folder(p, r, s)) {
                *action = Some(ModalAction::Copy);
            }
            ui.add_space(10.0);
        }
        if widgets::ghost_button(ui, "Cancel", false) {
            *action = Some(ModalAction::Close);
        }
    });
}

/// 自检清单的一行：圆点状态 + 组件名 + 包名 + 状态。
fn component_row(ui: &mut egui::Ui, component: &system_setup::Component) {
    let (color, status) = if component.installed {
        (colors::GREEN, "installed")
    } else if component.required {
        (colors::AMBER, "missing")
    } else {
        (colors::TEXT_MUTED, "optional")
    };
    ui.horizontal(|ui| {
        let (dot, painter) = ui.allocate_painter(Vec2::splat(10.0), egui::Sense::hover());
        painter.circle_filled(dot.rect.center(), 4.0, color);
        ui.add_space(6.0);
        ui.label(
            RichText::new(component.label)
                .color(colors::TEXT_PRIMARY)
                .small(),
        );
        ui.add_space(2.0);
        ui.label(
            RichText::new(component.package)
                .monospace()
                .small()
                .color(colors::TEXT_MUTED),
        );
        ui.add_space(6.0);
        ui.label(RichText::new(status).color(color).small());
    });
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        ui.add_space(22.0);
        ui.label(
            RichText::new(component.detail)
                .color(colors::TEXT_MUTED)
                .small(),
        );
    });
}

/// 等宽命令展示框（深底 + 描边），长命令允许自动换行。
fn command_box(ui: &mut egui::Ui, command: &str) {
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(command)
                    .monospace()
                    .small()
                    .color(colors::TEXT_PRIMARY),
            );
        });
}

/// 安装日志框：滚动区域固定粘到底部，始终展示最新的 apt 输出。
fn log_box(ui: &mut egui::Ui, lines: &[String], max_height: f32) {
    egui::Frame::default()
        .fill(colors::BG_APP)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::SM)
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .max_height(max_height.max(80.0))
                .show(ui, |ui| {
                    for line in lines {
                        ui.label(
                            RichText::new(line)
                                .monospace()
                                .small()
                                .color(colors::TEXT_MUTED),
                        );
                    }
                });
        });
}

fn db_card(ui: &mut egui::Ui, app: &mut App) {
    let mut pending_toast: Option<String> = None;
    let core = &mut app.core;
    // 版本懒加载：预览/测试预置 Some 跳过真实 `clamscan -V`（由代理执行）。
    if core.virus_db.db_version.is_none() {
        core.virus_db.refresh_db_version(ui.ctx().clone());
    }
    let (available, detail_dir) = {
        let probe = core.virus_db.engine_probe();
        (probe.available, probe.detail_dir.clone())
    };
    let (
        freshclam_missing,
        managed_by_service,
        service_inactive,
        apt_available,
        auto_update_blocked,
    ) = {
        let detection = core.virus_db.setup().clone();
        let apt_freshclam = detection
            .freshclam
            .as_deref()
            .map(system_setup::is_apt_managed)
            .unwrap_or(false);
        // "装了 clamav-freshclam 单元" ≠ "它在跑"：服务被停用时自动更新不会
        // 发生，界面不能继续声称由系统服务保持最新。
        let service_active = apt_freshclam
            && detection.freshclam_service
            && core.virus_db.freshclam_service_active();
        (
            detection.freshclam.is_none(),
            apt_freshclam && service_active,
            apt_freshclam && detection.freshclam_service && !service_active,
            detection.apt_get.is_some(),
            // apt 管理的 freshclam 写入 /var/lib/clamav 需要管理员权限。启动时
            // 自动更新不能静默弹 polkit 授权框（见 `agent::schedule_auto_update`），
            // 所以非 root 下「自动更新」开关即使打开也不会真正跑——界面必须如实
            // 禁用，不能留一个看着开、实际永不执行的开关。
            apt_freshclam && !detection.is_root,
        )
    };
    let mut clicked_install = false;
    let mut clicked_update = false;

    egui::Frame::default()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0, colors::BORDER))
        .corner_radius(crate::theme::radius::LG)
        .inner_margin(egui::Margin::same(24))
        .show(ui, |ui| {
            // 撑满 cell 宽（外层 allocate_ui_with_layout 已限宽 card_w）：
            // Frame 默认只包内容那么大，不限的话卡会缩成内容宽，居中就失效了。
            // （同 dashboard 英雄卡的模式；注意必须在内容之前调，且这里的语义是
            // "cursor 起可用宽度"，开头调就是整卡宽。）
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                // 主视觉：正式品牌图标（`icon_app.png`，跟"关于"页同一张图）。
                // 原来是"品牌蓝底纹 + 单色 database 图形"的占位式图标砖——本页
                // 讲的就是 CLV3000 的病毒库，用品牌图标更贴切（用户 2026-10
                // 明确要求换成 app 图标）。
                let (tile_resp, _painter) =
                    ui.allocate_painter(Vec2::splat(64.0), egui::Sense::hover());
                let brand = crate::icon_data::app_icon_texture(ui.ctx(), 64.0);
                egui::Image::new((brand.id(), brand.size_vec2()))
                    .fit_to_exact_size(Vec2::splat(64.0))
                    .corner_radius(crate::theme::radius::LG)
                    .paint_at(ui, tile_resp.rect);
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    // 卡里不再重复一遍 "Virus Database"——页头已经写着页面名，
                    // 卡片的主标题让给"版本号"本身（这才是这一页要回答的问题）。
                    let text_w = (ui.available_width() - 24.0).max(80.0);
                    match &core.virus_db.db_version {
                        Some(ver) => {
                            // 版本串生产形态是 `28167 (Sat Oct 28 09:32:57 2026)`
                            // ——整串一行太占地方，编号与日期拆开：编号当主标题
                            // （加千分位，28,167 更好读），日期挪到状态行。
                            // 版本号保持原始数字形态（`28170`）——它是 ClamAV 每日
                            // 签名库的版本号，不是数量，加千分位会被读成"数量"。
                            let (build, date) = crate::clamav_info::split_version(ver);
                            let date_for_staleness = date.clone();
                            let ver_w = (text_w
                                - widgets::measure_text_width(ui, "DB version ", 20.0))
                            .max(40.0);
                            // 标签写明是"数据库的版本号"，不是 CLV3000 的版本号，
                            // 也不是病毒数量——用户看到 "Version 28,170" 会问
                            // "这到底是什么版本"（2026-10 反馈）。悬停再给一句
                            // 完整解释：这是 ClamAV 每日签名库（daily.cvd）的版本号，
                            // 每次每日签名更新都会往上加，数字越大签名越新。
                            let ver_label = widgets::bold_label(
                                ui,
                                &format!(
                                    "DB version {}",
                                    widgets::truncate_middle_to_px(ui, &build, 20.0, ver_w)
                                ),
                                20.0,
                                colors::TEXT_PRIMARY,
                            );
                            ver_label.on_hover_text(
                                "ClamAV daily signature database version (daily.cvd).\n\
                                 The number increases with every daily signature release —\n\
                                 higher means newer virus definitions.",
                            );
                            ui.add_space(6.0);
                            // 病毒库档位：用户可能只装了 daily（默认），也可能切到
                            // 完整库/启发式。这里显示"实际加载哪一套"，避免病毒库
                            // 页写着 daily 的版本号、用户却以为 main 也在生效。
                            let summary = core.config.scan_options.database_profile.summary();
                            let status = match (available, date) {
                                (false, _) => "Scan engine not found".to_string(),
                                (true, Some(d)) => format!("Updated {d} · {summary}"),
                                (true, None) => format!("Definitions: {summary}"),
                            };
                            ui.label(
                                egui::RichText::new(status)
                                    .color(colors::TEXT_MUTED)
                                    .small(),
                            );
                            // 病毒库过期比"版本号是多少"更该被看见：签名落后一周
                            // 以上时，新出现的威胁可能扫不出来。
                            if available
                                && let Some(d) = &date_for_staleness
                                && let Some(days) =
                                    crate::clamav_info::days_old(d, &Timestamp::now())
                                && days >= 7
                            {
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Definitions are {days} days old."
                                    ))
                                    .color(colors::AMBER)
                                    .small(),
                                );
                                ui.add_space(4.0);
                                if widgets::ghost_button(ui, "Update now", false) {
                                    clicked_update = true;
                                }
                            }
                        }
                        None => {
                            widgets::bold_label(
                                ui,
                                "Reading version…",
                                20.0,
                                colors::TEXT_SECONDARY,
                            );
                            ui.add_space(6.0);
                            let status = if available {
                                format!(
                                    "Definitions: {}",
                                    core.config.scan_options.database_profile.summary()
                                )
                            } else {
                                "Scan engine not found".to_string()
                            };
                            ui.label(
                                egui::RichText::new(status)
                                    .color(colors::TEXT_MUTED)
                                    .small(),
                            );
                        }
                    };

                    // 病毒库档位就地可选：用户在这一页看到"实际加载哪一套"时，
                    // 最自然的下一步就是切换它，不必再绕去设置页。
                    ui.add_space(10.0);
                    let current_profile = core.config.scan_options.database_profile;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new("Definitions loaded")
                                .color(colors::TEXT_SECONDARY)
                                .small(),
                        );
                        for profile in DatabaseProfile::ALL {
                            if widgets::toggle_chip(
                                ui,
                                profile.chip_label(),
                                profile.accessible_label(),
                                profile == current_profile,
                            ) {
                                core.config.scan_options.database_profile = profile;
                                core.config.save();
                                pending_toast =
                                    Some(format!("Virus database set to {}", profile.summary()));
                            }
                        }
                    });
                    ui.label(
                        egui::RichText::new(current_profile.description())
                            .color(colors::TEXT_MUTED)
                            .small(),
                    );

                    ui.add_space(14.0);

                    // 主/次操作并排一行：原来上下堆叠，两颗按钮宽度不一、右缘参差。
                    // 并排后主操作在左、次操作在右，垂直居中对齐；文本列不够宽时
                    // （窄窗口）退回上下堆叠。
                    // 更新器缺失时，主操作变成「Install Updater」（apt 环境）；
                    // 其它发行版没有可执行的一键安装，只保留打开文件夹。
                    let update_label = if core.virus_db.updating {
                        "Updating…"
                    } else if freshclam_missing {
                        "Install Updater"
                    } else {
                        "Update Database"
                    };
                    let show_primary = !freshclam_missing || apt_available;
                    let mut primary_clicked = false;
                    let mut clicked_open = false;
                    if ui.available_width() >= 380.0 {
                        ui.horizontal(|ui| {
                            if show_primary {
                                primary_clicked = primary_button(ui, update_label, icons::database);
                                ui.add_space(10.0);
                            }
                            if action_button(ui, "Open Folder", icons::folder) {
                                clicked_open = true;
                            }
                        });
                    } else {
                        if show_primary {
                            primary_clicked = primary_button(ui, update_label, icons::database);
                            ui.add_space(10.0);
                        }
                        if action_button(ui, "Open Folder", icons::folder) {
                            clicked_open = true;
                        }
                    }
                    if primary_clicked {
                        if freshclam_missing {
                            clicked_install = true;
                        } else {
                            clicked_update = true;
                        }
                    }
                    // 副作用延迟到渲染后统一落地，渲染闭包里不再穿插可变借用。
                    if clicked_update && !core.virus_db.updating {
                        match core.virus_db.start_update() {
                            Ok(()) => {
                                pending_toast = Some("Updating database…".to_string())
                            }
                            Err(e) => pending_toast = Some(e),
                        }
                    }
                    if clicked_open {
                        paths::ensure_dir(&detail_dir);
                        if let Err(e) = paths::open_in_file_explorer(&detail_dir) {
                            pending_toast = Some(e);
                        }
                    }
                });
            });
            ui.add_space(14.0);
            // 路径行：按卡内像素宽中间省略（换行会把路径拆得更难读，硬裁切又没
            // 有提示“后面还有内容”）。“Definitions stored in ” 前缀也计入宽度。
            let path_w = (ui.available_width() - 4.0).max(40.0);
            let prefix = "Definitions stored in ";
            let path = detail_dir.display().to_string();
            let budget = (path_w - widgets::measure_text_width(ui, prefix, 12.5)).max(40.0);
            ui.label(
                RichText::new(format!(
                    "{prefix}{}",
                    widgets::truncate_middle_to_px(ui, &path, 12.5, budget)
                ))
                .color(colors::TEXT_MUTED)
                .small(),
            );

            // 扫描器在、更新器缺失：这是 apt 用户常见的中间状态（只装了
            // `clamav` 没装 `clamav-freshclam`）。就地给一个补装入口。
            if freshclam_missing {
                ui.add_space(10.0);
                // 安装入口在右上主操作区（"Install Updater"）；这里只说明缺失原因。
                ui.label(
                    RichText::new(
                        "Update tool (clamav-freshclam) is not installed — \
                         database updates are unavailable.",
                    )
                    .color(colors::AMBER)
                    .small(),
                );
            }

            // 自动更新开关 + 上次检查时间。放在路径行下面、用一条细分割线隔开：
            // 上面是"库的状态"，下面是"更新策略"，两件事不该混在一段文字里。
            ui.add_space(12.0);
            widgets::row_divider(ui);
            ui.add_space(10.0);
            let mut auto = core.config.auto_update_definitions && !service_inactive;
            // apt + clamav-freshclam 服务：定义库由系统服务持续更新，应用内的
            // 「自动检查」开关不再适用（否则会在启动时静默弹授权框）。
            let auto_desc = if managed_by_service {
                "Definitions are kept current by the system clamav-freshclam service"
            } else if service_inactive {
                "The system ClamAV updater is installed but not running — automatic checks are paused"
            } else if auto_update_blocked {
                "Needs administrator rights — use Update Database above to update manually"
            } else {
                "Check for new definitions periodically in the background so scans use current signatures"
            };
            if widgets::toggle_setting_row(
                ui,
                &mut auto,
                "Automatic updates",
                auto_desc,
                !managed_by_service && !auto_update_blocked,
            ) {
                core.config.auto_update_definitions = auto;
                core.config.save();
            }
            ui.add_space(6.0);
            // "上次检查"这一行要说清下一步，而不是只报一个空白状态。
            let last_check = if managed_by_service {
                "Managed by the system clamav-freshclam service".to_string()
            } else if service_inactive {
                "Start the system ClamAV updater to resume automatic checks".to_string()
            } else if auto_update_blocked {
                "Automatic checks are unavailable without administrator rights".to_string()
            } else {
                match core.config.last_update_check {
                    Some(t) => {
                        format!("Last checked {}", t.display_relative_to(&Timestamp::now()))
                    }
                    None if auto => "The background agent checks daily".to_string(),
                    None => "Automatic checks are off — update manually".to_string(),
                }
            };
            ui.label(
                egui::RichText::new(last_check)
                    .color(colors::TEXT_MUTED)
                    .small(),
            );
        });

    if clicked_install {
        app.core.virus_db.open_install();
    }
    if let Some(msg) = pending_toast {
        app.toast(msg);
    }
}

#[cfg(test)]
mod tests {
    //! egui_kittest 驱动真实安装引导弹窗（见 AGENTS.md「UI 代码验证流程」）。
    //! 只验证确认/取消这类纯状态交互，绝不点击 "Install now"（会 spawn apt）。

    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn install_modal_confirms_and_cancels() {
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(900.0, 700.0))
            .with_max_steps(10)
            .build_ui_state(
                |ui, app: &mut Option<App>| {
                    let app = app.get_or_insert_with(|| {
                        let mut app = App::new(ui.ctx(), None);
                        app.core.config = crate::config::AppConfig::default();
                        // 固定探测结果：本机装没装 ClamAV 不该决定弹窗内容
                        // （全缺时才有 "Install ClamAV now" 可断言）。
                        app.core
                            .virus_db
                            .force_setup_probe(system_setup::Detection::fixture(
                                false, false, false,
                            ));
                        app.core.virus_db.open_install();
                        app
                    });
                    install_modal(ui.ctx(), app);
                },
                None,
            );
        crate::theme::apply(&harness.ctx);
        harness.run();

        // 确认步骤必须同时给出「立即安装」与「取消」两个明确出口。
        harness.get_by_label("Install ClamAV now").rect();
        // 自检清单必须把四个组件都列出来（不只是扫描器/更新器）：启用快速扫描
        // 与实时监控时，clamav-daemon / clamonacc 同样是依赖。
        for label in [
            "Scan engine",
            "Virus definition updater",
            "Background scanner",
            "Real-time protection",
        ] {
            harness.get_by_label(label).rect();
        }
        harness.get_by_label("Cancel").click();
        harness.run();

        let app = harness.state().as_ref().expect("App 已在首帧创建");
        assert_eq!(
            app.core.virus_db.install_phase,
            InstallPhase::Idle,
            "点击 Cancel 应关闭安装引导"
        );
    }
}
