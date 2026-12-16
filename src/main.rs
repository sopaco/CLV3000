// 发布版不弹黑色命令行窗口；调试时想看日志可以临时注释掉这一行，用 `cargo run` 直接跑。
#![windows_subsystem = "windows"]

mod about_dialog;
mod app;
mod autostart;
mod clamav_info;
mod clv3000_plus;
mod config;
mod context_menu;
mod icon_data;
mod icons;
mod lifecycle;
mod localtime;
mod macos_reopen;
mod paths;
mod quarantine;
mod scan;
mod single_instance;
mod sysmon;
mod system_info;
mod theme;
mod tray;
mod wakeup;
mod widgets;
mod windows_chrome;

use lifecycle::{InitialMode, parse_scan_path, parse_show, parse_start_tray_only};

fn main() {
    // ── 强制隔离提权子进程模式（仅 Windows）──────────────────────────
    // `--force-quarantine <original> <dest>` 由主进程在普通隔离失败、需要 UAC 提权时
    // 通过 `ShellExecuteExW("runas")` 启动。这个子进程不做任何 UI、不抢单实例锁，
    // 只做"杀进程 + 搬文件"然后退出。必须在单实例检查之前拦截。
    #[cfg(windows)]
    if let Some((original, dest)) = lifecycle::parse_force_quarantine() {
        match crate::quarantine::run_force_quarantine_helper(&original, &dest) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Force quarantine failed: {e}");
                std::process::exit(1);
            }
        }
    }

    // 右键菜单"用 CLV3000 扫描"/`--scan-path` 手动调试都可能在"已经有一个实例在跑"
    // 时启动第二个进程——这种情况不能像过去那样直接弹"已经在运行"就退出，得把
    // 扫描请求转发给正在跑的那个实例（见 `single_instance::forward_scan_request`）。
    // 所以要在 `acquire()` 判断之前先解析好这个参数。
    let scan_path_cli = parse_scan_path();
    let show_cli = parse_show();

    if !single_instance::acquire() {
        let forwarded = if let Some(path) = &scan_path_cli {
            single_instance::forward_scan_request(path)
        } else {
            // 已经在跑：把"把主窗口显示出来并置前"的请求转发给主实例。
            //
            // 这一条覆盖两种入口——显式 `--show`，以及**用户直接又点了一次
            // 图标**（Windows 上双击 exe 没有 `--show` 参数，但语义完全相同：
            // "我想看一眼主界面"）。旧行为是弹一个"已经在运行，请先退出旧实例"
            // 的提示框：用户明明只想把窗口叫出来，却被告知要去托盘里手动退出，
            // 跟单实例保护的初衷正好相反。主实例收到请求后会走
            // `request_show_window` → `Visible(true)` + `bring_to_front`，
            // 窗口直接回到前台。
            single_instance::forward_show_request()
        };
        if !forwarded {
            // 转发失败（极少数情况，比如具名事件/socket 都打不开）：退回旧行为，
            // 至少告诉用户"已经在运行"，而不是悄无声息什么都没发生。
            single_instance::notice_already_running();
        }
        return;
    }

    // 事件驱动的 UI 唤醒通道（托盘/菜单事件 → 转发线程 → request_repaint）。
    // 必须在托盘创建、eframe 会话启动之前初始化。
    wakeup::init();
    // 起扫描请求转发监听（见模块文档）。必须在这里、`eframe::run_native` 之前调用
    // ——Windows `--tray-only` 下进程可能长期停在下面的 `wait_in_tray` 里，不依赖
    // eframe 是否已经启动。
    single_instance::start_request_listeners();

    let start_tray_only = parse_start_tray_only();

    let (win_icon_rgba, win_icon_w, win_icon_h) = icon_data::load_tray_icon(128);
    let (tray_icon_rgba, tray_icon_w, tray_icon_h) = icon_data::load_tray_icon(32);

    let tray = match tray::build(tray_icon_rgba, tray_icon_w, tray_icon_h) {
        Ok(t) => Some(t),
        Err(e) => {
            eprintln!("Failed to initialize tray icon; running without system tray: {e}");
            None
        }
    };

    let window_icon = egui::IconData {
        rgba: win_icon_rgba,
        width: win_icon_w,
        height: win_icon_h,
    };

    // `--tray-only` 启动时（Windows）在 eframe 之外空等托盘事件，完全不创建窗口——
    // 既不闪窗、也不占用 OpenGL 上下文内存，直到用户从托盘请求显示窗口/关于或退出。
    // 这是规避 eframe「首帧强制 set_visible(true)」闪窗的唯一办法（见
    // epi_integration.rs 的 post_rendering）：只要调了 `eframe::run_native`，窗口
    // 就一定会被创建并在首帧显示，`with_visible(false)` 拦不住。
    // macOS 的 tray-only 仍直接启动 eframe（隐藏），因为托盘事件投递依赖
    // NSApplication 事件循环，eframe 之外空等收不到托盘点击。
    let initial = match resolve_initial_mode(&tray, start_tray_only, scan_path_cli, show_cli) {
        Some(i) => i,
        None => return, // tray-only 下用户从托盘退出
    };

    // `eframe::run_native` 只调用这一次，阻塞到用户真正退出（托盘菜单"退出"）
    // 才返回。窗口可见性、隐藏到托盘、关于覆盖层全部由 `App::logic`/`App::ui`
    // 内部按生命周期模式对账。
    //
    // About 也以隐藏姿态创建（with_visible(false)），由 `reconcile_lifecycle` 首帧
    // 按关于尺寸显示，避免先闪 900x600 主窗再缩到关于尺寸。
    let starts_hidden = matches!(initial, InitialMode::TrayOnly | InitialMode::About);
    let native_options = eframe::NativeOptions {
        viewport: build_viewport(window_icon).with_visible(!starts_hidden),
        // 隐藏启动时关闭居中，避免 eframe 初始化触发闪窗；可见启动正常居中。
        centered: !starts_hidden,
        ..Default::default()
    };

    if let Err(error) = eframe::run_native(
        "CLV3000",
        native_options,
        Box::new(move |cc| Ok(Box::new(app::App::new(&cc.egui_ctx, tray, initial)))),
    ) {
        report_startup_error(&error.to_string());
        std::process::exit(1);
    }
}

/// GUI 子系统下 eprintln 看不到：落一份启动错误日志并（Windows）弹原生错误框，
/// 避免"一启动就静默退出"这种无从排查的现象。
fn report_startup_error(error: &str) {
    eprintln!("CLV3000 failed to start: {error}");
    let dir = paths::app_data_dir();
    paths::ensure_dir(&dir);
    let log = dir.join("startup_error.log");
    let _ = std::fs::write(&log, format!("CLV3000 failed to start: {error}\n"));
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        use windows::core::HSTRING;
        let text = HSTRING::from(format!(
            "CLV3000 failed to start:\n{error}\n\nDetails written to:\n{}",
            log.display()
        ));
        let caption = HSTRING::from("CLV3000");
        // SAFETY: 窗口句柄传 None 归桌面所有；文字都是有效 HSTRING。
        unsafe {
            let _ = MessageBoxW(None, &text, &caption, MB_OK | MB_ICONERROR);
        }
    }
}

/// 决定 eframe 启动时的初始模式。
/// - 带 `--scan-path`（右键菜单"用 CLV3000 扫描"/手动调试）：不管 `--tray-only`，
///   直接进 `ScanPath` 模式显示窗口看扫描结果——用户显式要看一次扫描，不该被
///   silently 吞进托盘。
/// - 否则 `--tray-only` 启动时：
///   - Windows：在 eframe 之外空等托盘事件（`wait_in_tray`），直到用户请求显示
///     窗口/关于/退出，**或者**收到一个转发过来的扫描请求。返回 `None` 表示
///     用户从托盘退出，main 直接 return。
///   - macOS / 其它：仍启动 eframe（隐藏），因为托盘事件投递依赖 NSApplication
///     事件循环，eframe 之外空等收不到托盘点击。
fn resolve_initial_mode(
    tray: &Option<tray::Tray>,
    start_tray_only: bool,
    scan_path: Option<std::path::PathBuf>,
    show_window: bool,
) -> Option<InitialMode> {
    if let Some(path) = scan_path {
        return Some(InitialMode::ScanPath(path));
    }
    if show_window || !start_tray_only {
        return Some(InitialMode::ShowWindow);
    }
    #[cfg(windows)]
    {
        if let Some(t) = tray.as_ref() {
            return wait_in_tray(t);
        }
        // 托盘初始化失败：没有托盘就无法从后台唤回，直接显示主窗口兜底。
        return Some(InitialMode::ShowWindow);
    }
    #[cfg(not(windows))]
    {
        let _ = tray;
        Some(InitialMode::TrayOnly)
    }
}

/// Windows tray-only 启动：在 eframe 之外跑 Win32 消息循环，不创建任何窗口。
/// 返回 `Some(mode)` 表示用户请求显示窗口（或关于/闪电扫描），`None` 表示退出。
///
/// **必须跑消息循环**：tray-icon/muda 在主线程创建消息窗口（`CreateWindowExW`），
/// 其 wndproc（`tray_proc`）只有 `GetMessage`/`PeekMessage`+`DispatchMessage` 时
/// 才会被调用来处理托盘点击和菜单命令。condvar 阻塞不行—— wndproc 不跑，
/// 托盘点不出菜单、事件不进 channel。
#[cfg(windows)]
fn wait_in_tray(tray: &tray::Tray) -> Option<InitialMode> {
    use tray_icon::TrayIconEvent;
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MSG, MSG_WAIT_FOR_MULTIPLE_OBJECTS_EX_FLAGS, MWMO_INPUTAVAILABLE,
        MsgWaitForMultipleObjectsEx, PM_REMOVE, PeekMessageW, QS_ALLINPUT, TranslateMessage,
        WM_QUIT,
    };

    let mut msg = MSG::default();
    loop {
        // 1. 排空转发到我们 channel 的托盘图标事件（双击 → 显示主窗口）。
        while let Ok(event) = crate::wakeup::tray_events().lock().unwrap().try_recv() {
            if matches!(event, TrayIconEvent::DoubleClick { .. }) {
                return Some(InitialMode::ShowWindow);
            }
        }
        // 排空菜单事件。
        while let Ok(event) = crate::wakeup::menu_events().lock().unwrap().try_recv() {
            let id = event.id();
            if id == &tray.ids.show {
                return Some(InitialMode::ShowWindow);
            } else if id == &tray.ids.quick_scan {
                return Some(InitialMode::QuickScan);
            } else if id == &tray.ids.optimize_pc {
                crate::clv3000_plus::launch_or_open_releases();
            } else if id == &tray.ids.about {
                return Some(InitialMode::About);
            } else if id == &tray.ids.quit {
                return None;
            }
        }
        // 排空转发过来的扫描请求（右键菜单"用 CLV3000 扫描"，已经有实例在跑时走
        // 这条路径——这个进程正停在 tray-only 的空等循环里，eframe 还没启动）。
        if let Ok(path) = crate::wakeup::scan_requests().lock().unwrap().try_recv() {
            return Some(InitialMode::ScanPath(path));
        }
        if crate::wakeup::show_requests()
            .lock()
            .unwrap()
            .try_recv()
            .is_ok()
        {
            return Some(InitialMode::ShowWindow);
        }

        // 2. PeekMessage 非阻塞排空消息队列，DispatchMessage 让 tray-icon/muda 的
        //    wndproc 处理托盘点击和菜单命令（wndproc 发事件到内部 channel，
        //    转发线程再转发到我们的 channel，下一轮循环顶部排空）。
        unsafe {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    return None;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        // 3. 阻塞等待新消息到达（0 CPU）。100ms 超时兜底转发线程与主线程的竞态：
        //    dispatch 后转发线程可能还没把事件转发到我们的 channel，本轮排空落空，
        //    100ms 后超时醒来再排空一次。托盘点击延迟 ≤100ms 无感。用 100ms 而非
        //    更小的值（原来是 30ms）是为了减少空闲时的唤醒次数、省电——这里是纯
        //    托盘常驻时主线程唯一的「心跳」，30ms 相当于 ~33Hz 空转，100ms 降到
        //    ~10Hz，托盘菜单响应依然即时（点击本身会立刻产生 Windows 消息唤醒本循环，
        //    多出来的延迟只发生在「转发线程已写入 channel、但本循环正卡在等待」的
        //    极小竞态窗口里）。
        //
        // 注意：不能用 INFINITE——转发线程把事件写进的是 std mpsc（不投递 Windows
        // 消息），本循环卡在等待 Windows 消息时会永远等不到，必须靠这个超时兜底排空。
        let _ = unsafe {
            MsgWaitForMultipleObjectsEx(
                None,
                100,
                QS_ALLINPUT,
                MSG_WAIT_FOR_MULTIPLE_OBJECTS_EX_FLAGS(MWMO_INPUTAVAILABLE.0),
            )
        };
    }
}

/// 按平台配置窗口装饰：全平台无边框 + egui 自绘标题栏（见 `app/chrome.rs` /
/// `about_dialog.rs`）。Windows 不接受缩放，且需在 `windows_chrome` 里对齐客户区，
/// 避免历史上 `decorations(false)` 的「幽灵标题栏」导致点击飘逸。
fn build_viewport(window_icon: egui::IconData) -> egui::ViewportBuilder {
    // 最小值要 ≤ 关于独占窗口尺寸（ABOUT_WINDOW_SIZE，见 lifecycle_view.rs），否则 winit
    // 会把关于窗口夹到这个最小值、缩不小、背后仍留大片黑底。高度故意跟
    // ABOUT_WINDOW_SIZE 的高度保持相等（不只是"≤"）：自绘标题栏占 44px，两处高度
    // 改动要一起改。
    const MIN_INNER_SIZE: [f32; 2] = [440.0, 512.0];

    let mut builder = egui::ViewportBuilder::default()
        .with_title("CLV3000")
        .with_inner_size([900.0, 600.0])
        .with_min_inner_size(MIN_INNER_SIZE)
        .with_icon(window_icon)
        // 无边框窗口：没有原生标题栏，标题栏由 egui 自绘（见 app/chrome.rs 的
        // `title_bar` 和 about_dialog.rs 的 `paint_about_fullscreen`）。这里**不要**加
        // `with_fullsize_content_view(true)`——它只在"有原生标题栏、内容延伸到标题栏
        // 之下"时有意义；无边框窗口加了它反而会让 winit 在 macOS 上把窗口框体与内容
        // 区错开一个标题栏高度，egui 画不到的那条缝隙就显示成"底部一块黑色区域"。
        .with_decorations(false)
        .with_title_shown(false)
        .with_titlebar_shown(false)
        .with_titlebar_buttons_shown(false);

    #[cfg(windows)]
    {
        // Windows 上 winit 在 decorations(false) 时无法保留系统 resize 边框，用户也
        // 接受固定尺寸，直接关掉缩放。
        builder = builder.with_resizable(false);
    }

    #[cfg(not(windows))]
    {
        builder = builder.with_resizable(true);
    }

    builder
}
