//! GUI 入口（`clv3000`）：单实例检查、IPC 监听、eframe 启动。
//!
//! ClamAV 相关操作全部由常驻的 `clv3000-agent` 执行（见 `agent` 模块），GUI 只
//! 负责界面与交互。启动时如果代理还没运行，会拉起同目录下的 `clv3000-agent`。
//!
//! Linux 版本没有系统托盘，因此 GUI 窗口永远显示、关闭即退出；`--scan-path`
//! 与 `--show` 通过单实例的 Unix socket 转发给已经在运行的实例。

use clv3000::{agent_client, app, cli, config::AppConfig, icon_data, single_instance, wakeup};

fn main() {
    // 第二个实例启动时不能简单退出：把扫描请求（`--scan-path`）或「显示窗口」请求
    // 转发给已经在跑的那个实例（见 `single_instance::forward_*`）。所以要在
    // `acquire()` 之前先解析好扫描路径。
    let scan_path_cli = cli::parse_scan_path();

    if !single_instance::acquire() {
        let forwarded = if let Some(path) = &scan_path_cli {
            single_instance::forward_scan_request(path)
        } else {
            single_instance::forward_show_request()
        };
        if !forwarded {
            // 转发失败（socket 打不开等极端情况）：至少告诉用户已经在运行，
            // 而不是悄无声息地退出。
            single_instance::notice_already_running();
        }
        return;
    }

    // 后台代理是 ClamAV 操作的唯一执行者。正常情况下 XDG autostart 已经在登录
    // 时拉起它；如果用户手动启动 GUI（或禁用了自启动），这里补拉一次。拉不起来
    // 时 GUI 仍可打开，但扫描/更新类操作会如实显示 "agent unavailable"。
    if let Err(err) = agent_client::ensure_running() {
        eprintln!("CLV3000 agent unavailable: {err}");
    }
    // GUI 存活期间持续看护代理：被 kill 后 3 秒内发现并重新拉起。
    agent_client::start_watchdog();
    // 老版本自启动条目直接启动代理，没有 supervisor；升级为自动复活格式。
    clv3000::autostart::migrate_if_needed();

    // 事件驱动的 UI 唤醒通道（IPC 请求 → 转发线程 → request_repaint）。
    // 必须在 eframe 会话启动之前初始化。
    wakeup::init();
    // 起扫描/显示请求的 accept 监听线程。
    single_instance::start_request_listeners();

    let (icon_rgba, icon_w, icon_h) = icon_data::load_tray_icon(128);
    let window_icon = egui::IconData {
        rgba: icon_rgba,
        width: icon_w,
        height: icon_h,
    };

    // 窗口大小/最大化状态由 GUI 保存（见 `App::persist_window`），启动时还原。
    let window = AppConfig::load().window;
    let native_options = eframe::NativeOptions {
        viewport: build_viewport(window_icon, window),
        centered: true,
        ..Default::default()
    };

    let _ = eframe::run_native(
        "CLV3000",
        native_options,
        Box::new(move |cc| Ok(Box::new(app::App::new(&cc.egui_ctx, scan_path_cli)))),
    );

    // 正常退出时删掉单实例 socket：否则每次重新启动都要先「连接失败 → 判定为
    // 僵尸 socket → 删除再绑定」，而且在慢速磁盘/网络家目录上这段探测会拖慢
    // 启动。崩溃退出的残留仍由 `acquire()` 里的兜底逻辑处理。
    single_instance::cleanup();
}

/// 配置无边框窗口：没有原生标题栏，标题栏由 egui 自绘（见 `app/chrome.rs`）。
///
/// 窗口可缩放/最大化，尺寸与最大化状态随配置保存并在下次启动时还原
/// （见 `App::persist_window`）。无边框模式下没有系统缩放手柄，表面上的
/// 边角热区由 `app/chrome.rs::resize_grips` 补上。
fn build_viewport(
    window_icon: egui::IconData,
    window: clv3000::config::WindowOptions,
) -> egui::ViewportBuilder {
    const MIN_INNER_SIZE: [f32; 2] = [440.0, 512.0];
    // 配置可能被手工改坏（0/负数/离谱尺寸）：夹到可用范围，别把窗口开成
    // 一个看不见的点。
    let size = [
        window.size[0].clamp(MIN_INNER_SIZE[0], 16_384.0),
        window.size[1].clamp(MIN_INNER_SIZE[1], 16_384.0),
    ];

    egui::ViewportBuilder::default()
        .with_title("CLV3000")
        // Wayland app_id / X11 WM_CLASS 必须与 `.desktop` 文件名（clv3000）一致，
        // 桌面环境才会把运行中的窗口归到该启动图标下。默认会退化成 eframe 的
        // app_name「CLV3000」（大写），GNOME 就认不出来：点启动图标会误以为应用
        // 没在运行，再拉一个新进程（本进程单实例转发后立刻退出，看起来像"点了
        // 没反应/进程不存在"），窗口也会多出一个独立的任务栏条目。
        .with_app_id("clv3000")
        .with_inner_size(size)
        .with_min_inner_size(MIN_INNER_SIZE)
        .with_icon(window_icon)
        .with_decorations(false)
        .with_resizable(true)
        .with_maximized(window.maximized)
}
