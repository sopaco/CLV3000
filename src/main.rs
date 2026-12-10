//! 程序入口：单实例检查、IPC 监听、eframe 启动。
//!
//! Linux 版本没有系统托盘，因此启动流程比 Windows/macOS 版本简单得多：
//! 窗口永远显示、关闭即退出；`--scan-path` 与 `--show` 通过单实例的 Unix socket
//! 转发给已经在运行的实例。

mod app;
// 「关于」视图当前没有可达入口（托盘菜单已被移除），只为 UI 回归测试保留，
// 避免把一段无法触达的界面编进发布二进制。
#[cfg(test)]
mod about_dialog;
mod autostart;
mod clamav_info;
mod cli;
mod config;
mod folder_picker;
mod icon_data;
mod icons;
mod localtime;
mod notify;
mod paths;
mod quarantine;
mod realtime;
mod realtime_agent;
mod realtime_service;
mod scan;
mod single_instance;
mod sysmon;
mod system_setup;
mod theme;
mod wakeup;
mod widgets;

use cli::parse_scan_path;

fn main() {
    // 后台代理必须在单实例锁之前分流：它是 GUI 退出后留下的 headless 进程，
    // 若继续往下走会撞上"已经有实例在运行"直接退出。代理只做文件隔离与通知，
    // 不创建任何窗口。
    if realtime_agent::is_agent_invocation() {
        realtime_agent::run(cli::parse_agent_cursor());
    }

    // 第二个实例启动时不能简单退出：把扫描请求（`--scan-path`）或「显示窗口」请求
    // 转发给已经在跑的那个实例（见 `single_instance::forward_*`）。所以要在
    // `acquire()` 之前先解析好扫描路径。
    let scan_path_cli = parse_scan_path();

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

    // 上一次退出留下的后台代理可能还在读改写 config.toml（新增隔离记录）。
    // 必须在 `App::new` 加载配置之前请它退出，否则 GUI 的整文件保存会把代理
    // 刚写入的隔离记录覆盖掉。
    realtime_agent::stop_running();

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

    let native_options = eframe::NativeOptions {
        viewport: build_viewport(window_icon),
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
/// 固定尺寸的原因：无边框窗口在 Linux 上没有可拖拽的缩放手柄（不同 WM 行为
/// 不一致），留着 `resizable(true)` 只会得到一个「看不出来能拉、也基本拉不动」
/// 的窗口。
fn build_viewport(window_icon: egui::IconData) -> egui::ViewportBuilder {
    const MIN_INNER_SIZE: [f32; 2] = [440.0, 512.0];

    egui::ViewportBuilder::default()
        .with_title("CLV3000")
        // Wayland app_id / X11 WM_CLASS 必须与 `.desktop` 文件名（clv3000）一致，
        // 桌面环境才会把运行中的窗口归到该启动图标下。默认会退化成 eframe 的
        // app_name「CLV3000」（大写），GNOME 就认不出来：点启动图标会误以为应用
        // 没在运行，再拉一个新进程（本进程单实例转发后立刻退出，看起来像"点了
        // 没反应/进程不存在"），窗口也会多出一个独立的任务栏条目。
        .with_app_id("clv3000")
        .with_inner_size([900.0, 600.0])
        .with_min_inner_size(MIN_INNER_SIZE)
        .with_icon(window_icon)
        .with_decorations(false)
        .with_resizable(false)
}
