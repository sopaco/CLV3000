# ui-kit 模块深度探索

## 这个模块在做什么

`ui-kit` 模块是 CLV3000 的**视觉语言与控件工具箱**：它定义深色主题的色板、圆角、间距与字体层级，提供一批自绘 egui 组件（主/次操作按钮、胶囊按钮、进度环、标签页、威胁卡片、Toast、设置行等），绘制矢量图标与品牌 PNG 图标，并实现跨平台的窗口外壳（自绘标题栏/侧边栏/底部资源条、Windows DWM 调谐）。

它让这个 Rust 桌面应用看起来像一个成品的桌面安全产品，而不是 egui 默认控件的拼盘。可以把它类比成装修中的**设计规范 + 预制件工厂**：`theme.rs` 是色卡与尺寸规范；`widgets.rs` 是按规范预制的标准件；`icons.rs` / `icon_data.rs` 是标识与图标素材；`app/chrome.rs` / `windows_chrome.rs` 是门窗与外墙结构。页面只负责拼装这些标准件，不各自发明颜色和圆角。

## 核心机制

**设计令牌（theme）。** `src/theme.rs` 以常量定义颜色与尺寸：`colors::{BG_APP, BG_SIDEBAR, BG_CARD, ACCENT_BLUE, ACCENT_ACTION, ...}` 以及文字、边框、成功/警告/错误等语义色；`PAGE_INSET = 24.0` 控制页面内容边距，`RESOURCE_BAR_HEIGHT = 50.0` 控制底部资源条高度，圆角有 3/4/6 等刻度（`SM`/`MD`/`LG`）。`theme::apply(ctx)` 在 `App::new` 启动时注入全局 `egui::Style`（字体、间距、控件视觉、圆角等），主题只在启动时应用一次，避免每帧重建样式造成闪烁或性能开销。设计规范要求页面使用令牌而不是硬编码十六进制颜色，这样调整主题时全局一致。

**标准控件（widgets）。** `src/widgets.rs` 提供 `page_header`（页面标题/说明区）、`primary_button` / `action_button` / `pill_button`（不同强调级别的按钮）、`progress_ring`（环形进度）、`tab_button`（设置页/AI 页标签）、`threat_card`（威胁条目卡片）、`toast`（全局提示）等复用组件，以及弹窗和垂直居中辅助函数。自绘控件通过 `ui.allocate_painter` / `ui.interact` 手绘时，必须补 `resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, "按钮名"))`，否则不会进入 accesskit 无障碍树，既不利于屏幕阅读器也让 `egui_kittest` 查不到按钮。项目对弹窗按钮、胶囊按钮等自绘控件统一要求补 `widget_info`，命名要避免与现有控件撞名。

**图标与品牌图。** `src/icons.rs` 用 `egui::Painter` 代码绘制盾牌、警告三角、闪电、时钟、星火、硬盘、齿轮等矢量图标，保证任意缩放清晰且不引入位图依赖；`src/icon_data.rs` 通过 `include_bytes!` 嵌入 `icon_app` 与 `icon_tray` 品牌 PNG，提供 `load_app_icon_for_display`（按显示尺寸与像素比缩放）、`load_tray_icon`（托盘/标题栏图标）、`shield_rgba` 等，`App::ensure_ui_resources` 再把它加载为 egui 纹理。Windows 右键菜单特意引用资源 ID 2 的托盘图标而不是主图标，保证快捷方式/文件图标与托盘图标设计一致。

**自绘窗口外壳。** `src/app/chrome.rs` 绘制无边框窗口的标题栏、左侧导航栏（Dashboard/Quick Scan/Full Scan/Virus Database/AI Audit/History/Settings）、底部资源条与窗口控制按钮；`App::run_ui` 在其中嵌入当前页面内容与全局 Toast。Windows 下 `src/windows_chrome.rs` 处理 DWM 帧布局调谐与标题栏子类化保护：自绘标题栏在 Windows 最大化/还原、DPI 变化时容易出现边框残留或命中区异常，`ChromeTune` 在发完视口命令后的若干帧中逐步调整边距与窗口样式，并用子类化守卫拦截异常消息。macOS 上窗口尺寸、resize 行为与激活策略由 `lifecycle_view.rs` / `macos_reopen.rs` 配合处理。

**关于窗口与预览。** `src/about_dialog.rs` 使用同一套主题/控件展示应用信息、引擎版本、库版本与系统规格；`src/app/ui_preview.rs` 用内置纯 CPU 软件光栅化器把真实 `App` 的 20 个状态（包括关于独占窗口、设置页 AI tab、AI Audit 运行中）渲染为 `target/ui_preview/*.png`，同时打印 ASCII 构图与像素探针，作为整窗视觉回归工具。它被 `#[ignore]` 标记，不影响常规 `cargo test`，需要人工肉眼看 PNG 终审。

## 关键组件

下表列出 ui-kit 模块的主要文件与职责。每一行都指向真实源码路径，便于修改视觉或新增控件时定位。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| 色板与尺寸令牌 | `src/theme.rs` | `colors::*`、`PAGE_INSET`、`RESOURCE_BAR_HEIGHT`、圆角刻度与全局样式 |
| `theme::apply` | `src/theme.rs` | 启动时把设计令牌注入 egui `Style`，统一字体/间距/控件视觉 |
| 标准控件集合 | `src/widgets.rs` | `page_header`、`primary_button`、`action_button`、`pill_button`、`progress_ring`、`tab_button`、`threat_card`、Toast、设置行等 |
| 矢量图标 | `src/icons.rs` | 代码绘制图标（盾牌、警告、闪电、时钟、星火、齿轮等） |
| 品牌图与图标纹理数据 | `src/icon_data.rs` | 内嵌 PNG、缩放加载、`load_app_icon_for_display`、`load_tray_icon`、`shield_rgba` |
| 应用外壳绘制 | `src/app/chrome.rs` | 标题栏、侧边导航、底部资源条、窗口控制与 Toast 叠加 |
| Windows 窗口调谐 | `src/windows_chrome.rs` | DWM 帧布局调谐（`ChromeTune`）与标题栏子类保护 |
| 关于窗口界面 | `src/about_dialog.rs` | 关于独占窗口/覆盖层的视觉呈现 |
| 无头 UI 测试与预览 | `src/app/ui_preview.rs`、页面同文件 `mod tests` | `egui_kittest` 真实组件驱动、snapshot/几何断言、20 状态 PNG 软件光栅化预览 |

## 内部数据流

下面的数据流图展示设计令牌、控件、图标与页面渲染之间的关系，以及测试/预览如何驱动真实组件。它像“设计规范 → 预制件 → 页面装配 → 真实渲染验证”的生产线。

```mermaid
flowchart TD
    A["theme.rs 色板/间距/圆角常量"] --> B["theme::apply 注入 egui Style"]
    B --> C["widgets.rs 标准控件"]
    D["icons.rs 矢量绘制"] --> C
    E["icon_data.rs 内嵌 PNG → RGBA / 纹理"] --> C
    C --> F["pages/* 页面渲染函数"]
    F --> G["app/chrome.rs 自绘标题栏/侧栏/资源条"]
    G --> H["App::run_ui 输出到 egui 帧"]
    I["egui_kittest Harness"] --> F
    I --> J["accesskit 查询 + 点击/按键 + 状态/几何断言"]
    K["ui_preview 软件光栅化"] --> H
    K --> L["target/ui_preview/*.png 与像素探针"]
    M["windows_chrome ChromeTune"] --> H
```

## 关键接口与扩展点

新增页面时，应复用 `page_header`、`widgets` 中的按钮/卡片/进度环与 `theme::colors` 令牌，不直接写裸色值；页面尺寸与边距遵循 `PAGE_INSET` 与既有布局模式。新增自绘可交互控件时必须：用 `allocate_painter`/`interact` 绘制并返回 `Response`；调用 `widget_info` 暴露控件类型与无障碍标签；在触屏/鼠标 hover/按下状态给出明确视觉反馈；在组件同文件写 `egui_kittest` 测试，通过 `get_by_label` 查询并点击，断言状态变化、`node.rect()` 几何或 `cursor_icon`，而不是在测试里复刻布局。

新增图标优先考虑用 `icons.rs` 的矢量绘制，确需位图时放 `icon_data.rs` 并遵循内嵌资源方式。修改主题令牌会影响所有页面与预览：应在修改后运行 `cargo test` 以及 `cargo test ui_preview -- --ignored --nocapture` 查看 20 个状态的 PNG 与探针输出，人工确认对比度和布局没有回退。Windows 自绘标题栏的改动必须单独在 Windows 上验证最大化/还原/DPI 缩放，`windows_chrome` 的调谐状态机不是跨平台可完全模拟的。

## 与其他模块的协作

`ui-kit` 被 `app` 的所有页面、设置页、关于窗口和 Toast 使用；`app/chrome.rs` 依赖 `theme`、`widgets`、`icons`、`sysmon` 的 `ResourceSample` 渲染底部资源条；`icon_data` 被 `main.rs`（窗口/托盘图标）、`app_shell.rs`（标题栏/应用图标）、`about_dialog` 使用；`windows_chrome` 被 `App::logic` 在 Windows 下调用来调谐 DWM。它不依赖业务状态机（除了读取展示用的状态字段），因此可以被 `egui_kittest` 在无窗口环境直接驱动。

## 在核心业务流程中的角色

在扫描页中，`progress_ring` 与扫描状态文本展示 `ScanPhase` 进度，`threat_card` 渲染威胁列表，弹窗按钮走 `widgets` 自绘并补齐无障碍信息；在设置页中，`tab_button` 切换 General/AI/Quarantine/Ignored/About，AI 设置使用标准输入与按钮；在 Dashboard/History/AI Audit 页中，统一的 `page_header`、卡片与状态色让不同页面保持一致；在托盘隐藏后重新显示时，`App::ensure_ui_resources` 重新加载图标纹理并由主题驱动整窗渲染。`ui_preview` 在开发流程中承担整窗视觉审查角色，帮助发现居中偏移、点阵可见度与 WCAG 对比度问题。

## 性能、测试与注意事项

主题只在启动时 `apply` 一次，页面渲染复用常量与轻量绘制，不引入图片解码热路径；`release_ui_resources` 在隐藏到托盘时清理纹理与 egui 缓存，减少常驻内存。图标矢量绘制避免多分辨率资源，PNG 仅在启动/显示时按需解码缩放。测试方面，项目约定 UI 测试无头运行、组件同文件 `mod tests`、使用真实渲染函数；禁止“复刻 UI 结构”的伪测试；禁止在 harness 中触发真实文件系统副作用（隔离、配置保存等）。自绘按钮忘记 `widget_info` 是最常见的测试失效原因，新增控件时应先写查询标签再写交互断言。

需要注意视觉变更的影响面：颜色对比度、按钮热区、页面垂直居中与不同窗口尺寸（主窗 900×600、最小 440×512、关于 480×512）都可能相互影响；`ui_preview` 的探针数字可作为回归参考，但 PNG 仍需要人工终审。Windows 自绘标题栏与 macOS 激活/缩放差异应分别在目标平台或通过对应条件编译逻辑验证，不能只依赖开发机预览。
