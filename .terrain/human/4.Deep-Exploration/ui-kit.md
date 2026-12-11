# UI 设计系统领域（ui-kit）

**模块路径**：`src/widgets.rs`、`src/theme.rs`、`src/icons.rs`、`src/icon_data.rs`
**生成日期**：2026-12-11

---

## 概述

ui-kit 是 CLV3000 的「视觉语言」。egui 默认控件能用，但拼出来的东西更像一个调试面板：灰底、方角、按钮没有主次、进度条是一条细线。这个模块把深色配色、圆角刻度、字体层级收敛成一组 token，再提供一批自绘组件（主按钮、卡片、进度环、开关行、统计块）和矢量图标，让应用看起来像一个成品桌面安全产品，而不是「Rust 练手项目」。

它同时承担两个不太「视觉」的职责。第一是**可访问性**：自绘控件不会自动进入 accesskit 树，必须补 `widget_info`，否则屏幕阅读器读不出、`egui_kittest` 也查不到。第二是**测试稳定性**：token 与组件集中后，UI 回归只需要断言「状态/几何/语义」，而不是对每个页面截一张图再人眼比对。

这个模块的边界是「只提供零件，不决定页面布局」。页面怎么排、卡片放几个、什么时候用红色，是页面的决定；ui-kit 保证「红色有语义、圆角只有三档、主按钮一定是实底白字」。这种分工让视觉调整可以集中做，而不会在十几个页面里各改一遍。

---

## 核心功能点

1. **三层背景与语义色板**——`theme::colors`（`src/theme.rs`）定义 `BG_SIDEBAR`/`BG_TITLEBAR`/`BG_APP`/`BG_CARD`/`BORDER` 五层结构色，以及 `ACCENT_BLUE`、`ACCENT_ACTION`、`GREEN`、`AMBER`、`RED`、`RED_ACTION`、`TEXT_PRIMARY`/`SECONDARY`/`MUTED` 等语义色。颜色不是随手取的：主操作实底 `ACCENT_ACTION` 比亮蓝深一档，是为了让白字达到 WCAG AA 的 4.5:1；`RED_ACTION` 同理。

2. **三档圆角刻度**——`theme::radius` 的 `SM`/`MD`/`LG` 分别是 3/4/6px，弹窗头部单独用 `HEADER`（上圆角比外框小 1px）。早期有十几种圆角值，后来收敛到三档又整体收紧，理由是「企业安全工具应该干练，靠层次和留白而不是圆润度表达结构」。

3. **全局样式注入**——`theme::apply` 设置 spacing、字体、控件视觉、`panel_fill` 与文本色；页面不需要自己设样式，避免「这个按钮在 A 页和 B 页长得不一样」。

4. **自绘组件库**——`src/widgets.rs` 提供 `page_header`、`primary_button`（及带名/带尺寸变体）、`toggle_chip`、`stat_card`、`toggle_setting_row`、`coverage_card`、`progress_ring`、`stat_pill` 等。所有可交互的自绘控件都补 `widget_info`，保证 kittest 与读屏器可用。

5. **矢量图标**——`src/icons.rs` 用 `egui::Painter` 直接画盾牌、警告三角、闪电、进程窗口、库芯片、磁盘、数据库、时钟、文件夹、齿轮、地球，以及最小化/最大化/关闭。矢量绘制保证任意 DPI 下清晰，不依赖位图资源。

6. **PNG 图标与纹理**——`src/icon_data.rs` 负责应用图标/窗口图标的解码、按 `pixels_per_point` 缩放、上传为纹理（`app_icon_texture`），以及在没有资源时生成盾牌占位图（`shield_rgba`）。

7. **明确的布局常量**——`PAGE_INSET = 24.0`、`RESOURCE_BAR_HEIGHT = 50.0` 等常量把「页面左右留白」「底栏高度」固定下来，避免每个页面各写一个数字导致视觉跳动。

---

## 关键组件

ui-kit 的组件数量多，但可以按「token → 组件 → 图标」三层理解。下表只列最常被页面直接使用的入口；具体按钮的变体（named/sized）在同文件内，不单独展开。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `theme::colors` | `src/theme.rs` | 背景/边框/强调/状态/文本色 token |
| `theme::radius` | `src/theme.rs` | 三档圆角与弹窗头部圆角 |
| `theme::apply` / `accent_for` | `src/theme.rs` | 全局样式注入；按 CPU/内存占用选强调色 |
| `page_header` | `src/widgets.rs` | 页面标题 + 图标 + 副标题 + 右侧动作区 |
| `primary_button` / `primary_button_named` | `src/widgets.rs` | 页面唯一主操作（实底白字） |
| `toggle_chip` / `toggle_checkbox` / `toggle_setting_row` | `src/widgets.rs` | 选中态芯片、开关、设置行 |
| `stat_card` / `stat_pill` / `coverage_card` | `src/widgets.rs` | 统计块、胶囊数值、覆盖范围卡片 |
| `progress_ring` | `src/widgets.rs` | 环形进度（扫描页核心视觉） |
| `shield` / `warning_triangle` / `bolt` | `src/icons.rs` | 语义图标（安全、风险、闪电扫描） |
| `app_icon_texture` / `load_tray_icon` | `src/icon_data.rs` | PNG 解码、缩放、纹理上传、占位盾牌 |

---

## 内部数据流

```mermaid
flowchart TD
    A["theme::colors / radius 常量"] --> B["theme::apply<br/>生成 egui Style"]
    B --> C["widgets 组件"]
    C --> D["页面渲染函数"]
    E["icons 矢量绘制"] --> D
    F["icon_data PNG → 纹理"] --> D
    D --> G["accesskit 树<br/>widget_info"]
    G --> H["egui_kittest 查询/点击"]
    G --> I["屏幕阅读器"]
```

**关键步骤说明**：

1. `theme::apply` 在应用启动时调用一次，设置 `Visuals::dark()` 的 `panel_fill`、文本色、圆角与 spacing；页面不再各自 `ui.style_mut()`，避免样式漂移。
2. 组件通过 `ui.allocate_painter` / `ui.allocate_response` 自绘，然后调用 `resp.widget_info(...)` 把「这是什么控件、叫什么名字、是否选中」告诉 accesskit。没有这一步，kittest 的 `get_by_label` 找不到按钮。
3. 图标全部用 `Painter` 画线/填充，尺寸由传入 `Rect` 决定；`icon_data` 只处理位图资源（应用图标、窗口图标），两者互不依赖。

---

## 关键接口与扩展点

**新增颜色/圆角**：先问「能不能用现有语义色」。确实需要新 token 时加进 `colors`/`radius`，并写清用途与对比度约束（例如「这个色只用于图形描边，不用于小字」）。不要在页面里写 `Color32::from_rgb(...)` 字面量——那是视觉漂移的起点。

**新增自绘组件**：遵循同一套骨架——`allocate_painter` 画视觉、`ui.interact` 拿响应、`resp.widget_info` 补语义、hover/active 状态用 token 而不是硬编码。若组件可点击，必须能被 kittest 按 label 查到；命名要避免与现有控件撞名（多匹配会让测试 panic）。

**新增图标**：在 `icons.rs` 里用 `Painter` 实现，保持线宽/端点风格一致；不要引入 SVG 解析依赖。图标是装饰性的，若要参与语义（例如「风险」图标），应同时提供文本标签，不能只靠颜色/形状传达信息。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| app | 被依赖 | `widgets::*`、`theme::apply`、`icons::*` | 所有页面与外壳共享同一套零件 |
| app / chrome | 被依赖 | `PAGE_INSET`、`RESOURCE_BAR_HEIGHT` | 自绘标题栏、侧栏、底栏的布局常量 |
| egui_kittest（测试） | 被依赖 | `widget_info` + accesskit | 无头查询、点击、几何断言 |
| icon_data / assets | 依赖 | PNG 资源 | 应用/窗口图标；缺失时用盾牌占位 |

---

## 跨模块协作场景

**在「扫描页」中**：`progress_ring` 显示当前阶段进度，`stat_card`/`stat_pill` 展示扫描数、威胁数、耗时；威胁列表用状态色区分「已隔离/待处理/忽略」。所有这些都只读状态机给出的值，不在渲染时重新计算。

**在「病毒库页」中**：`coverage_card` 展示当前库档位覆盖了哪些签名；`primary_button` 是「Update Database」这类页面唯一主操作；版本号用 `TEXT_MUTED`，保证信息层级清楚但不抢主操作。

**在「设置页」中**：`toggle_setting_row` 把「标题 + 说明 + 开关」做成一行，避免每个设置都手写布局；路径列表用统一的 `+`/`−` 动作按钮，宽度由 `action_button_width` 计算，保证不同文案的按钮对齐。

**在「UI 回归测试」中**：`egui_kittest` 通过 `get_by_label("Close")` 找到自绘按钮并点击，断言状态变化或几何位置；`ui_preview` 则在 CPU 上光栅化整窗，输出 PNG 供人眼终审。两者都依赖 `widget_info` 与稳定的 token。

---

## 性能考量

egui 是立即模式，每帧都会重新执行绘制代码，因此「少分配、少测量」比「缓存纹理」更重要。组件里大量使用固定常量与 `Painter` 直接绘制，避免每帧创建临时 `Vec`/字符串；文本测量（`measure_text_width`）只在需要精确布局时调用，不做全页预排版。

图标用矢量绘制而不是预渲染纹理，代价是每帧多几次路径绘制，收益是任意 DPI 清晰、无资源加载失败。对桌面应用来说这个取舍很划算。

## 实现亮点

**颜色是「对比度约束」而不是「审美偏好」。** 主操作色、危险动作色、弱化文字色都经过 WCAG 对比度计算：白字在 `ACCENT_ACTION` 上 ≥4.5:1，`TEXT_MUTED` 对卡片底 ≥4.5:1。注释里直接写了「旧值只有 2.9:1/3.0:1」——这让后来者知道为什么不能随手调亮/调暗。

**圆角从十几种收敛到三档，是一次「减法」设计。** 早期每个组件按感觉取 4/6/8/10/12，整体看起来圆钝且不一致；现在 3/4/6 的刻度让界面更干练，也让「这个圆角该用哪档」不再需要讨论。

**自绘控件补 `widget_info` 是硬性规范。** 项目在 AGENTS.md 里明确写了这条：不补就无法被 kittest 查询，也无法被屏幕阅读器识别。把可测试性与可访问性绑在同一实现上，比事后补测试更可靠。
