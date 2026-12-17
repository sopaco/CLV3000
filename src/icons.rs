//! 手绘矢量图标集：不依赖任何图标字体/emoji 渲染，用 egui::Painter 的基础图元
//! （折线、多边形、圆）直接画，保证在任何机器上样式都一致。
//!
//! 所有函数都在 `rect` 范围内按统一比例作画，`rect` 建议传正方形。

use egui::{Color32, Painter, Pos2, Rect, Shape, Stroke, Vec2, epaint::PathStroke};

fn map(rect: Rect, u: f32, v: f32) -> Pos2 {
    Pos2::new(
        rect.left() + u * rect.width(),
        rect.top() + v * rect.height(),
    )
}

fn polyline(points: &[Pos2], stroke: Stroke, closed: bool) -> Shape {
    let mut pts = points.to_vec();
    if closed {
        pts.push(points[0]);
    }
    Shape::line(pts, PathStroke::from(stroke))
}

/// 采样一段二次贝塞尔曲线（`p0` 到 `p2`，`p1` 是控制点），返回 `segments+1` 个点。
fn quad_bezier(p0: Pos2, p1: Pos2, p2: Pos2, segments: usize) -> Vec<Pos2> {
    (0..=segments)
        .map(|i| {
            let t = i as f32 / segments as f32;
            let mt = 1.0 - t;
            Pos2::new(
                mt * mt * p0.x + 2.0 * mt * t * p1.x + t * t * p2.x,
                mt * mt * p0.y + 2.0 * mt * t * p1.y + t * t * p2.y,
            )
        })
        .collect()
}

/// 盾牌轮廓的控制点：经典"盾形徽章"比例——顶部中点微微隆起，两侧圆角肩部，
/// 直落到最宽处，再平滑收窄成一个圆润的底尖，是最常见、最容易辨认的盾牌形状
/// （对标 Feather/Heroicons 的 shield 图标），刻意不做腰部凹陷之类的花活，
/// 保持简洁。6 段二次贝塞尔首尾相接、从正上方开始顺时针绕一圈，天然闭合
/// （最后一段终点等于起点）。
fn shield_outline(rect: Rect, segments_per_curve: usize) -> Vec<Pos2> {
    const CURVES: [((f32, f32), (f32, f32)); 6] = [
        ((0.70, 0.06), (0.86, 0.17)),  // 顶部中点 -> 右肩角
        ((0.90, 0.30), (0.865, 0.50)), // 右肩角 -> 右侧最宽处
        ((0.80, 0.76), (0.50, 0.95)),  // 右侧最宽处 -> 底部尖
        ((0.20, 0.76), (0.135, 0.50)), // 底部尖 -> 左侧最宽处
        ((0.10, 0.30), (0.14, 0.17)),  // 左侧最宽处 -> 左肩角
        ((0.30, 0.06), (0.50, 0.05)),  // 左肩角 -> 顶部中点
    ];

    let mut cur = map(rect, 0.50, 0.05);
    let mut pts = vec![cur];
    for &((cu, cv), (eu, ev)) in &CURVES {
        let ctrl = map(rect, cu, cv);
        let end = map(rect, eu, ev);
        pts.extend(
            quad_bezier(cur, ctrl, end, segments_per_curve)
                .into_iter()
                .skip(1),
        );
        cur = end;
    }
    pts
}

/// 盾牌轮廓。
pub fn shield(painter: &Painter, rect: Rect, stroke: Stroke, fill: Option<Color32>) {
    let pts = shield_outline(rect, 8);
    if let Some(fill) = fill {
        painter.add(Shape::convex_polygon(pts.clone(), fill, Stroke::NONE));
    }
    // 轮廓采样点首尾已经重合（闭合曲线），直接画折线就是闭合的，不用再补一段。
    painter.add(Shape::line(pts, PathStroke::from(stroke)));
}

fn path_stroke(stroke: Stroke) -> PathStroke {
    PathStroke::new(stroke.width, stroke.color)
}

/// 大圆环内的"安全"状态图形：半透明填充 + 高对比勾选，避免纯线框在大尺寸下显得空/单薄。
pub fn status_glyph_secure(painter: &Painter, rect: Rect, color: Color32) {
    const SHIELD_SCALE: f32 = 1.25;
    let shield_rect = Rect::from_center_size(rect.center(), rect.size() * SHIELD_SCALE);

    let body_fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 38);
    let outline = Stroke::new(2.2, color);
    shield(painter, shield_rect, outline, Some(body_fill));
    let check: Vec<Pos2> = [(0.30, 0.50), (0.44, 0.66), (0.74, 0.32)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    let mark = Stroke::new(3.0, Color32::from_rgb(245, 247, 250));
    painter.add(Shape::line(check, path_stroke(mark)));
}

/// 大圆环内的"风险"状态图形，风格与 [`status_glyph_secure`] 对称。
pub fn status_glyph_at_risk(painter: &Painter, rect: Rect, color: Color32) {
    let body_fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 38);
    let outline = Stroke::new(2.2, color);
    warning_triangle(painter, rect, outline, Some(body_fill));
    let mark = Stroke::new(2.8, Color32::from_rgb(245, 247, 250));
    let top = map(rect, 0.50, 0.36);
    let bottom = map(rect, 0.50, 0.60);
    painter.line_segment([top, bottom], mark);
    painter.circle_filled(map(rect, 0.50, 0.74), mark.width * 0.55, mark.color);
}

/// 警告三角形 + 感叹号，发现威胁状态用。
pub fn warning_triangle(painter: &Painter, rect: Rect, stroke: Stroke, fill: Option<Color32>) {
    let pts: Vec<Pos2> = [(0.5, 0.06), (0.94, 0.90), (0.06, 0.90)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    if let Some(fill) = fill {
        painter.add(Shape::convex_polygon(pts.clone(), fill, Stroke::NONE));
    }
    painter.add(polyline(&pts, stroke, true));

    let top = map(rect, 0.5, 0.38);
    let bottom = map(rect, 0.5, 0.62);
    painter.line_segment([top, bottom], stroke);
    painter.circle_filled(map(rect, 0.5, 0.76), stroke.width * 1.1, stroke.color);
}

/// 闪电图标。
pub fn bolt(painter: &Painter, rect: Rect, fill: Color32) {
    let pts = bolt_points(rect);
    painter.add(Shape::convex_polygon(pts, fill, Stroke::NONE));
}

/// 闪电的**描边**版本：跟 [`bolt`] 同一组顶点，只是不填充、改为 1.6px 描边。
/// 扫描页空闲态用这一版——大尺寸下填充的闪电是一坨实心蓝，描边版更透气。
pub fn bolt_outlined(painter: &Painter, rect: Rect, stroke: Stroke) {
    let pts = bolt_points(rect);
    painter.add(polyline(&pts, stroke, true));
}

fn bolt_points(rect: Rect) -> Vec<Pos2> {
    [
        (0.58, 0.02),
        (0.18, 0.56),
        (0.44, 0.56),
        (0.36, 0.98),
        (0.82, 0.40),
        (0.54, 0.40),
    ]
    .iter()
    .map(|&(u, v)| map(rect, u, v))
    .collect()
}

/// "运行中的程序"图标：一个应用窗口（外框 + 标题栏 + 标题栏上的两个小点）。
/// 扫描覆盖清单第一行用——闪电扫的就是"此刻正在跑的程序"。
pub fn process_window(painter: &Painter, rect: Rect, stroke: Stroke) {
    let frame: Vec<Pos2> = [(0.12, 0.18), (0.88, 0.18), (0.88, 0.82), (0.12, 0.82)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    painter.add(polyline(&frame, stroke, true));
    // 标题栏分隔线。
    painter.line_segment([map(rect, 0.12, 0.38), map(rect, 0.88, 0.38)], stroke);
    // 标题栏左侧两个小点（左右对称，保持视觉重心居中）。
    for u in [0.22, 0.32] {
        painter.circle_filled(map(rect, u, 0.28), stroke.width * 0.85, stroke.color);
    }
}

/// "已加载的库/驱动"图标：芯片——中央方形 + 两侧各三根引脚（左右对称）。
pub fn library_chip(painter: &Painter, rect: Rect, stroke: Stroke) {
    let body: Vec<Pos2> = [(0.26, 0.28), (0.74, 0.28), (0.74, 0.72), (0.26, 0.72)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    painter.add(polyline(&body, stroke, true));
    // 两侧引脚：v = 0.38 / 0.50 / 0.62 三个高度，左右对称。
    for v in [0.38, 0.50, 0.62] {
        painter.line_segment([map(rect, 0.10, v), map(rect, 0.26, v)], stroke);
        painter.line_segment([map(rect, 0.74, v), map(rect, 0.90, v)], stroke);
    }
}

/// "硬盘/磁盘"图标：圆角外框 + 中间的盘片横线 + 中心小圆。全盘扫描覆盖
/// 清单用——表达"磁盘上的文件"。
pub fn disk(painter: &Painter, rect: Rect, stroke: Stroke) {
    let frame: Vec<Pos2> = [(0.14, 0.24), (0.86, 0.24), (0.86, 0.76), (0.14, 0.76)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    painter.add(polyline(&frame, stroke, true));
    painter.line_segment([map(rect, 0.30, 0.50), map(rect, 0.70, 0.50)], stroke);
    painter.circle_filled(map(rect, 0.50, 0.50), stroke.width * 0.9, stroke.color);
}

fn ellipse_points(center: Pos2, rx: f32, ry: f32, segments: usize) -> Vec<Pos2> {
    (0..=segments)
        .map(|i| {
            let t = i as f32 / segments as f32 * std::f32::consts::TAU;
            Pos2::new(center.x + rx * t.cos(), center.y + ry * t.sin())
        })
        .collect()
}

/// "数据库"图标：叠起来的圆柱体，代表病毒库。
pub fn database(painter: &Painter, rect: Rect, stroke: Stroke) {
    let cx = rect.center().x;
    let rx = rect.width() * 0.40;
    let ry = rect.height() * 0.12;
    // 上下留白对称，不然整个图标看起来会偏下，跟旁边的文字/图标对不齐。
    let top_y = rect.top() + rect.height() * 0.14;
    let bottom_y = rect.bottom() - rect.height() * 0.14;

    let top_center = Pos2::new(cx, top_y);
    let bottom_center = Pos2::new(cx, bottom_y);

    painter.add(Shape::closed_line(
        ellipse_points(top_center, rx, ry, 24),
        stroke,
    ));
    // 中间一条"腰线"，暗示是叠起来的圆柱体。
    let mid_center = Pos2::new(cx, (top_y + bottom_y) / 2.0);
    let mid_arc: Vec<Pos2> = ellipse_points(mid_center, rx, ry, 24)
        .into_iter()
        .filter(|p| p.y >= mid_center.y)
        .collect();
    painter.add(polyline(&mid_arc, stroke, false));
    let bottom_arc: Vec<Pos2> = ellipse_points(bottom_center, rx, ry, 24)
        .into_iter()
        .filter(|p| p.y >= bottom_center.y)
        .collect();
    painter.add(polyline(&bottom_arc, stroke, false));
    painter.line_segment(
        [
            Pos2::new(cx - rx, top_y),
            Pos2::new(cx - rx, bottom_center.y),
        ],
        stroke,
    );
    painter.line_segment(
        [
            Pos2::new(cx + rx, top_y),
            Pos2::new(cx + rx, bottom_center.y),
        ],
        stroke,
    );
}

/// "加号"：路径列表的「+」按钮。自绘而不是用字体里的 `+`/`−`——这两个符号在
/// 部分精简字体里会缺字形，渲染成豆腐块。
pub fn plus(painter: &Painter, rect: Rect, stroke: Stroke) {
    let c = rect.center();
    painter.line_segment(
        [Pos2::new(c.x, rect.top()), Pos2::new(c.x, rect.bottom())],
        stroke,
    );
    painter.line_segment(
        [Pos2::new(rect.left(), c.y), Pos2::new(rect.right(), c.y)],
        stroke,
    );
}

/// "减号"：路径列表每行末尾的「−」按钮。
pub fn minus(painter: &Painter, rect: Rect, stroke: Stroke) {
    let c = rect.center();
    painter.line_segment(
        [Pos2::new(rect.left(), c.y), Pos2::new(rect.right(), c.y)],
        stroke,
    );
}

/// "历史/时间"图标：圆表盘 + 时针分针，表达"过往的扫描记录"。
/// 侧边栏比 `database`（病毒库）更需要区分度，别两个入口一个图标。
pub fn clock(painter: &Painter, rect: Rect, stroke: Stroke) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.38;
    painter.circle_stroke(c, r, stroke);
    // 分针指正上方、时针偏右下（约 5 点），比"两根针都朝上"更明确是钟表。
    painter.line_segment([c, Pos2::new(c.x, c.y - r * 0.62)], stroke);
    painter.line_segment([c, Pos2::new(c.x + r * 0.45, c.y + r * 0.26)], stroke);
}

/// 电脑图标：显示器外框 + 内屏 + 支架，正方形画布内对称，表达"整机/全盘扫描"。
pub fn computer(painter: &Painter, rect: Rect, stroke: Stroke) {
    let bezel: Vec<Pos2> = [(0.18, 0.14), (0.82, 0.14), (0.82, 0.56), (0.18, 0.56)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    painter.add(polyline(&bezel, stroke, true));

    let screen: Vec<Pos2> = [(0.26, 0.22), (0.74, 0.22), (0.74, 0.48), (0.26, 0.48)]
        .iter()
        .map(|&(u, v)| map(rect, u, v))
        .collect();
    painter.add(polyline(&screen, stroke, true));

    painter.line_segment([map(rect, 0.50, 0.56), map(rect, 0.50, 0.68)], stroke);
    painter.line_segment([map(rect, 0.34, 0.74), map(rect, 0.66, 0.74)], stroke);
}

/// "文件夹"图标：线框风格，前片比后片矮一点，暗示"翻盖"的立体感。"打开所在
/// 文件夹"按钮用。
pub fn folder(painter: &Painter, rect: Rect, stroke: Stroke) {
    let pts: Vec<Pos2> = [
        (0.10, 0.24),
        (0.10, 0.20),
        (0.36, 0.20),
        (0.46, 0.34),
        (0.90, 0.34),
        (0.90, 0.80),
        (0.10, 0.80),
    ]
    .iter()
    .map(|&(u, v)| map(rect, u, v))
    .collect();
    painter.add(polyline(&pts, stroke, true));
}

/// 齿轮图标：一个圆环 + 圆周若干短齿 + 中心一个小圆，侧栏"设置"入口用。风格跟
/// `database`/`folder` 一致（描边为主），齿的数量/长度取一个视觉上不空、不挤的
/// 中间值（8 颗，比手表齿轮稀疏但比时钟指示密，正方形画布内旋转对称）。
pub fn gear(painter: &Painter, rect: Rect, stroke: Stroke) {
    let center = rect.center();
    let ring_r = rect.width() * 0.30;
    painter.circle_stroke(center, ring_r, stroke);
    painter.circle_stroke(center, rect.width() * 0.10, stroke);

    const TEETH: usize = 8;
    let tooth_len = rect.width() * 0.14;
    for i in 0..TEETH {
        let angle = std::f32::consts::TAU * i as f32 / TEETH as f32;
        let (sin, cos) = angle.sin_cos();
        let inner = center + Vec2::new(cos, sin) * ring_r;
        let outer = center + Vec2::new(cos, sin) * (ring_r + tooth_len);
        painter.line_segment([inner, outer], stroke);
    }
}

/// 地球/网络图标：外圆 + 中央经线 + 两条纬线，侧栏 "SecureNet"（DNS 安全
/// 浏览）入口用。用采样折线画经线，避免依赖字体或 emoji。
pub fn globe(painter: &Painter, rect: Rect, stroke: Stroke) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.40;
    painter.circle_stroke(c, r, stroke);

    // 赤道
    painter.line_segment([Pos2::new(c.x - r, c.y), Pos2::new(c.x + r, c.y)], stroke);

    // 中央经线：一个竖着的椭圆（用参数方程采样）。
    let pts: Vec<Pos2> = (0..=48)
        .map(|i| {
            let t = std::f32::consts::TAU * i as f32 / 48.0;
            Pos2::new(c.x + r * 0.48 * t.sin(), c.y - r * t.cos())
        })
        .collect();
    painter.add(Shape::line(pts, PathStroke::from(stroke)));

    // 两条纬线：圆内的水平弦。
    for dy in [-0.5_f32, 0.5] {
        let y = c.y + r * dy;
        let half = (r * r - (r * dy) * (r * dy)).sqrt();
        painter.line_segment([Pos2::new(c.x - half, y), Pos2::new(c.x + half, y)], stroke);
    }
}

/// 标题栏"最小化"按钮图标：一条横线。
pub fn minimize(painter: &Painter, rect: Rect, stroke: Stroke) {
    painter.line_segment([map(rect, 0.2, 0.5), map(rect, 0.8, 0.5)], stroke);
}

/// 标题栏"最大化"按钮图标：一个空心方框。
///
/// 方框本身只有 ~8px 宽，套用 3px 圆角会圆到看起来像个圆圈，和最小化横线、
/// 关闭叉号放在一起像"单选按钮"。窗口控制图标保持锐利小圆角。
pub fn maximize(painter: &Painter, rect: Rect, stroke: Stroke) {
    let r = Rect::from_min_max(map(rect, 0.24, 0.24), map(rect, 0.76, 0.76));
    painter.rect_stroke(
        r,
        egui::CornerRadius::same(1),
        stroke,
        egui::epaint::StrokeKind::Inside,
    );
}

/// 标题栏"还原"按钮图标：两个错位的方框。
pub fn restore(painter: &Painter, rect: Rect, stroke: Stroke) {
    let back = Rect::from_min_max(map(rect, 0.34, 0.2), map(rect, 0.8, 0.66));
    let front = Rect::from_min_max(map(rect, 0.2, 0.34), map(rect, 0.66, 0.8));
    painter.rect_stroke(
        back,
        egui::CornerRadius::same(1),
        stroke,
        egui::epaint::StrokeKind::Inside,
    );
    painter.rect_stroke(
        front,
        egui::CornerRadius::same(1),
        stroke,
        egui::epaint::StrokeKind::Inside,
    );
}

/// 标题栏"关闭"按钮图标：一个 X。
pub fn close(painter: &Painter, rect: Rect, stroke: Stroke) {
    painter.line_segment([map(rect, 0.2, 0.2), map(rect, 0.8, 0.8)], stroke);
    painter.line_segment([map(rect, 0.8, 0.2), map(rect, 0.2, 0.8)], stroke);
}

/// AI 审计图标：四角星（sparkle）。四角星比"大脑/机器人"更容易在小尺寸下
/// 保持可辨识，也和现有线性图标的笔画重量一致。
pub fn spark(painter: &Painter, rect: Rect, stroke: Stroke) {
    let center = rect.center();
    let radius = rect.width().min(rect.height()) * 0.5;
    let inner = radius * 0.24;
    let points = [
        Pos2::new(center.x, center.y - radius),
        Pos2::new(center.x + inner, center.y - inner),
        Pos2::new(center.x + radius, center.y),
        Pos2::new(center.x + inner, center.y + inner),
        Pos2::new(center.x, center.y + radius),
        Pos2::new(center.x - inner, center.y + inner),
        Pos2::new(center.x - radius, center.y),
        Pos2::new(center.x - inner, center.y - inner),
    ];
    painter.add(polyline(&points, stroke, true));
}
