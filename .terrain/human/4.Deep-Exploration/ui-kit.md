# UI Kit Domain

**Module path:** `src/theme.rs`, `src/widgets.rs`, `src/icons.rs`, `src/icon_data.rs`
**Generated:** 2026-12-13

---

## Overview

This module is the visual language of CLV3000. It defines the color palette, spacing and
radius tokens, the reusable widgets that pages compose, and the hand-drawn vector icons and
embedded brand images. Its purpose is to keep page code declarative: a page should say "draw a
primary button" or "draw a threat card", not re-implement the geometry of a rounded focus ring.

The module is a thin layer over egui, but it is not a general-purpose design system. It encodes
the specific decisions this product needed: a dark, calm palette; a borderless window with a
hand-drawn title bar; an accent that shifts with CPU and memory pressure; and custom-drawn
controls that still register with the accessibility tree.

That last point is the module's most important implementation rule. egui does not
automatically expose painted widgets to accesskit, so any control built with
`ui.allocate_painter` must call `resp.widget_info(...)`. Without it, the control is invisible
to screen readers and to the `egui_kittest` harness, which means it cannot be tested.

---

## Core Features

1. **Theme application** — `theme::apply` installs fonts, spacing, rounding and colors.
2. **Accent mapping** — `accent_for` shifts the accent color as resource usage rises.
3. **Reusable widgets** — cards, buttons, toggles, tabs, rings, pills, dividers, toasts.
4. **Threat presentation** — `threat_card` renders a detection with its actions.
5. **Hand-drawn icons** — vector icons that scale without image assets.
6. **Embedded brand images** — PNG icons decoded at startup via the `image` crate.
7. **Accessibility hooks** — `widget_info` on every custom interactive control.

---

## Key Components

The table groups tokens, widgets and assets. The widget names are the vocabulary pages use, so
this is effectively the UI's API surface.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `theme::apply` | `src/theme.rs` | Install the visual theme into an egui context |
| `accent_for` | `src/theme.rs` | Map resource usage to an accent color |
| color and radius tokens | `src/theme.rs` | Shared palette and geometry constants |
| `progress_ring` | `src/widgets.rs` | Circular scan progress indicator |
| `stat_card` / `coverage_card` | `src/widgets.rs` | Dashboard summary cards |
| `primary_button` / `ghost_button` | `src/widgets.rs` | Action buttons with consistent sizing |
| `toggle_chip` / `tab_button` | `src/widgets.rs` | Selection controls |
| `threat_card` / `ThreatAction` | `src/widgets.rs` | Detection row with actions |
| `show_toasts` / `Toast` | `src/widgets.rs` | Transient notifications |
| icon painters | `src/icons.rs` | Vector glyphs for navigation and status |
| embedded icons | `src/icon_data.rs` | Decoded PNG brand assets |

`ThreatAction` is a small enum returned by `threat_card` so the page can react without
inspecting widget internals. It is a good example of the module's approach: widgets return
intent, and pages decide what to do with it.

---

## Internal Data Flow

The kit is mostly a set of pure drawing functions. The flow is: theme is applied once, a page
calls widgets, a widget returns a response or an action, and the page updates state.

```mermaid
flowchart TD
    A["main applies theme<br/>theme::apply"] --> B["page renderer"]
    B --> C["widgets::*<br/>allocate_painter + interact"]
    C --> D["resp.widget_info<br/>accesskit registration"]
    C --> E{"user interaction?"}
    E -->|click| F["return action<br/>ThreatAction / bool"]
    E -->|hover| G["draw hover state"]
    F --> H["page mutates AppCore"]
    C --> I["icons::paint_*<br/>vector glyph"]
    B --> J["show_toasts<br/>Toast list"]
```

**Key steps.**

1. `theme::apply` runs once after the egui context exists, installing fonts, spacing and the
   dark palette.
2. A page calls a widget function. Custom widgets allocate a painter region and interact
   manually.
3. Every interactive custom widget calls `widget_info` so it appears in the accessibility tree.
4. Hover and focus states are drawn from the response, not guessed.
5. The widget returns a small value (bool, enum, or response) that the page uses to update
   state.

---

## Key Interfaces and Extension Points

Widgets are free functions that take `&mut Ui` and return a response or a small action enum.
There is no widget trait, no builder pattern and no theme object passed around; the theme is
global to the egui context.

- **Adding a widget**: write a function in `widgets.rs`, use tokens from `theme.rs`, and call
  `widget_info` if it is custom-drawn. Return an action rather than exposing internal state.
- **Adding a color**: add a token in `theme.rs` and use it; do not hard-code a color in a page.
- **Adding an icon**: prefer `icons.rs` vector drawing; use `icon_data.rs` only for brand
  images that cannot be vectorized.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| GUI application | depended on by | all widget functions | Pages compose the kit |
| Theme | internal | `accent_for`, tokens | Global to the context |
| Testing | depended on by | `widget_info` | kittest queries the accesskit tree |

The kit depends only on egui and the `image` crate. It has no knowledge of CLV3000's domain
types except `Threat`-shaped strings passed into `threat_card`.

---

## Cross-Module Collaboration Scenarios

**In the Scan Page workflow**, the page uses `progress_ring` for progress, `threat_card` for
each detection, and `show_toasts` for outcomes. The kit returns `ThreatAction` values that the
page maps to quarantine or ignore operations.

**In the Settings workflow**, `toggle_chip`, `tab_button` and `toggle_setting_row` provide the
controls. Because each registers `widget_info`, the settings page can be driven entirely by
`egui_kittest` through accessible labels.

**In the Dashboard workflow**, `stat_card` and `coverage_card` summarize scan coverage and
resource usage. The accent color comes from `accent_for`, so the page does not choose colors
directly.

---

## Performance Considerations

Widgets are cheap by construction: they measure text once, reuse cached sizes where possible,
and avoid per-frame allocations in hot paths such as the threat list. `truncate_middle_to_px`
shortens long paths at draw time rather than storing a shortened copy, so the model stays
complete. `show_toasts` draws a small bounded list and relies on the caller to expire entries.

The icon strategy is also a performance choice. Vector icons are drawn from paths and scale
without loading multiple raster sizes, while the two brand images are decoded once at startup
and stored in `icon_data`.

---

## Implementation Highlights

- **Accessibility first.** `widget_info` on every custom control is what makes the UI both
  screen-reader-accessible and testable; it is the module's most important invariant.
- **Action-returning widgets.** `threat_card` returning `ThreatAction` keeps policy in the page
  and presentation in the kit.
- **Global theme, local tokens.** A single `theme::apply` avoids threading a theme object
  through every function while still centralizing colors.
- **Middle truncation.** Paths are shortened in the middle, preserving both the root and the
  filename, which is what makes a long path recognizable.
- **No raster asset sprawl.** Vector icons keep the binary small and crisp at any scale.
