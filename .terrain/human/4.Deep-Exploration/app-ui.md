# GUI Application Domain

**Module path:** `src/app/`, `src/system_info.rs`, `src/about_dialog.rs`
**Generated:** 2026-12-13

---

## Overview

This module is the desktop window: it draws the dashboard, scan page, history, SecureNet
and virus-database pages, and it holds every piece of cross-frame UI state. Its job is to
turn agent events into pixels and user clicks into agent requests — nothing more. It does
not spawn ClamAV, it does not move quarantined files directly, and it does not own the
real-time watcher.

That restraint is the module's defining property. The GUI is allowed to be wrong about the
world for a few hundred milliseconds, because the agent is the source of truth and will
send a correcting event. Keeping the UI stateless with respect to the scanner is what lets
the window close without affecting protection and what makes the UI unit-testable without a
running engine.

The module is organized as an `App` shell (`app_shell.rs`) around an `AppCore` state
container (`core/mod.rs`), with page renderers in `pages/` and a settings page in
`settings.rs`. The borderless title bar, navigation rail and CPU/memory strip live in
`chrome.rs`.

---

## Core Features

1. **Page rendering and navigation** — `Page` selects among Dashboard, Scan, Virus
   Database, AI Audit, SecureNet and History; `run_ui` draws the chrome and delegates to the
   page renderer.
2. **Event dispatch** — `App::poll_background` drains `AgentEvent`s from the subscription
   channel and applies them to `AppCore`, scheduling a repaint only when something changed.
3. **Scan state machine** — `ScanPageState` and `ScanPhase` model idle, enumerating,
   scanning, paused and done. `apply_scan_event` is a pure function, which is why the scan
   UI can be tested without a window or an engine.
4. **Settings with six tabs** — `SettingsTab::{Quarantine, Ignored, General, Ai, Realtime, About}`
   edit `AppConfig`, launch folder pickers, and confirm quarantine restore/delete actions.
   The AI tab edits endpoint settings in a draft with an explicit Save and a "Test connection"
   probe; the last tab is read-only: application and ClamAV versions, system specifications and
   project links, with the whole brand card and each link row opening a URL.
5. **AI Audit page** — `ai_audit_page` renders run/cancel controls, a spinner progress card with
   an expandable activity timeline of tool/reasoning steps, and severity-ordered finding cards;
   reports display coverage notes, and a configuration guide appears when no endpoint is set,
   with a confirmation modal before any quarantine, delete or ignore action.
6. **Forwarded-request handling** — `app/events.rs` consumes `--scan-path` requests pushed
   by the single-instance socket and opens the scan page for that target.
7. **Realtime mirroring** — the GUI renders `RealtimeSnapshot` values but never owns the
   root watcher; `RealtimeView` is a read-only façade.

---

## Key Components

The components below separate "what the window is" from "what each page knows". The shell
owns lifecycle and layout; the core owns state; the pages are mostly pure drawing functions
that mutate the slice of state they are handed.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `App` | `src/app/app_shell.rs` | Assembles core, chrome and pages; implements `eframe::App`; runs `run_logic`/`run_ui` |
| `AppCore` | `src/app/core/mod.rs` | Holds per-page state, drains agent events, applies config changes |
| `Page` | `src/app/core/mod.rs` | Enum selecting the active page |
| `ScanPageState` / `ScanPhase` | `src/app/core/scan_state.rs` | Scan state machine and progress model |
| `apply_scan_event` | `src/app/core/scan_state.rs` | Pure reducer from `ScanEvent` to UI state |
| `SettingsState` / `SettingsTab` | `src/app/core/settings_state.rs` | Settings tab selection, pending picker, confirmation dialog |
| `RealtimeView` | `src/realtime_view.rs` | Read-only snapshot of real-time status for display |
| `AiAuditState` / `FindingAction` | `src/app/core/ai.rs` | AI page progress/report state, activity timeline and confirmed dispositions |
| `dashboard_page` | `src/app/pages/dashboard.rs` | Hero status, quick/full scan actions, recent activity |
| `ai_audit_page` / `ai_audit_ui` | `src/app/pages/ai_audit.rs` | Run/cancel, spinner + expandable activity timeline, finding cards, coverage notes, guide and confirmation dialogs |
| `scan_page` | `src/app/pages/scan.rs` | Progress ring, threat list, auto-handled summary, threat modal |
| `history_page` | `src/app/pages/history.rs` | Scan and real-time detection history tabs |
| `chrome` | `src/app/chrome.rs` | Borderless title bar, nav rail (including the AI Audit spark icon), resource strip, resize grips, clickable version label that jumps to Settings → About |
| `settings_page` / `ai_tab` | `src/app/settings.rs` | General, AI, Realtime, Quarantine, Ignored and About tabs |
| `SystemInfo` / `cached` | `src/system_info.rs` | Once-per-process OS, CPU, memory and disk summary for the About tab |

The separation is intentional: a page function takes `&mut App` and draws, but the state
transitions it triggers go through `AppCore` methods so that the same logic can be exercised
by tests. `apply_scan_event` in particular exists because the most bug-prone part of a scan
UI is the transition between enumerating and scanning, and that transition is much easier
to test as a reducer than through simulated clicks.

---

## Internal Data Flow

The flow is a loop: the agent pushes events, the core reduces them, the shell decides
whether a repaint is needed, and the page draws the new state. User actions travel the
opposite direction as requests.

```mermaid
flowchart TD
    A["Agent subscription thread<br/>agent_client::subscribe"] --> B["mpsc Receiver of AgentEvent"]
    B --> C["App::poll_background<br/>app_shell.rs"]
    C --> D["AppCore::apply_agent_event<br/>core/mod.rs"]
    D --> E["ScanPageState / history / realtime view"]
    E --> F["wakeup::wake"]
    F --> G["egui repaint"]
    G --> H["run_ui -> page renderer"]
    H --> I["user action"]
    I --> J["agent_client::request_*"]
    J --> A
```

**Key steps.**

1. The subscription thread (`agent_client::subscribe`) owns a long-lived socket and forwards
   decoded `AgentEvent`s into a channel.
2. `poll_background` (`src/app/app_shell.rs`) drains the channel without blocking; if it
   sees `Disconnected`, it shows the agent as unavailable rather than freezing.
3. `AppCore` applies the event. Scan events go through `apply_scan_event`; `ConfigChanged`
   triggers a reload of `config.toml` so the GUI does not overwrite the agent's fresh
   writes.
4. `wakeup::wake` schedules a repaint. The GUI does not render at 60 fps when idle; it
   renders when something actually changed.
5. `run_ui` draws chrome and the selected page, which may enqueue a request back to the
   agent.

---

## Key Interfaces and Extension Points

The GUI's extension points are deliberately narrow. New pages are added by extending the
`Page` enum and adding a renderer; new settings are added by extending `AppConfig` and a
settings tab; new agent interactions are added by extending `Request`/`AgentEvent` rather
than by reaching into a module.

- **Adding a page**: add a `Page` variant, a field on `AppCore`, a match arm in `run_ui`,
  and a `pages/<name>.rs` renderer. The nav rail in `chrome.rs` reads the same enum.
- **Adding a setting**: add a field with `#[serde(default)]` to `AppConfig`, a control in
  `settings.rs`, and (if the agent must react) a field in `RealtimeOptions` or
  `ScanOptions`.
- **Adding an event**: add a variant to `AgentEvent`, handle it in
  `AppCore::apply_agent_event`, and send it from the agent. The GUI will ignore unknown
  variants only if the enum is made non-exhaustive, which it currently is not — a
  deliberate choice so both sides must be updated together.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depends on | `agent_client::{send, subscribe, request_scan}` over `agent.sock` | All ClamAV work is delegated |
| Real-time protection | depends on | `RealtimeView`, `RealtimeSnapshot` | Read-only mirror; no direct root control |
| Config & paths | depends on | `AppConfig::load/save`, `paths::*` | GUI saves user intent; agent saves history |
| Quarantine | depends on | `quarantine_file`, `restore_file`, `delete_permanently` | Settings page invokes these |
| SecureNet | depends on | `securenet` status/apply via pkexec | Page owns its own state machine |
| AI audit | depends on | `agent_client::{start_ai_audit, cancel_ai_audit, probe_ai}`, `clv3000_security_use` report types | Renders audit progress/findings; confirmed actions reuse `quarantine` and `AppConfig::update` |
| ClamAV integration | depends on | `system_setup::CommandPlan` for install prompts | Install runs on a worker thread |
| UI kit | depends on | `widgets::*`, `theme::apply`, `icons::*` | All drawing primitives |
| Desktop integration | depends on | `sysmon`, `wakeup`, `folder_picker`, `notify` | Resource strip and pickers |

The GUI is a leaf in the dependency graph: nothing depends on it except `main.rs`. That is
the structural reason it can be replaced or closed without touching the protection path.

---

## Cross-Module Collaboration Scenarios

**In the Quick Scan workflow**, the GUI is the initiator and the renderer. It calls
`agent_client::request_scan` when the user clicks Start, then reduces incoming
`AgentEvent::Scan` values through `apply_scan_event`. On `ScanFinished` it renders the
`ScanOutcome`, including the `auto_handled` count, so a scan that auto-quarantined a threat
does not display "no threats found".

**In the Enable Real-Time workflow**, the GUI collects the user's intent in
`RealtimeOptions`, saves it, and sends `Request::Realtime { action: Start }`. It does not
install anything itself; it renders the `Starting → Running` transitions reported by the
agent. If installation fails, the failure arrives as a `RealtimeSnapshot` with a `Failed`
status, and the settings page explains what to do.

**In the quarantine workflow**, the settings page lists `QuarantineEntry` records from
config and calls `quarantine::restore_file` or `delete_permanently` after a confirmation
dialog. The GUI is allowed to perform these because they touch user files in the user's
own config directory, not privileged system state.

**In the AI Audit workflow**, the GUI is the initiator, progress renderer and action
confirmer. It sends `Request::StartAiAudit`, reduces `AgentEvent::AiAudit` through
`AiAuditState::apply_progress`, renders the spinner and expandable timeline of `AuditStep`
entries before the report arrives, renders the report and its coverage notes from
`AiAuditFinished`, and on a confirmed finding calls `AppCore::run_ai_action` →
`core/ai.rs::apply_action` to quarantine, delete or ignore the path and re-sync the report
from config.

---

## Performance Considerations

The GUI is engineered to be invisible on an idle desktop. It repaints on `wakeup::wake`
rather than on a fixed frame clock, samples CPU and memory at 1 Hz through `sysmon`, and
caches wrapped-text heights in `ScanPageState` so a long threat list does not re-measure
every frame. The scan page keeps at most a bounded number of `Threat` rows visible and
virtualizes the rest. Because `panic = "abort"` is enabled in release, every access to
user-controlled data (paths, virus names, config values) is written defensively; the UI
prefers to render a placeholder over unwrapping a missing value.

The resource strip reads `ResourceSample` values that the sysmon thread produces on its own
schedule, so drawing never blocks on `/proc` reads. Folder pickers and install commands run
on worker threads and report back through channels, which is why opening a picker never
freezes the window.

---

## Implementation Highlights

- **Pure reducer testing.** `apply_scan_event` lets the scan state machine be tested with
  synthetic events, with no harness, no window and no engine. This is the single most
  valuable testability decision in the UI.
- **Content height caching.** The scan page measures its content once per change instead of
  per frame, avoiding the classic egui "layout thrash" on long lists.
- **Borderless chrome.** The title bar and resize grips are hand-drawn in `chrome.rs` and
  registered with `widget_info`, so the window remains accessible and testable despite
  having no native decorations.
- **No dead UI in release.** `about_dialog.rs` is compiled only under `#[cfg(test)]`, so the
  release binary contains no unreachable view; the version and system information a user
  needs lives in the Settings → About tab instead.
- **About without a second probe.** The About tab never runs `clamscan` itself. It asks the
  agent for a version refresh and renders `Checking…` until the `DbVersion` and
  `EngineVersion` events arrive, so the GUI process keeps its "no ClamAV subprocess"
  property. `system_info::cached` collects OS, CPU, memory and disk values once per process
  behind a `OnceLock`, because the tab redraws every frame.
