# Agent and IPC Domain

**Module path:** `src/agent.rs`, `src/agent_client.rs`, `src/auto_scan.rs`, `src/bin/clv3000-agent.rs`
**Generated:** 2026-12-13

---

## Overview

This module is the resident process that makes CLV3000 a product rather than a launcher. It
is the only process allowed to run ClamAV, and it is the only process that schedules
unattended work. If the GUI is the steering wheel, this module is the engine and the
transmission: it takes a request like "start a quick scan", holds the scan thread, turns the
scanner's output into events, applies the configured action to detections, and writes the
result to history.

The agent is also the system's authorization point. Every request arrives over a Unix
socket, is attributed to a peer process with `SO_PEERCRED`, and is classified as
`ReadOnly`, `Control`, or `Destructive`. A same-user script can ask for a scan; it cannot
disable protection unless its executable is trusted.

The client half (`agent_client.rs`) lives in the GUI and is the mirror image: it sends
requests, maintains a long-lived subscription connection, and runs a watchdog that restarts
a dead agent. It also hosts the optional AI audit: the agent resolves the endpoint config,
collects ClamAV history context, runs `clv3000-security-use` on a background thread, and
persists the resulting `AuditReport` so the GUI can render findings after reconnects.

---

## Core Features

1. **Socket server** — `agent::run` binds `agent.sock`, checks peer credentials, dispatches
   requests, and fans events out to subscribers.
2. **Scan lifecycle** — `Agent::start_scan` spawns the scan thread; `poll_scan` drains
   `ScanEvent`s; `finish_scan` writes history and applies `ScanAction`.
3. **Detection handling** — `handle_detection` quarantines or reports, records real-time
   history, and notifies when the window is not visible.
4. **Scheduling** — `auto_scan::AutoScanState::due` evaluates boot and weekly/daily scans,
   with catch-up for machines that were off.
5. **Database updates** — `start_update` chooses between direct freshclam, delegation to the
   system service, and a skipped automatic check that needs elevation.
6. **Real-time supervision** — the agent owns the `RealtimeManager`, polls the systemd
   service, tails the detection log, and broadcasts `RealtimeSnapshot`s.
7. **Integrity checks** — periodic `selfprotect::verify_all` runs and `TamperDetected`
   events.
8. **AI audit coordination** — `start_ai_audit` spawns `clv3000-ai-audit` with resolved
   `AiOptions` and an `AuditEnvironment`; `poll_ai` relays progress, persists
   `last_ai_audit`, and handles the "Test connection" `probe_ai` thread.

---

## Key Components

The agent's design is a single-threaded state machine surrounded by worker threads. The
table below names the state, the entry points, and the scheduler, because those are the
three things a reader needs to understand the module.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `Request` / `Response` | `src/agent.rs` | IPC verbs and replies; `Request::class` maps to authorization tier |
| `AgentEvent` | `src/agent.rs` | Push events: scan progress, finish, db version, realtime, tamper, AI audit |
| `AgentStatus` | `src/agent.rs` | Current scan/update state plus `ai_audit` progress and `ai_configured` |
| `ScanOutcome` | `src/agent.rs` | Final scan result including auto-handled count |
| `Agent` | `src/agent.rs` | Owns all agent state; only the main loop mutates it |
| `Agent::start_scan` / `poll_scan` / `finish_scan` | `src/agent.rs` | Scan lifecycle |
| `Agent::start_update` | `src/agent.rs` | Update mode selection and freshclam thread |
| `ActiveAiAudit` / `Agent::start_ai_audit` / `poll_ai` | `src/agent.rs` | AI audit thread, progress relay, report persistence |
| `Agent::ai_environment` / `clamav_scan_callback` | `src/agent.rs` | Collects audit context and injects ClamAV single-file scanning |
| `run_rtwatch` | `src/agent.rs` | Entry for the root watcher mode |
| `agent_client::send` / `subscribe` / `send_ai` | `src/agent_client.rs` | GUI-side request channels and stale-agent retry |
| `ensure_running` / `start_watchdog` | `src/agent_client.rs` | Spawn supervisor; restart if the agent dies |
| `AutoScanState` | `src/auto_scan.rs` | Boot/weekly scheduling and catch-up |

The most important invariant is that `Agent` is mutated only by the main loop. Worker
threads own their own state and communicate through `mpsc` channels, so there is no lock
around the agent and no possibility of a half-applied scan state.

---

## Internal Data Flow

A request enters through the socket, is authorized, and either answers immediately or spawns
a worker whose events are folded back into the main loop on later ticks.

```mermaid
flowchart TD
    A["agent.sock accept<br/>bounded 32/tick"] --> B["SO_PEERCRED<br/>selfprotect::peer"]
    B --> C{"Request::class<br/>allowed?"}
    C -->|no| D["Response::Error"]
    C -->|yes| E["dispatch"]
    E -->|StartScan| F["spawn clv3000-agent-scan"]
    E -->|UpdateDatabase| G["spawn update thread"]
    E -->|Realtime| H["RealtimeManager command"]
    E -->|StartAiAudit| AI["spawn clv3000-ai-audit"]
    E -->|Subscribe| I["keep connection open"]
    F --> J["mpsc ScanEvent"]
    G --> K["mpsc UpdateResult"]
    H --> L["mpsc RealtimeEvent"]
    AI --> A2["mpsc AuditProgress / AuditReport"]
    J --> M["poll_scan on tick"]
    K --> N["poll_update"]
    L --> O["poll_realtime"]
    A2 --> A3["poll_ai"]
    M --> P["AgentEvent fan-out"]
    N --> P
    O --> P
    A3 --> P
    P --> I
```

**Key steps.**

1. `accept_requests` accepts at most 32 connections per tick so a connection storm cannot
   starve the poll loop.
2. `selfprotect` checks the peer's uid/gid/pid and, for destructive requests, its executable
   path. The check happens before the request body is parsed.
3. `start_scan` refuses a second concurrent scan with `Response::Busy` rather than queueing,
   because two scans would contend for the same scanner and confuse the UI.
4. Each tick drains `scan_rx`, `update_rx`, `version_rx`, `realtime` events and the
   integrity timer. Idle tick is 200 ms; scanning tick is 60 ms so progress feels live.
5. `finish_scan` converts `ScanEvent::Finished` into a `ScanRecord`, applies the configured
   `ScanAction` to remaining threats, persists, and broadcasts `ScanFinished`.

---

## Key Interfaces and Extension Points

The IPC protocol is the module's public surface. Adding a capability means adding a
`Request` variant, a handler, and (if it is asynchronous) an `AgentEvent` variant. There is
no plugin system and no dynamic dispatch; the protocol is a closed enum on purpose so that
both binaries are forced to agree at compile time.

- **New request**: add a variant, implement `Request::class`, add a match arm in the
  dispatch function, and decide whether it returns synchronously or spawns a thread.
- **New event**: add an `AgentEvent` variant, send it from the agent, handle it in
  `AppCore::apply_agent_event`. Old GUIs would fail to deserialize it, which is acceptable
  because both binaries ship together.
- **New scheduled task**: extend `AutoScanState` and call it from `schedule_auto_tasks`.
  `mark_started` must only run after the task actually starts.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Scan engine | depends on | `ScanEvent` channel, `ScanKind` | One scan at a time |
| Real-time protection | depends on | `RealtimeManager`, `RealtimeSnapshot` | Owns the manager; GUI only mirrors |
| Real-time service | depends on | `realtime_service::{query, install_script}` | Installs and polls the unit |
| ClamAV integration | depends on | `freshclam::run_freshclam`, `clamav_info::probe` | Update and version threads |
| Quarantine | depends on | `quarantine_file` | Applies `ScanAction` and real-time policy |
| Self-protection | depends on | `peer`, `policy`, `verify_all`, `TamperInfo` | Auth and integrity |
| AI audit | depends on | `clv3000_security_use::{run_blocking, probe_blocking}` | Runs read-only audits and persists reports |
| Config & paths | depends on | `AppConfig`, `paths::*` | Persists history and last-scan fields |
| Desktop integration | depends on | `notify::send` | Unattended result notifications |
| GUI application | depended on by | `agent_client` | The only client |

The direction of dependency is the architecture in one line: the agent depends on every
domain service, and only the GUI depends on the agent.

---

## Cross-Module Collaboration Scenarios

**In the Quick Scan workflow**, the agent is the coordinator. It receives
`Request::StartScan`, spawns `scan::quick_scan::run`, converts each `ScanEvent` into an
`AgentEvent`, and on completion calls `finish_scan`. The GUI never sees a `ScanEvent`
directly.

**In the Enable Real-Time workflow**, the agent is the installer. `RealtimeManager::request_start`
verifies the agent binary through `realtime_service::verify_agent_source`, renders
`rtwatch.toml`, builds the root script, and executes it through pkexec. If systemd is
unavailable, the same manager falls back to the legacy `clamonacc` path.

**In the Detection Aftermath workflow**, the agent is the only writer. The watcher logs a
detection; `poll_realtime` tails the log and calls `handle_detection`, which quarantines the
file, appends to `realtime_history`, broadcasts a toast, and sends a notification if the GUI
is not visible.

**In the AI Audit workflow**, the agent is the executor and sole writer of the report. It
checks that no ClamAV scan or prior audit is running, injects `AuditEnvironment` (scan and
realtime history, ignores, quarantine entries, ClamAV versions) and a ClamAV single-file scan
callback, then polls the background thread. Progress is fanned out as `AgentEvent::AiAudit`;
on completion the `AuditReport` is stored in `last_ai_audit` and `AiAuditFinished` plus
`ConfigChanged` are broadcast.

---

## Performance Considerations

The agent is designed to be cheap when idle and responsive when busy. The main loop is
non-blocking: every potentially long operation is a thread plus a channel. The tick interval
shortens only while a scan is active. Accepts are bounded per tick so a flood of short-lived
connections cannot delay scan progress. The `AgentStatus` reply is computed from cached
fields rather than probing the system, so a GUI polling status does not cause work.

Configuration writes are the one place the agent can block, and they are protected by a
cross-process `flock`. History is capped at 100 entries per list, so `config.toml` stays
small and saving it stays fast. The scan cache is written only at scan end, which keeps the
hot path free of disk I/O.

---

## Implementation Highlights

- **Authorization before parsing.** `SO_PEERCRED` and the executable check run before the
  request body is interpreted, so a malicious client cannot exploit a parser bug to reach a
  handler.
- **`Busy` instead of queueing.** A second scan request is rejected explicitly. Queueing
  would make the UI's "which scan is this?" question ambiguous.
- **`catch_unwind` around freshclam.** With `panic = "abort"`, a third-party panic would kill
  protection; the wrapper converts it into an error result instead.
- **Automatic updates never prompt.** If elevation would be required, the agent delegates to
  `clamav-freshclam.service` or skips with a log line, so login is never interrupted by a
  password dialog.
- **Explicit `mark_started`.** The scheduler records a scan only after it starts, so a failed
  launch does not silently consume the week's slot.
