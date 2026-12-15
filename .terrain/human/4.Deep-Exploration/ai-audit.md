# AI Audit Domain

**Module path:** `crates/clv3000-security-use/`, `src/app/pages/ai_audit.rs`, `src/app/core/ai.rs`
**Generated:** 2026-12-15

---

## Overview

The AI Audit module is CLV3000's reasoning-based second opinion. Signature engines such as
ClamAV answer "does this file match a known pattern?", but they cannot notice a binary running
from `/dev/shm`, an odd systemd timer, or a listening socket owned by a masquerading process.
The module sends a read-only snapshot of the machine to an OpenAI-compatible model and asks it
to look for those behavioural signs, returning structured findings as GUI risk cards rather
than a chat transcript.

The defining constraint is that the model is an **analysis engine, not an operator**. The
engine crate (`clv3000-security-use`) exposes only read-only forensic tools and a
`report_findings` sink; it cannot execute shell commands, kill processes, or modify files. Any
suggested action is merely a `SuggestedAction` value that the GUI offers to the user behind an
explicit confirmation dialog, reusing the same quarantine, ignore and delete paths as ClamAV
detections. The crate does not know the GUI or the agent exists — it receives a machine
context through `AuditEnvironment`, progress/scan callbacks through function types, and
returns an `AuditReport`.

The crate was added so the agent can host the analysis outside the GUI process: the agent
resolves the endpoint configuration, collects ClamAV history context, runs the engine on a
named background thread (`clv3000-ai-audit`), and persists the report into `config.toml`.

---

## Core Features

1. **Read-only forensic tool set** — 11 tools built in `tools::build_tools` (`tools/mod.rs`):
   `system_overview`, `list_processes`, `inspect_process`, `list_network_connections`,
   `list_persistence`, `list_recent_files`, `inspect_file`, `read_text_file`,
   `list_special_files`, `scan_with_clamav`, and the non-read-only `report_findings` sink.
   Implementations live in `tools/procfs.rs`, `tools/network.rs`, `tools/persist.rs`, and
   `tools/files.rs`.
2. **Budgeted, cancellable agent run** — `engine::run_blocking` builds an adk-rust
   `LlmAgent` named `security_auditor` with `max_iterations(10)`, a 420-second default
   timeout, a `max_tool_calls` budget enforced in `AuditShared::begin_tool`, a 25% soft
   deadline, and an `AtomicBool` cancel flag checked in the event stream and every tool.
3. **Prompt contract and machine context injection** — `prompt::system_instruction` fixes the
   role, severity rubric and output contract, and embeds the `AuditEnvironment` snapshot
   (OS, kernel, hostname, user, ClamAV engine/db, recent scans, ignores, quarantines,
   recent realtime detections) plus a baseline process/network/persistence summary computed
   in `tools::baseline_snapshot`.
4. **Endpoint probe** — `engine::probe_blocking` backs the Settings → AI "Test connection"
   button with a small `reqwest` request, independent of the main audit run.
5. **Safe file actions** — `lib::is_protected_from_delete` and `Finding::supports_file_action`
   gate destructive suggestions. The engine downgrades delete suggestions under protected
   system directories to quarantine, and the GUI (`core/ai.rs::apply_action`) re-checks
   before calling `quarantine::quarantine_file` or `std::fs::remove_file`.
6. **Progress and report persistence** — `AuditProgress` phases (`preparing`, `thinking`,
   `tool`, `reporting`, `done`) stream as `AgentEvent::AiAudit`; the final `AuditReport` is
   written to `last_ai_audit` by `Agent::poll_ai` and broadcast as `AiAuditFinished`.

---

## Key Components

The table separates the engine crate (no GUI knowledge), the agent integration (owns
execution and persistence), and the GUI side (renders and confirms actions).

| Component / Type | File path | Core responsibility |
|---|---|---|
| `run_blocking` / `probe_blocking` | `crates/clv3000-security-use/src/engine.rs` | Entry points for audit and endpoint probe |
| `AuditOptions` | `crates/clv3000-security-use/src/engine.rs` | Tool/finding budget, timeout, scan callback, cancel flag |
| `AuditShared` | `crates/clv3000-security-use/src/shared.rs` | Atomic tool budget, soft deadline, cancel check, finding collection |
| `SecurityTool` / `build_tools` | `crates/clv3000-security-use/src/tools/mod.rs` | adk-rust `Tool` adapters and JSON schemas |
| `procfs` / `network` / `persist` / `files` tools | `crates/clv3000-security-use/src/tools/*.rs` | `/proc` inspection, `/proc/net` sockets, autostart surfaces, file inspection |
| `text_read_allowed` / `protected_from_delete` | `crates/clv3000-security-use/src/tools/util.rs` | Secret-file deny list and protected system path rules |
| `system_instruction` | `crates/clv3000-security-use/src/prompt.rs` | System prompt, rubric, output contract, context injection |
| `AuditReport` / `Finding` / `Severity` / `Category` | `crates/clv3000-security-use/src/types.rs` | Serializable report model shared with GUI and config |
| `AiEngineConfig` / `AuditEnvironment` / `AuditProgress` | `crates/clv3000-security-use/src/types.rs` | Endpoint config, injected context, progress snapshot |
| `ActiveAiAudit` / `start_ai_audit` / `poll_ai` | `src/agent.rs` | Background thread, progress relay, report persistence |
| `Agent::ai_environment` / `clamav_scan_callback` | `src/agent.rs` | Collects local context; injects ClamAV single-file scan |
| `AiAuditState` / `FindingAction` / `apply_action` | `src/app/core/ai.rs` | Page state, confirmation actions, config update |
| `ai_audit_page` / `ai_audit_ui` | `src/app/pages/ai_audit.rs` | Run/cancel controls, finding cards, guide and confirm dialogs |
| `AiOptions` / `last_ai_audit` | `src/config.rs` | Endpoint persistence and last report |

The read-only claim is enforced structurally: a new capability has to be added to the fixed
`TOOLS` table in `tools/mod.rs`, and only `report_findings` is marked non-read-only. The
`tools/files.rs` and `tools/util.rs` path policies exist so an injected prompt cannot trick
the model into reading SSH private keys, `/etc/shadow`, or ClamAV secrets and shipping them to
the remote endpoint.

---

## Internal Data Flow

An audit is a request/event conversation, like a scan: the GUI sends one request, the agent
runs the engine thread, and progress plus the final report arrive as events.

```mermaid
flowchart TD
    A["AI Audit page<br/>ai_audit_page"] --> B["agent_client::start_ai_audit"]
    B --> C["Request::StartAiAudit<br/>agent.rs"]
    C --> D["Agent::start_ai_audit<br/>resolve AiOptions / env"]
    D --> E["thread clv3000-ai-audit<br/>engine::run_blocking"]
    E --> F["adk-rust Runner<br/>LlmAgent security_auditor"]
    F --> G["SecurityTool handlers<br/>procfs / network / persist / files"]
    G --> H["AuditShared budget/cancel"]
    F --> I["report_findings"]
    E --> J["mpsc progress + report"]
    J --> K["Agent::poll_ai"]
    K --> L["AppConfig::update<br/>last_ai_audit"]
    K --> M["AgentEvent::AiAudit / AiAuditFinished"]
    M --> N["AppCore::apply_agent_event<br/>AiAuditState"]
```

**Key steps.**

1. `ai_audit_page` calls `agent_client::start_ai_audit`; the client uses `send_ai`, which
   detects an older agent that does not know the new `Request` variants, shuts it down and
   retries once with a freshly spawned binary.
2. `Agent::start_ai_audit` refuses if another audit or a ClamAV scan is running, resolves
   `AiOptions::resolved()` (config values first, then `CLV3000_AI_*` environment variables),
   and spawns the `clv3000-ai-audit` thread with the ClamAV scan callback.
3. `engine::run_blocking` collects a baseline snapshot, builds the adk-rust agent and runner,
   and streams events; tool handlers run on `spawn_blocking` so file and `/proc` reads do not
   stall the tokio worker.
4. `Agent::poll_ai` drains progress and completion, stores the report with
   `AppConfig::update`, broadcasts `AiAuditFinished`, and sends `ConfigChanged`.
5. `AppCore` applies progress/report to `AiAuditState`; `apply_action` executes a confirmed
   quarantine/delete/ignore through `AppConfig::update` and removes that finding from the
   stored report.

---

## Key Interfaces and Extension Points

The engine's public surface is small: `run_blocking`, `probe_blocking`, the `AuditOptions`
and callback types, the serializable report/environment types, and
`is_protected_from_delete`. Extension happens in two places:

- **Adding a forensic tool**: add a handler in one of the `tools/*` modules, register it in
  the `TOOLS` array in `tools/mod.rs`, and add a schema/description arm. Keep it read-only
  unless there is a strong reason; any destructive behavior belongs behind GUI confirmation.
- **Adding a finding category or action**: extend `Category`/`SuggestedAction` in `types.rs`,
  update the prompt rubric, and decide in `Finding::supports_file_action` and
  `core/ai.rs::apply_action` whether a file action is permitted.

`ScanFn` is the dependency-inversion point for ClamAV: the engine crate does not link the
scan engine, and the agent injects `clamav_scan_callback` so `scan_with_clamav` uses the same
database profile and incomplete-result semantics as normal scans.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `run_blocking`, progress/report channels, `AgentEvent` | Agent hosts the thread and persists the report |
| GUI application | depends on | `AiAuditState`, `FindingAction`, `agent_client` | Renders cards and confirmation dialogs |
| Config & paths | depends on | `AiOptions`, `last_ai_audit`, `AppConfig::update` | Endpoint settings and persisted report |
| Scan engine | depended on by | injected `ScanFn` → `scan::engine::run` | Single-file ClamAV check for `scan_with_clamav` |
| Quarantine | depended on by | `quarantine::quarantine_file` | File findings reuse the same quarantine store |
| Self-protection | depends on | `Request::class` (`Control` for AI requests) | AI requests require the same peer authorization tier |
| UI kit | depended on by | `icons::spark`, `widgets::*` | Sidebar entry and page chrome |
| External endpoint | depends on | HTTPS to OpenAI-compatible `/chat/completions` | Sends machine context and inspected text to the configured URL |

The last row is the one new outbound network edge in the product. Unlike ClamAV and SecureNet,
it is user-configured and optional; without a complete endpoint configuration the Run action
shows a configuration guide instead of contacting anything.

---

## Cross-Module Collaboration Scenarios

**In the AI Audit workflow**, the GUI page is the initiator while the agent is the coordinator
and only writer. The GUI sends `Request::StartAiAudit`; `Agent::start_ai_audit` collects
`AuditEnvironment` from `AppConfig` (scan history, ignores, quarantine entries, realtime
history) and from `/etc/os-release` and `/proc`, then runs the engine. Every progress event
and the final report are persisted and broadcast back, so reconnecting after closing the
window restores both the running state (via `AgentStatus::ai_audit`) and the latest report.

**In the Finding Disposition workflow**, the GUI's `core/ai.rs::apply_action` is the actor.
After the user confirms in the modal, it calls the same `quarantine_file` / `std::fs::remove_file`
/ `AppConfig::add_ignored` primitives used elsewhere, guarding system paths through
`is_protected_from_delete`, and then updates `last_ai_audit` under the config lock. The engine
never performs this step itself.

**In the Settings workflow**, the GUI's AI tab edits a draft copy of `AiOptions` and only
saves on explicit Save; "Test connection" sends `Request::ProbeAi` with an `AiEngineConfig`
and receives the result asynchronously through `AgentEvent::AiProbeResult`. The agent resolves
environment-variable fallbacks, so a GUI process without those variables still reports
whether the agent can run audits via `AgentStatus::ai_configured`.

---

## Performance Considerations

The engine is not on a hot path: an audit is a manual, user-triggered operation with explicit
budgets. It is, however, bounded so a runaway model cannot burn tokens or hang forever. The
dependency set is trimmed in `crates/clv3000-security-use/Cargo.toml` to the `openai`,
`agents`, `runner`, `sessions` and `tools` features of `adk-rust`, deliberately excluding the
server/telemetry/graph tiers so the agent binary does not grow unrelated runtime weight. The
tokio runtime uses two worker threads; blocking file and `/proc` work always goes through
`spawn_blocking`; `MAX_TEXT` truncates evidence to 1,500 characters; and the soft deadline at
75% of the timeout leaves the model time to call `report_findings` before the hard timeout.
The GUI requests a repaint only every 500 ms while a run is active, to update the elapsed
counter without rendering at frame rate.

---

## Implementation Highlights

- **Analysis engine, not operator.** The tool table has one write-ish sink (`report_findings`)
  and everything else is read-only; the prompt and the type system both encode that the model
  may only *suggest* file actions.
- **Evidence privacy by allow-list.** `text_read_allowed` restricts `read_text_file` to config,
  log, `/proc`, `/sys` and temp locations and explicitly denies shadow files, private keys
  and ClamAV secrets — because tool output is sent to a remote inference endpoint.
- **Soft deadline before hard timeout.** A 75% soft deadline makes tools return a "wrap up
  now" message while keeping the final `report_findings` call unrestricted, so a near-timeout
  run still delivers findings instead of discarding them.
- **Incomplete audit is not clean.** `AuditShared::reported` distinguishes a run that finished
  without calling `report_findings`, preventing a dropped provider stream from being rendered
  as "no risks found".
- **Stale-agent self-healing.** `agent_client::send_ai` restarts an older agent binary that
  responds with `unknown variant` for the new AI requests, so upgrading only the GUI still
  works.
- **Consistent local time.** `Timestamp::from_unix` converts the report's UNIX timestamps to
  the same local-time display format as scan history, keeping the GUI free of timezone logic.
