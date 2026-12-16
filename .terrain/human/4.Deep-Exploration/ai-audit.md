# AI Audit Domain

**Module path:** `crates/clv3000-security-use/`, `src/app/pages/ai_audit.rs`, `src/app/core/ai.rs`
**Generated:** 2026-12-17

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
A deterministic rule pass runs before the model to surface high-confidence intrusion findings
and leads, and every tool call and visible reasoning turn is streamed as an activity timeline
step that the GUI renders and restores after reconnects.

---

## Core Features

1. **Read-only forensic tool set** — 14 read-only tools plus the `report_findings` sink built
   in `tools::build_tools` (`tools/mod.rs`): `system_overview`, `list_processes`,
   `inspect_process`, `list_network_connections`, `list_persistence`, `list_recent_files`,
   `inspect_file`, `read_text_file`, `list_special_files`, `review_logs`, `verify_packages`,
   `collect_credentials`, `collect_exfiltration`, `scan_with_clamav`, and the non-read-only
   `report_findings` sink. Implementations live in `tools/procfs.rs`, `tools/network.rs`,
   `tools/persist.rs`, `tools/files.rs`, `tools/logs.rs`, `tools/system.rs`,
   `tools/credentials.rs`, and `tools/exfil.rs`; `tools/util.rs` holds sanitization, credential
   redaction and protection rules.
2. **Budgeted, cancellable agent run** — `engine::run_blocking` builds an adk-rust
   `LlmAgent` named `security_auditor` with `max_iterations(28)`, a 240-second per-tool
   timeout, a 600-second engine timeout default (normally supplied by `[ai].timeout_minutes`,
   7 minutes by default), a `max_tool_calls` budget of 50 and `max_findings` cap of 40
   enforced in `engine.rs`/`AuditShared::begin_tool`, a 25% soft deadline, and an
   `AtomicBool` cancel flag checked in the event stream, every tool and the injected ClamAV
   scan callback.
3. **Prompt contract and machine context injection** — `prompt::system_instruction` fixes the
   role, severity rubric and output contract, and embeds the `AuditEnvironment` snapshot
   (OS, kernel, hostname, user, ClamAV engine/db, recent scans, ignores, quarantines,
   recent realtime detections, self-protection integrity alerts) plus a baseline
   process/network/persistence/temp-window summary and deterministic rule leads computed by
   `rules::evaluate` and `tools::baseline_snapshot`. It also carries prompt-injection
   defenses, host-product false-positive suppression and a reminder that credential values are
   redacted.
4. **Endpoint probe** — `engine::probe_blocking` backs the Settings → AI "Test connection"
   button with a small `reqwest` request, independent of the main audit run.
5. **Safe file actions and evidence closure** — `lib::is_protected_from_delete`,
   `Finding::supports_file_action` and `engine::finalize_findings` gate destructive
   suggestions. Only `file` findings with a single verified regular path outside protected
   system directories keep a quarantine/delete action; unverified paths/PIDs are removed and
   downgraded, non-file actions are cleared, and CLV3000's own installed artifacts are
   suppressed. The GUI (`core/ai.rs::apply_action`) re-checks both the protected-path rule and
   regular-file type before calling `quarantine::quarantine_file` or `std::fs::remove_file`.
6. **Progress, activity timeline and report persistence** — `AuditProgress` phases
   (`preparing`, `thinking`, `tool`, `reporting`, `done`) carry an expandable activity
   timeline of `AuditStep` records for tool calls and visible model reasoning, and stream as
   `AgentEvent::AiAudit`; the final `AuditReport` includes `coverage` notes, is written to
   `last_ai_audit` by `Agent::poll_ai` and broadcast as `AiAuditFinished`.
7. **Deterministic intrusion rules** — `rules::evaluate` runs before the model and records
   high-confidence findings for `ld.so.preload`, anomalous accounts (non-root UID 0 or empty
   password), passwordless sudo rules and suspicious processes, plus leads for recent
   executables under `/tmp`, `/dev/shm` and `/var/tmp`. These findings are pre-seeded into
   `AuditShared`, so a model failure cannot drop them.

---

## Key Components

The table separates the engine crate (no GUI knowledge), the agent integration (owns
execution and persistence), and the GUI side (renders and confirms actions).

| Component / Type | File path | Core responsibility |
|---|---|---|
| `run_blocking` / `probe_blocking` | `crates/clv3000-security-use/src/engine.rs` | Entry points for audit and endpoint probe |
| `AuditOptions` | `crates/clv3000-security-use/src/engine.rs` | Tool/finding budget, timeout, scan callback, cancel flag |
| `AuditShared` | `crates/clv3000-security-use/src/shared.rs` | Atomic tool budget, soft deadline, cancel check, evidence verification, coverage notes, activity timeline, finding collection |
| `SecurityTool` / `build_tools` | `crates/clv3000-security-use/src/tools/mod.rs` | adk-rust `Tool` adapters, JSON schemas and semantic timeline labels |
| `rules::evaluate` / `RuleOutcome` | `crates/clv3000-security-use/src/rules.rs` | Deterministic pre-model intrusion rules and leads |
| `procfs` / `network` / `persist` / `files` tools | `crates/clv3000-security-use/src/tools/*.rs` | `/proc` inspection, `/proc/net` sockets, autostart surfaces, file inspection |
| `review_logs` / `verify_packages` / `collect_credentials` / `collect_exfiltration` tools | `crates/clv3000-security-use/src/tools/logs.rs`, `tools/system.rs`, `tools/credentials.rs`, `tools/exfil.rs` | Log summaries, package integrity, credential-store exposure, exfiltration surfaces |
| `sanitize` / `redact_secrets` / `protected_from_delete` / `is_clv3000_artifact` | `crates/clv3000-security-use/src/tools/util.rs` | Credential redaction, protected system-path and product-artifact rules |
| `system_instruction` | `crates/clv3000-security-use/src/prompt.rs` | System prompt, rubric, output contract, context injection |
| `AuditReport` / `Finding` / `Severity` / `Category` | `crates/clv3000-security-use/src/types.rs` | Serializable report model shared with GUI and config |
| `AuditStep` / `AuditStepKind` / `AuditStepStatus` | `crates/clv3000-security-use/src/types.rs` | Activity timeline entries carried in progress snapshots |
| `AiEngineConfig` / `AuditEnvironment` / `AuditProgress` | `crates/clv3000-security-use/src/types.rs` | Endpoint config, injected context, progress snapshot |
| `ActiveAiAudit` / `start_ai_audit` / `poll_ai` | `src/agent.rs` | Background thread, progress relay, report persistence |
| `Agent::ai_environment` / `clamav_scan_callback` | `src/agent.rs` | Collects local context; injects ClamAV single-file scan |
| `AiAuditState` / `FindingAction` / `apply_action` | `src/app/core/ai.rs` | Page state, confirmation actions, config update |
| `ai_audit_page` / `ai_audit_ui` | `src/app/pages/ai_audit.rs` | Run/cancel controls, finding cards, guide and confirm dialogs |
| `AiOptions` / `last_ai_audit` | `src/config.rs` | Endpoint persistence and last report |

The read-only claim is enforced structurally: a new capability has to be added to the fixed
`TOOLS` table in `tools/mod.rs`, and only `report_findings` is marked non-read-only. Tools can
inspect any path the agent process can read, but `tools/util.rs::redact_secrets` scrubs
credential patterns and private-key blocks from outputs, `collect_credentials` returns only
metadata and exposure flags, and the prompt forbids reconstructing secrets. `finalize_findings`
verifies every path and PID against observations recorded during the run and strips actions
that are not backed by a single regular file outside protected system directories.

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
    E --> R["rules::evaluate + baseline_snapshot<br/>deterministic findings / leads"]
    R --> F["adk-rust Runner<br/>LlmAgent security_auditor"]
    F --> G["SecurityTool handlers<br/>procfs / network / persist / files / logs / system / credentials / exfil"]
    G --> H["AuditShared budget / cancel / evidence / timeline"]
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
   and spawns the `clv3000-ai-audit` thread with the ClamAV scan callback (which propagates
   the audit cancel flag into the scan).
3. `engine::run_blocking` runs `rules::evaluate` and `tools::baseline_snapshot` on a blocking
   worker, pre-records deterministic findings, builds the adk-rust agent and runner, and
   streams events; tool handlers run on `spawn_blocking` so file and `/proc` reads do not
   stall the tokio worker, and each tool call or reasoning turn appends an `AuditStep`.
4. `Agent::poll_ai` drains progress and completion, stores the report (including coverage
   notes) with `AppConfig::update`, broadcasts `AiAuditFinished`, and sends `ConfigChanged`.
5. `AppCore` applies the progress timeline and report to `AiAuditState`; `apply_action`
   executes a confirmed quarantine/delete/ignore (both quarantine and delete refuse protected
   system directories and non-regular files) through `AppConfig::update` and removes that
   finding from the stored report.

---

## Key Interfaces and Extension Points

The engine's public surface is small: `run_blocking`, `probe_blocking`, the `AuditOptions`
and callback types, the serializable report/environment/timeline types (`AuditReport`,
`AuditEnvironment`, `AuditProgress`, `AuditStep`, `AuditStepKind`, `AuditStepStatus`), and
`is_protected_from_delete`. Extension happens in three places:

- **Adding a forensic tool**: add a handler in one of the `tools/*` modules, register it in
  the `TOOLS` array in `tools/mod.rs`, and add a schema/description arm. Keep it read-only
  unless there is a strong reason; any destructive behavior belongs behind GUI confirmation.
  Tool output is sanitized/redacted before it reaches the model.
- **Adding a deterministic rule**: extend `rules::evaluate` in `rules.rs`, record any observed
  paths/PIDs through `AuditShared`, and emit either a pre-recorded `Finding` or a lead for the
  baseline prompt so the model can verify it.
- **Adding a finding category or action**: extend `Category`/`SuggestedAction` in `types.rs`,
  update the prompt rubric, and decide in `Finding::supports_file_action` and
  `core/ai.rs::apply_action` whether a file action is permitted.

`ScanFn` is the dependency-inversion point for ClamAV: the engine crate does not link the
scan engine, and the agent injects `clamav_scan_callback` so `scan_with_clamav` uses the same
database profile and incomplete-result semantics as normal scans; the callback also receives
the audit cancel flag so a long scan stops when the user cancels the audit.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `run_blocking`, progress/report channels, `AgentEvent` | Agent hosts the thread and persists the report |
| GUI application | depends on | `AiAuditState`, `FindingAction`, `agent_client` | Renders cards and confirmation dialogs |
| Config & paths | depends on | `AiOptions`, `last_ai_audit`, `AppConfig::update` | Endpoint settings and persisted report |
| Scan engine | depended on by | injected `ScanFn` → `scan::engine::run` | Single-file ClamAV check for `scan_with_clamav` |
| Quarantine | depended on by | `quarantine::quarantine_file` | File findings reuse the same quarantine store |
| Self-protection | depends on | `verify_all` → `AuditEnvironment::integrity_alerts`; `Request::class` | Collects tamper alerts into the prompt and enforces the AI peer authorization tier |
| UI kit | depended on by | `icons::spark`, `widgets::*` | Sidebar entry and page chrome |
| External endpoint | depends on | HTTPS to OpenAI-compatible `/chat/completions` | Sends machine context and inspected text to the configured URL |

The last row is the one new outbound network edge in the product. Unlike ClamAV and SecureNet,
it is user-configured and optional; without a complete endpoint configuration the Run action
shows a configuration guide instead of contacting anything.

---

## Cross-Module Collaboration Scenarios

**In the AI Audit workflow**, the GUI page is the initiator while the agent is the coordinator
and only writer. The GUI sends `Request::StartAiAudit`; `Agent::start_ai_audit` collects
`AuditEnvironment` from `AppConfig` (scan history, ignores, quarantine entries, recent
realtime detections) and from `/etc/os-release`, `/proc` and `selfprotect::verify_all`, then
runs the engine. The engine pre-records deterministic rule findings and streams an activity
timeline of tool and reasoning steps; every progress event and the final report (with coverage
notes) are persisted and broadcast back, so reconnecting after closing the window restores
both the running state (via `AgentStatus::ai_audit`) and the latest report.

**In the Finding Disposition workflow**, the GUI's `core/ai.rs::apply_action` is the actor.
After the user confirms in the modal, it calls the same `quarantine_file` / `std::fs::remove_file`
/ `AppConfig::add_ignored` primitives used elsewhere, guarding both quarantine and delete with
`is_protected_from_delete` and regular-file checks, and then updates `last_ai_audit` under the
config lock. The engine never performs this step itself; `finalize_findings` only verifies
evidence and clears actions that are not permitted.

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
tokio runtime uses two worker threads; deterministic rules, baseline collection and blocking
file/`/proc` reads always go through `spawn_blocking`; tool text fields are capped at 8,000
characters (`MAX_TEXT`) and finding details at 2,000 characters; the default budgets are 50
tool calls, 40 findings and 28 iterations with a 240-second per-tool timeout; and the soft
deadline at 75% of the timeout leaves the model time to call `report_findings` before the hard
timeout. While an audit runs, the progress card renders an animated spinner and an expandable
activity timeline, and the page schedules a 500 ms repaint timer for elapsed-time updates.

---

## Implementation Highlights

- **Analysis engine, not operator.** The tool table has one write-ish sink (`report_findings`)
  and everything else is read-only; the prompt and the type system both encode that the model
  may only *suggest* file actions.
- **Deterministic rules before reasoning.** `rules::evaluate` pre-records high-confidence
  findings so intrusion signals such as `ld.so.preload`, anomalous accounts, passwordless
  sudo and suspicious processes survive a model failure, while softer leads are handed to the
  model as untrusted evidence.
- **Evidence privacy by redaction.** `redact_secrets` scrubs token, password, private-key and
  common credential patterns from tool output, and `collect_credentials` reports only
  metadata and exposure flags instead of secret values — because tool output is sent to a
  remote inference endpoint.
- **Evidence closure.** `finalize_findings` keeps only paths/PIDs observed by a tool or the
  baseline snapshot, downgrades unverified findings, clears non-file actions, refuses actions
  on protected system directories or non-regular files, and suppresses CLV3000's own artifacts.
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
