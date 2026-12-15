---
type: agent_context
project: clv3000
title: Agent Architecture Context
source: .
---

## Project Overview
CLV3000 is an open-source, free system-level security desktop application written in Rust. It uses ClamAV as its detection engine and targets Linux (Debian/Ubuntu first, with a degraded path on non-systemd systems). It provides an exec-gated fanotify real-time engine, lightning (running-process) scan, full-disk scan, SecureNet DNS filtering, an AI-assisted security audit (OpenAI-compatible model with read-only host inspection), and quarantine/restore/delete/ignore after detection.

Key constraints:

- **Process separation is a hard constraint**: the GUI runs no ClamAV operation and no AI inference or tools; `clv3000-agent` owns them over Unix-socket IPC and outlives the GUI. The resolver belongs to `clv3000-dns`.
- **No "fake clean"**: files over the size cap or unreadable are counted as `skipped` / `incomplete`, never silently OK.
- **Low-end friendly**: `opt-level="s"` + `lto` + `panic=abort` + `strip`, capped caches, allocation-light hot paths.
- No bundled ClamAV binaries; prefer the distro package installed via apt.
- **Self-protection is user-space only**: IPC peer auth and an integrity baseline, no root defence.
- **No assumed state**: the GUI renders observed resolver status, so a stale file or a VPN resolver shows as partial, never as "on".
- **AI findings are advisory**: the model only has read-only tools and never executes or modifies anything; the GUI confirms any quarantine/delete on file findings.
## Architecture
Three executables share the root library crate (`src/lib.rs`): the GUI client, the privileged agent, and a root DNS service for SecureNet. The agent binary also carries a root-only real-time engine and a supervisor mode (`--supervise`, `src/supervisor.rs`). The workspace adds `crates/clv3000-security-use`, the AI security-audit engine consumed by the root package (types by the GUI, engine/tools only by the agent).

| Container | Responsibility | Entry |
|---|---|---|
| `clv3000` (GUI) | eframe/egui rendering, single-instance forwarding, read-only mirror of agent state and of the resolver | `src/main.rs` → `src/app/app_shell.rs` |
| `clv3000-agent` (daemon) | **Only** owner of clamscan/freshclam/clamd/clamdscan, scheduled scans and updates, real-time handling, integrity, version probing, AI audit execution and report persistence | `src/bin/clv3000-agent.rs` → `src/agent.rs::run` |
| `clv3000-agent --rtwatch` | Root fanotify/inotify engine run by systemd; exec gate plus async batches; reads only `/etc/clv3000/rtwatch.toml` | `src/agent.rs::run_rtwatch` → `src/rtwatch.rs` |
| `clv3000-dns` (root DNS) | **Only** owner of the system resolver: holds an `osdns` `Lease`, re-applies the preset after NetworkManager/systemd-resolved/DHCP/VPN rewrites it, publishes `/run/clv3000/dns-status.json` | `src/bin/clv3000-dns.rs` → `src/dnsd.rs::run_cli` |
| `clv3000-security-use` (crate) | AI audit engine: `adk-rust` LlmAgent + Runner, OpenAI-compatible model client, read-only host tools, prompt/context injection, resource budget and cancellation | `crates/clv3000-security-use/src/engine.rs::run_blocking` / `probe_blocking` |
| Shared lib | Config, paths, scan orchestration, cache, quarantine, DNS state machine, system integration | `src/lib.rs` |

Layers (top-down):

- **Presentation** `src/app/`: `app_shell.rs` (`App`), `chrome.rs`, `pages/` (including `ai_audit.rs`), `settings.rs` (AI tab), `core/` (`AppCore`, `AiAuditState`), `events.rs`.
- **Domain services** `src/scan/`, `src/realtime.rs`, `src/rtwatch.rs`, `src/quarantine.rs`, `src/securenet.rs` (resolver model + legacy plans), `src/dnsd.rs` (SecureNet root service, plans, status schema), `src/freshclam.rs`, `src/auto_scan.rs`, `crates/clv3000-security-use/` (AI audit engine, tools, prompts).
- **Platform integration** `src/paths.rs`, `src/co

…
## Module Map
| Module | Responsibility | Primary paths |
|---|---|---|
| Agent and IPC protocol | `Request`/`Response`/`AgentEvent`, socket server, heartbeat, `RealtimeSnapshot`, engine+DB version, AI audit requests/progress/events, `--rtwatch` entry | `src/agent.rs`, `src/agent_client.rs`, `src/bin/clv3000-agent.rs` |
| AI security audit | `clv3000-security-use` crate: OpenAI-compatible model via `adk-rust`; read-only procfs/files/network/persistence tools; `report_findings`; budget, timeout, cancel; connection probe | `crates/clv3000-security-use/src/engine.rs`, `prompt.rs`, `shared.rs`, `types.rs`, `tools/*` |
| Scan engine adapter | Prescan (path index / BLAKE3), then `clamscan --file-list` (deep) or single-read `INSTREAM` in a private clamd; daemon probed at prescan, started only for misses after a connect test; cancel watchdog | `src/scan/engine.rs`, `src/scan/clamd.rs` |
| Scan target enumeration | Quick scan reads `/proc/<pid>/{exe,maps}`, dedupes by inode; full scan prunes risky mounts and streams the walk list | `src/scan/quick_scan.rs`, `src/scan/full_scan.rs` |
| File-gene cache | BLAKE3 → verdict; `db_revision` + TTL + LRU caps; `FileStamp`/`quick_hash`, deltas compacted at 20k lines | `src/scan/cache.rs` |
| Real-time protection | Exec gate + bounded pool (fail-open, logged); batches stream each file once into clamd `INSTREAM`; `clamdscan` fallback; `CLV3000-SKIP`/`-ERROR` records | `src/rtwatch.rs`, `src/realtime_service.rs`, `src/realtime.rs`, `src/realtime_view.rs` |
| SecureNet DNS | Intent in `dns.toml` vs status in `dns-status.json`; `osdns` lease, `Enforce`/`Cooperative`, rebase, `on`/`off`/`conflict`/`error`; legacy `resolv.conf` without systemd | `src/dnsd.rs`, `src/bin/clv3000-dns.rs`, `src/securenet.rs`, `src/app/core/securenet.rs` |
| Self-protection and supervision | `SO_PEERCRED` auth, destructive gating, keyed manifest, git build id; backoff supervisor | `src/selfprotect.rs`, `src/supervisor.rs` |
| GUI shell, pages, settings | `App`/`AppCore`, event dispatch, toasts, seven pages, six settings tabs (including AI) | `src/app/app_shell.rs`, `src/app/core/mod.rs`, `src/app/pages/*`, `src/app/settings.rs` |
## Core Flows
### 1. Manual quick scan

1. The user clicks Start; `AppCore` sends `Request::StartScan{kind: Quick,…}` via `agent_client::request_scan`; an unreachable agent is launched by `ensure_running()`.
2. `quick_scan::run` snapshots PIDs, reads `/proc/<pid>/{exe,maps}`, dedupes by `(st_dev, st_ino)` and computes the exact total for the progress ring.
3. `engine::run` prescans via the path index (`quick_hash`) or a fresh BLAKE3; hits count as scanned, a missing engine emits `ScanEvent::Error`. Prescan only probes a configured clamd (`running_backend`), so a cache-only scan pays no DB load.
4. Only for misses is the private clamd started/re-calibrated (`ensure_for_scan`) after a connect test (`reachable`) that tells a live daemon from a crash-left socket. Misses stream over `INSTREAM` or, in deep mode, one `clamscan --file-list` spawn; an unusable daemon degrades to standalone `clamscan`.
5. `ScanEvent::{Progress, Threat, Incomplete, Skipped, Error}` become `AgentEvent`s, fold into `ScanPageState`; on finish a `ScanRecord` lands in `config.toml` and the user applies a `ScanAction`.

### 2. Full-disk scan with cancel/pause

1. `full_scan::run` parses the mount table (boot disk is always `/`), prunes network mounts and pseudo-filesystems.
2. The walk appends paths to a temp file through `WalkListWriter`, keeping only counters in memory; `WalkProgress` every ~100 files.
3. `engine` reads the list back and hands chunks to several workers for prescan and cache lookup; hits reuse the stored verdict, misses are batched.
4. Cancel: `CancelScan` sets `CancelFlag`, the watchdog kills the child; pause/resume uses `SIGSTOP` / `SIGCONT`.

### 3. Real-time protection: enable, gate, handle detections

1. The user enables protection; the agent writes `/etc/clv3000/rtwatch.toml` and starts the root unit via `realtime_service` (polkit, or a copyable command without `pkexec`).
2. The watcher marks `FAN_OPEN_EXEC_PERM`, applies exec rules and streams the binary into the system clamd; a detection is denied before execution.
3. Batches scan written files; verdicts, skips and errors become `AgentEvent`s for `RealtimeView`, alarming ones also raise a notification.
4. An outage degrades to `Degraded`, not `Failed`: authorization is never wiped and skipped files stay visible; stopping requires the `Destructive` IPC 

…
## Tech Stack
- **Language/build**: Rust `edition = "2024"`, `version 1.3.1`, `rust-version = "1.95"` (required by `osdns`); `build.rs` injects `CLV3000_BUILD_COMMIT` (short git hash, `unknown` without `.git`). Workspace members: root package + `crates/clv3000-security-use` (`default-members` includes both, so root `cargo test` runs AI engine tests).
- **GUI**: `eframe 0.36.1` (`glow`, `links`, `x11` + `wayland`), `egui 0.36.1`; no native title bar; `image 0.25`.
- **Serialization/config**: `serde` + `serde_json` (line JSON IPC, DNS status file), `toml 1.1` (`config.toml`, `rtwatch.toml`, `dns.toml`); new fields always `#[serde(default)]`.
- **Traversal/hashing**: `walkdir 2.5`, `blake3 1` (content "file gene", quarantine names, keyed MAC).
- **System DNS**: `osdns 0.3.1` — transactional resolver lease across systemd-resolved / NetworkManager / openresolv / `resolv.conf`, used only by `clv3000-dns`.
- **System info**: `sysinfo 0.39.6`, `libc` (`localtime_r`, `SO_PEERCRED`, fanotify/inotify, `flock`), `directories 6`.
- **AI audit engine**: separate `clv3000-security-use` crate using `adk-rust` (`LlmAgent` + `Runner`, OpenAI-compatible model), `tokio`/`futures` for the async runtime/stream; `reqwest` (rustls, JSON) only for the bounded "Test connection" probe; API key stored locally in `config.toml` (0600).
- **Testing**: `egui_kittest 0.36.1` for headless UI; `dnsd` runs against `osdns`' in-memory `FakeDns` (feature `test-util`); `src/app/ui_preview.rs` renders whole windows to PNG (`CLV3000_PREVIEW_SCALE` 1–4), now including AI audit report/running states; `crates/clv3000-security-use/tests/live_audit.rs` is an opt-in live audit test.
- **Packaging**: `packaging/build-deb.sh` ships all three binaries, `snap/snapcraft.yaml` builds a `core26` **classic** snap; release is size-first (`opt-level="s"`, `lto=true`, `panic="abort"`, `strip=true`).
- **External programs**: ClamAV suite (`clamscan` / `freshclam` / `clamd` / `clamdscan`; `clamonacc` legacy only), `pkexec`, `systemctl`, `apt-get`, `notify-send`.
## System Boundaries
| Boundary | Interaction | Trust and constraints |
|---|---|---|
| ClamAV engine | `clamscan` batch (deep mode), a private clamd via `INSTREAM`, system clamd for the exec gate and batches | stdout is **untrusted**; parse failure or `Err` never becomes "clean"; a connect probe gates a batch |
| Version probing | one `clamscan -V` in the agent yields engine + DB version; the GUI never shells out | misparse degrades to a readable string; unchanged values are still rebroadcast |
| System clamd | the watcher needs system `clamd`; `OnAccessExcludeUname` is no longer required and the clamd uid is ignored | distro `MaxFileSize 25M` would report oversized files as OK, so limits go to 100M/200M |
| Root privilege | units `clv3000-clamonacc.service` (`agent --rtwatch`) and `clv3000-dns.service` (`clv3000-dns serve`), legacy `pkexec` | `/etc/clv3000` root-owned, logs in `/var/log/clv3000`, journal in `/var/lib/clv3000` |
| System resolver | `clv3000-dns` holds an `osdns` lease and publishes `dns-status.json`; the GUI reads that, or `/etc/resolv.conf` when the service is absent | dead pid, >30 s stale or bad schema falls back to the file; VPN resolvers show `conflict`; DoH/VPN DNS is out of scope |
| AI inference endpoint | only the agent calls an OpenAI-compatible chat-completions endpoint through `adk-rust`; the GUI sends only `StartAiAudit` / `CancelAiAudit` / `ProbeAi` | model output is untrusted and never executes actions; report is parsed into `AuditReport`; API key stays local (0600 `config.toml` or `CLV3000_AI_*` env); probe timeout clamped to 5–60 s |
| AI audit tools and context | read-only `/proc` process/socket inspection, filesystem and persistence enumeration, file text preview, ClamAV single-file scan callback; context includes ClamAV status, scan history, ignored/quarantined paths | tools never shell out or modify files; shadow/password/private-key paths refused and symlinks canonicalized; only inspected file-category findings may suggest quarantine/delete; destructive actions require GUI confirmation; tool-call, timeout and cancel budgets enforced |
| IPC trust | `SO_PEERCRED` + `/proc/<pid>/exe`; `ReadOnly` / `Control` / `Destructive` tiers | same uid or root; stop-protection and shutdown need the installed binary; old agents auto-restart/retry once on AI requests |
| Integri

…
## Code Map Index
| Concept | Location | Notes |
|---|---|---|
| Dual-process boundary and IPC | `src/lib.rs:1`, `src/main.rs:1`, `src/agent.rs` (`Request`/`Response`/`AgentEvent`/`RequestClass`) | line JSON; `Subscribe` stays open; AI requests include `StartAiAudit`/`CancelAiAudit`/`ProbeAi` |
| Agent loop and GUI client | `src/agent.rs` (`IDLE_TICK`/`SCAN_TICK`), `src/agent_client.rs` (`send_ai`, `start_ai_audit`, `probe_ai`) | shorter tick while scanning; 5 s send timeout, 3 s watchdog; AI audit thread + progress/result channels |
| AI audit engine and tools | `crates/clv3000-security-use/src/` (`engine.rs`, `prompt.rs`, `shared.rs`, `types.rs`, `tools/*`) | `run_blocking`/`probe_blocking`; 11 read-only tools incl. `scan_with_clamav`; `report_findings` is the only output path |
| AI audit UI and actions | `src/app/core/ai.rs` (`AiAuditState`, `FindingAction`, `apply_action`), `src/app/pages/ai_audit.rs` (`ai_audit_page`), `src/app/settings.rs` (AI tab) | progress/report cards; only file findings offer actions; persisted in `config.last_ai_audit`; draft AI settings with Save + Test connection |
| AI audit configuration | `src/config.rs` (`AiOptions`, `resolved()`, `last_ai_audit`), `src/localtime.rs` (`Timestamp::from_unix`) | `base_url`, `api_key`, `model`, `timeout_minutes`; env fallback; key in `config.toml` (0600) |
| Scan engine, profiles, cancellation | `src/scan/engine.rs`, `src/scan/mod.rs`, `src/config.rs` (`DatabaseProfile`, `ScanAction`) | daemon probed at prescan, started only for misses |
| Private clamd lifecycle | `src/scan/clamd.rs` (`reachable`, `running_backend`, `ensure_for_scan`, `expected_conf`) | `reachable` = real connect; restart on profile switch |
| Cache and invalidation | `src/scan/cache.rs` (`db_revision`, `FileStamp`, `quick_hash`) | DB change invalidates all; deltas compact at 20k lines |
| Real-time state and watcher | `src/realtime.rs` (`Status`, `SkipRecord`, `parse_skip`), `src/rtwatch.rs` (`WatchConfig`, `EXEC_WORKERS_MAX`) | `Degraded` ≠ `Failed`; fail-open exec pool is logged |
| SecureNet service | `src/dnsd.rs` (`change_plan`, `plan_kind`, `StatusReport`, `classify`), `src/bin/clv3000-dns.rs`, `src/paths.rs` (`dns_*`) | schema 1; `is_live()` = pid + <30 s |
| Resolver state for the GUI | `src/securenet.rs` (`DnsStatus`, `Mixed`, `read_snapshot`), `src/app/c

…
