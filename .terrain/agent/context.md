---
type: agent_context
project: clv3000
title: Agent Architecture Context
source: .
---

## Project Overview
CLV3000 is an open-source Linux security desktop app in Rust using ClamAV (Debian/Ubuntu first; degraded without systemd): exec-gated fanotify real-time protection, lightning process scan, full-disk scan, SecureNet DNS filtering, an AI security audit (deterministic rules + OpenAI-compatible model, read-only host inspection), and quarantine/restore/delete/ignore.

Key constraints:

- **Process separation**: GUI runs no ClamAV operation and no AI inference/tools; `clv3000-agent` owns them over Unix-socket IPC and outlives the GUI; resolver belongs to `clv3000-dns`.
- **No "fake clean"**: oversized/unreadable files count as `skipped`/`incomplete`, never silently OK.
- **Low-end friendly**: `opt-level="s"`+`lto`+`panic=abort`+`strip`, capped caches; no bundled ClamAV (prefer distro apt).
- **Self-protection is user-space only** (IPC peer auth + integrity baseline); **no assumed state** (GUI shows observed resolver status).
- **AI findings are advisory**: rules/model read only; evidence closure drops unverified paths/PIDs; GUI confirms quarantine/delete on inspected file findings.

## Architecture
Three executables share the root library (`src/lib.rs`: config, paths, scan orchestration, cache, quarantine, DNS state machine, system integration): GUI, privileged agent, root DNS service. The agent also hosts the root-only real-time engine and supervisor (`--supervise`, `src/supervisor.rs`). Workspace adds `crates/clv3000-security-use`, the AI audit engine (types by GUI; engine/tools only by agent).

| Container | Responsibility | Entry |
|---|---|---|
| `clv3000` (GUI) | eframe/egui rendering, single-instance forwarding, read-only agent/resolver mirror | `src/main.rs` → `src/app/app_shell.rs` |
| `clv3000-agent` | **Only** owner of clamscan/freshclam/clamd/clamdscan, scheduled scans/updates, real-time handling, integrity, version probing, AI audit execution/report persistence | `src/bin/clv3000-agent.rs` → `src/agent.rs::run` |
| `clv3000-agent --rtwatch` | Root fanotify/inotify engine via systemd; exec gate + async batches; reads only `/etc/clv3000/rtwatch.toml` | `src/agent.rs::run_rtwatch` → `src/rtwatch.rs` |
| `clv3000-dns` | **Only** owner of system resolver: `osdns` `Lease`, re-applies preset after NetworkManager/systemd-resolved/DHCP/VPN rewrites, publishes `/run/clv3000/dns-status.json` | `src/bin/clv3000-dns.rs` → `src/dnsd.rs::run_cli` |
| `clv3000-security-use` | AI audit: deterministic rules + `adk-rust` LlmAgent/Runner, OpenAI-compatible client, read-only tools, prompt/context, evidence closure, coverage notes, budget/cancel | `crates/clv3000-security-use/src/engine.rs::run_blocking`/`probe_blocking` |

## Module Map
| Module | Responsibility | Primary paths |
|---|---|---|
| Agent and IPC protocol | `Request`/`Response`/`AgentEvent`, socket server, heartbeat, `RealtimeSnapshot`, engine+DB version, AI requests/progress/events, `--rtwatch` entry | `src/agent.rs`, `src/agent_client.rs`, `src/bin/clv3000-agent.rs` |
| AI security audit | `clv3000-security-use`: deterministic rules + baseline before model; OpenAI-compatible model via `adk-rust`; 14 read-only tools (procfs/files/network/persistence/logs/credentials/exfil/system/package/ClamAV) + `report_findings`; evidence closure, coverage notes; budget/timeout/cancel; probe | `crates/clv3000-security-use/src/engine.rs`, `rules.rs`, `prompt.rs`, `shared.rs`, `types.rs`, `tools/*` |
| Scan engine adapter | Prescan (cache/BLAKE3), then `clamscan --file-list` (deep) or `INSTREAM` in private clamd; daemon probed at prescan, started only for misses; cancel watchdog | `src/scan/engine.rs`, `src/scan/clamd.rs` |
| Scan target enumeration | Quick scan reads `/proc/<pid>/{exe,maps}`, dedupes by inode; full scan prunes risky mounts, streams walk list | `src/scan/quick_scan.rs`, `src/scan/full_scan.rs` |
| File-gene cache | BLAKE3 → verdict; `db_revision`+TTL+LRU caps; `FileStamp`/`quick_hash`; deltas compacted at 20k lines | `src/scan/cache.rs` |
| Real-time protection | Exec gate + bounded pool (fail-open, logged); batches stream each file once into clamd `INSTREAM`; `clamdscan` fallback; `CLV3000-SKIP`/`-ERROR` records | `src/rtwatch.rs`, `src/realtime_service.rs`, `src/realtime.rs`, `src/realtime_view.rs` |
| SecureNet DNS | `dns.toml` intent vs `dns-status.json`; `osdns` lease, `Enforce`/`Cooperative`, rebase, `on`/`off`/`conflict`/`error`; legacy `resolv.conf` | `src/dnsd.rs`, `src/bin/clv3000-dns.rs`, `src/securenet.rs`, `src/app/core/securenet.rs` |
| Self-protection and supervision | `SO_PEERCRED` auth, destructive gating, keyed manifest, git build id; backoff supervisor | `src/selfprotect.rs`, `src/supervisor.rs` |
| GUI shell, pages, settings | `App`/`AppCore`, events, toasts, seven pages, six settings tabs (incl. AI) | `src/app/app_shell.rs`, `src/app/core/mod.rs`, `src/app/pages/*`, `src/app/settings.rs` |

## Core Flows
### 1. Manual quick scan

1. Start sends `StartScan{kind: Quick,…}` via `agent_client::request_scan`; unreachable agent is launched by `ensure_running()`.
2. `quick_scan::run` snapshots PIDs, reads `/proc/<pid>/{exe,maps}`, dedupes by `(st_dev, st_ino)`, computes exact total.
3. `engine::run` prescans via path index (`quick_hash`) or fresh BLAKE3; hits count as scanned; missing engine emits `ScanEvent::Error`; prescan only probes a configured clamd (`running_backend`).
4. Misses start private clamd (`ensure_for_scan`) after `reachable` connect test, stream via `INSTREAM` or (deep mode) `clamscan --file-list`; unusable daemon degrades to standalone `clamscan`; events fold into `ScanPageState`, finish writes `ScanRecord`.

### 2. Full-disk scan with cancel/pause

1. `full_scan::run` parses mount table (boot disk `/`), prunes network mounts/pseudo-filesystems; walk appends paths to temp file via `WalkListWriter` (`WalkProgress` ~every 100 files).
2. `engine` chunks to workers for prescan/cache lookup; hits reuse verdicts, misses batched. Cancel sets `CancelFlag` (watchdog kills child); pause/resume uses `SIGSTOP`/`SIGCONT`.

### 3. Real-time protection

1. Enable writes `/etc/clv3000/rtwatch.toml`, starts root unit via `realtime_service` (polkit or copyable command); watcher marks `FAN_OPEN_EXEC_PERM`, applies exec rules, streams binary into system clamd; detection denied before execution.
2. Batches scan written files; verdicts/skips/errors become `AgentEvent`s for `RealtimeView`; alarming ones notify. Outage degrades to `Degraded`, not `Failed`; authorization never wiped, skipped files visible; stop needs `Destructive` IPC tier.

### 4. AI security audit

1. Run sends `StartAiAudit` (needs agent, no ClamAV scan running, endpoint configured). Agent collects `AuditEnvironment` (ClamAV status, history, ignored/quarantined paths, integrity alerts), runs `rules::evaluate` + `tools::baseline_snapshot` in a blocking task, records rule findings/observed paths/PIDs; leads append to untrusted baseline.
2. Engine builds prompt (severity rubric, product-context suppression, untrusted-data warning, budget), runs `adk-rust` `LlmAgent` with read-only tools; progress/timeline stream to GUI.
3. Tools return sanitized/redacted data + coverage notes; `report_findings` is the only output. `finalize_findings` strips ignored/quarantined paths, suppresses CLV3000 artifacts, verifies paths/PIDs against observed evidence (drops/downgrades unverified), clears invalid destructive actions, caps findings.
4. Report (with coverage notes) saves to `config.last_ai_audit`, broadcasts `AiAuditFinished`; GUI renders cards, confirms quarantine/delete/ignore on file findings only.

## Tech Stack
- **Language/build**: Rust `edition="2024"`, `version 1.3.1`, `rust-version="1.95"` (`osdns`); `build.rs` injects `CLV3000_BUILD_COMMIT`; workspace: root + `crates/clv3000-security-use` (`default-members` both; root `cargo test` runs AI tests).
- **GUI**: `eframe 0.36.1` (`glow`, `links`, `x11`+`wayland`), `egui 0.36.1`; no native title bar; `image 0.25`.
- **Serialization/config**: `serde`+`serde_json` (line JSON IPC, DNS status), `toml 1.1` (`config.toml`, `rtwatch.toml`, `dns.toml`); new fields always `#[serde(default)]`.
- **Traversal/hashing**: `walkdir 2.5`, `blake3 1` (content "file gene", quarantine names, keyed MAC).
- **System DNS**: `osdns 0.3.1` lease across systemd-resolved/NetworkManager/openresolv/`resolv.conf`, only in `clv3000-dns`.
- **System info**: `sysinfo 0.39.6`, `libc` (`localtime_r`, `SO_PEERCRED`, fanotify/inotify, `flock`), `directories 6`.
- **AI audit engine**: `clv3000-security-use` using `adk-rust` (`LlmAgent`/`Runner`, OpenAI-compatible), `tokio`/`futures`; `reqwest` (rustls, JSON) only for bounded "Test connection" probe; API key in `config.toml` (0600).
- **Testing**: `egui_kittest 0.36.1` headless UI; `dnsd` with in-memory `FakeDns` (`test-util`); `ui_preview.rs` renders windows to PNG (`CLV3000_PREVIEW_SCALE` 1–4), incl. AI report/running; `tests/live_audit.rs` opt-in live test.
- **Packaging**: `packaging/build-deb.sh` ships three binaries; `snap/snapcraft.yaml` builds `core26` **classic** snap; release size-first (`opt-level="s"`, `lto`, `panic="abort"`, `strip`).
- **External programs**: ClamAV suite, `pkexec`, `systemctl`, `apt-get`, `notify-send`.

## System Boundaries
| Boundary | Interaction | Trust and constraints |
|---|---|---|
| ClamAV engine | `clamscan` batch (deep), private clamd `INSTREAM`, system clamd for exec gate/batches | stdout **untrusted**; parse failure/`Err` never "clean"; connect probe gates batch |
| Version probing | one `clamscan -V` in agent yields engine+DB version; GUI never shells out | misparse degrades to readable string |
| System clamd | watcher needs system `clamd`; `OnAccessExcludeUname` no longer required, clamd uid ignored | distro `MaxFileSize 25M` would report oversized files OK, so limits 100M/200M |
| Root privilege | units `clv3000-clamonacc.service` (`agent --rtwatch`), `clv3000-dns.service` (`clv3000-dns serve`), legacy `pkexec` | `/etc/clv3000` root-owned, logs `/var/log/clv3000`, journal `/var/lib/clv3000` |
| System resolver | `clv3000-dns` holds `osdns` lease, publishes `dns-status.json`; GUI reads that or `/etc/resolv.conf` if absent | dead pid, >30 s stale or bad schema falls back to file; VPN resolvers show `conflict`; DoH/VPN DNS out of scope |
| AI inference endpoint | only agent runs rules and calls OpenAI-compatible chat-completions via `adk-rust`; GUI sends `StartAiAudit`/`CancelAiAudit`/`ProbeAi` | rule leads injected as untrusted baseline; model output untrusted, never executes actions; report parsed into `AuditReport` with coverage notes; API key local (0600 `config.toml`/`CLV3000_AI_*`); probe timeout 5–60 s; budget 50 calls/40 findings |
| AI audit tools and context | read-only `/proc`, filesystem/persistence/logs/credentials/exfil, preview, fixed-arg `dpkg -V`/`rpm -Va`, ClamAV callback; context: ClamAV status, history, ignored/quarantined paths, integrity alerts | no writes/shell; secrets redacted; credential stores via metadata/exposure flags; symlinks canonicalized; evidence closure drops unverified paths/PIDs, downgrades severity; CLV3000/ignored/quarantined suppressed; only inspected single-path file findings suggest quarantine/delete; protected dirs refused; GUI confirms destructive actions; budgets; coverage notes in report |
| IPC trust | `SO_PEERCRED` + `/proc/<pid>/exe`; `ReadOnly`/`Control`/`Destructive` tiers | same uid or root; stop-protection/shutdown need installed binary; old agents auto-restart/retry once on AI requests |
| Integrity baseline | keyed manifest of CLV3000 files in agent; tamper alerts in agent status and AI context | user-space only; keyed MAC; package upgrades legitimately rewrite product files and are expected context |

## Code Map Index
| Concept | Location | Notes |
|---|---|---|
| Dual-process boundary and IPC | `src/lib.rs:1`, `src/main.rs:1`, `src/agent.rs` (`Request`/`Response`/`AgentEvent`/`RequestClass`) | line JSON; `Subscribe` stays open; AI requests: `StartAiAudit`/`CancelAiAudit`/`ProbeAi` |
| Agent loop and GUI client | `src/agent.rs` (`IDLE_TICK`/`SCAN_TICK`), `src/agent_client.rs` (`send_ai`, `start_ai_audit`, `probe_ai`) | shorter tick while scanning; 5 s send timeout, 3 s watchdog; AI audit thread + progress/result channels |
| AI audit engine and tools | `crates/clv3000-security-use/src/` (`engine.rs`, `rules.rs`, `prompt.rs`, `shared.rs`, `types.rs`, `tools/*`) | `run_blocking`/`probe_blocking`; rules + baseline before model; 14 read-only tools incl. `review_logs`/`verify_packages`/`collect_credentials`/`collect_exfiltration`/`scan_with_clamav`; `report_findings` only output; evidence closure + coverage notes |
| AI audit UI and actions | `src/app/core/ai.rs` (`AiAuditState`, `FindingAction`, `apply_action`), `src/app/pages/ai_audit.rs` (`ai_audit_page`), `src/app/settings.rs` (AI tab) | progress/report cards incl. coverage notes; only file findings offer actions; persisted in `config.last_ai_audit`; draft AI settings with Save + Test connection |
| AI audit configuration | `src/config.rs` (`AiOptions`, `resolved()`, `last_ai_audit`), `src/localtime.rs` (`Timestamp::from_unix`) | `base_url`, `api_key`, `model`, `timeout_minutes`; env fallback; key in `config.toml` (0600) |
| Scan engine, profiles, cancellation | `src/scan/engine.rs`, `src/scan/mod.rs`, `src/config.rs` (`DatabaseProfile`, `ScanAction`) | daemon probed at prescan, started only for misses |
| Private clamd lifecycle | `src/scan/clamd.rs` (`reachable`, `running_backend`, `ensure_for_scan`, `expected_conf`) | `reachable` = real connect; restart on profile switch |
| Cache and invalidation | `src/scan/cache.rs` (`db_revision`, `FileStamp`, `quick_hash`) | DB change invalidates all; deltas compact at 20k lines |
| Real-time state and watcher | `src/realtime.rs` (`Status`, `SkipRecord`, `parse_skip`), `src/rtwatch.rs` (`WatchConfig`, `EXEC_WORKERS_MAX`) | `Degraded` ≠ `Failed`; fail-open exec pool logged |
| SecureNet service | `src/dnsd.rs` (`change_plan`, `plan_kind`, `StatusReport`, `classify`), `src/bin/clv3000-dns.rs`, `src/paths.rs` (`dns_*`) | schema 1; `is_live()` = pid + <30 s |
| Resolver state for GUI | `src/securenet.rs` (`DnsStatus`, `Mixed`, `read_snapshot`), `src/app/core/securenet.rs` (`SecureNetState`, `status_headline`) | GUI reads `dns-status.json` with `resolv.conf` fallback; observed status never assumed |