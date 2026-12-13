---
type: agent_context
project: clv3000
title: Agent Architecture Context
source: .
---

## Project Overview
CLV3000 is an open-source, free system-level security desktop application written in Rust. It uses ClamAV as its detection engine and targets Linux (Debian/Ubuntu first, with a degraded path on non-systemd systems). It provides an exec-gated fanotify real-time engine, lightning (running-process) scan, full-disk scan, SecureNet DNS filtering, and quarantine/restore/delete/ignore after detection.

Key constraints:

- **Process separation is a hard constraint**: the GUI performs no ClamAV operation; the resident agent `clv3000-agent` does all of it over Unix-socket IPC. Protection and scheduled work must keep running after the GUI closes.
- **No "fake clean"**: files over the size cap or unreadable must be counted as `skipped` / `incomplete`, never silently reported OK.
- **Low-end friendly**: release uses `opt-level="s"` + `lto` + `panic=abort` + `strip`; caches have capacity and TTL caps; hot paths avoid per-event allocations and redundant directory reads.
- No bundled ClamAV binaries; prefer the distro package installed via apt.
- **Self-protection is user-space only**: IPC peer authentication and an integrity baseline raise the bar, but do not defend against root.
## Architecture
Two executables share one library crate (`src/lib.rs`): the classic two-process split "GUI client + privileged agent". The agent binary also carries a root-only real-time engine and a supervisor mode.

| Container | Responsibility | Entry |
|---|---|---|
| `clv3000` (GUI) | eframe/egui rendering and interaction, single-instance forwarding, read-only mirror of agent state | `src/main.rs` → `src/app/app_shell.rs` |
| `clv3000-agent` (daemon) | **Only** owner of clamscan/freshclam/clamd/clamdscan, auto-scan and auto-update scheduling, real-time detection handling, integrity checks, version probing | `src/bin/clv3000-agent.rs` → `src/agent.rs::run` |
| `clv3000-agent --rtwatch` | Root fanotify/inotify engine run by systemd; exec gate plus async batch scanning; reads only `/etc/clv3000/rtwatch.toml` | `src/agent.rs::run_rtwatch` → `src/rtwatch.rs` |
| `clv3000-agent --supervise` | Singleton supervisor that respawns the daemon with backoff | `src/bin/clv3000-agent.rs` → `src/supervisor.rs::run` |
| Shared lib | Config, paths, scan orchestration, cache, quarantine, system integration | `src/lib.rs` |

Layers (top-down):

- **Presentation** `src/app/`: `app_shell.rs` (`App`), `chrome.rs` (title bar, grips, sidebar version link), `pages/`, `settings.rs`, `core/` (`AppCore`), `events.rs`.
- **Domain services** `src/scan/` (engine, enumeration, cache), `src/realtime.rs`, `src/rtwatch.rs`, `src/quarantine.rs`, `src/securenet.rs`, `src/freshclam.rs`, `src/auto_scan.rs`.
- **Platform integration** `src/paths.rs`, `src/config.rs`, `src/system_setup.rs`, `src/realtime_service.rs`, `src/autostart.rs`, `src/single_instance.rs`, `src/wakeup.rs`, `src/notify.rs`, `src/sysmon.rs`, `src/system_info.rs`, `src/selfprotect.rs`, `src/supervisor.rs`.
- **IPC** `src/agent.rs` (protocol + server + peer auth) / `src/agent_client.rs` (client + subscription thread + watchdog).

Main dependency direction: `app/*` → `agent_client` / `realtime_view` / `config` / `sysmon` / `system_info`; `agent` → `scan` / `realtime` / `rtwatch` / `freshclam` / `quarantine` / `auto_scan` / `selfprotect`; engine and watcher share `scan::cache` + `scan::clamd`.
## Module Map
| Module | Responsibility | Primary paths |
|---|---|---|
| Agent and IPC protocol | `Request`/`Response`/`AgentEvent`, `RequestClass` tiers, socket server, heartbeat, `RealtimeSnapshot` with skips/errors, `AgentStatus.engine_version`, one `clamscan -V` per version refresh (engine + DB, always rebroadcast), `--rtwatch` entry | `src/agent.rs`, `src/agent_client.rs`, `src/bin/clv3000-agent.rs` |
| Scan engine adapter | Prescan (path index / BLAKE3) then one `clamscan --file-list` batch (deep mode) or single-read `INSTREAM` into a private clamd; prescan only *probes* a running daemon (`running_backend`), the daemon is started/re-calibrated after prescan only if work remains, and its socket is connect-tested (`reachable`) so a stale socket file cannot degrade a batch to "Inaccessible"; cancel watchdog; `Error` event with no engine; cache write gated by `FileStamp` | `src/scan/engine.rs`, `src/scan/clamd.rs` |
| Scan target enumeration | Quick scan reads `/proc/<pid>/{exe,maps}`, dedupes by inode; full scan prunes risky mounts and streams the walk list to disk | `src/scan/quick_scan.rs`, `src/scan/full_scan.rs` |
| File-gene cache | BLAKE3 hash → verdict; `db_revision` + TTL + LRU caps; `FileStamp` path index with `quick_hash`, append-only `*.delta` compacted at 20k lines, lock-free persist, `CacheSnapshot` for parallel prescan | `src/scan/cache.rs` |
| Real-time protection | Exec gate (`FAN_OPEN_EXEC_PERM` → INSTREAM, deny on hit) on a bounded pool (≤4 threads, 512 slots, 10 s, fail-open **and** logged); async batches stream each file **once** into clamd `INSTREAM` (verdict + BLAKE3 from the same read), `clamdscan --multiscan` only as no-socket fallback; the event-reader thread filters by path prefix only (name rules stay on the batch thread); per

-`(dev,ino)` identity cache, 1 s retry tick, 60 s compensation throttle, `CLV3000-SKIP`/`-ERROR` lines | `src/rtwatch.rs`, `src/realtime_service.rs`, `src/realtime.rs`, `src/realtime_view.rs` |
| Self-protection and supervision | `SO_PEERCRED` peer auth, destructive gating, keyed manifest of config/binaries/unit/`rtwatch.toml`, git build id; singleton supervisor with backoff | `src/selfprotect.rs`, `src/supervisor.rs` |
| GUI shell, pages, settings | `App` assembly, `AppCore` state, agent event dispatch, toasts, five pages, five settings ta

…
## Core Flows
### 1. Manual quick scan

1. The user clicks Start; `AppCore` sends `Request::StartScan{kind: Quick,…}` via `agent_client::request_scan`; an unreachable agent is launched by `ensure_running()` (`--supervise`).
2. `quick_scan::run` snapshots PIDs, reads `/proc/<pid>/{exe,maps}`, dedupes by `(st_dev, st_ino)` and computes the exact total first for the progress ring.
3. `engine::run` prescans via the path index (`quick_hash`) or a fresh BLAKE3; hits count as scanned, and a missing engine emits `ScanEvent::Error`. Prescan only looks for an already-running, correctly-configured clamd (`running_backend`) — it never starts one, so an all-cache-hit full scan pays no virus-database load.
4. Only if misses remain is the private clamd started or re-calibrated (`ensure_for_scan`), and only after a real connect test: a socket file left behind by a crashed daemon is detected (`reachable`) instead of ending the batch with every file "Inaccessible". Misses then stream over `INSTREAM` (hash and scanned bytes from one read) or, in deep mode, batch into one `clamscan --file-list` spawn, since archive switches are daemon-side; a daemon that cannot start degrades to standalone `clamscan`.
5. `ScanEvent::{Progress, Threat, Incomplete, Skipped, Error}` lines are republished as `AgentEvent`, folded into `ScanPageState`, and trigger a repaint.
6. On finish a `ScanRecord` (`threats_found`/`unresolved`/`cancelled`/`skipped`) lands in `config.toml`; the user applies a `ScanAction`.

### 2. Full-disk scan with cancel/pause

1. `full_scan::run` parses the mount table; the boot disk is always `/`, removable disks are detected from `/proc/self/mounts`, and network mounts plus kernel pseudo-filesystems are pruned.
2. The walk phase uses `WalkListWriter` to **append paths to a temp file as they are found**, keeping only counters in memory; a `WalkProgress` is reported about every 100 files.
3. After the walk, `engine` reads the list back and hands chunks to several workers for prescan and cache lookup; hits reuse the stored verdict, misses are batched for scanning.
4. Cancel: the GUI sends `CancelScan`, the agent sets `CancelFlag`, the watchdog thread kills the child; pause/resume uses `SIGSTOP` / `SIGCONT`.

### 3. Real-time protection: enable, gate, handle detections

1. The user enables protection; the GUI send

…
## Tech Stack
- **Language/build**: Rust `edition = "2024"`, `version 0.7.9`; `build.rs` injects `CLV3000_BUILD_COMMIT` (short git hash, `unknown` without `.git`) for the self-protection build id.
- **GUI**: `eframe 0.36.1` (`glow`, `links`, explicit `x11` + `wayland`; `links` is what makes `Context::open_url` hand About-page links to the system browser), `egui 0.36.1`; no native title bar; `image 0.25` (png only) for icons.
- **Serialization/config**: `serde` + `serde_json` (line JSON IPC, integrity manifest, `CLV3000-SKIP`/`-ERROR` records), `toml 1.1` (`config.toml`, `rtwatch.toml`); new fields always `#[serde(default)]`.
- **Traversal/hashing**: `walkdir 2.5`, `blake3 1` (content "file gene", quarantine names, keyed MAC).
- **System info**: `sysinfo 0.39.6` (per-frame CPU/memory sampling in `sysmon`; one-shot `SystemInfo` snapshot of OS/CPU/RAM/disks cached in a `OnceLock` for the About tab), `libc` (`localtime_r`, `SO_PEERCRED`, fanotify/inotify, `flock`), `directories 6` (XDG).
- **Testing**: `egui_kittest 0.36.1` (`snapshot`) for headless UI; `src/app/ui_preview.rs` renders whole-window states to PNG at 2x (`CLV3000_PREVIEW_SCALE` 1–4).
- **Packaging**: `packaging/build-deb.sh` builds the `.deb`; `snap/snapcraft.yaml` builds a `core26` **classic** snap; release is size-first (`opt-level="s"`, `lto=true`, `codegen-units=1`, `panic="abort"`, `strip=true`).
- **External programs**: ClamAV suite (`clamscan` / `freshclam` / `clamd` / `clamdscan` / `clamonacc` legacy only), `pkexec`, `systemctl`, `apt-get`, `notify-send`.
## System Boundaries
| Boundary | Interaction | Trust and constraints |
|---|---|---|
| ClamAV engine | Child `clamscan` (batch file-list, deep mode), a **user-private clamd** from a generated `clamd.conf` (socket in `$XDG_RUNTIME_DIR/CLV3000/`) via `INSTREAM`, system clamd for the exec gate and real-time batches | stdout is **untrusted**; parse failures and `Err` verdicts never become "clean"; the daemon's cap matches the prescan cap, so oversized files are reported, not "OK"; socket existence is not liveness — a connect probe gates every batch and picks the INSTREAM vs `clamdscan` path |
| Version probing | One `clamscan -V` in the agent yields engine + database version; the GUI never shells out | Missing engine/misparse degrades to a readable string or the DB file summary, never a crash; unchanged values are still rebroadcast so the GUI clears its "requested" latch |
| System clamd | The watcher requires system `clamd`; `OnAccessExcludeUname` is no longer required and the clamd uid is ignored (self-scan storms) | Distro defaults (`MaxFileSize 25M`) report oversized files as OK, so the installer raises limits to 100M/200M plus a `Nice=10` IO drop-in |
| Root privilege | `systemctl` unit `clv3000-clamonacc.service` running `/usr/lib/clv3000/clv3000-agent --rtwatch --config=/etc/clv3000/rtwatch.toml`; legacy `pkexec` fallback | Config and unit in root-owned `/etc/clv3000`, logs in `/var/log/clv3000`, cache in `/var/lib/clv3000`; `~/.config/CLV3000/config.toml` stays an "intent" until polkit-authorized |
| IPC trust | `SO_PEERCRED` uid/gid/pid + `/proc/<pid>/exe`; `ReadOnly` / `Control` / `Destructive` tiers | Same uid (or root); stop-protection and shutdown require the installed binary |
| Integrity baseline | Keyed BLAKE3 MAC over tracked files in `~/.config/CLV3000/integrity.json` with a 0600 key | Corruption is rebuilt and reported; the build id lets upgrades refresh it; a same-uid attacker can still forge it |
| Filesystem | `/proc/<pid>/{exe,maps}`, `/proc/self/mounts`, `/proc/meminfo` (via sysinfo), `/etc/resolv.conf`, `/etc/clamav/clamd.conf`, `$XDG_RUNTIME_DIR` | Protected process paths are skipped, not counted as incomplete; `/etc/resolv.conf` is backed up as `.clv3000.bak`; runtime dir avoids the ~108-byte limit |
| Package management and desktop | `apt-get` installs `clamav`/`clamav-freshcl

…
## Code Map Index
| Concept | Location | Notes |
|---|---|---|
| Dual-process boundary and IPC | `src/lib.rs:1`, `src/main.rs:1`, `src/agent.rs` (`Request`/`Response`/`AgentEvent`/`RequestClass`/`RealtimeSnapshot`) | Line JSON; `Subscribe` stays open; snapshots carry skips + errors |
| Agent loop and GUI client | `src/agent.rs` (`IDLE_TICK`/`SCAN_TICK`, `ClamAvInfo` refresh thread), `src/agent_client.rs` | Shorter tick while scanning; 5 s send timeout, 3 s watchdog |
| Scan engine, profiles, cancellation | `src/scan/engine.rs`, `src/scan/mod.rs` (`ScanKind`/`ScanTrigger`/`ScanEvent::Error`), `src/config.rs` (`DatabaseProfile`, `ScanAction`) | `--scan-elf=yes`, `--scan-pe=no`; single-read `INSTREAM`; profiles skip the system clamd; daemon probed at prescan, started lazily only when misses remain |
| Private clamd lifecycle | `src/scan/clamd.rs` (`reachable`, `backend`, `running_backend`, `ensure_for_scan`, `scan_reader`, `ENSURE_LOCK`, `expected_conf`) | `reachable` = real connect (stale socket file ≠ live daemon); `expected_conf` misses restart clamd so the DB profile actually switches |
| Cache key and invalidation | `src/scan/cache.rs` (`db_revision`, `FileStamp`, `quick_hash`, `remember_path_hash`, `CacheSnapshot`) | DB change invalidates all; deltas compact at 20k lines |
| Real-time state machine | `src/realtime.rs` (`Status`, `SkipRecord`, `ErrorRecord`, `parse_skip`, `parse_error`) | `Degraded` vs `Failed` must not wipe authorization; skips are never "clean" |
| Exec-gated watcher and unit | `src/rtwatch.rs` (`WatchConfig`, `CONFIG_VERSION`, `EXEC_WORKERS_MAX`, `RETRY_CHECK_INTERVAL`, `flush_instream`, `prepare(defer_hash)`), `src/realtime_service.rs` | Single-read INSTREAM batches, `clamdscan` fallback; bounded exec pool (fail-open + logged); path-prefix-only check on the reader thread |
| Self-protection and supervision | `src/selfprotect.rs` (`Peer`, `policy`, `tracked`, `build_id`), `src/supervisor.rs` | SO_PEERCRED + MAC'd manifest; `flock` singleton, 1–10 s backoff |
| About tab and version/system info | `src/app/settings.rs` (`about_tab`, `about_content`, `info_row`, `link_row`), `src/clamav_info.rs` (`gather`), `src/system_info.rs` (`SystemInfo::gather`, `cached`), `src/app/core/virus_db.rs` (`engine_version`) | One `clamscan -V` for engine + DB; `OnceLock` specs; links open via `Con

…