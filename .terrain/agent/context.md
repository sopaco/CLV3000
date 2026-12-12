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
- **Low-end friendly**: release uses `opt-level="s"` + `lto` + `panic=abort` + `strip`; caches have capacity and TTL caps.
- No bundled ClamAV binaries; prefer the distro package installed via apt.
- **Self-protection is user-space only**: IPC peer authentication and an integrity baseline raise the bar, but do not defend against root.
## Architecture
Two executables share one library crate (`src/lib.rs`), forming the classic two-process split "GUI client + privileged agent". The agent binary additionally carries a root-only real-time engine and a supervisor mode.

| Container | Responsibility | Entry |
|---|---|---|
| `clv3000` (GUI) | eframe/egui rendering and interaction, single-instance forwarding, read-only mirror of agent state | `src/main.rs` → `src/app/app_shell.rs` |
| `clv3000-agent` (daemon) | **Only** owner of clamscan/freshclam/clamd/clamdscan, auto-scan and auto-update scheduling, real-time detection handling, integrity checks | `src/bin/clv3000-agent.rs` → `src/agent.rs::run` |
| `clv3000-agent --rtwatch` | Root fanotify/inotify engine run by systemd; exec gate plus async batch scanning; reads only `/etc/clv3000/rtwatch.toml` | `src/agent.rs::run_rtwatch` → `src/rtwatch.rs` |
| `clv3000-agent --supervise` | Singleton supervisor that respawns the daemon with backoff | `src/bin/clv3000-agent.rs` → `src/supervisor.rs::run` |
| Shared lib | Config, paths, scan orchestration, cache, quarantine, system integration | `src/lib.rs` |

Layers (top-down):

- **Presentation** `src/app/`: `app_shell.rs` (`App` and the `eframe::App` impl), `chrome.rs` (borderless self-drawn title bar and resize grips), `pages/` (Dashboard / Scan / VirusDb / SecureNet / History rendering), `settings.rs` (settings page), `core/` (cross-frame state `AppCore` and per-page substates), `events.rs` (consumption of forwarded requests).
- **Domain services** `src/scan/` (engine adapter + target enumeration + cache), `src/realtime.rs` (manager/state and legacy fallback), `src/rtwatch.rs` (root watcher engine), `src/quarantine.rs`, `src/securenet.rs`, `src/freshclam.rs`, `src/auto_scan.rs`.
- **Platform integration** `src/paths.rs`, `src/config.rs`, `src/system_setup.rs`, `src/realtime_service.rs`, `src/autostart.rs`, `src/single_instance.rs`, `src/wakeup.rs`, `src/notify.rs`, `src/sysmon.rs`, `src/selfprotect.rs`, `src/supervisor.rs`.
- **IPC** `src/agent.rs` (protocol + server + peer auth) / `src/agent_client.rs` (client + subscription thread + watchdog).

Main dependency direction: `app/*` → `agent_client` / `realtime_view` / `config` / `sysmon`; `agent` → `scan` / `realtime` / `rtwatch` / `freshclam` / `quarantine` / `auto_scan` / `selfprotect` / `co

…
## Module Map
| Module | Responsibility | Primary paths |
|---|---|---|
| Agent and IPC protocol | `Request`/`Response`/`AgentEvent`, `RequestClass` tiers, socket server, heartbeat, subscription push, `--rtwatch` entry | `src/agent.rs`, `src/agent_client.rs`, `src/bin/clv3000-agent.rs` |
| Scan engine adapter | One-shot `clamscan` spawn (`--file-list` temp file, `-v --stdout`), cancel watchdog, clamd backend choice | `src/scan/engine.rs`, `src/scan/clamd.rs` |
| Scan target enumeration | Quick scan reads `/proc/<pid>/{exe,maps}` and dedupes by inode; full scan filters mounts by risky types and streams the walk list to disk | `src/scan/quick_scan.rs`, `src/scan/full_scan.rs` |
| File-gene cache | BLAKE3 content hash → last verdict; bound to `db_revision` + TTL + LRU cap; path index and immutable `CacheSnapshot` for parallel prescan | `src/scan/cache.rs` |
| Real-time protection | Exec-gated fanotify engine (`FAN_OPEN_EXEC_PERM` → INSTREAM to clamd, deny on hit), async batch `clamdscan --multiscan`, trust cache, name-based generated-tree exclusion; systemd unit, install script, clamd limit raising; legacy pkexec `clamonacc` fallback | `src/rtwatch.rs`, `src/realtime_service.rs`, `src/realtime.rs`, `src/realtime_view.rs`, `src/ftsfix.c` |
| Self-protection and supervision | `SO_PEERCRED` peer auth, destructive-request gating, MAC'd integrity manifest of config/autostart/binaries/unit/`rtwatch.toml`; singleton supervisor with restart backoff | `src/selfprotect.rs`, `src/supervisor.rs` |
| GUI shell, pages, settings | `App` assembly, `AppCore` cross-frame state, agent event dispatch, toasts, five pages, settings tabs, history tabs, chrome, window-size persistence | `src/app/app_shell.rs`, `src/app/core/`, `src/app/events.rs`, `src/app/pages/`, `src/app/settings.rs`, `src/app/chrome.rs` |
| Config and paths | `config.toml` read/write with `flock` cross-process lock, history caps, generated-dir rules, XDG resolution | `src/config.rs`, `src/paths.rs`, `src/localtime.rs` |
| Threat handling | Quarantine move (blake3 naming), restore, permanent delete, rollback on failure | `src/quarantine.rs` |
| Virus DB and system deps | `freshclam` privileged run with service avoidance, apt install guidance, component probing | `src/freshclam.rs`, `src/system_setup.rs`, `src/clamav_info.rs` |
| SecureNet | `/etc/reso

…
## Core Flows
### 1. Manual quick scan

1. The user clicks Start; `AppCore` sends `Request::StartScan{kind: Quick, trigger, target, paths}` via `agent_client::request_scan`; if the agent is unreachable, `ensure_running()` launches the sibling `clv3000-agent --supervise`.
2. The agent spawns `quick_scan::run`: `snapshot_pids()`, then read `/proc/<pid>/exe` and `maps`, dedupe by `(st_dev, st_ino)` (snap multi-path duplicates), and compute the exact total first so the UI can draw a progress ring.
3. Paths go to `engine::run`: pick database files from `DatabaseProfile`, submit them at once via `--file-list=<temp file>` (or `clamdscan` for speed).
4. Each `-v --stdout` line is parsed into `ScanEvent::{Progress, Threat, Incomplete, Skipped}` and returned over a channel to the agent loop.
5. The agent converts `ScanEvent` into `AgentEvent` for all subscribers; the GUI's `poll_background` consumes it into `ScanPageState`, and `wakeup::wake()` schedules a repaint.
6. On finish a `ScanRecord` is written to `config.toml` (`threats_found` / `unresolved` / `cancelled`); the user applies a `ScanAction` (Quarantine / Delete / Report).

### 2. Full-disk scan with cancel/pause

1. `full_scan::run` parses the mount table; the boot disk is always `/`, removable disks are detected from `/proc/self/mounts`, and network mounts plus kernel pseudo-filesystems are pruned.
2. The walk phase uses `WalkListWriter` to **append paths to a temp file as they are found**, keeping only counters in memory; a `WalkProgress` is reported about every 100 files.
3. After the walk, `engine` reads the list back and hands chunks to several workers for prescan and cache lookup; hits reuse the stored verdict, misses are batched for scanning.
4. Cancel: the GUI sends `CancelScan`, the agent sets `CancelFlag`, the watchdog thread kills the child; pause/resume uses `SIGSTOP` / `SIGCONT`.

### 3. Real-time protection: enable, gate, handle detections

1. The user enables protection; the GUI sends `Request::Realtime{action: Start}`. The agent preflights (system `clamd` + `clamdscan` for the systemd path; `clamonacc` and polkit only for the fallback) and installs the service.
2. On systemd hosts `realtime_service` writes `rtwatch.toml`, a `clamdscan.conf` containing only `LocalSocket`, and `clv3000-clamonacc.service` (kept name, `ExecStart=<agen

…
## Tech Stack
- **Language/build**: Rust `edition = "2024"`, `version 0.7.8`; `build.rs` compiles `src/ftsfix.c` into `libclv3000_ftsfix.so` on Linux (`has_ftsfix` cfg), degrading silently if `cc` fails.
- **GUI**: `eframe 0.36.1` (`glow`, explicit `x11` + `wayland`), `egui 0.36.1`; no native title bar; `image 0.25` (png only) for icons.
- **Serialization/config**: `serde` + `serde_json` (line JSON IPC, integrity manifest), `toml 1.1` (`config.toml`, `rtwatch.toml`); new fields always `#[serde(default)]`.
- **Traversal/hashing**: `walkdir 2.5`, `blake3 1` (content "file gene", quarantine names, keyed MAC for the manifest).
- **System info**: `sysinfo 0.39.6` (CPU/memory sampling), `libc` (`localtime_r`, `SO_PEERCRED`, fanotify/inotify, `flock`), `directories 6` (XDG).
- **Testing**: `egui_kittest 0.36.1` (`snapshot`) for headless UI and visual regression; shim semantics covered by `tests/ftsfix_shim.rs`; `src/app/ui_preview.rs` renders whole-window states to PNG.
- **Packaging**: `packaging/build-deb.sh` builds the `.deb`; `snap/snapcraft.yaml` builds a `core26` **classic** snap (both binaries into `bin/`, fts shim under `lib/clv3000`); release profile is size-first (`opt-level="s"`, `lto=true`, `codegen-units=1`, `panic="abort"`, `strip=true`).
- **External programs**: ClamAV suite (`clamscan` / `freshclam` / `clamd` / `clamdscan` / `clamonacc` legacy only), `pkexec`, `systemctl`, `apt-get`, `notify-send`.
## System Boundaries
| Boundary | Interaction | Trust and constraints |
|---|---|---|
| ClamAV engine | Child `clamscan` (temp file-list), local socket `clamdscan` (`--multiscan`), clamd `INSTREAM` for the exec gate | clamscan/clamd stdout is **untrusted input**; parse failures must never be promoted to "clean" |
| System clamd | The watcher requires system `clamd`; `OnAccessExcludeUname` is no longer required, and the clamd uid is ignored in the watcher to avoid self-scan storms | Distro defaults (`MaxFileSize 25M`) would report oversized files as OK, so the install script raises limits and adds a `Nice=10` drop-in |
| Root privilege | `systemctl` unit `clv3000-clamonacc.service` running `/usr/lib/clv3000/clv3000-agent --rtwatch --config=/etc/clv3000/rtwatch.toml`; legacy `pkexec` fallback | Config and unit live in root-owned `/etc/clv3000`, logs in `/var/log/clv3000`, cache in `/var/lib/clv3000` (0700); the user's `~/.config/CLV3000/config.toml` is only an "intent" until polkit-authorized; shell arguments are quoted, never interpreted |
| IPC trust | `SO_PEERCRED` uid/gid/pid + `/proc/<pid>/exe`; `ReadOnly` / `Control` / `Destructive` tiers | Same uid (or root) required; stop-protection and shutdown require the peer binary to come from the install directory, so arbitrary same-user scripts cannot disable protection |
| Integrity baseline | Keyed BLAKE3 MAC over tracked files in `~/.config/CLV3000/integrity.json` with a 0600 key | Manifest corruption is reported and rebuilt; upgrades/rebuilds refresh the baseline; a same-uid attacker who reads the key can still forge it |
| Filesystem | `/proc/<pid>/{exe,maps}`, `/proc/self/mounts`, `/etc/resolv.conf`, `/etc/clamav/clamd.conf` | Protected process paths are skipped during enumeration and not counted as incomplete; `/etc/resolv.conf` is backed up as `.clv3000.bak` |
| Package management/services | `apt-get` installs `clamav` / `clamav-freshclam` / `clamav-daemon`; `systemctl` enables/starts/stops services | Install only what is missing; `/var/lib/clamav` lock conflicts are avoided by stopping the updater service first |
| Desktop integration | XDG autostart `~/.config/autostart/clv3000-agent.desktop` (`--supervise`), `notify-send` | Autostart starts the agent, not the GUI; notification failures are silent and bodies carry counts only |
| Local persisten

…
## Code Map Index
| Concept | Location | Notes |
|---|---|---|
| Dual-process boundary declaration | `src/lib.rs:1`, `src/main.rs:1`, `src/agent.rs:1` | Module docs define "who owns ClamAV" |
| IPC protocol and tiers | `src/agent.rs` (`Request` / `Response` / `AgentEvent` / `RequestClass`) | Line JSON; `Subscribe` connection stays open |
| Agent loop and scheduling constants | `src/agent.rs` (`IDLE_TICK` / `SCAN_TICK` / `AUTO_UPDATE_INTERVAL` / `INTEGRITY_INTERVAL`) | Shorter tick while scanning to push progress faster |
| GUI client and watchdog | `src/agent_client.rs` | `send` has a 5 s read timeout; subscription has none; 3 s watchdog |
| Scan engine and cancellation | `src/scan/engine.rs`, `src/scan/mod.rs` (`ScanKind` / `ScanTrigger` / `IncompleteReason`) | One spawn + `--file-list`; `--scan-elf=yes`, `--scan-pe=no` |
| Database profile and actions | `src/config.rs` (`DatabaseProfile`, `ScanAction`) | Profiles apply to on-demand scans only, not the system clamd |
| Cache key and invalidation | `src/scan/cache.rs` (`db_revision` + `TTL_SECS` + `MAX_ENTRIES`, `CacheSnapshot`) | DB change invalidates everything; snapshots avoid cross-worker lock deadlocks |
| Quarantine naming | `src/quarantine.rs` (`quarantine_file`) | `blake3(path+timestamp)` first 16 chars + `.quarantined` |
| Real-time state machine | `src/realtime.rs` (`Status`) | `Degraded` vs `Failed` must stay distinct so user authorization is not wiped |
| Exec-gated watcher engine | `src/rtwatch.rs` (`WatchConfig`, `Paths`, `CONFIG_VERSION`, `MAX_FILE_SIZE`) | Exec sync gate over INSTREAM; async batches; `/etc/clv3000/rtwatch.toml` version gates upgrades |
| systemd unit and root boundary | `src/realtime_service.rs` (`SERVICE_NAME`, `unit_text`, `install_script`, `raise_clamd_limits`) | Unit name kept from clamonacc era; config/log/cache in root-owned dirs |
| Self-protection | `src/selfprotect.rs` (`Peer`, `policy`, `TamperInfo`, `tracked`, `verify_all`) | SO_PEERCRED auth + MAC'd manifest; pure policy functions kept testable |
| Agent supervision | `src/supervisor.rs` (`run`, `RestartPolicy`) | `flock` singleton, 1–10 s backoff, stops after 8 fast failures |
| Path resolution | `src/paths.rs` (`clamscan_path` / `agent_socket` / `app_data_dir` / `quarantine_dir`) | `/usr/bin` first, then `<exe>/clamav/`, then PATH fallback |
| Single i

…