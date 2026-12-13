# Desktop Integration Domain

**Module path:** `src/notify.rs`, `src/folder_picker.rs`, `src/autostart.rs`, `src/localtime.rs`, `src/wakeup.rs`, `src/sysmon.rs`, `src/cli.rs`
**Generated:** 2026-12-13

---

## Overview

This module is the collection of small bridges between CLV3000 and the Linux desktop. It sends
notifications, opens native folder pickers, writes a login autostart entry, converts times for
scheduled scans, wakes the UI when work completes, samples CPU and memory, and parses the
command line. None of these are the product's core value, but each is a place where a desktop
application can become annoying or fragile if done carelessly.

The unifying rule is that every one of these facilities is optional. A minimal desktop may
have no notification daemon, no zenity, no `DISPLAY`, or no `WAYLAND_DISPLAY`. The module
therefore fails silently or degrades to a manual path rather than blocking the scan path. A
missing notification must never turn a successful scan into an error.

There is one safety rule specific to notifications: the body contains counts only, never file
paths or virus names. Scanner output is untrusted input, and paths are private. The
notification is a summary, not a channel for attacker-controlled text.

---

## Core Features

1. **Desktop notifications** — `notify::send` uses `notify-send` and reaps the child process.
2. **Native pickers** — `folder_picker` uses zenity or kdialog, with a manual-entry fallback.
3. **Login autostart** — `autostart` writes an XDG `.desktop` file for the agent.
4. **Local time** — `Timestamp` and `localtime` provide schedule arithmetic.
5. **UI wakeups** — `wakeup::wake` schedules a repaint from a background thread.
6. **Resource sampling** — `sysmon` produces `ResourceSample` values at 1 Hz.
7. **CLI parsing** — `cli::parse_scan_path` extracts `--scan-path`.

---

## Key Components

The table is a list of independent conveniences. Each could be removed without affecting
detection, which is exactly why each is allowed to fail quietly.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `notify::send` | `src/notify.rs` | Send a desktop notification, silently ignore failure |
| `folder_picker` | `src/folder_picker.rs` | Native directory picker with availability probe |
| `autostart` | `src/autostart.rs` | Write/remove the agent autostart entry |
| `Timestamp` / `localtime` | `src/localtime.rs` | Local-time conversion for schedules |
| `wakeup::wake` | `src/wakeup.rs` | Request a UI repaint from another thread |
| `ResourceSample` / `SysMonHandle` | `src/sysmon.rs` | CPU/memory sampling with clean shutdown |
| `cli::parse_scan_path` | `src/cli.rs` | Parse `--scan-path` without a CLI framework |

`SysMonHandle` is a good example of the module's care with lifecycle. Its `Drop` implementation
sets a stop flag and notifies a condition variable, so the sampling thread exits immediately
instead of sleeping until the next one-second tick. That avoids a lingering thread after the
window closes.

---

## Internal Data Flow

Each convenience has its own tiny flow; the shared shape is "detect environment, attempt,
ignore failure". The notification flow shows the pattern.

```mermaid
flowchart TD
    A["scan finished unattended"] --> B["notify::send"]
    B --> C{"DISPLAY or WAYLAND_DISPLAY?"}
    C -->|no| D["return silently"]
    C -->|yes| E["spawn notify-send"]
    E --> F{"spawn ok?"}
    F -->|no| D
    F -->|yes| G["reaper thread waits"]
    G --> H["child reaped, no zombie"]
    I["folder picker requested"] --> J{"zenity or kdialog?"}
    J -->|yes| K["spawn picker, read path"]
    J -->|no| L["manual entry fallback"]
```

**Key steps.**

1. The notification path checks for a graphical session before spawning anything, saving a
   pointless process on headless systems.
2. It spawns `notify-send` with `-a CLV3000` and the appropriate urgency.
3. A dedicated reaper thread calls `wait`, because the agent is long-lived and un-reaped
   children would accumulate until the pid space is exhausted.
4. The folder picker probes for a native tool once and caches the answer, so the settings page
   does not rescan `PATH` every frame.

---

## Key Interfaces and Extension Points

These are free functions with narrow signatures. The module intentionally has no trait
abstraction; the operations are too small to justify one, and a trait would make the silent
failure semantics harder to see.

- **Adding a notification type**: call `notify::send` with a new title/body. Keep the body
  free of paths and virus names.
- **Adding a picker backend**: extend the probe and command construction in `folder_picker`.
  The fallback must remain.
- **Adding a CLI flag**: extend `cli.rs`, but remember that unknown arguments are ignored so
  stale desktop entries still launch the app.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `notify::send`, `wakeup` | Unattended results |
| GUI application | depended on by | `sysmon`, `wakeup`, `folder_picker` | Resource strip and settings |
| Self-protection | depends on | autostart path | Tracked file |
| Config & paths | depends on | XDG paths | Autostart and pickers |
| Scan engine | independent | none | Notification is post-scan only |

This is the most loosely coupled module in the system, which is appropriate: desktop
conveniences should not be able to break detection.

---

## Cross-Module Collaboration Scenarios

**In the Scheduled Scan workflow**, the scan completes with no window open. The agent calls
`notify::send` with a count summary. If there is no graphical session or no notification
daemon, the call returns and the agent proceeds to write history.

**In the Settings workflow**, the user clicks `+` on a path list. `folder_picker` opens a
native dialog; if none is available, the settings page switches to a manual text field. Either
way, the resulting path is added to the appropriate `Vec` in `AppConfig`.

**In the UI Refresh workflow**, the agent's event thread calls `wakeup::wake`, which asks egui
to repaint. Without this, the GUI would either busy-render or show stale progress.

---

## Performance Considerations

`sysmon` samples at 1 Hz and only while the GUI exists; the thread is stopped by `Drop`. The
notification path avoids spawning when there is no display. The picker availability probe is
cached after the first call, because scanning `PATH` every frame would be wasteful.

`wakeup` is designed to be cheap and coalescing: multiple background events in a short window
result in one repaint request, not a storm. The resource strip reads pre-sampled values, so
drawing never blocks on system calls.

---

## Implementation Highlights

- **Silent failure by contract.** Notifications and pickers treat failure as normal, because
  minimal desktops are common and a security tool must not depend on them.
- **Zombie prevention.** The notification reaper thread is a small detail that prevents a
  long-running agent from accumulating zombie processes.
- **Privacy in notifications.** Counts only, never paths or virus names, keeps untrusted
  scanner output out of the notification bus and keeps file names private.
- **Clean thread shutdown.** `SysMonHandle::drop` uses a condition variable so the sampler
  exits promptly rather than after its next tick.
- **Unknown CLI args ignored.** Forward compatibility for stale desktop entries is worth more
  than strict argument validation.
