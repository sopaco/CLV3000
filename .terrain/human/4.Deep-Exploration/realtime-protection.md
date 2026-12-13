# Real-Time Protection and Service Domain

**Module path:** `src/realtime.rs`, `src/realtime_service.rs`, `src/realtime_view.rs`
**Generated:** 2026-12-13

---

## Overview

This module manages the *lifecycle* of real-time protection, as opposed to the engine that
does the scanning. It decides whether protection is installed, whether it is running, what
configuration should be written, how to authorize the installation, and how to present all
of that to the GUI. It is the difference between "the watcher binary exists" and "the watcher
is correctly running with the user's current settings".

The module has three faces. `realtime.rs` is the agent-side manager: a state machine that
issues commands, tails the detection log, and reports `Status`. `realtime_service.rs` is the
systemd integration: it renders the unit, builds the installation script, verifies the agent
binary, and raises clamd's limits. `realtime_view.rs` is the GUI-side mirror: a read-only
view of the snapshot, with no ability to start or stop anything.

Splitting these three is what prevents two processes from fighting over one root child. The
GUI never owns a `clamonacc` process or a systemd unit; it renders what the agent reports.

---

## Core Features

1. **Service installation** — `install_script` writes the root-owned config, the agent
   copy, the unit file, and the log directory, then enables and starts the unit.
2. **State machine** — `Status::{NotInstalled, Unavailable, Off, Starting, Running, Degraded,
   Failed}` distinguishes transient restarts from real failures.
3. **Binary verification** — `verify_agent_source` ensures the binary copied into
   `/usr/lib/clv3000` is the expected build.
4. **Clamd limit raising** — `raise_clamd_limits` patches `MaxFileSize` and `MaxScanSize` so
   the watcher does not treat large files as clean by default.
5. **Legacy fallback** — non-systemd hosts launch `clamonacc` through pkexec, using the same
   `Status` vocabulary.
6. **Log tailing** — the manager reads new detection, skip and error records and exposes them
   as `Detection`, `SkipRecord` and `ErrorRecord`, dropping records older than 24 hours.
7. **Restart detection** — `needs_restart` compares the running configuration with the
   desired `RealtimeOptions`, so a settings change is reported as "restart required" rather
   than silently ignored.

---

## Key Components

The table separates agent-side control, system integration, and GUI display. Each has a
different risk profile: the first can change state, the second runs as root, the third can
only read.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `Status` | `src/realtime.rs` | Lifecycle state, including `Degraded` vs `Failed` |
| `Detection` / `SkipRecord` / `ErrorRecord` | `src/realtime.rs` | Parsed log records for the UI |
| `RealtimeManager` | `src/realtime.rs` | Agent-side command/event coordinator and log tailer |
| `request_start` / `request_stop` | `src/realtime.rs` | Start/stop commands with authorization preflight |
| `sync` / `needs_restart` | `src/realtime.rs` | Reconcile configured and running state |
| `SERVICE_NAME` | `src/realtime_service.rs` | `clv3000-clamonacc.service` |
| `unit_text` | `src/realtime_service.rs` | Renders the systemd unit |
| `install_script` | `src/realtime_service.rs` | Root script for config, binary copy, unit, restart |
| `verify_agent_source` | `src/realtime_service.rs` | Rejects unexpected binaries before root copy |
| `raise_clamd_limits` | `src/realtime_service.rs` | Plans and applies clamd size-limit changes |
| `query` / `ServiceState` | `src/realtime_service.rs` | Throttled `systemctl show` wrapper |
| `RealtimeView` | `src/realtime_view.rs` | GUI mirror with `request_start`/`request_stop` senders |

A subtle but important type is `Status::Degraded`. It means the service is installed and
authorized but currently restarting, which is not the same as `Failed` and must not clear the
user's authorization. Encoding that distinction in the enum is what prevents a transient
systemd restart from making the UI think protection was never enabled.

---

## Internal Data Flow

The flow goes from user intent, through authorization and installation, to a running service
whose state is polled back into a snapshot.

```mermaid
sequenceDiagram
    participant UI as GUI
    participant RV as RealtimeView
    participant RM as RealtimeManager
    participant RS as realtime_service
    participant PK as pkexec
    participant SD as systemd
    participant LOG as detection log

    UI->>RV: enable(options)
    RV->>RM: Request::Realtime(Start)
    RM->>RS: verify_agent_source
    RM->>RS: render config + unit
    RM->>RS: install_script
    RS->>PK: execute as root
    PK->>SD: enable + restart
    loop poll
        RM->>SD: systemctl show
        SD-->>RM: ServiceState
        RM->>LOG: tail new lines
        LOG-->>RM: Detection / SkipRecord / ErrorRecord
        RM-->>RV: RealtimeSnapshot
        RV-->>UI: render status
    end
```

**Key steps.**

1. The GUI records the user's intent in `RealtimeOptions` and sends a start request.
2. The agent preflights: on systemd hosts it requires `clamd` and `clamdscan`; on the legacy
   path it requires `clamonacc` and pkexec.
3. `install_script` renders a shell script whose paths are quoted, never interpreted, and
   which writes the agent copy via a temporary file plus rename so a running watcher is not
   replaced underneath itself.
4. After installation, the manager polls `systemctl show` at a throttled interval and tails
   the log for detections.
5. Each poll produces a `RealtimeSnapshot` that the GUI renders. The snapshot includes
   `needs_restart` and `mounts_changed` so the UI can prompt without guessing, plus the recent
   `skips`, `errors` and the watcher log path used by the settings page's "Show log" action.

---

## Key Interfaces and Extension Points

The module's main interface is `RealtimeSnapshot`, a serializable value that fully describes
what the GUI needs to know. The GUI cannot call into the manager; it can only send
high-level requests and read snapshots.

- **Changing the unit**: edit `unit_text`. The unit name is kept for compatibility with
  earlier installs, so an upgrade replaces the `ExecStart` rather than creating a second
  service.
- **Changing installation steps**: `install_script` is a pure function that returns text.
  This makes the root operations reviewable and testable without executing anything.
- **Adding a status**: extend `Status` and update the GUI's status rendering. Keep
  `Degraded` distinct from `Failed`.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Real-time watcher | depends on | `rtwatch::Paths`, `config_text` | Writes the watcher's config and unit |
| Config & paths | depends on | `RealtimeOptions`, `paths::*` | Desired state and file locations |
| ClamAV integration | depends on | `system_setup::CommandPlan` | pkexec command plans |
| Agent & IPC | depended on by | `RealtimeManager`, `RealtimeSnapshot` | Agent is the only owner |
| GUI application | depended on by | `RealtimeView` | Read-only mirror |
| Desktop integration | depends on | `notify::send` | Detection notifications |

The dependency on `rtwatch` is configuration-only. The service module writes the file the
watcher reads; it does not call into the watcher's runtime.

---

## Cross-Module Collaboration Scenarios

**In the Enable Real-Time workflow**, this module is the coordinator. The agent delegates to
`RealtimeManager::request_start`, which asks `realtime_service` to verify the binary, render
configuration and build the install script. The GUI sees only the resulting status
transitions.

**In the Detection Aftermath workflow**, the manager tails the watcher's log and exposes
`Detection` records. The agent then applies quarantine and history policy. The service module
itself does not decide what to do with a detection; it only reports it.

**In the Settings workflow**, when the user changes watch roots or exclusions,
`RealtimeManager::needs_restart` compares the running configuration with the new
`RealtimeOptions` and sets a flag on the snapshot. The GUI prompts for a restart, and the
user's authorization is preserved because a restart is not a stop.

---

## Performance Considerations

The module is intentionally low-frequency. `systemctl show` is a subprocess, so queries are
throttled and the last reported state is cached to avoid emitting duplicate snapshots. Log
tailing reads only new bytes from the last offset, so a large detection log does not cause a
full re-read. Because the agent re-reads the log from the beginning after a restart (to catch
detections that happened while it was down), skip and error records carry a timestamp and are
filtered to the last 24 hours; without that filter an old failure would sit on the settings
page forever. Installation happens once and then only on settings changes, which is why it
can afford to run a shell script through pkexec.

The clamd limit patch is planned before it is applied. If the current limits are already
sufficient, `raise_clamd_limits` returns `None` and the install script does not touch
`/etc/clamav/clamd.conf` or restart `clamav-daemon`. That avoids disrupting other ClamAV
users on the machine for no benefit.

---

## Implementation Highlights

- **Verify before copy.** `verify_agent_source` checks the binary before it is installed as
  root, preventing a user-writable path from being promoted to a privileged executable.
- **Rename, don't overwrite.** The script installs the new agent to a temporary name and
  renames it over the old one, so a running watcher keeps using the old inode instead of
  hitting `ETXTBSY`.
- **Unit name compatibility.** The service is still called `clv3000-clamonacc.service`, which
  lets an upgrade replace the old unit in place rather than leaving two services.
- **Authorization survives restarts.** `Degraded` is not `Failed`, so a transient systemd
  restart does not erase the user's one-time authorization.
- **Pure install script.** Building the root operations as text makes them auditable and
  unit-testable, and lets the GUI display them when polkit is unavailable.
