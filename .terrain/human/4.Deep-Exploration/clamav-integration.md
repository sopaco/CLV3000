# ClamAV Integration Domain

**Module path:** `src/system_setup.rs`, `src/freshclam.rs`, `src/clamav_info.rs`
**Generated:** 2026-12-13

---

## Overview

CLV3000 does not ship ClamAV; it integrates with the copy the distribution provides. This
module is the integration layer: it detects what is installed, builds the commands needed to
install or update it, runs signature updates, and reports engine and database versions. It is
where the product's "use the system's scanner" decision becomes concrete.

The module's central abstraction is `CommandPlan`: a description of a privileged command that
can be rendered, displayed, copied by hand, or executed. Building a plan before running it
means the same code path can power an install button, a fallback message when polkit is
missing, and a unit test that never touches the system.

Signature updates have a second subtlety. `freshclam` exits zero both when it updates and when
the database was already current, so the module captures a signature of the database before
and after the run and compares them. That is how it distinguishes `Updated` from
`AlreadyUpToDate` without parsing human-readable output.

---

## Core Features

1. **Installation planning** — `system_setup` detects ClamAV components and produces an
   `apt-get` plan for what is missing.
2. **Command plans** — `CommandPlan` represents a privileged command without executing it.
3. **Database updates** — `run_freshclam` stops a running updater service, runs freshclam,
   and diffs a database signature.
4. **Automatic-update modes** — `detect_auto_update_mode` chooses between direct run,
   delegation to `clamav-freshclam.service`, and requiring elevation.
5. **Version probing** — `clamav_info::probe` reports engine and database versions.
6. **Limit awareness** — provides the information the real-time service needs to decide
   whether clamd limits must be raised.

---

## Key Components

The table groups the module by lifecycle phase: install, update, inspect. The `CommandPlan`
type is shared by all three and is the reason the module has a coherent interface despite
covering several operations.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `CommandPlan` | `src/system_setup.rs` | Privileged command description and rendering |
| `Detection` | `src/system_setup.rs` | Installed/missing component detection |
| `Component` / `ComponentId` | `src/system_setup.rs` | ClamAV packages and programs |
| `Needs` | `src/system_setup.rs` | Install requirement calculation |
| `InstallMsg` | `src/system_setup.rs` | Progress messages for the GUI |
| `UpdateOutcome` | `src/freshclam.rs` | `Updated` vs `AlreadyUpToDate` |
| `run_freshclam` | `src/freshclam.rs` | Stop service, run freshclam, diff signature |
| `database_signature` | `src/freshclam.rs` | Fingerprint of database files |
| `detect_auto_update_mode` | `src/freshclam.rs` | Run / delegate / require elevation |
| `ClamAvInfo` / `probe` | `src/clamav_info.rs` | Engine and database version |

`UpdateOutcome` is a small type with a large effect. Without it, the UI would report "updated"
every time the automatic checker ran, training users to ignore the message. With it, "no
change" is a distinct, truthful result.

---

## Internal Data Flow

The update flow is the most interesting because it must coordinate with the system's own
ClamAV updater and must not lie about whether anything changed.

```mermaid
flowchart TD
    A["start_update"] --> B{"automatic?"}
    B -->|yes| C["detect_auto_update_mode"]
    C -->|delegate| D["log: delegated to clamav-freshclam"]
    C -->|requires elevation| E["log: skipped, service not running"]
    B -->|no| F["run_freshclam"]
    F --> G["database_signature before"]
    G --> H{"clamav-freshclam running?"}
    H -->|yes| I["stop service"]
    H -->|no| J["continue"]
    I --> K["freshclam via pkexec or direct"]
    J --> K
    K --> L["database_signature after"]
    L --> M{"changed?"}
    M -->|yes| N["Updated"]
    M -->|no| O["AlreadyUpToDate"]
    N --> P["restart service"]
    O --> P
    P --> Q["refresh version"]
```

**Key steps.**

1. A manual update always runs freshclam. An automatic update first checks whether it can run
   without prompting; at login, a password dialog is unacceptable.
2. `run_freshclam` fingerprints the database directory before running.
3. If `clamav-freshclam.service` is active, it is stopped to avoid a lock on `/var/lib/clamav`.
4. freshclam runs through pkexec for apt-managed installs, or directly for user-level copies.
5. The database is fingerprinted again. Equality means "already current", not "success".
6. The updater service is restarted, and the version is refreshed for the UI.

---

## Key Interfaces and Extension Points

`CommandPlan` is the module's extension point for privileged work. Any new operation that needs
root should produce a plan rather than embedding a `Command::new` in a handler.

- **Adding a component**: extend `ComponentId` and the detection logic, and add it to the
  install plan. The plan is idempotent because `apt-get install` on an installed package is a
  no-op.
- **Adding an update source**: implement a new mode in `detect_auto_update_mode`. The current
  three modes cover the realistic distro setups.
- **New probe**: add a field to `ClamAvInfo` and parse it from the existing version output.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `run_freshclam`, `detect_auto_update_mode` | Update thread |
| Real-time service | depended on by | `CommandPlan`, limit information | Install and clamd patch |
| SecureNet | depended on by | `CommandPlan` | Same privilege abstraction |
| Config & paths | depends on | `paths::*` | Binary and database discovery |
| GUI application | depended on by | `InstallMsg`, `ClamAvInfo` | Install progress and version display |

The module does not own scheduling; the agent decides when to update. It owns *how* to update,
which is the part with the system-specific edge cases.

---

## Cross-Module Collaboration Scenarios

**In the Signature Update workflow**, the agent calls `start_update`, which delegates to this
module. The module handles the service stop/start dance and returns `UpdateOutcome`; the agent
broadcasts it and schedules a retry on failure.

**In the Enable Real-Time workflow**, `realtime_service` calls into `system_setup` for the
privilege wrapper and into this module's version probe to confirm clamd is usable. The install
script's clamd limit patch is planned from the same detection data.

**In the First-Run workflow**, the GUI detects that ClamAV is missing and renders an install
prompt built from `Component` and `Needs`. If the user accepts, the plan runs through pkexec;
if not, the prompt can be dismissed and remembered in `SetupOptions`.

---

## Performance Considerations

Version probing is a subprocess, so it is done on demand and cached in `AgentStatus` rather
than on every UI frame. Detection reads a small number of paths and does not scan the
filesystem. The expensive operation is `apt-get`, which is inherently user-paced and runs
once.

The database signature deliberately hashes only metadata and selected files rather than the
entire database, because a full hash of hundreds of megabytes would dominate the update time.
The signature is detailed enough to distinguish a real update from a no-op, which is all the
UI needs.

---

## Implementation Highlights

- **Plan before execute.** `CommandPlan` makes privileged operations reviewable and testable,
  and gives the no-polkit fallback something to display.
- **Signature diff over exit code.** freshclam's exit code cannot distinguish updated from
  current; the before/after fingerprint can.
- **Service-aware updates.** Stopping `clamav-freshclam` before running avoids the database
  lock that otherwise produces confusing failures.
- **No surprise prompts.** Automatic updates delegate to the system service or skip with a log,
  so login is never interrupted.
- **Idempotent install.** The plan installs only missing components, so re-running the prompt
  is harmless.
