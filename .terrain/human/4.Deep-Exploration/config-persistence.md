# Configuration and Paths Domain

**Module path:** `src/config.rs`, `src/paths.rs`, `src/localtime.rs`
**Generated:** 2026-12-13

---

## Overview

This module is the system's memory and its map. `config.rs` persists everything the user has
decided — scan options, real-time settings, schedule, history, quarantine index, ignores —
into a single TOML file. `paths.rs` resolves every location the application needs:
configuration, runtime socket, cache, quarantine, ClamAV binaries and database candidates.
`localtime.rs` provides the calendar arithmetic that scheduled scans depend on.

Almost every other module depends on this one, which makes it the most consequential place to
get concurrency right. Two processes write `config.toml` legitimately: the GUI saves user
settings and the agent saves history and detections. The module therefore serializes writes
with a `flock` and re-reads agent-owned fields before a GUI save, so a settings change cannot
erase a scan that finished a millisecond earlier.

The design choice to use plain TOML rather than a database is deliberate. A security tool
should be auditable, and a file the user can open in an editor is more auditable than a
binary store.

---

## Core Features

1. **Typed configuration** — `AppConfig` is the root of a tree of options, records and
   entries, all serde-annotated with defaults so old files still load.
2. **Cross-process safety** — `ConfigLock` takes an advisory `flock` around every
   read-modify-write.
3. **Atomic writes** — a 0600 temporary file is written and renamed over the target.
4. **Agent-owned field preservation** — `save()` copies history, last-scan, quarantine and
   `last_ai_audit` fields from disk before writing, so the GUI cannot clobber them.
5. **Exclusion rules** — `default_realtime_exclude_names` and
   `is_generated_excluded_path` implement the generated-tree policy.
6. **History caps** — `MAX_HISTORY` bounds scan and real-time lists.
7. **Path discovery** — `paths::*` finds the agent binary, ClamAV programs, database
   directory, sockets and quarantine directory, with XDG and fallback logic.

---

## Key Components

The table is organized by what each type controls: the whole world, the scan scope, the
real-time scope, or the filesystem.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `AppConfig` | `src/config.rs` | Root persisted state |
| `ScanOptions` | `src/config.rs` | Threat action, deep mode, extra roots, exclusions, clamd, profile |
| `RealtimeOptions` | `src/config.rs` | Enabled flag, authorization, watch paths, exclusions |
| `ScanAction` | `src/config.rs` | Quarantine / Delete / Report, applied only to user-initiated scans |
| `DatabaseProfile` | `src/config.rs` | Daily / Full / Bytecode signature selection |
| `ScheduleConfig` | `src/config.rs` | Days mask, hour, minute, full-vs-quick |
| `AiOptions` | `src/config.rs` | OpenAI-compatible endpoint, key, model, timeout and env fallback |
| `AuditReport` (`last_ai_audit`) | `src/config.rs` | Agent-written latest AI audit report |
| `ScanRecord` | `src/config.rs` | One scan summary with incomplete/skipped counts |
| `QuarantineEntry` / `IgnoredEntry` | `src/config.rs` | Quarantine index and 30-day ignore list |
| `ConfigLock` | `src/config.rs` | Advisory file lock shared by both processes |
| `AppConfig::load/save/update` | `src/config.rs` | Read, atomic write, locked read-modify-write |
| `Timestamp` / `localtime` | `src/localtime.rs` | Local-time schedule arithmetic and `Timestamp::from_unix` for AI report times |

`ScanAction` deserves a note because it encodes a policy, not just a value. It applies only
to manual, file-manager and custom scans; scheduled and boot scans always report rather than
delete, because deleting files unattended is too aggressive. That restriction is expressed by
`ScanAction::applies_to`, so the policy cannot drift between call sites.

---

## Internal Data Flow

The flow is a locked read-modify-write with an atomic rename, plus a merge step that protects
agent-owned fields from a stale GUI copy.

```mermaid
flowchart TD
    A["AppConfig::load"] --> B{"file exists?"}
    B -->|yes| C["toml::from_str<br/>default on parse error"]
    B -->|no| D["AppConfig::default"]
    C --> E["caller mutates"]
    D --> E
    E --> F["ConfigLock::acquire<br/>flock config.lock"]
    F --> G["re-read disk copy<br/>save() only"]
    G --> H["copy agent-owned fields<br/>history, last scan, quarantine, last_ai_audit"]
    H --> I["write 0600 temp file"]
    I --> J["rename over config.toml"]
    J --> K["release lock"]
```

**Key steps.**

1. `load` reads the file and falls back to `default()` on any error. A corrupt config is not a
   fatal condition; it is a reset to defaults.
2. Callers mutate the in-memory `AppConfig`.
3. `save` acquires `ConfigLock`, re-reads the on-disk copy, and copies the fields the agent
   owns into the in-memory copy.
4. The merged copy is written to a 0600 temp file and renamed over the target.
5. `update` performs the read, mutation and write entirely under the lock, which is the API
   the agent uses.

The merge in step 3 is the subtle part. Without it, a GUI that loaded config at startup would
overwrite a scan history entry written by the agent in the meantime. The module chooses
last-writer-wins for user settings and disk-wins for agent-owned data.

---

## Key Interfaces and Extension Points

`AppConfig` is the extension point. Adding a setting means adding a field with
`#[serde(default)]`, a sensible default, and a control in the settings page. Old
configuration files keep loading because serde fills missing fields from the default.

- **Adding a field**: `#[serde(default)]`, a `Default` impl entry, and (for enums) a
  `#[serde(rename_all = "snake_case")]` so TOML stays readable.
- **Adding a history type**: add a `Vec` with a cap enforced at insertion, so the file cannot
  grow without bound.
- **Adding a path**: add a function in `paths.rs` with an XDG-first lookup and a documented
  fallback, rather than hard-coding a location in a caller.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| GUI application | depended on by | `AppConfig::load/save` | User settings |
| Agent & IPC | depended on by | `AppConfig`, `ConfigLock` | History and detection writes |
| Scan engine | depended on by | `ScanOptions`, `DatabaseProfile` | Scope and engine selection |
| Real-time watcher | depended on by | `RealtimeOptions`, exclusion helpers | Watch roots and generated-tree rules |
| Quarantine | depended on by | `QuarantineEntry`, quarantine path | Index and storage |
| Self-protection | depended on by | `paths::config_file_path` | Tracked file list |
| AI audit | depended on by | `AiOptions`, `AuditReport` (`last_ai_audit`) | Endpoint config and persisted report |
| All modules | depended on by | `paths::*` | Every file location |

The breadth of this table is the module's risk: a bug here can affect anything. That is why
the write path is the most carefully tested part of the module.

---

## Cross-Module Collaboration Scenarios

**In the Quick Scan workflow**, the agent reads `ScanOptions` to decide the database profile
and deep mode, then writes a `ScanRecord` on completion. The GUI later loads that record to
render the dashboard. Neither side holds a lock for the duration of the scan; the lock covers
only the write.

**In the Enable Real-Time workflow**, `RealtimeOptions` is the user's intent. The GUI saves
it, the agent reads it, and `realtime_service` renders it into `rtwatch.toml`. The
unprivileged config file is not itself authoritative for the watcher; it becomes authoritative
only when the install script writes the root-owned file.

**In the Settings workflow**, the GUI edits watch paths and exclusions. Because the agent also
writes config, the GUI's save merges agent-owned fields from disk. This is what makes it safe
for the settings page and a background scan to be open at the same time.

**In the AI Audit workflow**, the GUI edits `[ai]` in an `AiOptions` draft and saves it as
user settings, while the agent is the only writer of `last_ai_audit`. When the user confirms
a finding disposition, `AppConfig::update` removes that finding from the stored report under
the lock and updates the ignore or quarantine lists in the same transaction; the GUI's
`save()` merge copies `last_ai_audit` back from disk so a stale UI copy cannot resurrect a
disposed finding.

---

## Performance Considerations

The configuration file is small and read at startup, so load cost is negligible. Saves are
infrequent and serialized, and the temp-plus-rename pattern means a crash never leaves a
half-written file. History is capped at 100 entries per list, which keeps both the file and
the in-memory clone bounded.

The exclusion helpers are called per directory during a walk and per event in the watcher, so
they are written to fail fast: name matching against a pre-lowered list, then a marker-file
check only for directory names that look like build outputs. This avoids a stat call on every
directory while still catching generated trees in arbitrary locations.

`paths::resolved_clamav_database_dir` caches nothing; it probes a small number of candidates
and is called at scan setup rather than per file. The tradeoff is a few stat calls per scan in
exchange for correctness when the user installs or removes ClamAV.

---

## Implementation Highlights

- **Disk-wins merge.** `save()` re-reads agent-owned fields before writing, which is a small
  amount of code that eliminates a whole class of lost-update bugs.
- **Corrupt config is not fatal.** A parse failure resets to defaults instead of refusing to
  start, because a security tool that will not launch is worse than one with reset settings.
- **Policy in the type.** `ScanAction::applies_to` encodes "never auto-delete on scheduled
  scans" so call sites cannot accidentally violate it.
- **Marker-file exclusion.** Generated trees are recognized by directory name plus the
  presence of marker files, so `node_modules` is skipped anywhere but a user folder named
  `build` with real documents is still scanned.
- **XDG-first paths with fallbacks.** Every path has a documented default, which keeps the
  application working on minimal desktops and inside test environments.
