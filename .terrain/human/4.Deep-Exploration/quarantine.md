# Quarantine Domain

**Module path:** `src/quarantine.rs`, plus `QuarantineEntry` in `src/config.rs`
**Generated:** 2026-12-13

---

## Overview

This module is where a detected file goes when the user (or the configured policy) chooses
"quarantine" instead of "delete". It moves the file out of its original location into a
private directory, records where it came from, and makes it restorable. It is the first part
of the application that genuinely writes to user files, so every step is written to fail
gracefully rather than panic.

A quarantined file is not simply renamed. It is moved to `paths::quarantine_dir()` under a
name derived from `blake3(original path + nanosecond timestamp)`, truncated to 16 hex
characters and suffixed `.quarantined`. The original extension is deliberately discarded so
that a user who browses the quarantine folder cannot accidentally double-click an executable.
The timestamp in the hash input prevents repeated quarantine of the same path from
overwriting earlier evidence.

The module surfaces failures as `Result<_, String>`: a busy file, a cross-device move, or a
file the user already deleted are normal business failures that become a toast, not a crash.

---

## Core Features

1. **Quarantine move** — `quarantine_file` moves the payload and returns a
   `QuarantineEntry`.
2. **Restore** — `restore_file` moves a payload back to its recorded original path.
3. **Permanent delete** — removes the stored payload and the index entry.
4. **Collision-safe naming** — path plus timestamp hashing avoids overwrites.
5. **Rollback** — a partial move is undone so the file is never lost between locations.
6. **Index consistency** — callers update `AppConfig.quarantined` through a locked commit.

---

## Key Components

The module is small enough that the table is short, but each row is a distinct failure mode:
naming, moving, restoring, deleting.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `QuarantineEntry` | `src/config.rs` | Original path, stored name, virus name, timestamp |
| `quarantine_file` | `src/quarantine.rs` | Hash-name and move a detected file |
| `restore_file` | `src/quarantine.rs` | Move a payload back to its original path |
| `delete_permanently` | `src/quarantine.rs` | Remove payload and index entry |
| `paths::quarantine_dir` | `src/paths.rs` | Private storage location |
| `blake3` naming | `src/quarantine.rs` | 16-hex name with `.quarantined` suffix |

The `QuarantineEntry` is the bridge between the file and the UI. Without it, the quarantine
directory would be a bag of opaque blobs with no way to restore anything. With it, the
settings page can show "this file came from here, it was this threat, restore or delete".

---

## Internal Data Flow

The flow is a move followed by an index update. Both steps must succeed for the operation to
be considered complete.

```mermaid
flowchart TD
    A["detection with path"] --> B["quarantine_file"]
    B --> C["ensure quarantine dir"]
    C --> D["seed = path + nanos"]
    D --> E["blake3 -> 16 hex + .quarantined"]
    E --> F{"destination exists?"}
    F -->|yes| G["new timestamp seed"]
    F -->|no| H["rename source -> destination"]
    H --> I{"cross-device?"}
    I -->|yes| J["copy + remove, rollback on failure"]
    I -->|no| K["rename succeeded"]
    J --> K
    K --> L["build QuarantineEntry"]
    L --> M["AppConfig commit under lock"]
    M --> N["toast + history"]
```

**Key steps.**

1. The quarantine directory is created if missing.
2. The stored name is derived from the original path and a nanosecond timestamp.
3. The file is renamed. If the source and destination are on different filesystems, a
   copy-then-remove path is used, with a rollback if the copy fails.
4. A `QuarantineEntry` records the original path, stored name, virus name and time.
5. The entry is committed to config under the cross-process lock, so a concurrent save cannot
   lose it.

---

## Key Interfaces and Extension Points

There are only three operations, and they are intentionally explicit. The module does not
decide *whether* to quarantine; the agent's policy does.

- **Adding an operation**: a new function returning `Result` with a clear error string. Do not
  add a `panic!` path; the UI converts errors into toasts.
- **Changing naming**: the hash inputs are the only place to change. Keep the no-extension
  property, because it is a safety measure.
- **Changing storage**: `paths::quarantine_dir` is the single location. Keep it inside the
  user's config tree so no elevation is needed.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `quarantine_file` | Applies scan and real-time policy |
| GUI application | depended on by | restore/delete from settings | Confirmed actions only |
| Config & paths | depends on | `QuarantineEntry`, `paths::*` | Index and storage |
| Desktop integration | optional | toast | Result feedback |

The module does not depend on the scan engine. It receives a path and a virus name; how they
were discovered is irrelevant.

---

## Cross-Module Collaboration Scenarios

**In the Detection Aftermath workflow**, the agent calls `quarantine_file` for each threat that
policy says to handle. It then commits the updated index and broadcasts a toast. The scan page
shows the auto-handled count so the user knows a file was moved rather than missed.

**In the Settings workflow**, the quarantine tab lists entries and offers restore or permanent
delete behind a confirmation dialog. Restore calls `restore_file` and removes the entry;
delete calls `delete_permanently`. Both re-read config after committing.

**In the Cancel/Error workflow**, quarantine is never left half-done silently. A failed move
returns `Err`, the agent reports it, and the threat remains in the unresolved set so the user
can try again.

---

## Performance Considerations

Quarantine is a rare, user-visible operation, so throughput is irrelevant and correctness
dominates. The move is `rename` when possible, which is atomic and instant on the same
filesystem. Cross-device moves are slower and are the reason for the rollback path.

The index is a small `Vec` in `config.toml`. There is no separate database and no background
compaction. Because quarantine entries are user-visible and few, a linear scan is fine.

---

## Implementation Highlights

- **No original extension.** The `.quarantined` suffix is a deliberate safety property: the
  file cannot be launched by a double-click from a file manager.
- **Timestamped hash input.** Repeated detections of the same path produce distinct stored
  names instead of overwriting evidence.
- **Rollback on cross-device copy.** A failed copy removes the partial destination, so the
  user never ends up with a half-file in two places.
- **Errors, not panics.** Every filesystem surprise is a `Result` that becomes a toast, which
  is required because the release profile uses `panic = "abort"`.
- **Locked index commit.** The entry is written through the same `flock` path as all other
  config changes, so two processes cannot lose each other's quarantine records.
