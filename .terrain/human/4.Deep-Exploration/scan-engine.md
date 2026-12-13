# Scan Engine Domain

**Module path:** `src/scan/`
**Generated:** 2026-12-13

---

## Overview

This module is the part of CLV3000 that actually asks ClamAV "is this file dangerous?" and
turns the answer into a stream of progress events. It has three jobs that are easy to
confuse: deciding *what* to scan (enumeration), running the scanner efficiently (the engine
adapter), and remembering answers so the same bytes are not scanned twice (the cache).

The module is built around a single primitive: one ClamAV process per batch. Whether the
batch comes from a quick scan's process list or a full scan's temp file, `engine::run`
writes the paths to a `--file-list`, spawns `clamscan` or `clamdscan` once, and parses the
`-v --stdout` output line by line. This is the difference between a scan that takes seconds
and one that takes minutes, because process startup and signature loading dominate
per-file cost.

The module never reports a file as clean unless ClamAV actually answered for it. Oversized
files, unreadable files, and engine failures are represented as `IncompleteReason` or
`ScanEvent::Error`, not collapsed into success.

---

## Core Features

1. **Batch invocation** — `engine::run` builds a temp file list and spawns ClamAV once,
   selecting between standalone `clamscan` and a `clamdscan` backend.
2. **Target enumeration** — `quick_scan::run` reads `/proc` for running code;
   `full_scan::run` walks mounts and streams paths to disk.
3. **Risk filtering** — `is_risky_file` accepts executables, shared libraries, scripts,
   packages and document formats by extension, then confirms ELF files by header type.
4. **Content-addressed cache** — `ScanCache` stores verdicts by BLAKE3 hash, keyed by
   database revision, with TTL and LRU bounds.
5. **Progress and cancellation** — `ScanEvent` variants drive the UI; a watchdog thread
   kills the child when the `CancelFlag` is set.
6. **Private clamd lifecycle** — `clamd.rs` can start a per-user clamd for on-demand scans,
   falling back to standalone clamscan when unavailable.

---

## Key Components

The table separates the orchestrator (`engine.rs`) from the two enumerators and the cache.
Each row is a file a reviewer can read independently, which is the point of the split.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `ScanEvent` | `src/scan/mod.rs` | Serializable progress/threat/incomplete events sent over IPC |
| `ScanKind` / `ScanTrigger` | `src/scan/mod.rs` | What was scanned and why (quick/full/custom; manual/scheduled/boot) |
| `IncompleteReason` | `src/scan/mod.rs` | `Inaccessible` vs `TooLarge`, so retry semantics differ |
| `PathSource` | `src/scan/mod.rs` | `InMemory` for quick scans, `File` for streamed full scans |
| `engine::run` | `src/scan/engine.rs` | Writes `--file-list`, spawns scanner, parses stdout, enforces timeout |
| `quick_scan::run` | `src/scan/quick_scan.rs` | Enumerates `/proc/<pid>/{exe,maps}`, dedupes by inode |
| `full_scan::run` | `src/scan/full_scan.rs` | Enumerates mounts, walks with pruning, streams paths |
| `WalkListWriter` | `src/scan/full_scan.rs` | Appends discovered paths to a temp file, keeps only a counter |
| `ScanCache` / `CacheSnapshot` | `src/scan/cache.rs` | BLAKE3 verdict cache with db revision, TTL and LRU |
| `clamd` lifecycle | `src/scan/clamd.rs` | Optional private clamd for faster repeated scans |

The most important design detail in this table is `PathSource`. A quick scan has a small,
known list, so keeping it in memory is free. A full scan may discover hundreds of thousands
of files, so keeping them in memory would be a denial-of-service against the user's own
machine. `PathSource::File` carries a path to the temp list plus a count, and the engine
reads it back in chunks.

---

## Internal Data Flow

The flow has two entry points that converge on one engine. Enumeration decides the target
set; the engine decides how to scan it; the cache decides what can be skipped.

```mermaid
flowchart TD
    A["quick_scan::run<br/>/proc enumeration"] --> B["PathSource::InMemory"]
    C["full_scan::run<br/>mount walk"] --> D["WalkListWriter<br/>temp file"]
    D --> E["PathSource::File"]
    B --> F["engine::run"]
    E --> F
    F --> G{"backend?"}
    G -->|clamd available| H["clamdscan --multiscan"]
    G -->|otherwise| I["clamscan --file-list"]
    H --> J["parse stdout lines"]
    I --> J
    J --> K{"verdict"}
    K -->|OK| L["FileScanned infected=None"]
    K -->|FOUND| M["FileScanned infected=Some"]
    K -->|error/oversize| N["FileScanned incomplete=Some"]
    L --> O["ScanCache insert"]
    M --> O
    O --> P["ScanEvent -> agent"]
```

**Key steps.**

1. `quick_scan::run` (`src/scan/quick_scan.rs`) calls `snapshot_pids()`, resolves
   `modules_of_process(pid)`, and deduplicates by `(st_dev, st_ino)`.
2. `full_scan::run` (`src/scan/full_scan.rs`) enumerates local mounts, walks each with
   `walkdir`, and passes candidates to `WalkListWriter`.
3. `engine::run` (`src/scan/engine.rs`) writes the path list, chooses a backend, and spawns
   exactly one child.
4. Each stdout line is classified into `FileScanned`. A line that cannot be parsed is
   skipped, never promoted to clean.
5. Clean verdicts are inserted into `ScanCache` only if the file's size and mtime still match
   what was scanned, which closes a race where the file changed during the scan.

---

## Key Interfaces and Extension Points

The module's main interface to the rest of the system is the `ScanEvent` stream. The agent
consumes it, translates it into `AgentEvent`, and forwards it to the GUI. Because
`ScanEvent` derives `Serialize`/`Deserialize`, the same enum crosses the process boundary
unchanged.

- **Adding a scan kind**: extend `ScanKind` and `ScanTrigger`, then teach the agent's
  `start_scan` how to enumerate it. The engine itself needs no change.
- **Adding a backend**: implement the small `ClamBackend` distinction in `engine.rs`. The
  current two variants are standalone and clamdscan; a third would need capability
  detection and the same stdout parser.
- **Changing risk filtering**: `RISKY_EXTENSIONS` and `is_risky_file` in `src/scan/mod.rs`
  are the single source of truth for what a non-deep full scan collects. Deep mode bypasses
  the filter.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `ScanEvent` channel, `ScanKind`/`ScanTrigger` | Agent owns the scan thread |
| Config & paths | depends on | `ScanOptions`, `DatabaseProfile`, `paths::*` | Options decide profile and deep mode |
| Real-time watcher | shares | `scan::cache` | The watcher reuses the same cache type |
| ClamAV integration | depends on | binary discovery via `paths`, version probe | Engine needs a usable scanner |
| Quarantine | depended on by | none directly | The agent applies actions after scan |

The scan module does not know about the GUI, the watcher, or quarantine. It produces
verdicts and events; handling the aftermath is the agent's job. That boundary is what makes
the engine testable in isolation.

---

## Cross-Module Collaboration Scenarios

**In the Quick Scan workflow**, the scan module is the whole of the work. `quick_scan::run`
enumerates running code, `engine::run` scans it in one batch, and the resulting `ScanEvent`s
are the only thing the agent sees. Because the list is small, the module keeps it in memory
and never touches the full-scan path-list machinery.

**In the Full-Disk Scan workflow**, the module collaborates with `config` and `paths`.
`full_scan::run` reads `ScanOptions::extra_roots` and `exclude_paths`, asks
`config::is_generated_excluded_path` whether a directory is a generated tree, and uses
`paths::clamav_database_dir` to know which signature files the cache revision depends on.

**In the Real-Time workflow**, the module is present but indirect. The watcher reuses
`scan::cache::ScanCache` for its trust cache, so a file cleared by an on-demand scan can be
trusted by the exec gate without a second `clamd` round trip. The two callers share the
cache type but not the scan thread.

---

## Performance Considerations

Three choices carry most of the performance story. First, **one spawn per batch**: the
signature database is loaded once per scan, not once per file. Second, **content hashing
with database-revision keying**: a file that was clean under the current signatures stays
clean across renames and copies, and everything is invalidated when the database changes.
Third, **streaming full scans**: `WalkListWriter` keeps memory flat regardless of file
count, and the pre-scan phase uses a `CacheSnapshot` so parallel workers do not contend on a
mutex.

The cache is bounded to 200,000 entries with a 30-day TTL and LRU eviction. A scan that
would otherwise re-hash a large build tree can therefore skip most of it, while the bounds
prevent the cache from growing without limit on a long-lived install. Cancellation is
implemented with a watchdog thread rather than polling inside the parser, so a hung child
cannot keep the scan alive after the user cancels.

---

## Implementation Highlights

- **`--file-list` instead of argv.** ClamAV's argument list has a hard limit far below a
  full-scan path count. Writing paths to a temp file and passing one argument sidesteps it.
- **Inode deduplication.** Snap and container mounts expose the same inode under several
  paths; deduping before scanning avoids redundant work and duplicate detections.
- **Size/mtime re-check before cache write.** A verdict is only cached if the file did not
  change while it was being scanned, which prevents a cache entry from certifying the wrong
  bytes.
- **`IncompleteReason` split.** `Inaccessible` is retryable; `TooLarge` is not. Encoding the
  difference in the type stops the UI from offering a retry that can never succeed.
- **Device-aware pruning.** `should_prune_dir` only calls `skip_current_dir` when the
  directory is on the same device as the walk root, matching `walkdir`'s internal behavior
  and preventing a premature end to the walk.
