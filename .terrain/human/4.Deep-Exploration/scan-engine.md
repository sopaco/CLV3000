# Scan Engine Domain

**Module path:** `src/scan/`
**Generated:** 2026-12-13

---

## Overview

This module is the part of CLV3000 that actually asks ClamAV "is this file dangerous?" and
turns the answer into a stream of progress events. It has three jobs that are easy to
confuse: deciding *what* to scan (enumeration), running the scanner efficiently (the engine
adapter), and remembering answers so the same bytes are not scanned twice (the cache).

The module has two execution shapes and picks one before any file is scanned. When a clamd
daemon that matches the current database profile is already running, `engine::run` streams
each file straight to it over the Unix socket with `INSTREAM`, computing the BLAKE3 hash from
the same bytes it sends (`run_instream_batch`). A socket path on disk is not proof of a live
daemon, though — a crash leaves the file behind — so `clamd::reachable` connects once before
the batch is committed to streaming. Otherwise it falls back to the classic shape:
write the paths to a `--file-list`, spawn `clamscan` or `clamdscan` once, and parse the
`-v --stdout` output line by line. Both shapes exist because process startup and signature
loading dominate per-file cost, while the streaming shape additionally avoids reading each
file twice (once to hash, once to scan).

The module never reports a file as clean unless ClamAV actually answered for it. Oversized
files, unreadable files, and engine failures are represented as `IncompleteReason` or
`ScanEvent::Error`, not collapsed into success.

---

## Core Features

1. **Single-read streaming** — `engine::run` probes an already-running, profile-matching
   clamd via `clamd::running_backend`, confirms with `clamd::reachable` that its socket still
   connects, and then streams each file with `clamd::scan_reader`, hashing the same bytes on
   the way to the daemon.
2. **Batch invocation** — the fallback path builds a temp file list and spawns ClamAV once,
   selecting between standalone `clamscan` and a `clamdscan` backend.
3. **Target enumeration** — `quick_scan::run` reads `/proc` for running code;
   `full_scan::run` walks mounts and streams paths to disk.
4. **Risk filtering** — `is_risky_file` accepts executables, shared libraries, scripts,
   packages and document formats by extension, then confirms ELF files by header type.
5. **Content-addressed cache** — `ScanCache` stores verdicts by BLAKE3 hash, keyed by
   database revision, with TTL, LRU bounds, dirty-tracking and append-only delta files.
6. **Progress and cancellation** — `ScanEvent` variants drive the UI; a watchdog thread
   kills the child when the `CancelFlag` is set, and the streaming loop checks the flag
   between chunks.
7. **Private clamd lifecycle** — `clamd.rs` can start a per-user clamd for on-demand scans
   whenever no reachable socket exists (absent or stale), falling back to standalone
   `clamscan` when it cannot be started.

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
| `engine::run` | `src/scan/engine.rs` | Probes a running daemon, streams or spawns, parses output, enforces timeout |
| `run_instream_batch` | `src/scan/engine.rs` | Streams a batch through clamd `INSTREAM`, records verdict + hash |
| `quick_scan::run` | `src/scan/quick_scan.rs` | Enumerates `/proc/<pid>/{exe,maps}`, dedupes by inode |
| `full_scan::run` | `src/scan/full_scan.rs` | Enumerates mounts, walks with pruning, streams paths |
| `WalkListWriter` | `src/scan/full_scan.rs` | Appends discovered paths to a temp file, keeps only a counter |
| `ScanCache` / `CacheSnapshot` | `src/scan/cache.rs` | BLAKE3 verdict cache with db revision, TTL and LRU |
| `FileStamp` / `CachePersist` | `src/scan/cache.rs` | Full file identity and lock-free deferred persistence |
| `scan_reader` / `StreamVerdict` | `src/scan/clamd.rs` | `INSTREAM` framing, response parsing, hash of the streamed bytes |
| `running_backend` | `src/scan/clamd.rs` | Detects a live daemon whose config matches the profile, without starting one |
| `reachable` | `src/scan/clamd.rs` | Connects to the socket, separating a live daemon from a leftover socket file |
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
    F --> G{"profile-matching<br/>clamd running?"}
    G -->|yes| H["clamd INSTREAM<br/>single read + BLAKE3"]
    G -->|no| I["prescan hashes<br/>clamscan / clamdscan --file-list"]
    H --> J["verdict (hash already known)"]
    I --> J
    J --> K{"verdict"}
    K -->|OK| L["FileScanned infected=None"]
    K -->|FOUND| M["FileScanned infected=Some"]
    K -->|error/oversize| N["FileScanned incomplete=Some<br/>or ScanEvent::Error"]
    L --> O["ScanCache insert"]
    M --> O
    O --> P["ScanEvent -> agent"]
```

**Key steps.**

1. `quick_scan::run` (`src/scan/quick_scan.rs`) calls `snapshot_pids()`, resolves
   `modules_of_process(pid)`, and deduplicates by `(st_dev, st_ino)`.
2. `full_scan::run` (`src/scan/full_scan.rs`) enumerates local mounts, walks each with
   `walkdir`, and passes candidates to `WalkListWriter`.
3. `engine::run` (`src/scan/engine.rs`) first probes `clamd::running_backend`. A hit means the
   scan phase can stream, so the prescan deliberately does not hash; a miss lets the prescan
   hash and reuse the result when the standalone batch starts later. Right before the batch,
   the engine re-checks the socket with `clamd::reachable`; if the daemon exited in the
   meantime, `clamd::ensure_for_scan` restarts it, and a failed start clears the socket and
   falls back to standalone `clamscan` rather than reporting every file `Inaccessible`.
4. In streaming mode, `clamd::scan_reader` frames the file into 4-byte-length `INSTREAM`
   chunks, computes BLAKE3 over the same bytes, and requires an explicit `stream: OK` or
   `stream: <virus> FOUND`. Anything else becomes an error and an `IncompleteReason::Inaccessible`
   event, never a clean verdict.
5. In the fallback mode, each stdout line is classified into `FileScanned`. A line that cannot
   be parsed is skipped, never promoted to clean.
6. Clean verdicts are inserted into `ScanCache` only if the file's full identity — `(dev, ino,
   size, mtime, ctime)` compared through `FileStamp` — still matches what was scanned. In the
   streaming mode the check is skipped for the hash itself, because the hash and the verdict
   describe the same bytes by construction; the path index still requires an unchanged stamp.

---

## Key Interfaces and Extension Points

The module's main interface to the rest of the system is the `ScanEvent` stream. The agent
consumes it, translates it into `AgentEvent`, and forwards it to the GUI. Because
`ScanEvent` derives `Serialize`/`Deserialize`, the same enum crosses the process boundary
unchanged.

- **Adding a scan kind**: extend `ScanKind` and `ScanTrigger`, then teach the agent's
  `start_scan` how to enumerate it. The engine itself needs no change.
- **Adding a backend**: extend `ClamBackend` and the command builder in `engine.rs`. The
  current variants are standalone `clamscan` and `clamdscan`; the streaming path is a third
  execution shape selected by `running_backend`, and a new one would need the same explicit
  verdict parsing.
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

Three choices carry most of the performance story. First, **single-read streaming**: when a
profile-matching clamd is already up, the file is read once and the bytes that go to the
daemon are the bytes that get hashed, so a cold full scan does not pay double IO. Second,
**one spawn per batch** on the fallback path: the signature database is loaded once per scan,
not once per file, and a running daemon is reused rather than started just in case. Third,
**content hashing with database-revision keying**: a file that was clean under the current
signatures stays clean across renames and copies, and everything is invalidated when the
database changes.

The cache is bounded to 200,000 entries with a 30-day TTL and LRU eviction. A scan that
would otherwise re-hash a large build tree can therefore skip most of it, while the bounds
prevent the cache from growing without limit on a long-lived install. Persistence is now
dirty-driven: `prepare_save` formats new rows under the lock, `CachePersist::write` performs
disk IO outside it, and unchanged caches are not rewritten at all — the real-time engine
saves every 30 seconds, so an unconditional rewrite would otherwise dominate disk writes.
Only compaction (eviction/TTL) rewrites the main TSV; ordinary saves append to a
`*.delta` side file until it reaches 20,000 lines. Cancellation is implemented with a
watchdog thread on the child path and a per-chunk flag check on the streaming path, so a
hung daemon cannot keep the scan alive after the user cancels.

---

## Implementation Highlights

- **`--file-list` instead of argv.** ClamAV's argument list has a hard limit far below a
  full-scan path count. Writing paths to a temp file and passing one argument sidesteps it.
- **Inode deduplication.** Snap and container mounts expose the same inode under several
  paths; deduping before scanning avoids redundant work and duplicate detections.
- **Single-read hash and verdict.** `clamd::scan_reader` hashes exactly the bytes it frames for
  `INSTREAM`, so the cache key cannot describe content different from what was scanned. This
  removes the hash-then-scan race on the fast path instead of compensating for it.
- **Explicit verdict or error.** `parse_stream_response` accepts only `stream: OK` and
  `stream: <name> FOUND`; size-limit replies, unknown commands and empty responses are errors.
  A missing verdict is never cached as clean.
- **Full-identity re-check before cache write.** A verdict is only cached if the file's
  `(dev, ino, size, mtime, ctime)` did not change while it was being scanned, which prevents a
  cache entry from certifying the wrong bytes.
- **`StreamMaxLength` matches `MaxFileSize`.** The private clamd config raises both, because
  clamd's 25 MB default would otherwise let `INSTREAM` answer "size limit exceeded" for a file
  the prescan deliberately sent.
- **A socket file is not a daemon.** `clamd::backend` only checks that the socket path exists,
  so `clamd::reachable` performs a real `UnixStream::connect` before a batch is committed to
  `INSTREAM`. A daemon that crashed between the prescan probe and the scan now costs one
  failed connect instead of a whole batch of `Inaccessible` verdicts.
- **`IncompleteReason` split.** `Inaccessible` is retryable; `TooLarge` is not. Encoding the
  difference in the type stops the UI from offering a retry that can never succeed.
- **Device-aware pruning.** `should_prune_dir` only calls `skip_current_dir` when the
  directory is on the same device as the walk root, matching `walkdir`'s internal behavior
  and preventing a premature end to the walk.
