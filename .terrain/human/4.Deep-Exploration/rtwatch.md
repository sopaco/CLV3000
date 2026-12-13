# Real-Time Watcher Domain

**Module path:** `src/rtwatch.rs`
**Generated:** 2026-12-13

---

## Overview

This module is the real-time protection engine. It runs as root under systemd and answers
one question continuously: *is the code about to run safe?* It uses fanotify to intercept
execution, scans the binary synchronously through clamd when it is not already trusted, and
denies only on a positive verdict. Ordinary opens and writes are handled separately, in
batches, so normal file traffic is never blocked.

The module exists because `clamonacc` cannot do this job. It offers permission events on
open, which means blocking every read, and it has no execute-only gate, no efficient
multiscan batching, and no name-based exclusion. CLV3000 builds its own engine so that the
only blocking operation is execution, the only denied operation is a confirmed infection,
and the common case is answered from a content-addressed trust cache.

The engine is configured entirely by `/etc/clv3000/rtwatch.toml`, a root-owned file written
by the installer. The unprivileged GUI cannot change what the watcher does except by asking
the agent to reinstall the file through an authorized operation.

---

## Core Features

1. **Exec gate** — `FAN_OPEN_EXEC_PERM` events are handed to a small worker pool, scanned
   synchronously on the event file descriptor, and `FAN_DENY` is written only for a positive
   verdict.
2. **Asynchronous batch scanning** — `FAN_OPEN` and `FAN_CLOSE_WRITE` events are queued and
   scanned in windows. When a clamd socket is reachable each file is streamed to clamd with
   `INSTREAM` from one open handle (the BLAKE3 hash is computed during the same read);
   `clamdscan --multiscan` remains the fallback when no socket is configured.
3. **Two-level trust cache** — an in-process identity cache answers repeated executions from
   one `fstat`, while `Trust::{Clean, Infected, Unknown}` in the TSV cache is keyed by content
   hash and database revision.
4. **Directory discovery** — fanotify permission events require non-FID mode, so new
   directories are discovered by inotify and marked by a separate thread.
5. **Bounded queues with throttled compensation** — the event queue is capped; overflow
   triggers a compensating re-walk at most once per cooldown instead of on every loop pass.
6. **Mount refresh** — new mounts are detected periodically and marked without a restart.
7. **Honest error channel** — scan failures, queue pressure and repeated retry exhaustion are
   written as `CLV3000-ERROR` records, so files that were allowed unscanned are visible.

---

## Key Components

The module is four loops over a shared, mostly immutable configuration, plus a small worker
pool behind the exec queue. The table names each piece and the data structure it protects.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `WatchConfig` | `src/rtwatch.rs` | Root-owned contract: roots, exclusions, sizes, timeouts, cache paths |
| `Paths` | `src/rtwatch.rs` | Fixed system paths: config, log, cache, agent binary |
| `Shared` | `src/rtwatch.rs` | Immutable config, trust cache handles, exec queue and event queue |
| `Trust` | `src/rtwatch.rs` | Clean / infected / unknown cache verdict |
| `IdentityCache` | `src/rtwatch.rs` | In-process `FileStamp` → verdict fast path (4096 entries, 7-day TTL) |
| `run` | `src/rtwatch.rs` | Entry: parse config, init fanotify, mark roots, start loops |
| `fanotify_loop` | `src/rtwatch.rs` | Reads kernel events, dispatches permission vs async |
| `dispatch_exec` / `exec_worker_loop` | `src/rtwatch.rs` | Bounded exec queue (512) drained by 2–4 workers |
| `scan_for_exec` | `src/rtwatch.rs` | Synchronous exec scan via the identity cache or clamd `INSTREAM` |
| `exec_with_dedupe` | `src/rtwatch.rs` | One leader scans, concurrent execs of the same identity wait |
| `batch_loop` | `src/rtwatch.rs` | Batches async paths; picks the `INSTREAM` or `clamdscan` backend |
| `flush` / `flush_instream` | `src/rtwatch.rs` | Pushes batch files to clamd from one read, or falls back to `clamdscan --multiscan` |
| `record_scanned` | `src/rtwatch.rs` | Stores a verdict together with the hash produced by the `INSTREAM` read |
| `dir_loop` / `mark_loop` | `src/rtwatch.rs` | inotify directory discovery and fanotify marking |
| `watch_mask` / `init_fanotify` | `src/rtwatch.rs` | Event mask and fanotify group initialization |

The split between `fanotify_loop` and the exec pool is the performance boundary. The event
loop only reads and enqueues, so one slow scan no longer stalls every other `execve` waiting
behind it; everything that can wait is handed to `batch_loop`.

---

## Internal Data Flow

The flow has two lanes. The permission lane is synchronous and may block a process; the
notification lane is asynchronous and never does.

```mermaid
flowchart TD
    A["fanotify_init<br/>FAN_CLASS_PRE_CONTENT"] --> B["mark roots<br/>watch_mask"]
    B --> C["fanotify_loop"]
    C --> D{"mask has<br/>OPEN_EXEC_PERM?"}
    D -->|yes| E["dispatch_exec<br/>bounded queue 512"]
    E --> W["exec_worker_loop<br/>2-4 workers"]
    W --> S["scan_for_exec<br/>fstat event fd"]
    S --> F{"identity cache?"}
    F -->|clean| G["FAN_ALLOW"]
    F -->|infected| H["FAN_DENY"]
    F -->|unknown| I["clamd INSTREAM"]
    I -->|OK| J["cache + FAN_ALLOW"]
    I -->|FOUND| K["cache + FAN_DENY"]
    I -->|timeout| L["FAN_ALLOW + error"]
    D -->|no| M["enqueue_path<br/>bounded queue"]
    M --> N["batch_loop window/size"]
    N --> O["prepare filters"]
    O --> P["flush_instream<br/>clamd INSTREAM"]
    O -->|no socket| P2["flush_group<br/>clamdscan --multiscan"]
    P --> Q["log + cache"]
    P2 --> Q
    M -->|overflow| R["compensation flag<br/>throttled re-walk"]
    R --> B
```

**Key steps.**

1. `run` parses `rtwatch.toml`, initializes fanotify with `FAN_CLASS_PRE_CONTENT`, and marks
   every configured root.
2. `fanotify_loop` reads events and checks the mask. Permission events are handed to
   `dispatch_exec`; everything else is enqueued.
3. `dispatch_exec` pushes the event fd onto a 512-slot queue. If the queue is full or the
   workers are gone, the process is allowed immediately, the file is queued for the async
   batch sweep, and a `CLV3000-ERROR` line records that it went unscanned.
4. `scan_for_exec` fstats the event fd, rejects oversized files as skips, consults the
   identity cache and the path-index cache, and otherwise streams the fd to clamd. Concurrent
   executions of the same file identity wait for one leader's verdict instead of each
   scanning.
5. `batch_loop` accumulates paths until the window or size threshold, filters directories,
   empty files, oversize files, exclusions and cache hits, then scans the rest. With a
   reachable clamd socket `flush` hands the batch to `flush_instream`, which opens each file
   once, streams it to clamd and derives the cache hash from the same bytes; without a socket
   it falls back to `flush_group` and `clamdscan --multiscan`.
6. Failed batch paths are retried a few times (swept every second, five seconds apart) and then
   logged as not scanned; queue overflow sets a compensation flag and the re-walk runs at most
   once per 60-second cooldown. The cache save, database-fingerprint check, retry sweep and
   compensation check are all evaluated at the top of the loop, so a continuous event stream
   cannot starve them the way an idle-only branch would.

---

## Key Interfaces and Extension Points

The watcher's interface is its configuration file and its log. It has no IPC server and no
runtime API; it is a systemd service that reads one TOML file and writes one log.

- **`/etc/clv3000/rtwatch.toml`**: the complete behavioral contract. Changing watch roots,
  exclusions, batch size, timeouts or the cache location is a config change, not a code
  change.
- **Detection log**: newline-oriented records consumed by the agent's log tailer. This is the
  only channel by which a detection reaches the GUI.
- **Trust cache**: a TSV file under `/var/lib/clv3000` shared conceptually with the on-demand
  cache format, letting scans and real-time checks agree on what "clean" means.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Real-time service | depended on by | `src/realtime_service.rs` unit, `rtwatch.toml` | Unit runs this binary in `--rtwatch` mode |
| Scan engine | shares | `src/scan/cache.rs` (`ScanCache`) | Same content-hash cache type |
| Config & paths | depends on | `src/config.rs` exclusion rules, `src/paths.rs` | Generated-tree filtering |
| Agent & IPC | depended on by | `src/agent.rs` log tailing | Agent converts log lines into events |
| ClamAV integration | depends on | `clamd` socket, `clamdscan` | Requires a running system clamd |

The watcher does not talk to the GUI, and the GUI cannot talk to the watcher. That separation
is what keeps the root surface small.

---

## Cross-Module Collaboration Scenarios

**In the Execution Gate workflow**, the watcher is the entire actor until the verdict. It
receives the permission event, scans, and answers the kernel. The only collaboration is with
clamd (for `INSTREAM`) and with the trust cache. After a denial, it writes a log line that
the agent will later turn into a quarantine action and a toast.

**In the Asynchronous Analysis workflow**, the watcher collaborates with the cache and with
`clamdscan`. It filters out paths that the cache already knows, batches the rest, and writes
new verdicts back. A file that the batch loop cleared becomes immediately executable without
a synchronous gate scan, because the trust cache is shared.

**In the Enable Real-Time workflow**, the watcher is not running yet. The agent and
`realtime_service` render its configuration and unit; the watcher starts afterward under
systemd. Its first action is to mark the configured roots and log an error if none can be
marked, so a broken install shows as `failed` rather than healthy.

---

## Performance Considerations

The engine is built around the assumption that blocking is expensive and scanning is not.
Only execution is synchronous, and it is handled by a separate worker pool so a slow scan
does not stop the event loop from reading the next event. The exec timeout defaults to 10
seconds and fails open, so a busy clamd cannot freeze the desktop. Open and write traffic is
batched at 150 ms or 256 paths, whichever comes first; the batch window is timed from the end
of the previous flush, so one slow batch does not turn every following event into an immediate
single-file scan. Files in the batch are pushed to clamd `INSTREAM` from a single open handle,
so the bytes that produced the verdict are the same bytes the BLAKE3 hash is computed over —
the `clamdscan` fallback, by contrast, has to hash the file and then let clamd read it again.

Three bounded structures keep memory predictable. The event queue is capped at 8192 entries;
overflow sets a compensation flag and the re-walk is throttled to one per 60 seconds so a
write storm cannot turn compensation itself into the load. The exec queue holds 512 jobs and
the pool runs between two and four workers (typically leaving one core for the desktop). The
identity cache holds at most 4096 entries with a 7-day TTL and only answers when the full
`FileStamp` matches, so a repeated `execve` costs one `fstat` and no clamd round trip. The TSV trust
cache is still keyed by content hash and database revision, but persistence is dirty-driven
and appended to a `*.delta` file, so a quiet machine does not rewrite megabytes every save.

Directory marking uses inotify to discover new trees rather than polling the filesystem.

---

## Implementation Highlights

- **Event-fd scanning.** Reading from the fanotify event descriptor instead of reopening the
  path removes the TOCTOU window between the kernel's check and the scan.
- **Non-FID constraint handled explicitly.** `FAN_OPEN_EXEC_PERM` needs non-FID events, while
  directory events need FID. The module splits the two mechanisms rather than pretending one
  mask can do both.
- **Graceful kernel degradation.** Kernels older than 5.0 do not know
  `FAN_OPEN_EXEC_PERM`; the mask is reduced to async-only and the degradation is logged.
- **Fail-open with a record.** A scan timeout allows execution but writes a `CLV3000-ERROR`
  line and queues the path for the async sweep, so the event is auditable and the skipped
  count is honest.
- **One scan per file identity.** `exec_with_dedupe` makes concurrent executions of the same
  `FileStamp` share one verdict; the entry is keyed by the full identity, so a file changed
  during the scan re-scans instead of inheriting a stale answer.
- **Compensating rescan, throttled.** Queue overflow is treated as a correctness problem, not
  an acceptable drop; the watcher re-walks to recover, but no more than once per cooldown.
- **Name rules kept off the event thread.** The thread draining fanotify only matches path
  prefixes (`is_under_excluded_path`); generated-directory name rules, which may `read_dir`
  upward looking for project markers, run in the batch thread. Directories excluded by name
  are already pruned at mark time, so the later re-check only closes the race where a marker
  file appears after the mark was added.
- **Timers independent of event flow.** Cache save, database fingerprint, retry sweep and
  compensation are checked at the top of every batch-loop iteration rather than in the
  `recv_timeout` idle branch, so unpacking a large archive cannot postpone them indefinitely.
