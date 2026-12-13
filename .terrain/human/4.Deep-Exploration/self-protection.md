# Self-Protection Domain

**Module path:** `src/selfprotect.rs`, `src/supervisor.rs`, `src/single_instance.rs`
**Generated:** 2026-12-13

---

## Overview

This module is about keeping the protection honest and alive. It does three related things:
it authenticates IPC peers so an arbitrary same-user script cannot disable protection, it
maintains a keyed integrity manifest so changes to configuration, autostart entries, binaries
and the systemd unit are detected, and it keeps the agent running through crashes with a
singleton supervisor and a GUI-side watchdog.

The module is explicit about its limits. The agent runs as the user, not as root, so a local
attacker who can already write the user's files can eventually defeat user-space checks. The
goal is not to claim root-proofing; it is to raise the bar, make tampering visible, and avoid
the much worse failure of a security product that silently stops protecting.

The build script participates here: `build.rs` injects the git commit into the binary so that
an integrity manifest can distinguish a legitimate upgrade from an external modification.

---

## Core Features

1. **Peer authentication** — `SO_PEERCRED` gives uid/gid/pid; `/proc/<pid>/exe` gives the
   executable path.
2. **Request tiers** — `RequestClass::{ReadOnly, Control, Destructive}` with a policy that
   requires a trusted executable for destructive operations.
3. **Integrity manifest** — a keyed BLAKE3 MAC over tracked files, stored in
   `~/.config/CLV3000/integrity.json`.
4. **Tamper reporting** — `TamperInfo` describes what changed; the agent broadcasts it.
5. **Build identity** — `build_id` combines version, profile and git commit.
6. **Supervision** — `supervisor::run` takes a `flock`, respawns the agent with exponential
   backoff, and gives up after repeated fast failures.
7. **GUI singleton** — `single_instance` ensures one window and forwards `--scan-path`.

---

## Key Components

The table separates authentication, integrity, and process lifecycle. They share a goal but
have almost no code in common, which is why they are three files rather than one.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `Peer` | `src/selfprotect.rs` | Authenticated IPC peer identity |
| `RequestClass` / `policy` | `src/selfprotect.rs` | Authorization tier and trust decision |
| `TamperInfo` / `TrackKind` | `src/selfprotect.rs` | Description of a modified tracked file |
| `Store` | `src/selfprotect.rs` | Manifest read/write and MAC computation |
| `verify_all` | `src/selfprotect.rs` | Compare tracked files with the baseline |
| `build_id` | `src/selfprotect.rs` | Version + profile + git commit identity |
| `supervisor::run` / `RestartPolicy` | `src/supervisor.rs` | Singleton supervision and backoff |
| `single_instance` | `src/single_instance.rs` | GUI singleton and request forwarding |
| `LISTENER` | `src/single_instance.rs` | Global accept thread for forwarded requests |

`TrackKind` is worth naming because it makes the manifest self-describing: a tampered
autostart entry and a tampered binary are different severities, and the UI can say which one
changed. Without the kind, the user would only know "something changed".

---

## Internal Data Flow

The integrity flow is a build-time identity plus a runtime comparison. The supervision flow is
a lock plus a restart loop.

```mermaid
flowchart TD
    A["build.rs<br/>CLV3000_BUILD_COMMIT"] --> B["selfprotect::build_id"]
    C["tracked files<br/>config, autostart, binaries, unit"] --> D["Store::compute MAC<br/>BLAKE3 keyed"]
    B --> D
    D --> E["integrity.json<br/>0600 key"]
    E --> F["verify_all"]
    C --> F
    F --> G{"match?"}
    G -->|yes| H["healthy"]
    G -->|no| I["TamperInfo<br/>TamperDetected event"]
    G -->|manifest corrupt| J["rebuild + toast"]
    K["supervisor::run"] --> L["flock supervisor.lock"]
    L --> M["spawn agent"]
    M --> N{"exited?"}
    N -->|crash| O["backoff 1s..10s"]
    O --> M
    N -->|clean| P["stop"]
```

**Key steps.**

1. `build.rs` writes the short git hash into the binary at compile time.
2. `build_id` combines version, debug/release profile and commit, so rebuilding the same
   source does not look like tampering while a real code change does.
3. `Store` computes a keyed MAC over the tracked files and writes `integrity.json` with a
   0600 key.
4. `verify_all` re-computes and compares. A mismatch becomes a `TamperInfo` with its
   `TrackKind`.
5. A corrupt manifest is reported and rebuilt rather than treated as an attack.
6. Independently, the supervisor holds a `flock`, spawns the agent, and restarts it on crash
   with backoff, stopping after eight fast failures.

---

## Key Interfaces and Extension Points

The module exposes authorization decisions and integrity reports, not configuration knobs.
Most of its behavior is policy encoded in `policy()` and `RestartPolicy`, both of which are
plain functions/values that can be reviewed and tested.

- **Adding a tracked file**: extend `tracked()` and `TrackKind`. The manifest format is
  versioned implicitly by the build id, so a new tracked path does not invalidate old
  manifests for long.
- **Changing authorization**: edit `policy()`. This is the single place where "who may do
  what" lives.
- **Changing restart behavior**: adjust `RestartPolicy` constants. The backoff and fast-failure
  limit are the only knobs.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| Agent & IPC | depended on by | `Peer`, `policy`, `verify_all` | Auth and integrity |
| GUI application | depended on by | `single_instance` | Singleton and forwarding |
| Agent binary | depended on by | `supervisor::run` | `--supervise` mode |
| Config & paths | depends on | `paths::config_file_path`, autostart path | Tracked locations |
| Real-time service | depends on | unit path, `rtwatch.toml` | Tracked root files |

The module depends on locations but not on content. It does not care what the config says,
only whether it changed since the baseline.

---

## Cross-Module Collaboration Scenarios

**In the Enable Real-Time workflow**, `selfprotect::policy` is what prevents a same-user
script from sending `Request::Realtime { action: Stop }`. The agent checks the peer's
executable before allowing a destructive action, so disabling protection requires a trusted
binary rather than a socket connection.

**In the Agent Recovery workflow**, the GUI's watchdog and `supervisor::run` cooperate. The
watchdog notices the agent is gone and relaunches the supervisor; the supervisor's `flock`
ensures only one instance exists even if the GUI launched several.

**In the Integrity Check workflow**, the agent periodically calls `verify_all`. A changed
autostart entry or unit file produces a `TamperDetected` event, which the GUI renders as a
warning with the affected path kind.

---

## Performance Considerations

Integrity checks are periodic and touch a small list of files, so they are cheap relative to
scanning. The MAC is keyed BLAKE3, which is fast enough that hashing the binaries does not
meaningfully delay startup. The manifest is small JSON.

The supervisor is idle most of the time; it blocks on the child process and wakes only when it
exits. The backoff prevents a crash loop from consuming CPU, and the eight-failure limit stops
an unfixable configuration from restarting forever.

---

## Implementation Highlights

- **Commit-aware build id.** Without the git commit, every rebuild of the same version would
  look like tampering. With it, a legitimate upgrade refreshes the baseline while a real
  modification is distinguished.
- **Executable-based authorization.** Checking the peer's binary, not just its uid, is what
  stops a same-user script from disabling protection.
- **Corrupt manifest is not an attack.** Rebuilding and toasting avoids a false alarm on a
  truncated file while still telling the user something happened.
- **Backoff with a floor and a ceiling.** 1→10 s handles transient failures without a tight
  loop, and the eight-failure cap handles permanent ones.
- **Honest scope.** The module says plainly that it raises the bar for same-user attackers and
  does not defend against root; that honesty is part of the design.
