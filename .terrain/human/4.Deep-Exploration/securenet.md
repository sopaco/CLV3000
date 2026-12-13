# SecureNet Domain

**Module path:** `src/securenet.rs`, `src/app/core/securenet.rs`, `src/app/pages/securenet.rs`
**Generated:** 2026-12-13

---

## Overview

SecureNet is a DNS-based web filter. It does not inspect packets or run a proxy; it simply
points the system resolver at a DNS provider that already blocks known malicious domains.
The module's job is to read the current resolver configuration, present three fixed presets,
and change the configuration through an authorized write.

The most important design decision is what the module does *not* store. It never persists
"SecureNet is on" in `config.toml`. Every time the page is drawn, the module reads
`/etc/resolv.conf` and derives the real state. This avoids the classic failure where the
application believes protection is enabled while a network manager has quietly replaced the
resolver. The UI can only show what the system is actually doing.

The module touches a system file, so it has a privilege story: it prefers pkexec, backs up the
original resolver configuration, and falls back to showing the user a command they can run by
hand when no polkit agent is available.

---

## Core Features

1. **Three fixed presets** — `Preset::{Fast, Daily, Strict}` map to specific nameservers.
2. **Live status** — `read_status` parses `/etc/resolv.conf` and classifies the current state.
3. **Backup and restore** — the original file is saved as `.clv3000.bak` and restored on
   disable.
4. **Authorized writes** — applies changes through `system_setup::CommandPlan` and pkexec.
5. **Manual fallback** — without polkit, the page shows copyable commands.
6. **Verification** — after a write, the module re-reads the file rather than trusting the
   command's exit code.

---

## Key Components

The module is small and the table reflects that: one enum, one status type, and a handful of
functions. The GUI page and core state are listed because they are where the policy of "read
live, never cache" is enforced.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `Preset` | `src/securenet.rs` | Fast / Daily / Strict nameserver mapping |
| `DnsStatus` | `src/securenet.rs` | Current resolver classification |
| `Snapshot` | `src/securenet.rs` | Combined status for the page |
| `read_status` | `src/securenet.rs` | Parse `/etc/resolv.conf` |
| `apply` / `disable` | `src/securenet.rs` | Build and run the authorized change |
| `DEFAULT_RESOLV_CONF` | `src/securenet.rs` | Constant path, overridable in tests |
| `BACKUP_SUFFIX` | `src/securenet.rs` | `.clv3000.bak` recovery file |
| `SecureNetState` | `src/app/core/securenet.rs` | GUI state machine for the page |
| `securenet_page` | `src/app/pages/securenet.rs` | Preset cards and status display |

The `Preset` enum is deliberately closed. There is no custom-IP option because a custom
resolver cannot promise filtering, and offering one would blur the module's purpose from
"block malicious domains" to "edit DNS".

---

## Internal Data Flow

The flow is read-first: the page never assumes state, it derives it, and a change is followed
by a re-read to confirm.

```mermaid
flowchart TD
    A["securenet_page opens"] --> B["read_status<br/>parse /etc/resolv.conf"]
    B --> C{"matches a preset?"}
    C -->|yes| D["show enabled preset"]
    C -->|no| E["show off / unknown resolver"]
    D --> F["user selects preset"]
    E --> F
    F --> G["build CommandPlan<br/>system_setup"]
    G --> H{"polkit available?"}
    H -->|yes| I["pkexec: backup + write"]
    H -->|no| J["show copyable command"]
    I --> K["re-read resolv.conf"]
    K --> L["update snapshot"]
    F --> M["disable"]
    M --> N["restore .clv3000.bak"]
```

**Key steps.**

1. `read_status` parses the `nameserver` lines and compares them with the three preset
   addresses.
2. The page renders the matching preset as active, or shows an unknown/off state.
3. On selection, `apply` builds a command plan that first copies the current file to
   `.clv3000.bak`, then writes the new nameserver.
4. The command runs through pkexec. If polkit is missing, the page displays the command
   instead of failing silently.
5. The module re-reads the file after the write. A command that exits zero but leaves the file
   unchanged is therefore reported correctly.

---

## Key Interfaces and Extension Points

The module's interface is intentionally minimal: a status read and two mutations. There is no
daemon and no background thread.

- **Adding a preset**: extend `Preset`, add its nameserver and label, and add it to
  `Preset::ALL`. The page renders the array, so no page change is needed.
- **Changing the target file**: `DEFAULT_RESOLV_CONF` is a constant so tests can inject a
  temporary path. Production code should not override it.
- **Integrating with a network manager**: the current module writes the file directly. A
  future extension could detect NetworkManager and use its API, but that would add a
  dependency the project has so far avoided.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| ClamAV integration | depends on | `system_setup::CommandPlan` | Reuses the privilege plan abstraction |
| Config & paths | minimal | none for state | State is read live, not persisted |
| GUI application | depended on by | `SecureNetState`, page | Page drives the module |
| Desktop integration | optional | pkexec availability | Manual fallback when absent |

The absence of a config dependency is the point. SecureNet is the one feature whose state is
owned by the operating system, not by CLV3000.

---

## Cross-Module Collaboration Scenarios

**In the Enable SecureNet workflow**, the page reads live status, the user picks a preset, and
the module builds a `CommandPlan`. `system_setup` supplies the pkexec wrapper and the
copyable-command fallback. The agent is not involved at all, because DNS changes do not need
the ClamAV owner.

**In the Disable SecureNet workflow**, the module restores `.clv3000.bak` if it exists and
otherwise removes the managed nameserver lines. It then re-reads the file, so a partial
restore is visible to the user.

**In the Settings workflow**, SecureNet is a separate page rather than a settings tab because
it changes system state, not application preferences. That separation keeps "preferences" and
"system changes" visually distinct.

---

## Performance Considerations

SecureNet is a cold path. Status is read when the page is opened or after a change, not on a
timer, because resolver changes made by other tools are rare and a periodic stat would be
waste. The parse is a few lines of text. The only expensive operation is the pkexec prompt,
which is inherently user-paced.

The backup file is written before the change and left in place, so a failed write can be
recovered manually. There is no background verification loop; the UI trusts the re-read it
performs immediately after the write.

---

## Implementation Highlights

- **No persisted "on" flag.** Reading the resolver live is the single decision that keeps the
  UI honest. It also means uninstalling CLV3000 leaves no stale setting behind.
- **Backup before overwrite.** `.clv3000.bak` gives the user a way back even if the
  application is removed.
- **Verify after write.** Re-reading the file catches the case where a command reports success
  but the system reverts it.
- **Graceful no-polkit path.** Showing a copyable command is better than a disabled button
  with no explanation.
- **Closed preset set.** Refusing custom IPs keeps the feature's promise narrow and testable.
