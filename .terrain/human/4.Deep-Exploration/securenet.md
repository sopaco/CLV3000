# SecureNet Domain

**Module path:** `src/securenet.rs`, `src/dnsd.rs`, `src/app/core/securenet.rs`, `src/app/pages/securenet.rs`
**Generated:** 2026-12-13

---

## Overview

SecureNet is a DNS-based web filter. It does not inspect packets or run a proxy; it points
the system resolver at a DNS provider that already blocks known malicious domains. The
module's job is to read the resolver's real state, present three fixed presets, and change
the configuration through an authorized write.

The most important design decision is the split between **intent** and **observed state**.
What the user chose lives in a root-owned file, `/etc/clv3000/dns.toml`, and what the page
renders comes from `/run/clv3000/dns-status.json`, which the root DNS service writes *after*
it has actually changed the resolver. The application never treats its own memory as
evidence, so the classic failure mode — the GUI believing protection is on while a network
manager has quietly replaced the resolver — cannot be drawn. When the service is not
installed or its status file is not live, `src/securenet.rs` falls back to parsing
`/etc/resolv.conf` directly, which keeps non-systemd hosts and pre-service installs working.

The module touches system DNS, so it has a privilege story: it prefers pkexec, and when no
polkit agent is available it shows the user a command they can run by hand. The original
resolver configuration is still preserved — by osdns's journal while the service is running,
and by a `.clv3000.bak` copy on the legacy direct-write path — so "off" means the previous
DNS comes back rather than "whatever is left".

---

## Core Features

1. **Three fixed presets** — `Preset::{Fast, Daily, Strict}` map to specific nameservers, and
   each one has a stable key (`fast` / `daily` / `strict`) for the config file and status JSON.
2. **Live status** — `read_snapshot` prefers the DNS service's status report and only parses
   `/etc/resolv.conf` itself when the service is absent or stale.
3. **Backend awareness** — the status carries the backend name (systemd-resolved, NetworkManager,
   openresolv, or a plain file) and classifies partial application as `DnsStatus::Mixed`, so a
   VPN that injects its own resolver reads as "partially applied", never as "on".
4. **Backup and restore** — osdns's lease restores the previous resolver when the service turns
   off; the legacy path keeps using `.clv3000.bak`.
5. **Authorized writes** — applies changes through `system_setup::CommandPlan` and pkexec, either
   as `clv3000-dns set <key>` or as a one-shot install script for a first enable or a version bump.
6. **Manual fallback** — without polkit, the page shows copyable commands.
7. **Verification** — after a write, the module re-reads the observed state rather than trusting
   the command's exit code, and keeps doing so every two seconds while the page is visible.

---

## Key Components

The GUI-facing module is still small — one enum, one status type, and a handful of functions —
but the part that keeps the resolver applied now lives in a separate root process, so the
table splits into "GUI side" rows and "service side" rows. The GUI rows are where the policy
of "read observed, never cache" is enforced; the `src/dnsd.rs` rows are the ones that actually
talk to the OS. The service itself is documented in `4.Deep-Exploration/dns-service.md`.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `Preset` | `src/securenet.rs` | Fast / Daily / Strict nameserver mapping plus stable `key`/`from_key` |
| `DnsStatus` | `src/securenet.rs` | `Disabled` / `Active` / `Mixed` / `Unknown` classification |
| `Snapshot` | `src/securenet.rs` | Combined status for the page |
| `read_snapshot` | `src/securenet.rs` | Service status first, `/etc/resolv.conf` fallback |
| `status_from_report` | `src/securenet.rs` | Map the service's `on`/`off`/`conflict`/`error` to `DnsStatus` |
| `read_file_snapshot` | `src/securenet.rs` | Parse `/etc/resolv.conf` directly (legacy path) |
| `apply_plan` / `disable_plan` | `src/securenet.rs` | Legacy direct-write plans, still used without systemd |
| `DEFAULT_RESOLV_CONF` | `src/securenet.rs` | Constant path, overridable in tests |
| `BACKUP_SUFFIX` | `src/securenet.rs` | `.clv3000.bak` recovery file for the legacy path |
| `change_plan` | `src/dnsd.rs` | Decide `set` vs install/upgrade, or `None` for the legacy path |
| `StatusReport` | `src/dnsd.rs` | Schema-versioned snapshot the service writes for the GUI |
| `SecureNetState` | `src/app/core/securenet.rs` | GUI state machine, plus `tick` for the 2-second re-read |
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
    A["securenet_page opens"] --> B["SecureNetState::refresh"]
    B --> C{"service installed and<br/>status file live?"}
    C -->|yes| D["read /run/clv3000/dns-status.json<br/>dnsd::read_status"]
    C -->|no| E["read_file_snapshot<br/>parse /etc/resolv.conf"]
    D --> F["status_from_report<br/>on / off / conflict / error"]
    E --> G["status_from_content"]
    F --> H["page shows preset, off, partial or error"]
    G --> H
    H --> I["user selects preset"]
    I --> J["dnsd::change_plan"]
    J -->|no systemd| N["legacy direct write<br/>apply_plan / disable_plan"]
    J --> K{"installed and<br/>version matches?"}
    K -->|yes| L["pkexec clv3000-dns set key"]
    K -->|no| M["pkexec install script<br/>root copy, unit, start"]
    L --> O["service applies via osdns<br/>writes new status"]
    M --> O
    O --> P["page tick re-reads<br/>every 2 s"]
    N --> P
```

**Key steps.**

1. `read_snapshot` asks the service first. `dnsd::read_status` rejects a file that does not
   parse or whose `schema` differs from `STATUS_SCHEMA`, and `StatusReport::is_live` then
   requires the recorded pid to still exist and the heartbeat to be under 30 seconds. Any
   failure sends the module back to parsing `/etc/resolv.conf`.
2. `status_from_report` maps the service's four states onto the UI's four: `on` becomes
   `Active`, `off` becomes `Disabled`, `conflict` becomes `Mixed`, and `error` becomes
   `Unknown` with the service's message.
3. On selection, `dnsd::change_plan` decides between a cheap `set` (service installed and the
   running binary reports the same version) and a full install script (first enable or an
   upgrade), or returns `None` when there is no systemd.
4. The command runs through pkexec. If polkit is missing, the page displays the matching
   command — `clv3000-dns set <key>` or the install script — instead of failing silently.
5. The page re-reads the observed state every two seconds while it is visible
   (`SecureNetState::tick`, `REFRESH_INTERVAL`), skipping the re-read while a privileged
   operation is still running. A write that exits zero but is then reverted by a VPN shows up
   as `Mixed` on the next tick.

---

## Key Interfaces and Extension Points

The GUI's interface is intentionally minimal: a status read and two mutations. The daemon and
the OS-specific work live behind `src/dnsd.rs`, so the page still knows nothing about
NetworkManager, resolved or `/etc/resolv.conf`.

- **Adding a preset**: extend `Preset`, add its nameserver, label and `key`, and add it to
  `Preset::ALL`. `dnsd::parse_preset_key` consumes the same key, so the config file, the status
  JSON and the `set` subcommand accept it without extra plumbing. The page renders the array,
  so no page change is needed.
- **Changing the target file**: `DEFAULT_RESOLV_CONF` is a constant so tests can inject a
  temporary path. It only affects the legacy direct-write path and the fallback read; the
  service decides its own scope through osdns.
- **Talking to a network manager**: no longer a future extension. `DnsService::connect`
  (in `src/dnsd.rs`) lets osdns pick whichever backend actually owns DNS — per-interface or
  global scope, `Enforce` conflict policy when the backend can watch, `Cooperative` otherwise —
  so CLV3000 has no distro-specific branching of its own.
- **Status compatibility**: `dnsd::STATUS_SCHEMA` versions the JSON. Bump it on a breaking
  field change; an older GUI treats an unknown schema as "not live" and falls back to reading
  the file, which is a truthful degradation rather than a crash.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| DNS service | depends on | `dnsd::change_plan`, status JSON | Service holds the lease; module owns the decision |
| ClamAV integration | depends on | `system_setup::CommandPlan`, `verify_install_source` | Reuses the privilege plan abstraction |
| Config & paths | minimal | `paths::dns_config`, `paths::dns_status` | Intent is root-owned, never in `config.toml` |
| GUI application | depended on by | `SecureNetState`, page | Page drives the module |
| Desktop integration | optional | pkexec availability | Manual fallback when absent |

The absence of a `config.toml` dependency is still the point: SecureNet is the one feature
whose state is owned by the operating system, not by CLV3000. What changed is that the OS side
now has a process of its own instead of being a one-shot file edit.

---

## Cross-Module Collaboration Scenarios

**In the Enable SecureNet workflow**, the page reads observed status, the user picks a preset,
and `dnsd::change_plan` produces either a `set` command or an install script. `system_setup`
supplies the pkexec wrapper, `verify_install_source` refuses to copy a binary out of a
world-writable directory, and the service applies the change and publishes a new status. The
agent is not involved at all, because DNS changes do not need the ClamAV owner.

**In the Disable SecureNet workflow**, `set off` rewrites the intent file and the service
restores the resolver it snapshotted before the first apply. If the service was never installed
— for example a host upgraded from a release that wrote `/etc/resolv.conf` directly — the
`legacy_backup` branch of `install_script` and the old `disable_plan` path still put the
`.clv3000.bak` content back.

**In the Settings workflow**, SecureNet is a separate page rather than a settings tab because
it changes system state, not application preferences. That separation keeps "preferences" and
"system changes" visually distinct — and now also matches the trust boundary, since the DNS
service is installed with root privileges when the feature is first enabled.

---

## Performance Considerations

Status is a cheap read of a small JSON file that the service rewrites every two seconds (it
skips the write when the payload is unchanged and only refreshes the timestamp every ten
seconds), and the page follows it on the same two-second cadence. The parse is a few lines of
text. The only expensive operation is the pkexec prompt, which is inherently user-paced.

The first enable is the one heavy moment: it copies the `clv3000-dns` binary to
`/usr/lib/clv3000`, writes the unit, starts the service and waits (up to five seconds) for the
status file to confirm the preset before the operation is reported as done. Later changes are
a single `set` call. The original resolver configuration is held by the service's journal under
`/var/lib/clv3000/osdns`, so "off" restores it without needing the legacy backup file.

---

## Implementation Highlights

- **Intent and observed state are separate files.** `/etc/clv3000/dns.toml` records what the
  user chose; `/run/clv3000/dns-status.json` records what the system is doing. The UI reads the
  second one, so a VPN or a DHCP lease that adds its own resolver becomes visible as `Mixed`
  instead of being papered over.
- **Backup before overwrite, in both eras.** The legacy path keeps `.clv3000.bak`; the service
  keeps an osdns journal. Copying the old configuration out of the way before touching it is
  what makes "turn it off" mean "undo", even if the application is uninstalled afterwards.
- **Verify after write.** Re-reading the observed state catches the case where a command
  reports success but the system reverts it, and the two-second tick catches the revert that
  happens a moment later.
- **Graceful no-polkit path.** Showing a copyable command is better than a disabled button
  with no explanation; the install variant of that command is the same script root would run.
- **Closed preset set.** Refusing custom IPs keeps the feature's promise narrow and testable,
  and lets the status classification stay a simple equality check against one address.
- **Honest limits are documented, not hidden.** The service module's own header names the
  traffic that a system-resolver change cannot reach — browser DNS-over-HTTPS, resolvers
  hard-coded inside applications, and DNS tunnelled through a VPN — and the status classifier
  refuses to call a mixed resolver list "on".
