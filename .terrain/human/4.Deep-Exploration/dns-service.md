# SecureNet DNS Service Domain

**Module path:** `src/dnsd.rs`, `src/bin/clv3000-dns.rs`
**Generated:** 2026-12-14

---

## Overview

This module is the root half of SecureNet. The GUI decides *what* the user wants; this module
owns *how the resolver actually stays that way*. It is a small daemon started by systemd as
`clv3000-dns serve`, plus a CLI used by `pkexec` and by packagers, and it is the only part of
CLV3000 that talks to the operating system's DNS stack.

The reason it has to be a daemon at all is a property of the `osdns` crate: `apply()` returns a
`Lease`, and DNS ownership lives exactly as long as that lease. A one-shot privileged process
that changed DNS and exited would restore the old configuration on `Drop` — the change would
appear to succeed and then vanish. So the process that writes DNS must stay alive. Once that is
true, the feature also gains something the previous implementation could not offer: with the
`Enforce` conflict policy the service is notified when NetworkManager, systemd-resolved, DHCP or
a VPN rewrites DNS, and it re-applies the user's choice on the new baseline. "Enabled" stops
being a moment in time and becomes a maintained state.

The second design decision is that the service never guesses. `/etc/clv3000/dns.toml` is intent,
`/run/clv3000/dns-status.json` is observation, and the GUI reads only the second one. Everything
interesting in this module follows from keeping those two apart and from classifying honestly
when reality disagrees with intent.

---

## Core Features

1. **Backend-agnostic DNS ownership** — `DnsService::connect` builds a `DnsManager` through
   `osdns` and lets it pick whichever backend actually owns DNS: systemd-resolved, NetworkManager,
   openresolv, or a plain `/etc/resolv.conf`. CLV3000 contains no distro detection of its own.
2. **Scope and conflict policy negotiation** — `capabilities()` decides `DnsScope::Interface`
   versus `DnsScope::Global`, and `ConflictPolicy::Enforce` is used only when the backend can
   watch for changes; otherwise the service degrades to `Cooperative` and reports conflicts
   instead of silently losing them.
3. **Intent/observation split** — `read_desired` / `write_desired` handle the root-owned TOML;
   `StatusReport` is the JSON the GUI reads. Both are written atomically.
4. **Idempotent, re-appliable application** — `set_desired` is a no-op when nothing changed,
   `reapply` rewrites the current preset, and `lease.update` falls back to restore-then-apply when
   the target resource moved (`rebind_needed`).
5. **Truthful classification** — `classify` produces `on`, `off`, `conflict` or `error`; a mixed
   nameserver list is never promoted to "on".
6. **Install and upgrade from the GUI** — `install_plan` / `install_script` copy the binary to
   `/usr/lib/clv3000`, write the unit, enable and start the service, migrate a legacy
   `.clv3000.bak` file, and wait for confirmation.
7. **Crash recovery** — `recover_stale()` on start and the `recover` subcommand restore DNS left
   behind by a service that died, which is what the Debian prerm script calls before deleting
   anything.

---

## Key Components

The module has two halves that barely interact: the GUI-facing decision code (`change_plan` and
friends, all pure or nearly pure and therefore unit-testable) and the daemon state machine
(`DnsService`, which is tested against `osdns`'s in-memory backend rather than a real resolver).
That split is why the project can test DNS behaviour without root privileges and without touching
a developer's `/etc/resolv.conf`.

| Component / Type | File path | Core responsibility |
|---|---|---|
| `DnsService` | `src/dnsd.rs` | State machine holding the `Lease`, `desired` preset and capabilities |
| `DnsService::connect` | `src/dnsd.rs` | Backend selection plus `Enforce` / `Cooperative` fallback |
| `config_for` | `src/dnsd.rs` | Build a `DnsConfig` that preserves search domains and default route |
| `apply` / `restore_lease` | `src/dnsd.rs` | Apply, update, rebind, restore; abandon on external modification |
| `classify` | `src/dnsd.rs` | `on` / `off` / `conflict` / `error` decision |
| `StatusReport` | `src/dnsd.rs` | Schema-versioned JSON snapshot; `is_alive`, `is_live`, `desired_preset` |
| `serve` | `src/dnsd.rs` | Root loop: poll intent, apply, publish status, retry after errors |
| `run_cli` | `src/dnsd.rs` | `serve`, `set`, `wait`, `status`, `recover`, `--version` |
| `change_plan` / `plan_kind` | `src/dnsd.rs` | `Set` versus `Install` decision for the GUI |
| `install_script` / `unit_text` | `src/dnsd.rs` | Root script and unit text; legacy backup migration |
| `read_desired` / `write_desired` | `src/dnsd.rs` | `/etc/clv3000/dns.toml` |
| `paths::dns_*` | `src/paths.rs` | Unit, config, status, state dir, binary and log locations |
| `main` | `src/bin/clv3000-dns.rs` | Thin entry point: pass argv to `run_cli`, exit 1 on error |

The `Preset` type stays in `src/securenet.rs`. The service consumes it through `preset_key` and
`parse_preset_key`, so the enum, its nameservers and its wire keys have exactly one definition.

---

## Internal Data Flow

The loop is deliberately boring: poll a file, compare with what the service believes, apply the
difference, publish what the system now says. Complexity lives in the `osdns` calls, not in the
control flow.

```mermaid
flowchart TD
    A["systemd starts<br/>clv3000-dns serve"] --> B["connect_or_wait<br/>DnsService::connect"]
    B --> C{"backend available?"}
    C -->|no| D["write error status<br/>sleep 5 s, retry"]
    D --> B
    C -->|yes| E["recover_stale<br/>osdns journal"]
    E --> F["poll /etc/clv3000/dns.toml<br/>every 250 ms"]
    F --> G{"intent changed<br/>or file touched?"}
    G -->|changed| H["set_desired<br/>apply / update / rebind"]
    G -->|same but touched| I["reapply<br/>rewrite current preset"]
    G -->|no| J["snapshot + classify"]
    H --> J
    I --> J
    J --> K["write /run/clv3000/dns-status.json<br/>only when payload changed"]
    K --> F
```

**Key steps.**

1. `serve` refuses to run as non-root, then `connect_or_wait` loops until a backend can be used.
   A failure is written into the status file as `error` with the reason, and the process stays
   alive — exiting would only make systemd restart it in a tight loop and leave the GUI with no
   diagnosis.
2. `recover_stale` consumes journal entries left by a previous crash, restoring what it can safely
   restore and leaving anything ambiguous for the operator.
3. Every 250 ms the loop stats the intent file. A changed value means a new preset; an unchanged
   value with a new mtime means the user clicked the same preset again and wants it re-asserted
   (`reapply`), which is how a `conflict` state is cleared without switching back and forth.
4. Failed applies are retried after five seconds; the last error is carried into the status so the
   GUI can show why the resolver did not take the change.
5. A status snapshot is produced every two seconds, but written only when its content changes or
   the ten-second heartbeat is due — the heartbeat is what keeps `is_live` true.
6. `set` (from `pkexec`) writes the intent file and then waits up to five seconds for the service
   to reach the requested state, so the GUI's "operation finished" message is not a lie about a
   change that has not been applied yet.

---

## Key Interfaces and Extension Points

The process boundary is the contract: files in, files out, and a CLI for humans and privileged
callers. Nothing in the GUI knows what a `Lease` is.

- **CLI surface** — `clv3000-dns serve` (systemd), `set <fast|daily|strict|off>` (root, used by
  pkexec), `wait <preset>` (used by the install script to confirm), `status` (prints the JSON the
  GUI reads), `recover` (root, restores DNS after a crash), and `--version`. Diagnostics are
  intended to be runnable by hand, which is why `status` exists at all.
- **Status schema** — `STATUS_SCHEMA` is compared on read; a mismatch is treated as "no status"
  and the GUI falls back to reading the file. Bump it only for breaking changes.
- **Adding a backend** — this is `osdns`'s job, not CLV3000's. The service already asks for
  capabilities rather than assuming a platform, so a new backend becomes available without a
  code change here.
- **Adding a preset** — extend `Preset` in `src/securenet.rs`; `parse_preset_key` accepts the new
  key automatically and therefore so do the config file, the CLI and the status report.
- **Unit text** — `unit_text` is a pure function of the binary path, which is what makes the
  packaging story reviewable: a `Restart=always`, `NoNewPrivileges=yes` unit with a runtime
  directory and a log path, nothing more.

---

## Interactions with Other Modules

| Module | Direction | Interface / protocol | Notes |
|---|---|---|---|
| SecureNet | depended on by | `preset_key`, `parse_preset_key`, `Preset` | One definition of the presets and their keys |
| SecureNet (GUI) | depended on by | `change_plan`, `manual_command` | GUI builds the privileged command, service executes |
| Privilege planning | depends on | `system_setup::CommandPlan`, `verify_install_source`, `is_root` | Same plan-then-execute pattern as installs |
| Config & paths | depends on | `paths::dns_service_unit`, `dns_config`, `dns_status`, `dns_state_dir`, `dns_binary`, `dns_log` | Every root-owned path is centralized |
| Real-time service | depends on | `realtime_service::supported`, `write_file_script` | systemd detection and atomic root file writes are shared |
| systemd | depends on | unit file, `systemctl enable/restart` | Started, restarted and stopped by systemd |
| OS DNS backends | depends on | `osdns` `DnsManager` / `Lease` | The only system-DNS dependency in the tree |

The dependency on `system_setup` and `realtime_service` is the interesting one: this module needed
no new privilege mechanism, because writing a root file and copying a verified binary were already
solved for real-time protection.

---

## Cross-Module Collaboration Scenarios

**In the Enable SecureNet workflow**, the GUI calls `change_plan`, which either produces
`clv3000-dns set <key>` or the install script. The install script verifies its source through
`system_setup::verify_install_source`, restores a legacy `.clv3000.bak` if one exists so osdns
snapshots the *real* original resolver, installs the binary atomically (`.new` then rename, to
avoid `Text file busy` against a running copy), writes the unit and intent, starts the service and
waits for confirmation.

**In the "NetworkManager rewrote my DNS" scenario**, the service's `Enforce` policy notices the
external change, restores its old lease, applies the configuration again on the new baseline, and
publishes a status that either says `on` again or `conflict` when a VPN legitimately added another
resolver. The GUI's two-second tick shows whichever is true.

**In the Disable workflow**, `set off` replaces the intent with `off`; the loop calls
`restore_lease`, which restores the snapshot unless someone else modified DNS in the meantime — in
that case the journal is abandoned rather than overwriting a configuration CLV3000 no longer owns.

**In the Package Removal workflow**, `packaging/build-deb.sh` stops the unit, runs the installed
copy with `recover`, then removes the unit, binary, journal and status file, so uninstalling the
package does not leave the user on a filtering resolver forever.

---

## Performance Considerations

The steady-state cost is one `stat` every 250 ms plus a snapshot every two seconds, and the status
file is only rewritten when its content changes (with a ten-second heartbeat). On an idle desktop
that is negligible, and it is bounded: the loop never scans directories or spawns processes.

The expensive moments are deliberate. `apply`, `lease.update` and `restore` are the only system
writes, and `flush_cache` is best-effort after a preset change so stale answers do not survive a
switch. Backend connection is retried every five seconds with backoff by patience rather than by
busy-looping, and a failed apply is retried on the same interval instead of spinning.

The status file lives on tmpfs and is written atomically, so a reader never sees a half-written
JSON document and a reboot clears a stale one.

---

## Implementation Highlights

- **A lease, not a file edit.** Keeping DNS applied requires holding a lease in a live process;
  recognizing that constraint is what turned a one-shot write into a service.
- **Capability negotiation instead of distro branching.** `Interface` versus `Global` scope and
  `Enforce` versus `Cooperative` policy are derived from `capabilities()`, so the same code covers
  systemd-resolved, NetworkManager, openresolv and bare `/etc/resolv.conf`.
- **Never exit on error.** The daemon writes an `error` status with the real reason and retries;
  a crash loop would hide the cause and make the GUI report "service not running" instead of
  "D-Bus was not up yet".
- **Preserve what is not ours.** Search domains are copied into the new configuration and the
  default route is claimed only when the backend supports per-interface DNS, because breaking
  short hostnames or VPN routing to filter DNS is not a trade a user agreed to.
- **Rebind on resource change.** When the target interface disappears, `rebind_needed` triggers
  restore-then-apply rather than leaving a lease pointing at something that no longer exists.
- **Testable without root.** The state machine takes any `DnsManager`, so the dev-dependency on
  `osdns`'s `test-util` feature exercises apply/update/restore against an in-memory backend.
