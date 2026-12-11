<p align="center">
  <img src="assets/backgrounds/banner_intro_clv3000.png" alt="CLV3000 Logo" height="320" />
</p>

<h1 align="center">CLV3000（A tribute to the KV3000）</h1>

<p align="center">
  A lightweight, high-performance on-demand antivirus scanner for Linux, built in Rust with ClamAV.
</p>

<p align="center">
  <a href="#features">Features</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#build-from-source">Build</a> &bull;
  <a href="#command-line">CLI</a> &bull;
  <a href="#verification-checklist">Verification</a>
</p>

---

> This branch is **Linux-only**. Windows/macOS platform code, the system tray, the Windows
> code-signature pre-filter and the Windows/macOS autostart backends have been removed. The
> Linux implementation (X11/Wayland window, `/proc` quick scan, full scan over risky file types,
> XDG autostart, Unix-socket single instance) is the only supported target.
>
> The Linux build ships **two binaries**: the `clv3000` GUI and the headless `clv3000-agent`
> daemon. All ClamAV operations (scans, `freshclam` updates, `clamd`/`clamonacc` lifecycle,
> scheduled scans) run in the agent; the GUI talks to it over a Unix socket. Closing the window
> leaves protection running in the background.

CLV3000 is a fast virus scanning tool for Linux, built as a standalone emergency scanner. It
provides on-demand scans powered by ClamAV with a clean native GUI and a full range of
post-scan actions.

## Use Cases

- **Emergency scanner** — Keep CLV3000 on a USB drive alongside a portable ClamAV. When a
  system behaves suspiciously, plug it in and scan immediately — no installation required.
- **System rescue** — Boot a live Linux environment to scan an offline installation. The
  lightweight executable and CLI-friendly `--scan-path` argument make it suitable for scripted
  batch scanning.
- **Everyday protection** — Register it with XDG autostart so it is ready when you log in, and
  run quick or full scans on demand.
- **Legacy hardware** — Optimized for small binary size and low memory footprint, with a
  responsive native GUI that runs well on resource-constrained machines.

## Features

- **Quick Scan** — Enumerates running processes via `/proc`, collects each process's main
  executable (`/proc/<pid>/exe`) and loaded shared libraries (`/proc/<pid>/maps`), deduplicates
  them, then scans them via ClamAV.
- **Full Scan** — Walks local block-device mounts and scans every file type that can carry or
  execute malware on Linux: ELF executables, shared libraries and kernel modules; shell/Python/
  JS/PHP scripts (extension or `#!` header, no exec bit required); `.desktop` entries and systemd
  units; archives and packages (zip/tar/deb/rpm/jar…); and macro-capable documents
  (pdf/doc/xls/xlsm/odt…). Deep mode drops the type filter and scans every regular file.
  Virtual filesystems, network mounts, container layers and caches are pruned.
- **Single-file / folder scan** — Use your file manager's "Open With" (passing `--scan-path`) or
  run `clv3000 --scan-path <path>`. Requests are forwarded to an already running instance.
- **Threat management** — Detected threats can be **ignored** (recorded so future scans skip
  that alert) or **quarantined** (moved to a secure isolated directory with restore support).
  For scans you start yourself (quick, full, or a custom file/folder), Settings → General
  controls what happens automatically: **quarantine** (default), **delete**, or **report only**.
  Scheduled and boot scans never touch files on their own.
- **Virus Database Management** — View the signature database status and manually trigger
  `freshclam` to update. On apt-based systems automatic checks are delegated to the
  distribution's `clamav-freshclam.service` instead of prompting for a password at login; the page
  reports when that service is installed but stopped, so "managed by the system" is never a false
  promise. Settings offers three database profiles: **daily.cvd only** (default —
  fastest to load, lowest memory), **main.cvd + daily.cvd** (comprehensive, ~3.6M signatures,
  slower startup), and **daily.cvd + bytecode heuristics** (generic rules that catch some unseen
  variants, at a per-file cost). On-demand scans obey the profile; real-time protection follows the
  system `clamd` configuration. Custom local signature files dropped into the database directory are
  always loaded, whichever profile is selected.
- **Startup self-check** — On launch CLV3000 checks every ClamAV component it depends on
  (`clamscan`, `freshclam`, and — when fast scans/real-time protection are enabled —
  `clamd`/`clamdscan`/`clamonacc`) and lists installed vs. missing pieces. Missing packages
  can be installed in one click through `apt-get` (polkit prompt); dismissing the prompt is
  remembered, while the dashboard banner keeps pointing at the fix.
- **Real-time protection** — ClamAV on-access scanning via `clamonacc` (fanotify). Enabled by
  default and scoped to the places malware actually lands instead of the whole filesystem:
  `~/Downloads`, `~/Desktop`, `~/Documents`, `~/Applications`, `~/bin`, `~/.local/bin`, plus
  removable drives mounted under `/media` or `/run/media`. Detection **blocks** the access that
  triggered it (`OnAccessPrevention yes`, the process gets `EACCES`), and the background agent then
  moves the file into quarantine so "denied once" becomes "removed from where it was". Files up to
  100 MB are scanned; to make that real the installer raises the system `clamd.conf` limits
  (`MaxFileSize`, `MaxScanSize`, `StreamMaxLength`…) to 100 MB and restarts `clamav-daemon` —
  only when the current value is lower, and always with a `.clv3000.bak` backup. Extra folders can
  be added in Settings;
  folders on the ignore list are never scanned, even when they sit inside a watched one. Plugging
  in a drive after protection started needs one restart (fanotify marks do not follow new mounts).
  The agent re-reads the mount table every few seconds and keeps the restart prompt on the
  dashboard until you restart. Requires the `clamav-daemon` package. On systemd systems CLV3000
  installs a `clv3000-clamonacc.service` unit (root-owned config under `/etc/clv3000`, log under
  `/var/log/clv3000`) after one polkit authorization. The service starts at boot, keeps running
  when CLV3000 is closed, and is restarted by systemd if it crashes. On glibc 2.44+ the unit also
  preloads a small root-owned compatibility shim (`/usr/lib/clv3000/libclv3000-ftsfix.so`,
  built from `src/ftsfix.c`): a `fts_children()` behaviour change in glibc otherwise makes
  clamonacc silently watch only the top-level folder and abort startup when an ignore folder sits
  inside a watched one. Without systemd the app falls back to launching `clamonacc` with `pkexec`
  for the current session.
- **Background agent** — `clv3000-agent` is a headless daemon that owns every ClamAV process:
  on-demand scans, `freshclam` updates, `clamd`/`clamonacc` lifecycle, real-time quarantine,
  boot/scheduled scans and periodic update checks. The GUI is a client: it sends commands over a
  Unix socket and subscribes to an event stream for progress and results. Start the agent once
  (autostart does it at login); the GUI reconnects to it whenever the window opens and can also
  spawn it if it is not running.
- **Background scanner** — When `clamd`/`clamdscan` are installed, quick/full scans run through
  a private, per-user `clamd` instance so the signature database is loaded once instead of on
  every scan. Deep scans still use standalone `clamscan` (they need per-run parser flags).
- **Folder lists with a native picker** — Scan include/exclude folders are edited as lists:
  `+` opens the desktop folder picker, `−` removes a row.
- **Resource Monitor** — Real-time CPU and memory usage in the bottom status bar.
- **Autostart** — Registers an XDG autostart entry at `~/.config/autostart/clv3000-agent.desktop`,
  configurable from the Settings page. Autostart launches the **background agent**, not the GUI:
  protection, scheduled scans and database updates begin silently at login without opening a
  window. The `clv3000-clamonacc.service` system service separately starts the fanotify watcher at
  boot even when neither process is running.
- **Single-instance locks** — The GUI binds a Unix domain socket in the config directory; a second
  GUI forwards its scan/show request then exits cleanly. The agent has its own socket and refuses
  to start a second copy.
- **File gene cache** — Content-hash based cache (blake3) that remembers scan results for
  unchanged files, accelerating rescans of the same paths.
- **Quarantine management** — The Settings page provides a quarantine list with **restore**
  (move back to the original location) and **delete permanently**.

<p align="center">
  <img src="assets/introduce_clv3000.png" alt="CLV3000 Logo" height="640" />
</p>

## Quick Start

### 1. Install ClamAV

```bash
sudo apt install clamav        # scan engine + freshclam (required)
sudo apt install clamav-daemon # optional: clamd fast path + real-time protection
sudo freshclam                 # fetch the signature database
```

`clamscan` and `freshclam` are then picked up from `PATH` (or from `/usr/bin`). Alternatively,
drop a portable `clamav/` directory next to the executable:

```
<exe directory>/
  clamav/
    clamscan
    freshclam
    database/
      *.cvd / *.cld
```

### 2. Build and run

```bash
cargo build --release
target/release/clv3000-agent &   # background protection (autostart does this at login)
target/release/clv3000           # GUI; reconnects to the running agent
```

Place both executables and the optional `clamav/` directory in the same folder. The GUI looks for
`clv3000-agent` next to its own binary; set `CLV3000_AGENT_BIN` to override the path. If the agent
is not running when the GUI starts, the GUI spawns it automatically.

If the engine is missing, CLV3000 will not crash — on launch it runs a **system self-check**
and offers a one-click `apt-get` install (via `pkexec`) of whatever is missing: `clamav`,
`clamav-freshclam`, and `clamav-daemon` when fast scans or real-time protection are enabled.
The same checklist is available from the dashboard banner and the Virus Database page, and
closing the startup prompt is remembered so it does not nag on every launch.

Signature databases are looked up based on the engine in use: an apt-installed `clamscan` prefers
`/var/lib/clamav`, while a bundled/manual engine prefers `<exe>/clamav/database`; both fall back to
`/usr/local/share/clamav` and `~/.clamav`. Within that directory the selected profile decides which
official `.cvd`/`.cld` files are loaded; any other local signature files (`*.hdb`, `*.ndb`, `*.ldb`, …)
are loaded too, so hand-installed signatures keep working.

## Build from Source

### Linux build dependencies

A C toolchain plus X11/Wayland headers are required by eframe/winit:

```bash
sudo apt install build-essential pkg-config \
  libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev
```

### Build

```bash
cargo build --release
```

Output: `target/release/clv3000` (GUI) and `target/release/clv3000-agent` (background daemon).

### Build a Debian/Ubuntu `.deb`

The packaging script builds both release binaries and produces a self-contained package under
`dist/` (the app itself; ClamAV is a `Recommends`, not bundled):

```bash
./packaging/build-deb.sh                # cargo build --release --locked, then dpkg-deb
./packaging/build-deb.sh --no-build     # reuse target/release/clv3000{,-agent}
./packaging/build-deb.sh -o /tmp/out    # custom output directory
```

Output: `dist/clv3000_<version>-1_<arch>.deb`. Install with:

```bash
sudo apt install ./dist/clv3000_<version>-1_<arch>.deb
```

Overridable environment variables include `DEB_ARCH`, `DEB_REVISION`, `DEB_MAINTAINER`,
`DEB_HOMEPAGE`, `VERSION` and `CARGO_TARGET_DIR`.

## Command-line

The GUI (`clv3000`) accepts:

| Argument | Behavior |
|----------|----------|
| `--scan-path <path>` / `--scan-path=<path>` | Scan a file or folder. If an instance is already running, the path is forwarded to it. |
| `--show` | Bring the running window to the front (or just show the window on cold start). |
| `--help` / other | Ignored, so stale desktop entries never fail to launch. |

The agent (`clv3000-agent`) takes no arguments; it is single-instance and exits immediately if
another agent already owns the socket.

There is **no system tray** on Linux: closing the window quits the GUI, but the background agent
and the `clv3000-clamonacc.service` keep protecting the machine. Consequently there is no
`--tray-only` mode, and autostart launches the agent without a window.

## Verification Checklist

1. Install ClamAV and run `freshclam`; start `clv3000` and confirm the Dashboard shows the engine
   and database versions.
2. Place an [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) somewhere under
   your home directory and run a full or folder scan; confirm it is detected and shown in the UI.
3. Quick scan: confirm the process/file counts are shown, and that elapsed time and files scanned
   are displayed after completion.
4. Database page: click "Update Database" and confirm `freshclam` runs and the status refreshes.
   In Settings → General switch the database profile to "Daily + main", start a scan, and confirm
   `clamscan`/`clamd` reports the larger signature count; switch back to "Daily only" and confirm
   the signature count drops (the on-demand scan cache must be invalidated too).
5. Start a second instance — it should exit immediately (single-instance lock) and forward
   `--scan-path` / `--show` to the running instance.
6. During a scan, click "Cancel" — confirm the `clamscan` subprocess is terminated and the UI
   resets properly.
7. Quarantine a detected threat, then verify it appears in Settings → Quarantine & Ignore and can
   be restored or deleted.
8. Toggle autostart and confirm `~/.config/autostart/clv3000-agent.desktop` is created/removed,
   and that `clv3000-agent` is running after login (`pgrep -a clv3000-agent`).
9. Close the window (the agent keeps running), set a scheduled scan a few minutes ahead, and
   confirm it starts and records history with no GUI open. Check `agent.log` for the periodic
   database update attempt: on apt systems it either delegates to a running
   `clamav-freshclam.service` or reports that the service is stopped (enable it to resume
   automatic updates).
10. Cross-check CPU/memory values in the bottom status bar against `top` / `htop`.

## License

[MIT](LICENSE) &copy; 2026 Sopaco
