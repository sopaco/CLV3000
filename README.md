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
> Linux implementation (X11/Wayland window, `/proc` quick scan, ELF full scan, XDG autostart,
> Unix-socket single instance) is the only supported target.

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
- **Full Scan** — Walks local block-device mounts and scans ELF executables and shared libraries
  (`ET_EXEC` / `ET_DYN`). Virtual filesystems, network mounts, container layers and caches are
  pruned.
- **Single-file / folder scan** — Use your file manager's "Open With" (passing `--scan-path`) or
  run `clv3000 --scan-path <path>`. Requests are forwarded to an already running instance.
- **Threat management** — Detected threats can be **ignored** (recorded so future scans skip
  that alert) or **quarantined** (moved to a secure isolated directory with restore support).
- **Virus Database Management** — View the signature database status and manually trigger
  `freshclam` to update.
- **Resource Monitor** — Real-time CPU and memory usage in the bottom status bar.
- **Autostart** — Registers an XDG autostart entry at `~/.config/autostart/clv3000.desktop`,
  configurable from the Settings page. There is no tray, so autostart shows the main window.
- **Single-instance lock** — A Unix domain socket in the config directory guarantees one
  instance; a second instance forwards its scan/show request then exits cleanly.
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
sudo apt install clamav        # Debian / Ubuntu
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
cargo run --release
```

Place the executable and the optional `clamav/` directory in the same folder, then run it from
a terminal or your application menu.

If the engine is missing, CLV3000 will not crash — the Virus Database page shows an apt-based
setup guide that can install `clamav` and `clamav-freshclam` with `pkexec` authorization.

Signature databases are looked up based on the engine in use: an apt-installed `clamscan` prefers
`/var/lib/clamav`, while a bundled/manual engine prefers `<exe>/clamav/database`; both fall back to
`/usr/local/share/clamav` and `~/.clamav`.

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

Output: `target/release/clv3000`.

### Build a Debian/Ubuntu `.deb`

The packaging script builds the release binary and produces a self-contained package under `dist/`
(the app itself; ClamAV is a `Recommends`, not bundled):

```bash
./packaging/build-deb.sh                # cargo build --release --locked, then dpkg-deb
./packaging/build-deb.sh --no-build     # reuse target/release/clv3000
./packaging/build-deb.sh -o /tmp/out    # custom output directory
```

Output: `dist/clv3000_<version>-1_<arch>.deb`. Install with:

```bash
sudo apt install ./dist/clv3000_<version>-1_<arch>.deb
```

Overridable environment variables include `DEB_ARCH`, `DEB_REVISION`, `DEB_MAINTAINER`,
`DEB_HOMEPAGE`, `VERSION` and `CARGO_TARGET_DIR`.

## Command-line

| Argument | Behavior |
|----------|----------|
| `--scan-path <path>` / `--scan-path=<path>` | Scan a file or folder. If an instance is already running, the path is forwarded to it. |
| `--show` | Bring the running window to the front (or just show the window on cold start). |
| `--help` / other | Ignored, so stale desktop entries never fail to launch. |

There is **no system tray** on Linux: closing the window quits the app. Consequently there is no
`--tray-only` mode, and autostart launches the normal window.

## Verification Checklist

1. Install ClamAV and run `freshclam`; start `clv3000` and confirm the Dashboard shows the engine
   and database versions.
2. Place an [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) somewhere under
   your home directory and run a full or folder scan; confirm it is detected and shown in the UI.
3. Quick scan: confirm the process/file counts are shown, and that elapsed time and files scanned
   are displayed after completion.
4. Database page: click "Update Database" and confirm `freshclam` runs and the status refreshes.
5. Start a second instance — it should exit immediately (single-instance lock) and forward
   `--scan-path` / `--show` to the running instance.
6. During a scan, click "Cancel" — confirm the `clamscan` subprocess is terminated and the UI
   resets properly.
7. Quarantine a detected threat, then verify it appears in Settings → Quarantine & Ignore and can
   be restored or deleted.
8. Toggle autostart and confirm `~/.config/autostart/clv3000.desktop` is created/removed.
9. Cross-check CPU/memory values in the bottom status bar against `top` / `htop`.

## License

[MIT](LICENSE) &copy; 2026 Sopaco
