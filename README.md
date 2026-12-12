<p align="center">
  <img src="assets/backgrounds/banner_intro_clv3000.png" alt="CLV3000 Logo" height="320" />
</p>

<h1 align="center">CLV3000（A tribute to the KV3000）</h1>

<p align="center">
  <b>System-level security protection for Linux</b><br/>
  Open-source, free, native desktop app powered by ClamAV and built in Rust.
</p>

<p align="center">
  <a href="#features">Features</a> &bull;
  <a href="#install">Install</a> &bull;
  <a href="#build-from-source">Build</a> &bull;
  <a href="#command-line">CLI</a> &bull;
  <a href="#files-and-paths">Paths</a> &bull;
  <a href="#verification">Verification</a>
</p>

---

CLV3000 is a security suite for Linux desktops: kernel-level real-time protection,
lightning and full disk scans, and SecureNet DNS filtering, all behind a native GUI.
Detections can be quarantined, restored, deleted or ignored. Built for Debian/Ubuntu,
with a fallback for systems without systemd. No telemetry, no account, no bundled engine.

It ships as two binaries:

- **`clv3000`** — the GUI client.
- **`clv3000-agent`** — a headless daemon that owns every ClamAV operation and keeps
  protection running after the window is closed.

The GUI is unprivileged and talks to the agent over a Unix socket.

## Features

- **Real-time protection** — a fanotify engine built into `clv3000-agent` watches user
  content, user apps and removable drives. Executable launches are scanned synchronously
  and blocked when infected; other opens and writes are scanned asynchronously in batches,
  so normal file access is never stalled. Build-output folders (`target/`, `node_modules/`,
  `~/.cargo`, …) are excluded by name at any depth, and a persistent content-hash cache
  means each file is scanned only once per virus-database version. Blocked files are
  quarantined. Started with one authorization and managed as a systemd service that keeps
  running at boot and after logout.
- **Quick scan** — inspects running processes and their loaded modules via `/proc`.
- **Full scan** — scans executable, script, package, document and system-unit types on
  local disks; virtual filesystems, network mounts, container layers and caches are pruned.
- **Custom scan** — scan a single file or folder from the app, your file manager's
  "Open With", or `clv3000 --scan-path <path>`.
- **Threat management** — quarantine with restore, permanent delete, or per-alert ignore.
- **SecureNet** — switch the system resolver to a security DNS preset (fast,
  malware-blocking, or family filtering), with automatic backup and restore.
- **Virus database** — inspect signature status, update with `freshclam`, and choose which
  database files scans load.
- **Background agent** — autostart at login; protection, scheduled scans and updates run
  with no window open. The GUI reconnects on launch.
- **Resource monitor** — live CPU and memory usage in the status bar.
- **Single instance** — a second launch forwards its request and exits.
- **Startup self-check** — detects missing ClamAV components and offers a one-click
  install.

<p align="center">
  <img src="assets/introduce_clv3000.png" alt="CLV3000 interface" height="640" />
</p>

## Install

CLV3000 self‑checks on launch and can automatically install missing ClamAV components.
No manual installation is normally required.

Build a `.deb` and install it:

```bash
./packaging/build-deb.sh
sudo apt install ./dist/clv3000_<version>-1_<arch>.deb
```

Or run the binaries directly:

```bash
cargo build --release
target/release/clv3000-agent &
target/release/clv3000
```

Both executables must sit in the same directory; the GUI spawns the agent if it is not
already running. Closing the window quits the GUI, while the agent and the system service
keep protecting the machine.

## Build from Source

X11/Wayland headers and a C toolchain are required by eframe:

```bash
sudo apt install build-essential pkg-config \
  libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev
cargo build --release
```

Output: `target/release/clv3000` and `target/release/clv3000-agent`.

The packaging script also accepts `--no-build`, `-o <dir>`, and the environment variables
`VERSION`, `DEB_REVISION`, `DEB_ARCH`, `DEB_MAINTAINER`, `DEB_HOMEPAGE` and
`CARGO_TARGET_DIR`.

## Command-line

| Argument | Behavior |
|----------|----------|
| `--scan-path <path>` / `--scan-path=<path>` | Scan a file or folder; forwarded to a running instance. |
| `--show` | Bring the running window to the front. |
| `--help` / other | Ignored, so stale desktop entries still launch. |

`clv3000-agent` takes no arguments and refuses to start a second copy. There is no system
tray: closing the window exits the GUI, not the protection.

## Files and paths

| Path | Purpose |
|------|---------|
| `~/.config/CLV3000/config.toml` | Settings and history |
| `~/.config/CLV3000/` | Quarantine, cache, logs and runtime state |
| `~/.config/autostart/clv3000-agent.desktop` | Login autostart entry |
| `/etc/clv3000/` | Root-owned real-time service configuration |
| `/var/log/clv3000/` | Real-time service log |

## Security model

- The GUI is unprivileged and only talks to the agent over a Unix socket.
- Privileged actions (real-time service, DNS changes, ClamAV install) go through `pkexec`
  or a root-owned systemd unit.
- Real-time configuration and logs are root-owned under `/etc/clv3000` and
  `/var/log/clv3000`.
- CLV3000 does not bundle ClamAV; the distribution's engine is preferred.

## Verification

1. Run `freshclam`, start `clv3000`, and confirm the dashboard reports engine and database
   versions.
2. Custom-scan an [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) and confirm it
   is detected.
3. Quick scan: process counts, elapsed time and files scanned are shown.
4. Update the database and switch profiles; confirm the reported signature set changes.
5. Launch a second instance: it forwards and exits.
6. Cancel a running scan and confirm the UI resets.
7. Quarantine a threat, then restore or delete it from Settings → Quarantine & Ignore.
8. Toggle SecureNet and confirm the resolver changes; disable it and confirm the backup is
   restored.
9. Toggle autostart and confirm the desktop entry and the running agent.
10. Close the window, wait for a scheduled scan, and confirm history is recorded with no
    GUI open.

## License

[MIT](LICENSE) &copy; 2026 Sopaco