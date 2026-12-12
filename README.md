<p align="center">
  <img src="assets/backgrounds/banner_intro_clv3000.png" alt="CLV3000" width="100%" />
</p>

<h1 align="center">CLV3000</h1>

<p align="center">
  <b>Fast, native malware protection for the Linux desktop.</b><br/>
  Real-time shielding that doesn't get in the way. Open source. No account. No telemetry.
</p>

<p align="center">
  <a href="https://github.com/sopaco/CLV3000/releases/latest"><img src="https://img.shields.io/github/v/release/sopaco/CLV3000?style=flat-square&color=2ea44f" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/sopaco/CLV3000?style=flat-square&color=blue" alt="MIT license"></a>
  <a href="https://github.com/sopaco/CLV3000/stargazers"><img src="https://img.shields.io/github/stars/sopaco/CLV3000?style=flat-square&color=yellow" alt="GitHub stars"></a>
  <img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20amd64%20%2F%20arm64-1793d1?style=flat-square" alt="Linux amd64 / arm64">
  <img src="https://img.shields.io/badge/engine-ClamAV-4B8BBE?style=flat-square" alt="ClamAV engine">
  <img src="https://img.shields.io/badge/telemetry-none-success?style=flat-square" alt="No telemetry">
</p>

<p align="center">
  <a href="https://github.com/sopaco/CLV3000/releases/latest"><b>Download</b></a> &nbsp;&bull;&nbsp;
  <a href="#screenshots">Screenshots</a> &nbsp;&bull;&nbsp;
  <a href="#performance">Performance</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-compares">Comparison</a> &nbsp;&bull;&nbsp;
  <a href="#install">Install</a> &nbsp;&bull;&nbsp;
  <a href="#community">Community</a>
</p>

---

CLV3000 is a security suite for Linux desktops: kernel-level real-time protection,
quick and full disk scans, a quarantine you can restore from, scheduled scans,
and DNS-level blocking — all behind a native GUI.

It is powered by ClamAV and written in Rust. There is no bundled engine, no online
account, no subscription, and no telemetry. The GUI is unprivileged; a small background
agent does the work and keeps protecting the machine after the window is closed.

<p align="center">
  <a href="https://github.com/sopaco/CLV3000/releases/latest"><b>⬇ Get the latest release for Linux →</b></a>
</p>

<details>
<summary><b>中文简介</b></summary>

CLV3000 是一款面向 Linux 桌面的开源杀毒软件：原生 GUI、ClamAV 引擎、Rust 编写。
它提供真正的实时防护——只拦截可执行文件的启动，普通读写异步扫描，不再因为杀毒
把系统拖慢；同时包含快速/全盘扫描、隔离区与恢复、定时扫描和安全 DNS。无账号、
无遥测、无订阅，安装包可直接从 GitHub Releases 下载。

</details>

## Screenshots

<table>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/01-dashboard-secure.png" alt="Dashboard" width="100%"><br/>
      <sub><b>Dashboard</b> — protection status, recent scans and signature freshness at a glance.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/12b-settings-realtime.png" alt="Real-time protection settings" width="100%"><br/>
      <sub><b>Real-time protection</b> — one authorization, then a systemd service that survives logout.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/07-quick-threats-modal.png" alt="Threats found" width="100%"><br/>
      <sub><b>Actionable detections</b> — quarantine, re-scan or ignore, per finding.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/11-settings-quarantine.png" alt="Quarantine and ignore list" width="100%"><br/>
      <sub><b>Quarantine &amp; ignore</b> — restore a false positive without leaving the app.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/02d-securenet-active.png" alt="SecureNet DNS filtering" width="100%"><br/>
      <sub><b>SecureNet</b> — switch the system resolver to a malware-blocking DNS preset.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/02b2-history-realtime.png" alt="Detection history" width="100%"><br/>
      <sub><b>History</b> — scans and real-time detections in one audit trail.</sub>
    </td>
  </tr>
</table>

## Why CLV3000

**Protection that stays out of your way.** Most Linux on-access scanners hold up every
`open()` until ClamAV has finished. CLV3000 gates only executable launches, and scans
everything else asynchronously in batches. On our test machine, everyday file operations
run at roughly the same speed with protection on (see [Performance](#performance)).

**A real Linux citizen.** It installs as a proper systemd service, asks for authorization
once through polkit, follows XDG paths, accepts `--scan-path` so file managers and scripts
can hand it a file, and keeps running after you close the window. No Electron, no bundled
runtime, no login.

**One place for the whole job.** Quick scan for running processes and loaded modules, full
scan for local disks, custom scans for a file or folder, scheduled scans, quarantine with
restore, per-alert ignore, signature updates, and DNS filtering — with a history you can
actually read.

**Yours to inspect and improve.** MIT licensed. The engine is the distribution's ClamAV,
so signatures and scanning behavior are auditable and updated by a community you already
trust. No account, no cloud dependency, no telemetry.

## Performance

We benchmarked the same desktop, same ClamAV 1.5.5 database, before and after the
real-time engine was rewritten. All times are end-to-end for the user operation;
lower is better.

| Workload | No scanner | **CLV3000** | clamonacc (same machine) |
|---|---:|---:|---:|
| Open a 64 MB file | 4.0 ms | **3.7 ms** | 4707 ms |
| Open 300 small files | 2.2 ms | **1.8 ms** | 1894 ms |
| Copy 500 small files | 25.1 ms | **27.8 ms** | 4344 ms |
| Download 64 MB | 56.4 ms | **55.9 ms** | — |
| Download 10 MB | 14.6 ms | **13.5 ms** | — |
| Extract a `.tar.gz` | 27.0 ms | **30.4 ms** | — |
| Extract a `.zip` | 32.4 ms | **35.4 ms** | — |
| Copy 32 MB | 14.7 ms | **13.7 ms** | — |

*Median of repeated runs on an arm64 Linux desktop (kernel 7.3, ClamAV 1.5.5, daily
database, warm cache). The clamonacc column is the legacy on-access setup measured on
the same machine; "—" means not measured. `clamonacc`'s own issue tracker documents the
problem: prevention "may even DoS a system quickly" on active systems
([Cisco-Talos/clamav#1024](https://github.com/Cisco-Talos/clamav/issues/1024)).*

The work that matters happens after your operation returns: scanning drains in the
background (0.5–3 s of clamd CPU per workload above) without holding the application.
A cold first open of a 64 MB file takes 7–9 ms; warm opens take 4–6 ms. For small files,
the first open has a median of 0.16 ms and repeats 0.01 ms.

The only synchronous path is an executable's first launch, because that is the moment
protection has to say yes or no. An uncached 32 MB ELF took ~2.4 s to scan before
launching; afterwards the trust cache makes repeat launches immediate. Files above the
100 MB scan cap are never reported "clean" — they are listed in the UI as **not scanned**
so you can decide what to do.

**Why it is fast, in four lines:**

- **Exec-only blocking.** `FAN_OPEN_EXEC_PERM` stops an infected binary before it runs;
  plain reads and writes are never held for a verdict.
- **Batched async scans.** Close/write events are grouped and streamed to clamd in one
  pass, instead of one blocking scan per access.
- **Persistent trust cache.** A content hash means each file is scanned once per virus
  database version, not once per open.
- **Generated trees are excluded by name.** `target/`, `node_modules/`, `.cargo`,
  `.rustup`, `.gradle`, `__pycache__` and friends are skipped at any depth, in any
  project, so builds and package installs stay fast.

## How it compares

| | **CLV3000** | ClamTk | clamonacc | Commercial desktop suites |
|---|:---:|:---:|:---:|:---:|
| Price | Free (MIT) | Free (MIT) | Free (GPL) | Subscription |
| Native Linux GUI | ✅ | ✅ GTK | ❌ CLI only | ⚠️ rarely for Linux desktops |
| Real-time protection | ✅ exec-gated | ❌ on-demand only | ✅ every access | ✅ vendor-dependent |
| Everyday I/O overhead | ✅ ~1× (measured) | n/a | ❌ up to ~1,000× (measured) | vendor-claimed |
| Quarantine + restore UI | ✅ | ✅ | ❌ | ✅ |
| Scheduled scans | ✅ built-in | ✅ cron | ⚠️ cron only | ✅ |
| DNS filtering | ✅ SecureNet | ❌ | ❌ | ⚠️ vendor-dependent |
| Account / telemetry | none | none | none | account often required |
| Actively maintained | ✅ | ⚠️ sporadic | ✅ | ✅ |

*ClamTk is a solid on-demand GUI, but it has no real-time protection and its maintenance
has been [sporadic since 2024](https://en.wikipedia.org/wiki/ClamTk). Commercial suites
vary by vendor and mostly target business Linux endpoints rather than the desktop; the
column summarizes typical consumer offerings.*

**Same engine, different experience.** CLV3000 does not invent signatures — it uses the
ClamAV engine and database you already trust. The difference is the desktop integration
and the watcher: protection that is on by default, survives logout, and does not turn
opening a folder into a coffee break.

## Install

Grab the `.deb` for your architecture (`amd64` or `arm64`) from the
[latest release](https://github.com/sopaco/CLV3000/releases/latest), then:

```bash
sudo apt install ./clv3000_*.deb
```

Launch **CLV3000** from your application menu. If ClamAV is missing, the app offers a
one-click install. Then:

1. Open **Settings → Real-time** and click **Enable protection**. Approve the polkit
   prompt once; the watcher is installed as a systemd service and starts at boot.
2. Open **Virus Database** and update signatures with `freshclam`.
3. Run a **Quick Scan** to confirm the engine and database are working.

**Requirements:** Linux 5.0+ (fanotify exec events), systemd, and a Debian/Ubuntu-based
distribution. Other systemd distributions can build from source (see below); non-systemd
systems fall back to a `pkexec`-launched agent.

**Upgrade** by installing the newer package over the old one. **Uninstall** with
`sudo apt remove clv3000`; your settings and quarantine stay in `~/.config/CLV3000` unless
you purge the package.

## Verify your install

1. Scan an [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) with
   **Custom scan** and confirm it is detected.
2. Download EICAR into `~/Downloads` with real-time protection on; it should be
   quarantined within a second.
3. Launch a second instance: it forwards to the running window and exits.
4. Quarantine a detection, then restore or delete it from **Settings → Quarantine & Ignore**.
5. Toggle SecureNet and confirm the resolver changes; turn it off and confirm the previous
   resolver is restored.
6. Close the window, wait for a scheduled scan, and confirm the result appears in
   **History** with no GUI open.

## Community

CLV3000 is built in the open, and it stands on the shoulders of the ClamAV community.
Bug reports, distro testing and packaging help are genuinely useful — this is a desktop
app, and desktops are wonderfully diverse.

- **Found a bug?** Open an issue with your distribution, kernel version, ClamAV version,
  and the relevant lines from `/var/log/clv3000/clamonacc.log`. Reproducible steps are
  worth more than a screenshot.
- **Want to help?** Packaging for Fedora/RHEL, Arch, and Flatpak; translations; testing
  on GNOME, KDE, XFCE and tiling compositors; and benchmark runs on more hardware are all
  welcome.
- **Security issue?** Please use GitHub's private security advisory instead of a public
  issue.
- **Using it?** A star helps other Linux users find a scanner that doesn't punish them
  for opening a file.

There is no telemetry and no crash reporting. Nothing leaves your machine unless you
explicitly update signatures.

## FAQ

**Does it replace ClamAV?**
No. CLV3000 is the desktop experience and the real-time watcher on top of ClamAV. It uses
the distribution's engine and signature database.

**Why not just use clamonacc?**
clamonacc blocks every access until the scan finishes. That is fine for a file server and
painful on a desktop — as the numbers above show. CLV3000 blocks only execution and scans
everything else in the background.

**Does it work on Wayland?**
Yes. The GUI uses eframe/winit and supports both X11 and Wayland.

**Will it slow down `cargo build` or `npm install`?**
No. Build-output and package-cache directories are excluded by name at any depth:
`target/`, `node_modules/`, `~/.cargo`, `~/.rustup`, `.gradle`, `__pycache__` and more.

**Does it scan network shares or containers?**
Full scans deliberately prune virtual filesystems, network mounts, container layers and
caches. Real-time protection watches the folders you configure (home content, user apps,
removable drives).

**Can I use it on a server?**
It is designed for desktops. The engine runs headless, but the value — GUI, quarantine,
DNS switching, desktop integration — is aimed at interactive machines.

**Where is my data?**
Everything stays local: settings and quarantine in `~/.config/CLV3000`, service
configuration in `/etc/clv3000`, logs in `/var/log/clv3000`.

## Build from source

X11/Wayland headers and a C toolchain are required by eframe:

```bash
sudo apt install build-essential pkg-config \
  libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev
cargo build --release
```

Output: `target/release/clv3000` and `target/release/clv3000-agent`. Both binaries must
sit in the same directory; the GUI starts the agent if it is not already running.

To build a `.deb`:

```bash
./packaging/build-deb.sh
sudo apt install ./dist/clv3000_<version>-1_<arch>.deb
```

The packaging script also accepts `--no-build`, `-o <dir>`, and the environment variables
`VERSION`, `DEB_REVISION`, `DEB_ARCH`, `DEB_MAINTAINER`, `DEB_HOMEPAGE` and
`CARGO_TARGET_DIR`.

## Command-line

| Argument | Behavior |
|----------|----------|
| `--scan-path <path>` / `--scan-path=<path>` | Scan a file or folder; forwarded to a running instance. |
| `--show` | Bring the running window to the front. |
| `--help` / other | Ignored, so stale desktop entries still launch. |

The GUI starts and manages `clv3000-agent`; its internal `--rtwatch` mode is run by the
systemd service, not by hand. There is no tray icon: closing the window exits the GUI,
not the protection.

## Files and paths

| Path | Purpose |
|------|---------|
| `~/.config/CLV3000/config.toml` | Settings and history |
| `~/.config/CLV3000/` | Quarantine, cache, logs and runtime state |
| `~/.config/autostart/clv3000-agent.desktop` | Login autostart entry |
| `/etc/clv3000/rtwatch.toml` | Root-owned real-time service configuration |
| `/var/lib/clv3000/rtcache.tsv` | Persistent trust cache |
| `/var/log/clv3000/` | Real-time service log |

## Security model

- The GUI is unprivileged and only talks to the agent over a Unix socket.
- Privileged actions (real-time service, DNS changes, ClamAV install) go through `pkexec`
  or a root-owned systemd unit.
- Real-time configuration and logs are root-owned under `/etc/clv3000` and
  `/var/log/clv3000`.
- CLV3000 does not bundle ClamAV; the distribution's engine is preferred.
- There is no telemetry, no account, and no cloud scanning.

## Credits

The name is a tribute to **KV3000**, the antivirus many of us grew up with. The engine is
[ClamAV](https://www.clamav.net/), maintained by Cisco Talos and the ClamAV community. The
GUI is built with [egui/eframe](https://github.com/emilk/egui).

## License

[MIT](LICENSE) &copy; 2026 Sopaco
