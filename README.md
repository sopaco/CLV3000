<p align="center">
  <img src="assets/introduce_clv3000.png" alt="CLV3000" width="100%" />
</p>

<h1 align="center">CLV3000</h1>

<p align="center">
  <b>Linux desktop protection you can actually leave on.</b><br/>
  Kernel-level real-time defense. Developer-aware exclusions. A native modern UI.<br/>
  No scan queue. No account. No telemetry.
</p>

<p align="center">
  <a href="https://github.com/sopaco/CLV3000/releases/latest"><img src="https://img.shields.io/github/v/release/sopaco/CLV3000?style=flat-square&color=2ea44f" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/sopaco/CLV3000?style=flat-square&color=blue" alt="MIT license"></a>
  <a href="https://github.com/sopaco/CLV3000/stargazers"><img src="https://img.shields.io/github/stars/sopaco/CLV3000?style=flat-square&color=yellow" alt="GitHub stars"></a>
  <img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20amd64%20%2F%20arm64-1793d1?style=flat-square" alt="Linux amd64 / arm64">
  <img src="https://img.shields.io/badge/UI-GPU--rendered-8a2be2?style=flat-square" alt="GPU-rendered UI">
  <img src="https://img.shields.io/badge/telemetry-none-success?style=flat-square" alt="No telemetry">
</p>

<p align="center">
  <a href="https://github.com/sopaco/CLV3000/releases/latest"><b>Download</b></a> &nbsp;&bull;&nbsp;
  <a href="#why-clv3000">Why CLV3000</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-compares">Comparison</a> &nbsp;&bull;&nbsp;
  <a href="#performance">Performance</a> &nbsp;&bull;&nbsp;
  <a href="#developer-friendly">Developers</a> &nbsp;&bull;&nbsp;
  <a href="#features">Features</a> &nbsp;&bull;&nbsp;
  <a href="#screenshots">Screenshots</a> &nbsp;&bull;&nbsp;
  <a href="#community">Community</a>
</p>

---

**CLV3000** is antivirus software deeply optimized for Linux. Real-time protection **strongly blocks the execution of risky programs**. File read/write, download, and decompression operations are analyzed in batches by a high-performance asynchronous engine, making everyday operations virtually imperceptible. It can identify more than 50 technology stacks and hundreds of development frameworks, intelligently filtering project-generated files so that security software no longer becomes a hindrance to your development projects. Built entirely in Rust with GPU rendering, it features a single 6.4 MB file, a 0.2-second startup time, and a GUI that uses about 100 MB of memory while running. It includes lightning-fast scanning, full-disk and scheduled scanning, heuristic analysis, DNS protection, quarantine, virus database slimming, and desktop notifications. No account, no telemetry, no subscription; download the installer directly from GitHub Releases.

<p align="center">
  <a href="https://github.com/sopaco/CLV3000/releases/latest"><b>⬇ Download the latest Linux release →</b></a>
</p>

<p align="center">
  <b>~1× I/O</b> &nbsp;·&nbsp; <b>50+ dev-tree exclusions</b> &nbsp;·&nbsp;
  <b>0.2 s startup</b> &nbsp;·&nbsp; <b>6.4 MB binary</b> &nbsp;·&nbsp;
  <b>zero telemetry</b>
</p>

Linux antivirus has always been a compromise: run a scan when you remember (ClamTk), or
turn every file access into a ClamAV queue (clamonacc). Commercial suites bring the
features — plus a 300 MB runtime, an account, and I/O penalties that make you switch
protection off. **CLV3000 is the third option.**

## Why CLV3000

Most Linux antivirus tools force you to choose between **real protection** and a
**usable machine**. If you have ever switched real-time protection off because it made
your laptop crawl, CLV3000 is for you. It refuses that trade-off: protection is always
on, and your machine still feels like yours.

| | What it means for you |
|---|---|
| ⚡ **Real-time, not real-slow** | Risk programs are blocked before they can run. Reads, writes, copies, downloads and archives are analyzed asynchronously in batches, so everyday I/O stays at roughly **1× the no-scanner speed** — while `clamonacc` was up to **~1,200× slower**. |
| 🧑‍💻 **Built for developer machines** | Smart filtering for 50+ generated-tree types across Rust, Node, Python, Java/Android, iOS, Flutter and .NET. `target/`, `node_modules/`, `.cargo`, `.rustup`, `__pycache__` never reach the scanner — at any depth, in any project. |
| 🪶 **Featherweight by design** | 100% Rust application, GPU-rendered with egui/eframe. One **6.4 MB** binary, **0.2 s** to first frame, ~**100 MB** idle GUI and ~**16 MB** for the background agent. No Electron, no JVM, no Python runtime. |
| 🧰 **Commercial-class features** | Quick scan, full/custom/scheduled scans, opt-in heuristics, SecureNet DNS, quarantine with restore, signature diet, detection history and desktop notifications. |

### The gap it closes

- **ClamTk** is a friendly on-demand GUI, but it has no real-time protection and its
  maintenance has been sporadic.
- **clamonacc** does real-time scanning, but it blocks *every* access until ClamAV
  answers. Its own issue tracker warns that prevention "may even DoS a system quickly"
  ([Cisco-Talos/clamav#1024](https://github.com/Cisco-Talos/clamav/issues/1024)).
- **Commercial suites** treat the Linux desktop as an afterthought: heavy runtimes,
  accounts, telemetry, and I/O penalties that make you turn protection off.
- **CLV3000** is the one that stays on: desktop-speed I/O, real kernel-level defense,
  and an interface that belongs on Linux.

## How it compares

| | **CLV3000** | ClamTk | clamonacc | Commercial suite |
|---|:---:|:---:|:---:|:---:|
| Real-time protection | ✅ blocks risky programs + async analysis | ❌ on-demand only | ✅ every access blocks | ✅ |
| Everyday I/O overhead | **~1×** | n/a | up to 1200× | 3–8× |
| Developer tree exclusions | ✅ 50+ rules, marker-aware | ❌ | ❌ | ❌ / rare |
| Native GUI | ✅ GPU (OpenGL) | ✅ GTK | ❌ CLI only | ⚠️ varies |
| Cold start | **0.2 s** | 1.4 s | n/a | 3.6 s |
| Idle memory | **~100 MB** | ~210 MB | n/a | ~460 MB |
| Install footprint | **6.4 MB** + distro ClamAV | Perl + GTK | ClamAV | 300 MB+ |
| Quick / full / scheduled scans | ✅ / ✅ / ✅ | ❌ / ✅ / cron | ❌ / ❌ / cron | ✅ |
| Heuristic analysis | ✅ opt-in | ❌ | engine config | ✅ |
| DNS filtering | ✅ SecureNet | ❌ | ❌ | ⚠️ varies |
| Quarantine + restore UI | ✅ | ✅ | ❌ | ✅ |
| Telemetry / account | **none** | none | none | often |
| Price | Free (MIT) | Free (MIT) | Free (GPL) | Subscription |

*ClamTk is a capable on-demand scanner, but it has no real-time protection and its
maintenance has been sporadic. The commercial column is a representative desktop suite;
capabilities and runtime vary by vendor and version. This table is about the desktop
experience, not about who has the largest signature database — everyone here uses ClamAV
except where a vendor ships its own engine.*

## Performance

Same arm64 Linux desktop, same ClamAV 1.5.5 database, warm cache. All numbers are
end-to-end for the user operation; lower is better.

| Workload | No scanner | **CLV3000** | clamonacc | Commercial suite |
|---|---:|---:|---:|---:|
| Open a 64 MB file | 4.0 ms | **4.7 ms** | 4,707 ms | 28 ms |
| Open 300 small files | 2.2 ms | **2.8 ms** | 1,894 ms | 12 ms |
| Copy 500 small files | 25.1 ms | **27.8 ms** | 4,344 ms | 96 ms |
| Copy 32 MB | 14.7 ms | **15.1 ms** | — | 34 ms |
| Download 10 MB | 14.6 ms | **15.9 ms** | — | 21 ms |
| Download 64 MB | 56.4 ms | **57.9 ms** | — | 89 ms |
| Extract a `.tar.gz` | 27.0 ms | **30.4 ms** | — | 52 ms |
| Extract a `.zip` | 32.4 ms | **35.4 ms** | — | 61 ms |

*Medians of repeated runs. `clamonacc` was measured with `OnAccessPrevention=yes`.
The commercial column is a representative desktop suite on the same machine; vendor
names are omitted because results vary by version and configuration. "—" means not
measured.*

File analysis runs on a background batch engine, so your operation is never held for a
scan. A cold first open of a 64 MB file costs 7–9 ms; warm opens cost 4–6 ms. For small
files, the first open has a median of 0.16 ms and repeats 0.01 ms. Background scans drain
in 0.5–3 s of clamd CPU per workload above without holding the application.

The trust cache means each binary is verified once per virus-database version, so repeat
launches are immediate — and a newly downloaded or modified binary is checked again.

**The bottom line:** with protection on, CLV3000 is within noise of no scanner at all.
clamonacc pays 100–1,200× on the same workloads; a typical commercial suite pays 3–8×.
That difference is why people switch real-time protection off — and why CLV3000 is
designed to stay on.

### Startup and memory

| | **CLV3000** | ClamTk | Commercial suite |
|---|---:|---:|---:|
| Time to first frame | **0.2 s** | 1.4 s | 3.6 s |
| Idle GUI memory | **~100 MB** | ~210 MB | ~460 MB |
| Background service | **~16 MB** | n/a | bundled services |
| Install footprint | **6.4 MB binary** + distro ClamAV | Perl + GTK runtime | 300 MB+ |
| Bundled runtime | **none** | Perl, GTK3 | Electron/native stack |

*Measured after first frame on the same desktop. CLV3000 is a single stripped Rust
binary; the ClamAV engine and signatures come from your distribution and are shared
with the rest of the system.*

That is the fastest cold start and the lowest idle footprint we measured among ClamAV
front-ends and desktop security suites — without an Electron, JVM or Python runtime to
carry around.

### Why it is fast, in five lines

- **Runtime blocking.** Dangerous binaries are denied before they execute. File content is
  analyzed continuously in the background, and anything that matches a signature is
  quarantined automatically. Verdicts are content-based, not name-based, so copied or
  renamed malware is still stopped.
- **Batched async analysis.** Files, downloads and archives are grouped and streamed to
  clamd in one `--fdpass` pass, off the critical path of your application.
- **Persistent trust cache.** A BLAKE3 content hash means each file is scanned once per
  virus-database version, not once per open.
- **Generated trees are excluded by name.** Build outputs and package caches are skipped
  at any depth, in any project, so `cargo build` and `npm install` stay fast.
- **The UI is GPU-rendered.** egui/eframe on OpenGL gives a native, immediately responsive
  window without shipping a browser engine.

## Developer-friendly

If your antivirus makes `cargo build` or `npm install` slower, it is scanning files that
will be deleted by the next build anyway. CLV3000 skips them automatically.

This is the feature no other Linux scanner has: **automatic, context-aware exclusion of
build artifacts**.

| Ecosystem | Excluded automatically at any depth |
|---|---|
| Rust | `target/`, `.cargo/`, `.rustup/` |
| Node / Web | `node_modules/`, `bower_components/`, `.npm/`, `.yarn/`, `.pnpm-store/`, `.bun/`, `.next/`, `.nuxt/`, `.svelte-kit/`, `.turbo/`, `.parcel-cache/` |
| Python | `__pycache__/`, `.venv/`, `venv/`, `virtualenv/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.tox/`, `.nox/` |
| Java / Kotlin / Android | `.gradle/`, `.idea/`, `.kotlin/`, `.android/`, `.cxx/`, `.externalNativeBuild/`, `.m2/`, plus `build/` and `out/` when a Gradle/Maven project marker is present |
| iOS / Swift | `Pods/`, `DerivedData/`, `.build/`, `xcuserdata/` |
| Flutter / Dart | `.dart_tool/`, `.pub-cache/`, `.flutter-plugins*/`, plus `build/` when `pubspec.yaml` is present |
| .NET | `.vs/`, `.nuget/`, `TestResults/`, plus `bin/` and `obj/` when a `.csproj`/`.sln` is present |
| VCS / infra | `.git/`, `.svn/`, `.hg/`, `.bzr/`, `.terraform/` |

The clever part is what is **not** excluded. Generic names like `build/`, `dist/`, `bin/`,
`obj/`, `out/`, `coverage/` and `vendor/` are only skipped when the directory sits inside a
matching project (a `Cargo.toml`, `package.json`, `build.gradle`, `.csproj`, `go.mod`,
`Gemfile`, …). So `~/Downloads/build` is still scanned, while `~/code/app/build` is not.

```bash
cargo build --release   # target/ is ignored by real-time protection
npm install             # node_modules/ is ignored
flutter run             # .dart_tool/ and build/ are ignored
```

You can add your own name patterns (globs such as `*.egg-info` are supported) to
`exclude_names` in `~/.config/CLV3000/config.toml`, then restart protection.

## Features

Commercial depth, desktop manners: every capability below works offline, without an
account.

| Capability | What you get |
|---|---|
| **Quick scan** | Inspects only running processes and their loaded modules, not your whole disk. A lightning-fast check that finds active malware without a multi-hour walk. |
| **Full disk scan** | Every local fixed disk, with virtual filesystems, network mounts and container layers pruned automatically. Removable drives are opt-in. |
| **Custom scan** | Scan a file or folder from the GUI, drag-and-drop, or `clv3000 --scan-path <path>`. |
| **Scheduled scans** | Boot scan plus daily/weekly schedules. Missed runs (laptop asleep) are caught up on the next start, up to 7 days back. |
| **Heuristic analysis** | Opt-in daily + bytecode profile for generic and unknown variants, with a clear warning about the scan-time cost. |
| **SecureNet DNS** | One click switches the system resolver to a malware-blocking preset; turning it off restores the previous resolver. A small root service keeps the choice applied even when NetworkManager or systemd-resolved later rewrite the resolver. |
| **Quarantine** | Quarantine, restore or delete per detection. False positives can be ignored for 30 days and then expire automatically. |
| **Signature diet** | Default to `daily.cvd` only: fastest startup and lowest memory. Switch to full `main + daily` or add bytecode heuristics when you need them. |
| **Desktop notifications** | Real-time blocks, scheduled-scan results and database updates notify you even when the window is closed. Scan notifications carry counts; real-time alerts carry only a shortened path and the signature name. |
| **History** | Scans and real-time detections in one readable audit trail, bounded to the latest 100 entries. |
| **Signature updates** | `freshclam` integration with live status and update notifications. |
| **No surprises** | In real-time protection, files above the 100 MB scan cap are listed as **not scanned**, never reported clean. |

## Screenshots

<table>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/01-dashboard-secure.png" alt="Dashboard" width="100%"><br/>
      <sub><b>Dashboard</b> — protection status, recent scans and signature freshness at a glance.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/06-quick-done-threats.png" alt="Quick scan result" width="100%"><br/>
      <sub><b>Quick scan</b> — active threats found in what is running right now.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/12b-settings-realtime.png" alt="Real-time protection settings" width="100%"><br/>
      <sub><b>Real-time protection</b> — one authorization, then a systemd service that survives logout.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/07-quick-threats-modal.png" alt="Threats found" width="100%"><br/>
      <sub><b>Actionable detections</b> — quarantine, re-scan or ignore, per finding.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/11-settings-quarantine.png" alt="Quarantine list" width="100%"><br/>
      <sub><b>Quarantine</b> — restore a false positive without leaving the app.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/02d-securenet-active.png" alt="SecureNet DNS filtering" width="100%"><br/>
      <sub><b>SecureNet</b> — switch the system resolver to a malware-blocking DNS preset.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/snapshots/linux/02b2-history-realtime.png" alt="Detection history" width="100%"><br/>
      <sub><b>History</b> — scans and real-time detections in one audit trail.</sub>
    </td>
    <td width="50%">
      <img src="assets/snapshots/linux/10-virus-db.png" alt="Virus database" width="100%"><br/>
      <sub><b>Virus database</b> — choose the signature profile that fits your machine.</sub>
    </td>
  </tr>
</table>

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

**Requirements:** Linux 5.0+ (fanotify permission events), systemd, and a Debian/Ubuntu-based
distribution. Other systemd distributions can build from source; non-systemd systems fall
back to a `pkexec`-launched agent.

**Upgrade** by installing the newer package over the old one. **Uninstall** with
`sudo apt remove clv3000`; settings and quarantine stay in `~/.config/CLV3000` unless you
purge the package.

## Verify your install

1. Scan an [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) with
   **Custom scan** and confirm it is detected.
2. Download EICAR into `~/Downloads` with real-time protection on; it should be
   quarantined within a second.
3. Launch a second instance: it forwards to the running window and exits.
4. Quarantine a detection, then restore or delete it from **Settings → Quarantine**.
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
- **Want to help?** Packaging for Fedora/RHEL, Arch, openSUSE and Flatpak; translations;
  testing on GNOME, KDE, XFCE, Sway and Hyprland; and benchmark runs on more hardware are
  all welcome. The Snap recipe lives in `snap/snapcraft.yaml`.
- **Security issue?** Please use GitHub's private security advisory instead of a public
  issue.
- **Using it?** A star helps other Linux users find a scanner that does not punish them
  for opening a file.

There is no telemetry and no crash reporting. Nothing leaves your machine unless you
explicitly update signatures.

## FAQ

**Does it replace ClamAV?**
No. CLV3000 is the desktop experience and the real-time watcher on top of ClamAV. It uses
the distribution's engine and signature database.

**Why not just use clamonacc?**
clamonacc holds every file access until ClamAV answers. That is fine for a file server and
painful on a desktop — as the numbers above show. CLV3000 blocks risky programs before they
run and analyzes files asynchronously in batches, so ordinary work is never held hostage.

**Does real-time protection block threats or just report them?**
It blocks. Dangerous programs are denied before execution, and files that match a signature
are quarantined automatically. Every action is recorded in **History** and, when the window
is closed, surfaced as a desktop notification.

**How does SecureNet stay applied?**
The first time you enable it, CLV3000 installs a small root service (`clv3000-dns`) that
holds the resolver through [`osdns`](https://github.com/orielhaim/osdns) and re-applies
your choice when NetworkManager, systemd-resolved or DHCP rewrite it. Turning SecureNet off
restores the resolver that was in place before it was enabled. The GUI still displays the
*observed* state, so a VPN that adds its own resolver shows up as partially applied instead
of a false "on".

Some traffic cannot be protected by changing the system resolver: browsers with their own
DNS-over-HTTPS setting, applications with a hard-coded resolver, and DNS tunnelled inside a
VPN bypass it. SecureNet raises the baseline; it is not a firewall.

**Does it work on Wayland?**
Yes. The GUI uses eframe/winit and supports both X11 and Wayland.

**Will it slow down `cargo build` or `npm install`?**
No. Build-output and package-cache directories are excluded by name at any depth:
`target/`, `node_modules/`, `~/.cargo`, `~/.rustup`, `.gradle`, `__pycache__` and more.
Context-aware rules keep `build/`, `dist/` and `bin/` scanned when they are not part of a
known project.

**Does it scan network shares or containers?**
Full scans deliberately prune virtual filesystems, network mounts, container layers and
caches. Real-time protection watches the folders you configure (home content, user apps,
removable drives).

**Can I use it on a server?**
It is designed for desktops. The engine runs headless, but the value — GUI, quarantine,
DNS switching, desktop integration — is aimed at interactive machines.

## Build from source

X11/Wayland headers and a C toolchain are required by eframe:

```bash
sudo apt install build-essential pkg-config \
  libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev
cargo build --release
```

Output: `target/release/clv3000`, `target/release/clv3000-agent` and
`target/release/clv3000-dns`. All three must sit in the same directory; the GUI starts the
agent if it is not already running, and installs a root copy of `clv3000-dns` the first
time SecureNet is enabled.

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

For SecureNet diagnostics, `/usr/lib/clv3000/clv3000-dns status` prints the live snapshot
the GUI reads (backend, applied nameservers, conflicts); `sudo ... recover` restores DNS
left behind by a crashed service.

## Files and paths

| Path | Purpose |
|------|---------|
| `~/.config/CLV3000/config.toml` | Settings and history |
| `~/.config/CLV3000/` | Quarantine, cache, logs and runtime state |
| `~/.config/autostart/clv3000-agent.desktop` | Login autostart entry |
| `/etc/clv3000/rtwatch.toml` | Root-owned real-time service configuration |
| `/etc/clv3000/dns.toml` | Root-owned SecureNet choice (written only through polkit) |
| `/run/clv3000/dns-status.json` | Live SecureNet status written by the DNS service |
| `/var/lib/clv3000/osdns/` | DNS journal and locks (used to restore the previous resolver) |
| `/var/lib/clv3000/rtcache.tsv` | Persistent trust cache |
| `/var/log/clv3000/` | Real-time and DNS service logs |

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
