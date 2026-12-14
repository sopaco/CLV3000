//! 统一定位内置 ClamAV 目录、配置目录等路径。
//! 所有路径都以「exe 所在目录」为基准，方便便携版/发行版包共用同一套代码。

use std::path::{Path, PathBuf};

/// 可执行文件所在目录。
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 内置便携版 ClamAV 所在目录：`<exe目录>/clamav/`。
pub fn clamav_dir() -> PathBuf {
    exe_dir().join("clamav")
}

/// `clamscan` 可执行文件。
///
/// 优先级（2026-12 用户要求「发现并使用 apt 安装的 ClamAV」）：
/// 1. 发行版包管理器的 `/usr/bin/clamscan`（Debian/Ubuntu/Arch/Fedora 的
///    `clamav` 包都装在这里）；
/// 2. 随包内置的 `<exe>/clamav/clamscan`（便携/USB 应急场景）；
/// 3. 手动 `./configure --prefix=/usr/local/clamav` 编译安装的布局；
/// 4. 退回 PATH 上的 `clamscan`（从 .desktop 启动时 PATH 往往比 shell 里短，
///    所以前三条都用绝对路径优先）。
pub fn clamscan_path() -> PathBuf {
    let apt = PathBuf::from("/usr/bin/clamscan");
    if apt.is_file() {
        return apt;
    }
    let bundled = clamav_dir().join("clamscan");
    if bundled.is_file() {
        return bundled;
    }
    let manual = PathBuf::from("/usr/local/clamav/bin/clamscan");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("clamscan")
}

/// `freshclam` 可执行文件。优先级同 [`clamscan_path`]，额外覆盖发行版把
/// `freshclam` 装在 `/usr/sbin` 的布局。
pub fn freshclam_path() -> PathBuf {
    let apt = PathBuf::from("/usr/bin/freshclam");
    if apt.is_file() {
        return apt;
    }
    let apt_sbin = PathBuf::from("/usr/sbin/freshclam");
    if apt_sbin.is_file() {
        return apt_sbin;
    }
    let bundled = clamav_dir().join("freshclam");
    if bundled.is_file() {
        return bundled;
    }
    let manual = PathBuf::from("/usr/local/clamav/bin/freshclam");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("freshclam")
}

/// 在 PATH 里查找某个命令是否存在（不 spawn 子进程，纯路径判断，更轻）。
#[allow(dead_code)]
pub(crate) fn command_exists(name: &str) -> bool {
    if let Ok(paths) = std::env::var("PATH") {
        for dir in std::env::split_paths(&paths) {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

/// 病毒库目录：`<exe目录>/clamav/database/`。
pub fn clamav_database_dir() -> PathBuf {
    clamav_dir().join("database")
}

/// 解析出「真实可用」的病毒库目录，供 `engine` 调 `clamscan` 时显式传 `--database=`。
///
/// 候选顺序取决于实际选中的引擎（与 [`clamscan_path`] 的优先级保持一致）：
///
/// - **apt 安装的 `clamscan`**：`/var/lib/clamav`（发行版包默认库目录）→
///   `/usr/local/share/clamav` → 随包内置 `<exe>/clamav/database` → `~/.clamav`。
/// - **随包内置 / 手动安装**：`<exe>/clamav/database` → `/var/lib/clamav` →
///   `/usr/local/share/clamav` → `~/.clamav`。
///
/// 解析规则：优先返回「含真实签名文件（.cvd/.cld/.cud）」的目录。原因：开发机上
/// `<exe>/clamav/database` 常常是个空目录占位（打包时才有真实库），不能因为它存在就
/// 抢在用户已经下载好病毒库的 `~/.clamav` 之前；否则病毒库页会显示错误的空目录。
/// 当所有候选都不含签名文件时，才退回第一个存在的目录（便于 `freshclam` 联网拉取后写入）。
/// 都不存在时返回 `None`，此时 `engine` 不传 `--database=`，交给 clamscan 用其自身默认目录。
pub fn resolved_clamav_database_dir() -> Option<PathBuf> {
    let candidates = database_candidates();
    // 优先：含签名文件的目录（开发机的空占位目录不会抢先）
    for c in &candidates {
        if has_signature_files(c) {
            return Some(c.clone());
        }
    }
    // 回退：都没有签名文件时，返回第一个存在的目录（供 freshclam 写入）
    candidates.into_iter().find(|p| p.is_dir())
}

/// 病毒库目录的候选顺序（取决于实际选中的引擎，与 [`clamscan_path`] 一致）。
/// [`resolved_clamav_database_dir`] 与 [`resolve_database`] 共用，避免两处各写
/// 一份顺序、以后改一处漏一处。
fn database_candidates() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if crate::system_setup::is_apt_managed(&clamscan_path()) {
        candidates.push(PathBuf::from("/var/lib/clamav"));
        candidates.push(PathBuf::from("/usr/local/share/clamav"));
        candidates.push(clamav_database_dir());
    } else {
        candidates.push(clamav_database_dir());
        candidates.push(PathBuf::from("/var/lib/clamav"));
        candidates.push(PathBuf::from("/usr/local/share/clamav"));
    }
    // 用户级目录（免 sudo：`freshclam --datadir=~/.clamav`）
    if let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) {
        candidates.push(home.join(".clamav"));
    }
    candidates
}

/// 某个病毒库档位在本机实际能加载的库文件集合。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DatabaseSelection {
    /// 选中的库目录（所有候选目录都不存在时为 `None`）。
    pub dir: Option<PathBuf>,
    /// 该档位要加载的库文件（按 [`DatabaseProfile::db_stems`] 的顺序）。
    /// 除官方 `.cvd/.cld` 外，还包含目录里用户自己放的其它签名文件
    /// （`.hdb/.ndb/.ldb` 等）——`--database=<单个文件>` 只加载点名的那一个，
    /// 漏掉它们会让「装了自定义签名」的用户静默失去那部分检测能力。
    pub files: Vec<PathBuf>,
    /// 该档位需要、但目录里没有的官方库基名（界面据此提示先更新病毒库）。
    pub missing: Vec<&'static str>,
}

impl DatabaseSelection {
    pub fn available(&self) -> bool {
        !self.files.is_empty()
    }
}

/// 按档位解析「这次扫描要加载哪些库文件」。
///
/// 选目录的规则与 [`resolved_clamav_database_dir`] 不同：这里优先选**该档位
/// 需要的官方库文件命中最多**的目录（同分取候选顺序靠前者）。原因是 `Full`
/// 档在只有 daily 的目录里会静默退化成 daily——界面写着「完整库」、实际却没
/// 加载 main，正是这个项目一直在消灭的"假承诺"。
pub fn resolve_database(profile: crate::config::DatabaseProfile) -> DatabaseSelection {
    resolve_database_in(profile, &database_candidates())
}

/// [`resolve_database`] 的可测试内核：候选目录由参数给出。
fn resolve_database_in(
    profile: crate::config::DatabaseProfile,
    candidates: &[PathBuf],
) -> DatabaseSelection {
    let stems = profile.db_stems();
    let mut best: Option<DatabaseSelection> = None;
    for dir in candidates {
        if !dir.is_dir() {
            continue;
        }
        let (files, missing) = match_profile_db_files(dir, stems);
        let score = stems.len() - missing.len();
        let better = match &best {
            None => true,
            // `missing` 里只记官方库，所以命中数 = 总数 − 缺失数。
            Some(prev) => score > stems.len() - prev.missing.len(),
        };
        if better {
            best = Some(DatabaseSelection {
                dir: Some(dir.clone()),
                files,
                missing,
            });
        }
        // 已经全部命中：后面的候选不可能更好，省掉剩余目录的 IO。
        if score == stems.len() {
            break;
        }
    }
    best.unwrap_or(DatabaseSelection {
        dir: None,
        files: Vec::new(),
        missing: stems.to_vec(),
    })
}

/// 重新发现某个目录里、当前档位会加载的库文件集合。
///
/// 长驻的实时监控用它检查 freshclam 是否新增/替换了库文件（`daily.cvd` →
/// `daily.cld`、用户新放的自定义 `.hdb` 等）。只比较安装时的 `db_files`
/// 快照会漏掉这些变化，新签名就永远没机会让旧的 clean 缓存失效。
pub fn database_files_in(dir: &std::path::Path, stems: &[&'static str]) -> Vec<PathBuf> {
    match_profile_db_files(dir, stems).0
}

/// 官方库按基名 + `.cld`/`.cvd` 精确取一个（增量更新后是 `.cld`，两者都在时
/// 用 `.cld`——ClamAV 自己也优先用更新过的增量库）。其余签名文件原样收进来。
fn match_profile_db_files(
    dir: &std::path::Path,
    stems: &[&'static str],
) -> (Vec<PathBuf>, Vec<&'static str>) {
    let mut files = Vec::new();
    let mut missing = Vec::new();
    for &stem in stems {
        let cld = dir.join(format!("{stem}.cld"));
        let cvd = dir.join(format!("{stem}.cvd"));
        if cld.is_file() {
            files.push(cld);
        } else if cvd.is_file() {
            files.push(cvd);
        } else {
            missing.push(stem);
        }
    }

    // 用户自己放的签名文件（unofficial/local）：除了官方 cvd/cld，`--database=DIR`
    // 原本会把它们全部加载，改成逐文件传参后必须显式带上，否则自定义签名会
    // 静默失效。
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut extra: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| {
                            let e = e.to_ascii_lowercase();
                            SUPPORTED_DB_EXTS.contains(&e.as_str())
                                && !matches!(e.as_str(), "cvd" | "cld")
                        })
                        .unwrap_or(false)
            })
            .collect();
        extra.sort();
        files.extend(extra);
    }
    (files, missing)
}

/// `--database=DIR` 会加载的签名文件扩展名（不含官方 `.cvd/.cld`，它们按档位
/// 单独挑）。漏掉任何一种都意味着用户装的自定义签名被静默忽略。
const SUPPORTED_DB_EXTS: &[&str] = &[
    "cud", "hdb", "hsb", "mdb", "msb", "ndb", "ndu", "ldb", "ldu", "sdb", "cdb", "idb", "pdb",
    "wdb", "crb", "fp", "sfp", "cbc",
];

/// 目录里是否含任意病毒库签名文件（.cvd/.cld/.cud）。
fn has_signature_files(dir: &std::path::Path) -> bool {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if let Some(ext) = e.path().extension().and_then(|e| e.to_str())
                && matches!(ext, "cvd" | "cld" | "cud")
            {
                return true;
            }
        }
    }
    false
}

/// `freshclam` 必须读一个配置文件（含 `DatabaseMirror`/`DatabaseDirectory`，
/// 且不能有官方示例的 `Example` 行），否则直接报 "Can't open/parse the config file"。
///
/// apt 安装的 `freshclam` 优先用发行版配置：Debian/Ubuntu 在 `/etc/clamav/`，
/// Arch/Fedora 在 `/etc/`。随包内置 / 用户级方案则优先与病毒库同目录的
/// `<库目录>/freshclam.conf`（免 sudo），再退回系统位置与随包配置。
pub fn freshclam_config_path() -> Option<PathBuf> {
    let apt = crate::system_setup::is_apt_managed(&freshclam_path());
    let etc_dirs = [
        PathBuf::from("/etc/clamav/freshclam.conf"),
        PathBuf::from("/etc/freshclam.conf"),
    ];
    let mut candidates: Vec<PathBuf> = Vec::new();
    if apt {
        candidates.extend(etc_dirs.iter().cloned());
    }
    if let Some(db) = resolved_clamav_database_dir() {
        candidates.push(db.join("freshclam.conf"));
    }
    if !apt {
        candidates.extend(etc_dirs.iter().cloned());
    }
    candidates.push(clamav_dir().join("freshclam.conf"));
    candidates.into_iter().find(|p| p.is_file())
}

/// 真实检查 `clamscan` 可执行文件（或 PATH 上的命令）是否存在。
/// 只有绝对路径才用 `is_file`，否则走 PATH 查找——避免把当前目录里的同名
/// 文件误判成已安装的引擎。
pub fn clamscan_available() -> bool {
    let p = clamscan_path();
    (p.is_absolute() && p.is_file()) || command_exists("clamscan")
}

/// 同 `clamscan_available`：真查文件 / PATH。
pub fn freshclam_available() -> bool {
    let p = freshclam_path();
    (p.is_absolute() && p.is_file()) || command_exists("freshclam")
}

/// 应用数据（配置）目录：`~/.config/CLV3000/`。
pub fn app_data_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.config_dir().join("CLV3000"))
        .unwrap_or_else(|| exe_dir().join("config"))
}

pub fn config_file_path() -> PathBuf {
    app_data_dir().join("config.toml")
}

/// 跨进程配置写锁：GUI 与代理都可能整文件保存 `config.toml`（见
/// `config::AppConfig::save`）。`flock` 在进程退出时自动释放，不存在残留锁。
pub fn config_lock_path() -> PathBuf {
    app_data_dir().join("config.lock")
}

// ───────────────────────── GUI ↔ 后台代理 IPC ─────────────────────────

/// 代理 IPC 的 Unix socket。放运行时目录：socket 路径有 ~108 字节上限，
/// 且不需要跨登录持久化。
pub fn agent_socket() -> PathBuf {
    app_runtime_dir().join("agent.sock")
}

/// 代理 pid（仅诊断用；单实例判定靠 socket 绑定）。
pub fn agent_pid() -> PathBuf {
    app_data_dir().join("agent.pid")
}

/// 代理 supervisor 的单实例锁文件（见 `supervisor.rs`）。
pub fn supervisor_lock() -> PathBuf {
    app_data_dir().join("supervisor.lock")
}

/// 代理自己的诊断日志。
pub fn agent_log() -> PathBuf {
    app_data_dir().join("agent.log")
}

/// 代理可执行文件：与 GUI 同目录的 `clv3000-agent`。
///
/// 打包时两个二进制安装到同一个 `usr/bin`；开发构建在 `target/{debug,release}/`
/// 下也是并列的。允许用环境变量覆盖，方便调试时指向自定义路径。
pub fn agent_exe_path() -> PathBuf {
    // 环境变量只用于开发/测试注入。release 构建必须忽略它：否则任何能设置
    // 环境变量的本地脚本都能让 GUI 把任意二进制当成"代理"拉起或复制进
    // root 安装目录（提权链路里的一环）。
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("CLV3000_AGENT_BIN") {
        return PathBuf::from(path);
    }
    exe_dir().join("clv3000-agent")
}

/// GUI 可执行文件：与代理同目录的 `clv3000`。
///
/// 用于完整性基线（检测二进制被替换）和 IPC 对端受信判定（见 `selfprotect`）。
/// 开发构建在 `target/{debug,release}/` 下与代理并列。
pub fn gui_exe_path() -> PathBuf {
    exe_dir().join("clv3000")
}

// ───────────────────────── ClamAV 守护进程（clamd） ─────────────────────────

/// `clamd`（守护进程本体）。Ubuntu/Debian 把它放在 `clamav-daemon` 包里，
/// 路径是 `/usr/sbin/clamd`（不是 `/usr/bin`）。
pub fn clamd_path() -> PathBuf {
    let sbin = PathBuf::from("/usr/sbin/clamd");
    if sbin.is_file() {
        return sbin;
    }
    let bin = PathBuf::from("/usr/bin/clamd");
    if bin.is_file() {
        return bin;
    }
    let manual = PathBuf::from("/usr/local/clamav/sbin/clamd");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("clamd")
}

/// `clamdscan`：通过本地 socket 让 clamd 扫描的客户端。
pub fn clamdscan_path() -> PathBuf {
    let apt = PathBuf::from("/usr/bin/clamdscan");
    if apt.is_file() {
        return apt;
    }
    let bundled = clamav_dir().join("clamdscan");
    if bundled.is_file() {
        return bundled;
    }
    let manual = PathBuf::from("/usr/local/clamav/bin/clamdscan");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("clamdscan")
}

/// `clamonacc`：fanotify 实时监控前端（必须 root 运行）。Ubuntu 放在
/// `/usr/bin/clamonacc`。
pub fn clamonacc_path() -> PathBuf {
    let apt = PathBuf::from("/usr/bin/clamonacc");
    if apt.is_file() {
        return apt;
    }
    let sbin = PathBuf::from("/usr/sbin/clamonacc");
    if sbin.is_file() {
        return sbin;
    }
    let manual = PathBuf::from("/usr/local/clamav/bin/clamonacc");
    if manual.is_file() {
        return manual;
    }
    PathBuf::from("clamonacc")
}

/// 应用自己拉起的用户级 clamd 的 socket / 配置 / pid / 日志。
///
/// 为什么不直接用系统的 `clamav-daemon`：那个服务需要 root 安装与启动；而
/// clamdscan 只要求"某个 clamd 在这个 socket 上监听"。用**当前用户**拉起一个
/// clamd（库目录只读、无需特权）就能拿到扫描加速，装没装 `clamav-daemon`
/// 都不影响；实时监控才会另外走系统 daemon。
///
/// socket 优先放 `$XDG_RUNTIME_DIR`（`/run/user/<uid>/CLV3000/`）：Unix socket
/// 路径有 ~108 字节上限，`~/.config/CLV3000/` 在长用户名/深家目录下可能超限。
pub fn app_clamd_socket() -> PathBuf {
    app_runtime_dir().join("clamd.sock")
}

/// 应用运行时目录：`$XDG_RUNTIME_DIR/CLV3000`，没有时退回配置目录。
pub fn app_runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .map(|p| p.join("CLV3000"))
        .unwrap_or_else(app_data_dir)
}

pub fn app_clamd_conf() -> PathBuf {
    app_data_dir().join("clamd.conf")
}

/// 用户级 clamd 的「按档位挑选的病毒库目录」（软链农场，见
/// `scan::clamd::prepare_db_dir`）。clamd.conf 只接受一个 `DatabaseDirectory`，
/// 想只加载 daily 就必须给它一个只含 daily 的目录。
pub fn app_clamd_db_dir() -> PathBuf {
    app_data_dir().join("clamd-db")
}

pub fn app_clamd_pid() -> PathBuf {
    app_data_dir().join("clamd.pid")
}

pub fn app_clamd_log() -> PathBuf {
    app_data_dir().join("clamd.log")
}

/// 实时监控用到的状态文件（由 root 的 clamonacc 写日志、我们读）。
pub fn realtime_log() -> PathBuf {
    app_data_dir().join("clamonacc.log")
}

pub fn realtime_pid() -> PathBuf {
    app_data_dir().join("clamonacc.pid")
}

pub fn realtime_include_list() -> PathBuf {
    app_data_dir().join("clamonacc-include.txt")
}

pub fn realtime_exclude_list() -> PathBuf {
    app_data_dir().join("clamonacc-exclude.txt")
}

/// clamonacc 读的配置（socket + OnAccess* 选项）。注意：它是**用户可写**的，
/// 而 clamonacc 以 root 运行。我们只写死必要的键、不写 `VirusEvent`，并且
/// 只用它来选择 socket / 排除规则；真正的监听目录与排除列表通过
/// `--watch-list` / `--exclude-list` 传入。
///
/// 这是**没有 systemd 时的回退路径**：systemd 服务读的是
/// [`realtime_system_conf`]（root 拥有，防止用户/恶意进程改配置后获得 root）。
pub fn realtime_conf() -> PathBuf {
    app_data_dir().join("clamonacc.conf")
}

/// systemd 服务使用的配置目录。放在 `/etc` 而不是用户家目录，是因为服务以
/// root 运行：配置文件必须 root 拥有，否则任何用户进程都能改 `VirusEvent`
/// 之类的键，等下一次开机由 systemd 以 root 执行。
pub fn realtime_system_conf() -> PathBuf {
    PathBuf::from("/etc/clv3000/clamonacc.conf")
}

/// systemd 服务读取的监听目录清单（root 拥有、世界可读）。
pub fn realtime_system_watch_list() -> PathBuf {
    PathBuf::from("/etc/clv3000/watch.txt")
}

/// systemd 服务读取的排除目录清单（root 拥有、世界可读）。
pub fn realtime_system_exclude_list() -> PathBuf {
    PathBuf::from("/etc/clv3000/exclude.txt")
}

/// systemd 服务写日志的位置。不能放用户家目录：root 写用户可替换的路径会
/// 被 symlink 攻击利用（例如把日志换成 `/etc/shadow`）。
pub fn realtime_system_log() -> PathBuf {
    PathBuf::from("/var/log/clv3000/clamonacc.log")
}

/// 托管 clamonacc 的 systemd unit。
pub fn realtime_service_unit() -> PathBuf {
    PathBuf::from("/etc/systemd/system/clv3000-clamonacc.service")
}

// ───────────────────────── SecureNet DNS 服务 ─────────────────────────

/// SecureNet 的 systemd unit。由 GUI 首次开启时以 root 写入。
pub fn dns_service_unit() -> PathBuf {
    PathBuf::from("/etc/systemd/system/clv3000-dns.service")
}

/// SecureNet 的「用户意图」：用户选了哪个预设。root 拥有，只能经提权助手写入。
pub fn dns_config() -> PathBuf {
    PathBuf::from("/etc/clv3000/dns.toml")
}

/// 服务写给 GUI 的实际状态快照。放 tmpfs，重启后自然失效。
pub fn dns_status() -> PathBuf {
    PathBuf::from("/run/clv3000/dns-status.json")
}

/// osdns 的 journal / 锁状态。必须 root 拥有，不能放用户可写目录。
pub fn dns_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/clv3000/osdns")
}

/// 安装到 root 目录里的 DNS 服务二进制（与 `clv3000-agent` 的
/// `/usr/lib/clv3000/clv3000-agent` 同一布局）。
pub fn dns_binary() -> PathBuf {
    PathBuf::from("/usr/lib/clv3000/clv3000-dns")
}

/// DNS 服务日志。root 写、用户只读。
pub fn dns_log() -> PathBuf {
    PathBuf::from("/var/log/clv3000/dnsd.log")
}

/// 系统 clamd 的 socket：先看发行版惯例位置，再解析 `/etc/clamav/clamd.conf`
/// 里的 `LocalSocket`（有些发行版会改到 `/run/clamd.<user>/`）。
pub fn system_clamd_socket() -> Option<PathBuf> {
    for p in [
        "/run/clamav/clamd.ctl",
        "/var/run/clamav/clamd.ctl",
        "/run/clamd.scan/clamd.sock",
        "/tmp/clamd.socket",
    ] {
        let path = PathBuf::from(p);
        if trusted_clamd_socket(&path) {
            return Some(path);
        }
    }
    for conf in ["/etc/clamav/clamd.conf", "/etc/clamd.conf"] {
        if let Some(sock) = local_socket_from_conf(std::path::Path::new(conf))
            && trusted_clamd_socket(&sock)
        {
            return Some(sock);
        }
    }
    None
}

/// 一个候选路径是否可被信任为系统 clamd 的 socket。
///
/// 只 `exists()` 不够：`/tmp/clamd.socket` 是攻击者可以先占位的路径。我们必须
/// 确认它是 **socket**，且属主是 root、系统用户或当前用户（普通用户 uid ≥ 1000
/// 抢先创建的要拒绝）。否则 rtwatch 会把文件内容交给一个伪造的"clamd"并得到
/// `OK`，等于把实时防护关掉。
///
/// 这里**不**要求能连上：GUI 以普通用户运行，而发行版的 clamd socket 通常是
/// `clamav:clamav 0660`，普通用户连不上但它是合法的；而且 clamd 尚未启动时
/// 仍应允许用户点「启用」（安装脚本会先启动 clamd 再等 socket）。
fn trusted_clamd_socket(path: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }
    let uid = meta.uid();
    // SAFETY: geteuid 无参数、无副作用。
    let euid = unsafe { libc::geteuid() };
    uid == 0 || uid == euid || uid < 1000
}

/// 系统 clamd 的配置文件：与 [`system_clamd_socket`] 用同一组候选路径，
/// 保证"读出来改上限"和"连哪个 socket"指的是同一个安装。
pub fn system_clamd_conf() -> Option<PathBuf> {
    ["/etc/clamav/clamd.conf", "/etc/clamd.conf"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// 从 clamd.conf 里解析 `LocalSocket`（跳过注释行）。
///
/// 必须匹配**完整键名**：过去用 `strip_prefix("LocalSocket")` 会把
/// `LocalSocketMode`、`LocalSocketGroup` 之类的前缀当成 socket 路径，解析出
/// `Mode 0660` 这类垃圾值。
fn local_socket_from_conf(path: &std::path::Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let (key, rest) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some(pair) => pair,
            None => continue,
        };
        if key != "LocalSocket" {
            continue;
        }
        let value = rest.trim().trim_start_matches('=').trim();
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    None
}

pub fn clamdscan_available() -> bool {
    let p = clamdscan_path();
    (p.is_absolute() && p.is_file()) || command_exists("clamdscan")
}

pub fn clamd_available() -> bool {
    let p = clamd_path();
    (p.is_absolute() && p.is_file()) || command_exists("clamd")
}

pub fn clamonacc_available() -> bool {
    let p = clamonacc_path();
    (p.is_absolute() && p.is_file()) || command_exists("clamonacc")
}

/// 隔离区目录：`<配置目录>/quarantine/`。威胁文件被「隔离」时移进这里（见
/// `quarantine.rs`），不是删除——保留原文件内容，方便用户还原误报。
pub fn quarantine_dir() -> PathBuf {
    app_data_dir().join("quarantine")
}

pub fn ensure_dir(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
}

/// 用系统默认程序打开一个文件（日志）。与 [`open_in_file_explorer`] 相同，
/// 只是目标从目录换成文件——`xdg-open` 会交给关联的文本编辑器。
pub fn open_with_default(path: &Path) -> Result<(), String> {
    std::process::Command::new("xdg-open")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open {}: {e}", path.display()))
}

/// 用系统文件管理器打开一个目录——病毒库页「打开所在文件夹」按钮用。跟双击
/// 桌面上的文件夹图标是同一个操作，不是执行任意程序，风险可控。
///
/// `xdg-open` 是 freedesktop 标准：GNOME/KDE/XFCE 都会转到各自的文件管理器；
/// 没有桌面会话时它会失败并返回非零退出码，这里只看 spawn 是否成功。
pub fn open_in_file_explorer(dir: &Path) -> Result<(), String> {
    open_with_default(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DatabaseProfile;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("clv3000_paths_test_{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 只装了 daily 的目录里选「完整库」必须报缺 main，而不是假装已经完整。
    #[test]
    fn resolve_reports_missing_main_for_full_profile() {
        let dir = tmp("missing_main");
        std::fs::write(dir.join("daily.cvd"), b"d").unwrap();

        let sel = resolve_database_in(DatabaseProfile::Full, std::slice::from_ref(&dir));
        assert_eq!(sel.dir.as_deref(), Some(dir.as_path()));
        assert_eq!(sel.files, vec![dir.join("daily.cvd")]);
        assert_eq!(sel.missing, vec!["main"]);
        assert!(sel.available());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 候选顺序靠前的目录只有 daily、靠后的目录有 main+daily：选「完整库」时
    /// 必须跳过靠前的残缺目录。否则用户选了完整库，实际只加载了 daily。
    #[test]
    fn resolve_prefers_dir_with_more_profile_files() {
        let daily_only = tmp("daily_only");
        let full = tmp("full");
        std::fs::write(daily_only.join("daily.cvd"), b"d").unwrap();
        std::fs::write(full.join("daily.cvd"), b"d").unwrap();
        std::fs::write(full.join("main.cvd"), b"m").unwrap();

        let sel = resolve_database_in(DatabaseProfile::Full, &[daily_only.clone(), full.clone()]);
        assert_eq!(sel.dir.as_deref(), Some(full.as_path()));
        assert_eq!(
            sel.files,
            vec![full.join("main.cvd"), full.join("daily.cvd")],
            "文件顺序跟随档位定义（main 在 daily 前）"
        );
        assert!(sel.missing.is_empty());

        let _ = std::fs::remove_dir_all(&daily_only);
        let _ = std::fs::remove_dir_all(&full);
    }

    /// 增量更新后官方库是 `.cld` 而不是 `.cvd`：必须优先用 `.cld`，否则
    /// freshclam 更新完反而"找不到库"。
    #[test]
    fn resolve_prefers_incremental_cld() {
        let dir = tmp("cld");
        std::fs::write(dir.join("daily.cvd"), b"old").unwrap();
        std::fs::write(dir.join("daily.cld"), b"new").unwrap();

        let sel = resolve_database_in(DatabaseProfile::Daily, std::slice::from_ref(&dir));
        assert_eq!(sel.files, vec![dir.join("daily.cld")]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 用户自己放的签名文件（.hdb/.ndb…）必须一起加载：`--database=<单个文件>`
    /// 不会顺带读目录里的其它文件，漏掉它们等于静默关掉自定义签名。
    #[test]
    fn resolve_keeps_user_signature_files() {
        let dir = tmp("user_sigs");
        std::fs::write(dir.join("daily.cvd"), b"d").unwrap();
        std::fs::write(dir.join("local.hdb"), b"h").unwrap();
        std::fs::write(dir.join("local.ndb"), b"n").unwrap();
        // 非签名文件（如 detached .sign、freshclam.dat）不能混进去当库加载。
        std::fs::write(dir.join("daily-1.cvd.sign"), b"s").unwrap();
        std::fs::write(dir.join("freshclam.dat"), b"f").unwrap();

        let sel = resolve_database_in(DatabaseProfile::Daily, std::slice::from_ref(&dir));
        assert_eq!(
            sel.files,
            vec![
                dir.join("daily.cvd"),
                dir.join("local.hdb"),
                dir.join("local.ndb"),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 没有任何候选目录时：目录为 None、所有官方库都算缺失，且没有可加载文件。
    #[test]
    fn resolve_without_any_dir_is_empty() {
        let missing = std::env::temp_dir().join("clv3000_paths_test_absent_dir");
        let _ = std::fs::remove_dir_all(&missing);

        let sel = resolve_database_in(DatabaseProfile::Bytecode, &[missing]);
        assert!(sel.dir.is_none());
        assert!(!sel.available());
        assert_eq!(sel.missing, vec!["bytecode", "daily"]);
    }

    /// `LocalSocketMode` / `LocalSocketGroup` 不能被当成 `LocalSocket` 的值。
    #[test]
    fn clamd_conf_socket_key_is_exact() {
        let dir = tmp("clamd_conf");
        let conf = dir.join("clamd.conf");
        std::fs::write(
            &conf,
            "LocalSocketMode 0660\nLocalSocketGroup clamav\nLocalSocket /run/clamav/clamd.ctl\n",
        )
        .unwrap();
        assert_eq!(
            local_socket_from_conf(&conf),
            Some(PathBuf::from("/run/clamav/clamd.ctl"))
        );

        // 只有前缀相同的键时不能误解析。
        std::fs::write(&conf, "LocalSocketMode 0660\n").unwrap();
        assert_eq!(local_socket_from_conf(&conf), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 只有「真的是 socket」才可信：普通文件（包括攻击者预先创建的占位文件）
    /// 不能被当成 clamd。当前用户自己创建的 socket（开发用 clamd）可以。
    #[test]
    fn clamd_socket_must_be_a_socket() {
        let dir = tmp("clamd_sock");
        let fake = dir.join("fake.socket");
        std::fs::write(&fake, b"not a socket").unwrap();
        assert!(!trusted_clamd_socket(&fake));

        let real = dir.join("clamd.ctl");
        let listener = std::os::unix::net::UnixListener::bind(&real).unwrap();
        assert!(trusted_clamd_socket(&real));
        drop(listener);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
