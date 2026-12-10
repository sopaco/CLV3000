//! ClamAV 守护进程（clamd）集成。
//!
//! 独立的 `clamscan` 每扫一次都要把十几万个签名重新读进内存（实测 3~6 秒起步，
//! 几十个文件的小批量复扫几乎全花在这上面）。让扫描走常驻的 `clamd` 就只需要
//! 一次加载，`clamdscan` 通过本地 socket 把路径/文件描述符交给守护进程即可。
//!
//! 本模块只负责三件事：
//! 1. 生成 clamd 配置（纯函数，可单测）；
//! 2. 探测「现在能不能用守护进程扫」；
//! 3. 在没有系统 clamd（Ubuntu `clamav-daemon` 服务）时，以**当前用户**拉起一个
//!    私有 clamd——扫描加速不需要任何特权，病毒库只读即可。
//!
//! 实时监控（clamonacc）不在这里：它必须 root + 系统 clamd，见 `crate::realtime`。

use crate::config::DatabaseProfile;
use crate::paths;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 串行化「检查/拉起 clamd」：快速扫描与全盘扫描可以同时进行，如果两个线程
/// 同时走到这里，后到的那个会在先到的 clamd 还没绑定 socket 时把它当成陈旧
/// socket 删掉，直接打断前一个实例。
static ENSURE_LOCK: Mutex<()> = Mutex::new(());

/// 扫描时用的守护进程后端。
///
/// 只使用**我们自己拉起**的 clamd，不复用发行版的系统服务。原因不是嫌它慢，
/// 而是正确性：`clamdscan` 会忽略 `--max-filesize` 之类参数（引擎配置只认
/// daemon 的 `clamd.conf`），而发行版默认配置常常是 `MaxFileSize 25M`。
/// 那意味着 25MB 以上的文件会被 daemon **直接报 OK**——正是我们一直在消灭的
/// “假干净”。自己生成的配置里大小上限与我们预筛策略一致，这是唯一能保证
/// 不静默漏扫的办法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    /// `clamdscan` 必须显式指定配置才能找到我们的私有 socket（`--config-file`
    /// 还必须是第一个参数）。
    pub conf: PathBuf,
}

/// 当前可用的守护进程后端（不发任何命令，纯探测）。
pub fn backend() -> Option<Backend> {
    let socket = paths::app_clamd_socket();
    socket.exists().then(|| Backend {
        conf: paths::app_clamd_conf(),
    })
}

/// 守护进程是否已安装（clamd + clamdscan 都在）。
pub fn installed() -> bool {
    paths::clamd_available() && paths::clamdscan_available()
}

/// 绝对路径且存在，或者 PATH 上能找到同名命令。
fn is_executable(path: &Path) -> bool {
    (path.is_absolute() && path.is_file())
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .map(paths::command_exists)
            .unwrap_or(false)
}

/// 确保扫描时有一个**真能应答**的 clamd，且它加载的病毒库与当前档位一致。
///
/// socket 文件存在不等于守护进程活着（崩溃/重启后可能留下陈旧 socket）。用
/// `clamdscan --ping` 做一次握手；失败就清掉旧 socket 重新拉起。病毒库档位
/// 变了也要重启：clamd 只在**启动时**读一次 `DatabaseDirectory`，不重启就
/// 还是旧库——用户以为切成了完整库、实际仍是 daily，是最糟的静默错误。
///
/// 失败不是错误路径的终点——引擎会退回独立 `clamscan`，只是慢一点。
pub fn ensure_for_scan(profile: DatabaseProfile) -> Result<Backend, String> {
    let _guard = ENSURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let selection = paths::resolve_database(profile);
    if !selection.available() {
        return Err(format!(
            "Virus database not found (looking for {}). Update the database first.",
            profile.summary()
        ));
    }
    let db = prepare_db_dir(&selection, profile)?;
    let conf_text = generate_clamd_conf(
        &db,
        &paths::app_clamd_socket(),
        &paths::app_clamd_pid(),
        &paths::app_clamd_log(),
        profile.bytecode(),
    );

    if let Some(b) = backend() {
        if ping(&b.conf) {
            // 配置没变就复用常驻实例——这正是 clamd 存在的意义。
            if std::fs::read_to_string(&b.conf).is_ok_and(|c| c == conf_text) {
                return Ok(b);
            }
            stop_user_daemon();
        }
        // 陈旧 socket：不删掉它 clamd 会拒绝绑定。
        let _ = std::fs::remove_file(paths::app_clamd_socket());
    }
    start_user_daemon(&conf_text)?;
    let backend = Backend {
        conf: paths::app_clamd_conf(),
    };
    if !ping(&backend.conf) {
        return Err(format!(
            "clamd is not responding on its socket. Check {}",
            paths::app_clamd_log().display()
        ));
    }
    Ok(backend)
}

/// 给 clamd 准备一个「只含当前档位库文件」的目录。
///
/// clamd.conf 只接受**一个** `DatabaseDirectory`，没有"加载哪些文件"的开关；
/// 想只加载 daily 就只能给它一个只含 daily 的目录。这里用软链农场：目录里
/// 每个条目都指向真实库文件，换档位时整体重建。真实库文件不复制、不移动，
/// freshclam 照旧更新原目录。
///
/// 目录名按档位分开（`clamd-db/daily`、`clamd-db/full`…）：常驻 daemon 是否
/// 需要重启，靠"期望的 clamd.conf 文本"跟磁盘上的比较来判断，而配置里只写
/// 目录路径。若各档位共用同一个农场目录，daily↔full 生成的配置会一模一样，
/// 守护进程就会被判定为"无需重启"、继续用旧库——正是要避免的静默错误。
fn prepare_db_dir(
    selection: &paths::DatabaseSelection,
    profile: DatabaseProfile,
) -> Result<PathBuf, String> {
    let farm = paths::app_clamd_db_dir().join(profile.key());
    let _ = std::fs::remove_dir_all(&farm);
    std::fs::create_dir_all(&farm)
        .map_err(|e| format!("Failed to create {}: {e}", farm.display()))?;
    for file in &selection.files {
        let Some(name) = file.file_name() else {
            continue;
        };
        let link = farm.join(name);
        std::os::unix::fs::symlink(file, &link)
            .map_err(|e| format!("Failed to link {}: {e}", link.display()))?;
    }
    Ok(farm)
}

/// 停掉本应用拉起的用户级 clamd（切换病毒库档位后必须重启才生效）。
///
/// 只杀 pid 文件记录、且 `/proc/<pid>/comm` 确实是 `clamd` 的进程：PID 会被
/// 系统复用，盲杀一个回收到的 PID 可能误伤无关进程。
pub fn stop_user_daemon() -> bool {
    let Some(pid) = std::fs::read_to_string(paths::app_clamd_pid())
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
    else {
        return false;
    };
    let is_clamd = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim() == "clamd")
        .unwrap_or(false);
    if !is_clamd {
        return false;
    }
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !paths::app_clamd_socket().exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    true
}

/// 通过 `clamdscan --ping` 确认守护进程真的在监听。
fn ping(conf: &Path) -> bool {
    std::process::Command::new(paths::clamdscan_path())
        .arg(format!("--config-file={}", conf.display()))
        .arg("--ping")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 拉起用户级 clamd（已存在则直接返回失败，调用方应先查 [`backend`]）。
fn start_user_daemon(conf_text: &str) -> Result<(), String> {
    let clamd = paths::clamd_path();
    if !is_executable(&clamd) {
        return Err("clamd is not installed (install the clamav-daemon package)".to_string());
    }

    let socket = paths::app_clamd_socket();
    paths::ensure_dir(socket.parent().unwrap_or(Path::new(".")));
    paths::ensure_dir(&paths::app_data_dir());
    write_private(&paths::app_clamd_conf(), conf_text)?;

    // 上次异常退出留下的 socket 会让 clamd 拒绝启动。
    let _ = std::fs::remove_file(&socket);

    let out = std::process::Command::new(&clamd)
        .arg(format!(
            "--config-file={}",
            paths::app_clamd_conf().display()
        ))
        .output()
        .map_err(|e| format!("Failed to start clamd: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "clamd exited immediately ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // clamd 会 fork 到后台，socket 出现需要一点时间（病毒库加载通常 1~4 秒）。
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if socket.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err(format!(
        "clamd did not open its socket within 20s. Check {}",
        paths::app_clamd_log().display()
    ))
}

/// 生成用户级 `clamd.conf`。
///
/// 关键点：
/// - `Foreground false`：让 clamd 自己 fork 到后台，应用退出不会带走它；
/// - 不写 `User`：以当前用户运行，才不需要 root；
/// - 大小/超时上限（`MaxFileSize 1100M`、`MaxScanSize 200M`、`MaxScanTime 5000`）
///   与**快速扫描**的语义一致。真正的 100M 策略阈值由 `engine` 预筛控制：预筛
///   不发给守护进程的文件根本不会到这里；而一旦发出来，这里就不能再偷偷截断
///   ——clamd 对超限文件同样会报 `OK`，那是最危险的静默缺口；
/// - 不启用归档：归档是深度模式的语义，深度模式本身走独立 `clamscan`；
///   bytecode 由档位决定（启发式档必须打开，否则库里那批 `.cbc` 规则根本
///   不会被执行——用户选的就是启发式）；
/// - 本配置只服务快速扫描，所以这里把快速模式关掉的那些解析器（PDF/归档/
///   HTML…）也一起关掉，避免“预筛以为不解析、daemon 却在解析”的语义漂移。
pub fn generate_clamd_conf(
    db: &Path,
    socket: &Path,
    pid: &Path,
    log: &Path,
    bytecode: bool,
) -> String {
    format!(
        "# Generated by CLV3000 — do not edit, it is rewritten on every start.\n\
         DatabaseDirectory {db}\n\
         LocalSocket {socket}\n\
         PidFile {pid}\n\
         LogFile {log}\n\
         LogTime yes\n\
         LogVerbose no\n\
         Foreground false\n\
         MaxThreads 4\n\
         MaxConnectionQueueLength 16\n\
         MaxDirectoryRecursion 30\n\
         MaxFileSize 1100M\n\
         MaxScanSize 200M\n\
         MaxScanTime 5000\n\
         ScanELF yes\n\
         ScanPE no\n\
         ScanArchive no\n\
         ScanMail no\n\
         ScanPDF no\n\
         ScanHTML no\n\
         ScanXMLDOCS no\n\
         ScanOLE2 no\n\
         ScanSWF no\n\
         ScanHWP3 no\n\
         ScanOneNote no\n\
         ScanImage no\n\
         ScanImageFuzzyHash no\n\
         PhishingSignatures no\n\
         PhishingScanURLs no\n\
         Bytecode {bytecode}\n\
         DetectPUA no\n\
         ExcludePath ^/proc/\n\
         ExcludePath ^/sys/\n\
         ExcludePath ^/dev/\n",
        db = db.display(),
        socket = socket.display(),
        pid = pid.display(),
        log = log.display(),
        bytecode = if bytecode { "yes" } else { "no" },
    )
}

/// 写 0600 文件（clamd 会拒绝 world-readable 的配置文件；socket 相关目录也
/// 只该给当前用户看）。
pub(crate) fn write_private(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_has_socket_and_generous_size_limits() {
        let conf = generate_clamd_conf(
            Path::new("/var/lib/clamav"),
            Path::new("/run/user/1000/CLV3000/clamd.sock"),
            Path::new("/home/u/.config/CLV3000/clamd.pid"),
            Path::new("/home/u/.config/CLV3000/clamd.log"),
            false,
        );
        assert!(conf.contains("LocalSocket /run/user/1000/CLV3000/clamd.sock"));
        assert!(conf.contains("DatabaseDirectory /var/lib/clamav"));
        assert!(
            conf.contains("MaxFileSize 1100M"),
            "守护进程不能再用小上限悄悄跳过文件"
        );
        assert!(conf.contains("Foreground false"));
        assert!(!conf.contains("User "), "用户级 clamd 不能写 User 指令");
        // 快速模式关掉的解析器，daemon 侧也必须关掉，否则语义漂移。
        assert!(conf.contains("ScanArchive no"));
        assert!(conf.contains("ScanXMLDOCS no"));
        assert!(conf.contains("ScanPE no"));
        assert!(conf.contains("Bytecode no"));
    }

    /// 启发式档必须真的把 bytecode 引擎打开：只把 `bytecode.cvd` 放进库目录、
    /// 却在配置里写 `Bytecode no`，等于一条启发式规则都不会跑。
    #[test]
    fn conf_enables_bytecode_for_heuristic_profile() {
        let conf = generate_clamd_conf(
            Path::new("/db"),
            Path::new("/s.sock"),
            Path::new("/p.pid"),
            Path::new("/l.log"),
            DatabaseProfile::Bytecode.bytecode(),
        );
        assert!(conf.contains("Bytecode yes"));
    }

    #[test]
    fn conf_is_single_line_per_directive() {
        // `format!` 的续行会把缩进一起带进字符串，只要每行都是 `Key value` 就
        // 不会被 clamd 当成语法错误。这里做一次粗检查。
        let conf = generate_clamd_conf(
            Path::new("/db"),
            Path::new("/s.sock"),
            Path::new("/p.pid"),
            Path::new("/l.log"),
            false,
        );
        for line in conf.lines() {
            assert!(!line.starts_with(' '), "指令行不应带前导空格: {line:?}");
        }
    }
}
