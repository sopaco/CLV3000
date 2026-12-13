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
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Unix socket，供 [`scan_reader`] 直接走 `INSTREAM`（单次读取 + 边扫边算哈希）。
    pub socket: PathBuf,
}

/// socket 现在是否真的能连上。`backend` 只看文件是否存在——守护进程崩溃后
/// socket 文件会残留，若不做这一次探测，整批扫描都会以"每个文件都
/// Inaccessible"收场。
pub fn reachable(socket: &Path) -> bool {
    UnixStream::connect(socket).is_ok()
}

/// 当前可用的守护进程后端（不发任何命令，纯探测）。
pub fn backend() -> Option<Backend> {
    let socket = paths::app_clamd_socket();
    socket.exists().then(|| Backend {
        conf: paths::app_clamd_conf(),
        socket,
    })
}

/// `INSTREAM` 的扫描结论。`Err` 表示**没有拿到明确结论**（连接/传输/协议错误），
/// 调用方绝不能把它当成干净。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamVerdict {
    Clean,
    Infected(String),
}

/// 通过 clamd 的 `INSTREAM` 扫描一个可读流，同时计算 BLAKE3。
///
/// 只读一遍内容：送给 clamd 的字节和算出的哈希来自同一次读取，所以
/// `hash → 结论` 一定对应真正被扫描的内容——没有"算完哈希、扫描前文件被替换"
/// 的时间窗口（这正是 `clamdscan` 路径需要 `identity_unchanged` 兜底的原因）。
///
/// `cancel` 每读一个分片检查一次：用户点取消时立刻断开，不用等最大 100MB
/// 传完。`timeout` 同时用于写（推流）和读（等结论）。
pub fn scan_reader(
    socket: &Path,
    reader: &mut impl Read,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(StreamVerdict, String), String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("could not connect to {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("could not set scan timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("could not set scan timeout: {e}"))?;
    stream
        .write_all(b"zINSTREAM\0")
        .map_err(|e| format!("clamd INSTREAM write failed: {e}"))?;

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("scan cancelled".to_string());
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("could not read file for scan: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        stream
            .write_all(&(n as u32).to_be_bytes())
            .and_then(|_| stream.write_all(&buf[..n]))
            .map_err(|e| format!("clamd INSTREAM write failed: {e}"))?;
    }
    stream
        .write_all(&[0, 0, 0, 0])
        .and_then(|_| stream.flush())
        .map_err(|e| format!("clamd INSTREAM finalize failed: {e}"))?;

    // 响应是以 NUL 结尾的一行（有的版本只发换行）：读到任一终止符为止。
    //
    // clamd 在扫描完成前一个字节都不会回，因此用短超时轮询 + 绝对截止时间：
    // 这样用户点取消不必等满整个 `timeout`（旧实现一次阻塞读最长要等 10 分钟）。
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| format!("could not set scan timeout: {e}"))?;
    let deadline = Instant::now() + timeout;
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while response.len() < 8192 {
        if cancel.load(Ordering::Relaxed) {
            return Err("scan cancelled".to_string());
        }
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == 0 || byte[0] == b'\n' {
                    break;
                }
                response.push(byte[0]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err("timed out waiting for clamd".to_string());
                }
            }
            Err(e) => return Err(format!("clamd INSTREAM read failed: {e}")),
        }
    }
    let hash = hasher.finalize().to_hex().to_string();
    parse_stream_response(&String::from_utf8_lossy(&response)).map(|v| (v, hash))
}

/// 解析 `INSTREAM` 响应。`stream: OK` 是干净，`stream: <name> FOUND` 是检出；
/// 其余（`INSTREAM size limit exceeded. ERROR`、`UNKNOWN COMMAND`…）一律是
/// 错误——不能把"没扫成"当成干净。
fn parse_stream_response(text: &str) -> Result<StreamVerdict, String> {
    let text = text.trim();
    if text == "stream: OK" {
        return Ok(StreamVerdict::Clean);
    }
    if let Some(virus) = text
        .strip_prefix("stream: ")
        .and_then(|rest| rest.strip_suffix(" FOUND"))
    {
        return Ok(StreamVerdict::Infected(virus.to_string()));
    }
    Err(text.to_string())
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
    prepare_db_dir(&selection, profile)?;
    let conf_text = expected_conf(profile);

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
        socket: paths::app_clamd_socket(),
    };
    if !ping(&backend.conf) {
        return Err(format!(
            "clamd is not responding on its socket. Check {}",
            paths::app_clamd_log().display()
        ));
    }
    Ok(backend)
}

/// 当前档位下应有的 clamd 配置文本。`prepare_db_dir` 建的软链农场路径只由
/// 档位决定，所以不用真的重建农场也能算出期望配置（见 [`running_backend`]）。
fn expected_conf(profile: DatabaseProfile) -> String {
    generate_clamd_conf(
        &paths::app_clamd_db_dir().join(profile.key()),
        &paths::app_clamd_socket(),
        &paths::app_clamd_pid(),
        &paths::app_clamd_log(),
        profile.bytecode(),
    )
}

/// 已有常驻实例、ping 通、且配置与当前档位一致时返回它。
///
/// 与 [`ensure_for_scan`] 的区别：**绝不启动或重启任何进程**。扫描器用它在
/// 预筛之前判断「能不能边扫边算哈希」——全盘缓存命中时连 daemon 都不必碰，
/// 不能为了"可能用到"先花几秒加载一次病毒库。
pub fn running_backend(profile: DatabaseProfile) -> Option<Backend> {
    if !paths::resolve_database(profile).available() {
        return None;
    }
    let backend = backend()?;
    if !ping(&backend.conf) {
        return None;
    }
    std::fs::read_to_string(&backend.conf)
        .is_ok_and(|conf| conf == expected_conf(profile))
        .then_some(backend)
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
/// - `StreamMaxLength` 必须与 `MaxFileSize` 一样大：clamd 默认只有 25M，
///   快速扫描走 [`scan_reader`] 的 `INSTREAM` 时，超限会直接回
///   `INSTREAM size limit exceeded`——文件没被扫却拿不到结论；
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
         StreamMaxLength 1100M\n\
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
        assert!(
            conf.contains("StreamMaxLength 1100M"),
            "INSTREAM 不能比 MaxFileSize 小，否则快速扫描拿不到结论"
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

    /// `INSTREAM` 响应解析：只有明确的 `stream: OK` 才算干净。其它任何东西
    /// （大小超限、未知命令、空响应）都必须是错误——把"没扫成"当"干净"正是
    /// 这个项目最不能犯的错。
    #[test]
    fn stream_response_requires_an_explicit_verdict() {
        assert_eq!(
            parse_stream_response("stream: OK"),
            Ok(StreamVerdict::Clean)
        );
        assert_eq!(
            parse_stream_response("stream: Eicar-Test-Signature FOUND"),
            Ok(StreamVerdict::Infected("Eicar-Test-Signature".to_string()))
        );
        for bad in ["INSTREAM size limit exceeded. ERROR", "UNKNOWN COMMAND", ""] {
            assert!(
                parse_stream_response(bad).is_err(),
                "没有明确结论时必须是错误: {bad:?}"
            );
        }
    }

    /// 启动一个只讲 `INSTREAM` 的假 clamd，把收到的字节回传给测试。
    ///
    /// 用真实 Unix socket 而不是 mock 掉协议层：分帧（4 字节大端长度 + 数据 +
    /// 零长度结束）写错一个字节，真实 clamd 就会把文件当成被截断的内容去扫。
    fn fake_clamd(response: &'static str) -> (PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};
        use std::sync::atomic::AtomicUsize;
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "clv3000-fake-clamd-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("clamd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0u8; 10];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(&header, b"zINSTREAM\0");
            let mut data = Vec::new();
            loop {
                let mut len = [0u8; 4];
                stream.read_exact(&mut len).unwrap();
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0u8; n];
                stream.read_exact(&mut chunk).unwrap();
                data.extend_from_slice(&chunk);
            }
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(&[0]).unwrap();
            data
        });
        (socket, handle)
    }

    /// 单次读取：哈希必须覆盖真正流给 clamd 的字节，且内容原样到达对端。
    #[test]
    fn scan_reader_streams_once_and_hashes_the_same_bytes() {
        use std::sync::atomic::AtomicBool;
        let payload = b"hello world\n".to_vec();
        let (socket, server) = fake_clamd("stream: OK");
        let no_cancel = AtomicBool::new(false);
        let mut cursor = std::io::Cursor::new(payload.clone());
        let (verdict, hash) =
            scan_reader(&socket, &mut cursor, Duration::from_secs(5), &no_cancel).unwrap();
        assert_eq!(verdict, StreamVerdict::Clean);
        assert_eq!(hash, blake3::hash(&payload).to_hex().to_string());
        assert_eq!(
            server.join().unwrap(),
            payload,
            "送给 clamd 的必须是文件内容"
        );
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    /// 检出要原样带回病毒名；clamd 的"没有结论"回复必须变成错误。
    #[test]
    fn scan_reader_reports_infection_and_rejects_vague_errors() {
        use std::sync::atomic::AtomicBool;
        let no_cancel = AtomicBool::new(false);

        let (socket, server) = fake_clamd("stream: Eicar-Test-Signature FOUND");
        let mut cursor = std::io::Cursor::new(b"x".to_vec());
        let (verdict, _) =
            scan_reader(&socket, &mut cursor, Duration::from_secs(5), &no_cancel).unwrap();
        assert_eq!(
            verdict,
            StreamVerdict::Infected("Eicar-Test-Signature".to_string())
        );
        let _ = server.join();
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());

        let (socket, server) = fake_clamd("INSTREAM size limit exceeded. ERROR");
        let mut cursor = std::io::Cursor::new(b"x".to_vec());
        assert!(
            scan_reader(&socket, &mut cursor, Duration::from_secs(5), &no_cancel).is_err(),
            "clamd 没给出明确结论时绝不能当成干净"
        );
        let _ = server.join();
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }
}
