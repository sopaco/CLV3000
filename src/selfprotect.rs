//! 自防护：IPC 对端认证与关键文件完整性校验（P0-1 / P0-3）。
//!
//! 目标不是「防 root」——纯用户态进程做不到。这一层解决两个现实问题：
//!
//! 1. **同用户下的任意脚本能直连 `agent.sock` 关停防护**：用 `SO_PEERCRED`
//!    校验对端 UID/PID，并对「停止实时防护 / 关停代理」这类破坏性请求要求
//!    对端可执行文件来自安装目录（不是随便一个 shell 脚本）。
//! 2. **关键文件被外部悄悄改动**（`config.toml`、autostart、二进制、systemd
//!    unit、`rtwatch.toml`）：应用每次自己写文件时更新一份带 MAC 的清单，后台
//!    定期核对；发现「不是应用写的改动」就告警。
//!
//! 威胁模型边界（必须如实承认）：
//! - 同 UID 的攻击者能读到 0600 的本地密钥文件，因此 MAC 只能提高门槛，
//!   不能阻止一个已经能读家目录的恶意进程伪造清单。
//! - root 可以随意调试、注入、替换二进制；本模块不提供任何内核态自保护。
//!
//! 设计上遵循仓库惯例：纯策略函数（[`policy`]）与文件 I/O 分离，便于单测。

use crate::paths;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ───────────────────────────── IPC 对端认证 ─────────────────────────────

/// 请求的危险等级。等级越高，要求越强。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestClass {
    /// 查询/订阅：同用户即可。
    ReadOnly,
    /// 发起扫描、更新、启动防护等：同用户即可（用户本来就能做这些）。
    Control,
    /// 停止实时防护、关停代理：额外要求对端可执行文件受信，挡住同用户脚本。
    Destructive,
}

/// 一次 IPC 连接的对端身份。
#[derive(Debug, Clone)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    /// 对端可执行文件（读 `/proc/<pid>/exe`），读不到时为 `None`。
    pub exe: Option<PathBuf>,
}

#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

impl Peer {
    /// 从已 accept 的连接读取对端凭据。Linux 用 `SO_PEERCRED`；读取失败
    /// （非 Linux / 内核不支持）返回 `None`，调用方应拒绝而不是放行。
    pub fn from_stream(stream: &UnixStream) -> Option<Self> {
        use std::os::fd::AsRawFd;

        let mut cred = std::mem::MaybeUninit::<UCred>::uninit();
        let mut len = std::mem::size_of::<UCred>() as libc::socklen_t;
        // SAFETY: `getsockopt(SO_PEERCRED)` 会把一个 `struct ucred` 写进 cred，
        // len 已初始化为其大小；失败时不读取未初始化的值。
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                cred.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        // SAFETY: rc == 0 表示内核已完整写入 ucred。
        let cred = unsafe { cred.assume_init() };
        Some(Self {
            uid: cred.uid,
            gid: cred.gid,
            pid: cred.pid,
            exe: peer_exe(cred.pid),
        })
    }

    /// 按请求分级鉴权。失败时返回可直接写进日志/响应的原因。
    pub fn authorize(&self, class: RequestClass) -> Result<(), String> {
        // SAFETY: getuid 只读取当前进程的真实 UID。
        let my_uid = unsafe { libc::getuid() };
        if policy(self.uid, my_uid, self.exe_is_trusted(), class) {
            Ok(())
        } else {
            Err(format!(
                "peer uid {} (pid {}) is not authorized for {class:?}",
                self.uid, self.pid
            ))
        }
    }

    /// 对端可执行文件是否来自与代理相同的安装目录。
    ///
    /// 生产环境是 `/usr/bin`（root 拥有，普通用户改不了）；开发环境是
    /// `target/debug`。只认「同目录的常规文件」，挡住 `/tmp/evil.sh` 之类的
    /// 临时脚本冒充 GUI。注意：同用户仍可把真正的 GUI 二进制复制到别的路径
    /// 后伪装——这是用户态认证的固有上限，见模块文档。
    pub fn exe_is_trusted(&self) -> bool {
        let Some(exe) = &self.exe else {
            return false;
        };
        trusted_dir(&paths::exe_dir(), exe) || trusted_distro_exe(exe)
    }
}

/// 发行版布局下的受信判定：GUI 装到 `/usr/bin/clv3000`，而 root 服务从
/// `/usr/lib/clv3000/clv3000-agent` 运行——两者目录不同，只比较"同目录"会让
/// 正式安装后的 GUI 永远无法发送停止保护这类请求。
///
/// 这里只接受文件名精确为 `clv3000` / `clv3000-agent`，且所在目录由 root
/// 拥有、组/其他用户不可写（典型 `/usr/bin`）。攻击者无法在 `/usr/bin` 里
/// 放自己的脚本；同用户复制的二进制仍受模块文档里承认的边界限制。
fn trusted_distro_exe(exe: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name != "clv3000" && name != "clv3000-agent" {
        return false;
    }
    let Ok(real) = exe.canonicalize() else {
        return false;
    };
    let Some(parent) = real.parent() else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(parent) else {
        return false;
    };
    meta.uid() == 0 && meta.mode() & 0o022 == 0
}

/// 纯认证策略（便于单测各种 UID/信任组合）：
/// - 任何请求都要求同 UID 或 root，其他用户一律拒绝；
/// - `Destructive` 额外要求对端可执行文件受信（root 不受此限）。
pub fn policy(peer_uid: u32, my_uid: u32, trusted_exe: bool, class: RequestClass) -> bool {
    if peer_uid != my_uid && peer_uid != 0 {
        return false;
    }
    match class {
        RequestClass::ReadOnly | RequestClass::Control => true,
        RequestClass::Destructive => peer_uid == 0 || trusted_exe,
    }
}

fn trusted_dir(install_dir: &Path, exe: &Path) -> bool {
    let Ok(dir) = install_dir.canonicalize() else {
        return false;
    };
    let Ok(exe) = exe.canonicalize() else {
        return false;
    };
    exe.parent() == Some(dir.as_path())
}

fn peer_exe(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    let mut path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    // 可执行文件被替换/删除后，内核会在路径末尾追加 " (deleted)"；去掉它，
    // 否则 canonicalize 一定失败，受信检查永远为假。
    if let Some(stripped) = path
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|name| name.strip_suffix(" (deleted)"))
        .map(str::to_string)
    {
        path.set_file_name(stripped);
    }
    Some(path)
}

// ───────────────────────────── 关键文件完整性 ─────────────────────────────

const MANIFEST_FILE: &str = "integrity.json";
const KEY_FILE: &str = "integrity.key";
const LOCK_FILE: &str = "integrity.lock";
/// 文件刚被写入的几秒内不校验：应用写文件和更新清单之间有毫秒级窗口，
/// 太激进会在每次正常保存后误报一次。
const WRITE_GRACE_SECS: u64 = 5;
/// 记录时文件存在但读不到（权限等）的哨兵哈希：无法比较内容，校验时跳过。
const UNREADABLE: &str = "!unreadable";

/// 一条「关键文件被外部改动」的记录。`Serialize` 后随 `AgentEvent` 推给 GUI。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TamperInfo {
    pub path: String,
    /// `optional`（config / autostart，允许不存在）或 `required`（二进制 / unit）。
    pub kind: String,
    /// `changed` / `created` / `missing` / `manifest`。
    pub reason: String,
}

impl TamperInfo {
    /// 去重键：同一文件同一类改动只告警一次。
    pub fn key(&self) -> String {
        format!("{}\u{0}{}", self.path, self.reason)
    }

    pub fn describe(&self) -> String {
        match self.reason.as_str() {
            "changed" => format!("{} was modified outside CLV3000", self.path),
            "created" => format!("{} was created outside CLV3000", self.path),
            "missing" => format!("{} is missing", self.path),
            "manifest" => "the integrity manifest was modified".to_string(),
            other => format!("{} ({other})", self.path),
        }
    }
}

/// 受保护文件的类别：决定「文件消失」算不算篡改。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackKind {
    /// 用户可删（config / autostart / rtwatch.toml）：缺失是正常状态。
    Optional,
    /// 安装产物（二进制 / systemd unit）：缺失视为被移除。
    Required,
}

impl TrackKind {
    fn as_str(self) -> &'static str {
        match self {
            TrackKind::Optional => "optional",
            TrackKind::Required => "required",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    path: String,
    kind: String,
    /// 十六进制 blake3；空串表示「记录时文件不存在」，[`UNREADABLE`] 表示
    /// 「记录时存在但读不到」。
    hash: String,
    len: u64,
    mtime: u64,
}

/// 清单格式版本（条目结构变化时才需要递增）。
const FORMAT_VERSION: u32 = 1;

/// 当前构建标识：版本 + 构建类型 + 提交号。
///
/// 升级会替换二进制/unit，release→debug 切换会让受保护文件集合变化；两者都
/// 应视为「旧基线整体失效、重建基线」，而不是报「文件被外部篡改」。只写版本
/// 号时，同版本的重新打包（发行版 rebuild）也会换二进制却沿用同一个标识，
/// 结果是每次合法升级都报篡改。提交号由 `build.rs` 注入，缺失时用 `unknown`
/// （源码 tarball 构建），此时退化为旧行为。
fn build_id() -> String {
    format!(
        "{}-{}-{}",
        env!("CARGO_PKG_VERSION"),
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        option_env!("CLV3000_BUILD_COMMIT").unwrap_or("unknown")
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    /// 写入时的构建标识（见 [`build_id`]）。旧清单没有这个字段，
    /// 默认空串 → 与当前识别不符 → 走「重建基线」而不是误报篡改。
    #[serde(default)]
    build: String,
    entries: Vec<Entry>,
    mac: String,
}

enum Loaded {
    Ok(Manifest),
    Missing,
    /// 文件存在但 JSON 解析失败或 MAC 不符：清单本身被改。
    Tampered,
}

/// 完整性清单的存储。`dir` 可注入，方便单测在临时目录里跑，不碰真实家目录。
pub struct Store {
    dir: PathBuf,
    /// 受保护文件清单。生产环境来自 [`tracked`]，测试里注入临时路径，
    /// 避免把真实家目录/`/usr/bin` 的条目混进临时清单。
    targets: Vec<(PathBuf, TrackKind)>,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            targets: tracked(),
        }
    }

    /// 测试用：显式指定受保护文件清单。
    #[cfg(test)]
    fn scoped(dir: impl Into<PathBuf>, targets: Vec<(PathBuf, TrackKind)>) -> Self {
        Self {
            dir: dir.into(),
            targets,
        }
    }

    fn manifest_path(&self) -> PathBuf {
        self.dir.join(MANIFEST_FILE)
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    /// 读取（或首次生成）本地 MAC 密钥。生成失败返回 `None`，此时完整性
    /// 校验整体降级为「关闭」——绝不能因为写不了密钥而影响正常功能。
    fn key(&self) -> Option<[u8; 32]> {
        if let Ok(bytes) = std::fs::read(self.key_path())
            && bytes.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Some(key);
        }

        let mut key = [0u8; 32];
        let mut urandom = std::fs::File::open("/dev/urandom").ok()?;
        urandom.read_exact(&mut key).ok()?;
        std::fs::create_dir_all(&self.dir).ok()?;
        let path = self.key_path();
        // 直接以 0600 创建：先写后 chmod 会有一个短暂的世界可读窗口。
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .ok()?;
        file.write_all(&key).ok()?;
        Some(key)
    }

    /// MAC 覆盖格式版本、构建标识和全部条目：只改版本号就能触发「重建基线」
    /// 从而洗白篡改的路子被堵死（改任何字段都会让 MAC 不符 → 清单判为被改）。
    fn mac(key: &[u8; 32], version: u32, build: &str, entries: &[Entry]) -> String {
        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let json = serde_json::to_string(&sorted).unwrap_or_default();
        let canonical = format!("{version}\u{0}{build}\u{0}{json}");
        blake3::keyed_hash(key, canonical.as_bytes())
            .to_hex()
            .to_string()
    }

    fn load(&self) -> Loaded {
        let Some(key) = self.key() else {
            return Loaded::Missing;
        };
        let Ok(text) = std::fs::read_to_string(self.manifest_path()) else {
            return Loaded::Missing;
        };
        let Ok(manifest) = serde_json::from_str::<Manifest>(&text) else {
            return Loaded::Tampered;
        };
        if manifest.mac != Self::mac(&key, manifest.version, &manifest.build, &manifest.entries) {
            return Loaded::Tampered;
        }
        Loaded::Ok(manifest)
    }

    /// 已持有 `integrity.lock` 的写入口。
    fn write_locked(&self, key: &[u8; 32], mut entries: Vec<Entry>) -> Result<(), String> {
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries.dedup_by(|a, b| a.path == b.path);
        let build = build_id();
        let manifest = Manifest {
            version: FORMAT_VERSION,
            mac: Self::mac(key, FORMAT_VERSION, &build, &entries),
            build,
            entries,
        };
        let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;

        let tmp = self.manifest_path().with_extension("json.tmp");
        // 先删旧 tmp 再以 0600 创建：`std::fs::write` 会跟随预先放好的符号
        // 链接，且 umask 宽松时留下世界可读的中间文件。清单里没有密钥，但
        // 可预测的 tmp 路径不值得给同机进程留一个覆盖/竞争的窗口。
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = std::fs::remove_file(&tmp);
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, self.manifest_path()).map_err(|e| e.to_string())
    }

    /// 把给定路径的当前状态写入清单（合并已有条目）。
    ///
    /// 读-改-写整体持锁：GUI 与代理可能同时更新不同文件，不能各自基于旧
    /// 清单整文件覆盖，否则会丢掉对方的条目并制造假的「被改动」告警。
    ///
    /// `Loaded::Tampered` 时返回错误而不是覆盖：清单已经不可信，覆盖等于把
    /// 篡改洗白。校验（[`verify`](Self::verify)）会把坏清单挪走并重建基线，
    /// 因此这只是推迟一次写入，不会永久失效。
    pub fn record_paths(&self, paths: &[(PathBuf, TrackKind)]) -> Result<(), String> {
        let key = self.key().ok_or("integrity key unavailable")?;
        let _lock = FileLock::acquire(&self.dir.join(LOCK_FILE));
        let mut entries = match self.load() {
            Loaded::Ok(manifest) => manifest.entries,
            // 还没有清单（例如 GUI 先于代理写配置）：从空集起步，缺失的受保护
            // 路径由 `verify` 的 `ensure_tracked` 补齐（测试可注入临时路径，
            // 不会混入真实家目录的条目）。
            Loaded::Missing => Vec::new(),
            Loaded::Tampered => return Err("integrity manifest is corrupt".to_string()),
        };
        for (path, kind) in paths {
            let key_path = path.to_string_lossy().into_owned();
            entries.retain(|e| e.path != key_path);
            entries.push(entry_for(path, *kind));
        }
        self.write_locked(&key, entries)
    }

    /// 用当前所有受保护文件重建基线（首次运行 / 清单重建）。
    pub fn baseline(&self) -> Result<(), String> {
        let key = self.key().ok_or("integrity key unavailable")?;
        let _lock = FileLock::acquire(&self.dir.join(LOCK_FILE));
        let entries = self
            .targets
            .iter()
            .map(|(path, kind)| entry_for(path, *kind))
            .collect();
        self.write_locked(&key, entries)
    }

    /// 升级后重建基线：保留清单里已有的条目（按当前内容重算哈希），并补上
    /// 新版本新增的受保护路径。
    ///
    /// 与 [`baseline`](Self::baseline) 的区别只在「条目来源」：升级时清单里
    /// 可能有调用方通过 `record_paths` 记录的路径，不能按全新安装丢掉它们。
    fn refresh_baseline(&self, existing: &[Entry]) -> Result<(), String> {
        let key = self.key().ok_or("integrity key unavailable")?;
        let _lock = FileLock::acquire(&self.dir.join(LOCK_FILE));
        let mut entries: Vec<Entry> = existing
            .iter()
            .map(|entry| entry_for(Path::new(&entry.path), kind_of(&entry.kind)))
            .collect();
        for (path, kind) in &self.targets {
            let key_path = path.to_string_lossy();
            if !entries.iter().any(|entry| entry.path == key_path) {
                entries.push(entry_for(path, *kind));
            }
        }
        self.write_locked(&key, entries)
    }

    /// 全量校验：清单缺失时先建基线并返回空；清单被改时告警并重建；
    /// 构建标识变了（升级 / release↔debug）时重建基线；否则逐条核对。
    pub fn verify(&self) -> Vec<TamperInfo> {
        self.verify_with_grace(WRITE_GRACE_SECS)
    }

    /// 同 [`verify`](Self::verify)，但可指定「刚写入宽限期」（单测用 0，
    /// 否则同一秒内的改动会被误当成「刚写完」而跳过）。
    fn verify_with_grace(&self, grace: u64) -> Vec<TamperInfo> {
        self.ensure_tracked();
        match self.load() {
            Loaded::Missing => {
                let _ = self.baseline();
                Vec::new()
            }
            Loaded::Tampered => {
                // 清单本身不可信（JSON 坏了 / MAC 不符）。告警一次，同时把坏
                // 清单挪到 `integrity.json.bad` 并重建基线：否则校验会永久
                // 卡在「清单损坏」，用户既看不到真实文件状态，应用也再写不进
                // 新条目。攻击者篡改清单本身拿不到任何好处（条目受 MAC 保护），
                // 真正有价值的是「被改动的文件」，由下一次校验按新基线核对。
                let _ = std::fs::rename(
                    self.manifest_path(),
                    self.manifest_path().with_extension("json.bad"),
                );
                let _ = self.baseline();
                vec![TamperInfo {
                    path: self.manifest_path().display().to_string(),
                    kind: "manifest".to_string(),
                    reason: "manifest".to_string(),
                }]
            }
            Loaded::Ok(manifest) if manifest.build != build_id() => {
                // 应用被升级（或 release/debug 切换）：二进制与 unit 都换了，
                // 旧基线整体失效。按当前内容重建基线，否则每次更新都会报
                // 「二进制被外部篡改」。构建标识在 MAC 覆盖范围内，攻击者改
                // 它只会让清单判为被改，洗不白篡改。
                let _ = self.refresh_baseline(&manifest.entries);
                Vec::new()
            }
            Loaded::Ok(manifest) => self.check_entries(&manifest.entries, grace),
        }
    }

    /// 把新版本新增的受保护路径补进清单（老清单没有它们）。
    ///
    /// 只补「清单里完全没有的路径」；已记录的条目（包括空哈希 = 记录时不存在）
    /// 一律不动，避免把后来出现的文件误当新基线而洗白。
    fn ensure_tracked(&self) {
        let _lock = FileLock::acquire(&self.dir.join(LOCK_FILE));
        let Loaded::Ok(mut manifest) = self.load() else {
            return;
        };
        // 构建标识不一致的清单交给 `verify` 走「升级重建」分支；这里不能改写
        // 它，否则会用旧条目盖上新标识，把升级识别搞乱。
        if manifest.build != build_id() {
            return;
        }
        let mut changed = false;
        for (path, kind) in &self.targets {
            let key = path.to_string_lossy();
            if !manifest.entries.iter().any(|e| e.path == key) {
                manifest.entries.push(entry_for(path, *kind));
                changed = true;
            }
        }
        if changed && let Some(key) = self.key() {
            let _ = self.write_locked(&key, manifest.entries);
        }
    }

    fn check_entries(&self, entries: &[Entry], grace: u64) -> Vec<TamperInfo> {
        let now = now_secs();
        let mut out = Vec::new();
        for entry in entries {
            let path = PathBuf::from(&entry.path);
            let meta = std::fs::metadata(&path).ok();

            if entry.hash.is_empty() {
                // 记录时不存在：现在出现了，且不是应用刚写的 → 疑似外部创建
                // （典型场景：恶意程序塞进 autostart 做持久化）。
                if let Some(meta) = &meta
                    && !is_recent(meta, now, grace)
                {
                    out.push(tamper(entry, "created"));
                }
                continue;
            }

            // 记录时就读不到（权限等），无法比较内容；不误报，也不假装安全。
            if entry.hash == UNREADABLE {
                continue;
            }

            let Some(meta) = meta else {
                if entry.kind == TrackKind::Required.as_str() {
                    out.push(tamper(entry, "missing"));
                }
                continue;
            };

            if is_recent(&meta, now, grace) {
                continue;
            }
            if hash_file(&path).as_deref() != Some(entry.hash.as_str()) {
                out.push(tamper(entry, "changed"));
            }
        }
        out
    }
}

fn tamper(entry: &Entry, reason: &str) -> TamperInfo {
    TamperInfo {
        path: entry.path.clone(),
        kind: entry.kind.clone(),
        reason: reason.to_string(),
    }
}

fn entry_for(path: &Path, kind: TrackKind) -> Entry {
    match std::fs::metadata(path) {
        Ok(meta) => Entry {
            path: path.to_string_lossy().into_owned(),
            kind: kind.as_str().to_string(),
            // 存在但读不到（权限/特殊文件）：记为「不可校验」，不能当成空基线，
            // 否则之后每轮校验都会把它误报成「外部创建」。
            hash: hash_file(path).unwrap_or_else(|| UNREADABLE.to_string()),
            len: meta.len(),
            mtime: mtime_secs(&meta),
        },
        Err(_) => Entry {
            path: path.to_string_lossy().into_owned(),
            kind: kind.as_str().to_string(),
            hash: String::new(),
            len: 0,
            mtime: 0,
        },
    }
}

/// 从清单条目里的 `kind` 字符串还原类别；未知值按「可选」处理（最宽松，
/// 只影响「文件缺失算不算篡改」的判断）。
fn kind_of(kind: &str) -> TrackKind {
    if kind == TrackKind::Required.as_str() {
        TrackKind::Required
    } else {
        TrackKind::Optional
    }
}

fn hash_file(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mtime_secs(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 刚刚被写入的文件暂缓校验。mtime 落在未来（时钟回拨）时不当作「刚写入」，
/// 否则攻击者把 mtime 设到很远的将来就能永久躲过检查。
fn is_recent(meta: &std::fs::Metadata, now: u64, grace: u64) -> bool {
    let mtime = mtime_secs(meta);
    mtime <= now && now - mtime < grace
}

/// 需要保护的文件清单。路径不存在也要返回（记为空基线），这样「后来被创建」
/// 才能被发现。顺序无关，写清单时会排序。
pub fn tracked() -> Vec<(PathBuf, TrackKind)> {
    let mut paths = vec![
        (paths::config_file_path(), TrackKind::Optional),
        (paths::realtime_service_unit(), TrackKind::Required),
        (crate::rtwatch::Paths::config(), TrackKind::Optional),
    ];
    // 二进制只在发布构建里跟踪：开发构建每次 `cargo build` 都会换掉它们，
    // 跟踪的结果是每次重建都弹一次「文件被外部篡改」，把真正的告警淹掉。
    if !cfg!(debug_assertions) {
        paths.push((paths::agent_exe_path(), TrackKind::Required));
        paths.push((paths::gui_exe_path(), TrackKind::Required));
    }
    if let Some(desktop) = crate::autostart::desktop_file_path() {
        paths.push((desktop, TrackKind::Optional));
    }
    paths
}

/// 应用自己写完某个受保护文件后调用：只更新该文件的条目。
///
/// 失败完全静默——完整性校验是附加防线，绝不能影响正常保存。
pub fn record_written(path: &Path) {
    if cfg!(test) {
        return;
    }
    let Some((_, kind)) = tracked().into_iter().find(|(p, _)| p == path) else {
        return;
    };
    let _ = Store::new(paths::app_data_dir()).record_paths(&[(path.to_path_buf(), kind)]);
}

/// 代理启动 / 周期性调用的全量校验入口。
pub fn verify_all() -> Vec<TamperInfo> {
    if cfg!(test) {
        return Vec::new();
    }
    Store::new(paths::app_data_dir()).verify()
}

/// 跨进程清单写锁。`flock` 在进程退出时由内核释放，不会留下残留锁。
struct FileLock {
    _file: Option<std::fs::File>,
}

impl FileLock {
    fn acquire(path: &Path) -> Self {
        use std::os::fd::AsRawFd;

        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .ok();
        if let Some(file) = &file {
            // SAFETY: file 在 guard 存活期间有效；flock 只操作 fd。
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_EX);
            }
        }
        Self { _file: file }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> (Store, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("clv3000-selfprotect-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 测试不读真实家目录：受保护路径由各用例通过 `record_paths` 注入。
        (Store::scoped(dir.clone(), Vec::new()), dir)
    }

    /// 其他用户一律拒绝；同用户只读/控制放行；破坏性请求要求受信可执行文件。
    #[test]
    fn policy_enforces_tiers() {
        use RequestClass::*;

        // 同用户：只读/控制放行，破坏性需要受信 exe。
        assert!(policy(1000, 1000, false, ReadOnly));
        assert!(policy(1000, 1000, false, Control));
        assert!(!policy(1000, 1000, false, Destructive));
        assert!(policy(1000, 1000, true, Destructive));

        // root：全部放行，不受 exe 限制。
        assert!(policy(0, 1000, false, Destructive));

        // 其他用户：即使 exe 受信也拒绝。
        assert!(!policy(1001, 1000, true, ReadOnly));
        assert!(!policy(1001, 1000, true, Control));
        assert!(!policy(1001, 1000, true, Destructive));
    }

    /// 真实 socketpair 上能读到自己的 UID，只读请求可直接通过鉴权。
    #[test]
    fn peer_credentials_come_from_the_kernel() {
        let (stream, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let peer = Peer::from_stream(&stream).expect("SO_PEERCRED should work on Linux");
        // SAFETY: getuid 只读取当前进程的真实 UID。
        assert_eq!(peer.uid, unsafe { libc::getuid() });
        assert_eq!(peer.pid, std::process::id() as i32);
        assert!(peer.authorize(RequestClass::ReadOnly).is_ok());
    }

    /// 受信目录判定：同目录内的可执行文件可信，换个目录就不信。
    #[test]
    fn trusted_dir_is_directory_scoped() {
        let ours = std::env::temp_dir().join(format!("clv3000-trust-{}-ours", std::process::id()));
        let theirs =
            std::env::temp_dir().join(format!("clv3000-trust-{}-theirs", std::process::id()));
        let _ = std::fs::remove_dir_all(&ours);
        let _ = std::fs::remove_dir_all(&theirs);
        std::fs::create_dir_all(&ours).unwrap();
        std::fs::create_dir_all(&theirs).unwrap();

        let same = ours.join("clv3000");
        let other = theirs.join("clv3000");
        std::fs::write(&same, b"bin").unwrap();
        std::fs::write(&other, b"bin").unwrap();

        assert!(trusted_dir(&ours, &same));
        assert!(!trusted_dir(&ours, &other));

        let _ = std::fs::remove_dir_all(&ours);
        let _ = std::fs::remove_dir_all(&theirs);
    }

    /// 发行版布局下只接受精确文件名；用户家目录里的同名脚本/二进制不算受信
    /// （目录不是 root 拥有）。
    #[test]
    fn distro_trust_requires_exact_name_and_root_dir() {
        let dir = std::env::temp_dir().join(format!("clv3000-distro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let gui = dir.join("clv3000");
        std::fs::write(&gui, b"bin").unwrap();
        // /tmp 下的目录属主是当前用户，不是 root：拒绝。
        assert!(!trusted_distro_exe(&gui));

        let other = dir.join("python3");
        std::fs::write(&other, b"bin").unwrap();
        assert!(!trusted_distro_exe(&other));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 内容被外部改动必须被发现。
    #[test]
    fn detects_content_change() {
        let (store, dir) = temp_store("change");
        let file = dir.join("config.toml");
        std::fs::write(&file, b"clean = true\n").unwrap();

        store
            .record_paths(&[(file.clone(), TrackKind::Optional)])
            .unwrap();
        assert!(store.check_entries(&loaded_entries(&store), 0).is_empty());

        std::fs::write(&file, b"clean = false\n").unwrap();
        let hits = store.check_entries(&loaded_entries(&store), 0);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].reason, "changed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 记录时不存在、后来被创建的文件（典型：autostart 持久化）要告警。
    #[test]
    fn detects_external_creation() {
        let (store, dir) = temp_store("created");
        let file = dir.join("clv3000-agent.desktop");

        store
            .record_paths(&[(file.clone(), TrackKind::Optional)])
            .unwrap();
        std::fs::write(&file, b"[Desktop Entry]\nExec=/tmp/evil\n").unwrap();

        let hits = store.check_entries(&loaded_entries(&store), 0);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].reason, "created");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 记录时存在、后来消失的 Required 文件（二进制/unit）要告警；
    /// Optional 文件删除是用户自由，不算篡改。
    #[test]
    fn missing_required_is_tamper_but_optional_is_not() {
        let (store, dir) = temp_store("missing");
        let required = dir.join("clv3000-agent");
        let optional = dir.join("config.toml");
        std::fs::write(&required, b"bin").unwrap();
        std::fs::write(&optional, b"cfg").unwrap();

        store
            .record_paths(&[
                (required.clone(), TrackKind::Required),
                (optional.clone(), TrackKind::Optional),
            ])
            .unwrap();
        std::fs::remove_file(&required).unwrap();
        std::fs::remove_file(&optional).unwrap();

        let hits = store.check_entries(&loaded_entries(&store), 0);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].reason, "missing");
        assert_eq!(hits[0].path, required.to_string_lossy());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 篡改清单本身（改条目但不重算 MAC）必须被发现，而不是被当成新基线。
    #[test]
    fn detects_manifest_tamper() {
        let (store, dir) = temp_store("manifest");
        let file = dir.join("config.toml");
        std::fs::write(&file, b"a").unwrap();
        store
            .record_paths(&[(file.clone(), TrackKind::Optional)])
            .unwrap();

        // 直接把清单里的哈希改掉，但不更新 mac。
        let text = std::fs::read_to_string(store.manifest_path()).unwrap();
        let mut manifest: Manifest = serde_json::from_str(&text).unwrap();
        manifest.entries[0].hash = "0".repeat(64);
        std::fs::write(
            store.manifest_path(),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        let hits = store.verify();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].reason, "manifest");

        // 坏清单被挪走并重建：同一份文件没有真实改动，第二轮不应再报。
        assert!(dir.join("integrity.json.bad").exists());
        assert!(store.verify().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 应用升级后旧基线整体失效：不能把「二进制被新版本替换」报成篡改；
    /// 重建基线之后新的外部改动仍要能发现。
    #[test]
    fn app_upgrade_rebuilds_baseline_without_false_alarm() {
        let (store, dir) = temp_store("upgrade");
        let file = dir.join("clv3000-agent");
        std::fs::write(&file, b"v1").unwrap();
        store
            .record_paths(&[(file.clone(), TrackKind::Required)])
            .unwrap();

        // 模拟「上一个版本写的清单」：把构建标识改成旧版本并重算 MAC。
        let key = store.key().unwrap();
        let mut manifest = match store.load() {
            Loaded::Ok(m) => m,
            _ => panic!("manifest should load"),
        };
        manifest.build = "0.0.1-release".to_string();
        manifest.mac = Store::mac(&key, manifest.version, &manifest.build, &manifest.entries);
        std::fs::write(
            store.manifest_path(),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        // 升级把二进制换了内容：不该报篡改，而是静默重建基线。
        std::fs::write(&file, b"v2").unwrap();
        assert!(store.verify_with_grace(0).is_empty());

        // 基线与新版本绑定，之后的真正篡改仍被发现。
        std::fs::write(&file, b"evil").unwrap();
        let hits = store.verify_with_grace(0);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].reason, "changed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn loaded_entries(store: &Store) -> Vec<Entry> {
        match store.load() {
            Loaded::Ok(m) => m.entries,
            _ => panic!("manifest should load"),
        }
    }
}
