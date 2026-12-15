//! 扫描相关的共享类型：闪电扫描 (quick_scan) 和全盘扫描 (full_scan) 都会产出这些事件，
//! 由 engine.rs 负责真正调用 clamscan 子进程，quick_scan/full_scan 负责"喂路径"并附加各自的统计信息。
//!
//! 约定：`engine::run`、`full_scan::run`、`quick_scan::run` 都是阻塞函数，调用者需要
//! 自己在后台线程里跑它们——三处的 `pub fn run` 各自重复了这句提示，是故意的：
//! 每个调用点独立提醒，比只在这里写一遍、要求读者记住并跨文件回溯更不容易被忽略。

// authenticode 预筛在 Windows（WinVerifyTrust）与 macOS（codesign）上都有真实实现，
// 由文件级 `#![cfg(any(windows, target_os = "macos"))]` 控制编译；Linux 等其它目标
// 不编译（mock 引擎也不引用它）。这里无条件声明，保证 engine 的 `use` 始终成立。
pub mod authenticode;
// 文件基因缓存（blake3 纯 Rust，跨平台）。Windows 与 macOS 的真实引擎都复用它做
// "内容哈希 → 上次结果" 的加速；非 Windows 的 mock 引擎不引用，故按目标平台门控，
// 避免主机构建出 never-used 警告。
#[cfg(any(windows, target_os = "macos"))]
pub mod cache;
pub mod engine;
pub mod full_scan;
pub mod quick_scan;

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ScanKind {
    #[default]
    Quick,
    Full,
}

/// 扫描触发来源——写进历史记录，让「自动扫描在后台做了什么」可审计。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ScanTrigger {
    #[default]
    Manual,
    Boot,
    Scheduled,
    AfterUpdate,
    /// 应用内「扫描文件/文件夹」或 `--scan-path` 指定的目标。
    Custom,
}

impl ScanTrigger {
    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::Boot => "Startup",
            Self::Scheduled => "Scheduled",
            Self::AfterUpdate => "After update",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Threat {
    pub path: PathBuf,
    pub virus_name: String,
}

/// 交给 `engine::run` 的待扫路径来源。
///
/// - `InMemory`：闪电扫描枚举出的模块/进程列表，规模通常是几百到几千条，
///   一次性放内存里完全无妨。
/// - `File`：全盘扫描 walk 阶段边发现边流式写盘的临时列表文件（见
///   `full_scan.rs` 的 `WalkListWriter`），配 `count` 让 `engine::run` 不用先
///   读一遍文件才知道要不要处理。全盘扫描可能匹配到几万甚至更多可执行文件，
///   walk 期间只在内存里留一个计数器，不再攢一个越走越大的 `Vec<PathBuf>`。
#[derive(Debug)]
pub enum PathSource {
    InMemory(Vec<PathBuf>),
    File { path: PathBuf, count: usize },
}

/// 从后台扫描线程发往 UI 线程的事件。
#[derive(Debug, Clone)]
pub enum ScanEvent {
    /// 仅闪电扫描会发：进程枚举进度（还没开始/正在喂给 clamscan 之前的统计）。
    Enumerating {
        processes_done: usize,
        processes_total: usize,
        files_found: usize,
    },
    /// 枚举完成、clamscan 即将启动（或已启动但还在加载病毒库、尚未产出结果）。
    /// 闪电扫描在进程枚举后发送；全盘扫描在磁盘 walk 结束后发送（带文件总数）。
    ScanStarted { total: Option<usize> },
    /// 全盘扫描磁盘遍历中：已发现的可扫文件数（walk 完成前总数未知，靠此驱动 UI）。
    WalkProgress { files_found: usize },
    /// clamscan 已启动、病毒库加载中；尚有 `remaining` 个文件待在引擎内扫描。
    /// 不切换 UI 阶段，进度仍随 `FileScanned` / `ScanningFile` 推进。
    EngineLoading { remaining: usize },
    /// clamscan `-v` 的 `Scanning <path>` 行：文件已开始扫但尚未产出 OK/FOUND 行。
    ScanningFile { path: String },
    /// clamscan 对一个文件给出了结果。
    FileScanned {
        path: String,
        infected: Option<String>,
    },
    /// 扫描流程结束（正常完成或被取消）。
    Finished {
        scanned: usize,
        elapsed: Duration,
        cancelled: bool,
    },
    /// 引擎不可用 / 启动失败等错误，不会中断已经展示的部分结果。
    /// mock 引擎（非 Windows 和 MacOS的 开发预览）不会产生这个事件，所以该 target 上会报 dead_code。
    #[allow(dead_code)]
    Error(String),
}

/// 触发取消时，扫描线程和 clamscan 子进程都会尽快退出。
pub type CancelFlag = std::sync::Arc<std::sync::atomic::AtomicBool>;

pub fn new_cancel_flag() -> CancelFlag {
    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
}

/// 判断文件是否是 Mach-O（含 fat/universal 二进制）：读文件头 4 字节比魔数。
/// macOS 上 `full_scan::real_macos::walk`（磁盘遍历时筛出可执行文件）和
/// `authenticode::macos`（预筛时判断是否该跑 codesign）都要用这同一个判定，
/// 之前两处各自重复实现了一份完全相同的逐字节读取逻辑——共用一份，且能避免
/// walk 阶段判过一次之后、预筛阶段又对同一个文件重新 open+read 一次文件头。
#[cfg(target_os = "macos")]
pub fn is_macho_file(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0xFE, 0xED, 0xFA, 0xCE] | // MH_MAGIC（32 位）
        [0xCE, 0xFA, 0xED, 0xFE] | // MH_CIGAM
        [0xFE, 0xED, 0xFA, 0xCF] | // MH_MAGIC_64
        [0xCF, 0xFA, 0xED, 0xFE] | // MH_CIGAM_64
        [0xCA, 0xFE, 0xBA, 0xBE] | // FAT_MAGIC（universal）
        [0xBE, 0xBA, 0xFE, 0xCA]   // FAT_CIGAM
    )
}

/// 全盘扫描收集阶段用来替代 `is_macho_file` 的判定：在确认是 Mach-O 的基础上，
/// 再多读 12 字节拿到 `filetype` 字段，只保留"会被实际加载执行"的类型，直接丢弃
/// 纯构建中间产物 `.o`（MH_OBJECT）。
///
/// 为什么需要它：macOS 全盘扫描收集的是"所有 Mach-O"，但 `.o` 目标文件数量极其
/// 庞大（Xcode `DerivedData`、Homebrew 构建、`node-gyp`、Rust `target/` 等目录里
/// 动辄几十上百万个），它们无法独立运行、不是用户关心的"可执行程序"，正是"扫描了
/// 大量非可执行程序"的主要噪声来源。若只靠 `is_macho_file`（只看魔数），这些 `.o`
/// 也会被收进待扫列表并喂给引擎，纯属浪费。
///
/// 保留的类型（`COLLECT_MACHO_FILETYPES`，可调）：
/// - `MH_EXECUTE` (0x2)：真正可执行程序
/// - `MH_DYLIB`   (0x6)：动态库（可被注入/劫持，威胁相关）
/// - `MH_BUNDLE`  (0x8)：可加载包（`.bundle` / `.kext` 等）
///
/// fat / universal 二进制（App、绝大多数 dylib、可执行都长这样）一律保留，不解析
/// 内部 slice——它们几乎不会是 `.o`。若只想扫"可执行程序"，把列表改成只留 `0x2`
/// 即可（代价是跳过动态库，会损失一部分威胁覆盖）。
#[cfg(target_os = "macos")]
pub fn is_collectable_macho(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut hdr = [0u8; 16];
    let n = match f.read(&mut hdr) {
        Ok(n) => n,
        Err(_) => return false,
    };
    if n < 4 {
        return false;
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    match magic {
        // fat / universal（含 64 位 fat）：App、绝大多数 dylib、可执行都长这样，保留。
        0xCAFEBABE | 0xBEBAFECA | 0xCAFEBABF | 0xBFBAFECA => true,
        // thin 32/64 位：读 `filetype`（偏移 12，4 字节，大端）。
        0xFEEDFACE | 0xCEFAEDFE | 0xFEEDFACF | 0xCFAEDFE => {
            if n < 16 {
                return true; // 读不全就保守保留，避免出现漏判。
            }
            let filetype = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
            COLLECT_MACHO_FILETYPES.contains(&filetype)
        }
        _ => false,
    }
}

/// 全盘扫描默认收集的 Mach-O `filetype`（见 `is_collectable_macho`）。
#[cfg(target_os = "macos")]
const COLLECT_MACHO_FILETYPES: &[u32] = &[0x2, 0x6, 0x8];

/// 逐行读取：`InvalidData`（单行坏 UTF-8）跳过继续；其它 IO 错误停止。
/// 比 `flatten`/`filter_map` 安全——不会在持续 IO 失败时死循环；比 `map_while` 宽容——
/// 单行坏 UTF-8 不会截断后续有效行。
pub(crate) fn for_each_line_skip_invalid_utf8<R: Read, F: FnMut(String)>(reader: R, mut f: F) {
    for line_result in BufReader::new(reader).lines() {
        let line = match line_result {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(_) => break,
        };
        f(line);
    }
}

pub(crate) fn collect_lines_skip_invalid_utf8<R: Read>(reader: R) -> Vec<String> {
    let mut lines = Vec::new();
    for_each_line_skip_invalid_utf8(reader, |l| lines.push(l));
    lines
}
