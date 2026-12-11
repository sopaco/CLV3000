//! 扫描相关的共享类型：闪电扫描 (quick_scan) 和全盘扫描 (full_scan) 都会产出这些事件，
//! 由 engine.rs 负责真正调用 clamscan 子进程，quick_scan/full_scan 负责"喂路径"并附加各自的统计信息。
//!
//! 约定：`engine::run`、`full_scan::run`、`quick_scan::run` 都是阻塞函数，调用者需要
//! 自己在后台线程里跑它们——三处的 `pub fn run` 各自重复了这句提示，是故意的：
//! 每个调用点独立提醒，比只在这里写一遍、要求读者记住并跨文件回溯更不容易被忽略。

// 文件基因缓存（blake3 纯 Rust）。真实引擎复用它做"内容哈希 → 上次结果"的加速。
pub mod cache;
pub mod clamd;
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
    /// 第二实例 / 文件管理器「打开方式」转发过来的 `--scan-path`。
    FileManager,
    /// 威胁隔离后对原路径发起的验证扫描。
    Verify,
    /// 应用内「Scan a file or folder」手动指定的目标。
    Custom,
}

impl ScanTrigger {
    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::Boot => "Startup",
            Self::Scheduled => "Scheduled",
            Self::FileManager => "Open with",
            Self::Verify => "Verification",
            Self::Custom => "Custom",
        }
    }
}

/// 文件未能真正扫描的原因。区分它是为了让"重试"有意义：
/// - `Inaccessible`：权限/竞态导致打不开，稍后重试可能成功 → 可以排进 Retry 队列；
/// - `TooLarge`：超过 `--max-filesize`，同样的配置下重试必然同样失败 → 不该提供
///   "Retry"（否则用户会陷入点一次失败一次的死循环）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncompleteReason {
    Inaccessible,
    TooLarge,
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
///
/// 在代理架构下它同时是 IPC 事件：扫描线程 → `clv3000-agent` → Unix socket →
/// GUI，因此需要 `Serialize`/`Deserialize`（`clv3000` 与 `clv3000-agent` 是
/// 两个进程，不能用内存 channel 直接传递）。
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// clamscan 对一个文件给出了结果。`incomplete` 非空表示该文件**未能被真正扫描**
    /// （访问被拒绝、超时、超过大小上限等），必须跟"干净"区分开：
    /// UI 不得把它计入"安全"的依据，历史记录也要记一笔。
    FileScanned {
        path: String,
        infected: Option<String>,
        incomplete: Option<IncompleteReason>,
    },
    /// 扫描流程结束（正常完成或被取消）。
    Finished {
        scanned: usize,
        elapsed: Duration,
        cancelled: bool,
    },
    /// 引擎不可用 / 启动失败等错误，不会中断已经展示的部分结果。
    Error(String),
}

/// 触发取消时，扫描线程和 clamscan 子进程都会尽快退出。
pub type CancelFlag = std::sync::Arc<std::sync::atomic::AtomicBool>;

pub fn new_cancel_flag() -> CancelFlag {
    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
}

/// 全盘扫描（非深度模式）按扩展名收集的"有风险的文件类型"。
///
/// Linux 上能被执行/被投递恶意载荷的东西远不止 ELF：一行 `Exec=` 就能跑任意
/// 命令的 `.desktop` / systemd unit、下载即用的 `.sh` / `.py`、以及压缩包与
/// 带宏的文档，都是 ClamAV 真正擅长抓的载体。这些扩展名**不需要读文件头**，
/// 命中就直接收集——省掉每个文件一次 `open()`，也让 `.ko`（内核模块，ELF 的
/// `ET_REL`）这类被旧实现漏掉的类型重新进入范围。
///
/// 清单刻意只放"有执行/载荷能力"的类型：`.txt`、`.jpg`、源码目录里的
/// `README` 之类仍然交给深度模式，避免默认全盘扫描退化成"扫整块磁盘"。
const RISKY_EXTENSIONS: &[&str] = &[
    // 可执行 / 共享库 / 内核模块 / 安装包
    "elf",
    "bin",
    "node",
    "ko",
    "appimage",
    "run",
    // 脚本：Linux 上"下载下来双击/`sh` 一下就跑"的主力
    "sh",
    "bash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "dash",
    "py",
    "pyw",
    "pl",
    "pm",
    "rb",
    "js",
    "mjs",
    "cjs",
    "php",
    "lua",
    "tcl",
    "awk",
    "ps1",
    "vbs",
    "hta",
    // 桌面项 / systemd 单元：`Exec=` 一行就是任意命令执行
    "desktop",
    "service",
    "socket",
    "timer",
    "path",
    "automount",
    "mount",
    // 压缩包 / 归档 / 安装包：载荷最常见的投递容器
    "zip",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "tbz2",
    "xz",
    "txz",
    "zst",
    "7z",
    "rar",
    "cab",
    "deb",
    "rpm",
    "jar",
    "war",
    "apk",
    "cpio",
    "lz4",
    "lzma",
    // 文档：宏、内嵌脚本、PDF JS
    "pdf",
    "doc",
    "docx",
    "docm",
    "dot",
    "dotx",
    "xls",
    "xlsx",
    "xlsm",
    "ppt",
    "pptx",
    "pptm",
    "pps",
    "rtf",
    "odt",
    "ods",
    "odp",
    "epub",
    "chm",
    "lnk",
];

/// 读文件头（最多 20 字节）。读不到（权限、目录、已被删）就当"没线索"。
fn read_head(path: &std::path::Path) -> Option<([u8; 20], usize)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut hdr = [0u8; 20];
    let n = f.read(&mut hdr).ok()?;
    Some((hdr, n))
}

/// 判断一个已经确认是 ELF（`\x7fELF` 魔数）的文件头是否值得扫描。
///
/// 仅有魔数不够：ELF 还包含两类**不该收**的文件：
/// - `ET_REL` (1)：`.o` 目标文件。构建目录里动辄几十万个，无法独立运行，
///   是"扫描了大量非可执行程序"的主要噪声来源。
/// - `ET_CORE` (4)：core dump。不是程序，体积还可能极大。
///
/// 保留 `ET_EXEC` (2) 与 `ET_DYN` (3)——后者在 Linux 上既表示共享库
/// （`libfoo.so`，可被注入/劫持，属于威胁面）也表示 PIE 可执行程序，
/// 二者都该扫。
fn elf_is_collectable(hdr: &[u8], n: usize) -> bool {
    // 读不到完整头（极小的/被截断的文件）时保守保留：宁可交给 ClamAV 判，
    // 也不要因为读不全就漏掉。
    if n < 18 {
        return true;
    }
    // EI_DATA：1 = 小端，2 = 大端；其它值非法。
    let little_endian = match hdr[5] {
        1 => true,
        2 => false,
        _ => return false,
    };
    let e_type = if little_endian {
        u16::from_le_bytes([hdr[16], hdr[17]])
    } else {
        u16::from_be_bytes([hdr[16], hdr[17]])
    };
    // 2 = ET_EXEC，3 = ET_DYN（共享库 / PIE 可执行）。
    matches!(e_type, 2 | 3)
}

/// 扩展名是否属于 [`RISKY_EXTENSIONS`]，另外识别 `.so` 及其带版本号的变体
/// （`libfoo.so`、`libfoo.so.1`、`libfoo.so.1.2.3`）。扩展名判断不区分大小写。
fn has_risky_extension(path: &std::path::Path) -> bool {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| RISKY_EXTENSIONS.iter().any(|ok| ok.eq_ignore_ascii_case(e)))
    {
        return true;
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.split('.').any(|seg| seg.eq_ignore_ascii_case("so")))
}

/// 全盘扫描（非深度模式）的收集条件：这个文件值不值得交给 ClamAV。
///
/// 两条路径：
/// 1. 扩展名命中 [`RISKY_EXTENSIONS`]（含 `.so` 变体）——不读文件，直接收；
/// 2. 其余文件（无扩展名 / 扩展名不认识）读前 20 字节嗅探：ELF 且不是
///    `.o`/core dump，或者以 `#!` 开头的脚本，都收。
///
/// 第 2 条覆盖了"没有扩展名的可执行文件"这类 Linux 上最常见的形态
/// （`/usr/bin/*`、`/etc/cron.daily/*`）；代价是每个未命中扩展名清单的文件
/// 都要读 20 字节嗅探，比旧实现（只收 ELF）多认出脚本，单次读取本身可忽略。
pub fn is_risky_file(path: &std::path::Path) -> bool {
    if has_risky_extension(path) {
        return true;
    }
    let Some((hdr, n)) = read_head(path) else {
        return false;
    };
    if n >= 4 && hdr[..4] == *b"\x7fELF" {
        return elf_is_collectable(&hdr, n);
    }
    n >= 2 && hdr[..2] == *b"#!"
}

/// 还原 `/proc/self/mounts` 与 `/proc/<pid>/maps` 里的八进制转义（`\040` = 空格、
/// `\011` = 制表符、`\012` = 换行、`\134` = 反斜杠）。不还原的话，带空格的挂载点
/// 或库路径（U 盘卷标、部分用户目录常常带空格）会拼出一个不存在的路径。
pub(crate) fn decode_proc_escapes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // 只把 `\NNN`（三位八进制）当转义。先确认后三个字节都是 ASCII 八进制数字，
        // 再取值——直接对 `&s[i+1..i+4]` 切片在后续字节是多字节 UTF-8 时会切在
        // 字符边界中间而 panic。
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            out.push(
                (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0'),
            );
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_proc_escapes_handles_octal_and_utf8() {
        assert_eq!(decode_proc_escapes(r"/mnt/my\040disk"), "/mnt/my disk");
        assert_eq!(decode_proc_escapes(r"a\134b"), r"a\b");
        // 多字节 UTF-8 不受影响（不会在字符边界中间切片）。
        assert_eq!(decode_proc_escapes("空 格"), "空 格");
        // 不完整的转义原样保留。
        assert_eq!(decode_proc_escapes(r"a\04"), r"a\04");
    }

    #[test]
    fn current_exe_is_collectable() {
        let exe = std::env::current_exe().expect("current_exe");
        assert!(is_risky_file(&exe), "当前测试可执行文件应是可收集的 ELF");
    }

    /// `e_type` 过滤：可执行/共享库要收，`.o`（ET_REL）与 core dump（ET_CORE）不收。
    #[test]
    fn elf_type_filter_keeps_exec_and_dyn_only() {
        let header = |e_type: u16| {
            let mut hdr = [0u8; 20];
            hdr[..4].copy_from_slice(b"\x7fELF");
            hdr[4] = 2; // 64 位
            hdr[5] = 1; // 小端
            hdr[16..18].copy_from_slice(&e_type.to_le_bytes());
            hdr
        };
        assert!(elf_is_collectable(&header(2), 20), "ET_EXEC");
        assert!(elf_is_collectable(&header(3), 20), "ET_DYN");
        assert!(!elf_is_collectable(&header(1), 20), "ET_REL 是 .o");
        assert!(!elf_is_collectable(&header(4), 20), "ET_CORE 是 core dump");
        // 读不全的头保守保留。
        assert!(elf_is_collectable(&header(2), 8));
    }

    /// 扩展名清单：脚本 / 桌面项 / 压缩包 / 带宏文档都要命中，普通数据文件不命中。
    #[test]
    fn risky_extensions_cover_scripts_units_and_archives() {
        for name in [
            "install.sh",
            "backup.py",
            "app.js",
            "libfoo.so.1.2.3",
            "unit.service",
            "app.desktop",
            "data.zip",
            "pkg.deb",
            "report.pdf",
            "sheet.xlsm",
            "tool.AppImage",
            "module.ko",
        ] {
            assert!(
                has_risky_extension(std::path::Path::new(name)),
                "{name} 应被当作有风险的文件类型"
            );
        }
        for name in [
            "notes.txt",
            "photo.jpg",
            "main.rs",
            "README",
            "libfoo.dylib",
        ] {
            assert!(
                !has_risky_extension(std::path::Path::new(name)),
                "{name} 不该只靠扩展名就被收集"
            );
        }
        // 大小写不敏感。
        assert!(has_risky_extension(std::path::Path::new("SETUP.SH")));
    }

    /// 无扩展名 + `#!` 头：Linux 上最典型的"下载即用"脚本形态，必须收。
    #[test]
    fn risky_file_accepts_shebang_without_extension() {
        let dir = std::env::temp_dir().join(format!("clv3000_risky_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let script = dir.join("runme");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        assert!(is_risky_file(&script));

        let plain = dir.join("README");
        std::fs::write(&plain, "just some notes\n").unwrap();
        assert!(!is_risky_file(&plain), "普通文本不该浪费一次 ClamAV 扫描");

        // 扩展名命中就收，不要求可执行位（下载下来的 .sh 常常没有 +x）。
        let dropped = dir.join("dropped.sh");
        std::fs::write(&dropped, "rm -rf /\n").unwrap();
        assert!(is_risky_file(&dropped));

        // 未知扩展名 + 二进制噪声：不收。
        let blob = dir.join("blob.dat");
        std::fs::write(&blob, [0u8, 1, 2, 3, 4, 5, 6, 7]).unwrap();
        assert!(!is_risky_file(&blob));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trigger_labels_are_distinct() {
        let all = [
            ScanTrigger::Manual,
            ScanTrigger::Boot,
            ScanTrigger::Scheduled,
            ScanTrigger::FileManager,
            ScanTrigger::Verify,
            ScanTrigger::Custom,
        ];
        let labels: std::collections::HashSet<_> = all.iter().map(|t| t.label()).collect();
        assert_eq!(labels.len(), all.len(), "每种触发来源都要有独立标签");
    }
}
