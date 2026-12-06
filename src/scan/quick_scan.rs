//! 闪电扫描：枚举所有运行中进程，取出每个进程加载的模块（含主 exe 本体），
//! 去重后交给 clamscan 扫描。
//!
//! 权限说明：部分系统/受保护进程在普通用户权限下打不开或枚举不到模块，
//! 这里直接跳过并计入统计，不会阻塞整体流程——不是 bug。
//!
//! 平台实现（Linux）：直接读 `/proc`——`/proc/<pid>/exe` 取主可执行文件，
//! `/proc/<pid>/maps` 取已加载的共享库。不需要额外依赖，也不受 sysinfo 版本差异影响。

use super::engine;
use super::{CancelFlag, PathSource, ScanEvent};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Sender;
use std::time::Instant;

use real_linux::{modules_of_process, snapshot_pids};

/// 阻塞执行，调用者需要自己 spawn 一个线程来跑它。
///
/// 分两步走，和全盘扫描不一样：
/// 1. 先把进程和模块枚举完（这一步很快，通常一两秒内），拿到去重后的完整文件列表，
///    这样才能给出准确的"总数"，UI 上才能画出确定的百分比进度环。
/// 2. 枚举完成后把文件列表交给 clamscan 一次性扫描（engine.rs 写入临时文件 + --file-list）。
pub fn run(tx: Sender<ScanEvent>, cancel: CancelFlag) {
    let start = Instant::now();
    let pids = snapshot_pids();
    let processes_total = pids.len();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut ordered_paths: Vec<PathBuf> = Vec::new();

    let _ = tx.send(ScanEvent::Enumerating {
        processes_done: 0,
        processes_total,
        files_found: 0,
    });

    for (i, pid) in pids.into_iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            let _ = tx.send(ScanEvent::Finished {
                scanned: 0,
                elapsed: std::time::Duration::ZERO,
                cancelled: true,
            });
            return;
        }

        for module_path in modules_of_process(pid) {
            if seen_paths.insert(module_path.clone()) {
                ordered_paths.push(module_path);
            }
        }

        let _ = tx.send(ScanEvent::Enumerating {
            processes_done: i + 1,
            processes_total,
            files_found: seen_paths.len(),
        });
    }

    let total_files = ordered_paths.len();
    if total_files == 0 {
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: cancel.load(Ordering::SeqCst),
        });
        return;
    }

    // 枚举已经完成，文件总数已知。先发 ScanStarted 让 UI 立刻从 "Enumerating" 切到
    // "Scanning"，否则 clamscan 加载病毒库的十几秒里 UI 会一直显示 "Enumerating N/N"。
    let _ = tx.send(ScanEvent::ScanStarted {
        total: Some(total_files),
    });

    // engine::run 阻塞执行，内部把 paths 写入临时文件、spawn clamscan、逐行解析 stdout。
    // tx 的所有权在此转移给 engine，engine 在结束时发 Finished。闪电扫描的列表
    // 规模小（几百~几千条），直接整份放内存交给 engine，不用 full_scan.rs 那种
    // 边发现边落盘的流式写法。
    engine::run(PathSource::InMemory(ordered_paths), tx, cancel);
}

/// Linux：直接读 `/proc`。
///
/// 主可执行文件 `/proc/<pid>/exe` 是一个指向真实二进制的符号链接；已加载的
/// 共享库从 `/proc/<pid>/maps` 里取（每行第 6 列是映射文件的绝对路径，其中
/// 包含被注入/`LD_PRELOAD` 进来的 `.so`，正是闪电扫描该关注的对象）。
///
/// 权限：其它用户 / 受保护进程的 `/proc/<pid>/exe` 与 `maps` 会 `EACCES`，
/// 直接跳过（计入统计，不阻塞流程）。
mod real_linux {
    use std::path::{Path, PathBuf};

    /// 枚举所有 PID：读 `/proc` 下的数字目录名。不需要先刷一遍全进程表，
    /// 也不依赖 sysinfo 的进程枚举细节。
    pub fn snapshot_pids() -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut pids: Vec<u32> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
            .collect();
        pids.sort_unstable();
        pids
    }

    /// 取某进程的主可执行文件 + 已加载的共享库，去重由调用方负责。
    pub fn modules_of_process(pid: u32) -> Vec<PathBuf> {
        let mut paths = Vec::new();

        // 主可执行文件。
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            if is_scannable(&exe) {
                paths.push(exe);
            }
        }

        // 已加载的共享库。
        if let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
            for line in maps.lines() {
                // 形如：
                // 7f8a..-7f8b.. r-xp 00000000 08:02 123456 /usr/lib/libc.so.6
                let Some(raw) = line.split_whitespace().nth(5) else {
                    continue;
                };
                // 只收绝对路径；`[vdso]`、`[stack]`、匿名映射（无文件名）会被这里滤掉。
                if !raw.starts_with('/') {
                    continue;
                }
                let path = PathBuf::from(super::super::decode_proc_escapes(raw));
                if is_scannable(&path) {
                    paths.push(path);
                }
            }
        }

        paths
    }

    /// 过滤掉没有实体文件的伪路径：
    /// - `... (deleted)`：文件已被删除/替换（升级软件后很常见），路径已不存在；
    /// - `memfd:` / `/memfd:`：匿名内存文件，无路径可扫；
    /// - `/dev/` 下的映射：设备/伪文件，不归文件扫描管。
    fn is_scannable(path: &Path) -> bool {
        let s = path.to_string_lossy();
        if s.is_empty()
            || s.contains(" (deleted)")
            || s.starts_with("memfd:")
            || s.starts_with("/memfd:")
            || s.starts_with("/dev/")
        {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    //! 永久保留的 Linux `/proc` 枚举冒烟测试：不 spawn 子进程、不写盘，
    //! 验证当前测试进程本身能被闪电扫描枚举到。

    use super::real_linux::{modules_of_process, snapshot_pids};

    #[test]
    fn proc_enumeration_finds_current_process() {
        let pids = snapshot_pids();
        assert!(!pids.is_empty(), "/proc 下应至少枚举出一个 PID");
        let me = std::process::id();
        assert!(pids.contains(&me), "枚举结果应包含当前进程 PID {me}");

        let modules = modules_of_process(me);
        let exe = std::fs::read_link("/proc/self/exe").expect("应能读取 /proc/self/exe");
        assert!(
            modules.iter().any(|p| p == &exe),
            "当前进程主可执行文件 {exe:?} 应出现在模块列表中，实际: {modules:?}"
        );
    }
}
