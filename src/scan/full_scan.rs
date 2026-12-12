//! 全盘扫描：枚举本地固定磁盘，按"有风险的文件类型"过滤后交给 clamscan。
//!
//! 流程：先遍历磁盘收集所有待扫文件路径（walk），再把完整列表交给 engine.rs
//! 一次性扫描。不使用 stdin 流式喂路径——ClamAV 1.5.x 的 `--file-list=-` 不支持
//! stdin，必须写入临时文件，所以只能先收集完整列表。
//!
//! walk 不在内存里攢这份列表：磁盘遍历可能耗时数分钟、匹配到几万甚至更多文件，
//! `WalkListWriter` 边发现边追加写本地临时文件，walk 期间内存只留一个计数器。
//! `engine::run` 拿到的是 `PathSource::File{path, count}`，在 walk 结束、遍历本身
//! 的耗时已经付出之后才一次性读回内存（见 `engine.rs` 的 `load_path_source`），
//! 供预筛阶段按块分给多个 worker 线程。
//!
//! 平台实现（Linux）：启动盘固定为 `/`，可移动盘从 `/proc/self/mounts` 里识别；
//! 按 [`super::is_risky_file`] 收集——可执行文件/共享库/内核模块、脚本、
//! `.desktop` 与 systemd 单元、压缩包与带宏文档。网络挂载与内核虚拟文件系统在
//! 遍历时剪掉。深度模式不做任何类型过滤，收目录下所有常规文件。

use super::engine;
use super::{CancelFlag, PathSource, ScanEvent};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Sender;
use std::time::Instant;

/// walk 过程中向 UI 汇报进度的最小间隔（文件数），避免 channel 被刷爆。
const WALK_PROGRESS_STEP: usize = 100;

fn report_walk_progress(tx: &Sender<ScanEvent>, files_found: usize, last_reported: &mut usize) {
    if files_found == 0 {
        return;
    }
    if *last_reported == 0 || files_found >= *last_reported + WALK_PROGRESS_STEP {
        let _ = tx.send(ScanEvent::WalkProgress { files_found });
        *last_reported = files_found;
    }
}

/// 边发现边把匹配的文件路径追加写入本地临时文件，只在内存里留一个计数——
/// 全盘 walk 可能匹配到几万甚至更多可执行文件，遍历本身又可能耗时数分钟，不该
/// 在这整段时间里攢一个越走越大的 `Vec<PathBuf>`。文件格式跟 `engine.rs` 的
/// `write_path_list` 一致：每行一个路径，LF 换行，UTF-8 无 BOM。
struct WalkListWriter {
    /// 创建失败（临时目录不可写等极端情况）时为 `None`：`push` 静默变成
    /// no-op，最终 `count` 仍会保持 0——不阻断整个扫描流程，效果上等同于
    /// "这次遍历没找到任何可执行文件"，engine 那边本就有空列表的正常路径。
    file: Option<std::io::BufWriter<std::fs::File>>,
    path: std::path::PathBuf,
    count: usize,
}

impl WalkListWriter {
    fn create() -> Self {
        let path =
            std::env::temp_dir().join(format!("clv3000_walklist_{}.txt", std::process::id()));
        let file = std::fs::File::create(&path)
            .ok()
            .map(std::io::BufWriter::new);
        WalkListWriter {
            file,
            path,
            count: 0,
        }
    }

    /// 追加一个路径。写失败（极少见：磁盘满、临时文件被外部删掉）静默丢弃这一条，
    /// 不中断遍历——`count` 只统计"确实写成功"的条数，跟最终读回来的行数对得上。
    fn push(&mut self, p: &std::path::Path) {
        use std::io::Write;
        let Some(file) = self.file.as_mut() else {
            return;
        };
        if writeln!(file, "{}", p.display()).is_ok() {
            self.count += 1;
        }
    }

    /// 收尾：flush 落盘，交出临时文件路径 + 条数给 `engine::run` 读回。
    fn finish(mut self) -> (std::path::PathBuf, usize) {
        use std::io::Write;
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
        (self.path, self.count)
    }
}

/// 阻塞执行，调用者需要自己 spawn 一个线程来跑它。
// 8 个参数就是「全盘扫描要扫什么、怎么扫」的完整输入（事件通道、取消标记、
// 可移动盘、深度模式、额外根目录、排除目录、守护进程、病毒库档位）。打包成
// 结构体只会把同一份清单挪到另一个类型里，调用点反而更难一眼看全。
#[allow(clippy::too_many_arguments)]
pub fn run(
    tx: Sender<ScanEvent>,
    cancel: CancelFlag,
    include_removable: bool,
    deep_mode: bool,
    extra_roots: Vec<PathBuf>,
    exclude_paths: Vec<PathBuf>,
    // 按目录名排除的项目生成目录（`target`、`node_modules`…）。
    exclude_names: Vec<String>,
    use_daemon: bool,
    profile: crate::config::DatabaseProfile,
) {
    let start = Instant::now();

    // 1. 遍历磁盘，收集所有待扫文件路径（期间发 WalkProgress 驱动 UI）。walk 边发现
    //    边流式落盘，只拿回 (临时文件路径, 条数)。
    let (source, total_files) = {
        let (path, count) = real_linux::walk(
            &tx,
            &cancel,
            include_removable,
            extra_roots,
            exclude_paths,
            exclude_names,
        );
        (PathSource::File { path, count }, count)
    };

    if cancel.load(Ordering::SeqCst) {
        // 已经写入的临时文件（若有）在这里直接删掉，不留给 engine 侧处理——
        // 反正不会再进 `engine::run`，没必要为这一次性清理多传一层状态。
        if let PathSource::File { path, .. } = &source {
            let _ = std::fs::remove_file(path);
        }
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: true,
        });
        return;
    }

    if total_files == 0 {
        if let PathSource::File { path, .. } = &source {
            let _ = std::fs::remove_file(path);
        }
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: false,
        });
        return;
    }

    // 与闪电扫描一致：walk 完成、总数已知后再切到带百分比的扫描 UI。
    let _ = tx.send(ScanEvent::ScanStarted {
        total: Some(total_files),
    });

    // 2. 交给 engine 扫描。
    engine::run(source, tx, cancel, deep_mode, use_daemon, profile);
}

/// 对一批已知路径做一次扫描（威胁复验 / 「Retry unscannable」）。
///
/// 为什么不复用 `run_single_target` 逐个扫：每次 spawn 都要重新加载一遍病毒库
/// （几秒级），几十个文件就会变成几分钟的空等。这里把它们塞进同一个
/// `--file-list`，一个 clamscan 进程扫完。
pub fn run_paths(
    tx: Sender<ScanEvent>,
    cancel: CancelFlag,
    paths: Vec<PathBuf>,
    deep_mode: bool,
    use_daemon: bool,
    profile: crate::config::DatabaseProfile,
) {
    let start = Instant::now();
    if paths.is_empty() {
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: false,
        });
        return;
    }
    let _ = tx.send(ScanEvent::ScanStarted {
        total: Some(paths.len()),
    });
    engine::run(
        PathSource::InMemory(paths),
        tx,
        cancel,
        deep_mode,
        use_daemon,
        profile,
    );
}

/// 用户显式选中的目标（文件管理器「打开方式」/ `--scan-path` / 应用内自定义）：
/// 不做类型过滤，收目录下所有常规文件——用户点名扫这个目录，脚本 / 文档 /
/// 压缩包载荷都要看。阻塞执行，调用者需要自己 spawn 一个线程来跑它。
#[allow(clippy::too_many_arguments)]
pub fn run_custom_target(
    tx: Sender<ScanEvent>,
    cancel: CancelFlag,
    target: std::path::PathBuf,
    deep_mode: bool,
    exclude_paths: Vec<PathBuf>,
    exclude_names: Vec<String>,
    use_daemon: bool,
    profile: crate::config::DatabaseProfile,
) {
    let start = Instant::now();

    if !target.exists() {
        let _ = tx.send(ScanEvent::Error(format!(
            "Path not found: {}",
            target.display()
        )));
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: false,
        });
        return;
    }

    // 单个文件：不用 walk，直接扔给引擎；只有目录才需要遍历收集可执行文件。
    let (source, total_files) = if target.is_file() {
        (PathSource::InMemory(vec![target]), 1)
    } else {
        let (path, count) =
            real_linux::walk_single(&tx, &cancel, &target, exclude_paths, exclude_names);
        (PathSource::File { path, count }, count)
    };

    if cancel.load(Ordering::SeqCst) {
        if let PathSource::File { path, .. } = &source {
            let _ = std::fs::remove_file(path);
        }
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: true,
        });
        return;
    }

    if total_files == 0 {
        if let PathSource::File { path, .. } = &source {
            let _ = std::fs::remove_file(path);
        }
        let _ = tx.send(ScanEvent::Finished {
            scanned: 0,
            elapsed: start.elapsed(),
            cancelled: false,
        });
        return;
    }

    let _ = tx.send(ScanEvent::ScanStarted {
        total: Some(total_files),
    });
    engine::run(source, tx, cancel, deep_mode, use_daemon, profile);
}

/// Linux：根 `/` + 本地块设备挂载点；按 `scan::is_risky_file` 收集有风险的文件
/// （可执行/共享库/内核模块、脚本、桌面项与 systemd 单元、压缩包、带宏文档）。
/// 遍历时用 `same_file_system(true)` 保证不跨文件系统——这一条同时解决了
/// 两个大问题：不会走进 `/proc`、`/sys`、`/dev` 这类伪文件系统，也不会因为用户挂了
/// NFS/CIFS 网络盘而把整个 walk 卡死在网络 I/O 上。
mod real_linux {
    use super::CancelFlag;
    use super::{ScanEvent, WalkListWriter, report_walk_progress};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::Sender;
    use walkdir::WalkDir;

    /// 遍历单个根目录，把匹配的待扫文件边发现边写进 `writer`。返回
    /// `false` 表示中途被取消。
    #[allow(clippy::too_many_arguments)]
    fn walk_root(
        root: &Path,
        writer: &mut WalkListWriter,
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
        last_reported: &mut usize,
        exclude_paths: &[PathBuf],
        exclude_names: &[String],
        collect_all: bool,
    ) -> bool {
        use std::os::unix::fs::MetadataExt;

        // 根目录所在设备号。`same_file_system(true)` 让 walkdir 只下降同设备的
        // 目录，跨设备目录（`/proc`、`/sys`、`/dev`、`/run`、其它磁盘、网络盘）
        // 根本不会被压栈。剪枝时必须先确认目录确实与根同设备（即已被 walkdir
        // 压栈），否则 `skip_current_dir()` 弹出的是父目录，会直接终止整棵遍历。
        let root_dev = std::fs::metadata(root).map(|m| m.dev()).ok();

        let mut walker = WalkDir::new(root)
            .follow_links(false)
            // 停在根目录所在的文件系统内：`/proc`、`/sys`、`/dev`、`/run` 以及
            // 网络挂载、其它本地磁盘挂载点都不会被下降进去（那些挂载点由
            // `local_drive_roots` 单独给出根，各自遍历一次，不重复也不遗漏）。
            .same_file_system(true)
            .into_iter();
        while let Some(entry) = walker.next() {
            if cancel.load(Ordering::SeqCst) {
                return false;
            }
            let Ok(entry) = entry else {
                continue;
            };
            if entry.file_type().is_dir() {
                // 版本控制目录与排除表里的目录整棵剪掉。**必须**走
                // `should_prune_dir` 的同设备判定——历史上的全盘扫描 0 文件
                // 就是这里用 `filter_entry` 造成的：根目录 readdir 顺序是
                // `/snap`、`/media`、`/dev`…，`/dev` 是别的文件系统、没被
                // 压栈，`filter_entry` 对它的 `skip_current_dir()` 弹掉了根
                // 目录，遍历立刻结束，一个文件都没收到。
                if entry.depth() > 0
                    && should_prune_dir(&entry, root_dev, exclude_paths, exclude_names)
                {
                    walker.skip_current_dir();
                }
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if !collect_all {
                // 空文件不可能藏东西，跳过 `open()`。
                if entry.metadata().map(|m| m.len()).unwrap_or(1) == 0 {
                    continue;
                }
                if !super::super::is_risky_file(path) {
                    continue;
                }
            }
            writer.push(path);
            report_walk_progress(tx, writer.count, last_reported);
        }
        true
    }

    /// 是否应整棵剪掉这个目录（`.git` 或排除表命中的目录）。
    ///
    /// 除了名字命中，还必须确认目录与根同设备——`same_file_system(true)` 下
    /// walkdir 不会把跨设备目录压栈，此时调用 `skip_current_dir()` 会误弹父目录
    /// 并提前终止遍历（见 `walk_root` 的注释）。同设备的判定与 walkdir 内部
    /// 「是否压栈」的判定一致，因此这里返回 true 时弹栈弹的一定是它自己。
    fn should_prune_dir(
        entry: &walkdir::DirEntry,
        root_dev: Option<u64>,
        exclude_paths: &[PathBuf],
        exclude_names: &[String],
    ) -> bool {
        if entry.file_name() != std::ffi::OsStr::new(".git")
            && !is_excluded(entry.path())
            && !exclude_paths.iter().any(|p| entry.path().starts_with(p))
            && !crate::config::is_generated_excluded_path(entry.path(), exclude_names)
        {
            return false;
        }
        use std::os::unix::fs::MetadataExt;
        root_dev.is_some_and(|dev| entry.metadata().map(|m| m.dev() == dev).unwrap_or(false))
    }

    /// 遍历所有本地根，返回 (临时文件路径, 条数)。
    pub fn walk(
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
        include_removable: bool,
        extra_roots: Vec<PathBuf>,
        exclude_paths: Vec<PathBuf>,
        exclude_names: Vec<String>,
    ) -> (PathBuf, usize) {
        let mut roots = local_drive_roots(include_removable);
        // 用户自定义的额外根目录（如 `/mnt/data`）：去重后追加。只有真实存在的目录
        // 才加入，避免用户手误路径把 walk 变成空跑。
        for root in extra_roots {
            if root.is_dir() && !roots.contains(&root) {
                roots.push(root);
            }
        }
        let mut writer = WalkListWriter::create();
        let mut last_reported = 0usize;

        for root in roots {
            if !walk_root(
                &root,
                &mut writer,
                tx,
                cancel,
                &mut last_reported,
                &exclude_paths,
                &exclude_names,
                false,
            ) {
                break;
            }
        }
        report_walk_progress(tx, writer.count, &mut last_reported);
        writer.finish()
    }

    /// 用户显式选中的单个文件夹（文件管理器「打开方式」/`--scan-path`/应用内
    /// 自定义目标）：只遍历这一个根目录，不枚举挂载点；收集**所有**常规文件
    /// （不做类型过滤——用户点名扫这个目录，脚本/文档/压缩包都要看）。
    pub fn walk_single(
        tx: &Sender<ScanEvent>,
        cancel: &CancelFlag,
        target: &Path,
        exclude_paths: Vec<PathBuf>,
        exclude_names: Vec<String>,
    ) -> (PathBuf, usize) {
        let mut writer = WalkListWriter::create();
        let mut last_reported = 0usize;
        // 复用 `walk_root`：它内部固定 `same_file_system(true)`。对用户显式选中的
        // 目录来说，这会漏掉挂在其下的其它挂载点，但那种情况极罕见；换来的是与
        // 全盘扫描完全一致的剪枝/过滤行为，也避免扫进目标目录里的网络挂载。
        walk_root(
            target,
            &mut writer,
            tx,
            cancel,
            &mut last_reported,
            &exclude_paths,
            &exclude_names,
            true,
        );
        report_walk_progress(tx, writer.count, &mut last_reported);
        writer.finish()
    }

    /// 不应纳入全盘扫描的子树，配合 `should_prune_dir` 整棵剪掉。
    /// `same_file_system(true)` 已经挡住了绝大多数伪文件系统，这里再显式列出
    /// 一遍是为了防御"伪文件系统恰好与根同设备"的极端情况，以及剪掉那些虽然
    /// 在根文件系统内、但只会拖慢收集且几乎不含用户可执行文件的目录。
    fn is_excluded(path: &Path) -> bool {
        const ALWAYS_EXCLUDED: &[&str] = &[
            // 内核伪文件系统：无实体文件，且下降进去有卡住/递归的风险。
            "/proc",
            "/sys",
            "/dev",
            "/run",
            // snap 挂载的 squashfs 镜像与 snapd 的数据目录。
            "/snap",
            "/var/lib/snapd",
            // 容器运行时：镜像层里有海量重复二进制，且属"容器内容"而非主机程序。
            "/var/lib/docker",
            "/var/lib/containerd",
            "/var/lib/containers",
            "/var/lib/libvirt",
            // 各类缓存 / 日志 / 临时派生数据：体积巨大、几乎不含威胁，
            // 全量嗅探纯属浪费。
            "/var/cache",
            "/var/log",
            "/var/lib/systemd/coredump",
        ];
        ALWAYS_EXCLUDED.iter().any(|p| path.starts_with(p))
    }

    /// 枚举本地可扫描的根目录。
    ///
    /// - 根文件系统（`/`）永远扫描。
    /// - 其它挂载点从 `/proc/self/mounts` 读取，只收 `source` 以 `/dev/` 开头的
    ///   真实块设备（排除 tmpfs、overlay、网络盘、fuse 等），并跳过 `/proc`、
    ///   `/sys` 这类伪文件系统内的挂载点。
    /// - 可移动盘的识别没有通用办法，这里用挂载路径的常规约定：`/media/*`、
    ///   `/run/media/*` 视为可移动，由 `include_removable` 控制；其余
    ///   `/dev/*` 挂载（例如独立的 `/home` 分区）视为固定盘，始终扫描。
    ///
    /// 因为每个根都用 `same_file_system(true)` 遍历，`/` 不会下降进这些子挂载点，
    /// 所以各根之间不会重复扫描。
    fn local_drive_roots(include_removable: bool) -> Vec<PathBuf> {
        let mut roots = vec![PathBuf::from("/")];
        let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") else {
            return roots;
        };
        for line in mounts.lines() {
            // 格式：`<source> <mountpoint> <fstype> <options> <dump> <pass>`
            let mut fields = line.split_whitespace();
            let Some(source) = fields.next() else {
                continue;
            };
            let Some(mountpoint) = fields.next() else {
                continue;
            };
            if !source.starts_with("/dev/") {
                continue;
            }
            let mountpoint = super::super::decode_proc_escapes(mountpoint);
            if mountpoint == "/" || is_excluded(Path::new(&mountpoint)) {
                continue;
            }
            if !Path::new(&mountpoint).is_dir() {
                continue;
            }
            let removable =
                mountpoint.starts_with("/media/") || mountpoint.starts_with("/run/media/");
            if removable && !include_removable {
                continue;
            }
            roots.push(PathBuf::from(mountpoint));
        }
        roots
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// 回归测试：全盘扫描「一转眼就完成、扫了 0 个文件」。
        ///
        /// 原因：`same_file_system(true)` 下 walkdir 不会把跨设备目录压栈；旧实现用
        /// `filter_entry` 对这些目录调用 `skip_current_dir()`，弹出的是父目录，遍历
        /// 提前结束。根目录 readdir 顺序是 `/snap`、`/media`、`/dev`…，`/dev` 是
        /// devtmpfs，于是扫到它整个 walk 就停了，一个文件都收不到。
        ///
        /// `should_prune_dir` 必须用设备号把「跨设备、未被压栈」的目录排除在剪枝之外。
        #[test]
        fn should_not_prune_dir_on_other_device() {
            use std::os::unix::fs::MetadataExt;

            let dir =
                std::env::temp_dir().join(format!("clv3000_prune_test_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("repo").join(".git")).unwrap();

            let root_dev = std::fs::metadata(&dir).unwrap().dev();
            let entries: Vec<_> = WalkDir::new(&dir)
                .into_iter()
                .filter_map(|e| e.ok())
                .collect();
            let git_entry = entries
                .iter()
                .find(|e| e.file_name() == std::ffi::OsStr::new(".git"))
                .expect("应遍历到 .git 目录");

            assert!(
                should_prune_dir(git_entry, Some(root_dev), &[], &[]),
                "同设备的 .git 目录应整棵剪枝"
            );
            assert!(
                !should_prune_dir(git_entry, Some(root_dev.wrapping_add(1)), &[], &[]),
                "跨设备目录不会被 walkdir 压栈，绝不能对它调用 skip_current_dir"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// 项目里的构建产物目录（`target/`、`node_modules/`…）必须整棵跳过，
        /// 否则每次全盘扫描都会把可执行的编译中间产物重新收集一遍。
        #[test]
        fn prunes_generated_project_dirs() {
            use std::os::unix::fs::MetadataExt;

            let dir = std::env::temp_dir()
                .join(format!("clv3000_generated_prune_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("repo").join("target").join("debug")).unwrap();
            std::fs::create_dir_all(dir.join("repo").join("node_modules").join("pkg")).unwrap();

            let root_dev = std::fs::metadata(&dir).unwrap().dev();
            let entries: Vec<_> = WalkDir::new(&dir)
                .into_iter()
                .filter_map(|e| e.ok())
                .collect();
            let names = crate::config::default_realtime_exclude_names();
            for name in ["target", "node_modules"] {
                let entry = entries
                    .iter()
                    .find(|e| e.file_name() == std::ffi::OsStr::new(name))
                    .expect("应遍历到生成目录");
                assert!(
                    should_prune_dir(entry, Some(root_dev), &[], &names),
                    "{name}/ 应被目录名规则剪枝"
                );
            }

            // 用户自己命名的普通目录不能被误剪。
            std::fs::create_dir_all(dir.join("repo").join("notes")).unwrap();
            let entries: Vec<_> = WalkDir::new(&dir)
                .into_iter()
                .filter_map(|e| e.ok())
                .collect();
            let notes = entries
                .iter()
                .find(|e| e.file_name() == std::ffi::OsStr::new("notes"))
                .expect("应遍历到 notes 目录");
            assert!(!should_prune_dir(notes, Some(root_dev), &[], &names));

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
