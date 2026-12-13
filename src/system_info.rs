//! 机器静态信息（操作系统 / CPU / 内存 / 磁盘），供设置页 About tab 展示。
//!
//! 这些值在进程生命周期内基本不变，用 `OnceLock` 只采集一次：About tab 会随
//! 每帧重绘，如果每帧都 `Disks::new_with_refreshed_list()` 把每个挂载点 statvfs
//! 一遍，纯属浪费。

use std::sync::OnceLock;
use sysinfo::{CpuRefreshKind, Disks, MemoryRefreshKind, RefreshKind, System};

/// 一个挂载点的容量信息（只保留展示需要的字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    pub mount: String,
    pub total: u64,
    pub free: u64,
}

/// 采集一次、整个进程复用的系统规格。
#[derive(Debug, Clone)]
pub struct SystemInfo {
    pub os: String,
    pub cpu: String,
    pub memory_total: u64,
    pub disks: Vec<DiskInfo>,
}

impl SystemInfo {
    /// 进程内只采集一次（`cached()` 用）。
    pub fn gather() -> Self {
        let sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::nothing().with_frequency())
                .with_memory(MemoryRefreshKind::nothing().with_ram()),
        );
        Self {
            os: os_summary(),
            cpu: cpu_summary(&sys),
            memory_total: sys.total_memory(),
            disks: disk_list(),
        }
    }

    pub fn memory_summary(&self) -> String {
        if self.memory_total == 0 {
            "Not available".to_string()
        } else {
            format_bytes(self.memory_total)
        }
    }

    /// 每个挂载点一行；没有可展示的物理磁盘时给一句可读的说明（不能空着）。
    pub fn storage_summary(&self) -> String {
        if self.disks.is_empty() {
            return "Not available".to_string();
        }
        self.disks
            .iter()
            .map(|d| {
                format!(
                    "{} — {} free of {}",
                    d.mount,
                    format_bytes(d.free),
                    format_bytes(d.total)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// 全局缓存：About tab 每次切回来都不用重新 statvfs / 读 `/proc`。
pub fn cached() -> &'static SystemInfo {
    static INFO: OnceLock<SystemInfo> = OnceLock::new();
    INFO.get_or_init(SystemInfo::gather)
}

fn os_summary() -> String {
    let os = System::long_os_version()
        .or_else(System::name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    match System::kernel_version()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(kernel) => format!("{os} · kernel {kernel}"),
        None => os,
    }
}

fn cpu_summary(sys: &System) -> String {
    let cpus = sys.cpus();
    let brand = cpus
        .iter()
        .map(|c| c.brand().trim())
        .find(|b| !b.is_empty())
        .or_else(|| {
            cpus.iter()
                .map(|c| c.vendor_id().trim())
                .find(|v| !v.is_empty())
        })
        .unwrap_or("Unknown processor")
        .to_string();
    let logical = cpus.len().max(1);
    let physical = System::physical_core_count().unwrap_or(logical);
    let cores = if physical == logical {
        format!("{logical} core{}", plural(logical))
    } else {
        format!("{physical} cores / {logical} threads")
    };
    let freq_mhz = cpus.iter().map(|c| c.frequency()).max().unwrap_or(0);
    // 容器/虚拟机里 `/proc/cpuinfo` 可能只报一个几十 MHz 的假频率；低于
    // 0.5 GHz 的值展示出来只会误导，宁可省略。
    if freq_mhz >= 500 {
        format!("{brand} · {cores} @ {:.2} GHz", freq_mhz as f64 / 1000.0)
    } else {
        format!("{brand} · {cores}")
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// 只保留用户能感知的“真实存储”：跳过 tmpfs / proc / squashfs 之类的伪
/// 文件系统（以及 snap 的只读挂载），否则列表会被几十条系统挂载塞满。
fn disk_list() -> Vec<DiskInfo> {
    let disks = Disks::new_with_refreshed_list();
    let mut out: Vec<DiskInfo> = disks
        .list()
        .iter()
        .filter_map(|d| {
            let total = d.total_space();
            if total == 0 {
                return None;
            }
            let fs = d.file_system().to_string_lossy();
            if is_pseudo_fs(&fs) {
                return None;
            }
            let mount = d.mount_point().display().to_string();
            if mount.starts_with("/snap/") || mount.starts_with("/var/lib/snapd/") {
                return None;
            }
            Some(DiskInfo {
                mount,
                total,
                free: d.available_space(),
            })
        })
        .collect();
    // 主盘（容量最大的那个）排最前，其余按容量降序；同容量按挂载点稳定排序。
    out.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.mount.cmp(&b.mount)));
    out.dedup_by(|a, b| a.mount == b.mount);
    out.truncate(4);
    out
}

fn is_pseudo_fs(fs: &str) -> bool {
    let fs = fs.to_ascii_lowercase();
    fs.starts_with("cgroup")
        || matches!(
            fs.as_str(),
            "tmpfs"
                | "devtmpfs"
                | "squashfs"
                | "proc"
                | "sysfs"
                | "devpts"
                | "ramfs"
                | "mqueue"
                | "debugfs"
                | "tracefs"
                | "securityfs"
                | "pstore"
                | "bpf"
                | "autofs"
                | "nsfs"
                | "fusectl"
                | "fuse.gvfsd-fuse"
                | "fuse.portal"
        )
}

/// 人类可读的容量：`512 B` / `1.5 KB` / `468.1 GB`。
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_is_human_readable() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(15 * 1024 * 1024 * 1024), "15.0 GB");
        assert_eq!(format_bytes(1024 * 1024 * 1024 * 1024), "1.0 TB");
    }

    #[test]
    fn pseudo_filesystems_are_filtered() {
        assert!(is_pseudo_fs("tmpfs"));
        assert!(is_pseudo_fs("cgroup2"));
        assert!(is_pseudo_fs("squashfs"));
        assert!(!is_pseudo_fs("ext4"));
        assert!(!is_pseudo_fs("btrfs"));
    }

    /// 本机采集必须总能给出可展示的值（字段为空时 UI 会显示空白）。
    #[test]
    fn gather_fills_the_required_fields() {
        let info = SystemInfo::gather();
        assert!(!info.os.trim().is_empty());
        assert!(!info.cpu.trim().is_empty());
        assert!(!info.memory_summary().is_empty());
        assert!(!info.storage_summary().is_empty());
    }
}
