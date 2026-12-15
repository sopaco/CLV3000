//! 只读系统规格采集（About 页展示用）。基于 `sysinfo`，Windows / macOS 通用。
//!
//! 采集会触发磁盘/CPU 探测，耗时在毫秒级；About 页用 `cached()` 只采一次。

use std::sync::OnceLock;
use sysinfo::{Disks, System};

pub struct SystemInfo {
    pub os: String,
    pub cpu: String,
    memory: String,
    storage: String,
}

impl SystemInfo {
    pub fn gather() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();

        let os = match (System::long_os_version(), System::kernel_version()) {
            (Some(os), Some(kernel)) => format!("{os} (kernel {kernel})"),
            (Some(os), None) => os,
            (None, Some(kernel)) => format!("Unknown (kernel {kernel})"),
            (None, None) => "Unknown".to_string(),
        };
        let cpu = sys
            .cpus()
            .first()
            .map(|cpu| {
                let brand = cpu.brand().trim();
                let count = sys.cpus().len();
                if brand.is_empty() {
                    format!("{count} logical cores")
                } else {
                    format!("{brand} ({count} logical cores)")
                }
            })
            .unwrap_or_else(|| "Unknown".to_string());

        let total = sys.total_memory();
        let used = sys.used_memory();
        let memory = format!(
            "{} total, {} in use",
            format_bytes(total),
            format_bytes(used)
        );

        let disks = Disks::new_with_refreshed_list();
        let mut lines: Vec<String> = Vec::new();
        for disk in disks.list() {
            let total = disk.total_space();
            if total == 0 {
                continue;
            }
            let free = disk.available_space();
            let mount = disk.mount_point().display();
            let name = disk.name().to_string_lossy();
            let mount = mount.to_string();
            let label = if name.trim().is_empty() || mount.contains(&*name) {
                mount
            } else {
                format!("{mount} ({name})")
            };
            lines.push(format!(
                "{label}: {} free of {}",
                format_bytes(free),
                format_bytes(total)
            ));
        }
        let storage = if lines.is_empty() {
            "No mounted volumes reported".to_string()
        } else {
            lines.join("\n")
        };

        Self {
            os,
            cpu,
            memory,
            storage,
        }
    }

    pub fn cached() -> &'static Self {
        static CACHE: OnceLock<SystemInfo> = OnceLock::new();
        CACHE.get_or_init(Self::gather)
    }

    pub fn memory_summary(&self) -> String {
        self.memory.clone()
    }

    pub fn storage_summary(&self) -> String {
        self.storage.clone()
    }
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.1} GB", value / GIB)
    } else if value >= MIB {
        format!("{:.0} MB", value / MIB)
    } else {
        format!("{bytes} B")
    }
}
