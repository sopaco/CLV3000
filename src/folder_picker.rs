//! 原生「选择文件 / 文件夹」对话框：设置页的 `+` 按钮与扫描页的「Scan a file
//! or folder」用它挑路径。
//!
//! 不引入 GTK/Qt 绑定（那会给一个本就很小的桌面工具加一堆系统依赖），而是调用
//! 桌面上几乎必然存在的对话框工具：
//! - GNOME/XFCE/Cinnamon：`zenity`
//! - KDE：`kdialog`
//!
//! 调用是阻塞的（用户在对话框里可能停很久），所以永远在后台线程里跑，结果用
//! channel 送回 UI；没有可用工具时返回明确的错误，调用方据此退回手输对话框。

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};

/// 选择器允许挑什么。zenity/kdialog 的文件与目录对话框是两个不同开关，
/// 所以调用方要分别提供「选文件」「选文件夹」两个入口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickKind {
    File,
    Folder,
}

/// 当前桌面是否有可用的原生选择器。
pub fn available() -> bool {
    tool().is_some()
}

/// 后台打开**文件夹**选择器（设置页路径列表的既有用法）。
pub fn spawn(initial: Option<PathBuf>) -> Receiver<Result<Option<PathBuf>, String>> {
    spawn_kind(PickKind::Folder, initial)
}

/// 后台打开选择器，返回接收端：`Ok(Some(path))` = 选中，`Ok(None)` = 取消，
/// `Err(msg)` = 打不开。
pub fn spawn_kind(
    kind: PickKind,
    initial: Option<PathBuf>,
) -> Receiver<Result<Option<PathBuf>, String>> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let result = run(kind, initial.as_deref());
        let _ = tx.send(result);
    });
    rx
}

fn tool() -> Option<&'static str> {
    ["zenity", "kdialog"]
        .into_iter()
        .find(|name| crate::paths::command_exists(name))
}

fn run(kind: PickKind, initial: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let tool = tool()
        .ok_or_else(|| "No native picker found (install zenity or kdialog).".to_string())?;
    let mut cmd = std::process::Command::new(tool);
    match tool {
        "zenity" => {
            cmd.arg("--file-selection").arg(match kind {
                PickKind::File => "--title=Select a file",
                PickKind::Folder => "--title=Select a folder",
            });
            if kind == PickKind::Folder {
                cmd.arg("--directory");
            }
            if let Some(dir) = initial {
                if kind == PickKind::Folder {
                    cmd.arg(format!("--filename={}/", dir.display()));
                } else {
                    cmd.arg(format!("--filename={}", dir.display()));
                }
            }
        }
        _ => match kind {
            PickKind::File => {
                cmd.arg("--getopenfilename");
                cmd.arg(initial.unwrap_or(Path::new(".")));
            }
            PickKind::Folder => {
                cmd.arg("--getexistingdirectory");
                cmd.arg(initial.unwrap_or(Path::new(".")));
            }
        },
    }

    let out = cmd
        .output()
        .map_err(|e| format!("Failed to open folder picker: {e}"))?;
    if !out.status.success() {
        // 用户按 Cancel / 关窗：不是错误，静默返回。
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_matches_tool_detection() {
        assert_eq!(available(), tool().is_some());
    }
}
