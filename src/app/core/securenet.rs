//! SecureNet 页面的跨帧状态。
//!
//! 开关/级别**不落盘**：每次进入页面或改完 DNS 都重新读 `/etc/resolv.conf`。
//! 这里只保存一次提权操作的进度、最近一次结果和用户在手动的兜底命令。

use crate::securenet::{self, DnsStatus, Preset, Snapshot};
use std::path::Path;
use std::sync::mpsc::Receiver;

/// 一次操作的结果提示。`error=true` 用警示色，否则用成功色。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecureNetMessage {
    pub error: bool,
    pub text: String,
}

impl SecureNetMessage {
    fn info(text: impl Into<String>) -> Self {
        Self {
            error: false,
            text: text.into(),
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            error: true,
            text: text.into(),
        }
    }
}

pub(crate) struct SecureNetState {
    pub(crate) snapshot: Snapshot,
    /// 提权命令正在跑（例如等 polkit 密码框）。
    pub(crate) busy: bool,
    pub(crate) message: Option<SecureNetMessage>,
    /// 没有 pkexec 时给用户复制到终端执行的命令。
    pub(crate) manual_command: Option<String>,
    /// 页面刚点下的选择：由 `AppCore` 的帧逻辑统一执行（UI 渲染不 spawn）。
    pub(crate) requested: Option<Option<Preset>>,
    rx: Option<Receiver<Result<(), String>>>,
}

impl Default for SecureNetState {
    fn default() -> Self {
        Self {
            snapshot: Snapshot::default(),
            busy: false,
            message: None,
            manual_command: None,
            requested: None,
            rx: None,
        }
    }
}

impl SecureNetState {
    pub(crate) fn new() -> Self {
        let mut state = Self::default();
        state.refresh();
        state
    }

    /// 从系统配置重新读取真实状态。进入 SecureNet 页、或一次修改完成后调用。
    pub(crate) fn refresh(&mut self) {
        self.snapshot = securenet::read_snapshot(Path::new(securenet::DEFAULT_RESOLV_CONF));
    }

    /// 页面把点击转成一次待执行请求；忙碌时忽略，避免连点起多个 pkexec。
    pub(crate) fn request(&mut self, level: Option<Preset>) {
        if !self.busy {
            self.requested = Some(level);
        }
    }

    /// 推进一次提权操作。返回需要弹 Toast 的文本。
    pub(crate) fn poll(&mut self) -> Option<String> {
        let mut toast = None;

        if let Some(rx) = self.rx.take() {
            match rx.try_recv() {
                Ok(result) => {
                    self.busy = false;
                    match result {
                        Ok(()) => {
                            self.manual_command = None;
                            self.message =
                                Some(SecureNetMessage::info("SecureNet settings updated."));
                            toast = Some("SecureNet settings updated".to_string());
                            // 以系统实际内容为准，不假设写入一定成功。
                            self.refresh();
                        }
                        Err(err) => {
                            self.message = Some(SecureNetMessage::error(err));
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.busy = false;
                    self.message =
                        Some(SecureNetMessage::error("DNS helper stopped unexpectedly."));
                }
            }
        }

        if !self.busy
            && let Some(level) = self.requested.take()
        {
            self.start(level);
        }
        toast
    }

    fn start(&mut self, level: Option<Preset>) {
        let path = Path::new(securenet::DEFAULT_RESOLV_CONF);
        let original = std::fs::read_to_string(path).ok();
        let privilege = securenet::Privilege::detect();
        let plan = match level {
            Some(preset) => securenet::apply_plan(path, original.as_deref(), preset, &privilege),
            None => securenet::disable_plan(path, &privilege),
        };

        let plan = match plan {
            Ok(plan) => plan,
            Err(err) => {
                // 没有 pkexec：把可复制的命令留在页面里，别只给一条报错。
                self.manual_command = Some(match level {
                    Some(preset) => securenet::manual_apply_command(
                        path,
                        original.as_deref().unwrap_or(""),
                        preset,
                    ),
                    None => securenet::manual_disable_command(path),
                });
                self.message = Some(SecureNetMessage::error(if privilege.can_elevate() {
                    err
                } else {
                    "Administrator privileges are required. Run the command below in a terminal."
                        .to_string()
                }));
                return;
            }
        };

        let (tx, rx) = std::sync::mpsc::channel();
        self.rx = Some(rx);
        self.busy = true;
        self.manual_command = None;
        self.message = Some(SecureNetMessage::info("Applying DNS changes…"));
        std::thread::spawn(move || {
            let result = securenet::run_plan(plan);
            let _ = tx.send(result);
            // 后台线程完成时唤醒窗口，即使 egui 已进入空闲睡眠。
            crate::wakeup::wake();
        });
    }
}

/// 状态行文案：关闭 / 已启用某级别 / 读取失败。
pub(crate) fn status_headline(status: &DnsStatus) -> String {
    match status {
        DnsStatus::Active { preset, .. } => format!("SecureNet is on — {}", preset.label()),
        DnsStatus::Disabled { .. } => "SecureNet is off".to_string(),
        DnsStatus::Mixed { .. } => "SecureNet is partially applied".to_string(),
        DnsStatus::Unknown { .. } => "Could not read DNS settings".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_headline_names_the_active_level() {
        let status = DnsStatus::Active {
            preset: Preset::Daily,
            nameservers: vec![Preset::Daily.nameserver().to_string()],
        };
        assert!(status_headline(&status).contains(Preset::Daily.label()));
        assert_eq!(
            status_headline(&DnsStatus::Disabled {
                nameservers: Vec::new()
            }),
            "SecureNet is off"
        );
        assert_eq!(
            status_headline(&DnsStatus::Mixed {
                nameservers: vec!["8.8.8.8".to_string()]
            }),
            "SecureNet is partially applied"
        );
        assert_eq!(
            status_headline(&DnsStatus::Unknown {
                message: "permission denied".to_string()
            }),
            "Could not read DNS settings"
        );
    }

    #[test]
    fn request_is_ignored_while_busy() {
        let mut state = SecureNetState {
            busy: true,
            ..SecureNetState::default()
        };
        state.request(Some(Preset::Fast));
        assert!(state.requested.is_none());
    }

    #[test]
    fn default_state_does_not_pretend_to_be_off() {
        // 还没读过系统配置时不能显示 "off"：那会让用户误以为保护已经确认关闭。
        assert!(matches!(
            SecureNetState::default().snapshot.status,
            DnsStatus::Unknown { .. }
        ));
    }

    #[test]
    fn missing_pkexec_leaves_a_manual_command() {
        // 直接调用 start 会用真实 Privilege；这里只验证纯计划构建路径，
        // 避免测试机是否装了 pkexec 影响结果。
        let original = Some("nameserver 8.8.8.8\n");
        let privilege = securenet::Privilege {
            is_root: false,
            pkexec: None,
        };
        let err = securenet::apply_plan(
            Path::new("/tmp/clv3000-resolv.conf"),
            original,
            Preset::Fast,
            &privilege,
        )
        .expect_err("没有提权手段应失败");
        assert!(err.contains("sudo tee"));
    }
}
