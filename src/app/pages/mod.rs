//! 业务页面的渲染入口。

mod ai_audit;
mod dashboard;
mod history;
mod scan;
mod virus_db;

pub(in crate::app) use ai_audit::ai_audit_page;
pub(in crate::app) use dashboard::dashboard_page;
pub(in crate::app) use history::history_page;
pub(in crate::app) use scan::{full_scan_page, quick_scan_page};
pub(in crate::app) use virus_db::virus_db_page;
