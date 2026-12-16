//! 真实推理点联调测试（默认忽略，不参与 `cargo test`）。
//!
//! 运行方式：
//! ```bash
//! CLV3000_AI_URL=... CLV3000_AI_K=... CLV3000_AI_MODELNAME=... \
//!   cargo test -p clv3000-security-use --test live_audit -- --ignored --nocapture
//! ```

use clv3000_security_use::{
    AiEngineConfig, AuditEnvironment, AuditOptions, ProgressFn, probe_blocking, run_blocking,
};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

fn env_config() -> AiEngineConfig {
    AiEngineConfig {
        base_url: std::env::var("CLV3000_AI_URL").expect("CLV3000_AI_URL"),
        api_key: std::env::var("CLV3000_AI_K").expect("CLV3000_AI_K"),
        model: std::env::var("CLV3000_AI_MODELNAME").expect("CLV3000_AI_MODELNAME"),
    }
}

#[test]
#[ignore = "requires a real OpenAI-compatible endpoint in CLV3000_AI_* env vars"]
fn probe_reaches_the_endpoint() {
    let message = probe_blocking(env_config(), 30).expect("probe failed");
    println!("probe: {message}");
}

#[test]
#[ignore = "requires a real OpenAI-compatible endpoint in CLV3000_AI_* env vars"]
fn live_audit_produces_a_report() {
    let progress: ProgressFn = Arc::new(|event| {
        eprintln!(
            "[progress] {} {} (calls={})",
            event.phase, event.message, event.tool_calls
        );
    });
    let report = run_blocking(
        env_config(),
        AuditEnvironment {
            os: std::fs::read_to_string("/etc/os-release")
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find(|line| line.starts_with("PRETTY_NAME="))
                        .map(str::to_string)
                })
                .unwrap_or_default(),
            kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim()
                .to_string(),
            hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_default()
                .trim()
                .to_string(),
            current_user: std::env::var("USER").unwrap_or_default(),
            clamav_engine: None,
            clamav_db: None,
            clamav_db_age: None,
            last_scan: None,
            ignored_paths: Vec::new(),
            quarantined_paths: Vec::new(),
            recent_realtime: Vec::new(),
            integrity_alerts: Vec::new(),
        },
        AuditOptions {
            max_tool_calls: 50,
            timeout_secs: 600,
            max_findings: 20,
            scan_file: None,
            cancelled: Arc::new(AtomicBool::new(false)),
        },
        progress,
    );
    println!("--- report ---");
    println!("status: {:?}", report.status);
    println!("model: {}", report.model);
    println!("tool_calls: {}", report.tool_calls);
    println!("elapsed: {:.1}s", report.elapsed_secs);
    println!("summary: {}", report.summary);
    for finding in &report.findings {
        println!(
            "[{:?}] {} — {} / action={:?} / paths={:?}",
            finding.severity,
            finding.category.label(),
            finding.title,
            finding.action,
            finding.paths
        );
        for evidence in &finding.evidence {
            println!("    evidence: {evidence}");
        }
    }
    if let Some(error) = &report.error {
        println!("error: {error}");
    }
    assert!(
        report.status == clv3000_security_use::AuditStatus::Completed,
        "audit did not complete: {report:?}"
    );
}
