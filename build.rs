//! 构建期注入自防护基线用的构建标识。
//!
//! 项目尚未发布，不再保留旧的 clamonacc fts 兼容垫片：实时监控已经改成
//! 自己的 `clv3000-agent --rtwatch` 引擎，不再经过 glibc fts。

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // 自防护清单用构建标识判断"是不是同一次安装的二进制/unit"。只写版本号 +
    // debug/release 时，同版本重新打包（发行版重建、切换编译参数）会被误报成
    // "二进制被外部篡改"；带上 git 提交号后，同一代码的重新构建仍会刷新基线，
    // 而代码确实变了的情况也能如实区分。没有 .git（源码 tarball）时退化为
    // "unknown"。
    emit_build_commit();
}

/// 把当前 git 提交号写进 `CLV3000_BUILD_COMMIT`，供 `selfprotect::build_id`
/// 使用。读不到 git（tarball/无 .git）时输出 `unknown`，不影响构建。
fn emit_build_commit() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let git_dir = manifest_dir.join(".git");
    // HEAD/分支引用的变化都要触发重新编译：否则同一个 release 构建目录切分支
    // 后仍沿用旧提交号。非 git 源码树（tarball）不打印，避免每次构建都重跑。
    if git_dir.join("HEAD").is_file() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }
    if git_dir.join("refs").is_dir() {
        println!("cargo:rerun-if-changed=.git/refs");
    }
    if git_dir.join("packed-refs").is_file() {
        println!("cargo:rerun-if-changed=.git/packed-refs");
    }
    let commit = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(&manifest_dir)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=CLV3000_BUILD_COMMIT={commit}");
}
