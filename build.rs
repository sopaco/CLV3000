//! 构建期把 `src/ftsfix.c` 编成 clamonacc 的 LD_PRELOAD 垫片。
//!
//! 见 `src/ftsfix.c` 顶部注释：glibc >= 2.44 改了 `fts_children()` 的
//! `fts_info` 语义，会让 clamonacc 的目录树（以及排除清单）失效。垫片是纯 C
//! 的 ABI 修正，只能构建期产出。这里不引入 `cc` crate：直接用系统编译器，
//! 失败时降级（不设 `has_ftsfix`），应用仍然可用，只是实时监控回到上游的
//! 破损行为。

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/ftsfix.c");
    println!("cargo:rerun-if-changed=build.rs");
    // 自定义 cfg 需要显式声明，否则 Rust 2024 的 check-cfg 会告警。
    println!("cargo:rustc-check-cfg=cfg(has_ftsfix)");

    // clamonacc / fts / LD_PRELOAD 都只存在于 Linux；其它平台直接不产出垫片。
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let source = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("src/ftsfix.c");
    let library = out_dir.join("libclv3000_ftsfix.so");

    // 尊重 CC；默认 cc。垫片和主程序一样是**本机架构**原生产物（.deb 也是
    // 本机打包），因此这里不做交叉编译的特殊处理。
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let built = Command::new(&compiler)
        .args(["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-o"])
        .arg(&library)
        .arg(&source)
        .status();

    match built {
        Ok(status) if status.success() => {
            println!("cargo:rustc-cfg=has_ftsfix");
        }
        _ => {
            println!(
                "cargo:warning=could not build the clamonacc fts compatibility shim (cc failed); \
                 real-time protection will use ClamAV's unpatched directory handling"
            );
            // 让 OUT_DIR 里始终有这个文件，避免下游 `include_bytes!` 路径不存在
            // （未启用 `has_ftsfix` 时并不会 include 它）。
            let _ = std::fs::write(&library, b"");
        }
    }
}
