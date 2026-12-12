//! `src/ftsfix.c` 的行为回归测试。
//!
//! 垫片是给 clamonacc 用的 LD_PRELOAD 库，本身没有 Rust 接口，所以这里在测试
//! 里用系统 cc 现场编译它和一个小 C 驱动，然后对比"不加载垫片 / 加载垫片"两种
//! 情况下的 `fts_read()` 遍历结果。要守住的两条不变量：
//!
//! 1. **遍历必须与上游完全一致**：`fts_read()` 的每个条目（info/level/path）
//!    一字不差。曾经的实现只把 `fts_children()` 的 `fts_info` 改成 `FTS_D` 却
//!    不还原，glibc 把它当成自己的状态位，整个子树（含普通文件）被跳过 ——
//!    clamonacc 的 `could not add element to hash table` / `EINVAL` / 只保护
//!    根目录这些线上症状都由此而来。
//! 2. **子目录必须被提升成 `FTS_D`**，且文件名不能被截断（`FTSENT.fts_name`
//!    是内联的 `char[1]`，浅拷贝链表会截断名字，所以垫片只改 `fts_info`、
//!    下一次 `fts_read()` 前还原）。
//!
//! 没有 cc 的环境（或非 Linux）直接跳过：与 `build.rs` 的降级策略一致。

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const HARNESS: &str = r#"
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fts.h>
#include <sys/stat.h>

static void dump_tree(FTS *ftsp, const char *tag)
{
    FTSENT *e;
    while ((e = fts_read(ftsp)) != NULL) {
        printf("%sR %d %d %s\n", tag, e->fts_info, e->fts_level, e->fts_path);
        if (e->fts_info == FTS_D) {
            FTSENT *c = fts_children(ftsp, 0);
            for (; c != NULL; c = c->fts_link) {
                int isdir = (c->fts_statp != NULL && S_ISDIR(c->fts_statp->st_mode));
                /* 名字单独打印：垫片若浅拷贝 FTSENT，内联的 fts_name 会被截断。 */
                printf("%sC %d %d %s\t%s\n", tag, c->fts_info, isdir,
                       c->fts_name != NULL ? c->fts_name : "-",
                       c->fts_path != NULL ? c->fts_path : "-");
            }
        }
    }
}

static FTS *open_one(const char *path)
{
    char *paths[2] = { (char *)path, NULL };
    FTS *ftsp = fts_open(paths, FTS_PHYSICAL | FTS_XDEV, NULL);
    if (ftsp == NULL) {
        perror("fts_open");
        exit(2);
    }
    return ftsp;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: harness walk <dir> | harness multi <dirA> <dirB>\n");
        return 2;
    }
    if (strcmp(argv[1], "walk") == 0) {
        FTS *ftsp = open_one(argv[2]);
        dump_tree(ftsp, "");
        fts_close(ftsp);
        return 0;
    }
    if (strcmp(argv[1], "multi") == 0 && argc >= 4) {
        /* 两个句柄交错：各自的"待还原"记录不能串台。 */
        FTS *a = open_one(argv[2]);
        FTS *b = open_one(argv[3]);
        fts_children(a, 0);
        fts_children(b, 0);
        dump_tree(a, "A");
        dump_tree(b, "B");
        fts_close(a);
        fts_close(b);
        return 0;
    }
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "clv3000-ftsfix-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cc() -> String {
    std::env::var("CC").unwrap_or_else(|_| "cc".to_string())
}

fn write_tree(root: &Path) {
    for dir in ["a/b/c", "d/e"] {
        fs::create_dir_all(root.join(dir)).expect("create tree dir");
    }
    for file in ["a/file1", "d/file2", "d/e/file3"] {
        fs::write(root.join(file), b"x").expect("create tree file");
    }
}

/// 编译垫片与驱动。返回 `None` 表示本机没有可用的 cc，调用方跳过测试。
fn build_artifacts(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let shim_src = manifest.join("src/ftsfix.c");
    let harness_src = dir.join("harness.c");
    let shim = dir.join("libclv3000_ftsfix.so");
    let harness = dir.join("harness");
    fs::write(&harness_src, HARNESS).expect("write harness source");

    let shim_ok = Command::new(cc())
        .args(["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-o"])
        .arg(&shim)
        .arg(&shim_src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !shim_ok {
        return None;
    }

    let harness_ok = Command::new(cc())
        .args(["-O0", "-o"])
        .arg(&harness)
        .arg(&harness_src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !harness_ok {
        return None;
    }

    Some((shim, harness))
}

fn run(harness: &Path, shim: Option<&Path>, args: &[&str]) -> String {
    let mut cmd = Command::new(harness);
    cmd.args(args);
    if let Some(shim) = shim {
        cmd.env("LD_PRELOAD", shim);
    } else {
        cmd.env_remove("LD_PRELOAD");
    }
    let out = cmd.output().expect("run fts harness");
    assert!(
        out.status.success(),
        "harness failed ({args:?}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("harness output is utf-8")
}

fn read_lines(out: &str, tag: &str) -> Vec<String> {
    out.lines()
        .filter(|l| l.starts_with(tag) && l[tag.len()..].starts_with('R'))
        .map(str::to_string)
        .collect()
}

fn child_lines(out: &str, tag: &str) -> Vec<String> {
    out.lines()
        .filter(|l| l.starts_with(tag) && l[tag.len()..].starts_with('C'))
        .map(str::to_string)
        .collect()
}

/// `C <info> <isdir> <name>\t<path>` -> (info, isdir, name, path)
fn parse_child(line: &str, tag: &str) -> (i32, bool, String, String) {
    let rest = &line[tag.len() + 2..];
    let mut parts = rest.splitn(3, ' ');
    let info: i32 = parts.next().unwrap().parse().unwrap();
    let isdir = parts.next().unwrap() == "1";
    let tail = parts.next().unwrap();
    let (name, path) = tail.split_once('\t').unwrap();
    (info, isdir, name.to_string(), path.to_string())
}

#[test]
fn shim_preserves_traversal_and_promotes_directory_children() {
    let dir = TempDir::new("walk");
    let Some((shim, harness)) = build_artifacts(dir.path()) else {
        eprintln!("skipping: no working C compiler");
        return;
    };
    let tree = dir.path().join("tree");
    write_tree(&tree);
    let tree_arg = tree.to_str().unwrap();

    let plain = run(&harness, None, &["walk", tree_arg]);
    let patched = run(&harness, Some(&shim), &["walk", tree_arg]);

    // 1. 遍历必须与上游一致。曾经的"就地改 FTS_D 不还原"让 a/b 整个子树消失。
    assert_eq!(
        read_lines(&plain, ""),
        read_lines(&patched, ""),
        "shim changed fts_read traversal\nplain:\n{plain}\npatched:\n{patched}"
    );

    // 2. 文件名/父路径不能变（浅拷贝 FTSENT 会截断内联的 fts_name）。
    let plain_children = child_lines(&plain, "");
    let patched_children = child_lines(&patched, "");
    assert_eq!(
        plain_children.len(),
        patched_children.len(),
        "shim changed the number of children\nplain:\n{plain}\npatched:\n{patched}"
    );
    for (p, q) in plain_children.iter().zip(&patched_children) {
        assert_eq!(
            parse_child(p, "").2,
            parse_child(q, "").2,
            "child name changed: {p} vs {q}"
        );
    }

    // 3. 目录孩子的 fts_info 必须是 FTS_D(1)。glibc < 2.44 本来就是这个值，
    //    2.44+ 上游给 FTS_NSOK(11)，垫片的职责就是把它补回来。
    //    顺带守住 fts_name 未被截断：名字来自 FTSENT 内联的 char[1]，
    //    浅拷贝链表的实现会在这里露馅（名字变空或只剩首字节）。
    let mut promoted = 0;
    let mut long_names = 0;
    for line in &patched_children {
        let (info, isdir, name, path) = parse_child(line, "");
        assert!(!name.is_empty(), "child has empty name: {line}");
        assert!(!path.is_empty(), "child has empty path: {line}");
        assert!(!name.contains(' '), "child name looks truncated: {line}");
        assert!(!name.contains('\0'), "child name looks truncated: {line}");
        if name.len() > 1 {
            long_names += 1;
        }
        if isdir {
            assert_eq!(info, 1, "directory child not promoted: {line}");
            promoted += 1;
        }
    }
    assert!(
        long_names > 0,
        "all child names are 1 byte — fts_name was truncated\n{patched}"
    );
    assert!(
        promoted >= 4,
        "expected at least 4 directory children, got {promoted}"
    );
}

#[test]
fn shim_keeps_per_handle_state_when_two_trees_interleave() {
    let dir = TempDir::new("multi");
    let Some((shim, harness)) = build_artifacts(dir.path()) else {
        eprintln!("skipping: no working C compiler");
        return;
    };
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    write_tree(&left);
    write_tree(&right);
    let left_arg = left.to_str().unwrap();
    let right_arg = right.to_str().unwrap();

    let args = ["multi", left_arg, right_arg];
    let plain = run(&harness, None, &args);
    let patched = run(&harness, Some(&shim), &args);

    // 两个句柄交错时，"待还原"的记录必须按句柄隔离：任一子树都不能被剪枝。
    for tag in ["A", "B"] {
        assert_eq!(
            read_lines(&plain, tag),
            read_lines(&patched, tag),
            "shim changed traversal of handle {tag}\nplain:\n{plain}\npatched:\n{patched}"
        );
    }

    let patched_a = child_lines(&patched, "A");
    assert!(
        !patched_a.is_empty(),
        "handle A produced no children\n{patched}"
    );
    for line in &patched_a {
        let (info, isdir, _, _) = parse_child(line, "A");
        if isdir {
            assert_eq!(info, 1, "directory child not promoted: {line}");
        }
    }
}
