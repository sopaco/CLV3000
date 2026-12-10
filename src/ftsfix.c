/*
 * clamonacc 的 glibc >= 2.44 兼容垫片（LD_PRELOAD）。
 *
 * 背景：clamonacc 的 DDD（动态目录树）用 fts 遍历监听目录，再靠
 * `fts_children()` 返回的 `fts_info == FTS_D` 判断"这个孩子是目录"，把父子
 * 关系写进自己的哈希表。glibc 2.44 起 `fts_children()` 对未显式 stat 的孩子
 * 返回 `FTS_NSOK`（11）而不是 `FTS_D`（1），但 `fts_statp` 仍然指向有效的
 * `struct stat`。后果（已在本机用 clamonacc 1.5.4 复现）：
 *
 *   - `onas_ht_add_hierarchy()` 只把目录节点本身写进哈希，不建立父子链；
 *   - 之后 `onas_ddd_watch()` 从监听根递归时看不到任何子目录，**只给根目录
 *     挂了 fanotify/inotify 标记**，已存在的子目录全部漏保护；
 *   - `onas_ht_rm_hierarchy()`（`OnAccessExcludePath` / `--exclude-list` 走的
 *     路径）找不到父子链，报 `can't exclude` 后 `return NULL`，**整个 DDD
 *     线程在启动阶段直接退出**，systemd 却仍显示 active —— 实时防护静默死亡。
 *
 * 上游问题：ClamAV issue #1947；修复 PR #1919 尚未合并进 1.5.x。发行版
 * （Ubuntu 26.04 / ClamAV 1.5.4）里的 clamonacc 因此在本机完全不可用。
 *
 * 修法：进程内 interpose `fts64_children()`（Ubuntu/Debian 的 clamonacc 用
 * LFS 版 fts，`nm -D /usr/sbin/clamonacc` 可见 `fts64_children@GLIBC_2.23`），
 * 把"stat 显示是目录的 FTS_NSOK 孩子"恢复成 FTS_D。只改目录；普通文件保持
 * FTS_NSOK，调用方原本就只认 FTS_D，行为不变。
 *
 * 为什么不用别的绕法：
 *   - 把每个子目录都塞进 `--watch-list` 没用：include 循环看到路径已在哈希里
 *     就跳过 `onas_ht_add_hierarchy()`，父子链仍然建不起来；
 *   - `OnAccessDisableDDD yes` 只能逐个目录非递归挂标记，新建目录失去动态
 *     覆盖，且 `--exclude-list` 语义完全不同；
 *   - 改系统 `/usr/sbin/clamonacc` 会与包管理器冲突，也不能随应用升级。
 * 垫片只影响 clamonacc 自己的 fts 调用（其它进程不加载它），升级 ClamAV 后
 * 即使上游修好了也仍然是无害的幂等修正。
 *
 * 构建：`build.rs` 用系统 cc 编成 `libclv3000_ftsfix.so` 并 embed 进应用，
 * 由安装脚本写到 root 拥有的 `/usr/lib/clv3000/`，systemd unit 通过
 * `Environment=LD_PRELOAD=...` 加载。非 systemd 的 pkexec 回退路径不加载它：
 * 那是用户可写的路径，root 进程 LD_PRELOAD 用户文件等于提权。
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <dlfcn.h>
#include <fts.h>
#include <stddef.h>
#include <sys/stat.h>

typedef FTSENT64 *(*fts64_children_fn)(FTS64 *, int);

static fts64_children_fn real_fts64_children;

FTSENT64 *fts64_children(FTS64 *ftsp, int options)
{
    if (real_fts64_children == NULL) {
        real_fts64_children =
            (fts64_children_fn)dlsym(RTLD_NEXT, "fts64_children");
        if (real_fts64_children == NULL) {
            return NULL;
        }
    }

    FTSENT64 *head = real_fts64_children(ftsp, options);

    for (FTSENT64 *entry = head; entry != NULL; entry = entry->fts_link) {
        /* 只修正"有 stat 结果且确实是目录"的项；statp 为空说明调用方用了
         * FTS_NOSTAT，那种情况下不越过 fts 的约定去猜类型。 */
        if (entry->fts_info == FTS_NSOK && entry->fts_statp != NULL &&
            S_ISDIR(entry->fts_statp->st_mode)) {
            entry->fts_info = FTS_D;
        }
    }

    return head;
}
