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
 * 把"stat 显示是目录的 FTS_NSOK 孩子"临时改成 FTS_D，并在**下一次
 * `fts64_read()` / `fts64_set()` / `fts64_close()` 之前把它们改回 FTS_NSOK**。
 * 只改目录；普通文件保持 FTS_NSOK，调用方原本就只认 FTS_D，行为不变。
 *
 * 为什么必须"改回去"（这也是本文件曾经写错的地方）：
 *   glibc 的 `fts_read()` 与 `fts_children()` 共用同一批 `FTSENT64` 结构，
 *   `fts_info` 同时是 fts 自己的状态位。如果只把孩子的 `fts_info` 改成
 *   `FTS_D` 而不还原，`fts_read()` 会认为该子树"已处理"，**直接跳过整段
 *   内容**——连文件带子目录一起漏掉。实测（同一棵 a/b/c 目录树）：不还原时
 *   `fts_read()` 在根的直接子目录之后立刻返回 FTS_DP，`a/b`、`a/b/c` 及两级
 *   下的文件全部不出现在遍历里；这正是 clamonacc 日志里
 *   `could not add element to hash table for <深层目录>` / `issue when adding
 *   watch` / 整棵监听根 `EINVAL` 的来源。更糟的是跨线程改写 glibc 内部结构
 *   属于未定义行为，本机 12-11 有两次 `_usr_sbin_clamonacc` SIGSEGV core dump。
 *   还原之后 `fts_read()` 面对的就是未打垫片时的状态，遍历与上游完全一致。
 *
 *   另一个看似更直观的写法——把 `fts_children()` 的链表浅拷贝一份再改副本
 *   ——同样不可行：`FTSENT64.fts_name` 是内联的 `char[1]`，浅拷贝会截断文件
 *   名，且 `fts_path` / `fts_statp` 仍指向 glibc 的缓冲区，调用方一旦在
 *   `fts_read()` 之后使用就悬空。改完还原不产生任何新结构，也就没有这类风险。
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
 *
 * ─── 第二个修正：不要对每次 read() 重扫整个文件 ──────────────────────
 *
 * `OnAccessPrevention yes` 时 clamonacc 给 fanotify mark 的掩码是
 * `FAN_ACCESS_PERM | FAN_OPEN_PERM`（见 ClamAV `clamonacc/fanotif/fanotif.c`
 * 的 `onas_setup_fanotif()`）。内核因此对**每一次 read()** 都发一个权限
 * 事件，clamonacc 每次都会把整个文件重新交给 clamd 扫一遍：
 *
 *   - 读 8MB 文件一次：扫描 1 次，约 6s；
 *   - 同一个文件按 128KB 分 64 次读：排 64 次队、每次全量重扫，>2 分钟；
 *   - 复制 38MB 文件（文件管理器按 128KB 读）≈ 300 次全量重扫。
 *
 * 这就是"实时监控开着时 copy 极慢、进度条停在 37%、剩余 92 小时"的原因：
 * 不是扫描慢，而是 O(读取次数 × 全量扫描时间) 的二次方开销，且 prevention
 * 让每一次 read() 都等自己的扫描结果。
 *
 * 修法：在 `fanotify_mark` 的掩码里去掉 `FAN_ACCESS` / `FAN_ACCESS_PERM`，
 * 保留 `FAN_OPEN(_PERM)`。语义变化很小、防护不降级：
 *   - `open()`（包括 `open(O_WRONLY)` 与 `execve` 前的打开）仍触发一次扫描，
 *     检出时仍是 `FAN_DENY`，进程拿不到文件；
 *   - 已经 `open()` 过的 fd 不再被反复扫描——而 FAN_ACCESS_PERM 本来也
 *     无法撤销已经返回给进程的 fd，重复扫描只会让正常读写排队；
 *   - 写入完成后的新文件仍由 `OnAccessExtraScanning`（inotify IN_CLOSE_WRITE）
 *     扫一次，下载/解压落地的内容不会漏掉。
 *
 * 这也是 ClamAV 上游 issue #1942 建议的方向（"仅监听 close-write + exec"），
 * 只是上游还没有对应的配置项。
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <dlfcn.h>
#include <errno.h>
#include <fts.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/fanotify.h>
#include <sys/stat.h>

typedef FTSENT64 *(*fts64_children_fn)(FTS64 *, int);
typedef FTSENT64 *(*fts64_read_fn)(FTS64 *);
typedef int (*fts64_set_fn)(FTS64 *, FTSENT64 *, int);
typedef int (*fts64_close_fn)(FTS64 *);

static fts64_children_fn real_fts64_children;
static fts64_read_fn real_fts64_read;
static fts64_set_fn real_fts64_set;
static fts64_close_fn real_fts64_close;

/* 每个 FTS 句柄一份"被我们临时改成 FTS_D 的项"的记录。clamonacc 的 DDD 只
 * 用一个句柄，但按句柄记录可以保证多句柄交错时也不会把 A 的表还原到 B 上。
 * `__thread`：fts 调用是线程局部的，不同线程的记录互不可见。 */
struct promoted {
    FTS64 *ftsp;
    FTSENT64 **ents;
    size_t len;
    size_t cap;
    struct promoted *next;
};

static __thread struct promoted *promoted_list;

static struct promoted *promoted_get(FTS64 *ftsp, int create)
{
    for (struct promoted *p = promoted_list; p != NULL; p = p->next) {
        if (p->ftsp == ftsp) {
            return p;
        }
    }
    if (!create) {
        return NULL;
    }
    struct promoted *p = calloc(1, sizeof *p);
    if (p == NULL) {
        return NULL;
    }
    p->ftsp = ftsp;
    p->next = promoted_list;
    promoted_list = p;
    return p;
}

static void promoted_release(struct promoted *p)
{
    if (p == NULL) {
        return;
    }
    /* 摘链后再释放，避免下一次 get 命中已释放的节点。 */
    struct promoted **pp = &promoted_list;
    while (*pp != NULL) {
        if (*pp == p) {
            *pp = p->next;
            break;
        }
        pp = &(*pp)->next;
    }
    free(p->ents);
    free(p);
}

/* 把临时提升成 FTS_D 的项还原成 FTS_NSOK。必须在 glibc 自己再次使用这些
 * 结构之前调用（即 fts64_read / fts64_children / fts64_close 的入口），否则
 * fts 状态机就会按"已访问过的目录"处理，导致子树被整个跳过。 */
static void promoted_restore(FTS64 *ftsp)
{
    struct promoted *p = promoted_get(ftsp, 0);
    if (p == NULL) {
        return;
    }
    for (size_t i = 0; i < p->len; i++) {
        /* 只还原我们改过的项：记录里只存 FTS_NSOK -> FTS_D 的目录。 */
        if (p->ents[i]->fts_info == FTS_D) {
            p->ents[i]->fts_info = FTS_NSOK;
        }
    }
    /* 还原后这些指针随时可能被 glibc 释放，不能再留着。 */
    promoted_release(p);
}

static int promoted_add(struct promoted *p, FTSENT64 *entry)
{
    if (p->len == p->cap) {
        size_t cap = (p->cap == 0) ? 16 : p->cap * 2;
        FTSENT64 **ents = realloc(p->ents, cap * sizeof *ents);
        if (ents == NULL) {
            return -1;
        }
        p->ents = ents;
        p->cap = cap;
    }
    p->ents[p->len++] = entry;
    return 0;
}

static int load_children(void)
{
    if (real_fts64_children == NULL) {
        real_fts64_children =
            (fts64_children_fn)dlsym(RTLD_NEXT, "fts64_children");
    }
    return real_fts64_children != NULL;
}

static int load_read(void)
{
    if (real_fts64_read == NULL) {
        real_fts64_read = (fts64_read_fn)dlsym(RTLD_NEXT, "fts64_read");
    }
    return real_fts64_read != NULL;
}

static int load_set(void)
{
    if (real_fts64_set == NULL) {
        real_fts64_set = (fts64_set_fn)dlsym(RTLD_NEXT, "fts64_set");
    }
    return real_fts64_set != NULL;
}

static int load_close(void)
{
    if (real_fts64_close == NULL) {
        real_fts64_close = (fts64_close_fn)dlsym(RTLD_NEXT, "fts64_close");
    }
    return real_fts64_close != NULL;
}

FTSENT64 *fts64_children(FTS64 *ftsp, int options)
{
    if (!load_children()) {
        return NULL;
    }

    /* 连续两次 children 调用时，先还原上一批，glibc 才敢复用那些结构。 */
    promoted_restore(ftsp);

    FTSENT64 *head = real_fts64_children(ftsp, options);
    if (head == NULL) {
        return NULL;
    }

    struct promoted *p = promoted_get(ftsp, 1);
    if (p == NULL) {
        /* 分配失败就退回上游行为（子树会漏），至少不会破坏 fts 状态。 */
        return head;
    }

    for (FTSENT64 *entry = head; entry != NULL; entry = entry->fts_link) {
        /* 只修正"有 stat 结果且确实是目录"的项；statp 为空说明调用方用了
         * FTS_NOSTAT，那种情况下不越过 fts 的约定去猜类型。 */
        if (entry->fts_info == FTS_NSOK && entry->fts_statp != NULL &&
            S_ISDIR(entry->fts_statp->st_mode)) {
            if (promoted_add(p, entry) != 0) {
                /* 记不下来就不改，宁可漏一个子树也不要留下无法还原的状态。 */
                continue;
            }
            entry->fts_info = FTS_D;
        }
    }

    return head;
}

FTSENT64 *fts64_read(FTS64 *ftsp)
{
    if (!load_read()) {
        return NULL;
    }
    /* 关键：glibc 的 fts_read 会把 fts_info 当作自己的状态位。先还原，它看到
     * 的就是未打垫片时的数据，遍历不会提前剪枝。 */
    promoted_restore(ftsp);
    return real_fts64_read(ftsp);
}

int fts64_set(FTS64 *ftsp, FTSENT64 *cur, int options)
{
    /* fts_set 会重排/复用孩子项（FTS_SKIP、FTS_AGAIN），先把状态还原再交给
     * glibc。clamonacc 本身不调用它，这里只是不让垫片成为潜在的悬空指针源。 */
    promoted_restore(ftsp);
    if (!load_set()) {
        return 1;
    }
    return real_fts64_set(ftsp, cur, options);
}

int fts64_close(FTS64 *ftsp)
{
    promoted_restore(ftsp);
    if (!load_close()) {
        return -1;
    }
    return real_fts64_close(ftsp);
}

/* ── fanotify：只拦 open，不在每次 read 上重扫 ─────────────────────── */

typedef int (*fanotify_mark_fn)(int, unsigned int, uint64_t, int,
                                const char *);

static fanotify_mark_fn real_fanotify_mark;

/* 单独抽出来是为了能在 Rust 侧 dlopen 后直接验证：只去掉读访问位。 */
uint64_t clv3000_filter_fanotify_mask(uint64_t mask)
{
    uint64_t drop = 0;
#ifdef FAN_ACCESS
    drop |= (uint64_t)FAN_ACCESS;
#endif
#ifdef FAN_ACCESS_PERM
    drop |= (uint64_t)FAN_ACCESS_PERM;
#endif
    return mask & ~drop;
}

int fanotify_mark(int fanotify_fd, unsigned int flags, uint64_t mask,
                  int dirfd, const char *pathname)
{
    if (real_fanotify_mark == NULL) {
        real_fanotify_mark =
            (fanotify_mark_fn)dlsym(RTLD_NEXT, "fanotify_mark");
        if (real_fanotify_mark == NULL) {
            errno = ENOSYS;
            return -1;
        }
    }
    /* FAN_OPEN(_PERM) 保留：一次 open 扫一次。读事件去掉，见文件头注释。 */
    return real_fanotify_mark(fanotify_fd, flags,
                              clv3000_filter_fanotify_mask(mask), dirfd,
                              pathname);
}
