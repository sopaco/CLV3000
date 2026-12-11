# ClamAV 引擎集成领域（clamav-integration）

**模块路径**：`src/paths.rs`、`src/clamav_info.rs`、`src/system_setup.rs`、`src/freshclam.rs`、`src/scan/clamd.rs`
**生成日期**：2026-12-11

---

## 概述

这个模块是 CLV3000 与 ClamAV 之间的「翻译与后勤部门」。Linux 上 ClamAV 的安装方式至少有四种：发行版包管理器装在 `/usr/bin`、便携包放在可执行文件旁边、手动 `./configure --prefix=/usr/local/clamav` 编译、以及用户级 `~/.clamav`。病毒库可能在 `/var/lib/clamav`，也可能在 `~/.clamav`；`freshclam` 可能在 `/usr/bin`，也可能在 `/usr/sbin`。如果应用硬编码一条路径，它在下一台机器上就会显示「引擎不可用」。

所以这个模块要先回答三个问题：引擎在哪？库在哪？能不能用？然后用第四个问题收尾：不能用的时候，能不能帮用户装上？它不负责「怎么扫」（那是 `scan` 模块），也不负责「扫完怎么处置」（那是代理与隔离区）；它负责把 ClamAV 这个外部世界整理成应用内部可推理的对象：路径、版本、库文件集合、安装计划、更新命令。

它还有一个容易被低估的职责：**保证「用户选的库档位」真的生效**。ClamAV 的 `--database=<目录>` 会把目录里所有库都加载进来，用户选「只加载 daily」就会失效；`clamdscan` 又会忽略命令行的大小限制。因此库文件的解析、私有 clamd 配置的生成，都必须由这个模块精确控制，而不是「大致指向一个目录」。

---

## 核心功能点

1. **多布局引擎定位**——`clamscan_path`（`src/paths.rs`）按「`/usr/bin/clamscan` → 内置 `<exe>/clamav/clamscan` → `/usr/local/clamav/bin/clamscan` → PATH」排序。apt 安装优先，是因为 2026-12 的用户需求明确要求「发现并使用 apt 安装的 ClamAV」；从 `.desktop` 启动时 PATH 往往比 shell 里短，所以绝对路径优先于 PATH 兜底。

2. **库目录解析**——`resolved_clamav_database_dir` 会优先返回**真正含签名文件**（`.cvd`/`.cld`/`.cud`）的候选目录，而不是「第一个存在的目录」。开发机上 `<exe>/clamav/database` 常常是空占位目录；如果它抢先，病毒库页会显示错误的空目录。候选顺序会随「选中的引擎是否 apt 管理」而调整（apt 引擎先看 `/var/lib/clamav`）。

3. **按档位解析库文件**——`resolve_database(profile)` 返回 `DatabaseSelection { dir, files, missing }`。它优先选「该档位需要的官方库文件命中最多」的目录；`files` 里不仅包含 `daily`/`main`/`bytecode`，还包含用户自放的 `.hdb/.ndb/.ldb` 等自定义签名——否则「装了自定义签名」的用户会静默失去那部分检测能力。

4. **版本查询**——`ClamAvInfo::gather`（`src/clamav_info.rs`）解析 `clamscan -V` 的输出，拆出引擎版本与库版本；`database_version` 从库目录里的 `.cvd/.cld` 读取签名版本与日期，供病毒库页展示「几天前更新」。

5. **安装引导**——`Detection::detect`（`src/system_setup.rs`）探测引擎、更新器、守护进程三类组件；`components`/`missing_packages` 生成「缺什么、装哪个包」；`install_plan` 生成 `apt-get install` 的 `CommandPlan`，由 `run_install` 通过 `pkexec` 提权执行，并把输出逐行回传 UI。

6. **病毒库更新**——`freshclam::run_freshclam`（`src/freshclam.rs`）适配 apt/用户级两种布局：apt 管理的 `freshclam` 写 `/var/lib/clamav` 需要 root，统一走 `pkexec`；若 `clamav-freshclam.service` 正在跑，先停服务、同步更新、再拉起，避免守护进程锁住库。

7. **私有 clamd 供给**——`clamd::ensure_for_scan(profile)`（`src/scan/clamd.rs`）在需要时以当前用户拉起一个私有 `clamd`：生成配置、准备「只含所选档位库文件」的目录（软链农场），绑定私有 socket；`stop_user_daemon` 在代理退出时清理，避免留下无人管理、继续持有旧库的守护进程。

---

## 关键组件

这个模块的组件分布在五个文件里，阅读时建议按「定位 → 探测 → 安装 → 更新 → 守护进程」的顺序，而不是按文件名。下表把每个组件的职责与它解决的现实问题放在一起。

| 组件/类型 | 文件路径 | 核心职责 |
|---------|---------|---------|
| `clamscan_path` / `freshclam_path` | `src/paths.rs` | 引擎与更新器的多布局定位 |
| `resolved_clamav_database_dir` | `src/paths.rs` | 库目录候选与签名文件探测 |
| `resolve_database` / `DatabaseSelection` | `src/paths.rs` | 按档位解析要加载的库文件，报告缺失项 |
| `ClamAvInfo` | `src/clamav_info.rs` | 引擎/库版本解析与「库龄」计算 |
| `Detection` / `Component` / `Needs` | `src/system_setup.rs` | 环境探测、缺失组件清单、安装建议 |
| `CommandPlan` / `run_install` | `src/system_setup.rs` | 提权命令描述与执行、安装输出回流 |
| `run_freshclam` / `UpdateOutcome` | `src/freshclam.rs` | 更新执行、服务停起、前后签名比对 |
| `ensure_for_scan` / `Backend` / `generate_clamd_conf` | `src/scan/clamd.rs` | 私有 clamd 的探测、配置生成与生命周期 |

---

## 内部数据流

```mermaid
flowchart TD
    A["启动 / 打开病毒库页"] --> B["paths 定位 clamscan / freshclam"]
    B --> C["resolved_clamav_database_dir<br/>找含签名的库目录"]
    C --> D["ClamAvInfo::gather<br/>clamscan -V + 库版本"]
    D --> E{"组件齐全?"}
    E -->|"否"| F["Detection::detect<br/>install_plan → pkexec apt-get"]
    F --> G["run_install<br/>InstallMsg 回流"]
    E -->|"是"| H["resolve_database(profile)<br/>选目录与库文件"]
    H --> I["扫描时 ensure_for_scan<br/>私有 clamd 或独立 clamscan"]
    G --> J["freshclam 更新"]
    H --> J
    J --> K["database_signature 前后比对<br/>Updated / AlreadyUpToDate"]
    K --> L["新 db_revision<br/>缓存自然失效"]
```

**关键步骤说明**：

1. 库目录解析不是「存在即用」，而是「含签名才优先」（`src/paths.rs`）。这解决的是开发机/打包机上「空占位目录」导致界面显示错误库路径的问题。
2. `resolve_database` 同时返回 `missing`：如果用户选了 `Full` 但本机只有 `daily`，界面会提示「先更新病毒库」，而不是悄悄退化成 daily——「界面写着完整库、实际没加载 main」正是项目一直在消灭的假承诺。
3. `freshclam` 更新前后各取一次 `database_signature`（文件名 + 长度 + mtime）；只有签名变化才返回 `Updated`，否则是 `AlreadyUpToDate`。freshclam 在已是最新时也返回 0，光看退出码会误判。
4. 私有 clamd 的配置由 `generate_clamd_conf` 生成；库目录用软链农场 `prepare_db_dir` 组织，因为 `clamd.conf` 只接受一个 `DatabaseDirectory`，想只加载 daily 就必须给它一个只含 daily 的目录。

---

## 关键接口与扩展点

**新增一种发行版布局**：在 `clamscan_path`/`freshclam_path` 的候选列表里加一项，并在 `database_candidates` 里补对应的库目录顺序。不要在其他模块里再写一份路径猜测——重复的候选列表迟早会走偏。

**新增一种安装方式**：在 `Detection::install_plan` 里分支，返回 `CommandPlan`（程序 + 参数 + 可展示命令）。UI 不需要知道底层是 `apt-get` 还是别的包管理器，它只消费 `CommandPlan` 与 `InstallMsg`。

**新增一个库档位**：扩展 `DatabaseProfile::db_stems`、`bytecode()` 与界面说明，并确认 `resolve_database` 的「缺失报告」逻辑仍然成立。档位不只是 UI 概念，它同时影响 clamd 配置、缓存版本指纹与扫描命令行。

---

## 与其他模块的交互

| 交互模块 | 方向 | 接口/协议 | 说明 |
|---------|------|---------|------|
| scan | 被依赖 | `resolve_database`、`ensure_for_scan`、`paths::clamscan_path` | 扫描前的库文件选择与后端启动 |
| cache | 被依赖 | 库文件列表 | `db_revision` 的输入；档位切换让旧缓存失效 |
| app / agent | 被依赖 | `ClamAvInfo`、`Detection`、`UpdateOutcome` | 病毒库页、安装引导、更新状态展示 |
| config | 依赖 | `DatabaseProfile`、`ScanOptions` | 用户选择的库档位与深度模式 |
| time | 依赖 | `Timestamp`、`days_old` | 库版本日期与「几天前更新」文案 |
| system_setup / realtime | 协作 | `CommandPlan`、`freshclam_service_unit_active` | 提权命令、服务状态探测 |

---

## 跨模块协作场景

**在「首次启动」中**：`Detection::detect` 发现缺少 `clamscan` 或 `freshclam`，界面显示安装引导；用户确认后 `install_plan` 生成 `apt-get install clamav` 命令，`run_install` 通过 `pkexec` 执行并把每一行输出回传。安装失败不会阻止应用打开——用户仍能看界面，只是扫描/更新会如实提示「引擎不可用」。

**在「手动扫描」中**：`scan` 模块先调 `resolve_database` 拿到本次要加载的库文件；如果 `files` 为空，扫描会以错误收尾（而不是用空库扫出「全干净」）。这一步是「不假干净」的第一道闸门。

**在「病毒库更新」中**：代理调用 `run_freshclam`；apt 布局下会先停 `clamav-freshclam.service`，更新后再拉起。更新成功后 `DbVersion` 事件推给 GUI，下一次扫描的缓存版本随之变化。

**在「实时防护」中**：`clamonacc` 必须连接**系统** clamd（以 `clamav` 用户运行），而不是应用的私有 clamd。这个模块只负责探测系统 clamd 是否可用（`realtime.rs` 使用），不参与它的生命周期；私有 clamd 只服务按需扫描。

---

## 性能考量

`ensure_for_scan` 里有一把串行化锁：快速扫描与全盘扫描可能同时走到这里，如果两个线程都去检查/拉起 clamd，后到的会把先到但还没绑定 socket 的实例当成「陈旧 socket」删掉，直接打断前一个。修复方式不是加重试，而是用 `Mutex` 串行化「检查 + 拉起」这一段。

库目录解析会做多次 `metadata`/目录枚举，但只在启动/打开病毒库页/扫描前发生，频率低；真正的热点是「每次扫描加载多少库」。这正是 `DatabaseProfile` 存在的意义：默认只加载 daily，把启动时间与常驻内存压到最低；需要更全的签名时由用户显式切换，并接受更慢的加载。

## 实现亮点

**「发现并使用 apt 安装的 ClamAV」不是一句口号，而是候选顺序的调整。** 早期实现把「exe 旁边的便携版」放在最前，导致在装了 apt ClamAV 的机器上仍然用自己的旧库。现在 `/usr/bin/clamscan` 优先，并且库目录顺序跟着引擎走——「用哪个引擎」和「读哪个库」必须一致，否则会出现「引擎是新的、库是旧的」这种最难排查的组合。

**私有 clamd 的存在理由不是快，而是正确。** 复用发行版 clamd 看似省事，但它的 `MaxFileSize 25M` 会让大文件直接报 OK；`clamdscan` 又不接受命令行覆盖。只有自己生成配置，才能保证「预筛认为该扫的文件，引擎真的扫了」。这条设计后来也解释了为什么深度模式必须走独立 `clamscan`：归档/文档/bytecode 开关属于 daemon 配置，`clamdscan` 无法逐次覆盖。

**更新结果用「库签名变化」而不是退出码判定。** 这是一个很小的实现细节，但它决定了界面上的「已是最新」是否可信。freshclam 成功退出不等于库变了；只有文件名/长度/mtime 变化才说明真的有新签名落地。
