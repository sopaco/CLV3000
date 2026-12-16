# quarantine 模块深度探索

## 这个模块在做什么

`quarantine` 模块是 CLV3000 的**威胁收容区**：它把检出的可疑文件从原位置搬进应用私有目录，保留原始内容，让用户事后可以还原误报或彻底删除。这是项目里少数真正对用户文件执行写操作的地方（另一个是 AI 审计建议的删除/忽略/隔离，其中删除与隔离最终也走这里的文件操作或同口径保护），因此每一步失败都必须优雅地返回错误，而不是 panic 或留下“看起来隔离了、文件其实还在原地”的假象。

它像医院里的**隔离病房**：病人（可疑文件）被移出普通区域，门牌（`QuarantineEntry` 索引）记录他从哪来、为什么被送进来、什么时候来的；“病房”里的实际床位文件使用无扩展名的 `.quarantined` 命名，防止有人误双击执行；出院（还原）必须确认原病区还在且原床位空着，不能覆盖新文件；永久离开（永久删除）不可撤销，必须由用户确认。

## 核心机制

**隔离：生成唯一存储名并搬移。** `quarantine_file(original, virus_name)` 先确保 `paths::quarantine_dir()` 存在，然后用 `SystemTime::now()` 取 UNIX 纳秒，把 `original.display()|nanos` 作为输入计算 blake3，取十六进制前 16 位加固定后缀 `.quarantined` 作为 `stored_name`。哈希输入带时间戳是为了同一路径反复隔离（威胁复发）时不撞名互相覆盖；不保留原扩展名是防止用户在隔离目录里手滑双击。随后调用 `move_file(original, &dest)`，成功后返回 `QuarantineEntry { original_path, virus_name, quarantined_at: Timestamp::now(), stored_name }`，由调用方（扫描页或 AI 处置逻辑）负责 `AppConfig::add_quarantined` 写索引并保存。

**搬移降级策略。** `move_file(from, to)` 优先 `std::fs::rename`——同盘移动近乎零成本。失败时（最常见是跨盘，比如恶意文件在 D 盘、隔离区在 C 盘 APPDATA 下）退化为 `std::fs::copy` + `std::fs::remove_file`。如果复制成功但删除原文件失败（权限不足、被占用等），代码用 `inspect_err` 删除复制出来的目标副本，再返回原始错误；这样不会出现“隔离区里有一份、原位置还留着一份”的假隔离成功。文件被占用（Windows 上扫描正在运行进程加载的模块是常态）、原文件已被手动删除等，都只是普通业务失败，返回 `Result<QuarantineEntry, String>` 让 UI 弹 Toast。

**还原：拒绝覆盖。** `restore_file(entry)` 从 `quarantine_dir()` 拼出 `stored_name` 的实际路径，对 `original_path` 做两项校验：父目录必须仍然存在（`parent.is_dir()`），原路径上不能已经有文件（`original.exists()` 为真则拒绝）。校验通过后 `move_file(stored, original)` 搬回。失败时隔离文件和 `QuarantineEntry` 记录都保持不变，用户可以修复目录/处理冲突后重试；不会猜测用户想不想覆盖。

**永久删除。** `delete_permanently(entry)` 直接 `std::fs::remove_file` 删除隔离目录中的存储文件；调用方负责 `AppConfig::remove_quarantined` 移除索引。删除不可撤销，设置页通过 `QuarantineConfirm::Delete` 弹窗确认，还原同样用 `QuarantineConfirm::Restore` 确认，因为还原会让文件重新变成可执行/可打开状态。

**Windows 强制隔离与 UAC 提权助手。** 普通隔离失败后，Windows 用户可以选择强制隔离。`force_quarantine_file(original, virus_name)` 生成与普通隔离同规则的 `stored_name`，先调用 `try_kill_and_move`：用 Toolhelp32 枚举所有进程及其已加载模块，找出加载了目标文件的进程（路径比较大小写不敏感，含主 exe 本体），跳过受保护进程（PID 0/4 以及 `smss.exe`、`csrss.exe`、`wininit.exe`、`services.exe`、`lsass.exe`、`winlogon.exe`、`fontdrvhost.exe`），对其余占用者调用 `TerminateProcess`，等待 200ms 让进程完全退出释放句柄，再 `move_file`。若杀进程遇到 `ERROR_ACCESS_DENIED`，则通过 `ShellExecuteExW` 带 `"runas"` 启动提权后的 CLV3000 子进程，参数为 `--force-quarantine <original> <dest>`；子进程在 `main()` 最前面被 `parse_force_quarantine` 拦截，调用 `run_force_quarantine_helper` 再做一次杀进程+搬移，退出后父进程检查目标文件是否就位，就位则返回 `QuarantineEntry`。提权助手不初始化 UI、不抢单实例锁。

## 关键组件

下表列出 quarantine 模块的主要组件与路径。虽然核心实现集中在一个文件，但 Windows 强制隔离子模块、配置记录与路径工具彼此配合，表中一并列明。

| 组件 | 文件路径 | 核心职责 |
|------|---------|---------|
| `quarantine_file` | `src/quarantine.rs` | 生成唯一 `stored_name`，搬移文件到隔离目录并返回 `QuarantineEntry` |
| `restore_file` | `src/quarantine.rs` | 校验原父目录存在且目标不存在后把隔离文件搬回原路径 |
| `delete_permanently` | `src/quarantine.rs` | 删除隔离目录中的存储文件（不可撤销） |
| `move_file` | `src/quarantine.rs` | `rename` 优先，失败退化为 `copy + remove_file`，删除失败时清理副本 |
| `force_quarantine_file` / `run_force_quarantine_helper` | `src/quarantine.rs`（`#[cfg(windows)] mod force`） | Windows 杀占用进程并搬移；权限不足时经 UAC 提权助手完成 |
| `find_processes_holding` / `is_protected` | `src/quarantine.rs` | Toolhelp32 枚举加载目标文件的进程并排除系统关键进程 |
| `QuarantineEntry` | `src/config.rs` | 持久化隔离索引：原路径、病毒名、隔离时间、唯一存储名 |
| `paths::quarantine_dir` | `src/paths.rs` | 定位 `<app_data_dir>/quarantine/` |
| `Timestamp` | `src/localtime.rs` | 生成并序列化隔离时间 |

## 内部数据流

下面的流程图展示隔离、索引保存、设置页管理（还原/删除）以及 Windows 强制隔离分支之间的关系。它把“搬移文件”和“更新索引”分成两个明确步骤：文件操作成功后才写索引，避免索引指向不存在的隔离文件。

```mermaid
flowchart TD
    A["扫描页威胁 / AI finding"] --> B{"处置动作"}
    B -->|"忽略"| C["AppConfig::add_ignored（不移动文件）"]
    B -->|"普通隔离"| D["quarantine_file(original, virus_name)"]
    D --> E["确保 quarantine_dir 存在"]
    E --> F["blake3(path|nanos)[..16].quarantined 生成 stored_name"]
    F --> G["move_file: rename 优先"]
    G -->|"rename 失败"| H["copy 到隔离区后 remove 原文件"]
    H -->|"remove 失败"| I["删除目标副本并返回 Err"]
    G -->|"成功"| J["返回 QuarantineEntry"]
    H -->|"成功"| J
    J --> K["调用方 AppConfig::add_quarantined 保存索引"]
    K --> L["设置页 Quarantine 列表"]
    L --> M{"确认动作"}
    M -->|"还原"| N["restore_file 校验父目录存在且原路径无文件"]
    N --> O["move_file 搬回原路径"]
    M -->|"永久删除"| P["delete_permanently 删除存储文件"]
    O --> Q["成功后 remove_quarantined 移除记录"]
    P --> Q
    D -->|"Windows 占用失败"| R["用户选择强制隔离"]
    R --> S["force_quarantine_file 枚举占用进程并 TerminateProcess"]
    S -->|"权限不足"| T["UAC 启动 --force-quarantine 提权子进程"]
    T --> U["run_force_quarantine_helper 杀进程并搬移"]
    S --> J
    U --> V["父进程确认目标已就位"]
    V --> J
```

## 关键接口与扩展点

`quarantine_file` 与 `restore_file`、`delete_permanently` 是三个最基本的文件操作接口；它们都不直接修改配置，而是把索引更新留给调用方，这样扫描页与 AI 处置可以共享同一套文件语义、又各自决定如何更新报告与配置。新增处置动作（例如“还原到指定目录”或“打包导出样本”）时，应继续遵守“返回 `Result`、错误信息面向用户、不覆盖用户文件、失败保持记录不变”的约定，并在 Windows 上考虑文件被占用与权限不足的降级路径。

若未来要改变隔离文件格式（例如加密或添加元数据头），需要同时保证 `restore_file` 能还原旧格式；当前设计刻意只搬移原始字节、把元数据放在 `config.toml`，简单但意味着隔离目录本身不含元数据，拷贝隔离文件离开配置就无法知道原路径。这是便携工具的取舍：配置目录整体备份即可带走完整隔离状态。

## 与其他模块的协作

`quarantine` 依赖 `paths` 定位隔离目录、`config::QuarantineEntry` 与 `Timestamp` 构造记录，文件移动本身不依赖 UI。调用方包括 `app` 的扫描页威胁处置、设置页隔离区管理，以及 `ai-audit` 处置路径（`src/app/core/ai.rs::apply_action`）：AI 的 Quarantine 调用同一个 `quarantine::quarantine_file`，隔离与 Delete 都先拒绝系统保护目录（`clv3000_security_use::is_protected_from_delete`）并通过 `verify_file_fingerprint` 重验审计结束时记录的文件指纹，Delete 还拒绝目录，再 `std::fs::remove_file` 并在成功后从报告中移除 finding；Ignore 写入独立的 `AppConfig.ai_ignored`（`AiIgnoredEntry`），避免污染扫描忽略表。这样确保“AI 的隔离”和“扫描的隔离”是同一个概念，不会出现两套互不相认的隔离区。

## 在核心业务流程中的角色

在扫描流程中，检出的威胁由扫描页调用 `quarantine_file` 并写入配置；用户也可以选择忽略，让同一路径+病毒名不再出现在后续结果里。设置页的 Quarantine tab 读取 `config.quarantined` 渲染列表，还原前调用 `restore_file` 并移除记录，永久删除前调用 `delete_permanently` 并移除记录，失败时 Toast 展示错误、记录保持可重试。Windows 下强制隔离由扫描页的待确认状态发起，失败后可能走 UAC 子进程模式，其入口在 `main` 最前面被特殊拦截。AI 审计发现文件类风险时，确认后的处置同样落到这里，并在成功后从 `last_ai_audit` 的 findings 中移除该条记录。

## 性能、安全与测试注意事项

普通搬移在同盘走 rename 几乎没有额外 IO；跨盘才退化为复制，复制失败会清理副本避免半成品。强制隔离会查找并终止占用进程，风险较高，因此只终止明确的非系统关键进程并跳过保护名单；系统关键进程即使加载了目标文件也不会被杀，避免导致系统蓝屏或会话崩溃。所有错误都返回带路径上下文的 `String`，便于界面直接展示。

测试方面，`quarantine.rs` 的纯搬移逻辑可做文件系统级测试，但项目 UI 测试规范要求在 egui_kittest 中**不要**触发真实 `quarantine_file` 或会保存配置的路径，以免污染测试机真实目录；文件系统副作用应通过隔离的逻辑单测覆盖，界面测试用状态机与确认弹窗交互验证。修改本模块时尤其要检查失败分支：目标已存在、原目录缺失、跨盘复制部分成功、Windows 权限不足等场景是否都保持“原文件/索引不被错误破坏”。
