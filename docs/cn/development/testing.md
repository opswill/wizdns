# 测试体系

WizDNS 将全部测试置于源码外部工程层：测试可导入 `src` 的生产导出，而 `src/` 内部不包含任何测试代码或测试专用 hook。

## 常用测试命令与套件速查

从仓库根目录通过 `zig build` 运行测试。日常开发最常用命令：

```sh
# 1. 提交前默认门槛（格式检查 + 离线模块与架构边界测试）
zig build format -Dfmt-check=true
zig build test

# 2. 按名称子串过滤用例（可重复指定，适用于所有套件）
zig build test -Dtest-filter=test_packet_store

# 3. 本地真实二进制合同测试（支持发布优化模式与超时调整）
zig build test-integration --release=fast -Dcpu=baseline -Dtest-timeout=900

# 4. 全量 5 套件聚合验收（需要公网；--summary all 显示构建与缓存状态）
zig build test-all --summary all
```

### 全部测试套件（按改动范围选用）

| 入口 | 作用与范围 | 优化模式行为 | 需要公网 |
| --- | --- | --- | --- |
| `zig build test` | 默认提交门槛：运行 `tests/modules` 与 `tests/checks`，不联网、不启动真实进程 | 采用所选优化模式 | 否 |
| `zig build test-integration` | 本地真实二进制合同测试：运行 `tests/cases/suites`（CLI、退出码、日志、停机、连接复用、背压、规则与资源） | Debug runner + 所选优化模式二进制 | 否 |
| `zig build test-events` | 无第三方协议库的事件后端与 owner 生命周期测试 | 固定目标 Debug | 否 |
| `zig build test-build-system` | 离线构建系统回归（依赖、SDK、清理、归档），不修改工作区依赖 | 固定宿主 Debug | 否 |
| `zig build test-network` | 公网协议兼容性 canary：验证每种上游协议至少一个候选服务可用 | Debug runner + 所选优化模式二进制 | 是 |
| `zig build test-all` | 无条件聚合当前配置下全部 5 个套件，不自动展开其他目标或优化模式 | 按上述各套件规则 | 是 |

## 验证层次

```mermaid
flowchart TD
  fmt["zig build format -Dfmt-check=true (格式检查)"] --> offline["离线回归层"]
  offline --> buildsys["zig build test-build-system (宿主 Debug 构建系统回归)"]
  offline --> events["zig build test-events (无协议库事件与生命周期)"]
  offline --> unit["zig build test (模块测试 + 源码架构边界)"]
  unit --> integ["zig build test-integration (本地真实二进制合同测试)"]
  integ --> net["zig build test-network (公网协议兼容性 canary)"]
  net --> all["zig build test-all (全量 5 套件聚合验收)"]
```

## 新增测试与编写规范

### 测试落点与命名

| 测试类型 | 存放位置 |
| --- | --- |
| 纯逻辑、单模块或本地闭环多模块协作 | `tests/modules/<domain>/` |
| 需要真实 `wizdns` 进程且本地可复现 | `tests/cases/suites/`（CLI/退出码/日志复用 `test_case_cli_contract.zig`） |
| 本地 listener/upstream 协议组合 | 收敛到 `tests/cases/suites/test_case_listener_to_upstream_matrix.zig` |
| 公网协议兼容性 | `tests/network/`（协议组合收敛到 `test_network_upstream_matrix.zig`） |
| 离线构建回归 / 手动工具 | `tests/build/` / `tests/tools/` |

- **文件命名**：Zig 测试文件使用 `test_<subject>_<behavior>.zig`、`test_<subject>_matrix.zig` 或 `test_<subject>_regression.zig`；支撑模块不使用 `test_` 前缀或 `helpers` / `misc` / `utils` 等泛名；数据驱动目录使用 `snake_case`。

### 源码洁净度与导入规则

- 用例名称和断言应对应当前生产行为；移除功能时同步清理相关用例、夹具与旧名称黑名单。
- 优先通过 `@import("wizdns")` 导入生产导出；确需访问内部模块时仅经 `@import("wizdns").internals`（在 `tests/internals/root.zig` 显式登记），禁止相对导入 `src/...`。
- `src/` 下禁止出现 `test` 块、`std.testing`、`src/**/testing.zig`、`pub const testing` 以及 `ForTest` / `forTest` / `onlyForTest` / `test_mode` 等测试专用符号（由 `tests/checks/test_source_boundaries.zig` 强制校验）。
- 平台能力优先复用 `src/platform/compat` 与 `tests/support/platform/`；普通用例与普通 support 禁止直接调用 `std.posix` / `std.os` / `std.c`。

### 进程、端口与夹具约定

- **进程回收**：统一 runner 通过 POSIX 进程组或 Windows Job 管理子进程，正常结束、失败或超时时自动回收；POSIX 下嵌套项目 runner 通过 owner 生命周期通知协作清理（主动脱组的第三方进程除外）。
- **就绪与停机**：真实进程测试复用 `process_runner.zig` 的 `waitForStartup`（按结构化启动日志判定就绪，禁止固定 `sleep`）；正常停机等待上限 10 秒，超时强杀一律判失败。
- **端口分配**：独立测试 listener 绑定端口 `0`，就绪后经 `listenerPort` 读取真实端口；验证 TCP/UDP 共用固定端口时通过 `port_reservation.zig` 预留。
- **故障退出测试**：统一通过 `death_test.zig` 运行，仅退出码 `1` 为通过，watchdog 超时必判失败。
- **按能力跳过**：仅按实际平台能力跳过，不得用跳过掩盖初始化、协议或断言失败。

## 运行器行为与目录结构

- **自动发现与隔离执行**：测试运行器由 `build_support/tests.zig` 自动扫描生成，无需手工维护入口清单；全部套件经统一 `tests/support/core/runner.zig` 执行，每次调用均实际运行（编译复用缓存）并逐用例隔离捕获 `stderr`。
- **摘要与失败现场**：通过或跳过仅打印单行 `<序号>/<总数> <测试名> ... ok (<耗时>)` / `SKIP (<原因>)`；失败、panic 或超时自动输出完整错误栈、内存泄漏详情、捕获的 `stderr`、保留临时目录与日志尾部，并在末尾集中汇总失败清单。
- **临时目录与过滤语义**：用例通过或跳过后自动删除临时目录，失败自动保留（设置 `WIZDNS_KEEP_TEST_TMP=1` 可在成功时保留）。重复指定 `-Dtest-filter` 匹配任一子串即可；单套件零匹配会失败，`test-all` 仅在全部五个套件均零匹配时因过滤失败。`-Dtest-timeout`（默认 600 秒，正整数）控制单套件进程超时，不改变 DNS 请求超时。
- **被测二进制**：集成测试、公网测试和基准测试固定运行本次构建的 `wizdns`；仅监听器内存计量脚本通过独立的 `probe-listener` 入口运行插桩程序。

```text
tests/
├── bench/       本机基准测试（zig build bench）与离线报告对比器
├── build/       离线构建系统与自动化回归
├── modules/     源码外部模块测试，主力覆盖层（含 events/ 事件用例）
├── internals/   测试专用内部源码导入清单（root.zig），不放测试用例
├── cases/       本地真实二进制集成测试
│   ├── data/    数据驱动 case（snake_case 目录，含 config.json / queries.json / expect.json）
│   ├── suites/  Zig 真实进程测试套件
│   └── support/ cases 私有支撑代码
├── network/     公网兼容性 canary（含 support/）
├── checks/      源码洁净度与架构边界检查（test_source_boundaries.zig）
├── fixtures/    静态样本、证书、报文与资源文件
├── tools/       手动向量生成与内存账本工具（不作为套件自动发现）
└── support/     跨套件公共支撑
    ├── core/    统一 runner、tmpdir、process_runner、port_reservation、death_test、http_client
    ├── platform/原生能力观测、进程作用域、故障注入与能力判断
    ├── tls/     共享 TLS 证书夹具与非阻塞连接对
    └── ...      asserts / dns / fakes / rules / transport / upstream 等领域辅助
```

## CI 与发布验证

- **PR / `main` CI**：在三类原生 runner 上运行 Debug `zig build test-all`：`ubuntu-latest`（`x86_64-linux-gnu` 与 `x86_64-linux-musl`）、`windows-latest`（`x86_64-windows-gnu`）与 `macos-latest`（`aarch64-macos`），并在 `prepare` 阶段拉取一次锁定依赖源码供全矩阵复用。
- **手动测试工作流**：`.github/workflows/manual-test.yml` 支持按需选择平台、测试套件、优化模式与重复次数。
- **Release 流程**：版本号统一取自 `build.zig.zon`（推送 `v*` 标签时强制校验一致），通过单一 `package` 矩阵打包全部 17 个平台目标（Linux x86_64/ARM64/RISC-V 64/ARMv7/x86 各含 GNU 与 musl、FreeBSD x86_64/ARM64、Windows x86_64/ARM64/x86、macOS x86_64/ARM64），在兼容 runner 上解压执行 `--version` / `--help` 冒烟校验，随后发布 GitHub Release 与多架构 Docker 镜像（`linux/amd64`、`linux/arm64`）。

## 平台差异与跳过说明

- **Linux `strace` 故障注入与背压观测**：本地集成测试包含多项依赖 Linux `strace` 的事件后端/发送故障注入及 `EAGAIN` 发送饱和观测用例。在 macOS、Windows 或未安装 `strace` 的 Linux 上会自动跳过并说明原因；普通非注入路径仍在全平台运行。
- **模块测试平台差异**：
  - 事件后端原生故障注入覆盖 Linux `epoll` 与 macOS `kqueue`；POSIX 信号与 stop-pipe 饱和测试仅在 Linux/macOS 运行。
  - `/proc` 相关检查仅在 Linux 运行。
  - Windows socket notification 测试仅在 Windows 运行；Windows 不支持 IANA 时区名称，对应 zoneinfo 用例自动跳过（固定偏移 `UTC±HH:MM` 用例照常运行）。

---

相关文档：

- [架构与开发规范](/cn/development/architecture.md)
- [构建与打包](/cn/development/build.md)
- [基准测试与内存工具](/cn/development/benchmark.md)
