# 测试体系

WizDNS 的测试代码属于源码外部工程层：测试可以导入 `src` 的生产导出，但 `src/` 内部不包含任何测试代码或测试专用 hook。

## 1. 测试套件与运行入口

在仓库根目录通过 `zig build` 运行测试：

| 入口 | 作用与范围 | 需要公网 |
| --- | --- | --- |
| `zig build test-build-system` | 构建系统离线回归（依赖、SDK、清理、归档）；固定宿主 Debug，不联网、不修改工作区依赖 | 否 |
| `zig build test-events` | 无第三方协议库的事件后端与 owner 生命周期测试（固定 Debug） | 否 |
| `zig build test` | 默认提交门槛：运行 `tests/modules` 与 `tests/checks`，不联网、不启动真实进程 | 否 |
| `zig build test-integration` | 本地真实二进制集成测试：运行 `tests/cases/suites`（CLI、退出码、日志、停机、连接复用、背压、规则与资源） | 否 |
| `zig build test-network` | 公网协议兼容性 canary：每种上游协议至少一个候选服务成功 | 是 |
| `zig build test-all` | 全量聚合：运行当前配置下全部 5 个套件（`test-build-system`、`test-events`、`test`、`test-integration`、`test-network`） | 是 |

### 常用运行参数

```sh
# 按名称子串过滤用例（可重复指定，适用于所有套件）
zig build test -Dtest-filter=test_packet_store

# 调整单个套件超时时间（默认 600 秒，单位秒）
zig build test-integration -Dtest-timeout=900

# 使用发布优化模式测试真实二进制
zig build test-integration --release=fast -Dcpu=baseline

# 查看构建步骤与编译缓存统计
zig build test-all --summary all
```

### 运行器与输出行为

- 测试运行器由 `build_support/tests.zig` 自动发现生成，无需手动维护入口清单。
- 所有套件经统一 `tests/support/core/runner.zig` 执行：每次调用均实际运行（编译复用缓存），逐用例隔离捕获 `stderr`。
- 通过或跳过的用例仅打印单行摘要；失败、panic 或超时时自动输出完整错误栈、内存泄漏详情、捕获的 `stderr`、保留的临时目录路径及日志尾部，并在末尾集中汇总失败列表。
- 临时目录在用例通过或跳过后自动清理；失败时自动保留，也可通过 `WIZDNS_KEEP_TEST_TMP=1` 在成功时保留现场。
- 集成测试、公网测试和基准测试固定运行本次构建的 WizDNS。只有监听器内存计量脚本通过独立的 `probe-listener` 入口运行插桩程序。
- 重复指定 `-Dtest-filter` 时匹配任一子串即可。单套件零匹配会失败，`test-all` 仅在五个套件都未匹配时因过滤失败。

## 2. 目录结构

```text
tests/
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
    └── tls/     共享 TLS 证书夹具与非阻塞连接对
```

## 3. 代码边界与编写规范

### 源码洁净度与导入规则

- 用例名称和断言应对应当前生产行为。移除功能时同步清理相关用例、夹具和旧名称黑名单。拒绝输入、资源释放和数据保护等检查须有当前配置或运行时行为作为依据。
- 测试优先通过 `@import("wizdns")` 导入生产导出；确需访问内部模块时仅经 `@import("wizdns").internals`（在 `tests/internals/root.zig` 显式登记），禁止相对导入 `src/...`。
- `src/` 下禁止出现 `test` 块、`std.testing`、`src/**/testing.zig`、`pub const testing` 以及 `ForTest` / `forTest` / `onlyForTest` / `test_mode` 等测试专用符号（由 `tests/checks/test_source_boundaries.zig` 强制校验）。
- 平台能力优先复用 `src/platform/compat` 与 `tests/support/platform/`；普通用例与普通 support 禁止直接调用 `std.posix` / `std.os` / `std.c`。

### 新增测试落点与命名

| 测试类型 | 存放位置 |
| --- | --- |
| 纯逻辑、单模块或本地闭环多模块协作 | `tests/modules/<domain>/` |
| 需要真实 `wizdns` 进程且本地可复现 | `tests/cases/suites/`（CLI/退出码/日志复用 `test_case_cli_contract.zig`） |
| 本地 listener/upstream 协议组合 | 收敛到 `tests/cases/suites/test_case_listener_to_upstream_matrix.zig` |
| 公网协议兼容性 | `tests/network/`（协议组合收敛到 `test_network_upstream_matrix.zig`） |
| 离线构建回归 / 手动工具 | `tests/build/` / `tests/tools/` |

- **文件命名**：Zig 测试文件使用 `test_<subject>_<behavior>.zig`、`test_<subject>_matrix.zig` 或 `test_<subject>_regression.zig`；支撑模块不使用 `test_` 前缀或 `helpers`/`misc`/`utils` 等泛名；数据驱动目录使用 `snake_case`。

### 进程、端口与夹具约定

- **进程回收**：统一 runner 通过 POSIX 进程组或 Windows Job 管理子进程，正常结束、失败或超时时自动回收子进程。
- **就绪与停机**：真实进程测试复用 `process_runner.zig` 的 `waitForStartup`（按结构化启动日志判定就绪，不用固定 `sleep`），正常停机等待上限 10 秒，超时强杀一律判失败。
- **端口分配**：独立测试 listener 使用端口 `0`，就绪后经 `listenerPort` 读取真实端口；验证 TCP/UDP 共用固定端口时使用 `port_reservation.zig` 预留。
- **故障退出测试**：统一通过 `death_test.zig` 运行，仅退出码 `1` 为通过，watchdog 超时必判失败。
- **按能力跳过**：仅按实际平台能力跳过，不得用跳过掩盖初始化、协议或断言失败。

## 4. 平台差异与跳过说明

- **Linux `strace` 注入用例**：本地集成测试包含 25 项依赖 `strace` 的故障注入与背压观测用例（21 项事件后端/发送错误注入 + 4 项 `EAGAIN` 发送饱和观测）。在 macOS、Windows 或未安装 `strace` 的 Linux 上会自动跳过并说明原因；普通非注入路径仍在全平台运行。
- **模块测试平台差异**：
  - 事件后端原生故障注入覆盖 Linux `epoll` 与 macOS `kqueue`；POSIX 信号与 stop-pipe 饱和测试仅在 Linux/macOS 运行。
  - `/proc` 相关检查仅在 Linux 运行。
  - Windows socket notification 测试仅在 Windows 运行；Windows 不支持 IANA 时区名称，对应 zoneinfo 用例自动跳过（固定偏移 `UTC±HH:MM` 用例照常运行）。

## 5. CI 与发布验证

- **PR / `main` CI**：在 `ubuntu-latest`（Linux x86_64 GNU/musl）、`windows-latest`（Windows x86_64 GNU）和 `macos-latest`（macOS ARM64）上运行 Debug `zig build test-all`。
- **Release 流程**：版本号统一取自 `build.zig.zon`（推送 `v*` 标签时强制校验一致），通过构建矩阵打包全部 17 个平台目标，在兼容 runner 上执行 `--version` / `--help` 冒烟校验，随后发布 GitHub Release 与多架构 Docker 镜像（`linux/amd64`、`linux/arm64`）。

---

相关文档：

- [架构与开发规范](/cn/development/architecture.md)
- [构建与打包](/cn/development/build.md)
- [基准测试与内存工具](/cn/development/benchmark.md)
