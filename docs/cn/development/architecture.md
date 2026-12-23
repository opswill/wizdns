# 架构与开发规范

本页说明 WizDNS 的模块分层、依赖边界、核心设计原则、代码规范与扩展落点。

## 1. 源码分层与目录职责

WizDNS 使用 Zig（最低版本见 `build.zig.zon`，当前 `0.17.1`）编写，面向 Linux、macOS、FreeBSD 和 Windows。`src/` 按真实职责划分为 14 个目录：

| 目录 (`src/`) | 职责与边界 |
| --- | --- |
| `app` | 启动编排、生命周期与配置装配；不设 `global` 容器；metrics 归 `observability/metrics_registry.zig`，cache 由 `app/cache_runtime.zig` 注入 `query.Dispatcher` |
| `config` | 配置 DTO、JSON 加载、规则编译与业务校验；不执行规则 |
| `ingress` | 入站 listener、连接/session 生命周期、请求解析与响应写回 |
| `query` | 完整查询流水线：校验、缓存、请求规则、上游调用、响应规则、缓存写入与刷新编排 |
| `rules` | 请求/响应匹配及 `mark` / `continue` / `reject` / `modify` / `reply` 动作 |
| `upstream` | 上游目标、分组、调度策略、预算、熔断与 resolver 入口 |
| `outbound` | 出站 DNS/HTTP client；不含规则、缓存或 listener 语义 |
| `wire` | DNS/DoH/ALPN 线格式与方向无关 helper；不依赖业务域 |
| `transport` | TLS、SOCKS5、QUIC 与通用 I/O；不执行 DNS 业务 |
| `runtime` | 队列、poller、arena、shutdown 等基础机制；`runtime/listener/` 仅放跨协议复用的 listener runtime |
| `resources` | `source fetch -> format decode -> index build -> snapshot publish -> query match` |
| `cache` | Packet/Response Cache 共用 packet store、TTL、CLOCK 驱逐与统计；命中阶段、key、规则上下文与 refresh 编排归 `query` |
| `observability` | logger、metrics、格式化与观测数据 |
| `platform` | 跨平台 compat 与第三方 C bindings |

## 2. 模块依赖边界

依赖方向由 `tests/checks/test_source_boundaries.zig` 自动校验，提交前可通过 `zig build test` 检查：

```mermaid
flowchart LR
  app --> config
  app --> ingress
  app --> query
  app --> upstream
  app --> resources
  app --> cache
  app --> observability
  app --> platform

  ingress --> query
  query --> upstream
  query --> rules
  query --> resources
  query --> cache
  query --> wire
  query --> runtime
  query --> observability
  upstream --> outbound
  upstream --> runtime
  upstream --> observability
  outbound --> wire
  outbound --> transport
  outbound --> runtime
  outbound --> platform
  outbound --> observability
  resources --> transport
  resources --> platform
  resources --> runtime
  resources --> observability
  transport --> platform
  runtime --> platform
```

- **禁止反向依赖**：
  - 所有非 `app` 模块禁止反向依赖 `app`；`platform` 禁止依赖全部上层模块。
  - `wire` 禁止依赖 `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config` / `observability`；`runtime` 禁止依赖 `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound`。
  - `config` 禁止依赖 `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `observability` / `transport`；`transport` 禁止依赖 `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config`；`observability` 禁止依赖 `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `transport`。
  - `outbound` 禁止依赖 `ingress` / `query`；`upstream` 禁止依赖 `ingress`。
  - `rules` 禁止依赖 `ingress` / `upstream` / `outbound`；`resources` 禁止依赖 `ingress` / `query` / `upstream` / `cache` / `config` / `rules` / `outbound`。
- **跨平台隔离**：仅 `src/platform/**` 可直接调用 `std.posix`、`std.os`、`std.c`、平台 syscall 或 Win32 API；上层业务需通过 `src/platform/compat/` 访问系统能力。

## 3. 编码、命名与文件规范

- **Zig 0.17 兼容与格式化**：仅使用 Zig 0.17+ 语法与标准库接口，提交前运行 `zig build format`（检查用 `zig build format -Dfmt-check=true`）。
- **首行功能注释**：源码与测试文件须保留首行功能注释（由 `test_source_boundaries.zig` 校验）；其余代码保持自解释，仅在业务规则、非显而易见算法、兼容性或性能/安全权衡处补充简注。
- **源码洁净度**：`src/` 禁止包含测试代码、测试 hook 或测试专用导出（测试统一归 `tests/`）；不提交或依赖 `zig-out/`、`.zig-cache/`、`zig-cache/`。
- **命名约定**：
  - `query` 表示业务流水线（不用 `resolver`）；`wire/dns` 表示 DNS 线格式；`upstream` 表示目标与调度，`outbound` 表示出站 client。
  - `manager.zig` 仅做生命周期聚合；避免 `common` / `core` / `helpers` / `misc` / `utils` 等模糊文件名；`driver` 仅用于驱动外部状态机或协议库回调；`mod.zig` 只做导出。
  - 手写业务文件超过 700 行应复查职责，超过 1000 行默认拆分（compat、生成数据与绑定除外）。
  - 删除过渡层后不保留旧路径重导出、短别名或单层薄封装。

## 4. 核心子系统设计原则

### 配置管线
- `src/config/{types,loader,parser,validator}.zig` 分别负责类型/默认值、`std.json.Scanner + Diagnostics` 加载、规则编译与业务校验；默认值保持唯一来源，无隐藏 fallback。
- **新增或修改配置项时**，需同步更新：`types` / `loader` / `parser` / `validator`、仓库根 [config.schema.json](https://github.com/opswill/wizdns/blob/main/config.schema.json)、相关测试以及中英文文档与示例。

### 运行时容量与资源边界
- 采用「少数显式配置 + 内部线性派生」：由 `app` 派生并注入 listener、upstream 与 refresh 预算，子模块不自行读取隐藏默认值。
- listener 前台查询并发、单 server 上游并发与后台刷新并发三者相互独立；本地准入或资源耗尽不得惩罚远端健康度或上游组评分。
- 所有入站与出站的稳定记录、流槽、连接路由与 QUIC 原生内存额度按所属 listener 或 server 共享，不在热路径动态扩容。

### 查询流水线与异步所有权
- 入站请求统一走 `ingress -> query.operation.Operation -> upstream.Upstream.submitAsync()`，不阻塞 listener / query owner 线程，也不引入 caller 轮询。
- 出站 client 对连接、HTTP、QUIC、stream、超时和空响应保持 **fail-fast**，不做请求级重试或隐藏回退；高可用、故障切换、竞速与熔断统一由 `upstream` 组的策略层处理。
- 跨 owner 线程传递的输入须拥有独立生命周期；响应体统一使用 `ResponseBody` 与 `ResponseBody.moveFrom()` 转移所有权；cancel 与 completion 经 generation gate 门控，迟到结果只释放并丢弃。

### 规则、资源与双层缓存
- `packet` 缓存在规则执行前命中，跳过全部规则、资源与上游（禁止与请求 `time_range` 同配）；`response` 缓存在请求规则与路由之后命中。两者共用 DNS packet 存储，命中时递减 TTL 并恢复事务 ID 与 Question 大小写。
- `resources` 与 `rules` 不维护独立结果缓存；资源重载通过 policy epoch 使旧的 `packet` 缓存条目失效。

### 内存、错误与日志
- 内存分配显式传递 `std.mem.Allocator`，部分初始化路径必须使用 `errdefer` 完整回滚，失败与关闭路径与成功路径同等重要。
- 日志统一经 `src/observability/logger.zig` 输出，每模块定义稳定 `SCOPE`（有请求上下文时优先使用 `*WithId`），禁止记录密钥、凭据或不必要完整报文。

## 5. 扩展落点

| 扩展方向 | 推荐落点 |
| --- | --- |
| 新增上游调度策略或分组行为 | `src/upstream/{mod,server,group,strategy*}.zig` 与 `src/upstream/resolver/` |
| 新增出站 DNS 传输协议 | `src/outbound/dns_client/`（分离 client / connection / session / codec / state，复用 `wire` / `transport` / `compat`） |
| 新增入站 listener 协议 | 在 `src/ingress/manager.zig` 显式注册，复用 `src/query/operation.zig` 与 `src/runtime/listener/` |
| 新增平台系统能力 | 先在 `src/platform/compat/` 封装三平台实现，再供上层调用 |

## 6. 变更验证建议

根据改动范围选择最小充分验证命令：

| 改动范围 | 建议验证命令 |
| --- | --- |
| 业务逻辑、配置、规则、资源或运行时 | `zig build format` + `zig build test` |
| 涉及真实进程行为（CLI、监听、背压、停机等） | 追加 `zig build test-integration` |
| 涉及公网协议兼容性或上游 canary | 追加 `zig build test-network` |
| 改动 `build.zig` 或 `build_support/` | `zig build format` + `zig build test-build-system` |
| 完整发布前验收（需要公网） | `zig build test-all` |
| 仅文档或 Schema 改动 | 校验 JSON 合法性、链接有效性及示例与配置合同一致 |

---

相关文档：

- [构建与打包](/cn/development/build.md)
- [测试体系](/cn/development/testing.md)
- [基准测试与内存工具](/cn/development/benchmark.md)
