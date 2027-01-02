# 架构与开发规范

WizDNS 使用 Zig（最低版本见 `build.zig.zon`，当前 `0.17.1`）编写，覆盖 Linux、macOS、FreeBSD 与 Windows。本页按开发常用顺序介绍模块分层、扩展落点、验证命令、编码规范与核心并发实现。

## 架构总览与目录职责

依赖方向由 `tests/checks/test_source_boundaries.zig` 自动校验（运行 `zig build test` 检查；虚线表示仅在不可避免时允许）：

```mermaid
flowchart TD
  subgraph Entry["入口与配置装配"]
    app["app"]
    config["config"]
  end

  subgraph Pipeline["查询与业务流水线"]
    ingress["ingress"]
    query["query"]
    rules["rules"]
    cache["cache"]
    resources["resources"]
  end

  subgraph Egress["上游调度与出站"]
    upstream["upstream"]
    outbound["outbound"]
  end

  subgraph Base["基础协议与平台层"]
    wire["wire"]
    transport["transport"]
    runtime["runtime"]
    observability["observability"]
    platform["platform"]
  end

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
  outbound --> observability
  outbound --> platform

  resources --> transport
  resources --> runtime
  resources --> observability
  resources --> platform

  transport --> platform
  runtime --> platform
  wire -.-> platform
```

`src/` 按职责划分为 14 个目录：

| 目录 (`src/`) | 职责与边界 |
| --- | --- |
| `app` | 启动编排、生命周期与配置装配；不设 `global` 容器；metrics 归 `observability/metrics_registry.zig`，cache 由 `app/cache_runtime.zig` 注入 `query.Dispatcher` |
| `config` | 配置 DTO、JSON 加载、规则编译与业务校验；不执行规则 |
| `ingress` | 入站 listener、连接/session 生命周期、请求解析与响应写回 |
| `query` | 完整查询流水线：校验、请求规则、路由后缓存查找、上游调用、响应规则、缓存写入与刷新编排 |
| `rules` | 请求/响应匹配及 `mark` / `continue` / `reject` / `modify` / `reply` 动作 |
| `upstream` | 上游目标、分组、调度策略、预算、熔断与 resolver 入口 |
| `outbound` | 出站 DNS/HTTP client；不含规则、缓存或 listener 语义 |
| `wire` | DNS/DoH/ALPN 线格式与方向无关 helper；不依赖业务域 |
| `transport` | TLS、SOCKS5、QUIC 与通用 I/O；不执行 DNS 业务 |
| `runtime` | 队列、poller、arena、shutdown 等基础机制；`runtime/listener/` 仅放跨协议复用的 listener runtime |
| `resources` | `source fetch -> format decode -> index build -> snapshot publish -> query match` |
| `cache` | 统一 DNS 报文存储、TTL、CLOCK 驱逐与统计；命中阶段、key、规则上下文与 refresh 编排归 `query` |
| `observability` | logger、metrics、格式化与观测数据 |
| `platform` | 跨平台 compat 与第三方 C bindings |

## 扩展落点与最小验证

### 常见扩展位置

| 扩展方向 | 推荐落点 |
| --- | --- |
| 新增上游调度策略或分组行为 | `src/upstream/{mod,server,group,strategy*}.zig` 与 `src/upstream/resolver/` |
| 新增出站 DNS 传输协议 | `src/outbound/dns_client/`（分离 client / connection / session / codec / state，复用 `wire` / `transport` / `compat`） |
| 新增入站 listener 协议 | 在 `src/ingress/manager.zig` 显式注册，复用 `src/query/operation.zig` 与 `src/runtime/listener/` |
| 新增平台系统能力 | 先在 `src/platform/compat/` 封装跨平台实现（Linux、macOS、FreeBSD、Windows），再供上层调用 |

### 按改动范围选择验证命令

| 改动范围 | 建议验证命令 |
| --- | --- |
| 业务逻辑、配置、规则、资源或运行时 | `zig build format` + `zig build test` |
| 事件后端、owner 生命周期（无第三方协议库） | 追加 `zig build test-events` |
| 真实进程行为（CLI、监听、背压、停机等） | 追加 `zig build test-integration` |
| 公网协议兼容性或上游 canary | 追加 `zig build test-network` |
| `build.zig` 或 `build_support/` | `zig build format` + `zig build test-build-system` |
| 完整发布前验收（需要公网） | `zig build test-all` |
| 仅文档或 Schema 改动 | 校验 JSON 合法性、链接有效性及示例与配置合同一致 |

## 编码、命名与文件规范

- **Zig 0.17+ 与格式化**：仅使用 Zig 0.17+ 语法与标准库接口，禁用已移除或废弃 API；提交前运行 `zig build format`（仅检查使用 `zig build format -Dfmt-check=true`）。
- **首行功能注释**：源码与测试文件须保留首行功能注释（由 `test_source_boundaries.zig` 校验）；其余代码保持自解释，仅在业务规则、非显而易见算法、兼容性或性能/安全权衡处补充简注。
- **源码洁净度**：`src/` 禁止包含 `test` 块、`std.testing`、`testing.zig`、`pub const testing` 或 `ForTest` / `forTest` / `onlyForTest` / `test_mode` 等测试 hook（测试统一归 `tests/`）；禁止提交或依赖 `zig-out/`、`.zig-cache/`、`zig-cache/`。
- **命名与文件粒度**：
  - `query` 表示业务流水线（不用 `resolver`）；`wire/dns` 表示 DNS 线格式；`upstream` 表示目标与调度，`outbound` 表示出站 client。
  - `manager.zig` 仅做生命周期聚合；`driver` 仅用于驱动外部状态机或协议库回调；`mod.zig` 只做导出；避免 `common` / `core` / `helpers` / `misc` / `utils` 等模糊文件名。
  - 手写业务文件超过 700 行应复查职责，超过 1000 行默认拆分（compat、生成数据与绑定除外）。
  - 删除过渡层后不保留旧路径重导出、短别名或单层薄封装。

## 核心子系统设计原则

### 配置管线
- `src/config/{types,loader,parser,validator}.zig` 分别负责类型/默认值、`std.json.Scanner + Diagnostics` 加载、规则编译与业务校验；默认值保持唯一来源，无隐藏 fallback。
- 新增或修改配置项时，必须同步更新 `types` / `loader` / `parser` / `validator`、仓库根 [config.schema.json](https://github.com/opswill/wizdns/blob/main/config.schema.json)、相关测试以及中英文文档与示例。

### 运行时容量与资源边界
- 采用「少数显式配置 + 内部线性派生」：由 `app` 统一派生并注入 listener（`Q`）、upstream（`U`）与 refresh（`R`）预算，子模块不自行读取隐藏默认值。
- 前台查询并发、单 server 上游并发与后台刷新并发三者相互独立；本地准入或资源耗尽不得惩罚远端健康度或上游组评分。
- 所有入站与出站的稳定记录、流槽、连接路由与 QUIC 原生内存额度按所属 listener 或 server 共享，不在热路径动态扩容。

### 查询流水线与异步所有权
- 入站请求统一走 `ingress -> query.operation.Operation -> upstream.Upstream.submitAsync()`，不阻塞 listener / query owner 线程，也不引入 caller 轮询。
- 出站 client 对连接、HTTP、QUIC、stream、超时和空响应保持 **fail-fast**，不做请求级重试或隐藏回退；高可用、故障切换、竞速与熔断统一由 `upstream` 策略层处理。
- 跨 owner 线程传递的输入须拥有独立生命周期；响应体统一使用 `ResponseBody` 与 `ResponseBody.moveFrom()` 转移所有权；cancel 与 completion 经 generation gate 门控，迟到结果只释放并丢弃。

### 规则、资源与 DNS 缓存
- 请求规则与路由每次执行。确定有效查询和逻辑上游后按监听器、逻辑上游与规则组至多查一次缓存；命中跳过上游与响应规则，递减 TTL 并恢复 TXID 与 Question 大小写。
- 仅提交最终可复用的转发答复，请求直答不入库；响应 `continue` 从下一组重选路由与键。`resources` 与 `rules` 不维护独立结果缓存，资源发布通过 policy epoch 使旧缓存条目失效。
- `modify.set.cache=false` 在请求阶段关闭本轮读写与刷新，在响应阶段禁止最终答复入库。刷新得到有效但禁止入库或零寿命的答复时，仅删除同键、同策略版本、同代次条目。

### 内存、错误与日志
- 内存分配显式传递 `std.mem.Allocator`，部分初始化路径必须使用 `errdefer` 完整回滚，失败与关闭路径与成功路径同等重要。
- 日志统一经 `src/observability/logger.zig` 输出，每模块定义稳定 `SCOPE`（有请求上下文时优先使用 `*WithId`），禁止记录密钥、凭据或不必要完整报文。

## 监听与上游的并发实现

下文用 `W` 表示监听器的 `worker_count`，`Q` 和 `U` 分别表示监听器和单个上游服务器的 `query_concurrency`。

### 共享预算与准入
- **查询预算（`Q`）**：`query_concurrency` 是一个配置 listener 的共享查询硬上限，涵盖全部 worker 与启用传输（混合 DoH 的 H1/H2/H3 共用同一预算）。缓存命中、规则直接回复和转发均计入，`continue` 保留原名额；后台刷新使用独立预算（`R`）。
- **连接预算（初始 `Q`）**：连接存储使用独立的共享名额，排队、TLS 握手和空闲复用连接均占用直到最终销毁。混合 DoH 的 TCP 与 H3 共用该连接预算；查询完成不释放连接名额。流式入口与 H1/H2 交接队列共用槽池，不按 `W` 平均切片。

### 流式与 QUIC 存储及原生内存额度
- **H2 stream 存储**：接收中、等待查询和等待发送的 stream 共用 listener 级有界存储；慢速上传或响应背压可能在活动查询未满 `Q` 时耗尽存储并关闭相关连接。通过 `wizdns_listener_runtime_h2_stream_{capacity,used,rejected_total}` 观察。
- **DoQ/H3 stream 存储（`2Q`）**：请求 stream 从打开、接收、查询到等待发送/ACK、关闭回收共用 listener 级有界存储（不按连接分别分配 `Q`）。耗尽时关闭触发压力的连接，其他连接仍可推进；通过 `wizdns_listener_runtime_quic_stream_{capacity,used,rejected_total}` 观察。
- **QUIC 乱序 stream ID 历史区间**：共用 listener 级有界存储。请求完成后未填平空洞的区间继续占用，填平空洞或连接销毁后释放；耗尽会关闭触发压力的连接。通过 `wizdns_listener_runtime_quic_id_range_{capacity,used,rejected_total}` 观察。
- **监听器 QUIC 原生内存额度**：同一 listener 的 `ngtcp2` / `nghttp3` 原生分配共享字节上限：`20 MiB + 128 KiB * 2Q`（不按 worker 或连接复制，也不预分配）。控制包、握手或重传可能在 `Q` 未满时耗尽额度并导致连接创建失败或关闭；通过 `quic_native_*` 指标观测（不含 TLS 或进程总内存）。

### 线程模型与收发所有权（`W`）

| 监听器类型 | 线程模型 | 说明 |
| --- | --- | --- |
| TCP / DoT | `W` 个 poller + 1 个 accept 线程 | 共享 `Q` 与连接预算 |
| DoH stream（H1/H2） | `W` 个 poller + 1 个 accept 线程 | 在 poller 线程内原地完成 TLS ALPN 路由与 H1/H2 驱动，未启用版本不分配状态；省略 `worker_count` 时默认 `W=4`（共 5 线程） |
| UDP | `W=1`：1 线程内联；`W>1`：Linux/FreeBSD 为 `W` 线程，macOS/Windows 为 `W+1` 线程 | Linux/FreeBSD 使用独立 `SO_REUSEPORT` socket 内联处理（零跨线程移交）；macOS/Windows 由单 socket 线程按 datagram 轮询分发给 `W` 个查询 owner；响应从原接收 socket 发出 |
| DoH3 / DoQ | `W=1`：1 线程内联；`W>1`：`W` 个连接 owner + 1 个 socket 收发线程 | 同一连接的 Initial、重传、Retry、所有 CID 和 stream 固定到同一 owner；混合 DoH 中省略 `worker_count` 时 H3 独立默认 `W=2`（3 线程），显式设置同时覆盖流式与 H3 |

> 所有 owner 共享查询 `Q`、连接和 stream 存储，不按 `W` 切分；发送快照另有共享上限。增大 `W` 不保证单连接跨线程执行或吞吐线性提升。

### 上游固定拓扑与 QUIC 原生额度
- 上游 runtime 在服务启动前完成准备，初始化失败会中止启动并回滚。固定 driver/owner 池保留至停机；空闲连接可按协议超时关闭，后续查询由原 owner 重建连接。本地预算拒绝不会增加远端失败惩罚或触发熔断。
- DoQ/H3 的 `ngtcp2` / `nghttp3` 原生分配由同一 server 的全部 driver 和 DoH auto 候选共享字节额度：`20 MiB + 128 KiB * 2U`（不预分配、不扩大 `U`）。控制包或尚未结束的协议借用耗尽额度时，按本地资源失败终止查询或连接，不惩罚远端健康、不自动重投；通过 `wizdns_upstream_quic_native_*` 观测（TLS 与响应 backing 单独持有）。

## 禁止依赖矩阵

| 源模块 | 禁止依赖的模块 |
| --- | --- |
| 所有非 `app` 模块 | `app` |
| `platform` | 全部上层模块 |
| `wire` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config` / `observability` |
| `runtime` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` |
| `config` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `observability` / `transport` |
| `transport` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config` |
| `observability` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `transport` |
| `outbound` | `ingress` / `query` |
| `upstream` | `ingress` |
| `rules` | `ingress` / `upstream` / `outbound` |
| `resources` | `ingress` / `query` / `upstream` / `cache` / `config` / `rules` / `outbound` |

> **跨平台隔离**：仅 `src/platform/**` 可直接调用 `std.posix`、`std.os`、`std.c`、平台 syscall 或 Win32 API；上层业务必须通过 `src/platform/compat/` 扩展并访问系统能力。

---

相关文档：

- [构建与打包](/cn/development/build.md)
- [测试体系](/cn/development/testing.md)
- [基准测试与内存工具](/cn/development/benchmark.md)
