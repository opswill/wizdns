# 监控配置（global.metrics）

`global.metrics` 用于启用 WizDNS 的 HTTP/1.1 管理观测端口，提供两个固定只读路径：

| 路径 | Content-Type | 用途 |
|---|---|---|
| `GET /metrics` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus 文本格式，适合 Prometheus、VictoriaMetrics、Grafana Agent 等采集 |
| `GET /stats` | `application/json` | 面向人工排查的 JSON 摘要，包含 Top Domains 等高基数信息 |

> 只要配置了 `global.metrics` 对象（即使是 `{}`）即启用管理端口，无需 `enabled` 字段；省略或设为 `null` 时关闭。

## 完整配置：启用本机管理端口并验证

以下配置以默认地址端口 `127.0.0.1:9153` 开启管理接口：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "metrics": {}
  },
  "listeners": [
    {
      "name": "local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

启动 WizDNS 后，先发送一次测试查询，再访问两个只读端点验证：

```sh
dig @127.0.0.1 -p 5353 example.com A
curl http://127.0.0.1:9153/stats
curl http://127.0.0.1:9153/metrics
```

## 字段说明

| 字段 | 类型 | 必填 | 默认值 | 范围与说明 |
|---|---|---|---|---|
| `address` | `string` | 否 | `127.0.0.1` | 管理端口监听地址，必须是合法 IPv4 或 IPv6 字面量 |
| `port` | `integer` | 否 | `9153` | 管理端口监听端口，范围 `1`–`65535`，不得与同地址的 TCP 类 listener 冲突 |

### 自定义监听地址与端口

默认仅绑定 `127.0.0.1:9153`，如需内网采集可将 `global.metrics.address` 改为内网网卡 IP：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
    }
  },
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

## Prometheus 与 `/stats` 的选择

| 端点 | 适用场景 | 特点 |
|---|---|---|
| `/metrics` | 机器采集 | 文本格式、labels 稳定，适合告警与仪表盘；耗时直方图 `le` 与 `_sum` 均以秒为单位（如 `le="0.001"` 表示 `<= 1 ms`） |
| `/stats` | 人工排查 | 直接提供 `avg_latency_ms`、`success_rate`、`memory_rss_mb` 与 Top Domains 等预计算摘要 |

`/stats` 的 `dns` 对象包含查询摘要与 Top Domains；`listeners`、`upstreams`、`upstream_groups`、`resources`、`cache`、`management` 等为顶层对象。

## 快速定位故障在哪一段

1. 请求 `/stats`。若无法连接，检查是否启用了 `global.metrics` 以及地址与端口是否正确。
2. 向 DNS 监听器发送一次测试查询，对比前后 `/stats` 中的 `dns` 和 `listeners` 计数。
3. 若监听器收到请求但上游计数未变，先排查本地回复、拒绝和缓存命中；若上游计数增加却无可用答复，排查超时、失败与并发拒绝，再结合[查询日志](/cn/configuration/log.md)追踪单次请求。

## 核心观测维度与压力指标

WizDNS 覆盖以下观测维度：

- **进程与运行时**：版本、运行时长、RSS、虚拟内存、CPU 时间、近 30 秒 CPU 使用率、打开 FD 数、线程数、socket 资源错误。
- **Listener**：请求数、响应码、请求类型、地址族、活动与峰值连接数、关闭原因、在途请求数、容量上限与过载拒绝。
- **Upstream 与 Group**：请求数、RCODE、时延直方图、EWMA、超时、失败、熔断状态、连接复用、查询预算、连接容量、错误分类与组内成员选中次数。
- **Rule / Action**：规则命中、request / response 阶段统计以及 `forward` / `reject` / `drop` / `reply` / `modify` / `continue`。
- **Logger**：队列容量、水位、丢弃计数、慢 sink 与文件写入错误。
- **Cache / Resource / Refresh**：DNS 缓存、资源快照更新与后台刷新队列。
- **Top Domains**：仅在 `/stats` 中提供，避免向 Prometheus 引入高基数域名标签；查询量来自采样估算，适合排序与趋势排查，不作为精确计费依据。

### 排障优先关注的预算与压力指标

整体关系：监听器接入容量决定可接入多少前台工作量，上游查询容量决定单个 upstream 的份额上限，对应的 `*_exhausted_total`、`rejected_*` 与日志错误计数用于定位背压与输出故障。

- **进程资源水位**：
  - `wizdns_process_resident_memory_bytes` / `wizdns_process_peak_resident_memory_bytes`
  - `wizdns_process_open_fds` / `wizdns_process_fd_limit` / `wizdns_process_fd_utilization`
  - `wizdns_process_threads` / `wizdns_process_socket_resource_errors_total`
- **监听器接入容量**：
  - `wizdns_listener_runtime_hard_active_units` / `wizdns_listener_runtime_hard_result_queue`
  - `wizdns_listener_runtime_rejected_connections_total` / `wizdns_listener_runtime_rejected_ingress_queue_total`
  - `wizdns_listener_runtime_h2_stream_capacity` / `wizdns_listener_runtime_h2_stream_used` / `wizdns_listener_runtime_h2_stream_rejected_total`
  - `wizdns_listener_runtime_quic_stream_capacity` / `wizdns_listener_runtime_quic_stream_used` / `wizdns_listener_runtime_quic_stream_rejected_total`
  - `wizdns_listener_runtime_quic_id_range_capacity` / `wizdns_listener_runtime_quic_id_range_used` / `wizdns_listener_runtime_quic_id_range_rejected_total`
  - `wizdns_listener_runtime_quic_native_capacity_bytes` / `wizdns_listener_runtime_quic_native_used_bytes` / `wizdns_listener_runtime_quic_native_rejected_total`
- **上游查询容量**：
  - `wizdns_upstream_target_concurrency` / `wizdns_upstream_budget_rejected_total`
  - `wizdns_upstream_transport_connection_budget_target` / `wizdns_upstream_transport_peer_stream_capacity_total`
  - `wizdns_upstream_transport_errors_total`
  - `wizdns_upstream_quic_native_capacity_bytes` / `wizdns_upstream_quic_native_used_bytes` / `wizdns_upstream_quic_native_rejected_total`
- **日志输出**：
  - `wizdns_logger_dropped_total{level="debug|info|warn|error"}`（后台写日志队列满时按级别丢弃，避免阻塞主路径）
  - `wizdns_logger_slow_sink_total`
  - `wizdns_logger_sink_write_error_total`（文件写入失败次数，包含轮转后无法重开活动文件）

### 缓存与刷新指标

| 模块 | `/stats` 与 Prometheus 前缀 | 关键指标与说明 |
|---|---|---|
| 缓存 | `cache` / `wizdns_cache_*` | `hits` 与 `misses` 仅计实际查找，`bypasses` 单列，包含请求阶段禁用缓存的轮次；`hit_rate` 在 JSON 为百分比字符串、在 Prometheus 为 `0`–`1` 比例；`uncacheable` 计存储层拒存的答复。前台响应规则禁止写入时不会增加 `bypasses` 或 `uncacheable`。`allocation_failures` 计分配失败。命中交付最终答复，但此前步骤可能已因 `continue` 回源。 |
| 后台刷新 | `refresh` / `wizdns_refresh_*` | 开启 `stale_ttl` 或 `prefetch_threshold` 时暴露排队数、活动数、`payload_bytes`、`peak_payload_bytes`、`payload_limit_bytes`；`processed_total` 计出队数；终态含 `stored_total`、`superseded_total`、`uncacheable_total`、`timeout_total`、`canceled_total`、`failed_total`；有效刷新答复因响应策略或零寿命而使旧条目失效时计入 `uncacheable_total`。`payload_rejected_total` 已计入 `rejected_total`。 |

## 安全建议与常见排错

- **安全建议**：默认仅监听 `127.0.0.1`，不建议直接绑定 `0.0.0.0`；远程采集优先经反向代理、内网 ACL 或防火墙隔离。管理端口仅提供只读接口，不应与公网 DNS/DoH 入口复用。
- **无法访问管理端口时，依次检查**：
  1. 配置中是否包含 `global.metrics` 对象。
  2. `global.metrics.port` 是否在 `1`–`65535` 范围内，且未与 TCP 类 listener 端口冲突。
  3. `global.metrics.address` 是否为合法的 IPv4 / IPv6 字面量。
  4. 启动日志中是否有 metrics 端口绑定或启动失败报错。

## 细节与内部机制

### HTTP 协议与状态码行为

- 仅接受 `HTTP/1.0` / `HTTP/1.1` 的 `GET` 请求，返回响应后携带 `Connection: close` 关闭连接。
- 请求行与请求头合计上限为 `4096` 字节，超限返回 `431 Request Header Fields Too Large`。
- 非 `GET` 返回 `405 Method Not Allowed`（带 `Allow: GET`）；未知路径返回 `404`；畸形请求返回 `400`；快照失败返回 `500`。

### 关键指标口径说明

| 指标维度 | 口径与注意事项 |
|---|---|
| 虚拟内存（Windows） | 采用私有提交量（`PrivateUsage`），与含共享页的工作集无大小包含关系。 |
| 线程数 | `wizdns_process_threads` / `server.threads` 直接读取 OS 当前进程线程数（Linux/macOS/Windows），非 worker 配置推算；取数失败时为 `0`。 |
| 峰值常驻内存 | `wizdns_process_peak_resident_memory_bytes` / `server.memory_peak_rss_mb` 读取 OS 生命周期 RSS 峰值（`VmHWM` / `PeakWorkingSetSize` / `resident_size_max`），含启动预热且重启重置，两值相减不代表区间峰值。 |
| 资源快照估算 | `resources.<名称>.snapshot_bytes` 与 `snapshot_components.regex` 估算自有数据与 PCRE2 编译块，不含编译临时区、匹配 scratch 与分配器开销，不是进程 RSS 上限。 |
| 上游时延与发布 | `lane_queue_wait` 计入队至提交 driver（提交前取消不记样本）；`lane_completion_latency` 计提交至协议完成。明细计数与直方图在 owner 每轮及停机时批量发布，预算与熔断即时更新。EWMA 在 `/stats` 为毫秒、在 `/metrics` 为秒；本地预算拒绝不计为远端失败。 |

### 传输槽位与原生额度说明

| 指标维度 | 口径与注意事项 |
|---|---|
| H2 / QUIC stream 槽 | 计量 listener 共享物理槽（覆盖接收、查询、发送与关闭等待），不等于活动查询数，也不重复计入 `Q`；`/stats` 位于 `listeners.<名称>.connections.runtime` 下的 `h2_stream_*` 与 `quic_stream_*`。 |
| 数据报包存储丢弃 | `ingress_queue_dropped` 包含因共享 packet 存储不可用丢弃的 UDP/QUIC 包（排除空接收与 WouldBlock），不同于 `Q` 准入拒绝；UDP 无响应时结合 `result_queue_dropped` 排查。 |
| QUIC 原生字节额度 | 计量单 listener 或 server 共享的 `ngtcp2` / `nghttp3` 额度（含分配头与 realloc 重叠块，不含 BoringSSL/nghttp2/RSS）。`capacity` 为上限非预分配，`rejected` 仅计额度不足；DoH auto 已准备的 QUIC 额度在其他候选激活时同样可见。 |
| QUIC 队列与缓冲 | 入口与完成队列按 listener 聚合，不随 `worker_count` 翻倍；`packet_buffer_allocated` / `packet_buffer_bytes` 含接收缓冲与共享发送快照，非进程 RSS。 |

### 事件后端与回退

排查连接延迟或平台差异时，先确认实际使用的事件后端，再检查等待错误与资源积压。事件后端自动选择，无需配置。

| 范围 | `/stats` JSON 路径 | Prometheus 前缀 | 业务标签 |
|---|---|---|---|
| DNS 监听器 | `listeners.<名称>.connections.runtime.wait` | `wizdns_listener_runtime_` | `listener`、`protocol` |
| 上游 | `upstreams.<名称>.runtime.wait` | `wizdns_upstream_runtime_` | `upstream` |
| 管理端口 | `management.wait` | `wizdns_management_runtime_` | 无 |

指标名由上表前缀加下表后缀组成（均为当前值 gauge，非历史切换次数或连接数）：

| JSON 字段 | 指标后缀 | 用途 |
|---|---|---|
| `backend_instances` | `event_backend_instances{backend="…"}` | 当前各后端的事件循环实例数 |
| `fallback_instances` | `event_backend_fallback_instances{backend="…"}` | 当前处于回退状态的实例数 |
| `migrating_instances` | `event_backend_migrating_instances{backend="…"}` | 尚未完成后端切换的实例数 |
| `fallback_reasons` | `event_backend_fallback_reason_instances{reason="…"}` | 当前回退原因分布 |

`backend` 可为 `epoll`、`kqueue`、`iocp`、`poll`、`wsapoll`、`unknown`（`unknown` 不能当作 `poll`；Windows 可能使用 `iocp` 或 `wsapoll`，以实际指标与日志为准）。

排障建议：

1. `fallback_instances` 非零时检查 `reason`：`unsupported_backend` 表示原生能力不可用，`unsupported_provider` 表示 socket provider 不支持，`other` 为未分类值，需结合错误日志确认（并非所有错误都会自动降级）。
2. `migrating_instances` 持续不归零时，查看对应监听器或上游的 `event backend` 日志（`kind` 为当前后端、`fallback` 为原因、`migrating` 表示切换是否未完成）。
3. 迁移完成后应显示 `migrating=false` 与新后端。资源不足、无效注册、等待或唤醒故障需修复根因，不能依赖自动回退。

多事件循环分别更新状态，并发抓取时各字段可能短暂不同步，请勿以单次快照的加总差异判断故障。

### 等待活动与资源积压

上述三个 `wait` 对象还包含以下指标（带 `_total` 为累计计数器，其余为 gauge）：

| JSON 字段 | 指标后缀 | 含义 |
|---|---|---|
| `calls` | `wait_calls_total` | 等待入口调用尝试次数（含失败尝试） |
| `ready_entries` | `wait_ready_entries_total` | 返回的就绪项数量（非 DNS 完成数） |
| `empty_returns` | `wait_empty_returns_total` | 无就绪项的成功返回（含超时与非阻塞探测） |
| `errors` | `wait_errors_total` | 等待入口返回的错误（含 interruption） |
| `fd_samples` | `wait_fd_samples_total` | 每次等待持有的 watch 与内部唤醒源数量之和 |
| `fd_peak` | `wait_fd_peak` | 单次等待集合的历史峰值 |
| `watches` | `wait_watches` | 当前持有的 watch 数（含等待注销确认项；不含内部唤醒句柄，不等于进程 FD 总数或在途查询数） |
| `ready_objects` | `wait_ready_objects` | 当前待调度的对象数（同一对象的多种原因合并计数） |
| `retiring_watches` | `wait_retiring_watches` | 等待注销确认被消费的 watch 数（`watches` 的子集） |

使用建议：

- 用 `rate(...wait_errors_total[5m])` 观察等待错误是否持续增长，结合日志区分 interruption 与后端故障（就绪事件中的 HUP/ERR 不计作等待错误）。
- 用 `rate(...wait_ready_entries_total[5m])` 观察事件活动趋势；单个 FD 可产生多个事件，不能当作 QPS。
- 用同窗口内 `fd_samples` 增量除以 `calls` 增量估算平均等待集合大小；`fd_peak` 是生命周期内单次等待最大值，而非多循环 FD 总和。
- 在空闲或连接关闭后观察 `ready_objects` 与 `retiring_watches` 是否回落；持续积压应结合连接错误、超时和关闭日志排查，不能凭单次非零样本断定泄漏。
- `wait.backend_calls`（`wait_backend_calls_total{backend="…"}`）统计各后端累计等待调用，回退后不清零，不能用于判断当前后端，也不等于内核 syscall 次数。
- 以上指标覆盖已挂载的主事件循环（不含辅助等待或全部进程 FD）；HTTP 抓取会影响 `management.wait`，请勿归因于 DNS 流量。计数器在所属实例重建后重置，固定上游 runtime 持续累计至 resolver 停机。

## 相关文档

- [全局配置（global）](/cn/configuration/global.md)
- [缓存配置（global.cache）](/cn/configuration/cache.md)
- [日志配置（global.log）](/cn/configuration/log.md)
