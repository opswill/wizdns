#### 监控配置（global.metrics）

`global.metrics` 用于启用 WizDNS 的管理观测端口。启用后会额外监听一个 HTTP/1.1 端口，提供三个固定路径：

- `/metrics`：Prometheus 文本格式，适合 Prometheus、VictoriaMetrics、Grafana Agent 等抓取
- `/stats`：面向人读的 JSON 摘要，包含 Top Domains 等高基数信息
- `/health`：简单健康检查，固定返回 `{"status":"ok"}`

管理接口仅接受 `GET`，读取完整请求头后响应并关闭连接。请求行与请求头合计最多 4096 字节，超限返回 `431 Request Header Fields Too Large`。

> 说明：只要 `global.metrics` 对象出现，就表示启用该管理端口；不需要额外的 `enabled` 字段。

---

#### 一、最小配置

```json
{
  "global": {
    "metrics": {}
  }
}
```

最小配置下使用默认值：

- `address = "127.0.0.1"`
- `port = 9153`

这意味着管理接口默认只绑定本机，不会意外暴露到公网。

---

#### 二、完整配置

```json
{
  "global": {
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
    }
  }
}
```

字段说明如下：

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `address` | string | `127.0.0.1` | 否 | Metrics HTTP 监听地址 |
| `port` | integer | `9153` | 否 | Metrics HTTP 监听端口 |

---

#### 三、访问方式

启动后可直接访问：

```bash
curl http://127.0.0.1:9153/health
curl http://127.0.0.1:9153/metrics
curl http://127.0.0.1:9153/stats
```

返回语义：

- `/health`：只检查管理端口可用性，不代表上游 DNS 可用
- `/metrics`：返回低基数、适合时序数据库采集的监控项
- `/stats`：返回按业务分组的人类可读摘要

---

#### 四、当前会暴露什么

当前 metrics 端口覆盖以下几类信息：

- 进程与运行时：版本、运行时长、RSS、虚拟内存、CPU 时间、近 30 秒 CPU 使用率、打开 FD 数、线程数、socket 资源错误。Windows 的虚拟内存指标使用私有提交量（PrivateUsage），与包含共享页的工作集没有大小包含关系。
- Listener：请求数、响应码、请求类型、地址族、连接活动数、峰值、关闭原因、在途请求数、容量上限和过载拒绝统计
- Upstream：请求数、RCODE、时延直方图、EWMA、超时、失败、熔断状态、连接复用，以及 查询预算、连接容量和错误分类
- Upstream Group：请求数与成员选中次数
- Rule / Action：规则命中、request/response phase 统计、forward/reject/drop/reply/modify/continue
- Logger：队列容量、水位、丢弃、慢 sink 和文件写入错误
- Cache / Resource / Refresh：DNS 缓存、资源更新、刷新队列
- Top Domains：仅在 `/stats` 可见，避免为 Prometheus 引入高基数域名标签；查询量来自采样估算，适合排序和趋势排查，不作为精确计费数据

`wizdns_process_threads` 与 `/stats` 的 `server.threads` 在 Linux、macOS、Windows 上读取操作系统报告的当前进程线程数，不从 listener worker 配置推算。线程取数失败时导出值保留为零，不表示进程没有线程。

`wizdns_process_peak_resident_memory_bytes` 与 `/stats` 的 `server.memory_peak_rss_mb` 返回操作系统报告的进程生命周期驻留内存峰值（Linux VmHWM、Windows PeakWorkingSetSize、macOS resident_size_max）。JSON 字段与 `memory_rss_mb` 一样使用 MiB；包含启动和预热，进程重启后重新开始。两个峰值相减不表示该区间内的内存峰值，也不等于对象分配账本或查询预算。

`resources.<name>.snapshot_bytes` 是资源快照的结构估算；`snapshot_components.regex` 和 Prometheus 的 `wizdns_resource_snapshot_component_bytes{component="regex"}` 包含自有 pattern 文本与 PCRE2 编译块。编译临时区、查询匹配 scratch、分配器开销不在该字段中；它不是进程 RSS 或内存硬上限。

---

上游 `lane_queue_wait` 从成功入队计至 owner 开始提交 driver；尚未开始驱动便取消的请求不产生该样本。`lane_completion_latency` 从 driver 提交计至协议完成，不包含 listener 消费队列。详细计数和直方图在 owner 每轮结束及停机时批量发布；预算、熔断与选路状态即时更新。EWMA 保留亚毫秒精度，`/stats` 中以毫秒输出（`latency_ewma_ms`），`/metrics` 中以秒输出（`wizdns_upstream_latency_ewma_seconds`）。本地准入拒绝计入预算/压力统计，不计为远端失败。

固定池只导出实际 driver 容量，不提供扩容建议或空闲 runtime 销毁计数。

#### 五、预算与压力指标

排障时建议优先看这几类指标：

- 进程资源水位：
  - `wizdns_process_resident_memory_bytes`
  - `wizdns_process_peak_resident_memory_bytes`
  - `wizdns_process_open_fds`
  - `wizdns_process_fd_limit`
  - `wizdns_process_fd_utilization`
  - `wizdns_process_threads`
  - `wizdns_process_socket_resource_errors_total`
- 监听器接入容量：
  - `wizdns_listener_runtime_hard_active_units`
  - `wizdns_listener_runtime_hard_result_queue`
  - `wizdns_listener_runtime_rejected_connections_total`
  - `wizdns_listener_runtime_rejected_ingress_queue_total`
  - `wizdns_listener_runtime_h2_stream_capacity`
  - `wizdns_listener_runtime_h2_stream_used`
  - `wizdns_listener_runtime_h2_stream_rejected_total`
  - `wizdns_listener_runtime_quic_stream_capacity`
  - `wizdns_listener_runtime_quic_stream_used`
  - `wizdns_listener_runtime_quic_stream_rejected_total`
  - `wizdns_listener_runtime_quic_id_range_capacity`
  - `wizdns_listener_runtime_quic_id_range_used`
  - `wizdns_listener_runtime_quic_id_range_rejected_total`
  - `wizdns_listener_runtime_quic_native_capacity_bytes`
  - `wizdns_listener_runtime_quic_native_used_bytes`
  - `wizdns_listener_runtime_quic_native_rejected_total`
- 上游查询容量：
  - `wizdns_upstream_target_concurrency`
  - `wizdns_upstream_budget_rejected_total`
  - `wizdns_upstream_transport_connection_budget_target`
  - `wizdns_upstream_transport_peer_stream_capacity_total`
  - `wizdns_upstream_transport_errors_total`
  - `wizdns_upstream_quic_native_capacity_bytes`
  - `wizdns_upstream_quic_native_used_bytes`
  - `wizdns_upstream_quic_native_rejected_total`
- 日志输出：
  - `wizdns_logger_dropped_total{level="debug|info|warn|error"}`
  - `wizdns_logger_slow_sink_total`
  - `wizdns_logger_sink_write_error_total`：文件写入失败次数，也包括轮转后无法重开活动文件的次数。

H2 stream 指标计量物理槽，包含接收中、等待查询和等待发送的 stream，不等于活动查询数；全部 H2 owner 共用同一存储。`/stats` 的 listener `connections.runtime` 同时提供 `h2_stream_capacity`、`h2_stream_used` 与 `h2_stream_rejected`。

DoQ/H3 的 QUIC stream 指标同样计量 listener 共享物理槽：从请求流打开、接收、查询到响应借用结束及关闭等待均占用，不等于活动查询数。`/stats` 的 listener `connections.runtime` 提供 `quic_stream_capacity`、`quic_stream_used` 和 `quic_stream_rejected`；这项容量不会重复计入查询 Q。

`ingress_queue_dropped` 还包含 UDP/QUIC 已接收但因共享 packet 存储不可用而丢弃的报文，按 listener runtime 聚合一次。空接收或 WouldBlock 不累计，且该计数不等于查询 Q 准入拒绝；UDP 无响应时应结合此计数和 `result_queue_dropped` 判断本地存储压力。

QUIC 原生字节指标计量同一 listener 或 server 共享的 ngtcp2/nghttp3 分配额度，包含分配头及移动 realloc 时同时存活的新旧块；两种库共用同一额度，不包含 BoringSSL、nghttp2、响应 backing 或 RSS。capacity 是按物理记录数派生的字节上限，不是预分配或常驻内存；used 是当前已保留额度，rejected 只累计额度不足的分配尝试，不包含底层 allocator 失败。`/stats` 在 listener 的 `connections.runtime` 和 upstream server 下提供 `quic_native_capacity_bytes`、`quic_native_used_bytes`、`quic_native_rejected`。DoH auto 的已准备 QUIC 额度在其他候选激活时也可见；这些字段不拥有或重复计算查询 Q/U。

QUIC 的入口队列和查询完成队列按 listener 聚合，容量不会随 W 重复相加。`packet_buffer_allocated` / `packet_buffer_bytes` 包含已创建的 QUIC 接收缓冲和启动准备的共享发送快照；不代表进程 RSS 或第三方库总占用。

正常运行时由后台线程写日志；队列满时丢弃日志并按级别累计计数，避免等待慢速日志输出。

这些指标的关系可以简单理解为：

- 监听器接入容量 决定系统愿意接入多少新工作量；
- 上游查询容量 决定单个 upstream 最多能占用多少份额；
- 对应的 `*_exhausted_total`、`rejected_*` 或 日志输出错误计数可定位回压和输出故障。

---

#### 缓存与刷新指标

启用时 `/stats` 提供一个 `cache` 对象。Prometheus 使用 `wizdns_cache_` 前缀，计数器以 `_total` 结尾。`hits`、`misses` 按实际查找计数，`bypasses` 单列。`hit_rate` 在 JSON 中为百分比字符串，在 Prometheus 中为 0–1 比例。命中交付最终答复，但同一请求可能因 `continue` 已经回源。`uncacheable` 统计拒绝存储的答复，`allocation_failures` 统计缓存分配失败。

开启过期返回或预取时，`refresh`（Prometheus 前缀 `wizdns_refresh_`）提供排队与活动数量、载荷字节数 `payload_bytes` 和峰值 `peak_payload_bytes`。`processed_total` 为出队数。终态分别为 `stored_total`、`superseded_total`（路由、版本、代次变化或策略终止）、`uncacheable_total`、`timeout_total`、`canceled_total` 和 `failed_total`。 `payload_limit_bytes` 为载荷上限，`payload_rejected_total` 仅统计因载荷超限拒绝的入队，已计入 `rejected_total`。

#### 六、Prometheus 与 /stats 的区别

| 端点 | 适用场景 | 特点 |
|---|---|---|
| `/metrics` | 机器采集 | 文本格式、labels 稳定、适合告警与仪表盘 |
| `/stats` | 人工排查 | 直接展示百分比、内存 MB、成功率、Top Domains 等摘要 |

例如：

- `/metrics` 中会看到 `wizdns_upstream_request_duration_seconds_bucket`
- 耗时直方图的 `le` 与 `_sum` 均以秒为单位（例如 `le="0.001"` 表示不超过 1 ms）。
- `/stats` 中会看到 `avg_latency_ms`、`success_rate`、`memory_rss_mb` 这类预计算字段

`/stats` 的 `dns` 对象包含查询摘要和 Top Domains；`listeners`、`upstreams`、`upstream_groups`、`resources`、`cache`、`management` 等是顶层对象。

---

#### 查看事件后端与回退

排查连接延迟或平台差异时，先确认实际使用的事件后端，再查看等待错误和资源积压。事件后端自动选择，无需配置。

`/stats` 中可分别查看：

| 范围 | JSON 路径 | Prometheus 前缀 |
| --- | --- | --- |
| DNS 监听器 | `listeners.<名称>.connections.runtime.wait` | `wizdns_listener_runtime_` |
| 上游 | `upstreams.<名称>.runtime.wait` | `wizdns_upstream_runtime_` |
| metrics HTTP 管理端口 | `management.wait` | `wizdns_management_runtime_` |

监听器指标带 `listener`、`protocol` 标签，上游指标带 `upstream` 标签；管理端口指标不带这些业务标签。以下指标名由表中的前缀加后缀组成：

| JSON 字段 | 指标后缀 | 用途 |
| --- | --- | --- |
| `backend_instances` | `event_backend_instances{backend="…"}` | 当前各后端的事件循环实例数 |
| `fallback_instances` | `event_backend_fallback_instances{backend="…"}` | 当前处于回退状态的实例数 |
| `migrating_instances` | `event_backend_migrating_instances{backend="…"}` | 尚未完成后端切换的实例数 |
| `fallback_reasons` | `event_backend_fallback_reason_instances{reason="…"}` | 当前回退原因分布 |

这些都是当前值（gauge），不是历史切换次数或连接数。`backend` 可为 `epoll`、`kqueue`、`iocp`、`poll`、`wsapoll`、`unknown`；`unknown` 不能当作 poll。Windows 可能使用 IOCP 或 WSAPoll，应以实际指标和日志为准。

排障建议：

1. `fallback_instances` 非零时，检查 `reason`。`unsupported_backend` 表示原生能力不可用，`unsupported_provider` 表示 socket provider 不支持；`other` 为未分类值，应结合错误日志确认，不能据此认定所有错误都会自动降级。
2. `migrating_instances` 持续不归零时，查看同一监听器或上游的 `event backend` 日志。日志中的 `kind` 是当前后端，`fallback` 是回退原因，`migrating` 表示切换是否尚未完成。
3. 迁移完成后应看到 `migrating=false` 和新的后端种类。资源不足、无效注册、等待或唤醒故障需要处理错误原因，不能期望通过自动回退恢复。

多个事件循环分别更新状态，并发抓取时各字段可能暂时不同步。不要使用某一次快照中的加总差异判断故障。

#### 等待活动与资源积压

上述三个 `wait` 对象还提供以下指标：

| JSON 字段 | 指标后缀 | 含义 |
| --- | --- | --- |
| `calls` | `wait_calls_total` | 等待入口调用尝试次数，包括失败尝试 |
| `ready_entries` | `wait_ready_entries_total` | 返回的就绪项数量，不是 DNS 完成数量 |
| `empty_returns` | `wait_empty_returns_total` | 没有就绪项的成功返回，包括超时和非阻塞探测 |
| `errors` | `wait_errors_total` | 等待入口返回的错误，包括 interruption |
| `fd_samples` | `wait_fd_samples_total` | 每次等待所持有的 watch 与内部唤醒源数量之和 |
| `fd_peak` | `wait_fd_peak` | 单次等待集合的历史峰值 |
| `watches` | `wait_watches` | 当前持有的 watch 数，包括等待注销确认的项 |
| `ready_objects` | `wait_ready_objects` | 当前待调度的对象数，同一对象的多种原因合并计数 |
| `retiring_watches` | `wait_retiring_watches` | 等待注销确认被消费的 watch 数，是 watches 的子集 |

带 `_total` 的指标是累计计数器，其余是 gauge。watch 是事件注册的生命周期记录；`watches` 不包含内部唤醒句柄，也不等于进程 fd 总数或 DNS 在途请求数。

- 使用 `rate(...wait_errors_total[5m])` 观察等待错误是否持续增加，并结合日志区分 interruption 与实际后端故障。就绪事件中的 HUP/ERR 不额外计作等待错误。
- 使用 `rate(...wait_ready_entries_total[5m])` 观察事件活动趋势；同一 fd 可能产生多个事件，不能把它当作 QPS。
- 用同一时间窗口内的 `fd_samples` 增量除以 `calls` 增量，估计平均等待集合大小。`fd_peak` 是生命周期内单次等待的最大值，不是多个事件循环同时打开 fd 数的总和。
- 在业务空闲或连接关闭后观察 `ready_objects`、`retiring_watches` 是否回落。持续积压应结合连接错误、超时和关闭日志排查，不能仅凭一个非零样本判断泄漏。

`wait.backend_calls` 对应 `wait_backend_calls_total{backend="…"}`，用于查看各后端累计承担的等待调用。它包含历史后端的调用，回退后不会清零，不能用于判断当前后端；调用数也不等于内核 syscall 次数。

这些指标覆盖已挂载的主事件循环，不包含所有辅助等待或进程内全部 fd。管理端口的 HTTP 抓取也会影响 `management.wait`，不能归因于 DNS 流量。计数器在所属实例重建后重新开始；固定上游 runtime 的累计值持续到 resolver 停机。并发快照不是原子联合快照，短窗口内不要要求调用数与返回数严格相等。

---

#### 七、安全建议

- 默认使用 `127.0.0.1` 即可，通常不建议直接绑定 `0.0.0.0`
- 若必须远程抓取，优先通过反向代理、内网 ACL 或主机防火墙限制来源
- 管理端口只提供读接口，不承担 DoH 业务流量，不建议与公网 DNS 查询入口复用

---

#### 八、排错建议

若访问不到 metrics 端口，优先检查：

1. 是否配置了 `global.metrics`
2. `global.metrics.port` 是否与 TCP 类 listener 冲突
3. `address` 是否是合法 IP/IPv6 字面量
4. 服务日志中是否出现 metrics 端口启动失败信息

相关文档：

- [全局配置（global）](/cn/configuration/global.md)
- [缓存（global.cache）](/cn/configuration/cache.md)
- [日志（global.log）](/cn/configuration/log.md)
