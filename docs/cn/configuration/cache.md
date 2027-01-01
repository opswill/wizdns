#### 缓存配置（global.cache）

WizDNS 提供两种可独立启用的 DNS 报文缓存，区别在于是否执行请求规则。

| 配置项 | 查询时机 | 命中后的行为 |
|---|---|---|
| `packet` | 请求规则之前 | 直接返回缓存响应，跳过请求规则、上游查询和响应规则 |
| `response` | 请求规则和路由之后 | 返回缓存响应，跳过上游查询和响应规则 |

不配置 `global.cache` 或只配置 `{}` 时，两类缓存都关闭。启用任一缓存时，必须提供 `max_entries` 或 `max_size` 至少一个容量限制；未提供的容量维度不限制。

`packet` 适合规则结果稳定、希望减少重复处理的场景。缓存会区分监听器和影响结果的请求条件；使用请求阶段的 `time_range` 规则时不能启用，以免缓存绕过时间策略。

`response` 适合每次查询仍需执行请求规则和路由的场景。不同监听器、上游和命中规则的缓存相互隔离。

两层缓存均使用包含标签长度和根字节的 DNS 名称，仅折叠 ASCII 大小写。标签内的点和标签分隔符对应不同的缓存键。

命中时会恢复本次请求的 transaction ID 和 Question 大小写，并按缓存时间递减记录的 TTL。带认证信息、无法安全复用或格式异常的报文会绕过缓存；包含 DNS COOKIE 的响应也不缓存，避免不同客户端共享 COOKIE。截断响应、转介响应、SERVFAIL 和 REFUSED 不缓存。

#### 配置结构

```json
{
  "global": {
    "cache": {
      "refresh_concurrency": 2,
      "packet": {
        "max_entries": 20000,
        "max_size": 64,
        "max_entry_size": 4096,
        "min_ttl": 0,
        "max_ttl": 86400,
        "negative_max_ttl": 300,
        "stale_ttl": null,
        "prefetch_threshold": null,
        "stale_reply_ttl": 30,
        "refresh_timeout_ms": 100
      },
      "response": {
        "max_entries": 20000,
        "max_size": 64,
        "max_entry_size": 65535,
        "min_ttl": 0,
        "max_ttl": 86400,
        "negative_max_ttl": 300,
        "stale_ttl": null,
        "prefetch_threshold": null,
        "stale_reply_ttl": 30,
        "refresh_timeout_ms": 100
      }
    }
  }
}
```

#### 公共字段

| 字段 | 默认值 | 说明 |
|---|---:|---|
| `max_entries` | 不限制 | 最大缓存条目数；与 `max_size` 至少配置一个 |
| `max_size` | 不限制 | 缓存条目占用上限，单位 MB；不等于进程总内存上限 |
| `max_entry_size` | packet: `4096`；response: `65535` | 单个 DNS 报文上限，单位字节，范围 `12` 到 `65535` |
| `min_ttl` | `0` | 正响应有效 TTL 下限；`0` 表示不延长，负响应始终不延长 |
| `max_ttl` | `86400` | 有效 TTL 上限；`0` 表示不限制 |
| `negative_max_ttl` | `300` | RFC 2308 负缓存上限；实际缓存时间为 SOA TTL、SOA.MINIMUM、该值和完整负响应中普通 RR TTL 的最小值 |
| `stale_ttl` | `null` | 过期后仍可返回旧响应的时间窗口（秒）；`null` 表示关闭 |
| `prefetch_threshold` | `null` | 剩余有效时间比例低于该值时后台刷新，范围 `0.0` 到 `1.0` |
| `stale_reply_ttl` | `30` | 返回过期缓存时使用的 TTL（秒） |
| `refresh_timeout_ms` | `100` | 过期缓存与预取的后台刷新超时（毫秒，`>= 1`） |

TTL 相关字段以秒为单位。`min_ttl` 大于上游 TTL 时会延长正响应的缓存时间，可能推迟 DNS 变更生效；不需要这一行为时保留默认值 `0`。

`max_size` 包含报文及缓存条目所需的管理数据，不包含进程的其他内存开销。

`global.cache.refresh_concurrency` 控制两类缓存共用的后台刷新并发，默认 `2`，范围 `1~256`。后台刷新会重新执行规则并查询上游，不读取缓存；其并发与前台查询分别配置。

配置 `stale_ttl` 后，窗口内的过期响应可以立即返回，同时尝试后台刷新；这并不是仅在上游失败后才使用旧响应。`prefetch_threshold` 则在命中剩余有效时间较短的缓存时触发后台刷新，不延迟当前响应。

#### 负缓存

NXDOMAIN（域名不存在）和 NODATA（没有所需类型的记录）只有在响应中包含有效 SOA 时才缓存。缓存时间受 SOA、响应记录 TTL 和 `negative_max_ttl` 共同限制，不因 `min_ttl` 延长；返回过期负缓存时使用 `stale_reply_ttl`。

#### 调优

1. 先观察 `/metrics` 或 `/stats` 中 packet/response 的 hits、misses、entries、bytes 和 evictions。
2. 需要跳过全部策略开销时启用 `packet`；需要保留 request rules 和路由时只启用 `response`。
3. entries 或 bytes 持续接近上限且 eviction 较高时，再增大对应容量。
4. 上游偶发失败时配置 `stale_ttl`；热点明显时再配置 `prefetch_threshold`。
