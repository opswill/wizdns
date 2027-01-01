#### 缓存配置（global.cache）

省略 `global.cache`、设为 `null` 或 `{}` 时关闭。设置 `"cache": {"max_size": 64}` 即启用 64 MiB 的共享条目预算。所有监听器和上游共用容量，同时配置条数和字节数时两项都生效。

每次先执行请求规则，再按监听器、逻辑上游、规则组和实际转发报文查找。默认上游也可命中。来源、时间和标记参与规则判断。不同客户端选中相同策略并产生相同有效查询时可以共享。组内成员切换不会拆分键。

域名保留 DNS 标签边界，仅折叠 ASCII 大小写。键区分 QTYPE、QCLASS、Flags、传输类别、适用的 UDP 大小和 EDNS 变体（含 DO 和规范化 ECS）。命中时恢复本次 TXID 和 Question 大小写，递减 TTL，跳过上游和响应规则。

请求阶段本地回复、拒绝和丢弃不查缓存。设置 `"forward": {"upstream": "internal", "cache": false}` 可让本轮转发跳过读写和刷新。响应 `continue` 丢弃中间结果，下一组重新选择路由和缓存键。即使后续路径能命中，前面的上游仍可能被查询。仅改写 ECS 时，即使响应规则含有 `reply`，仍可按改写后的有效请求共享。

#### 配置示例

```json
{
  "global": {
    "cache": {
      "max_size": 128,
      "max_entries": 100000,
      "max_entry_size": 65535,
      "min_ttl": 0,
      "max_ttl": 86400,
      "negative_max_ttl": 300,
      "stale_ttl": null,
      "stale_reply_ttl": 30,
      "prefetch_threshold": null,
      "refresh_concurrency": 2,
      "refresh_timeout_ms": 100
    }
  }
}
```

| 字段 | 默认值 | 说明 |
|---|---:|---|
| `max_entries` | 不限制 | 最大缓存条目数；与 `max_size` 至少配置一个 |
| `max_size` | 不限制 | 缓存条目占用上限，单位 MiB；不等于进程总内存上限 |
| `max_entry_size` | `65535` | 单个 DNS 报文上限，单位字节，范围 `12` 到 `65535` |
| `min_ttl` | `0` | 正响应有效 TTL 下限；`0` 表示不延长，负响应始终不延长 |
| `max_ttl` | `86400` | 有效 TTL 上限；`0` 表示不限制 |
| `negative_max_ttl` | `300` | RFC 2308 负缓存上限；实际缓存时间为 SOA TTL、SOA.MINIMUM、非零 max_ttl、该值和完整负响应中普通 RR TTL 的最小值 |
| `stale_ttl` | `null` | 过期后仍可返回旧响应的时间窗口（秒）；`null` 表示关闭 |
| `prefetch_threshold` | `null` | 剩余有效时间比例低于该值时后台刷新，范围 `(0, 1]` |
| `stale_reply_ttl` | `30` | 返回过期缓存时使用的 TTL（秒） |
| `refresh_timeout_ms` | `100` | 过期缓存与预取的后台刷新超时（毫秒，`>= 1`） |
| `refresh_concurrency` | `2` | 全局后台刷新活动上限，范围 1–256 |

#### 有效期与刷新

`min_ttl`、`max_ttl`、`negative_max_ttl` 和 `stale_reply_ttl` 上限为 2147483647 秒。TTL 单位为秒。零寿命答复不入库。`min_ttl` 只延长非零正答复，可能延迟变更生效。首次回源答复不受缓存上下限改写。NXDOMAIN 和 NODATA 必须有有效 SOA，`negative_max_ttl: 0` 关闭负缓存。截断、转介、SERVFAIL、REFUSED、认证报文、带 COOKIE 的响应、压缩问题名及其他无法安全复用的报文不共享。

`stale_ttl` 为正整数时，到期后在窗口内立即返回旧值并尝试刷新，负缓存也适用。`prefetch_threshold` 按访问触发。后台从默认路由重跑规则，跳过缓存读取，只有原键、策略版本和条目代次都保持一致时才更新。资源发布后旧条目失效。

`max_size` 包含条目头、键、报文、对齐和 TTL 表。索引、响应副本和刷新队列另占内存。各分片独立驱逐。结合 `/stats` 的 `cache.bytes`、`cache.evictions`、`refresh.payload_bytes` 和真实上游请求数评估容量。

设 R 为 `refresh_concurrency`，最多等待 1024 × R 项。等待与活动刷新共享 256 KiB × R 的请求载荷额度（默认 512 KiB）。任一额度不足时跳过本次入队，已命中的前台答复照常返回。
