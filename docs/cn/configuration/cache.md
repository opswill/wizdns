# 缓存配置（global.cache）

WizDNS 提供全局统一的**路由后 DNS 报文缓存**，所有监听器与上游共享同一份容量预算，支持负缓存、过期兜底（serve-stale）和后台预取（prefetch）。

> 省略 `global.cache`、设为 `null` 或 `{}` 时缓存关闭。配置任一缓存参数时，必须至少指定 `max_entries` 或 `max_size` 之一；同时配置两项时同时生效。

## 完整配置：启用缓存并验证命中

以下配置开启 64 MiB 缓存与本机 `/stats` 接口，方便直接验证缓存命中：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "cache": {
      "max_size": 64
    },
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

启动 WizDNS 后，用相同命令连续查询两次，并在每次查询后查看 `/stats`：

```sh
dig @127.0.0.1 -p 5353 example.com A +noedns
curl http://127.0.0.1:9153/stats
```

在无其他流量的新实例上，若首个答复可缓存且仍在有效期内：第一次查询使 `cache.misses` 加 1，第二次查询使 `cache.hits` 加 1。若始终未命中，先查看 `bypasses`（跳过查找）和 `uncacheable`（无法存储），再核对 TTL 与规则。示例使用 `+noedns` 以排除 EDNS 选项差异。

## 缓存工作流程

请求规则先确定逻辑上游与有效查询，再进入缓存查找；命中后直接复用已完成响应处理的最终答复，跳过上游与响应规则。

```mermaid
flowchart TD
  REQ["请求规则选定上游后"] --> ELIG{"允许缓存 (非 modify.set.cache=false 且可规范化)?"}
  ELIG -->|"否 (绕过)"| UP["查询上游并执行响应规则"]
  ELIG -->|"是"| LOOK{"缓存查找"}
  LOOK -->|"未命中 / 超出 stale_ttl"| UP
  UP --> STORE["策略允许时按 TTL 与大小规则缓存"]
  STORE --> RET["返回客户端"]
  LOOK -->|"有效命中 (Fresh)"| PRE{"剩余寿命比例 < prefetch_threshold?"}
  PRE -->|"否"| HIT["恢复 TXID/大小写并递减 TTL"]
  PRE -->|"是"| HITP["恢复 TXID/大小写并递减 TTL"]
  HITP --> BG["入队后台刷新 (受 refresh_concurrency 限制)"]
  HIT --> RET
  HITP --> RET
  LOOK -->|"已过期且在 stale_ttl 内 (Stale)"| STALE["返回旧答复 (TTL = stale_reply_ttl)"]
  STALE --> BG
  STALE --> RET
  BG --> RERUN["从默认路由重跑规则并跳过缓存读"]
  RERUN --> UPD{"键 / 策略版本 / 条目代次一致?"}
  UPD -->|"是"| CACHEW["按响应策略与有效期更新、删除或保留条目"]
  UPD -->|"否"| DROP["丢弃结果 (superseded)"]
```

## 字段参考

| 字段 | 类型 | 默认值 | 范围 | 说明 |
|---|---|---|---|---|
| `max_entries` | `integer \| null` | `null`（不限制） | `>= 1` | 最大缓存条目数；启用缓存时与 `max_size` 至少配置一个 |
| `max_size` | `integer \| null` | `null`（不限制） | `>= 1`（MiB） | 缓存条目预算（MiB）；不等于进程总内存上限 |
| `max_entry_size` | `integer` | `65535` | `12`–`65535`（字节） | 允许缓存的单个 DNS 报文最大字节数 |
| `min_ttl` | `integer` | `0` | `0`–`2147483647`（秒） | 正响应最小 TTL；`0` 表示尊重原始 TTL，`> 0` 延长非零正响应；负响应永不延长。`max_ttl > 0` 时不得大于 `max_ttl` |
| `max_ttl` | `integer` | `86400` | `0`–`2147483647`（秒） | 最大 TTL 上限；`0` 表示不限制 |
| `negative_max_ttl` | `integer` | `300` | `0`–`2147483647`（秒） | RFC 2308 负缓存 TTL 上限（`0` 关闭负缓存）；实际取 SOA TTL、SOA.MINIMUM、非零 `max_ttl`、本值及完整负响应中普通 RR 最短 TTL 的最小值 |
| `stale_ttl` | `integer \| null` | `null`（关闭） | `>= 1`（秒） | 过期后仍可返回旧答复并触发后台刷新的窗口时长（负缓存同样适用） |
| `prefetch_threshold` | `number \| null` | `null`（关闭） | `(0, 1]` | 剩余有效寿命比例严格低于该值时，在命中访问时触发后台预取 |
| `stale_reply_ttl` | `integer` | `30` | `0`–`2147483647`（秒） | 返回过期 stale 报文时写入各记录的 TTL 值 |
| `refresh_timeout_ms` | `integer` | `100` | `>= 1`（毫秒） | 后台 stale / prefetch 刷新请求的最大超时时间 |
| `refresh_concurrency` | `integer \| null` | `2` | `1`–`256` | 全局后台刷新活动上限 `R` |

## 常用配置示例

以下示例均监听本机 `127.0.0.1:5353`：

### 生产推荐：启用 serve-stale 与预取

在热点域名即将过期时提前后台刷新，上游短暂抖动时仍可在 5 分钟内返回旧答复：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "cache": {
      "max_size": 128,
      "max_entries": 100000,
      "stale_ttl": 300,
      "stale_reply_ttl": 30,
      "prefetch_threshold": 0.1,
      "refresh_concurrency": 2,
      "refresh_timeout_ms": 100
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

### 全量字段参考配置

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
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

## 细节与内部机制

### 缓存键与共享边界

- **路由后查找**：每轮请求规则执行完毕、选定逻辑上游后至多查找一次（默认上游同样可命中）。来源 IP、时间段与标记参与规则求值；不同客户端若选中相同策略并生成相同有效查询，即可共享缓存。上游 group 内成员切换不会拆分缓存键。
- **规范化维度**：域名保留 DNS 标签边界并仅折叠 ASCII 大小写；键区分 QTYPE、QCLASS、Flags、传输类别、适用的 UDP 大小以及 EDNS 变体（含 DO 与规范化 ECS）。命中时自动恢复本次请求的 TXID 与 Question 大小写，并递减 TTL。
- **绕过与不入库**：
  - 请求阶段的本地 `reply`、`reject` 与 `drop` 不查缓存也不入库。
  - 在 `forward` 前加入 `{"modify":{"set":{"cache":false}}}` 可让本轮强制回源并跳过缓存写入与刷新。
  - 在响应 `accept` 或 `reply` 前使用同一动作可按响应内容禁止入库，不影响客户端 TTL。若还需客户端看到零 TTL，可在 `accept` 前设置 `modify.set.ttl: 0`。
  - 响应阶段 `continue` 会丢弃当前中间结果并从下一组重选路由与缓存键（即便后续路径命中，前一步上游仍可能已查询）。
  - 仅改写 ECS 时，即便响应规则包含 `reply`，仍可按改写后的有效请求共享。

### 有效期、刷新与内存预算

- **不可缓存的答复**：零寿命答复不入库；NXDOMAIN 与 NODATA 必须携带有效 SOA 才可负缓存。截断（TC）、转介、SERVFAIL、REFUSED、认证报文、带 COOKIE 的响应、压缩问题名及其他无法安全复用的报文不共享。首次回源返回给客户端的原始答复不受 `min_ttl` / `max_ttl` 改写。
- **后台刷新一致性**：后台刷新从默认路由重跑策略并跳过缓存读取，仅当原缓存键、策略版本（policy epoch）与条目代次均未变化时才可替换或删除条目。有效刷新答复被响应规则禁止入库或寿命为零时删除旧条目。即使 NXDOMAIN 没有 SOA，响应规则明确禁写时也会删除旧条目。超时和临时失败保留原有过期兜底策略。资源快照发布后会推进策略版本，使旧条目失效。
- **刷新队列与载荷限额**：设 `R = refresh_concurrency`，最多允许 `1024 × R` 个任务排队，等待与活动刷新共享 `256 KiB × R` 的请求载荷额度（默认 `512 KiB`）。任一额度不足时跳过本次入队，不影响前台命中答复正常返回。
- **内存评估**：`max_size` 计入条目头、键、报文、对齐与 TTL 表；索引、响应副本与刷新队列另占内存，且各分片独立驱逐。建议结合 `/stats` 中的 `cache.bytes`、`cache.evictions`、`refresh.payload_bytes` 与真实上游请求量评估容量。

## 相关文档

- [全局配置（global）](/cn/configuration/global.md)
- [监控配置（global.metrics）](/cn/configuration/metrics.md) — 缓存与刷新指标说明
- [规则动作（rules）](/cn/configuration/rules/actions.md) — `modify.set.cache` 与 `continue` 语义
