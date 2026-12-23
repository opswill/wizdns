### 全局配置（global）

`global` 用于配置 WizDNS 的全局运行参数，包含三个子模块：

| 子模块 | 作用 | 不配置时的行为 |
|---|---|---|
| `global.log` | 日志级别、输出目标与轮转策略 | 日志关闭 |
| `global.cache` | packet / response DNS 报文缓存配置 | 两类缓存默认关闭；配置具体子字段并提供 `max_entries` 或 `max_size` 才启用 |
| `global.metrics` | 暴露 `/metrics`、`/stats`、`/health` 管理接口 | 管理接口关闭 |

---

### 结构示例

```json
{
  "$schema": "./config.schema.json",
  "global": {
    "log": {
      "level": "info"
    },
    "metrics": {},
    "cache": {}
  },
  "listeners": [
    {
      "name": "udp-main",
      "protocol": "udp",
      "address": "0.0.0.0",
      "port": 53
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

### 完整参数

```json
{
  "$schema": "./config.schema.json",
  "global": {
    "log": {
      "level": "debug",
      "output": "dns.log",
      "rotate": {
        "daily": true,
        "max_size": 10,
        "max_files": 7
      }
    },
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
    },
    "cache": {
      "refresh_concurrency": 2,
      "packet": {
        "max_entries": 40960,
        "max_size": 64,
        "max_entry_size": 4096,
        "min_ttl": 120,
        "max_ttl": 86400,
        "negative_max_ttl": 600,
        "stale_ttl": 300,
        "prefetch_threshold": 0.1,
        "stale_reply_ttl": 30,
        "refresh_timeout_ms": 100
      },
      "response": {
        "max_entries": 40960,
        "max_size": 64,
        "max_entry_size": 65535,
        "min_ttl": 120,
        "max_ttl": 86400,
        "negative_max_ttl": 600,
        "stale_ttl": 300,
        "prefetch_threshold": 0.1,
        "stale_reply_ttl": 30,
        "refresh_timeout_ms": 100
      }
    }
  }
}
```

---

### 并发容量配置

- listener 处理并行度由 `listeners[*].worker_count` 配置；`listeners[*].query_concurrency` 是该 listener 全部 worker 和启用传输共享的前台查询硬上限。
- 单个 upstream server 容量在 `upstreams[*].server.query_concurrency` 配置。
- cache 后台刷新容量在 `global.cache.refresh_concurrency` 配置。
- 三类容量独立生效。通过 `/metrics` 和 `/stats` 的并发、拒绝和超时计数判断瓶颈，再调整对应配置。

---

### 相关文档

- [日志配置（global.log）](/cn/configuration/log.md) — 日志级别、文件输出与轮转
- [缓存配置（global.cache）](/cn/configuration/cache.md) — 两级报文缓存与调优
- [监控配置（global.metrics）](/cn/configuration/metrics.md) — Prometheus、`/stats` 与健康检查接口
