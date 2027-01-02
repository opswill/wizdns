# 全局配置（global）

`global` 用于统一配置 WizDNS 的运行期能力，包含日志、缓存与监控三个相互独立的子模块：

| 子模块 | 作用 | 省略或为 `null` 时的行为 |
|---|---|---|
| [`global.log`](/cn/configuration/log.md) | 日志级别、输出目标与轮转策略 | 运行日志关闭（配置与启动错误仍输出到终端） |
| [`global.cache`](/cn/configuration/cache.md) | 全局共享 DNS 报文缓存与后台刷新 | 缓存关闭（设为 `{}` 同样关闭；配置 `max_entries` 或 `max_size` 启用） |
| [`global.metrics`](/cn/configuration/metrics.md) | 暴露 `/metrics`、`/stats` 管理接口 | 管理接口关闭（设为 `{}` 即以默认地址端口启用） |

## 完整配置：开启日志、缓存与本机监控

以下配置同时启用终端 `info` 日志、64 MiB 缓存与本机管理接口（`127.0.0.1:9153`）：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "log": {
      "level": "info"
    },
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

启动 WizDNS 后执行测试查询并查看统计摘要：

```sh
dig @127.0.0.1 -p 5353 example.com A
curl http://127.0.0.1:9153/stats
```

## 进阶配置：文件轮转、完整缓存与监控

以下配置同时启用文件日志轮转、完整缓存参数与本机监控。请确认工作目录可写，排查结束后将日志级别改回 `info`：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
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
      "max_size": 128,
      "max_entries": 100000,
      "max_entry_size": 65535,
      "min_ttl": 0,
      "max_ttl": 86400,
      "negative_max_ttl": 300,
      "stale_ttl": 300,
      "stale_reply_ttl": 30,
      "prefetch_threshold": 0.1,
      "refresh_concurrency": 2,
      "refresh_timeout_ms": 100
    }
  },
  "listeners": [
    {
      "name": "udp-main",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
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

## 并发容量模型

WizDNS 采用独立预算模型，入站查询、上游并发与缓存后台刷新各自独立生效，互不耦合：

| 容量维度 | 配置字段 | 默认值 | 上限 | 说明 |
|---|---|---|---|---|
| 监听器并行度 | `listeners[*].worker_count` | UDP `1`；TCP / DoT / DoQ / DoH3 `2`；流式 DoH `4` | `256` | 控制处理并行度，不扩大 `query_concurrency` |
| 监听器前台查询 (`Q`) | `listeners[*].query_concurrency` | `512` | `262144` | 单个 listener 全部 worker 与传输共享的硬上限（含缓存命中与本地规则答复）；连接上限独立计数，初始同为 `Q` |
| 上游查询并发 (`U`) | `upstreams[*].server.query_concurrency` | `64` | `4096` | 单个上游 server 的并发上限 |
| 缓存后台刷新 (`R`) | `global.cache.refresh_concurrency` | `2` | `256` | 全局后台 stale / prefetch 刷新活动上限 |

> 调优前，建议先通过 `/metrics` 和 `/stats` 中的并发、拒绝与超时计数定位瓶颈，再调整对应字段。

## 相关文档

- [日志配置（global.log）](/cn/configuration/log.md) — 日志级别、文件输出与轮转
- [缓存配置（global.cache）](/cn/configuration/cache.md) — 缓存键、TTL、serve-stale 与预取
- [监控配置（global.metrics）](/cn/configuration/metrics.md) — Prometheus、`/stats` 与健康检查接口
