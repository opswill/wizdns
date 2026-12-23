### Global settings (global)

`global` configures WizDNS runtime settings through three sections:

| Section | Purpose | Behavior when omitted |
|---|---|---|
| `global.log` | Log level, output destination and rotation | Logging disabled |
| `global.cache` | Packet / response DNS message caches | Both disabled; configure a cache with `max_entries` or `max_size` to enable it |
| `global.metrics` | Expose `/metrics`, `/stats` and `/health` management endpoints | Management endpoints disabled |

---

### Structure example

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

### Full settings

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

### Concurrency settings

- `listeners[*].worker_count` configures listener processing parallelism; `listeners[*].query_concurrency` is the foreground query limit shared by all workers and enabled transports of that listener.
- Configure each upstream server's capacity with `upstreams[*].server.query_concurrency`.
- Configure cache background refresh capacity with `global.cache.refresh_concurrency`.
- These three capacities are independent. Use concurrency, rejection and timeout counters in `/metrics` and `/stats` to identify bottlenecks before adjusting the corresponding setting.

---

### Related documentation

- [Logging (global.log)](/en/configuration/log.md) — log levels, file output and rotation
- [Caching (global.cache)](/en/configuration/cache.md) — two message caches and tuning
- [Monitoring (global.metrics)](/en/configuration/metrics.md) — Prometheus, `/stats` and health checks
