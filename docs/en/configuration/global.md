# Global Settings (global)

`global` configures WizDNS runtime capabilities through three independent sections: logging, caching, and monitoring.

| Section | Purpose | Behavior when omitted or `null` |
|---|---|---|
| [`global.log`](/en/configuration/log.md) | Log level, output destination, and rotation | Runtime logging disabled (config and startup errors still print to the terminal) |
| [`global.cache`](/en/configuration/cache.md) | Shared DNS answer cache and background refresh | Caching disabled (`{}` also disables it; set `max_entries` or `max_size` to enable) |
| [`global.metrics`](/en/configuration/metrics.md) | Exposes `/metrics`, `/stats`, and `/health` management endpoints | Management endpoints disabled (`{}` enables them with defaults) |

## Complete configuration: logging, caching, and local monitoring

Below is a **complete, runnable configuration** enabling console `info` logging, a 64 MiB cache, and the local management port (`127.0.0.1:9153`):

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

Start WizDNS, send a test query, and inspect the stats summary:

```sh
dig @127.0.0.1 -p 5353 example.com A
curl http://127.0.0.1:9153/stats
```

## Advanced fragment: file rotation, full cache, and monitoring (to merge)

This is a **fragment to merge**—replace the top-level `global` object in the complete configuration above (it cannot run standalone). Ensure the working directory is writable, and switch `level` back to `info` after debugging.

```json
{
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
  }
}
```

## Concurrency budget model

WizDNS uses independent capacity budgets for listeners, upstreams, and background cache refreshes:

| Capacity dimension | Field | Default | Max | Notes |
|---|---|---|---|---|
| Listener parallelism | `listeners[*].worker_count` | UDP `1`; TCP / DoT / DoQ / DoH3 `2`; stream DoH `4` | `256` | Controls worker parallelism; does not increase `query_concurrency` |
| Listener foreground queries (`Q`) | `listeners[*].query_concurrency` | `512` | `262144` | Hard limit shared by all workers and enabled transports of one listener (includes cache hits and local rule replies); connection limit is tracked separately and initialized to `Q` |
| Upstream queries (`U`) | `upstreams[*].server.query_concurrency` | `64` | `4096` | Per-server concurrency limit |
| Cache background refreshes (`R`) | `global.cache.refresh_concurrency` | `2` | `256` | Process-wide active stale/prefetch refresh limit |

> Before tuning, check concurrency, rejection, and timeout counters in `/metrics` and `/stats` to pinpoint the actual bottleneck.

## Related documentation

- [Logging (global.log)](/en/configuration/log.md) — log levels, file output, and rotation
- [Caching (global.cache)](/en/configuration/cache.md) — cache keys, TTLs, serve-stale, and prefetch
- [Monitoring (global.metrics)](/en/configuration/metrics.md) — Prometheus, `/stats`, and health checks
