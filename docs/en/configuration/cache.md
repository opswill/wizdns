#### Caching (global.cache)

Omit `global.cache`, set it to `null`, or use `{}` to disable caching. Set `"cache": {"max_size": 64}` for a shared 64 MiB entry budget. All listeners and upstreams share capacity. Both limits apply when you configure entry count and size.

Request rules run first. Lookup uses the listener, logical upstream, rule group and effective query, including on the default route. Source address, time and marks participate in rule evaluation. Clients with equivalent policy and effective queries can share entries. Switching members within a group preserves the key.

Names retain DNS label boundaries and fold ASCII case only. Keys distinguish QTYPE, QCLASS, flags, transport class, applicable UDP size and EDNS variants including DO and normalized ECS. Hits restore the current TXID and Question case, age TTLs and skip upstream queries and response rules.

Local request replies, rejects and drops skip lookup. Use `"forward": {"upstream": "internal", "cache": false}` to skip reads, writes and refreshes for this step. A response `continue` discards the intermediate result and selects a new route and key. Earlier upstreams may still be queried even if a later step hits. An ECS-only edit allows reuse by effective request even when a response rule contains a `reply`.

#### Example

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

| Field | Default | Description |
|---|---:|---|
| `max_entries` | Unlimited | Maximum entry count; set at least this or `max_size` |
| `max_size` | Unlimited | Maximum cache entry memory in MiB; this is not a process memory limit |
| `max_entry_size` | `65535` | Maximum size of one DNS message, in bytes (range `12` to `65535`) |
| `min_ttl` | `0` | Minimum effective TTL for positive responses; `0` disables extension. Negative responses are never extended |
| `max_ttl` | `86400` | Maximum effective TTL; `0` means unlimited |
| `negative_max_ttl` | `300` | RFC 2308 negative cache limit; lifetime is the minimum of SOA TTL, SOA.MINIMUM, nonzero max_ttl, this value and ordinary RR TTLs in the complete negative response |
| `stale_ttl` | `null` | Window in seconds during which expired responses may still be served; `null` disables it |
| `prefetch_threshold` | `null` | Refresh in the background when the remaining lifetime ratio falls below this value; range `(0, 1]` |
| `stale_reply_ttl` | `30` | TTL in seconds used when serving expired entries |
| `refresh_timeout_ms` | `100` | Background refresh timeout in milliseconds for stale entries and prefetch (`>= 1`) |
| `refresh_concurrency` | `2` | Process-wide active refresh limit, 1–256 |

#### Lifetime and refresh

`min_ttl`, `max_ttl`, `negative_max_ttl` and `stale_reply_ttl` are capped at 2147483647 seconds. TTLs use seconds. Zero-lifetime answers are excluded. Raising `min_ttl` extends positive answers with nonzero lifetimes and can delay changes. Cache limits leave the initial upstream response unchanged. NXDOMAIN and NODATA require a valid SOA. Set `negative_max_ttl` to zero to disable negative caching. Truncation, referrals, SERVFAIL, REFUSED, authenticated packets, COOKIE responses, compressed questions and other unsafe messages prevent reuse.

A positive `stale_ttl` serves expired answers immediately within the window and attempts refresh, including for negative answers. Prefetch runs on access. Refresh starts from the default route and reruns rules without lookup. Only the original key, policy epoch and entry generation can be updated. Resource publication invalidates older entries.

`max_size` covers entry headers, keys, packets, alignment and TTL tables. Indexes, response copies and refresh queues use additional memory. Each shard evicts independently. Monitor `cache.bytes`, `cache.evictions`, `refresh.payload_bytes` in `/stats` and actual upstream traffic when sizing the cache.

With R set by `refresh_concurrency`, up to 1024 × R jobs can wait. Queued and active jobs share a request payload limit of 256 KiB × R (512 KiB by default). Reaching either limit skips enqueueing and leaves the foreground hit intact.
