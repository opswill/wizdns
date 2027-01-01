#### Caching (global.cache)

WizDNS provides two independently enabled DNS message caches. They differ in whether request rules run before a hit.

| Setting | Lookup stage | Behavior on hit |
|---|---|---|
| `packet` | Before request rules | Return the cached response, skipping request rules, upstream queries and response rules |
| `response` | After request rules and routing | Return the cached response, skipping upstream queries and response rules |

Omitting `global.cache` or setting it to `{}` disables both caches. Each enabled cache requires at least one capacity limit: `max_entries` or `max_size`. An omitted capacity dimension is unlimited.

Use `packet` when rule results are stable and repeated processing should be avoided. Entries distinguish listeners and request conditions affecting results. It cannot be enabled with request-phase `time_range` rules, because hits would bypass time policies.

Use `response` when request rules and routing must run for every query. Entries are isolated by listener, upstream and matched rule.

Both caches use DNS names with label lengths and a root byte, folding only ASCII case. A dot within a label and a label separator produce distinct keys.

A hit restores the current request's transaction ID and Question case, and reduces record TTLs by time spent in cache. Authenticated, unsafe-to-reuse or malformed messages bypass caching. Responses containing DNS COOKIE are also excluded to prevent sharing cookies between clients. Truncated responses, referrals, SERVFAIL and REFUSED are not cached.

#### Configuration structure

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

#### Shared fields

| Field | Default | Description |
|---|---:|---|
| `max_entries` | Unlimited | Maximum entry count; set at least this or `max_size` |
| `max_size` | Unlimited | Maximum cache entry memory in MB; this is not a process memory limit |
| `max_entry_size` | packet: `4096`; response: `65535` | Maximum size of one DNS message, in bytes (range `12` to `65535`) |
| `min_ttl` | `0` | Minimum effective TTL for positive responses; `0` disables extension. Negative responses are never extended |
| `max_ttl` | `86400` | Maximum effective TTL; `0` means unlimited |
| `negative_max_ttl` | `300` | RFC 2308 negative cache limit; lifetime is the minimum of SOA TTL, SOA.MINIMUM, this value and ordinary RR TTLs in the complete negative response |
| `stale_ttl` | `null` | Window in seconds during which expired responses may still be served; `null` disables it |
| `prefetch_threshold` | `null` | Refresh in the background when the remaining lifetime ratio falls below this value; range `0.0` to `1.0` |
| `stale_reply_ttl` | `30` | TTL in seconds used when serving expired entries |
| `refresh_timeout_ms` | `100` | Background refresh timeout in milliseconds for stale entries and prefetch (`>= 1`) |

TTL fields use seconds. Setting `min_ttl` above the upstream TTL extends positive caching and may delay DNS changes. Keep the default `0` if that behavior is unwanted.

`max_size` includes messages and entry management data, excluding other process memory overhead.

`global.cache.refresh_concurrency` controls background refresh concurrency shared by both caches. It defaults to `2`, with range `1~256`. Refresh reruns rules and queries upstream without reading the caches. Its concurrency is configured independently of foreground queries.

With `stale_ttl`, an expired response inside the window can be returned immediately while background refresh is attempted; stale responses are not restricted to upstream failures. `prefetch_threshold` triggers refresh on a hit with little remaining lifetime, without delaying the current response.

#### Negative caching

NXDOMAIN (name does not exist) and NODATA (no records of the requested type) are cached only with a valid SOA. Lifetime is bounded by the SOA, response record TTLs and `negative_max_ttl`, and is never extended by `min_ttl`. Stale negative responses use `stale_reply_ttl`.

#### Tuning

1. Observe packet/response hits, misses, entries, bytes and evictions in `/metrics` or `/stats`.
2. Enable `packet` to skip all policy processing on hits; enable only `response` to preserve request rules and routing.
3. Increase capacity when entries or bytes stay near the limit and evictions are high.
4. Configure `stale_ttl` for occasional upstream failures; add `prefetch_threshold` when queries have clear hot spots.
