# Caching (global.cache)

WizDNS provides a unified, **post-routing DNS answer cache** with a single capacity budget shared across all listeners and upstreams, supporting negative caching, serve-stale, and background prefetch.

> Omitting `global.cache`, setting it to `null`, or using `{}` disables caching. When any cache option is configured, you must specify at least one of `max_entries` or `max_size`; when both are set, both limits are enforced.

## Complete configuration: enable caching and verify hits

This configuration enables a 64 MiB cache and the local `/stats` endpoint so you can verify cache hits immediately:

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

Start WizDNS, run the same query twice, and inspect `/stats` after each query:

```sh
dig @127.0.0.1 -p 5353 example.com A +noedns
curl http://127.0.0.1:9153/stats
```

On a fresh, otherwise idle instance, a reusable answer increments `cache.misses` on the first query and `cache.hits` on the second while still fresh. If hits do not increase, check `bypasses` (skipped lookups) and `uncacheable` (answers that could not be stored), then inspect TTLs and rules. The command uses `+noedns` to avoid EDNS option differences.

## Cache flow

Request rules select the logical upstream and effective query first. Eligible requests then look up the cache and, on a hit, reuse the final post-response answer while skipping upstream queries and response rules.

```mermaid
flowchart TD
  REQ["After request rules select upstream"] --> ELIG{"Cache eligible (not modify.set.cache=false, normalizable)?"}
  ELIG -->|"No (bypass)"| UP["Query upstream and run response rules"]
  ELIG -->|"Yes"| LOOK{"Cache lookup"}
  LOOK -->|"Miss / beyond stale_ttl"| UP
  UP --> STORE["Store eligible answers when policy allows"]
  STORE --> RET["Return to client"]
  LOOK -->|"Fresh hit"| PRE{"Remaining ratio < prefetch_threshold?"}
  PRE -->|"No"| HIT["Restore TXID/case and age TTL"]
  PRE -->|"Yes"| HITP["Restore TXID/case and age TTL"]
  HITP --> BG["Enqueue background refresh (bounded by refresh_concurrency)"]
  HIT --> RET
  HITP --> RET
  LOOK -->|"Expired within stale_ttl (Stale)"| STALE["Serve stale answer (TTL = stale_reply_ttl)"]
  STALE --> BG
  STALE --> RET
  BG --> RERUN["Rerun rules from default route (skip cache read)"]
  RERUN --> UPD{"Same key, policy epoch, and generation?"}
  UPD -->|"Yes"| CACHEW["Update, remove or retain per policy and lifetime"]
  UPD -->|"No"| DROP["Discard result (superseded)"]
```

## Field reference

| Field | Type | Default | Range | Description |
|---|---|---|---|---|
| `max_entries` | `integer \| null` | `null` (unlimited) | `>= 1` | Maximum cached entry count; required if `max_size` is not set |
| `max_size` | `integer \| null` | `null` (unlimited) | `>= 1` (MiB) | Cache entry memory budget in MiB; not a total process memory limit |
| `max_entry_size` | `integer` | `65535` | `12`–`65535` (bytes) | Maximum size of a single DNS response eligible for caching |
| `min_ttl` | `integer` | `0` | `0`–`2147483647` (s) | Minimum positive-response TTL; `0` respects original TTL, `> 0` extends nonzero positive TTLs; negative responses are never extended. Must be `<= max_ttl` when `max_ttl > 0` |
| `max_ttl` | `integer` | `86400` | `0`–`2147483647` (s) | Maximum TTL cap; `0` means unlimited |
| `negative_max_ttl` | `integer` | `300` | `0`–`2147483647` (s) | RFC 2308 negative-cache TTL cap (`0` disables negative caching); effective TTL is the minimum of SOA TTL, SOA.MINIMUM, nonzero `max_ttl`, this value, and the shortest ordinary RR TTL in the complete negative response |
| `stale_ttl` | `integer \| null` | `null` (disabled) | `>= 1` (s) | Window after expiration during which stale answers are served and background refresh is attempted (also applies to negative cache) |
| `prefetch_threshold` | `number \| null` | `null` (disabled) | `(0, 1]` | Triggers background prefetch on access when remaining lifetime ratio is strictly below this threshold |
| `stale_reply_ttl` | `integer` | `30` | `0`–`2147483647` (s) | TTL written to records when serving an expired (stale) response |
| `refresh_timeout_ms` | `integer` | `100` | `>= 1` (ms) | Maximum duration for background stale/prefetch refresh requests |
| `refresh_concurrency` | `integer \| null` | `2` | `1`–`256` | Process-wide active background refresh limit `R` |

## Common configurations

The examples below listen on localhost `127.0.0.1:5353`:

### Production recommendation: serve-stale and prefetch

Refresh hot domains in the background before expiry and keep serving stale answers for up to 5 minutes during transient upstream blips:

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

### Full field reference configuration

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

## Details and internals

### Cache keys and sharing boundaries

- **Post-routing lookup**: Cache lookup runs at most once per round after request rules select a logical upstream (default routes are also eligible). Source IP, time range, and marks participate in rule evaluation; different clients that land on equivalent policy and effective queries share entries. Switching members within an upstream group does not split the key.
- **Normalization**: Domain names preserve DNS label boundaries and fold ASCII case only. Keys distinguish QTYPE, QCLASS, flags, transport class, applicable UDP size, and EDNS variants (including DO and normalized ECS). Hits restore the current request's TXID and Question case and age TTLs.
- **Bypasses and exclusions**:
  - Request-phase local `reply`, `reject`, and `drop` actions skip cache lookup and storage.
  - Insert `{"modify":{"set":{"cache":false}}}` before `forward` to bypass cache reads, writes and refresh for this step.
  - Use the same action before response `accept` or `reply` to prevent storage based on response content without changing client TTLs. To also send zero TTLs, set `modify.set.ttl: 0` before `accept`.
  - A response-phase `continue` discards the intermediate result and selects a new route and cache key from the next rule group (earlier upstreams may still have been queried even if a later step hits).
  - An ECS-only modification still allows sharing by the modified effective request even when a response rule contains a `reply`.

### Lifetime, refresh, and memory budget

- **Uncacheable responses**: Zero-lifetime answers are never stored; NXDOMAIN and NODATA require a valid SOA for negative caching. Truncated (TC), referral, SERVFAIL, REFUSED, authenticated packets, COOKIE responses, compressed question names, and other unsafe messages are not shared. The initial upstream response returned to the client is not rewritten by `min_ttl` or `max_ttl`.
- **Refresh consistency**: Background refreshes rerun rules from the default route without reading the cache, and only replace the entry if the original key, policy epoch, and entry generation all still match. The same guards apply to deletion. A valid refresh answer with zero lifetime or a response policy forbidding storage removes the old entry. An explicit storage ban also removes the old entry for NXDOMAIN without an SOA. Timeouts and transient failures preserve the existing stale policy. Publishing a new resource snapshot advances the policy epoch and invalidates older entries.
- **Refresh queue and payload budget**: With `R = refresh_concurrency`, up to `1024 × R` jobs can wait, and waiting plus active jobs share a `256 KiB × R` request payload limit (`512 KiB` by default). Reaching either limit skips enqueueing while leaving the foreground cache hit unaffected.
- **Memory sizing**: `max_size` accounts for entry headers, keys, packets, alignment, and TTL tables; indexes, response copies, and refresh queues use additional memory, and each shard evicts independently. Monitor `cache.bytes`, `cache.evictions`, `refresh.payload_bytes` in `/stats`, and actual upstream query volume when sizing the cache.

## Related documentation

- [Global settings (global)](/en/configuration/global.md)
- [Monitoring (global.metrics)](/en/configuration/metrics.md) — cache and refresh metrics
- [Rule actions (rules)](/en/configuration/rules/actions.md) — `modify.set.cache` and `continue` behavior
