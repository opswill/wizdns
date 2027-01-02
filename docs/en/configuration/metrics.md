# Monitoring (global.metrics)

`global.metrics` enables the WizDNS HTTP/1.1 management port with two fixed read-only endpoints:

| Endpoint | Content-Type | Purpose |
|---|---|---|
| `GET /metrics` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus text format for Prometheus, VictoriaMetrics, Grafana Agent, and similar scrapers |
| `GET /stats` | `application/json` | Human-readable JSON summary, including high-cardinality data such as Top Domains |

> Configuring the `global.metrics` object (even `{}`) enables the management port—no `enabled` field is needed. Omitting it or setting it to `null` disables the port.

## Complete configuration: enable local monitoring and verify

This configuration enables the management port on its default `127.0.0.1:9153`:

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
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

Start WizDNS, send a test DNS query, and verify both read-only endpoints:

```sh
dig @127.0.0.1 -p 5353 example.com A
curl http://127.0.0.1:9153/stats
curl http://127.0.0.1:9153/metrics
```

## Fields

| Field | Type | Required | Default | Range & notes |
|---|---|---|---|---|
| `address` | `string` | No | `127.0.0.1` | Management HTTP bind address; must be a valid IPv4 or IPv6 literal |
| `port` | `integer` | No | `9153` | Management HTTP port (`1`–`65535`); must not conflict with any TCP-using listener on an overlapping address |

### Custom bind address and port

It binds to `127.0.0.1:9153` by default; change `global.metrics.address` to a private interface IP if remote scraping is needed:

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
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

## Prometheus versus `/stats`

| Endpoint | Use case | Characteristics |
|---|---|---|
| `/metrics` | Automated collection | Text format with stable labels for alerts and dashboards; latency histogram `le` and `_sum` values use seconds (for example, `le="0.001"` means `<= 1 ms`) |
| `/stats` | Manual troubleshooting | Precomputed summaries such as `avg_latency_ms`, `success_rate`, `memory_rss_mb`, and Top Domains |

In `/stats`, the `dns` object holds query summaries and Top Domains; `listeners`, `upstreams`, `upstream_groups`, `resources`, `cache`, and `management` are top-level objects.

## Locate a failure first

1. Request `/stats`. If unreachable, verify that `global.metrics` is configured and confirm the bind address and port.
2. Send one test DNS query to a listener and compare `dns` and `listeners` in `/stats` before and after.
3. If the listener received the query but upstream counts stayed flat, check local replies, rejections, and cache hits. If upstream requests increased without a valid answer, inspect timeouts, failures, and concurrency rejections, then trace the query in the [logs](/en/configuration/log.md).

## Core metrics categories and pressure indicators

WizDNS exposes the following observability dimensions:

- **Process and runtime**: version, uptime, RSS, virtual memory, CPU time, CPU usage over the last 30 seconds, open FDs, thread count, and socket resource errors.
- **Listener**: requests, response codes, query types, address families, active and peak connections, close reasons, in-flight requests, capacity limits, and overload rejections.
- **Upstream and group**: requests, RCODEs, latency histograms, EWMA, timeouts, failures, circuit states, connection reuse, query budgets, connection capacity, error categories, and group member selections.
- **Rule / Action**: rule hits, request/response phase statistics, and `forward` / `reject` / `drop` / `reply` / `modify` / `continue` counts.
- **Logger**: queue capacity, occupancy, dropped logs, slow sinks, and file write errors.
- **Cache / Resource / Refresh**: DNS cache, resource snapshot updates, and background refresh queues.
- **Top Domains**: exposed only in `/stats` to avoid high-cardinality domain labels in Prometheus; counts are sampling estimates for ranking and trend analysis, not exact billing data.

### Key budget and pressure metrics

In short: listener admission capacity bounds accepted foreground work, upstream query capacity bounds each upstream's share, and `*_exhausted_total`, `rejected_*`, and log error counters pinpoint backpressure and output failures.

- **Process resource usage**:
  - `wizdns_process_resident_memory_bytes` / `wizdns_process_peak_resident_memory_bytes`
  - `wizdns_process_open_fds` / `wizdns_process_fd_limit` / `wizdns_process_fd_utilization`
  - `wizdns_process_threads` / `wizdns_process_socket_resource_errors_total`
- **Listener admission capacity**:
  - `wizdns_listener_runtime_hard_active_units` / `wizdns_listener_runtime_hard_result_queue`
  - `wizdns_listener_runtime_rejected_connections_total` / `wizdns_listener_runtime_rejected_ingress_queue_total`
  - `wizdns_listener_runtime_h2_stream_capacity` / `wizdns_listener_runtime_h2_stream_used` / `wizdns_listener_runtime_h2_stream_rejected_total`
  - `wizdns_listener_runtime_quic_stream_capacity` / `wizdns_listener_runtime_quic_stream_used` / `wizdns_listener_runtime_quic_stream_rejected_total`
  - `wizdns_listener_runtime_quic_id_range_capacity` / `wizdns_listener_runtime_quic_id_range_used` / `wizdns_listener_runtime_quic_id_range_rejected_total`
  - `wizdns_listener_runtime_quic_native_capacity_bytes` / `wizdns_listener_runtime_quic_native_used_bytes` / `wizdns_listener_runtime_quic_native_rejected_total`
- **Upstream query capacity**:
  - `wizdns_upstream_target_concurrency` / `wizdns_upstream_budget_rejected_total`
  - `wizdns_upstream_transport_connection_budget_target` / `wizdns_upstream_transport_peer_stream_capacity_total`
  - `wizdns_upstream_transport_errors_total`
  - `wizdns_upstream_quic_native_capacity_bytes` / `wizdns_upstream_quic_native_used_bytes` / `wizdns_upstream_quic_native_rejected_total`
- **Log output**:
  - `wizdns_logger_dropped_total{level="debug|info|warn|error"}` (logs are written on a background thread; full queues drop logs by level instead of blocking the hot path)
  - `wizdns_logger_slow_sink_total`
  - `wizdns_logger_sink_write_error_total` (file write failures, including failures to reopen the active file after rotation)

### Cache and refresh metrics

| Module | `/stats` & Prometheus prefix | Key metrics and notes |
|---|---|---|
| Cache | `cache` / `wizdns_cache_*` | `hits` and `misses` count actual lookups; `bypasses` includes request policy bypasses. `hit_rate` is a `%` string in JSON and a `0`–`1` ratio in Prometheus. `uncacheable` counts answers refused by storage. A foreground response policy that prevents storage increments neither `bypasses` nor `uncacheable`. `allocation_failures` counts allocation errors. A hit returns the final answer, though an earlier step may have queried upstream before `continue`. |
| Background refresh | `refresh` / `wizdns_refresh_*` | Exposed when `stale_ttl` or `prefetch_threshold` is enabled: queued/active counts, `payload_bytes`, `peak_payload_bytes`, `payload_limit_bytes`. `processed_total` counts dequeued jobs; terminal outcomes are `stored_total`, `superseded_total`, `uncacheable_total`, `timeout_total`, `canceled_total`, `failed_total`; invalidating an old entry due to response policy or zero lifetime counts toward `uncacheable_total`. `payload_rejected_total` is included in `rejected_total`. |

## Security and troubleshooting

- **Security**: Keep the default `127.0.0.1` in most deployments rather than binding `0.0.0.0`. For remote scraping, restrict access with a reverse proxy, internal ACL, or host firewall. The management port serves read-only endpoints only and should not share the public DNS/DoH entry point.
- **If the management port is unreachable, check**:
  1. Whether `global.metrics` is present in the configuration.
  2. Whether `global.metrics.port` is in `1`–`65535` and does not conflict with a TCP-using listener.
  3. Whether `global.metrics.address` is a valid IPv4 or IPv6 literal.
  4. Whether startup logs report a metrics port bind or startup failure.

## Details and internals

### HTTP protocol and status codes

- Accepts only `GET` requests over `HTTP/1.0` or `HTTP/1.1` and closes the connection with `Connection: close`.
- Request line plus headers are capped at `4096` bytes; larger requests receive `431 Request Header Fields Too Large`.
- Non-`GET` returns `405 Method Not Allowed` (`Allow: GET`); unknown paths return `404`; malformed requests return `400`; snapshot failures return `500`.

### Key metric semantics

| Metric area | Semantics and caveats |
|---|---|
| Virtual memory (Windows) | Reports private committed bytes (`PrivateUsage`), which has no containment relationship with the working set. |
| Thread count | `wizdns_process_threads` / `server.threads` queries the OS directly on Linux, macOS, and Windows (not derived from `worker_count`); stays `0` if the OS query fails. |
| Peak resident memory | `wizdns_process_peak_resident_memory_bytes` / `server.memory_peak_rss_mb` reports the OS lifetime RSS peak (`VmHWM` / `PeakWorkingSetSize` / `resident_size_max`), including startup/warmup and resetting on restart; subtracting two peaks is not an interval peak. |
| Resource snapshot estimates | `resources.<name>.snapshot_bytes` and `snapshot_components.regex` estimate owned data and PCRE2 compiled blocks, excluding compilation temporaries, match scratch, and allocator overhead (not a process RSS cap). |
| Upstream latency & publication | `lane_queue_wait` runs from enqueue to driver submit (canceled requests emit no sample); `lane_completion_latency` runs from submit to protocol completion. Detailed counts/histograms publish per owner turn and at shutdown; budgets and circuits update immediately. EWMA uses ms in `/stats` and s in `/metrics`; local budget rejections do not count as remote failures. |

### Transport slots and native byte allowances

| Metric area | Semantics and caveats |
|---|---|
| H2 / QUIC stream slots | Counts listener-shared physical slots (receiving, querying, sending, closing), not active queries, without duplicating `Q`. Exposed under `listeners.<name>.connections.runtime` as `h2_stream_*` and `quic_stream_*`. |
| Datagram storage drops | `ingress_queue_dropped` includes received UDP/QUIC datagrams discarded due to unavailable shared packet storage (excluding empty receives and WouldBlock), distinct from `Q` rejections; pair with `result_queue_dropped` for unanswered UDP queries. |
| QUIC native byte allowance | Tracks shared `ngtcp2` / `nghttp3` quota per listener or server (including headers and moving realloc overlap; excluding BoringSSL/nghttp2/RSS). `capacity` is a ceiling (not preallocated), `rejected` counts quota exhaustion only; prepared DoH auto QUIC capacity stays visible when another candidate is active. |
| QUIC queues and buffers | Ingress and completion queues aggregate per listener and do not scale with `worker_count`. `packet_buffer_allocated` / `packet_buffer_bytes` cover receive buffers and shared send snapshots, not process RSS. |

### Event backends and fallback

When diagnosing connection latency or platform differences, check the active event backend before investigating wait errors or resource backlogs. Backends are selected automatically with no configuration required.

| Scope | `/stats` JSON path | Prometheus prefix | Business labels |
|---|---|---|---|
| DNS listeners | `listeners.<name>.connections.runtime.wait` | `wizdns_listener_runtime_` | `listener`, `protocol` |
| Upstreams | `upstreams.<name>.runtime.wait` | `wizdns_upstream_runtime_` | `upstream` |
| Management port | `management.wait` | `wizdns_management_runtime_` | None |

Metric names combine the prefix above with the suffix below (all are current gauges, not historical transition or connection counts):

| JSON field | Metric suffix | Purpose |
|---|---|---|
| `backend_instances` | `event_backend_instances{backend="…"}` | Current event loop instance count by backend |
| `fallback_instances` | `event_backend_fallback_instances{backend="…"}` | Current instances in fallback state |
| `migrating_instances` | `event_backend_migrating_instances{backend="…"}` | Instances whose backend transition is incomplete |
| `fallback_reasons` | `event_backend_fallback_reason_instances{reason="…"}` | Distribution of current fallback reasons |

`backend` can be `epoll`, `kqueue`, `iocp`, `poll`, `wsapoll`, or `unknown` (do not treat `unknown` as `poll`; Windows may use `iocp` or `wsapoll`—rely on actual metrics and logs).

Troubleshooting:

1. If `fallback_instances` is nonzero, check `reason`: `unsupported_backend` means native capability is unavailable, `unsupported_provider` means the socket provider is unsupported, and `other` is unclassified (inspect logs—not all errors trigger automatic fallback).
2. If `migrating_instances` stays nonzero, check the corresponding listener or upstream `event backend` logs (`kind` is the current backend, `fallback` is the reason, and `migrating` indicates whether transition is still in progress).
3. A completed transition shows `migrating=false` and the new backend kind. Resource exhaustion, invalid registrations, wait failures, and wakeup failures must be fixed at the root cause rather than expecting automatic fallback.

Event loops update independently, so concurrent scrapes may briefly show inconsistent totals; do not diagnose a failure from aggregate discrepancies in a single snapshot.

### Wait activity and resource backlogs

The three `wait` objects above also expose these metrics (`_total` denotes cumulative counters; others are gauges):

| JSON field | Metric suffix | Meaning |
|---|---|---|
| `calls` | `wait_calls_total` | Attempted wait calls (including failed attempts) |
| `ready_entries` | `wait_ready_entries_total` | Returned ready entries (not completed DNS queries) |
| `empty_returns` | `wait_empty_returns_total` | Successful returns without ready entries (including timeouts and nonblocking probes) |
| `errors` | `wait_errors_total` | Errors returned by wait calls (including interruptions) |
| `fd_samples` | `wait_fd_samples_total` | Sum of watches and internal wakeup sources held at each wait |
| `fd_peak` | `wait_fd_peak` | Historical peak size of a single wait set |
| `watches` | `wait_watches` | Currently held watches (including those awaiting unregistration acknowledgement; excludes internal wakeup handles and is neither total process FDs nor in-flight DNS queries) |
| `ready_objects` | `wait_ready_objects` | Objects awaiting scheduling (multiple reasons for one object count once) |
| `retiring_watches` | `wait_retiring_watches` | Watches awaiting consumption of unregistration acknowledgement (a subset of `watches`) |

Guidance:

- Use `rate(...wait_errors_total[5m])` to check for sustained wait errors, and consult logs to separate interruptions from backend failures (HUP/ERR readiness events are not counted as wait errors).
- Use `rate(...wait_ready_entries_total[5m])` for event activity trends; one FD can yield multiple events, so this is not QPS.
- Divide the `fd_samples` increase by the `calls` increase over the same window to estimate average wait-set size; `fd_peak` is the lifetime maximum of a single wait, not the sum across event loops.
- Check whether `ready_objects` and `retiring_watches` drop after traffic idles or connections close; investigate sustained backlogs with connection error, timeout, and close logs rather than a single nonzero sample.
- `wait.backend_calls` (`wait_backend_calls_total{backend="…"}`) tracks cumulative waits per backend and does not reset on fallback, so it does not identify the active backend and does not equal kernel syscall counts.
- These metrics cover attached main event loops (not auxiliary waits or all process FDs). HTTP scrapes affect `management.wait` and should not be attributed to DNS traffic. Counters reset when owning instances rebuild; fixed upstream runtime counters accumulate until resolver shutdown.

## Related documentation

- [Global settings (global)](/en/configuration/global.md)
- [Caching (global.cache)](/en/configuration/cache.md)
- [Logging (global.log)](/en/configuration/log.md)
