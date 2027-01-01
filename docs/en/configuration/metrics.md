#### Monitoring (global.metrics)

`global.metrics` enables the WizDNS management interface on an additional HTTP/1.1 port, with three fixed paths:

- `/metrics`: Prometheus text format for Prometheus, VictoriaMetrics, Grafana Agent and similar collectors
- `/stats`: A human-readable JSON summary, including high-cardinality information such as Top Domains
- `/health`: A simple health check that always returns `{"status":"ok"}`

The management interface accepts only `GET`, reads the complete request headers, responds and closes the connection. The request line and headers together are limited to 4096 bytes; larger requests receive `431 Request Header Fields Too Large`.

> The presence of `global.metrics` enables the management port. No additional `enabled` field is needed.

---

#### 1. Minimal configuration

```json
{
  "global": {
    "metrics": {}
  }
}
```

The minimal configuration uses these defaults:

- `address = "127.0.0.1"`
- `port = 9153`

This binds the management interface only to the local machine by default, avoiding accidental public exposure.

---

#### 2. Full configuration

```json
{
  "global": {
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
    }
  }
}
```

Fields:

| Field | Type | Default | Required | Description |
|---|---|---|---|---|
| `address` | string | `127.0.0.1` | No | Metrics HTTP bind address |
| `port` | integer | `9153` | No | Metrics HTTP port |

---

#### 3. Access

After startup, access the endpoints directly:

```bash
curl http://127.0.0.1:9153/health
curl http://127.0.0.1:9153/metrics
curl http://127.0.0.1:9153/stats
```

Response semantics:

- `/health`: Checks management port availability only; it does not indicate upstream DNS availability
- `/metrics`: Low-cardinality metrics suitable for time-series databases
- `/stats`: A human-readable summary grouped by function

---

#### 4. Exposed information

The metrics port currently covers:

- Process and runtime: version, uptime, RSS, virtual memory, CPU time, CPU usage over the last 30 seconds, open FDs, threads and socket resource errors. On Windows, virtual memory uses private committed bytes (PrivateUsage); it has no size containment relationship with the working set, which includes shared pages.
- Listener: requests, response codes, query types, address families, active and peak connections, close reasons, in-flight requests, capacity limits and overload rejections
- Upstream: requests, RCODE, latency histograms, EWMA, timeouts, failures, circuit states, connection reuse, query budgets, connection capacity and error categories
- Upstream Group: requests and member selections
- Rule / Action: rule hits, request/response phase statistics, forward/reject/drop/reply/modify/continue
- Logger: queue capacity, occupancy, dropped logs, slow sinks and file write errors
- Cache / Resource / Refresh: DNS cache, resource updates and refresh queues
- Top Domains: Available only in `/stats`, avoiding high-cardinality domain labels in Prometheus. Query counts are sampling estimates for ranking and trend investigation, not exact billing data

`wizdns_process_threads` and `/stats` `server.threads` report the current process thread count obtained from the OS on Linux, macOS and Windows. They are not derived from listener worker settings. A failed thread query leaves the exported value at zero; it does not mean the process has no threads.

`wizdns_process_peak_resident_memory_bytes` and `/stats` `server.memory_peak_rss_mb` report the OS process-lifetime resident memory high-water mark (Linux VmHWM, Windows PeakWorkingSetSize, macOS resident_size_max). The JSON field uses MiB, like `memory_rss_mb`. It includes startup and warmup and resets when the process restarts; subtracting two peaks does not measure the peak within that interval. It is neither an allocation ledger nor a query budget.

`resources.<name>.snapshot_bytes` estimates resource snapshot storage. `snapshot_components.regex` and Prometheus `wizdns_resource_snapshot_component_bytes{component="regex"}` include owned pattern text and PCRE2 compiled blocks. Compilation temporaries, per-query match scratch and allocator overhead are excluded; this is neither process RSS nor a memory limit.

---

Upstream `lane_queue_wait` measures successful enqueue to the owner starting driver submission. Requests canceled before driver submission produce no queue-wait sample. `lane_completion_latency` measures driver submission to protocol completion and excludes listener consumption. Detailed counters and histograms publish at owner-turn boundaries and shutdown; budgets, circuits and selection state update immediately. EWMA retains submillisecond precision, reported in milliseconds in `/stats` (`latency_ewma_ms`) and in seconds in `/metrics` (`wizdns_upstream_latency_ewma_seconds`). Local admission rejection contributes to budget/pressure statistics rather than remote failures.

Fixed pools expose actual driver capacity, without expansion suggestions or idle-runtime teardown counts.

#### 5. Budgets and pressure

Start with these metrics when troubleshooting:

- Process resource usage:
  - `wizdns_process_resident_memory_bytes`
  - `wizdns_process_peak_resident_memory_bytes`
  - `wizdns_process_open_fds`
  - `wizdns_process_fd_limit`
  - `wizdns_process_fd_utilization`
  - `wizdns_process_threads`
  - `wizdns_process_socket_resource_errors_total`
- Listener admission capacity:
  - `wizdns_listener_runtime_hard_active_units`
  - `wizdns_listener_runtime_hard_result_queue`
  - `wizdns_listener_runtime_rejected_connections_total`
  - `wizdns_listener_runtime_rejected_ingress_queue_total`
  - `wizdns_listener_runtime_h2_stream_capacity`
  - `wizdns_listener_runtime_h2_stream_used`
  - `wizdns_listener_runtime_h2_stream_rejected_total`
  - `wizdns_listener_runtime_quic_stream_capacity`
  - `wizdns_listener_runtime_quic_stream_used`
  - `wizdns_listener_runtime_quic_stream_rejected_total`
  - `wizdns_listener_runtime_quic_id_range_capacity`
  - `wizdns_listener_runtime_quic_id_range_used`
  - `wizdns_listener_runtime_quic_id_range_rejected_total`
  - `wizdns_listener_runtime_quic_native_capacity_bytes`
  - `wizdns_listener_runtime_quic_native_used_bytes`
  - `wizdns_listener_runtime_quic_native_rejected_total`
- Upstream query capacity:
  - `wizdns_upstream_target_concurrency`
  - `wizdns_upstream_budget_rejected_total`
  - `wizdns_upstream_transport_connection_budget_target`
  - `wizdns_upstream_transport_peer_stream_capacity_total`
  - `wizdns_upstream_transport_errors_total`
  - `wizdns_upstream_quic_native_capacity_bytes`
  - `wizdns_upstream_quic_native_used_bytes`
  - `wizdns_upstream_quic_native_rejected_total`
- Log output:
  - `wizdns_logger_dropped_total{level="debug|info|warn|error"}`
  - `wizdns_logger_slow_sink_total`
  - `wizdns_logger_sink_write_error_total`: File write failures, including failures to reopen the active file after rotation.

H2 stream metrics count physical slots, including receiving, querying and sending streams, rather than active queries. All H2 owners share this storage. The listener `connections.runtime` object in `/stats` exposes `h2_stream_capacity`, `h2_stream_used` and `h2_stream_rejected`.

DoQ/H3 QUIC stream metrics count physical slots shared across the listener, from request stream opening and receive through queries, response borrowing and close completion. They do not count active queries. The listener `connections.runtime` object in `/stats` exposes `quic_stream_capacity`, `quic_stream_used` and `quic_stream_rejected`; this storage does not add another query budget.

`ingress_queue_dropped` also counts received UDP/QUIC datagrams discarded because shared packet storage is unavailable, aggregated once per listener runtime. Empty receives and WouldBlock do not increment it. This differs from query Q admission rejection; use it with `result_queue_dropped` when diagnosing unanswered UDP requests under local storage pressure.

QUIC native byte metrics measure the shared ngtcp2/nghttp3 allocation allowance for one listener or server, including allocation headers and overlapping blocks during a moving realloc. Both libraries use the same allowance. The metrics exclude BoringSSL, nghttp2, response backing and RSS. Capacity is a byte ceiling derived from physical records, not preallocated or resident memory; used reports reserved bytes, and rejected counts quota failures rather than backing allocator failures. `/stats` exposes `quic_native_capacity_bytes`, `quic_native_used_bytes` and `quic_native_rejected` under listener `connections.runtime` and upstream servers. Prepared QUIC capacity remains visible when another DoH auto candidate is active. These fields do not own or duplicate query Q/U.

QUIC ingress and query completion queues are aggregated per listener; capacity is not multiplied by W. `packet_buffer_allocated` / `packet_buffer_bytes` include created QUIC receive buffers and the prepared shared send snapshots. They do not represent process RSS or all third-party library storage.

A background thread writes logs during normal operation. If the queue fills, logs are dropped and counted by level to avoid waiting on slow output.

These metrics relate as follows:

- Listener admission capacity determines how much new work the system accepts.
- Upstream query capacity determines how much capacity each upstream may consume.
- Corresponding `*_exhausted_total`, `rejected_*` and log output error counters help locate backpressure and output failures.

---

#### Cache and refresh metrics

When enabled, `/stats` exposes one `cache` object. Prometheus uses the `wizdns_cache_` prefix and the `_total` suffix for counters. Actual lookups increment `hits` or `misses`. Skipped paths increment `bypasses`. JSON reports `hit_rate` as a percentage string and Prometheus as a 0–1 ratio. Hits deliver the final answer, though an earlier step may already have queried an upstream before `continue`. Storage refusals count towards `uncacheable` and cache allocation errors towards `allocation_failures`.

With serve-stale or prefetch, `refresh` (Prometheus prefix `wizdns_refresh_`) tracks queue depth, active work, `payload_bytes` and `peak_payload_bytes`. Dequeued work increments `processed_total`. Outcomes are `stored_total`, `superseded_total` (route, epoch or generation change or policy termination), `uncacheable_total`, `timeout_total`, `canceled_total` and `failed_total`. `payload_limit_bytes` caps payload memory. `payload_rejected_total` counts refusals due to that limit and is included in `rejected_total`.

#### 6. Prometheus versus /stats

| Endpoint | Use case | Characteristics |
|---|---|---|
| `/metrics` | Automated collection | Text format, stable labels, suitable for alerts and dashboards |
| `/stats` | Manual troubleshooting | Direct summaries such as percentages, memory MB, success rates and Top Domains |

For example:

- `/metrics` exposes `wizdns_upstream_request_duration_seconds_bucket`
- Histogram `le` and `_sum` values use seconds (`le="0.001"` means at most 1 ms).
- `/stats` exposes precomputed fields such as `avg_latency_ms`, `success_rate` and `memory_rss_mb`

The `/stats` `dns` object contains query summaries and Top Domains. `listeners`, `upstreams`, `upstream_groups`, `resources`, `cache` and `management` are top-level objects.

---

#### Inspecting event backends and fallback

When investigating connection latency or platform differences, identify the active event backend before checking wait errors and resource backlogs. Backends are selected automatically and require no configuration.

Inspect these paths in `/stats`:

| Scope | JSON path | Prometheus prefix |
| --- | --- | --- |
| DNS listeners | `listeners.<name>.connections.runtime.wait` | `wizdns_listener_runtime_` |
| Upstreams | `upstreams.<name>.runtime.wait` | `wizdns_upstream_runtime_` |
| Metrics HTTP management port | `management.wait` | `wizdns_management_runtime_` |

Listener metrics have `listener` and `protocol` labels; upstream metrics have an `upstream` label. Management metrics do not have these business labels. Metric names combine the prefixes above with these suffixes:

| JSON field | Metric suffix | Purpose |
| --- | --- | --- |
| `backend_instances` | `event_backend_instances{backend="…"}` | Current event loop instance count by backend |
| `fallback_instances` | `event_backend_fallback_instances{backend="…"}` | Current instances in fallback state |
| `migrating_instances` | `event_backend_migrating_instances{backend="…"}` | Instances whose backend transition is incomplete |
| `fallback_reasons` | `event_backend_fallback_reason_instances{reason="…"}` | Distribution of current fallback reasons |

These are current gauges, not historical transition or connection counts. `backend` may be `epoll`, `kqueue`, `iocp`, `poll`, `wsapoll` or `unknown`; do not interpret `unknown` as poll. Windows may use IOCP or WSAPoll; rely on actual metrics and logs.

Troubleshooting:

1. If `fallback_instances` is nonzero, inspect `reason`. `unsupported_backend` means native capabilities are unavailable; `unsupported_provider` means the socket provider is unsupported. `other` is unclassified and requires logs; it does not imply every error triggers automatic fallback.
2. If `migrating_instances` stays nonzero, inspect the same listener's or upstream's `event backend` logs. `kind` is the current backend, `fallback` is the reason, and `migrating` indicates whether the transition is incomplete.
3. A completed transition should show `migrating=false` and the new backend kind. Resource exhaustion, invalid registrations, wait failures and wakeup failures require fixing their causes; automatic fallback cannot be assumed to recover them.

Event loops update independently, so concurrent scrapes may briefly show inconsistent fields. Do not diagnose a failure from aggregate discrepancies in one snapshot.

#### Wait activity and resource backlogs

The three `wait` objects above also expose:

| JSON field | Metric suffix | Meaning |
| --- | --- | --- |
| `calls` | `wait_calls_total` | Attempted wait calls, including failed attempts |
| `ready_entries` | `wait_ready_entries_total` | Returned ready entries, not completed DNS queries |
| `empty_returns` | `wait_empty_returns_total` | Successful returns without ready entries, including timeouts and nonblocking probes |
| `errors` | `wait_errors_total` | Errors returned by wait calls, including interruptions |
| `fd_samples` | `wait_fd_samples_total` | Sum of watches and internal wakeup sources held at each wait |
| `fd_peak` | `wait_fd_peak` | Historical peak size of a single wait set |
| `watches` | `wait_watches` | Currently held watches, including those awaiting unregistration acknowledgement |
| `ready_objects` | `wait_ready_objects` | Objects awaiting scheduling; multiple reasons for the same object count once |
| `retiring_watches` | `wait_retiring_watches` | Watches awaiting consumption of unregistration acknowledgement; a subset of watches |

Metrics ending in `_total` are cumulative counters; the rest are gauges. A watch is an event registration lifecycle record. `watches` excludes internal wakeup handles and is neither the total process FD count nor DNS in-flight queries.

- Use `rate(...wait_errors_total[5m])` to see whether wait errors keep increasing, and logs to distinguish interruptions from backend failures. HUP/ERR readiness events are not additionally counted as wait errors.
- Use `rate(...wait_ready_entries_total[5m])` to inspect event activity trends. One FD may produce multiple events, so this is not QPS.
- Divide the `fd_samples` increase by the `calls` increase over the same window to estimate average wait set size. `fd_peak` is the lifetime maximum of a single wait, not the sum of FDs open across event loops.
- Check whether `ready_objects` and `retiring_watches` fall after traffic becomes idle or connections close. Investigate sustained backlogs with connection errors, timeouts and close logs; a single nonzero sample does not establish a leak.

`wait.backend_calls` corresponds to `wait_backend_calls_total{backend="…"}`, counting cumulative waits per backend. It includes historical backends and is not reset on fallback, so it does not identify the current backend. Calls also do not equal kernel syscalls.

These metrics cover attached main event loops, not all auxiliary waits or process FDs. HTTP scrapes affect `management.wait` and must not be attributed to DNS traffic. Counters restart when their owning instances are rebuilt; fixed upstream runtime counters accumulate until resolver shutdown. Concurrent snapshots are not jointly atomic; do not require exact equality between call and return counts over short windows.

---

#### 7. Security

- Keep the default `127.0.0.1` in most cases; directly binding `0.0.0.0` is generally discouraged
- If remote scraping is required, restrict sources through a reverse proxy, internal ACL or host firewall
- The management port provides read-only endpoints, does not serve DoH traffic and should not share the public DNS query entry point

---

#### 8. Troubleshooting

If the metrics port is unreachable, check:

1. Whether `global.metrics` is configured
2. Whether `global.metrics.port` conflicts with a TCP listener
3. Whether `address` is a valid IPv4/IPv6 literal
4. Whether logs report a metrics port startup failure

Related documentation:

- [Global settings (global)](/en/configuration/global.md)
- [Caching (global.cache)](/en/configuration/cache.md)
- [Logging (global.log)](/en/configuration/log.md)
