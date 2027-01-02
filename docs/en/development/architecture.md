# Architecture & Development Guidelines

WizDNS is written in Zig (minimum version in `build.zig.zon`, currently `0.17.1`) for Linux, macOS, FreeBSD, and Windows. This page covers module layering, extension points, verification commands, coding conventions, and concurrency internals in priority order.

## Architecture overview and module layers

Dependency directions are enforced automatically by `tests/checks/test_source_boundaries.zig` (run via `zig build test`). Dashed edges indicate dependencies allowed only when unavoidable:

```mermaid
flowchart TD
  subgraph Entry["Entry & Wiring"]
    app["app"]
    config["config"]
  end

  subgraph Pipeline["Query & Domain Pipeline"]
    ingress["ingress"]
    query["query"]
    rules["rules"]
    cache["cache"]
    resources["resources"]
  end

  subgraph Egress["Upstream & Outbound"]
    upstream["upstream"]
    outbound["outbound"]
  end

  subgraph Base["Foundation & Platform"]
    wire["wire"]
    transport["transport"]
    runtime["runtime"]
    observability["observability"]
    platform["platform"]
  end

  app --> config
  app --> ingress
  app --> query
  app --> upstream
  app --> resources
  app --> cache
  app --> observability
  app --> platform

  ingress --> query
  query --> upstream
  query --> rules
  query --> resources
  query --> cache
  query --> wire
  query --> runtime
  query --> observability

  upstream --> outbound
  upstream --> runtime
  upstream --> observability

  outbound --> wire
  outbound --> transport
  outbound --> runtime
  outbound --> observability
  outbound --> platform

  resources --> transport
  resources --> runtime
  resources --> observability
  resources --> platform

  transport --> platform
  runtime --> platform
  wire -.-> platform
```

`src/` is organized by responsibility into 14 directories:

| Directory (`src/`) | Responsibility & Boundary |
| --- | --- |
| `app` | Startup orchestration, lifecycle, and wiring; no `global` container; metrics live in `observability/metrics_registry.zig`, caches are injected into `query.Dispatcher` by `app/cache_runtime.zig` |
| `config` | Config DTOs, JSON loading, rule compilation, and validation; does not execute rules |
| `ingress` | Inbound listeners, connection/session lifecycle, request parsing, and response writing |
| `query` | Full query pipeline: validation, request rules, post-routing cache lookup, upstream submission, response rules, cache writes, and refresh orchestration |
| `rules` | Request/response matching and `mark` / `continue` / `reject` / `modify` / `reply` actions |
| `upstream` | Upstream targets, groups, scheduling strategies, budgets, circuit breakers, and resolver entry points |
| `outbound` | Outbound DNS/HTTP clients; free of rule, cache, or listener semantics |
| `wire` | Direction-agnostic DNS/DoH/ALPN wire format helpers; independent of business domains |
| `transport` | TLS, SOCKS5, QUIC, and generic I/O; no DNS business logic |
| `runtime` | Queues, pollers, arenas, shutdown primitives; `runtime/listener/` holds only cross-protocol listener runtime primitives |
| `resources` | `source fetch -> format decode -> index build -> snapshot publish -> query match` |
| `cache` | DNS packet storage, TTL, CLOCK eviction, and stats; hit stage, keys, rule context, and refresh orchestration live in `query` |
| `observability` | Logger, metrics, formatting, and telemetry |
| `platform` | Cross-platform compat layer and third-party C bindings |

## Extension points and verification

### Where to add new functionality

| Extension | Recommended Location |
| --- | --- |
| New upstream group strategy or scheduling | `src/upstream/{mod,server,group,strategy*}.zig` and `src/upstream/resolver/` |
| New outbound DNS transport | `src/outbound/dns_client/` (separate client / connection / session / codec / state; reuse `wire`, `transport`, `compat`) |
| New inbound listener protocol | Register explicitly in `src/ingress/manager.zig`, reusing `src/query/operation.zig` and `src/runtime/listener/` |
| New OS / platform primitive | Implement cross-platform wrappers (Linux, macOS, FreeBSD, Windows) in `src/platform/compat/` before calling from upper layers |

### Minimal sufficient verification

| Change Scope | Recommended Commands |
| --- | --- |
| Business logic, config, rules, resources, or runtime | `zig build format` + `zig build test` |
| Event backend or owner lifecycle (no protocol libraries) | Add `zig build test-events` |
| Real-process behavior (CLI, listeners, backpressure, shutdown) | Add `zig build test-integration` |
| Public-network protocol compatibility or upstream canary | Add `zig build test-network` |
| Changes to `build.zig` or `build_support/` | `zig build format` + `zig build test-build-system` |
| Full pre-release verification (requires internet) | `zig build test-all` |
| Documentation or JSON Schema only | Verify JSON syntax, links, and alignment with config contracts |

## Coding, naming, and file conventions

- **Zig 0.17+ & formatting**: Use Zig 0.17+ idioms only (no removed or deprecated stdlib APIs). Run `zig build format` before committing (`zig build format -Dfmt-check=true` to check without modifying).
- **File header comments**: Preserve the one-line purpose comment at the top of every source and test file (checked by `test_source_boundaries.zig`). Keep the rest of the code self-explanatory, commenting only non-obvious business rules, algorithms, compatibility constraints, or trade-offs.
- **Source hygiene**: `src/` must not contain `test` blocks, `std.testing`, `testing.zig`, `pub const testing`, or `ForTest` / `forTest` / `onlyForTest` / `test_mode` hooks (all tests live under `tests/`). Never commit or depend on `zig-out/`, `.zig-cache/`, or `zig-cache/`.
- **Naming & file size**:
  - Use `query` for the query pipeline (not `resolver`), `wire/dns` for DNS wire format, `upstream` for target/group scheduling, and `outbound` for outbound clients.
  - Reserve `manager.zig` for lifecycle aggregation, `driver` for driving external state machines or library callbacks, and `mod.zig` for exports only; avoid vague names such as `common`, `core`, `helpers`, `misc`, or `utils`.
  - Review responsibilities when a handwritten business file exceeds 700 lines, and split by default above 1000 lines (compat, generated data, and bindings excepted).
  - Do not leave old-path re-exports, short aliases, or single-layer wrappers after refactoring.

## Core subsystem principles

### Configuration pipeline
- `src/config/{types,loader,parser,validator}.zig` handle types/defaults, `std.json.Scanner + Diagnostics` loading, rule compilation, and validation respectively, with a single source of truth for defaults and no hidden fallbacks.
- When adding or changing config fields, update `types` / `loader` / `parser` / `validator`, [config.schema.json](https://github.com/opswill/wizdns/blob/main/config.schema.json), tests, and both CN/EN documentation and examples together.

### Runtime capacity and resource bounds
- Capacity uses "a few explicit configs + internal linear derivation": `app` derives and injects listener (`Q`), upstream (`U`), and refresh (`R`) budgets rather than letting submodules read hidden defaults.
- Foreground listener concurrency, per-server upstream concurrency, and background refresh concurrency are independent. Local admission or resource exhaustion must never penalize remote server health or upstream group scores.
- Stable records, stream slots, connection routes, and QUIC native byte quotas are shared per listener or per server without hot-path growth.

### Query pipeline and async ownership
- Inbound requests flow through `ingress -> query.operation.Operation -> upstream.Upstream.submitAsync()`, without blocking listener/query owner threads or polling completion maps.
- Outbound clients are strictly **fail-fast** on connection, HTTP, QUIC, stream, timeout, or empty-response errors; retries, failover, racing, and circuit breaking belong in `upstream` groups and policies.
- Inputs crossing owner loops must be copied/owned; DNS responses transfer ownership via `ResponseBody` and `ResponseBody.moveFrom()`; cancellations and completions pass through generation gates so stale completions are freed and dropped safely.

### Rules, resources, and DNS caching
- Request rules and routing run before cache lookup by effective query, listener, logical upstream, and rule group. Hits skip upstream and response rules, restore TXID and Question case, and age TTLs.
- Only final reusable forwarded answers are stored; direct local rule replies are never cached. Response `continue` selects a new route and key. `resources` and `rules` keep no separate result caches; resource reloads invalidate stale cache entries via policy epochs.
- Request `modify.set.cache=false` bypasses reads, writes and refresh for this step. Response `false` prevents storage of the final answer. Valid refresh answers with zero lifetime or storage disabled invalidate only the same key, policy epoch and generation.

### Memory, errors, and logging
- Pass `std.mem.Allocator` explicitly, roll back partial initialization with `errdefer`, and treat failure/shutdown paths with the same rigor as success paths.
- Log through `src/observability/logger.zig` with a stable module `SCOPE` (preferring `*WithId` when request context exists). Never log keys, credentials, or unnecessary full packets.

## Listener and upstream concurrency internals

Below, `W` denotes listener `worker_count`, while `Q` and `U` denote `query_concurrency` on a listener and on an individual upstream server respectively.

### Shared budgets and admission
- **Query budget (`Q`)**: `query_concurrency` is shared by all workers and enabled transports of one configured listener (mixed DoH H1/H2/H3 uses one budget). Cache hits, local rule replies, and forwarding all count; `continue` retains its slot, while background refresh has its own independent budget (`R`).
- **Connection budget (initial `Q`)**: Connection storage has a separate shared budget. Queued connections, TLS handshakes, and idle reusable connections retain a slot until final destruction. Mixed DoH TCP and H3 share this connection budget; completing a query keeps its connection slot. Stream ingress and H1/H2 handoff queues share slot pools rather than per-worker slices.

### Stream, QUIC storage, and native memory quotas
- **H2 stream storage**: Receiving, querying, and sending H2 streams share bounded storage across the listener. Slow uploads or response backpressure can exhaust storage and close affected connections before active queries reach `Q`. Inspect `wizdns_listener_runtime_h2_stream_{capacity,used,rejected_total}`.
- **DoQ/H3 stream storage (`2Q`)**: Request streams share bounded listener storage from opening and receive through queries, send/ACK waits, and close cleanup (connections do not each get `Q` slots). Exhaustion closes the triggering connection while other connections progress. Inspect `wizdns_listener_runtime_quic_stream_{capacity,used,rejected_total}`.
- **QUIC out-of-order stream ID ranges**: Shared listener-wide bounded storage. Ranges with unfilled gaps remain after requests finish and release when gaps fill or connections end; exhaustion closes the triggering connection. Inspect `wizdns_listener_runtime_quic_id_range_{capacity,used,rejected_total}`.
- **Listener QUIC native byte ceiling**: `ngtcp2` / `nghttp3` native allocations share a listener byte ceiling of `20 MiB + 128 KiB * 2Q` (neither preallocated nor multiplied by workers or connections). Control packets, handshakes, or retransmissions may exhaust it before `Q` is full, failing connection creation or closing the affected connection. Observe via `quic_native_*` metrics (excludes TLS and total process memory).

### Thread models and I/O ownership (`W`)

| Listener Type | Thread Model | Notes |
| --- | --- | --- |
| TCP / DoT | `W` pollers + 1 accept thread | Shares `Q` and connection budget |
| DoH stream (H1/H2) | `W` pollers + 1 accept thread | Performs TLS ALPN routing and H1/H2 connection driving in-place on poller threads; omits state for disabled HTTP versions; defaults to `W=4` (5 threads) when omitted |
| UDP | `W=1`: 1 inline thread; `W>1`: `W` threads on Linux/FreeBSD, `W+1` on macOS/Windows | Linux/FreeBSD bind one `SO_REUSEPORT` socket per worker inline (zero cross-thread handoffs); macOS/Windows dispatch datagrams round-robin from 1 socket thread to `W` query owners; responses leave via the receiving socket |
| DoH3 / DoQ | `W=1`: 1 inline thread; `W>1`: `W` connection owners + 1 socket I/O thread | A connection keeps the same owner for Initials, retransmissions, Retry follow-ups, all CIDs, and streams; H3 in mixed DoH defaults to `W=2` (3 threads) when omitted; explicit `worker_count` overrides both stream and H3 |

> All owners share query `Q`, connection storage, and stream storage without dividing capacity by `W`; send snapshots have a separate shared bound. Increasing `W` does not guarantee parallel processing within one connection or linear throughput gains.

### Upstream fixed topology and QUIC native quota
- Upstream runtimes are prepared during service startup; initialization failure aborts startup and rolls back. Fixed driver/owner pools remain until shutdown; idle connections may close on protocol deadlines and reconnect on their existing owner. Local budget rejection never penalizes remote health or opens the circuit.
- DoQ/H3 `ngtcp2` / `nghttp3` native allocations share one server allowance across all drivers and DoH auto candidates: `20 MiB + 128 KiB * 2U` (not preallocated; does not enlarge `U`). Control packets or outstanding protocol borrows may exhaust it before `U` is full, failing the query or connection as a local resource failure without penalizing remote health or replaying requests. Observe via `wizdns_upstream_quic_native_*` (TLS and response backing retain separate ownership).

## Forbidden dependency matrix

| Source Module | Forbidden Dependencies |
| --- | --- |
| All non-`app` modules | `app` |
| `platform` | All upper layers |
| `wire` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config` / `observability` |
| `runtime` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` |
| `config` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `observability` / `transport` |
| `transport` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config` |
| `observability` | `app` / `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `transport` |
| `outbound` | `ingress` / `query` |
| `upstream` | `ingress` |
| `rules` | `ingress` / `upstream` / `outbound` |
| `resources` | `ingress` / `query` / `upstream` / `cache` / `config` / `rules` / `outbound` |

> **Cross-platform isolation**: Only `src/platform/**` may call `std.posix`, `std.os`, `std.c`, platform syscalls, or Win32 APIs directly. Upper layers must extend and use `src/platform/compat/`.

---

Related documentation:

- [Build & Packaging](/en/development/build.md)
- [Testing](/en/development/testing.md)
- [Benchmarks & Memory Tools](/en/development/benchmark.md)
