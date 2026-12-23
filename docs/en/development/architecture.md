# Architecture & Development Guidelines

This page describes WizDNS's source layering, dependency boundaries, coding conventions, core subsystem principles, and extension points.

## 1. Source Layering and Directory Responsibilities

WizDNS is written in Zig (minimum version in `build.zig.zon`, currently `0.17.1`) for Linux, macOS, FreeBSD, and Windows. `src/` is organized by responsibility into 14 directories:

| Directory (`src/`) | Responsibility & Boundary |
| --- | --- |
| `app` | Startup orchestration, lifecycle, and wiring; no `global` container; metrics live in `observability/metrics_registry.zig`, caches are injected into `query.Dispatcher` by `app/cache_runtime.zig` |
| `config` | Config DTOs, JSON loading, rule compilation, and validation; does not execute rules |
| `ingress` | Inbound listeners, connection/session lifecycle, request parsing, and response writing |
| `query` | Full query pipeline: validation, caches, request rules, upstream submission, response rules, cache writes, and refresh orchestration |
| `rules` | Request/response matching and `mark` / `continue` / `reject` / `modify` / `reply` actions |
| `upstream` | Upstream targets, groups, scheduling strategies, budgets, circuit breakers, and resolver entry points |
| `outbound` | Outbound DNS/HTTP clients; free of rule, cache, or listener semantics |
| `wire` | Direction-agnostic DNS/DoH/ALPN wire format helpers; independent of business domains |
| `transport` | TLS, SOCKS5, QUIC, and generic I/O; no DNS business logic |
| `runtime` | Queues, pollers, arenas, shutdown primitives; `runtime/listener/` holds only cross-protocol listener runtime primitives |
| `resources` | `source fetch -> format decode -> index build -> snapshot publish -> query match` |
| `cache` | Shared packet store, TTL, CLOCK eviction, and stats for Packet/Response Caches; hit stage, keys, rule context, and refresh orchestration live in `query` |
| `observability` | Logger, metrics, formatting, and telemetry |
| `platform` | Cross-platform compat layer and third-party C bindings |

## 2. Dependency Boundaries

Dependency directions are enforced automatically by `tests/checks/test_source_boundaries.zig` (run via `zig build test`):

```mermaid
flowchart LR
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
  outbound --> platform
  outbound --> observability
  resources --> transport
  resources --> platform
  resources --> runtime
  resources --> observability
  transport --> platform
  runtime --> platform
```

- **Forbidden reverse dependencies**:
  - All non-`app` modules must not depend on `app`; `platform` must not depend on any upper layer.
  - `wire` must not depend on `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config` / `observability`; `runtime` must not depend on `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound`.
  - `config` must not depend on `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `observability` / `transport`; `transport` must not depend on `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `cache` / `config`; `observability` must not depend on `ingress` / `query` / `rules` / `resources` / `upstream` / `outbound` / `transport`.
  - `outbound` must not depend on `ingress` / `query`; `upstream` must not depend on `ingress`.
  - `rules` must not depend on `ingress` / `upstream` / `outbound`; `resources` must not depend on `ingress` / `query` / `upstream` / `cache` / `config` / `rules` / `outbound`.
- **Cross-platform isolation**: Only `src/platform/**` may call `std.posix`, `std.os`, `std.c`, platform syscalls, or Win32 APIs directly. Upper layers must extend and use `src/platform/compat/`.

## 3. Coding, Naming, and File Conventions

- **Zig 0.17+ & formatting**: Use Zig 0.17+ idioms only, and run `zig build format` before committing (`zig build format -Dfmt-check=true` to check without modifying).
- **File header comments**: Preserve the one-line purpose comment at the top of every source and test file (checked by `test_source_boundaries.zig`). Keep the rest of the code self-explanatory, commenting only non-obvious business rules, algorithms, compatibility constraints, or trade-offs.
- **Source hygiene**: `src/` must not contain test blocks, test hooks, or test-only exports (all tests live under `tests/`). Never commit or depend on `zig-out/`, `.zig-cache/`, or `zig-cache/`.
- **Naming**:
  - Use `query` for the query pipeline (not `resolver`), `wire/dns` for DNS wire format, `upstream` for target/group scheduling, and `outbound` for outbound clients.
  - Reserve `manager.zig` for lifecycle aggregation; avoid vague names such as `common`, `core`, `helpers`, `misc`, or `utils`; reserve `driver` for driving external state machines or library callbacks; keep `mod.zig` export-only.
  - Review responsibilities when a handwritten business file exceeds 700 lines, and split by default above 1000 lines (compat, generated data, and bindings excepted).
  - Do not leave old-path re-exports, short aliases, or single-layer wrappers after refactoring.

## 4. Core Subsystem Principles

### Configuration Pipeline
- `src/config/{types,loader,parser,validator}.zig` handle types/defaults, `std.json.Scanner + Diagnostics` loading, rule compilation, and validation respectively, with a single source of truth for defaults.
- **When adding or changing config fields**, update `types` / `loader` / `parser` / `validator`, [config.schema.json](https://github.com/opswill/wizdns/blob/main/config.schema.json), tests, and both CN/EN documentation and examples together.

### Runtime Capacity and Resource Bounds
- Capacity uses "a few explicit configs + internal linear derivation": `app` derives and injects listener, upstream, and refresh budgets rather than letting submodules read hidden defaults.
- Foreground listener concurrency, per-server upstream concurrency, and background refresh concurrency are independent. Local admission or resource exhaustion must never penalize remote server health or upstream group scores.
- Stable records, stream slots, connection routes, and QUIC native byte quotas are shared per listener or per server without hot-path growth.

### Query Pipeline and Async Ownership
- Inbound requests flow through `ingress -> query.operation.Operation -> upstream.Upstream.submitAsync()`, without blocking listener/query owner threads or polling completion maps.
- Outbound clients are strictly **fail-fast** on connection, HTTP, QUIC, stream, timeout, or empty-response errors; retries, failover, racing, and circuit breaking belong in `upstream` groups and policies.
- Inputs crossing owner loops must be copied/owned; DNS responses transfer ownership via `ResponseBody` and `ResponseBody.moveFrom()`; cancellations and completions pass through generation gates so stale completions are freed and dropped safely.

### Rules, Resources, and Two-Layer Caching
- `packet` cache matches before rules and skips all rules, resources, and upstreams (incompatible with request `time_range`). `response` cache matches after request rules and routing. Both share DNS packet storage, decrement TTLs on hit, and restore the transaction ID and Question casing.
- `resources` and `rules` do not keep separate result caches; resource reloads invalidate stale `packet` cache entries via policy epochs.

### Memory, Errors, and Logging
- Pass `std.mem.Allocator` explicitly, roll back partial initialization with `errdefer`, and treat failure/shutdown paths with the same rigor as success paths.
- Log through `src/observability/logger.zig` with a stable module `SCOPE` (preferring `*WithId` when request context exists). Never log keys, credentials, or unnecessary full packets.

## 5. Extension Points

| Extension | Recommended Location |
| --- | --- |
| New upstream group strategy or scheduling | `src/upstream/{mod,server,group,strategy*}.zig` and `src/upstream/resolver/` |
| New outbound DNS transport | `src/outbound/dns_client/` (separate client/connection/session/codec/state; reuse `wire`, `transport`, `compat`) |
| New inbound listener protocol | Register explicitly in `src/ingress/manager.zig`, reusing `src/query/operation.zig` and `src/runtime/listener/` |
| New OS / platform primitive | Wrap all three platforms in `src/platform/compat/` before calling from upper layers |

## 6. Minimal Sufficient Verification

Choose verification commands matching the scope of your changes:

| Change Scope | Recommended Commands |
| --- | --- |
| Business logic, config, rules, resources, or runtime | `zig build format` + `zig build test` |
| Real-process behavior (CLI, listeners, backpressure, shutdown) | Add `zig build test-integration` |
| Public-network protocol compatibility or upstream canary | Add `zig build test-network` |
| Changes to `build.zig` or `build_support/` | `zig build format` + `zig build test-build-system` |
| Full pre-release verification (requires internet) | `zig build test-all` |
| Documentation or JSON Schema only | Verify JSON syntax, links, and alignment with config contracts |

---

Related documentation:

- [Build & Packaging](/en/development/build.md)
- [Testing](/en/development/testing.md)
- [Benchmarks & Memory Tools](/en/development/benchmark.md)
