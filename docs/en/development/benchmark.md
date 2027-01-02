# Benchmarks & Memory Tools

WizDNS ships with a localhost-only benchmark runner (`zig build bench`), an offline before/after comparator, and optional manual memory-ledger probes. Benchmarks use temporary configs and are excluded from release packages and `test-all`.

## Quick start and before/after workflow

Run `zig build bench` from the repository root (Zig builds the binary and driver automatically; Python 3 / `py -3` on Windows handles execution and reporting):

```sh
# 1. Quick regression check (default quick suite, 101 items)
zig build bench

# 2. Meaningful before/after comparison (use -Doptimize=fast and multiple samples)
zig build bench -Doptimize=fast -- proxy --samples 5 --queries 1000 --output .zig-cache/before.jsonl
# After applying code changes, collect after.jsonl and compare offline:
python3 -B tests/bench/report.py compare .zig-cache/before.jsonl .zig-cache/after.jsonl

# 3. Run targeted module or listener benchmarks
zig build bench -Doptimize=fast -- core --samples 5
zig build bench -Doptimize=fast -Dtest-timeout=3600 -- listener --samples 3 --queries 5000 --output .zig-cache/run.jsonl
```

```mermaid
flowchart TD
  base["Baseline: zig build bench -Doptimize=fast -- proxy --samples 5 --output .zig-cache/before.jsonl"] --> change["Apply code changes keeping benchmark code and order identical"]
  change --> after["After: zig build bench -Doptimize=fast -- proxy --samples 5 --output .zig-cache/after.jsonl"]
  after --> cmp["Compare offline: python3 -B tests/bench/report.py compare before.jsonl after.jsonl"]
  cmp --> out["Verify environment/hits/forwards parity and compare QPS, P99/P99.9, and CPU/q"]
```

## Available suites and options

Pass Zig build flags before `--` and benchmark suite/options after `--` (run `zig build bench -- --help` for the full list).

### Available suites

| Command | Workloads per Sample | Coverage |
| --- | --- | --- |
| `zig build bench` | Default `quick` (101 items) | 14 proxy, 21 listener, 9 upstream, and 57 core module workloads |
| `zig build bench -- proxy` | 14 groups | Compares direct UDP, rule blocking, local reply, cache hits, forwarding, and cross-protocol paths |
| `zig build bench -- listener` | 135 groups | 7 protocols × 3 workloads × `W=1/2/4` × `1/4` clients, plus mixed HTTP, reconnect, and session resumption |
| `zig build bench -- upstream` | 16 groups | 7 protocols, auto H1/H2 negotiation, and 7 dual-server group strategies |
| `zig build bench -- cache` | 17 groups | Default routing, bypass, time rules, response continuation, hit ratios, working sets, eviction, negative caching, expiry, serve-stale, and contention |
| `zig build bench -- core` | 57 items | Representative in-process operations across 14 source modules |
| `zig build bench -- rules` | 51 items | 100k-domain index, resource and inline CIDRs, 10k-value builds and matching, suffix/regex/overlapping suffixes, escaped names (Zone/hosts/AdGuard/SRS), mark chains with metrics overhead, timezone/EDNS/validated response matching, and `continue` resumption |
| `zig build bench -- all` | 290 items | Runs all six regular suites above (excludes `pressure`) |
| `zig build bench -- pressure` | 129 groups | Overload and recovery tests (exits non-zero if samples fail) |

### Common options

| Option | Default | Description |
| --- | --- | --- |
| `--samples` | `1` | Independent timed runs per case; summaries report the median of complete samples |
| `--queries` | `100` | Timed queries per network client after warmup (reconnect/resumption capped at 32; DNS network suites only, not `core`/`rules`) |
| `--inflight` | `16` | In-flight window per network client (`1..16`; DNS network suites only, not `core`/`rules`) |
| `--output` | `.zig-cache/bench-<suite>.jsonl` | Raw JSONL report path (also writes companion `.summary.csv`) |

## Report format and measurement caveats

- **JSONL**: Line 1 records schema version, host, toolchain, and parameters; line 2 records the execution plan; subsequent lines record each sample (including `/stats` snapshots and forward counts).
- **CSV (`.summary.csv`)**: Computes median QPS, latency percentiles (nearest rank, with p99 and p99.9 equal to the observed maximum below 100 and 1000 successes respectively), frontend CPU per completed query, and peak RSS (MiB) from complete samples, alongside diagnostic columns (`submitted`, `completed`, `unfinished`, rejections, and queue drops).
- **Comparator parity checks**: The version 3 comparator checks environment, plan, parameters, event backend, successes, rejections, `cache_hits`, request and response rule counts, and actual upstream traffic per sample, then reports relative changes in QPS, P99/P99.9, CPU/query, RSS, and sample range overlap.
- **`rules` suite ordering**: `resume_10k` and `normalized_resume` both resume at the last of 10,000 A-type rules via the general and normalized entry points respectively. Escaped-name Zone, hosts, and AdGuard cases use a separate resource manager and run with the long-name cases after regular workloads. Keep benchmark code and workload order identical when comparing source revisions.

> **Multi-worker UDP measurement note**: Repeat UDP hot-hit measurements with the same binary first. With `SO_REUSEPORT`, several client flows can hash to one socket even when client and worker counts match. Record CPU time or requests per worker and compare QPS, P99, and CPU per query only across runs with similar load distribution.

## Optional development and memory ledger tools

Run the tools in `tests/tools/` manually. The memory probes target Linux x86_64 GNU. Verify managed static libraries with `zig build deps-verify` first; if missing or stale, sync dependency sources and run `zig build deps`.

| Tool | Purpose |
| --- | --- |
| `tests/tools/gen_srs_vectors.zig` | Validates zlib round-trip consistency and generates SRS test vectors (`zig run tests/tools/gen_srs_vectors.zig`) |
| `tests/tools/quic_memory_ledger.c` | Measures managed `ngtcp2` ROB/RTB requested bytes, drained retention, and peaks |
| `tests/tools/tls_handshake_memory.c` / `.cc` | Measures BoringSSL handshake key exchange, certificate chains, shared CA, and SPKI memory |
| `tests/tools/quic_connection_memory.c` | Measures joint QUIC/TLS connection, loss/PTO, session resumption, and BIO backpressure memory |
| `tests/tools/quic_native_memory.py` | Verifies shared QUIC/H3 byte quotas trigger `NOMEM` cleanly under control-frame pressure |
| `tests/tools/listener_memory_ledger.py` | Hooks real integration regressions via `zig build probe-listener` to measure joint peak memory across app, BoringSSL, TLS record buffers, PCRE2, and protocol libraries |
| `tests/tools/qpack_memory_ledger.c` | Measures `nghttp3` QPACK encoder/decoder and control-pressure memory bounds |
| `tests/tools/http2_memory_ledger.c` | Measures `nghttp2` session and HPACK requested bytes |

Run from the repository root:

```sh
python3 tests/tools/quic_native_memory.py --output .zig-cache/quic.jsonl
python3 tests/tools/listener_memory_ledger.py --output .zig-cache/listener.jsonl --test-filter=udp_basic_reply_rcode
```

> Both Python scripts overwrite the specified output file and write logs alongside it. They rely on Python assertions to validate measurements—disable `-O` and unset `PYTHONOPTIMIZE`. Leave `NDEBUG` undefined when compiling the C and C++ probes.

---

Related documentation:

- [Architecture & Guidelines](/en/development/architecture.md)
- [Build & Packaging](/en/development/build.md)
- [Testing](/en/development/testing.md)
