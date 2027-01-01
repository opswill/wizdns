# Benchmarks & Memory Tools

This page covers WizDNS's built-in local benchmark runner (`zig build bench`) and optional manual memory-ledger tools.

## 1. Local Benchmarks (`zig build bench`)

Run `zig build bench` from the repository root. Zig builds the target binary and benchmark driver automatically, while Python 3 (`py -3` on Windows) handles arguments, execution, and reporting. Benchmarks run strictly over localhost with temporary configs and are excluded from release packages and `test-all`.

### Available Suites

| Command | Workloads per Sample | Purpose |
| --- | --- | --- |
| `zig build bench` | Default `quick` (101 items) | 14 proxy, 21 listener, 9 upstream, and 57 core module workloads |
| `zig build bench -- proxy` | 14 groups | Compares direct UDP, rule blocking, local reply, cache hits, forwarding, and cross-protocol paths |
| `zig build bench -- listener` | 135 groups | 7 protocols × 3 workloads × W=1/2/4 × 1/4 clients, plus mixed HTTP, reconnect, and session resumption |
| `zig build bench -- upstream` | 16 groups | 7 protocols, auto H1/H2 negotiation, and 7 dual-server group strategies |
| `zig build bench -- cache` | 17 groups | Hit ratios, working sets, eviction, negative caching, expiry, serve-stale, and contention |
| `zig build bench -- core` | 57 items | Representative operations across 14 source modules |
| `zig build bench -- rules` | 51 items | 100k-domain index, resource and inline CIDRs, 10k-value and multi-step domain rules, mixed suffixes and regex, repeated and distinct resources, mark chains with metrics controls, 10k-key builds, continuation, overlapping suffixes, alternating time zones and response sections, normalized hits, misses and continuation, EDNS predicates, cache misses for ordinary and escaped names, SRS suffix hits and escaped-dot misses, long-name misses against 100k values, long suffix hits, escaped names in Zone/hosts/AdGuard, and validated response matching |
| `zig build bench -- all` | 290 items | Runs all six regular suites above |
| `zig build bench -- pressure` | 129 groups | Overload and recovery tests (exits non-zero if samples fail) |

In `rules`, `resume_10k` and `normalized_resume` resume at the last of 10,000 A-type rules through the general and normalized entry points respectively. The escaped-name Zone, hosts and AdGuard cases use a separate resource manager. These cases and the long-name cases run after the regular workloads. Use the same benchmark code and workload order when comparing source revisions.

### Common Options

Pass Zig build flags before `--` and benchmark suite/options after `--` (run `zig build bench -- --help` for the full list):

| Option | Default | Description |
| --- | --- | --- |
| `--samples` | `1` | Number of independent timed runs; summaries report the median of complete samples |
| `--queries` | `100` | Timed queries per network client after warmup (reconnect/resumption capped at 32 per sample) |
| `--inflight` | `16` | In-flight window per network client (`1~16`) |
| `--output` | `.zig-cache/bench-<suite>.jsonl` | Raw JSONL report path (also writes `.summary.csv`) |

```sh
# Use -Doptimize=fast and multiple samples for meaningful comparisons
zig build bench -Doptimize=fast -- core --samples 5
zig build bench -Doptimize=fast -- upstream --queries 1000 --inflight 12
zig build bench -Doptimize=fast -Dtest-timeout=3600 -- listener --samples 3 --queries 5000 --output .zig-cache/run.jsonl
```

### Offline Before/After Comparison

Capture two runs into separate files and compare offline:

```sh
zig build bench -Doptimize=fast -- proxy --samples 5 --queries 1000 --output .zig-cache/before.jsonl
# After applying changes, run again with --output .zig-cache/after.jsonl
python3 -B tests/bench/report.py compare .zig-cache/before.jsonl .zig-cache/after.jsonl
```

Repeat UDP hot-hit measurements with the same binary first. With `SO_REUSEPORT`, several client flows can land on one socket even when client and worker counts match. Record CPU time or requests per worker and compare QPS, P99 and CPU per query across runs with similar load distribution.

The version 3 comparator checks environment, plan, parameters, backend, successes, rejections, `cache_hits`, request and response rule counts, and actual upstream traffic per sample. Cache workloads cover default routing, bypass, time rules and response continuation. Compare successful QPS, P99/P99.9 and CPU per query.

### Output Format

- **JSONL**: Line 1 records version, host, toolchain, and parameters; line 2 records the execution plan; subsequent lines record each sample (including `/stats` snapshots and forward counts).
- **CSV (`.summary.csv`)**: Computes median QPS, latency percentiles (nearest rank, with p99 and p99.9 equal to the maximum below 100 and 1000 successes respectively), frontend CPU per completed query, and peak RSS (MiB) from complete samples, alongside diagnostic columns (`submitted`, `completed`, `unfinished`, rejections, and queue drops).

## 2. Optional Development & Memory Ledger Tools

Run the tools in `tests/tools/` manually. The memory probes target Linux x86_64 GNU. Check managed libraries with `zig build deps-verify`. If they are missing or stale, sync dependency sources and run `zig build deps`.

| Tool | Purpose |
| --- | --- |
| `tests/tools/gen_srs_vectors.zig` | Validates zlib round-trip consistency and generates SRS test vectors (`zig run tests/tools/gen_srs_vectors.zig`) |
| `tests/tools/quic_memory_ledger.c` | Measures managed `ngtcp2` ROB/RTB requested bytes, drained retention, and peaks |
| `tests/tools/tls_handshake_memory.c` / `.cc` | Measures BoringSSL handshake key exchange, certificate chains, shared CA, and SPKI memory |
| `tests/tools/quic_connection_memory.c` | Measures joint QUIC/TLS connection, loss/PTO, session resumption, and BIO backpressure memory |
| `tests/tools/quic_native_memory.py` | Verifies shared QUIC/H3 byte quotas trigger `NOMEM` cleanly under control-frame pressure |
| `tests/tools/listener_memory_ledger.py` | Hooks real integration regressions to measure joint peak memory across app, BoringSSL, TLS record buffers, PCRE2, and protocol libraries |
| `tests/tools/qpack_memory_ledger.c` | Measures `nghttp3` QPACK encoder/decoder and control-pressure memory bounds |
| `tests/tools/http2_memory_ledger.c` | Measures `nghttp2` session and HPACK requested bytes |

Run these examples from the repository root. Both scripts overwrite the selected output file and save logs alongside it. They require Python assertions to validate the results. Disable `-O` and unset `PYTHONOPTIMIZE`. Leave `NDEBUG` undefined when compiling the C and C++ probes.

```sh
python3 tests/tools/quic_native_memory.py --output .zig-cache/quic.jsonl
python3 tests/tools/listener_memory_ledger.py --output .zig-cache/listener.jsonl --test-filter=udp_basic_reply_rcode
```

---

Related documentation:

- [Architecture & Guidelines](/en/development/architecture.md)
- [Build & Packaging](/en/development/build.md)
- [Testing](/en/development/testing.md)
