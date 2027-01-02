# Testing

WizDNS keeps all tests in an engineering layer outside `src/`: tests may import production exports from `src`, while `src/` itself contains no test code or test-only hooks.

## Quick test commands and suites

Run tests from the repository root via `zig build`. Most common commands for daily development:

```sh
# 1. Default pre-commit gate (format check + offline module & boundary tests)
zig build format -Dfmt-check=true
zig build test

# 2. Filter test cases by substring (repeatable, supported by all suites)
zig build test -Dtest-filter=test_packet_store

# 3. Local real-binary contract tests (with ReleaseFast binary and custom deadline)
zig build test-integration --release=fast -Dcpu=baseline -Dtest-timeout=900

# 4. Aggregate all 5 suites (requires internet; --summary all shows cache/step status)
zig build test-all --summary all
```

### Test suites (choose by change scope)

| Command | Scope | Optimization Behavior | Internet Required |
| --- | --- | --- | --- |
| `zig build test` | Default gate: runs `tests/modules` and `tests/checks`, offline, no real `wizdns` process | Selected optimization mode | No |
| `zig build test-integration` | Local real-binary contract tests in `tests/cases/suites` (CLI, exit codes, logs, shutdown, reuse, backpressure, rules, resources) | Debug harness + selected-optimize binary | No |
| `zig build test-events` | Event backend and owner lifecycle tests without third-party protocol libraries | Target Debug only | No |
| `zig build test-build-system` | Offline build-system regressions (deps, SDK, clean, packaging); never mutates workspace deps | Host Debug only | No |
| `zig build test-network` | Public-network protocol compatibility canary (at least one candidate per upstream protocol) | Debug harness + selected-optimize binary | Yes |
| `zig build test-all` | Unconditionally aggregates all 5 suites for the current configuration (does not expand targets/modes) | Per-suite rules above | Yes |

## Verification layers

```mermaid
flowchart TD
  fmt["zig build format -Dfmt-check=true (format check)"] --> offline["Offline Regressions"]
  offline --> buildsys["zig build test-build-system (host Debug build-system regressions)"]
  offline --> events["zig build test-events (dependency-free events and lifecycle)"]
  offline --> unit["zig build test (module tests + source architecture boundaries)"]
  unit --> integ["zig build test-integration (local real-binary contract tests)"]
  integ --> net["zig build test-network (public-network protocol canaries)"]
  net --> all["zig build test-all (all 5 suites aggregate)"]
```

## Writing and placing tests

### Where to place new tests & naming

| Test Category | Location |
| --- | --- |
| Pure logic, single module, or local multi-module collaboration | `tests/modules/<domain>/` |
| Reproducible local real-process behavior | `tests/cases/suites/` (CLI/exit-code/log contracts in `test_case_cli_contract.zig`) |
| Local listener/upstream protocol matrix | `tests/cases/suites/test_case_listener_to_upstream_matrix.zig` |
| Public-network protocol compatibility | `tests/network/` (protocol matrix in `test_network_upstream_matrix.zig`) |
| Offline build regressions / manual tools | `tests/build/` / `tests/tools/` |

- **Naming**: Use `test_<subject>_<behavior>.zig`, `test_<subject>_matrix.zig`, or `test_<subject>_regression.zig` for test files. Support files must not start with `test_` or use vague names like `helpers` / `misc` / `utils`. Data-driven case directories use `snake_case`.

### Source hygiene and imports

- Name tests after current production behavior and assert it directly. Retire cases, fixtures, and name-based exclusions specific to removed features.
- Prefer `@import("wizdns")` for production exports; when internal symbols are genuinely needed, import only via `@import("wizdns").internals` (registered in `tests/internals/root.zig`). Direct relative imports into `src/...` are forbidden.
- `src/` must not contain `test` blocks, `std.testing`, `src/**/testing.zig`, `pub const testing`, or `ForTest` / `forTest` / `onlyForTest` / `test_mode` identifiers (enforced by `tests/checks/test_source_boundaries.zig`).
- Reuse `src/platform/compat` and `tests/support/platform/` for OS primitives; ordinary tests and helpers must not call `std.posix`, `std.os`, or `std.c` directly.

### Process, port, and fixture rules

- **Process cleanup**: The unified runner manages child processes via POSIX process groups or Windows Jobs, reaping leftovers on exit, failure, or timeout. On POSIX, nested project runners cooperate through owner lifecycle notifications (third parties that leave the group are outside the whole-tree guarantee).
- **Readiness & shutdown**: Real-process tests use `process_runner.zig`'s `waitForStartup` (matching structured startup log lines instead of fixed sleeps). Graceful shutdown has a 10-second budget; watchdog kills always fail the test.
- **Port allocation**: Standalone test listeners bind port `0` and read their assigned port via `listenerPort`. Shared TCP/UDP fixed-port tests reserve ports through `port_reservation.zig`.
- **Death tests**: Use `death_test.zig`; only exit code `1` passes, and watchdog timeouts fail.
- **Capability skips**: Skip only based on actual platform capabilities—never mask setup, protocol, or assertion failures.

## Runner behavior and directory layout

- **Auto-discovery & isolation**: Test runners are discovered and generated automatically by `build_support/tests.zig`—no manual manifest required. Every suite runs through `tests/support/core/runner.zig`, executing fresh on every invocation (reusing compilation cache) with per-case `stderr` capture.
- **Summaries & diagnostics**: Passed/skipped cases print a single line (`<index>/<total> <test name> ... ok (<duration>)` / `SKIP (<reason>)`). Failures, panics, and timeouts print the full stack trace, leak report, captured `stderr`, preserved temporary directory path, log tails, and a consolidated failure summary at the end.
- **Temp dirs & filtering**: Temporary directories delete automatically on pass/skip and stay on failure (set `WIZDNS_KEEP_TEST_TMP=1` to keep them on success). Repeated `-Dtest-filter` values match any listed substring; zero matches fail an individual suite, while `test-all` fails only if all five suites match nothing. `-Dtest-timeout` (default `600` seconds, positive integer) sets per-suite process deadlines without altering DNS timeouts.
- **Binary under test**: Integration tests, network tests, and benchmarks always run the `wizdns` binary from the current build. Only the listener memory ledger uses the separate `probe-listener` entry point for an instrumented binary.

```text
tests/
├── bench/       Local benchmarks (zig build bench) and offline report comparator
├── build/       Offline build-system and packaging regressions
├── modules/     External module tests, primary coverage layer (including events/)
├── internals/   Explicit test-only internal export manifest (root.zig); no test cases
├── cases/       Local real-binary integration tests
│   ├── data/    Data-driven cases (snake_case dirs with config.json / queries.json / expect.json)
│   ├── suites/  Zig real-process test suites
│   └── support/ Cases-private helpers
├── network/     Public-network compatibility canary (with support/)
├── checks/      Source hygiene and architectural boundary checks (test_source_boundaries.zig)
├── fixtures/    Static samples, certificates, packets, and resource files
├── tools/       Manual vector generators and memory-ledger tools (not auto-discovered)
└── support/     Shared cross-suite support
    ├── core/    Runner, tmpdir, process_runner, port_reservation, death_test, http_client
    ├── platform/Native observation, process scoping, fault injection, capability checks
    ├── tls/     Shared TLS certificate fixtures and non-blocking connection pairs
    └── ...      Domain helpers (asserts / dns / fakes / rules / transport / upstream)
```

## CI and release verification

- **PR / `main` CI**: Runs Debug `zig build test-all` on three native runners—`ubuntu-latest` (`x86_64-linux-gnu` and `x86_64-linux-musl`), `windows-latest` (`x86_64-windows-gnu`), and `macos-latest` (`aarch64-macos`)—fetching locked dependency sources once in `prepare` for the entire matrix.
- **Manual test workflow**: `.github/workflows/manual-test.yml` allows on-demand runs by platform, suite, optimization mode, and repeat count.
- **Release pipeline**: Reads the version from `build.zig.zon` (verifying `v*` tag parity), builds and packages all 17 platform targets in one `package` matrix (GNU and musl for Linux x86_64/ARM64/RISC-V 64/ARMv7/x86, FreeBSD x86_64/ARM64, Windows x86_64/ARM64/x86, and macOS x86_64/ARM64), smoke-tests extracted archives (`--version` / `--help`) on compatible runners, and publishes GitHub Releases plus multi-arch Docker images (`linux/amd64`, `linux/arm64`).

## Platform differences and skips

- **Linux `strace` fault-injection & backpressure tests**: Integration suites include multiple Linux `strace`-based tests for event-backend/send fault injection and `EAGAIN` send-saturation observation. They skip with an explanation on macOS, Windows, or Linux without `strace`, while normal non-injected paths run on all platforms.
- **Module suite capabilities**:
  - Native event-backend fault injection covers Linux `epoll` and macOS `kqueue`; POSIX signal and stop-pipe saturation tests run on Linux and macOS.
  - `/proc` checks run on Linux only.
  - Windows socket notification tests run on Windows only; Windows skips IANA zoneinfo tests while still running fixed-offset (`UTC±HH:MM`) timezone tests.

---

Related documentation:

- [Architecture & Guidelines](/en/development/architecture.md)
- [Build & Packaging](/en/development/build.md)
- [Benchmarks & Memory Tools](/en/development/benchmark.md)
