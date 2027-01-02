# Testing

WizDNS keeps tests in an engineering layer outside `src/`: tests may import production exports from `src`, while `src/` itself contains no test code or test-only hooks.

## 1. Test Suites and Entry Points

Run tests from the repository root with `zig build`:

| Command | Scope | Internet Required |
| --- | --- | --- |
| `zig build test-build-system` | Offline build-system regression (deps, SDK, clean, packaging); host Debug only, offline | No |
| `zig build test-events` | Event backend and owner lifecycle tests without third-party protocol libraries (Debug) | No |
| `zig build test` | Default gate: runs `tests/modules` and `tests/checks`, offline, no real `wizdns` process | No |
| `zig build test-integration` | Local binary contract tests in `tests/cases/suites` (CLI, exit codes, logs, shutdown, reuse, backpressure, rules, resources) | No |
| `zig build test-network` | Public-network protocol compatibility canary (at least one candidate per upstream protocol) | Yes |
| `zig build test-all` | Runs all 5 suites (`test-build-system`, `test-events`, `test`, `test-integration`, `test-network`) | Yes |

### Common Options

```sh
# Filter test cases by substring (repeatable, supported by all suites)
zig build test -Dtest-filter=test_packet_store

# Adjust per-suite deadline in seconds (default: 600)
zig build test-integration -Dtest-timeout=900

# Test a ReleaseFast binary in integration tests
zig build test-integration --release=fast -Dcpu=baseline

# Print build step and cache summary
zig build test-all --summary all
```

### Runner Behavior

- Test runners are discovered and generated automatically by `build_support/tests.zig`.
- Every suite executes through `tests/support/core/runner.zig`: each invocation runs tests fresh (reusing compilation cache) and captures `stderr` per test case.
- Passing or skipped tests print a single summary line; failures, panics, or timeouts print the full stack trace, leak report, captured `stderr`, preserved temporary directory path, and log tails.
- Temporary directories are deleted automatically on pass/skip and kept on failure. Set `WIZDNS_KEEP_TEST_TMP=1` to keep them on success as well.
- Integration tests, network tests and benchmarks run the WizDNS binary from the current build. Only the listener memory ledger uses the separate `probe-listener` step to run an instrumented binary.
- Repeated `-Dtest-filter` values match any listed substring. An empty selection fails a single suite. For `test-all`, the filter fails only if all five suites have zero matches.

## 2. Directory Layout

```text
tests/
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
    └── tls/     Shared TLS certificate fixtures and non-blocking connection pairs
```

## 3. Boundaries and Conventions

### Source Hygiene and Imports

- Name tests after current production behavior and assert it directly. Retire cases, fixtures and name-based exclusions specific to removed features. Base checks for invalid input, resource cleanup and data protection on current configuration or runtime behavior.
- Prefer `@import("wizdns")` for production exports; when internal symbols are genuinely needed, import only via `@import("wizdns").internals` (registered in `tests/internals/root.zig`). Direct relative imports into `src/...` are forbidden.
- `src/` must not contain `test` blocks, `std.testing`, `src/**/testing.zig`, `pub const testing`, or `ForTest`/`forTest`/`onlyForTest`/`test_mode` identifiers (enforced by `tests/checks/test_source_boundaries.zig`).
- Reuse `src/platform/compat` and `tests/support/platform/` for OS primitives; ordinary tests and helpers must not call `std.posix`, `std.os`, or `std.c` directly.

### Where to Place New Tests & Naming

| Test Category | Location |
| --- | --- |
| Pure logic, single module, or local multi-module collaboration | `tests/modules/<domain>/` |
| Reproducible local real-process behavior | `tests/cases/suites/` (CLI/exit-code/log contracts in `test_case_cli_contract.zig`) |
| Local listener/upstream protocol matrix | `tests/cases/suites/test_case_listener_to_upstream_matrix.zig` |
| Public-network protocol compatibility | `tests/network/` (protocol matrix in `test_network_upstream_matrix.zig`) |
| Offline build regressions / manual tools | `tests/build/` / `tests/tools/` |

- **Naming**: Use `test_<subject>_<behavior>.zig`, `test_<subject>_matrix.zig`, or `test_<subject>_regression.zig` for test files. Support files must not start with `test_` or use vague names like `helpers`/`misc`/`utils`. Data-driven case directories use `snake_case`.

### Process, Port, and Fixture Rules

- **Process cleanup**: The unified runner manages child processes via POSIX process groups or Windows Jobs, reaping leftovers on exit, failure, or timeout.
- **Readiness & shutdown**: Real-process tests use `process_runner.zig`'s `waitForStartup` (matching structured startup log lines instead of fixed sleeps). Graceful shutdown has a 10-second budget; watchdog kills always fail the test.
- **Port allocation**: Standalone test listeners bind port `0` and read their assigned port via `listenerPort`. Shared TCP/UDP fixed-port tests reserve ports through `port_reservation.zig`.
- **Death tests**: Use `death_test.zig`; only exit code `1` passes, and watchdog timeouts fail.
- **Capability skips**: Skip only based on actual platform capabilities—never mask setup, protocol, or assertion failures.

## 4. Platform Differences and Skips

- **Linux `strace` tests**: Integration suites include 25 tests using `strace` for fault injection and `EAGAIN` backpressure verification (21 poll/send fault-injection tests + 4 send-saturation tests). They skip with an explanation on macOS, Windows, or Linux without `strace`, while normal non-injected paths run on all platforms.
- **Module suite capabilities**:
  - Native event-backend fault injection covers Linux `epoll` and macOS `kqueue`; POSIX signal and stop-pipe saturation tests run on Linux and macOS.
  - `/proc` checks run on Linux only.
  - Windows socket notification tests run on Windows only; Windows skips IANA zoneinfo tests while still running fixed-offset (`UTC±HH:MM`) timezone tests.

## 5. CI and Release Verification

- **PR / `main` CI**: Runs Debug `zig build test-all` on `ubuntu-latest` (Linux x86_64 GNU/musl), `windows-latest` (Windows x86_64 GNU), and `macos-latest` (macOS ARM64).
- **Release pipeline**: Reads the version from `build.zig.zon` (verifying `v*` tag parity), builds and packages all 17 platform targets, runs `--version` / `--help` smoke checks on compatible runners, and publishes GitHub Releases plus multi-arch Docker images (`linux/amd64`, `linux/arm64`).

---

Related documentation:

- [Architecture & Guidelines](/en/development/architecture.md)
- [Build & Packaging](/en/development/build.md)
- [Benchmarks & Memory Tools](/en/development/benchmark.md)
