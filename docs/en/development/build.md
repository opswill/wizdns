# Build & Packaging

WizDNS uses a single-target Zig build system (minimum version in `build.zig.zon`, currently `0.17.1`): each invocation targets one OS/CPU/ABI (host by default), with `deps.lock` pinning exact commits for all five managed third-party libraries (BoringSSL, PCRE2, nghttp2, ngtcp2, and nghttp3).

```mermaid
flowchart TD
  lock["deps.lock (pinned dependency commits)"] --> fetch["zig build deps-fetch"]
  fetch --> src["deps/src/ (synced sources)"]
  fetch --> sdk["Managed macOS SDK (macOS cross targets only)"]
  src --> deps["zig build deps"]
  sdk --> deps
  deps --> install["deps/install/{triple} (atomic staging install + SHA-256 fingerprint)"]
  install --> build["zig build (compile and install to prefix/bin)"]
  build --> pkg["zig build package (generate releases/ archive and SHA256)"]
```

## Quick native build and test

**Prerequisites**: Zig `0.17.1`, Git, CMake, and Ninja (Windows x86/x86_64 dependencies also require NASM; native macOS requires Xcode Command Line Tools).

Prepare dependencies, build, and run offline tests from the repository root (Debug is the default mode):

```sh
zig build deps-fetch
zig build deps
zig build
zig build test
```

Build and package an optimized binary for distribution to other machines of the same architecture:

```sh
zig build package --release=fast -Dcpu=baseline
```

- **Output locations**: The binary and default `config.json` install to `zig-out/bin/`; archives (`wizdns-<target>.tar.gz`) and `.sha256` checksums are written to `releases/`. `--prefix /path/to/output` redirects installation, test binary paths, and packaging inputs together (archives still go to `releases/`).
- **Out-of-tree invocation**: Pass Zig's standard `--build-file` pointing to the repository's `build.zig`; test discovery, suite execution, and dependency preparation resolve relative to that repository root automatically.

## `zig build` command reference

Run `zig build --help` for the complete list of steps and options. Key public entry points:

| Command | Purpose | Internet Required |
| --- | --- | --- |
| `zig build` (`build`) | Build and install the selected target binary and `config.json` into `<prefix>/bin` | No |
| `zig build deps-fetch` | Sync `deps/src/` to `deps.lock`; automatically prepares managed SDK for macOS cross targets | Yes (initial/update) |
| `zig build deps` | Build selected-target static libraries from `deps/src/` and atomically install into `deps/install/<triple>` | No (except initial macOS cross SDK) |
| `zig build deps-verify` | Verify selected-target libraries and SHA-256 fingerprint (does not build) | No |
| `zig build deps-fingerprint` | Print selected-target SHA-256 dependency fingerprint (does not build) | No |
| `zig build deps-resolve` | Resolve latest stable upstream commits and atomically update `deps.lock` (only when upgrading deps) | Yes |
| `zig build package` | Build selected target and write `releases/wizdns-<target>.tar.gz` and `.sha256` | No |
| `zig build format` | Format `src`, `tests`, `build.zig`, `build.zig.zon`, `build_support` (`-Dfmt-check=true` to check only) | No |
| `zig build doctor` | Print selected target, linkage, tool availability, and dependency metadata (does not build) | No |
| `zig build test-build-system` | Host Debug build-system regressions (deps, SDK, clean, packaging) | No |
| `zig build test-events` | Event backend and owner lifecycle tests without third-party protocol libraries (Debug) | No |
| `zig build test` | Module tests and source architecture boundary checks (requires dependencies) | No |
| `zig build test-integration` | Local real-binary contract tests (CLI, connections, backpressure, rules, resources) | No |
| `zig build test-network` | Public-network protocol compatibility canary (at least one candidate per protocol) | Yes |
| `zig build test-all` | Unconditionally aggregates all 5 test suites for the current configuration (including `test-network`) | Yes |
| `zig build bench` | Local benchmark runner (requires Python 3; see [Benchmarks & Memory Tools](/en/development/benchmark.md)) | No |
| `zig build probe-listener` | Instrumented test entry point used by `tests/tools/listener_memory_ledger.py` | No |
| `zig build clean` / `clean-deps` / `clean-all` | Clean build outputs, dependency installs, or all local caches (see Troubleshooting and cleanup) | No |

> Target tests can execute on compatible hosts (such as musl targets on Linux hosts or gnu targets on Windows hosts). See [Testing](/en/development/testing.md) for full suite details.

## Build options reference

### WizDNS-defined options (11)

| Option | Default | Purpose and Scope |
| --- | --- | --- |
| `-Dversion=<string>` | version in `build.zig.zon` | Binary/metrics version identifier; affects neither dependency versions nor optimization mode |
| `-Dlocal-deps=<bool>` | `true` | Use and verify `deps/install/<triple>`; `false` explicitly selects ABI- and arch-matched system libraries |
| `-Dstrip=<bool>` | `false` for Debug, otherwise `true` | Strip product binary symbols (does not affect test runners) |
| `-Dlto=<bool>` | Enabled for non-Debug products on supported platforms | Product LTO (does not affect test runners; explicit `true` is unsupported on Windows/macOS) |
| `-Dsysroot=<path>` | Automatic SDK/platform default | External SDK/sysroot override; never automatically downloaded or cleaned |
| `-Dsdk-dir=<path>` | `deps/sdk/<arch>-macos/MacOSX.sdk` | Final managed SDK root for macOS cross targets (no subdirectory appended) |
| `-Dsdk-manifest-url=<url>` | Built-in manifest URL | Metadata source for automatic macOS cross SDK preparation (must provide SHA256) |
| `-Ddeps-lock=<path>` | `deps.lock` | Lockfile path read by `deps-*` commands or refreshed by `deps-resolve` |
| `-Dfmt-check=<bool>` | `false` | Make `format` check without modifying files |
| `-Dtest-timeout=<seconds>` | `600` | Per-suite process deadline in seconds (positive integer; does not alter DNS timeouts) |
| `-Dtest-filter=<string>` | None | Test name substring filter (repeatable) |

The default SDK manifest URL is `https://raw.githubusercontent.com/joseluisq/macosx-sdks/refs/heads/master/macosx_sdks.json`.

### Standard Zig options

| Option | Purpose |
| --- | --- |
| `-Dtarget=<triple>` | Target OS, CPU architecture, and ABI (defaults to host) |
| `-Dcpu=<model>` | CPU model/features; use `baseline` for portable distribution |
| `-Doptimize=debug\|safe\|fast\|small` | Optimization mode (default `debug`; `--release=fast/safe/small` also supported) |
| `-Dofmt=<format>` | Advanced object format override (normally target-selected) |
| `-Ddynamic-linker=<path>` | Advanced dynamic interpreter path override (does not select dynamic dependency libraries) |

## Cross-compilation

Cross-compilation is determined by target vs. host OS, CPU architecture, and ABI (explicitly passing the host target remains a native build). Pass the same `-Dtarget` to all target-dependent commands, and use separate `--prefix` directories when building multiple targets concurrently so `bin/` is not overwritten.

Linux ARM64 musl (fully static):

```sh
zig build deps-fetch
zig build deps -Dtarget=aarch64-linux-musl
zig build -Dtarget=aarch64-linux-musl --release=fast --prefix zig-out/arm64
zig build package -Dtarget=aarch64-linux-musl --release=fast --prefix zig-out/arm64
```

Windows ARM64:

```sh
zig build deps -Dtarget=aarch64-windows-gnu
zig build -Dtarget=aarch64-windows-gnu --release=fast --prefix zig-out/windows-arm64
```

> Cross-compilation proves compilation and linking only—not native runtime validation. `deps` never downloads third-party sources (run `deps-fetch` first), though it automatically prepares managed SDKs for macOS cross targets. There is no batch-target entry; repeat single-target commands per target.

## macOS SDK management

Automatic SDK downloads require `curl` and an xz-capable `tar`.

- **Native macOS**: Requires Xcode Command Line Tools and defaults to the Xcode system SDK, without downloading or reusing leftover managed SDKs. Explicit `-Dsdk-dir` does not change native selection (though it still scopes managed SDK cleanup). Third-party libraries are still built via `deps-fetch` / `deps`, or opted out with `-Dlocal-deps=false` when ABI-compatible system libraries are installed.
- **Cross-compiling to macOS (including cross-arch on macOS)**: `deps-fetch`, `deps`, `deps-fingerprint`, `deps-verify`, product builds, and target test builds automatically prepare or reuse a managed SDK matching the target architecture (default `deps/sdk/<arch>-macos/MacOSX.sdk`). `--help`, `format`, `doctor`, and cleanup commands never download SDKs. Cross-architecture builds must not use host-architecture Homebrew libraries.

```sh
zig build deps-fetch -Dtarget=aarch64-macos
zig build deps -Dtarget=aarch64-macos
zig build -Dtarget=aarch64-macos --release=fast --prefix zig-out/mac-arm64
```

Use `x86_64-macos` for Intel targets.

### Custom managed SDK vs. external `-Dsysroot`

- **Managed path (`-Dsdk-dir`)**: Names the final compiler-ready SDK root directly (no architecture or `MacOSX.sdk` subdirectory is appended). The root must contain `usr/include`, `usr/lib`, `System/Library/Frameworks`, and `SDKSettings.json`. Valid directories are reused; missing directories are downloaded and verified against the manifest SHA256 (missing or mismatched checksums abort); invalid existing directories fail without being overwritten.
- **External SDK (`-Dsysroot`)**: Overrides automatic selection and is never automatically downloaded or cleaned. macOS does not require an additional standard `--sysroot`. On non-macOS targets, `-Dsysroot` is passed only to CMake dependency builds; if Zig itself also needs a custom sysroot, pass a matching standard `--sysroot`.

```sh
# Option 1: Managed custom SDK directory
zig build deps-fetch -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build deps -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk

# Option 2: External SDK outside build-system management
zig build deps -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk --prefix zig-out/mac-arm64
```

Concurrent SDK preparation for the same architecture shares a cross-process lock, and valid SDKs remain reusable offline. Competing download caches targeting the same final directory use atomic non-overwriting installation and validate existing results.

## Linking, dependency patches, and packaging internals

- **Linkage**: Verified local static archives are linked by default. `-Dlocal-deps=false` uses matching system libraries (arbitrary OpenSSL cannot substitute for BoringSSL; static archives must not mix incompatible C++ ABIs). Linux musl products and target tests (including `test-events`) link fully statically with libc; Linux GNU, macOS, and Windows use their target defaults (there is no GNU/glibc fully static override). Third-party libraries always build with the CMake Release recipe regardless of product optimize/cpu/LTO flags.
- **Managed library storage patches**: Prepared in isolated build copies (leaving `deps/src/` untouched) and included in the SHA-256 fingerprint:
  - `ngtcp2` / `nghttp3` disable object free pools and reuse KSL private indexes (retaining only a fixed root block when empty); H3 priority hints only update existing request streams.
  - `nghttp2` uses a balanced-tree stream index that retains no backing when empty.
  - `nghttp2` / `nghttp3` / `ngtcp2` scheduling queues use intrusive binary heaps rather than historical peak pointer arrays.
  - Windows MinGW BoringSSL includes an `SRWLOCK` threading patch.
  - With `-Dlocal-deps=false`, system library caching and indexing policies are outside this project's control.
- **CPU selection & atomic packaging**: CPU defaults follow Zig (host CPU for native builds, architecture baseline for explicit cross targets); use `-Dcpu=baseline` for portable distribution, and match specific models (such as `-Dcpu=haswell`) to runtime hardware. Packaging normalizes permissions (`0755` for executables, `0644` for config files) and writes complete archives and checksums before atomically replacing existing artifacts. Concurrent builds targeting the same archive name serialize via a cross-process lock in the system temp directory, leaving no hidden files in `releases/`.
- **Dependency build parallelism**: `WIZDNS_DEPS_JOBS` controls dependency build jobs (local default `2`, positive integer; CI/manual-test caps at `4` from runner logical CPUs; Release uses `4`, or `3` on macOS runners).

## Troubleshooting and cleanup

Diagnostic commands (pass the same `-Dtarget` and SDK options for cross targets):

```sh
zig build doctor
zig build deps-verify
zig build deps-fingerprint
zig build format -Dfmt-check=true
```

If dependencies are missing or stale, run `zig build deps` (builds and verifies in staging before atomic replacement, preserving the prior install on failure). Run `zig build deps-fetch` first only if sources are missing or differ from `deps.lock`. **Never edit fingerprints manually.**

| Command | Removes |
| --- | --- |
| `zig build clean` | Fixed `zig-out/` and `.zig-cache/`; retains dependencies and archives, ignores custom `--prefix` |
| `zig build clean-deps` | `deps/build/`, `deps/install/`, managed SDKs, and SDK download caches; retains `deps/src/`, `deps.lock`, system SDKs, and external `-Dsysroot` SDKs |
| `zig build clean-all` | All of the above plus `deps/src/` and `releases/`; retains tracked `deps.lock`, global Zig caches, and custom install prefixes |

> With explicit `-Dsdk-dir`, `clean-deps` and `clean-all` remove only that final SDK directory and download caches (preserving parents and siblings); without it, they remove all of `deps/sdk/`. Repository roots and their parents are rejected. Use `-Dsysroot` for external SDKs that should never be cleaned.

---

Related documentation:

- [Installation](/en/install.md)
- [Architecture & Guidelines](/en/development/architecture.md)
- [Testing](/en/development/testing.md)
- [Benchmarks & Memory Tools](/en/development/benchmark.md)
