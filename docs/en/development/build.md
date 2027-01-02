# Build and test

Run these commands in the repository root. See [Installation](/en/install.md) for prerequisites and install locations. A build handles one target; without `-Dtarget`, it uses the host OS, CPU and ABI. Cross-compilation is determined by target versus host OS, CPU architecture and ABI; explicitly specifying the host target remains native. Tests can run in compatible environments, including musl targets on Linux hosts and gnu targets on Windows hosts.

From another directory, use Zig's standard `--build-file` option to point to the repository's `build.zig`. Test discovery, suite execution and dependency preparation use that repository root without requiring callers to change directories first.

## Native builds

Prepare dependencies and build for the first time. The root `deps.lock` pins exact commits for all third-party dependencies:

```sh
zig build deps-fetch
zig build deps
zig build
```

Debug is the default optimization mode. To build and package an optimized binary for other machines of the same architecture:

```sh
zig build package --release=fast -Dcpu=baseline
```

The binary and configuration install to `zig-out/bin/`; archives and separate SHA256 files go to `releases/`. `--prefix /path/to/output` changes installation, test binary paths and packaging inputs together; archives still go to `releases/`.

Packaging normalizes archive permissions (executables `0755`, configuration `0644`), prepares complete archives and checksums before atomically replacing existing artifacts. Concurrent publication of the same archive name is serialized by a cross-process lock in the system temporary directory, leaving no hidden files in `releases/`.

CPU selection follows Zig defaults: the host CPU for native builds and architecture defaults for explicit cross targets. Use `-Dcpu=baseline` for distribution; specific models such as `-Dcpu=haswell` must match runtime machines.

## Test the current platform

| Command | Purpose | Public network |
| --- | --- | --- |
| `zig build test-build-system` | Host Debug build regressions: dependencies, SDKs, cleanup, archives and tools | Not needed |
| `zig build test` | Module behavior and source checks; requires third-party dependencies | Not needed |
| `zig build test-integration` | Build and run WizDNS to test local CLI, connections, backpressure, rules and resources | Not needed |
| `zig build bench` | Build and run local DNS proxy, listener, upstream and module benchmarks with Python 3. Reports go to `.zig-cache` as JSONL and CSV. Use `zig build bench -- proxy` to compare policy, cache and forwarding paths or select `core`, `listener`, `upstream`, `cache` or `rules`. Use `all` for all regular suites and `pressure` for overload and recovery. See `zig build bench -- --help` | Not needed |
| `zig build test-events` | Event and connection lifecycle tests, without third-party protocol libraries | Not needed |
| `zig build test-network` | Compatibility checks against real public services | Required |
| `zig build test-all` | All 5 suites for the current configuration, including `test-network` | Required |

Use `test-build-system` for build tool changes and `test` for module logic. Add `test-integration` for real process behavior, or `test-network` for public service compatibility. Use `test-all` for complete validation; offline, combine the offline entries directly. `test-all` always aggregates all five suites (`test-build-system`, `test-events`, `test`, `test-integration`, `test-network`) without expanding other targets or optimization modes. Normally, do not repeat individual suites around it. `test-network` checks whether candidate public services are available for each upstream protocol, not whether every listed service is available.

Module tests use the selected optimization mode. Event tests and local-process/public-network runners retain Debug checks; the tested WizDNS binary still uses the selected optimization. For example, validate an optimized deployment binary or filter tests by name substring:

```sh
zig build test-integration --release=fast -Dcpu=baseline
zig build test -Dtest-filter=test_packet_store
zig build test-all --summary all
```

PR/main CI runs Debug `zig build test-all` on three native runners (`ubuntu-latest` for `x86_64-linux-gnu` and `x86_64-linux-musl`, `windows-latest` for `x86_64-windows-gnu`, and `macos-latest` for `aarch64-macos`), fetching locked dependency sources once in `prepare` and sharing them across jobs. Release runs independently using `build.zig.zon` as the single source of truth for version (tag pushes validate `v<version>` matches `build.zig.zon`), building and packaging all 17 targets in a single `package` matrix (GNU and musl for Linux x86_64/ARM64/RISC-V 64/ARMv7/x86, FreeBSD x86_64/ARM64, Windows x86_64/ARM64/x86, and macOS x86_64/ARM64), smoke-testing extracted archives (`--version` and `--help`) on compatible runners, and publishing the GitHub Release and Docker images (`linux/amd64`, `linux/arm64`). CI and manual-test workflows set `WIZDNS_DEPS_JOBS` from runner logical CPU count (capped at 4), Release sets it to 4 (3 on macOS runners), and the local default remains 2.

Tests execute on every invocation; compilation may reuse caches. The runner captures each case's `stderr` separately. Passed/skipped cases print one line: `<index>/<total> <test name> ... ok (<duration>)` / `SKIP (<reason>)`. Case and suite durations use hours, minutes, seconds and milliseconds as needed, such as `1h 2m 3s 4ms`, `26s 103ms` or `19ms`. Failures, panics and timeouts show full error stacks, leaks, captured `stderr`, retained temporary directories and log tails, followed by a consolidated failure list. `--summary all` shows Zig build steps and compilation cache status. Each suite has a 600-second deadline; use a positive integer such as `-Dtest-timeout=900` to change it without changing DNS request timeouts. Successful fixtures are deleted; failed fixtures are retained. Set `WIZDNS_KEEP_TEST_TMP=1` to retain successful fixtures too.

## Cross-compilation

Pass the same `-Dtarget` to all target-dependent commands. For Linux ARM64 musl:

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

First synchronize locked sources with `deps-fetch`. `deps` does not download third-party sources, but automatically prepares macOS cross-compilation SDKs. Repeat single-target commands for other targets; there is no batch target entry. Use separate `--prefix` paths when building different targets concurrently to avoid overwriting `bin/`.

Cross-compilation proves compilation and linking only. Running `test`, `test-events`, `test-integration` and similar steps requires a host capable of executing target programs, such as Linux GNU running musl or Windows running gnu targets. Actual source and dependency support still requires validation on the target platform.

## macOS SDK

Automatic downloads require `curl` and xz-capable `tar`. Native macOS needs Xcode Command Line Tools and defaults to the Xcode system SDK, without downloading or using leftover managed SDKs. Explicit `-Dsdk-dir` does not change this native selection, but still controls managed SDK cleanup. As on other platforms, prepare/build third-party libraries with `deps-fetch` and `deps`; explicitly use `-Dlocal-deps=false` for installed ABI-compatible system libraries.

When cross-compiling to macOS, including across CPU architectures on macOS, `deps-fetch`, `deps`, `deps-fingerprint`, `deps-verify`, product builds and target test compilation automatically prepare or reuse a managed SDK matching the target architecture. For macOS ARM64:

```sh
zig build deps-fetch -Dtarget=aarch64-macos
zig build deps -Dtarget=aarch64-macos
zig build -Dtarget=aarch64-macos --release=fast --prefix zig-out/mac-arm64
```

Use `x86_64-macos` for Intel. The default SDK path is `deps/sdk/<arch>-macos/MacOSX.sdk`. Explicit `-Dsdk-dir=/path/to/MacOSX.sdk` names the final compiler-ready SDK root; no architecture or `MacOSX.sdk` subdirectory is appended. `-Dsdk-manifest-url` only selects download metadata. `--help`, `format`, `doctor` and cleanup commands do not download SDKs. Cross-architecture builds must not use host-architecture Homebrew libraries; build local dependencies for the target.

The SDK root must contain `usr/include`, `usr/lib`, `System/Library/Frameworks` and `SDKSettings.json`. Valid directories are reused; missing directories are downloaded, verified and extracted to that final path. Metadata **must** provide the selected SDK's SHA256; missing checksums or verification failures stop preparation. Invalid existing directories fail without being overwritten. Pass the same SDK options to dependency, build and test commands:

```sh
zig build deps-fetch -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build deps -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
```

For external SDKs outside build-system management, use `-Dsysroot` to override selection. This path is neither downloaded nor cleaned automatically. Pass the same path to dependency, build and target test commands:

```sh
zig build deps -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk --prefix zig-out/mac-arm64
```

macOS does not need an additional standard `--sysroot`. On other platforms, `-Dsysroot` is passed only to CMake dependency builds. If Zig itself needs a custom sysroot, also pass the matching standard `--sysroot`.

## Option reference

`zig build --help` lists all steps and options. The following 11 options are WizDNS-defined; options such as `--prefix` and `--release` are standard Zig options.

| Option | Default | Purpose and scope |
| --- | --- | --- |
| `-Dversion=<string>` | version in `build.zig.zon` | Binary/metrics version identifier; selects neither dependency versions nor optimization mode |
| `-Dlocal-deps=<bool>` | `true` | Use and verify `deps/install/<triple>`; `false` explicitly selects system libraries matching ABI and architecture |
| `-Dstrip=<bool>` | `false` for Debug, otherwise `true` | Strip product binary symbols, not test runners |
| `-Dlto=<bool>` | Enabled for non-Debug products on supported platforms | Product link-time optimization, not test runners; explicit `true` is unsupported on Windows/macOS |
| `-Dsysroot=<path>` | Automatic SDK/platform default | External SDK/sysroot override; never automatically downloaded or cleaned |
| `-Dsdk-dir=<path>` | `deps/sdk/<arch>-macos/MacOSX.sdk` | Final managed SDK root for macOS cross targets; reuse valid paths, prepare missing paths, fail on invalid paths; no subdirectory appended |
| `-Dsdk-manifest-url=<url>` | Built-in URL | Metadata for automatic macOS cross SDK preparation; must include SHA256 |
| `-Ddeps-lock=<path>` | `deps.lock` | Lock path read by `deps-fetch`/`deps`/`deps-verify`/`deps-fingerprint`; `deps-resolve` explicitly refreshes it |
| `-Dfmt-check=<bool>` | `false` | Make `format` check without changing files |
| `-Dtest-timeout=<seconds>` | `600` | Per-suite process deadline; positive integer required |
| `-Dtest-filter=<string>` | None | Test name substring filter; repeatable |

The default SDK manifest URL is `https://raw.githubusercontent.com/joseluisq/macosx-sdks/refs/heads/master/macosx_sdks.json`. Downloaded archives must pass the manifest's SHA256 verification.

Options exposed by standard Zig helpers:

| Option | Purpose |
| --- | --- |
| `-Dtarget=<triple>` | Target OS, CPU architecture and ABI; defaults to host |
| `-Dcpu=<model>` | CPU model/features; use `baseline` for portable distribution |
| `-Doptimize=debug\|safe\|fast\|small` | Optimization mode, default `debug`; standard `--release=fast/safe/small` is also available |
| `-Dofmt=<format>` | Advanced object format override, normally selected by the target |
| `-Ddynamic-linker=<path>` | Advanced dynamic interpreter path override; does not select dynamic dependency libraries |

Linking follows dependency source and target. By default, verified local third-party static archives are linked directly. `-Dlocal-deps=false` selects matching system libraries, leaving available library forms to the linker. Linux musl products and target tests, including standalone event tests, link fully statically with libc. Linux GNU, macOS and Windows use their target defaults for system runtimes. Static third-party libraries alone do not make a fully static executable.

For fully static Linux output, explicitly select musl, such as `zig build -Dtarget=x86_64-linux-musl`. There is no GNU/glibc fully static override.

System dependency mode needs BoringSSL, ngtcp2 crypto libraries and other dependencies matching the target architecture and C/C++ ABI. Arbitrary OpenSSL cannot substitute for BoringSSL. System mode also links Zig's C++ runtime; static archives must not mix incompatible C++ ABIs. Third-party libraries always use the CMake Release recipe, independently of product optimize/cpu/LTO settings.

Managed ngtcp2/nghttp3 builds disable object free pools and reuse the libraries' KSL private index, whose blocks shrink with live entries and retain only a fixed root block when empty. Connections retain no historical index peaks or released stream objects. The nghttp2 stream index uses a balanced tree, releasing nodes with live entries and retaining no backing when empty. Managed nghttp2/nghttp3/ngtcp2 scheduling queues also embed binary-heap links in stable objects, eliminating historical pointer arrays while increasing live object metadata. H3 priority hints only update existing request streams; hints received before a stream opens are discarded. The object-pool policy increases allocation calls, and index/queue operations have CPU costs; these policies establish neither throughput gains nor linear memory for all native state. Builds prepare this private storage in a separate source copy and leave `deps/src/` unchanged. The private storage implementations and recipe are fingerprinted; rebuild with `zig build deps` after changes. With `-Dlocal-deps=false`, system libraries must match the ABI, but their caching and index policies are outside this project's control.

## Troubleshooting and cleanup

```sh
zig build doctor
zig build deps-verify
zig build format -Dfmt-check=true
```

For cross-target diagnostics, pass the same `-Dtarget` and SDK options. If dependencies are missing or stale, run `zig build deps` for that target. It builds and verifies a staging installation before atomic replacement, preserving the old installation on failure. Run `deps-fetch` first only if sources are missing or differ from `deps.lock`. Use `deps-resolve` only to explicitly upgrade the lock. Do not edit fingerprints manually. `WIZDNS_DEPS_JOBS` controls dependency build parallelism: default 2 when unset or empty; overrides must be positive integers.

| Command | Removes |
| --- | --- |
| `zig build clean` | Fixed `zig-out/` and `.zig-cache/`; retains dependencies and archives and does not follow custom `--prefix` |
| `zig build clean-deps` | `deps/build/`, `deps/install/`, managed SDKs and SDK download caches; retains third-party sources, `deps.lock`, system SDKs and external `-Dsysroot` SDKs |
| `zig build clean-all` | The above, dependency sources (`deps/src/`) and `releases/`; retains tracked `deps.lock`, global Zig caches and custom install prefixes |

With explicit `-Dsdk-dir`, `clean-deps` and `clean-all` remove only that final SDK directory and SDK download caches, preserving parents and siblings. Without it, they clean all of `deps/sdk/`, covering default SDKs for every architecture. Pass the build's same `-Dsdk-dir` when cleaning a custom SDK. This directory is managed even when an existing SDK was reused; use `-Dsysroot` for external SDKs to retain. Repository roots and their parents are rejected.

## Runtime and concurrency

Test runners clean up owned process groups / Jobs on normal exit, failure or timeout. On POSIX, nested project runners cooperate through owner lifecycle notifications. Arbitrary third parties that leave the group are outside the whole-tree cleanup guarantee.

Concurrent preparation of the same architecture SDK shares a cross-process lock; valid SDKs remain reusable offline. Different download caches competing for one final SDK path use atomic installation without overwriting and validate existing results. No extra parallel preparation option is needed.
