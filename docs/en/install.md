# Installation and deployment

Use a prebuilt archive to run directly, a container for deployment, or a source build for a specific toolchain, CPU or target architecture.

## Choose a release package

Choose an archive matching your OS and CPU from [GitHub Releases](https://github.com/opswill/wizdns/releases):

| Platform | Filename |
| --- | --- |
| Linux x86_64 GNU | `wizdns-linux-x86_64-gnu.tar.gz` |
| Linux x86_64 musl | `wizdns-linux-x86_64-musl.tar.gz` |
| Linux ARM64 GNU | `wizdns-linux-aarch64-gnu.tar.gz` |
| Linux ARM64 musl | `wizdns-linux-aarch64-musl.tar.gz` |
| Linux RISC-V 64 GNU | `wizdns-linux-riscv64-gnu.tar.gz` |
| Linux RISC-V 64 musl | `wizdns-linux-riscv64-musl.tar.gz` |
| Linux ARMv7 GNU (hard-float) | `wizdns-linux-arm-gnueabihf.tar.gz` |
| Linux ARMv7 musl (hard-float) | `wizdns-linux-arm-musleabihf.tar.gz` |
| Linux x86 (32-bit) GNU | `wizdns-linux-x86-gnu.tar.gz` |
| Linux x86 (32-bit) musl | `wizdns-linux-x86-musl.tar.gz` |
| FreeBSD x86_64 | `wizdns-freebsd-x86_64.tar.gz` |
| FreeBSD ARM64 | `wizdns-freebsd-aarch64.tar.gz` |
| Windows x86_64 | `wizdns-windows-x86_64.tar.gz` |
| Windows ARM64 | `wizdns-windows-aarch64.tar.gz` |
| Windows x86 (32-bit) | `wizdns-windows-x86.tar.gz` |
| macOS Intel | `wizdns-macos-x86_64.tar.gz` |
| macOS Apple Silicon | `wizdns-macos-aarch64.tar.gz` |

Linux musl packages are fully statically linked; GNU packages require a compatible glibc. Choose macOS and Windows packages by CPU. This table describes release packages and does not restrict local build targets.

Extract the download and enter its platform directory. For Linux x86_64:

```sh
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
./wizdns --version
```

Before deployment, download `SHA256SUMS` from the same Release and verify the matching archive entry. The bundled `config.json` is a starting configuration; for a first local trial, use the port 5353 configuration in [Quick Start](/en/quick-start.md).

When running under systemd on Linux, install the binary to `/usr/local/bin/wizdns`, place the configuration at `/etc/wizdns/config.json`, and grant the service user write access to any log or resource cache directories. To bind ports below 1024 (such as 53, 443, or 853) without running as root, add `AmbientCapabilities=CAP_NET_BIND_SERVICE` to the unit file (or grant `cap_net_bind_service` to the binary).

## Docker

Images support `linux/amd64` and `linux/arm64`. Save your configuration as `config.json` in the current directory:

```sh
docker run -d \
  --name wizdns \
  --restart unless-stopped \
  -e TZ=Asia/Shanghai \
  -p 53:53/udp \
  -v "$(pwd)/config.json:/etc/wizdns/config.json:ro" \
  ghcr.io/opswill/wizdns:latest
```

This maps only UDP 53. The container configuration should listen on `0.0.0.0:53`; adjust the localhost port 5353 configuration from Quick Start accordingly. Add mappings for other configured protocols and ports. The image includes `tzdata`: set `-e TZ=Asia/Shanghai` (or `UTC+08:00`, or mount `/etc/localtime`) to configure the default timezone for log timestamps, daily rotation, and `time_range` rules that omit `timezone`; rules may also specify IANA timezone names directly. `latest` tracks stable releases; use a specific version tag to pin deployments. Provide separate writable mounts for logs, resource caches and other writable paths.

## Install from source

Prepare Zig 0.17.1, Git, CMake and Ninja. Windows x86/x86_64 dependencies also require NASM; native macOS requires Xcode Command Line Tools. Run in the repository root:

```sh
zig build deps-fetch
zig build deps
zig build --release=fast -Dcpu=baseline
```

Native macOS uses the Xcode system SDK by default; the commands above still build third-party protocol libraries. With matching system libraries installed, explicitly use `-Dlocal-deps=false`. When cross-compiling to macOS, dependency, build and test commands with the same `-Dtarget` automatically prepare the SDK. `-Dsdk-dir` specifies the final managed SDK root without appending subdirectories: valid existing directories are reused, missing directories are prepared, and invalid existing directories fail. Use `-Dsysroot` for external SDKs that the build system must not manage or clean.

The binary and `config.json` are installed to `zig-out/bin/`. Run `zig-out/bin/wizdns` on Linux/macOS or `zig-out/bin/wizdns.exe` on Windows.

The default optimization mode is Debug and the default target is the host. `-Dcpu=baseline` suits distribution to other machines of the same architecture. Use `--prefix /path/to/output` to change the installation location.

To reproduce dependencies from an existing lock file, use `zig build deps-fetch -Ddeps-lock=/path/to/resolved`. A Release's `DEPENDENCIES` file can also serve as the lock. Match the toolchain, SDK and target settings too.

See [Build & Packaging](/en/development/build.md) for options, cross-compilation and SDK usage, and [Testing](/en/development/testing.md) for test suites. See [Configuration reference](/en/configuration/overview.md) for listeners, upstreams and rules.

## Updates and troubleshooting

Keep your own configuration and resource files before replacing the binary. Do not overwrite a working configuration with the new archive's sample. Check startup output and verify a query after upgrading.

- Cannot bind: Check port use, bind address and permissions.
- Configuration fails to load: Correct JSON or field values using the reported location.
- No upstream response: Verify connectivity with the minimal configuration before adding proxies and rules.
- Missing or stale source-build dependencies: Run `zig build deps` for the same target; do not edit fingerprint files. See [Build troubleshooting](/en/development/build.md).
