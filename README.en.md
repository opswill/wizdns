<div align="center">

# WizDNS

**W**izDNS **I**s **Z**ig-powered **DNS**.

A fast, cross-platform, multi-protocol DNS proxy built with Zig, featuring rule-based routing, blocking, custom answers, multi-strategy upstreams, and two-layer caching.

<p>
  <code>UDP</code> · <code>TCP</code> · <code>DoT</code> · <code>DoH/1–3</code> · <code>DoQ</code> · <code>SOCKS5</code>
  <br />
  <code>Rules</code> · <code>Resources</code> · <code>Cache</code> · <code>Metrics</code> · <code>JSON Schema</code>
</p>

<p>
  <a href="https://github.com/opswill/wizdns/actions/workflows/ci.yml"><img src="https://github.com/opswill/wizdns/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/opswill/wizdns/releases"><img src="https://img.shields.io/github/v/release/opswill/wizdns?include_prereleases&amp;label=release" alt="Release" /></a>
  <a href="https://opswill.github.io/wizdns/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-42b983?logo=githubpages&amp;logoColor=white" alt="Docs" /></a>
  <a href="https://ziglang.org/download/"><img src="https://img.shields.io/badge/Zig-0.17.1%2B-F7A41D?logo=zig&amp;logoColor=white" alt="Zig 0.17.1+" /></a>
</p>

<p>
  <a href="README.md">中文</a> · <strong>English</strong> · <a href="https://opswill.github.io/wizdns/#/en/">Online Docs</a>
</p>

<p>
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#docker">Docker</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#documentation--schema">Docs &amp; Schema</a>
</p>

</div>

---

## Features

| Capability | Description |
|---|---|
| **Multi-Protocol Listeners & Upstreams** | Receive and forward DNS queries over `UDP`, `TCP`, `DoT`, `DoH` (HTTP/1.1, HTTP/2, HTTP/3), and `DoQ`, with optional SOCKS5 proxy support for upstreams and remote resources. |
| **Rules & Resources Engine** | Match on domain, client address, query type, EDNS, time range, or response content; forward, reject, reply, modify, or chain rules with marks. Built-in support for `hosts`, domain/IP lists, `sing-box` SRS v1–v5, AdGuard rules, and RFC 1035 zone files. |
| **Multi-Strategy Upstream Groups** | Combine servers with `failover`, `race`, `round_robin`, `random`, `qname_hash`, `least_inflight`, or `adaptive_score`, with automatic failure detection and recovery. |
| **Two-Layer DNS Caching** | Pre-rule `packet` cache and post-routing `response` cache, with serve-stale and background refresh. |
| **Observability & Tooling** | Structured logging with rotation, Prometheus `/metrics`, JSON `/stats`, and `/health` probes, plus a bilingual [config.schema.json](config.schema.json) for editor validation. |

---

## Quick Start

### 1. Download a Release

Download the archive for your OS and CPU architecture from [GitHub Releases](https://github.com/opswill/wizdns/releases) and extract it (Linux, macOS, FreeBSD, and Windows are supported).

### 2. Create a Configuration File

Save the following as `config.json` (listens only on localhost UDP `5353` and forwards queries to `1.1.1.1`):

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

> [!TIP]
> Adding `"$schema"` enables autocompletion and validation with bilingual descriptions in editors such as VS Code. If you cloned the repository locally, you can point it to `"./config.schema.json"`.

### 3. Start and Verify

```sh
# Linux / macOS
./wizdns -c config.json

# Windows PowerShell
.\wizdns.exe -c .\config.json
```

Verify from another terminal:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

### CLI Options

| Flag | Description |
|---|---|
| `-c, --config <path>` | Path to the configuration file (default: `config.json` in the current directory) |
| `-h, --help` | Print CLI help |
| `--version` | Print WizDNS version and the Zig version used to build it |

> [!NOTE]
> To serve your LAN or enable encrypted DoT / DoH / DoQ listeners, see [Installation](docs/en/install.md) and [Listeners](docs/en/configuration/listeners.md).

---

## Docker

```sh
docker run -d --name wizdns \
  --restart unless-stopped \
  -p 53:53/udp \
  -p 53:53/tcp \
  -v /path/to/config.json:/etc/wizdns/config.json:ro \
  ghcr.io/opswill/wizdns:latest
```

The container runs `wizdns -c /etc/wizdns/config.json` by default. Mount additional volumes if you use remote resource caches, file logs, or TLS certificates. See [Installation](docs/en/install.md) for details.

---

## Build from Source

### Prerequisites

- **Zig**: [0.17.1+](https://ziglang.org/download/)
- **C dependency build tools** (for BoringSSL, PCRE2, nghttp2, ngtcp2, nghttp3): Git, CMake, Ninja (Windows x86/x86_64 also requires NASM; macOS requires Xcode Command Line Tools)

### Build and Test

```sh
zig build deps-fetch                       # Fetch pinned third-party sources from deps.lock
zig build deps                             # Build static third-party dependencies for the target
zig build --release=fast -Dcpu=baseline    # Build release binary into zig-out/bin/
zig build test                             # Run offline module tests
```

<details>
<summary>More build, cross-compilation, and test commands</summary>

```sh
# Fully static Linux binary (musl)
zig build deps -Dtarget=x86_64-linux-musl
zig build --release=fast -Dcpu=baseline -Dtarget=x86_64-linux-musl

# Build a release archive
zig build package -Dtarget=x86_64-linux-musl --release=fast -Dcpu=baseline

# Integration tests, full test suite, and benchmarks
zig build test-integration                 # Local process integration tests (offline)
zig build test-all                         # Run all suites for the current target (including public-network test-network)
zig build test -Dtest-filter=config        # Filter tests by substring
zig build bench -- proxy                   # Run proxy path benchmarks (requires Python 3)

# Diagnostics and cleanup
zig build doctor                           # Check build environment and dependencies
zig build format -Dfmt-check=true          # Check source formatting
zig build clean                            # Remove zig-out/ and .zig-cache/
```

See [Build & Packaging](docs/en/development/build.md) for cross-compilation options and macOS SDK management, and [Testing](docs/en/development/testing.md) for test suites.

</details>

---

## Documentation & Schema

- **Online Docs (GitHub Pages)**: [https://opswill.github.io/wizdns/](https://opswill.github.io/wizdns/) (Chinese and English)
- **JSON Schema**: [config.schema.json](config.schema.json) (bilingual titles and descriptions for editor autocompletion and validation)
- **In-Repo Docs**:
  - [Quick Start](docs/en/quick-start.md) — Download, start, and verify queries
  - [Installation](docs/en/install.md) — Releases, Docker, systemd, and permissions
  - [Configuration Overview](docs/en/configuration/overview.md) — Listeners, upstreams, rules, resources, caches, and metrics
  - [Examples](docs/en/examples.md) — Routing, ad-blocking, failover, local hosts, and encrypted listeners
  - [Development & Testing](docs/en/development/architecture.md) — [Architecture & Guidelines](docs/en/development/architecture.md), [Build & Packaging](docs/en/development/build.md), [Testing](docs/en/development/testing.md), [Benchmarks & Memory Tools](docs/en/development/benchmark.md)
