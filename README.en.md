<div align="center">

# WizDNS

**W**izDNS **I**s **Z**ig-powered **DNS**.

A fast, cross-platform, multi-protocol DNS proxy built with Zig, featuring rule-based routing, blocking, custom answers, multi-strategy upstreams, and unified DNS caching.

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
  <a href="#how-it-works--configuration">How It Works</a> ·
  <a href="#docker">Docker</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#documentation--schema">Docs &amp; Schema</a>
</p>

</div>

---

## Features

| Capability | Description |
|---|---|
| **Multi-Protocol** | Both listeners and upstreams support `UDP`, `TCP`, `DoT`, `DoH` (HTTP/1.1, HTTP/2, and HTTP/3 via `tls.alpn_protocols`), and `DoQ`, with optional `SOCKS5` proxy support for upstreams and remote resources. |
| **Two-Phase Rules** | Match request (domain, client IP, QTYPE, listener, flags, EDNS, time, mark) and response (RCODE, flags, RR sections) attributes; run `forward`, `reply`, `reject` (`rcode` or `drop`), `modify`, `continue`, or `accept`. |
| **External Resources** | Load `inline`, `local` (with auto-reload), and `remote` (scheduled updates & disk cache) data in `hosts`, `domain_list`, `addr_list`, `sing_box` (SRS v1–v5), `adguard`, and `zone_file` formats. |
| **Upstream Groups** | Combine `server` entries into non-nested `group`s using `failover`, `race`, `round_robin`, `random`, `qname_hash`, `least_inflight`, or `adaptive_score`, with automatic failure isolation and recovery probing. |
| **Post-Routing Cache** | Reuse final answers keyed by logical upstream and effective query, with RFC 2308 negative caching, serve-stale (`stale_ttl`), background prefetch (`prefetch_threshold`), and per-step cache control with `modify.set.cache`. |
| **Observability & Schema** | Leveled logging with size/daily gzip rotation; `/metrics` (Prometheus) and `/stats` (JSON) via `global.metrics`; bilingual [config.schema.json](config.schema.json) for editor validation. |

---

## Quick Start

### 1. Download a Release

Download and extract the archive for your OS and CPU architecture from [GitHub Releases](https://github.com/opswill/wizdns/releases) (Linux, macOS, FreeBSD, and Windows).

### 2. Create a Minimal Configuration

Save this **complete configuration** as `config.json` (binds localhost UDP `5353` so no port-53 privileges are needed, and forwards to `1.1.1.1`):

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
> `"$schema"` enables bilingual autocompletion and live validation in editors such as VS Code; WizDNS ignores it at startup. Inside a local clone, you can point it to `"./config.schema.json"`.

### 3. Start and Verify

Start the proxy (runtime logging is off by default when `global.log` is omitted):

```sh
# Linux / macOS / FreeBSD
./wizdns -c config.json
```

```powershell
# Windows PowerShell
.\wizdns.exe -c .\config.json
```

In another terminal, query the proxy directly (your system DNS stays untouched):

```sh
dig @127.0.0.1 -p 5353 example.com A
```

```powershell
nslookup -type=A -port=5353 example.com 127.0.0.1
```

With `dig`, confirm `SERVER` is `127.0.0.1#5353`, status is `NOERROR`, and `ANSWER SECTION` returns an A record. With `nslookup`, confirm an IPv4 address appears under the queried name.

### CLI Options

| Flag | Description |
|---|---|
| `-c, --config <path>` | Path to the configuration file (default: `config.json` in the current directory) |
| `-h, --help` | Print CLI help and exit |
| `--version` | Print WizDNS version and the Zig version used to build it, then exit |

---

## How It Works & Configuration

### Query Processing Flow

WizDNS evaluates **request rules on every query and checks the cache only after routing selects an upstream**. A cache hit returns the final post-processed answer immediately; a miss or request bypass queries the upstream and runs that rule's response phase.

```mermaid
flowchart TD
  C["Client Query"] --> L["Listener (UDP / TCP / DoT / DoH / DoQ)"]
  L --> REQ["Request Rules & Routing (rules.request + resources)"]
  REQ -- "reply / reject(rcode)" --> RET["Return to Client"]
  REQ -- "reject(drop)" --> DROP["Drop Silently"]
  REQ -- "forward / default_upstream" --> CACHE{"DNS Cache Hit?"}
  CACHE -- "Hit" --> RET
  CACHE -- "Miss or request bypass" --> UP["Query Upstream (server / group)"]
  UP --> RESP["Response Rules (rules.response)"]
  RESP -- "continue (optional mark)" --> REQ
  RESP -- "Done" --> STORE["Cache reusable answers when allowed"] --> RET
```

### Top-Level Configuration

A WizDNS config is a single JSON object with 7 top-level fields (only the first two are required):

| Field | Required | Purpose |
|---|---|---|
| `listeners` | Yes | Inbound endpoints defining protocol, bind address, port, and TLS certificates |
| `upstreams` | Yes | Upstream `server` entries and strategy `group`s |
| `default_upstream` | No | Fallback target (`server` or `group`) when no rule matches |
| `bootstrap_upstream` | No | Direct `server` (no proxy) used to resolve SOCKS5 proxy hostnames |
| `rules` | No | Ordered request/response rules; the first terminating action wins |
| `resources` | No | Reusable domain, IP, hosts, SRS, AdGuard, and zone-file data sources |
| `global` | No | Process-wide logging (`log`), DNS caching (`cache`), and HTTP metrics (`metrics`) |

### Practical Configuration Example

Below is a **complete configuration** combining logging, DNS caching (serve-stale + prefetch), metrics, inline domain blocking, suffix-based split routing, and an encrypted upstream failover group. Save it as `config.json` and run directly:

<details>
<summary>Expand complete config: split routing + ad blocking + encrypted failover + cache + metrics</summary>

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "log": {
      "level": "info",
      "output": "console"
    },
    "cache": {
      "max_entries": 10000,
      "stale_ttl": 3600,
      "prefetch_threshold": 0.1
    },
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
    }
  },
  "listeners": [
    {
      "name": "local-udp",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    },
    {
      "server": {
        "name": "cf-doh",
        "protocol": "doh",
        "address": "1.1.1.1",
        "port": 443,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "alpn_protocols": ["h2", "http/1.1"]
        }
      }
    },
    {
      "server": {
        "name": "quad9-dot",
        "protocol": "dot",
        "address": "9.9.9.9",
        "port": 853,
        "tls": {
          "server_name": "dns.quad9.net"
        }
      }
    },
    {
      "group": {
        "name": "global-failover",
        "members": ["cf-doh", "quad9-dot"],
        "strategy": "failover"
      }
    }
  ],
  "default_upstream": "global-failover",
  "resources": [
    {
      "name": "blocked-domains",
      "type": "inline",
      "format": "domain_list",
      "source": {
        "data": ["ads.example.com", "tracker.example.net"]
      }
    }
  ],
  "rules": [
    {
      "name": "block-ads",
      "request": [
        {
          "match": {
            "qname": {
              "resource": ["blocked-domains"]
            }
          },
          "actions": [
            {
              "reject": {
                "rcode": "NXDOMAIN"
              }
            }
          ]
        }
      ]
    },
    {
      "name": "cn-direct",
      "request": [
        {
          "match": {
            "qname": {
              "suffix": ["cn"]
            }
          },
          "actions": [
            {
              "forward": {
                "upstream": "ali-udp"
              }
            }
          ]
        }
      ]
    }
  ]
}
```

Verify each feature after starting:
- **Blocking rule**: `dig @127.0.0.1 -p 5353 ads.example.com A` → returns `NXDOMAIN`
- **Split routing & default group**: `dig @127.0.0.1 -p 5353 example.cn A` (via `ali-udp`), `dig @127.0.0.1 -p 5353 example.com A` (via `global-failover`)
- **Metrics & stats**: `curl http://127.0.0.1:9153/metrics`, `curl http://127.0.0.1:9153/stats`

</details>

> [!NOTE]
> For LAN deployments or encrypted DoT / DoH / DoQ listeners, see [Installation](docs/en/install.md), [Listeners](docs/en/configuration/listeners.md), and [Examples](docs/en/examples.md).

---

## Docker

Official multi-architecture images (`linux/amd64`, `linux/arm64`) are published to `ghcr.io/opswill/wizdns`. The bundled `/etc/wizdns/config.json` listens on UDP `0.0.0.0:53` inside the container and forwards to `223.5.5.5:53` (`debug` logging enabled).

Ensure local UDP port `5353` is free, then run and verify:

```sh
docker run -d --name wizdns -p 127.0.0.1:5353:53/udp ghcr.io/opswill/wizdns:latest
docker logs wizdns
dig @127.0.0.1 -p 5353 example.com A
```

Mount your own config read-only at `/etc/wizdns/config.json` (`-v /path/to/config.json:/etc/wizdns/config.json:ro`) and publish matching ports. See [Installation](docs/en/install.md) for UDP/TCP setups, persistent volumes, and systemd.

---

## Build from Source

- **Prerequisites**: [Zig 0.17.1+](https://ziglang.org/download/), plus Git, CMake, and Ninja for building C dependencies (BoringSSL, PCRE2, nghttp2, ngtcp2, nghttp3). Windows x86/x86_64 also requires NASM; macOS requires Xcode Command Line Tools.

```sh
zig build deps-fetch                       # Fetch pinned third-party sources from deps.lock
zig build deps                             # Build static third-party dependencies for the target
zig build --release=fast -Dcpu=baseline    # Build release binary into zig-out/bin/
zig build test                             # Run offline module tests and boundary checks
```

See [Build & Packaging](docs/en/development/build.md) for cross-compilation, packaging, and dependency management, and [Testing](docs/en/development/testing.md) for all test suites.

---

## Documentation & Schema

- **Online Docs**: [https://opswill.github.io/wizdns/](https://opswill.github.io/wizdns/) (Chinese / English)
- **JSON Schema**: [config.schema.json](config.schema.json) (bilingual titles and descriptions for editor autocompletion and validation)
- **In-Repo Docs**:
  - [Quick Start](docs/en/quick-start.md) — Download, start, verify, and troubleshoot
  - [Installation](docs/en/install.md) — Releases, Docker, systemd, and port permissions
  - [Configuration Overview](docs/en/configuration/overview.md) — Listeners, upstreams, rules, resources, cache, logging, and metrics
  - [Examples](docs/en/examples.md) — Routing, ad-blocking, failover, local hosts, and encrypted listeners
  - [Development & Testing](docs/en/development/architecture.md) — [Architecture & Guidelines](docs/en/development/architecture.md) · [Build & Packaging](docs/en/development/build.md) · [Testing](docs/en/development/testing.md) · [Benchmarks & Memory Tools](docs/en/development/benchmark.md)
