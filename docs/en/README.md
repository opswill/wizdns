# WizDNS

WizDNS is a cross-platform, multi-protocol DNS proxy built with Zig, supporting `UDP`, `TCP`, `DoT`, `DoH` (HTTP/1.1–3), and `DoQ`. Use it on Linux, macOS, FreeBSD, or Windows for local or LAN forwarding, rule-based routing, ad-blocking, custom answers, multi-strategy upstreams, and unified DNS caching.

## First Run

Start with [Quick Start](/en/quick-start.md) to run a minimal localhost UDP `5353` proxy and query `example.com` without changing system DNS. Once that works, jump to what you need:

| I want to… | Start here |
| --- | --- |
| Share DNS with LAN devices | [Installation](/en/install.md) — LAN listeners, Docker, systemd, and port permissions |
| Encrypt client-to-WizDNS traffic | [Listeners](/en/configuration/listeners.md) — TLS certificates for DoT, DoH (H1/H2/H3), and DoQ |
| Encrypt upstreams, use a proxy, or add failover | [Upstreams](/en/configuration/upstreams.md) — Protocols, SOCKS5 proxy, and 7 group strategies |
| Route by domain, block ads, or override local names | [Examples](/en/examples.md) — Complete templates, plus [Rules Overview](/en/configuration/rules/overview.md) and [Resources](/en/configuration/resources.md) |
| Cut latency and monitor cache/upstream health | [Caching](/en/configuration/cache.md) and [Metrics](/en/configuration/metrics.md) (`/metrics`, `/stats`, `/health`) |
| Debug timeouts or unexpected routing | [Logging](/en/configuration/log.md) and [Rule Examples & Common Errors](/en/configuration/rules/examples.md) |

## How a Query Flows Through WizDNS

Request rules run on every query. Cache lookup happens after routing selects an upstream; a hit returns the final post-processed answer immediately.

```mermaid
flowchart TD
  C["Client Query"] --> L["Listener"]
  L --> REQ["Request Rules & Routing"]
  REQ -- "reply / reject(rcode)" --> RET["Return to Client"]
  REQ -- "reject(drop)" --> DROP["Drop Silently"]
  REQ -- "forward / default" --> CACHE{"Cache Hit?"}
  CACHE -- "Hit" --> RET
  CACHE -- "Miss or Bypass" --> UP["Query Upstream"]
  UP --> RESP["Response Rules"]
  RESP -- "continue" --> REQ
  RESP -- "Done" --> STORE["Store in Cache"] --> RET
```

## Configuration & Operations

- **Config file**: Reads `config.json` in the working directory by default; use `wizdns -c <path>` for another file. Only `listeners` and `upstreams` are required—see [Configuration Overview](/en/configuration/overview.md).
- **Editor validation**: Add `"$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json"` at the root of `config.json` for bilingual autocompletion and schema checks in editors like VS Code.
- **Applying changes**: Restart WizDNS after editing the main config. `local` resources support `auto_reload` and `remote` resources support scheduled `update_interval` refreshes.

## Contribute

[Architecture & Guidelines](/en/development/architecture.md) · [Build & Packaging](/en/development/build.md) · [Testing](/en/development/testing.md) · [Benchmarks & Memory Tools](/en/development/benchmark.md)
