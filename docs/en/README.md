# WizDNS

WizDNS is a multi-protocol DNS proxy for local or LAN forwarding, rule-based routing, blocking and custom answers. It supports Linux, macOS, FreeBSD and Windows.

- **Inbound and outbound protocols**: UDP, TCP, DoT, DoH, DoH3 and DoQ.
- **Rules and resources**: Request/response matching, local or remote resources, domain and address lists.
- **Upstreams and caching**: Failover, racing, load distribution, and DNS caches before rules or after routing.
- **Observability**: Query logs, Prometheus metrics, health and status endpoints.

## Choose a guide

| Your task | Start here |
| --- | --- |
| Start a local proxy and verify a DNS query | [Quick Start](/en/quick-start.md) |
| Download a platform archive or deploy Docker | [Installation](/en/install.md) |
| Understand architecture, build, or run tests | [Architecture & Guidelines](/en/development/architecture.md) / [Build & Packaging](/en/development/build.md) / [Testing](/en/development/testing.md) / [Benchmarks & Memory Tools](/en/development/benchmark.md) |
| Add encrypted listeners, upstreams, routing or blocking rules | [Configuration reference](/en/configuration/overview.md) |
| Copy a common configuration template | [Examples](/en/examples.md) |

Configuration uses JSON, with `config.json` as the default filename. Select another file with `wizdns -c <path>`. Restart WizDNS to apply configuration changes.

- **Editor autocompletion & validation**: The repository root provides a bilingual [config.schema.json](https://github.com/opswill/wizdns/blob/main/config.schema.json). Add `"$schema"` at the top of your config file for autocompletion and validation in editors such as VS Code.
- **Online docs**: This documentation is published on GitHub Pages at [https://opswill.github.io/wizdns/](https://opswill.github.io/wizdns/) in both Chinese and English.
