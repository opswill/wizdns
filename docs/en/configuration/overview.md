# Configuration Overview

WizDNS uses a single JSON configuration file (default: `config.json`). Queries enter through `listeners`, pass through `rules` and `global` settings (logging, caching, monitoring), and forward to `upstreams`.

## Minimal runnable configuration

This example listens on `127.0.0.1:5353` and forwards queries to `1.1.1.1:53` (replace the upstream with any DNS server reachable from your network):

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

Save this as `config.json` and start WizDNS:

```sh
./wizdns -c config.json
```

Verify in another terminal:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

## Top-level fields

| Field | Type | Required | Default / when omitted | Description |
|---|---|---|---|---|
| `$schema` | `string` | No | Ignored | Schema URI for editor validation; ignored at runtime |
| `global` | `object` | No | All disabled | Global runtime settings: [logging](/en/configuration/log.md), [caching](/en/configuration/cache.md), [monitoring](/en/configuration/metrics.md) |
| `listeners` | `array` | Yes | — | Inbound listeners (at least 1): UDP / TCP / DoT / DoH / DoH3 / DoQ |
| `upstreams` | `array` | Yes | — | Upstream targets (at least 1): `server` or `group` (nested groups are disallowed) |
| `default_upstream` | `string` | No | Uses `bootstrap_upstream` (or first upstream) | Default forwarding target when no rule matches or `rules` is empty; references a `server` or `group` |
| `bootstrap_upstream` | `string` | No | First direct `server` (required on demand) | Resolves SOCKS5 proxy/UDP relay hostnames and direct remote resource URL hostnames; must reference a `server` without `proxy`, never a `group` |
| `rules` | `array` | No | `[]` | Query routing and rewrite rules, evaluated in order until the first terminal action |
| `resources` | `array` | No | `[]` | External resources (domain lists, IP lists, hosts, zone_file, etc.) referenced by name in rules |

## Query processing flow

Request rules run on every query. After selecting a logical upstream, cache-eligible requests can reuse the final post-response answer.

```mermaid
flowchart TD
  C["Client request"] --> L["Listener (listeners)"]
  L --> R["Request rules and routing (rules)"]
  R -->|"reply / reject (RCODE)"| RET["Return to client"]
  R -->|"reject (drop)"| X["Silent drop"]
  R -->|"forward / default upstream"| S{"Cache hit?"}
  S -->|"Hit"| RET
  S -->|"Miss / bypass"| U["Query upstream (upstreams)"]
  U --> A["Response rule processing"]
  A -->|"Final response"| W["Cache reusable response as configured"]
  W --> RET
  A -->|"reject (drop)"| X
  A -->|"continue (next group)"| R
```

- A request-phase `continue` resumes matching at the next rule; a response-phase `continue` discards the intermediate answer and re-evaluates routing and cache keys from the next rule group.
- The `drop` mode of `reject` sends no response to the client. See [Rules](/en/configuration/rules/overview.md) for action details.

> **`resources`** supply domain lists, IP lists, hosts, and `zone_file` data referenced by name during rule matching or local replies.
>
> **`global`** controls logging, caching, and monitoring across the entire request lifecycle.

## Incremental customization and validation

Start from the [Quick Start](/en/quick-start.md) or the minimal configuration above, then customize step by step:

1. Configure `listeners` with the address, port, and protocol your clients will use (at least 1).
2. Add at least one upstream to `upstreams` (include at least one direct `server` when using SOCKS5 proxies or remote resources that require hostname resolution). To use a `group`, reference its name in `default_upstream` or in a rule's `forward` action.
3. Add `rules` for routing or local answers. Define external lists in `resources` and reference them by name in rules.
4. Save and restart WizDNS. Editors validate field types and structure; startup also validates named references, port conflicts, and protocol combinations.

> **About configuration examples**: Configuration examples across the docs are complete, runnable files. Only the syntax snippets in [Match reference](/en/configuration/rules/match.md) and [Action reference](/en/configuration/rules/actions.md) show individual `match` or `actions` clauses. When combining examples, merge their top-level keys into a single JSON object without duplicate keys.
>
> **Editor Schema support**: Declaring `"$schema"` at the top level enables bilingual (Chinese and English) completion and validation (the loader ignores this field). Use `"./config.schema.json"` inside a cloned repository, or point to the matching release's raw Schema URL when using a release archive.

## Related sections

- [Global settings (global)](/en/configuration/global.md)
  - [Logging (global.log)](/en/configuration/log.md)
  - [Caching (global.cache)](/en/configuration/cache.md)
  - [Monitoring (global.metrics)](/en/configuration/metrics.md)
- [Listeners](/en/configuration/listeners.md)
- [Upstreams](/en/configuration/upstreams.md)
- [Rules](/en/configuration/rules/overview.md)
  - [Match reference](/en/configuration/rules/match.md)
  - [Action reference](/en/configuration/rules/actions.md)
  - [Complete examples and common errors](/en/configuration/rules/examples.md)
- [Resources](/en/configuration/resources.md)
