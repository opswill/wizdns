## Configuration

WizDNS uses a JSON configuration file. The default path is `config.json`.

> For editor completion and validation, declare `"$schema"` at the top of your config file (titles and descriptions include both Chinese and English). Use `"./config.schema.json"` when editing inside a cloned repository, or point directly to the raw URL if you downloaded a release archive:
>
> ```json
> {
>   "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json"
> }
> ```

---

## Query processing flow

Without caching, requests select an upstream through rules, then process the response. When enabled, the two caches operate at these stages:

```mermaid
flowchart TD
  C[Client request] --> L[Listener]
  L --> P{Packet Cache hit?}
  P -- Yes --> RET[Return to client]
  P -- No or disabled --> R[Request rules and routing]
  R -- reply or reject --> RET
  R -- forward or default upstream --> S{Response Cache hit?}
  S -- Yes --> RET
  S -- No or disabled --> U[Query upstream]
  U --> A[Matched rule response processing]
  A -- Done --> W[Cache reusable responses as configured]
  W --> RET
  A -- continue --> R
```

A request-phase `continue` also resumes matching at the next rule. The `drop` mode of `reject` sends no response to the client. See [Rules](/en/configuration/rules/overview.md) for action details.

> **resources** supply data for rule matching, including domain lists, IP lists, hosts and zone_file data. Rules reference them when matching.

> **global** controls logging, caching and monitoring throughout the request lifecycle.

---

## Configuration structure

This illustrates the structure only; `listeners` and `upstreams` must not be empty when starting WizDNS.

```json
{
    "$schema": "./config.schema.json",
    "global": {},
    "listeners": [],
    "upstreams": [],
    "rules": [],
    "resources": []
}
```

## Top-level fields

| Field | Required | Description |
|---|---|---|
| `global` | No | Global settings: [logging](/en/configuration/log.md), [caching](/en/configuration/cache.md), [monitoring](/en/configuration/metrics.md) |
| `listeners` | Yes | Listeners receiving DNS requests (UDP/TCP/DoT/DoH/DoH3/DoQ) |
| `upstreams` | Yes | DNS forwarding targets: servers or groups |
| `default_upstream` | No | Default forwarding target, referencing a server or group; uses the bootstrap upstream if omitted |
| `bootstrap_upstream` | No | Upstream for resolving proxy hostnames; must be a server without a proxy; defaults to the first direct server |
| `rules` | No | Rules matched and executed in order |
| `resources` | No | External resources such as domain/IP lists, referenced by rules |

---

## Minimal working configuration

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "udp-main",
            "protocol": "udp",
            "address": "0.0.0.0",
            "port": 53
        }
    ],
    "upstreams": [
        {
            "server": {
                "name": "ali-udp-v4",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        }
    ]
}
```

> Without `rules`, requests use `default_upstream`. If omitted, it uses `bootstrap_upstream`; if both are omitted, it uses the first direct `server` without `proxy`.

---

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
