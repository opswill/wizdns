# Upstreams (upstreams)

`upstreams` defines the upstream DNS targets WizDNS forwards queries to, divided into two types:

- `server`: A single upstream server (start with one `server` if you only need a single provider)
- `group`: At least 2 distinct `server` members scheduled by a strategy (**nested groups are forbidden**). For primary and backup servers, put both in a `failover` group and set `default_upstream` to the group name. With `race`, several providers receive the same query concurrently; consider the extra traffic and domain exposure.

Supported upstream protocols:

| Protocol | Common port | Description |
| --- | --- | --- |
| `udp` | 53 | Standard DNS over UDP (`tls` forbidden) |
| `tcp` | 53 | Standard DNS over TCP (`tls` forbidden) |
| `dot` | 853 | DNS over TLS |
| `doh` | 443 | DNS over HTTPS; `tls.alpn_protocols` sets HTTP/1.1, HTTP/2 and HTTP/3 preference order, switching candidates only on unsupported protocol or ALPN negotiation mismatch |
| `doq` | 853 | DNS over QUIC (TLS 1.3 only) |

---

## Quick start

This configuration listens on `127.0.0.1:5353`, pairs a direct UDP server with an encrypted DoT server in a `failover` group, and explicitly sets `default_upstream` and `bootstrap_upstream`:

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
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
        "port": 53,
        "timeout": 3000
      }
    },
    {
      "server": {
        "name": "cf-dot",
        "protocol": "dot",
        "address": "1.1.1.1",
        "port": 853,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.2"
        }
      }
    },
    {
      "group": {
        "name": "default-group",
        "members": ["ali-udp", "cf-dot"],
        "strategy": "failover"
      }
    }
  ],
  "default_upstream": "default-group",
  "bootstrap_upstream": "ali-udp"
}
```

Save as `config.json` and start WizDNS:

```sh
./wizdns -c config.json
```

Verify in another terminal:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

This should return `status: NOERROR` with A records; if `ali-udp` is unreachable, WizDNS automatically fails over to `cf-dot`.

---

## Upstream routing and dispatch flow

```mermaid
flowchart TD
  Q["Query Enters Forwarding"] --> R{"Rule selects upstream?"}
  R -->|"Yes"| T["Target server or group"]
  R -->|"No"| D["default_upstream (defaults to bootstrap_upstream, or first upstream)"]
  D --> T
  T -->|"group (at least 2 servers, no nesting)"| S["Strategy Dispatch (failover / round_robin / race / random / qname_hash / least_inflight / adaptive_score)"]
  T -->|"server"| U["Per-Server Budget (query_concurrency = U, default 64)"]
  S --> U
  U -->|"Direct"| NET["Remote DNS Server"]
  U -->|"With proxy"| P["SOCKS5 Proxy"]
  P --> NET
  B["bootstrap_upstream (must be a direct server without proxy)"] -.->|"Resolves proxy and UDP relay hostnames"| P
```

---

## Field reference

### `upstreams[*].server`

| Field | Type | Required | Default / Range | Description |
| --- | --- | --- | --- | --- |
| `name` | `string` | Yes | Non-empty, globally unique | Upstream name |
| `protocol` | `string` | Yes | `udp` / `tcp` / `dot` / `doh` / `doq` | Upstream protocol |
| `address` | `string` | Yes | IPv4 / IPv6 literal | Upstream IP address (hostnames not allowed) |
| `port` | `integer` | Yes | `1~65535` | Upstream port (`0` not allowed) |
| `tls` | `object \| null` | No | Secure defaults for encrypted protocols | Valid only for `dot` / `doh` / `doq`; must be omitted or `null` for `udp` / `tcp` |
| `proxy` | `object \| null` | No | `null` | SOCKS5 proxy settings |
| `timeout` | `integer \| null` | No | `>= 1` (ms); default `3000` | Single-query timeout in milliseconds |
| `query_concurrency` | `integer \| null` | No | `1~4096`; default `64` | Per-server query budget base |

### `server.tls`

| Field | Type | Required | Default / Allowed | Description |
| --- | --- | --- | --- | --- |
| `server_name` | `string \| null` | No | `null` | Certificate identity; DNS names also supply SNI. If unset, verifies the IP identity of `address` |
| `ca_file` | `string \| null` | No | `null` | CA certificate file (PEM) |
| `ca_path` | `string \| null` | No | `null` | CA certificate directory |
| `cert_file` | `string \| null` | No | `null` | Client certificate for mTLS (must be paired with `key_file`) |
| `key_file` | `string \| null` | No | `null` | Client private key for mTLS (must be paired with `cert_file`) |
| `insecure_skip_verify` | `boolean` | No | `false` | Skip certificate verification (unsafe; testing only) |
| `min_version` | `string \| null` | No | `"1.0"` / `"1.1"` / `"1.2"` / `"1.3"` | Minimum outbound TLS version. TCP TLS defaults to 1.2; `doq` and `h3`-only `doh` require TLS 1.3 (omit or set `"1.3"`) |
| `alpn_protocols` | `string[] \| null` | No | Non-empty array (1–255 bytes each) | Advertised ALPN and DoH HTTP version preference. For `doh`: `http/1.1` / `h2` / `h3` (defaults to `h2` with fallback to `http/1.1`). For `doq`: only `doq` |

> For TLS upstreams, put an IP literal in `address` and explicitly set the certificate hostname in `server.tls.server_name` for SNI and identity verification.

### `server.proxy`

SOCKS5 proxies can carry upstream traffic. `udp`, `doq` and HTTP/3 require `UDP ASSOCIATE` support and permission for UDP relay traffic; TCP-only proxies cannot carry them.

| Field | Type | Required | Default / Range | Description |
| --- | --- | --- | --- | --- |
| `address` | `string` | Yes | IPv4 / IPv6 or hostname | SOCKS5 proxy address (prefer an IP literal to reduce DNS dependencies) |
| `port` | `integer` | Yes | `1~65535` | SOCKS5 proxy port |
| `username` | `string \| null` | No | 1–255 UTF-8 bytes | Username (paired with `password`) |
| `password` | `string \| null` | No | 1–255 UTF-8 bytes | Password (paired with `username`) |

### `upstreams[*].group`

| Field | Type | Required | Constraints | Description |
| --- | --- | --- | --- | --- |
| `name` | `string` | Yes | Non-empty, globally unique | Group name |
| `members` | `string[]` | Yes | At least 2 distinct items | Member names; must reference `server` entries only (**no nested groups** or self-references) |
| `strategy` | `string` | Yes | One of 7 supported values | Scheduling strategy |

Supported strategies:

| Strategy | Behavior | Typical use case |
| --- | --- | --- |
| `failover` | Tries `members` in order until one succeeds | Primary/backup redundancy, prefer local or low-latency servers |
| `round_robin` | Distributes requests in rotation | Even load distribution across equivalent servers |
| `race` | Submits to all members concurrently, uses the first successful response, and cancels the rest | Tail-latency sensitive setups where extra traffic and multi-provider exposure are acceptable |
| `random` | Picks a member at random | Simple stateless traffic spreading |
| `qname_hash` | Hashes the query name to a consistent member | Improving upstream cache hit rates |
| `least_inflight` | Prefers the member with the fewest in-flight requests | Balancing servers with uneven response times |
| `adaptive_score` | Selects dynamically using historical success rate and latency | Automatic preference when upstream quality fluctuates |

---

## Common scenario examples

The examples below listen on `127.0.0.1:5353` (the final proxied tab requires local SOCKS5 proxies listening on ports `1080` and `1081`):

<!-- tabs:start -->

#### **server (UDP)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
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
        "port": 53,
        "timeout": 2000
      }
    }
  ]
}
```

#### **server (TCP)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-tcp",
        "protocol": "tcp",
        "address": "223.5.5.5",
        "port": 53,
        "timeout": 2000
      }
    }
  ]
}
```

#### **server (DoT)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "cf-dot",
        "protocol": "dot",
        "address": "1.1.1.1",
        "port": 853,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.2",
          "insecure_skip_verify": false
        },
        "timeout": 4000
      }
    }
  ]
}
```

#### **server (DoH / HTTP/2)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "cf-doh",
        "protocol": "doh",
        "address": "1.1.1.1",
        "port": 443,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.2",
          "alpn_protocols": ["h2"],
          "insecure_skip_verify": false
        },
        "timeout": 5000
      }
    }
  ]
}
```

#### **server (DoH / HTTP/3)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "cf-doh-h3",
        "protocol": "doh",
        "address": "1.1.1.1",
        "port": 443,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.3",
          "alpn_protocols": ["h3"],
          "insecure_skip_verify": false
        },
        "timeout": 5000
      }
    }
  ]
}
```

#### **server (DoQ)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "adguard-doq",
        "protocol": "doq",
        "address": "94.140.14.14",
        "port": 853,
        "tls": {
          "server_name": "dns.adguard-dns.com",
          "min_version": "1.3",
          "insecure_skip_verify": false
        },
        "timeout": 5000
      }
    }
  ]
}
```

#### **group (multiple protocols + failover)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "default_upstream": "main-group",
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
        "name": "quad9-tcp",
        "protocol": "tcp",
        "address": "9.9.9.9",
        "port": 53,
        "timeout": 3000
      }
    },
    {
      "server": {
        "name": "cf-dot",
        "protocol": "dot",
        "address": "1.1.1.1",
        "port": 853,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.2"
        }
      }
    },
    {
      "group": {
        "name": "main-group",
        "members": ["ali-udp", "quad9-tcp", "cf-dot"],
        "strategy": "failover"
      }
    }
  ]
}
```

#### **group (multiple protocols + SOCKS5 proxy + race)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "default_upstream": "main-group",
  "bootstrap_upstream": "bootstrap-udp",
  "upstreams": [
    {
      "server": {
        "name": "bootstrap-udp",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    },
    {
      "server": {
        "name": "google-doh",
        "protocol": "doh",
        "address": "8.8.8.8",
        "port": 443,
        "tls": {
          "server_name": "dns.google",
          "min_version": "1.2",
          "alpn_protocols": ["h2"]
        },
        "proxy": {
          "address": "127.0.0.1",
          "port": 1080,
          "username": "user",
          "password": "pass"
        },
        "timeout": 2000
      }
    },
    {
      "server": {
        "name": "cloudflare-doh-h3",
        "protocol": "doh",
        "address": "1.0.0.1",
        "port": 443,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.3",
          "alpn_protocols": ["h3"]
        },
        "proxy": {
          "address": "127.0.0.1",
          "port": 1081
        },
        "timeout": 2000
      }
    },
    {
      "server": {
        "name": "adguard-doq",
        "protocol": "doq",
        "address": "94.140.14.14",
        "port": 853,
        "tls": {
          "server_name": "dns.adguard-dns.com",
          "min_version": "1.3"
        },
        "proxy": {
          "address": "127.0.0.1",
          "port": 1081
        },
        "timeout": 2000
      }
    },
    {
      "group": {
        "name": "main-group",
        "members": ["google-doh", "cloudflare-doh-h3", "adguard-doq"],
        "strategy": "race"
      }
    }
  ]
}
```

<!-- tabs:end -->

---

## Advanced details and concurrency tuning

### Routing and validation rules

- `upstreams` must be an array with at least one upstream. When the configuration has a SOCKS5 proxy that requires hostname resolution (a domain `proxy.address`, or a proxied `udp`/`doq`/`h3`-capable `doh` server that may use UDP association) or a remote resource that requires hostname resolution (direct download with a domain URL host, or remote `proxy.address` as a domain), at least one direct `server` without `proxy` is required as the bootstrap upstream.
- Optional `default_upstream` selects the fallback target when no rule matches or `rules[]` is absent; it may reference a `server` or `group`. When omitted, it defaults to `bootstrap_upstream`, or the first configured upstream when no direct bootstrap upstream is present.
- Optional `bootstrap_upstream` resolves control-plane hostnames (`server.proxy.address`, proxy-returned UDP relay hostnames, remote resource `proxy.address`, and remote resource URL hostnames on direct downloads). It must reference a direct `server` without `proxy`, **never a `group`**. When omitted, WizDNS uses the first direct `server` without `proxy`; if no bootstrap resolution is needed, a direct `server` is not required.
- Every upstream `name` (`server` and `group`) must be globally unique.
- `upstreams[*].server.address` accepts only IPv4/IPv6 literals, not hostnames.
- `udp` / `tcp` upstreams do not accept `tls` (must be omitted or `null`). For `dot` / `doh` / `doq`, omitting `tls` generates secure defaults.
- Proxy `username` and `password` must both be present or both absent, each encoding to 1–255 UTF-8 bytes.
- `group.members` requires at least 2 distinct defined `server` names; it cannot reference another `group` or itself.

### Protocol, TLS and proxy details

- **Certificate verification and SNI**: Certificate chain and server identity verification are enabled by default. If `server_name` is set, its DNS name or IP is verified; otherwise the IP in `address` is verified (IP addresses are not sent as SNI). `insecure_skip_verify: true` explicitly disables certificate verification (testing only).
- **DoH `Host` / `:authority`**: Uses `server.tls.server_name`, or `address` if unset. IPv6 receives brackets automatically, and non-default HTTPS ports (not 443) are appended, for example `[2001:db8::1]:8443`.
- **DoH fallback and pre-allocation**: When `h2` / `h3` is preferred and `http/1.1` fallback is allowed, WizDNS prepares HTTP/1.1 candidate drivers and TLS contexts at startup, switching only on unsupported protocol or ALPN negotiation mismatch. Initial concurrent queries may fail before protocol discovery finishes; use an upstream group for fault tolerance. Set `["h2"]` when only HTTP/2 is needed to avoid extra reservations.
- **Trust store isolation**: With verification enabled, connections and DoH protocol candidates for the same server share one CA trust store while each connection verifies its peer independently. Different servers have separate trust stores.
- **Fail-fast behavior**: Outbound connection errors, timeouts, and non-HTTP `200` or invalid DoH responses fail the query immediately without resending to the same server. Use a `group` for failover or high availability.
- **SOCKS5 UDP control connection**: Proxy and returned relay hostnames are resolved by `bootstrap_upstream`. A UDP association's TCP control connection must remain open; losing it fails related in-flight queries.

### Per-server concurrency (`query_concurrency`) and group edge cases

`query_concurrency` limits concurrent queries to a single `server` (range `1~4096`, default `64`):

- Each `server` has an independent budget shared by all listeners, group subqueries and background cache refreshes targeting that server. Increasing listener `worker_count` or `query_concurrency` does not expand this budget.
- When the budget or available connection capacity is exhausted, new queries are rejected and counted as upstream busy. Local capacity rejections do not trip the remote server's circuit breaker.
- Upstream initialization errors stop startup.

Concurrency by protocol:

| Protocol | Concurrency model |
| --- | --- |
| `udp` | Reuses a fixed UDP socket pool sized from the query budget |
| `tcp` / `dot` | Reuses connections with query pipelining; runtime manages connection counts |
| `doh` | HTTP/2 and HTTP/3 multiplex concurrent queries; HTTP/1.1 runs serially per connection and usually needs more connections |
| `doq` | Multiplexes over concurrent QUIC streams; runtime manages connection reuse and counts |

Actual concurrency also depends on remote stream limits and connection readiness. For example, if two listeners each have 32 in-flight queries to the same default-configured server, its limit of 64 is reached and further forwards can be rejected even while both listeners still have room.

- **Tuning**:
  - Watch `wizdns_upstream_budget_rejected_total` in `/metrics`: sustained growth points to insufficient budget or connection capacity; check upstream load before raising `query_concurrency`.
  - If `wizdns_upstream_timeout_total` and `wizdns_upstream_failures_total` rise after increasing it, check upstream capacity, network or proxy health, and consider splitting traffic with a `group`.
  - For HTTP/1.1, monitor local FD limits as higher concurrency may open more connections.
- **`group` edge cases**:
  - When the local process runs out of memory, file descriptors or socket buffers, `failover` stops the query and preserves the original error. When a server has merely hit its query budget, `failover` can still try the next member.
  - Each `race` child independently acquires its target server's `query_concurrency` slot (no extra fanout limit is derived), while the listener query still uses one slot. Remaining children release their slots only after cancellation cleanup completes, so an individual server may record a budget rejection even when the client receives a successful response.

---

## Common errors

- **Missing direct bootstrap upstream**: A SOCKS5 proxy (domain proxy or UDP-capable proxied protocol) or remote resource requires hostname resolution while every `server` has `proxy` set, or `bootstrap_upstream` references a `group` or a proxied `server`.
- **Duplicate names**: `server.name` and `group.name` conflict.
- **Hostname as server address**: `server.address` accepts only IPv4/IPv6 literals.
- **Unexpected `tls` on plain protocols**: Setting a non-null `tls` object on `udp` / `tcp`.
- **Invalid group members**: Fewer than 2 members, duplicates, unknown upstream name, self-reference, or referencing another `group` (nested groups are forbidden).
- **Incomplete mTLS or proxy credentials**: Providing only one of `cert_file` / `key_file`, or only one of `username` / `password`.
- **TLS identity verification failure**: Check that `server_name` matches the certificate and the CA is trusted; public encrypted DNS services usually require their service hostname explicitly.
- **Incompatible DoH / DoQ TLS settings**: Setting `min_version` below `"1.3"` for `doq` or `h3`-only `doh`, or listing ALPN versions the upstream does not support.
