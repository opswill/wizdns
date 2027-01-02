# Listeners (listeners)

`listeners` defines the entry points where WizDNS serves DNS requests. Choose protocols supported by your clients: for system DNS, configure both UDP and TCP as in the [LAN setup](/en/install.md); you can also pair plain listeners with [encrypted upstreams](/en/configuration/upstreams.md).

Supported protocols (`port` must be explicit; listed ports are conventional values only):

| Protocol | Common port | Transport | `tls` required | Description |
| --- | --- | --- | --- | --- |
| `udp` | 53 | UDP | No (forbidden) | DNS over UDP |
| `tcp` | 53 | TCP | No (forbidden) | DNS over TCP (2-byte length prefix) |
| `dot` | 853 | TCP | Yes | DNS over TLS (RFC 7858) |
| `doh` | 443 | TCP / UDP | Yes | DNS over HTTPS (RFC 8484); `tls.alpn_protocols` selects HTTP/1.1, HTTP/2 or HTTP/3 |
| `doq` | 853 | UDP | Yes | DNS over QUIC (RFC 9250) |

---

## Quick start

This configuration requires no root privileges or certificates and listens on `127.0.0.1:5353` over both UDP and TCP:

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    },
    {
      "name": "tcp-local",
      "protocol": "tcp",
      "address": "127.0.0.1",
      "port": 5353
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

Save as `config.json` and start WizDNS:

```sh
./wizdns -c config.json
```

In another terminal, verify both UDP and TCP queries:

```sh
dig @127.0.0.1 -p 5353 example.com A
dig @127.0.0.1 -p 5353 +tcp example.com A
```

Both queries should return `status: NOERROR` with A records.

---

## Request entry and shared admission flow

All workers and enabled transports of a single listener (such as a `doh` listener serving both TCP and QUIC) share one connection limit and one foreground `query_concurrency` limit:

```mermaid
flowchart TD
  A["Client DNS Request"] --> B{"DoH ALPN (tls.alpn_protocols)"}
  B -->|"Includes h2 / http/1.1 (or omitted)"| C["TCP Stream Endpoint (H2 / HTTP/1.1)"]
  B -->|"Includes h3"| D["QUIC Endpoint (HTTP/3, TLS 1.3 only)"]
  C --> E["Shared Connection Admission (initial limit Q)"]
  D --> E
  E --> F["Shared Query Admission (query_concurrency = Q, default 512)"]
  F --> G["Query Pipeline (Rules / Cache / Upstreams)"]
```

---

## Field reference

### `listeners[*]`

| Field | Type | Required | Default / Range | Description |
| --- | --- | --- | --- | --- |
| `name` | `string` | Yes | Non-empty, globally unique | Listener name, used in logs and `listener` rule matching |
| `protocol` | `string` | Yes | `udp` / `tcp` / `dot` / `doh` / `doq` | Listener protocol |
| `address` | `string` | Yes | IPv4 / IPv6 literal | Bind IP address (such as `0.0.0.0`, `127.0.0.1`, `::`); hostnames not allowed |
| `port` | `integer` | Yes | `0~65535` | Listening port; `0` requests an OS-assigned port reported in startup logs (TCP and UDP endpoints in mixed DoH get separate ports) |
| `tls` | `object \| null` | Conditional | — | Required for `dot` / `doh` / `doq`; must be omitted or `null` for `udp` / `tcp` |
| `worker_count` | `integer \| null` | No | `1~256`; protocol default (see below) | Per-listener I/O parallelism base; increasing this does not increase `query_concurrency` |
| `query_concurrency` | `integer \| null` | No | `1~262144`; default `512` | Hard foreground DNS query limit shared across all workers and enabled transports of this listener |

Default `worker_count` when omitted:

| Listener type | Default `worker_count` | Notes |
| --- | --- | --- |
| `udp` | `1` | `W=1` handles socket I/O inline; `W>1` prefers reuseport shards on Linux/FreeBSD, or adds a dedicated socket I/O thread |
| `tcp` / `dot` / `doq` / `h3`-only `doh` | `2` | A single QUIC connection always stays on one owner thread |
| `doh` stream (`h2` / `http/1.1`) | `4` | For mixed `doh` (stream + `h3`), stream defaults to `4` and `h3` defaults to `2` when omitted; an explicit value overrides both |

### `listeners[*].tls`

| Field | Type | Required | Default / Allowed | Description |
| --- | --- | --- | --- | --- |
| `cert_file` | `string` | Yes | Non-empty path | Server certificate file path (PEM) |
| `key_file` | `string` | Yes | Non-empty path | Server private key file path (PEM) |
| `min_version` | `string \| null` | No | `"1.2"` / `"1.3"` | Minimum accepted TLS version. `dot` and `doh` stream default to TLS 1.2; `doq` and `h3`-only `doh` always use TLS 1.3 (omit or set `"1.3"`) |
| `alpn_protocols` | `string[] \| null` | No | Non-empty array (1–255 bytes each) | Advertised application protocols. `doh` defaults to `["h2", "http/1.1"]`; `doq` accepts only `doq` (usually omitted); `dot` usually omitted |

> Listener `min_version` controls the minimum accepted TLS version, while `alpn_protocols` controls application protocol negotiation. For `doh`, `alpn_protocols` also determines whether TCP stream DoH, QUIC DoH/3, or both are enabled. Listener TLS does not support mTLS.

---

## Common protocol examples

The examples below use standard production ports (for non-root testing, change `address` to `"127.0.0.1"` and ports to `5353` / `8853` / `8443`; encrypted protocols require valid PEM certificate and key files):

<!-- tabs:start -->

#### **UDP**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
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

#### **TCP**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "tcp-main",
      "protocol": "tcp",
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

#### **DoT**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "dot-main",
      "protocol": "dot",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2"
      }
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

#### **DoH (HTTP/2 + HTTP/1.1)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doh-main",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2",
        "alpn_protocols": ["h2", "http/1.1"]
      }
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

#### **DoH (HTTP/3 only)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doh-h3-main",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.3",
        "alpn_protocols": ["h3"]
      }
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

#### **DoH (HTTP/3 + HTTP/2 + HTTP/1.1)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doh-mixed",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2",
        "alpn_protocols": ["h3", "h2", "http/1.1"]
      }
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

#### **DoQ**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doq-main",
      "protocol": "doq",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem"
      }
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

#### **Multi-protocol (all protocols)**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-main",
      "protocol": "udp",
      "address": "0.0.0.0",
      "port": 53
    },
    {
      "name": "tcp-main",
      "protocol": "tcp",
      "address": "0.0.0.0",
      "port": 53
    },
    {
      "name": "dot-main",
      "protocol": "dot",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2"
      }
    },
    {
      "name": "doq-main",
      "protocol": "doq",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem"
      }
    },
    {
      "name": "doh-main",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "alpn_protocols": ["h3", "h2", "http/1.1"]
      }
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

<!-- tabs:end -->

---

## Advanced details and capacity tuning

### Behavior and bind conflict rules

- `listeners` must be an array with at least one listener, and every `name` must be globally unique.
- `address` accepts only IPv4/IPv6 literals, not hostnames.
- `udp` / `tcp` do not accept `tls` (must be omitted or `null`). `dot` / `doh` / `doq` require `tls` with both `tls.cert_file` and `tls.key_file`.
- `doq` and `h3`-only `doh` listeners always use TLS 1.3; `tls.min_version` may only be omitted or set to `"1.3"`.
- Servers resume TLS sessions through stateless session tickets and retain no session-ID cache from past connections. Clients that do not use tickets can still complete a full handshake.
- Bind conflicts are checked by transport family:
  - **TCP family**: `tcp` / `dot` / `doh` (stream) and `global.metrics` cannot listen on overlapping `address:port` bindings.
  - **UDP family**: `udp` / `doh` (H3) / `doq` cannot listen on overlapping `address:port` bindings.
  - A single `doh` listener may bind both TCP and UDP depending on `tls.alpn_protocols`.
  - Wildcard addresses (`0.0.0.0` / `::`) overlap with specific addresses on the same port; IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is normalized to IPv4 for conflict checks. `port: 0` requests an OS-assigned port and skips static conflict checks.

### Protocol details

- **`udp`**: Standard DNS over UDP. Does not accept `tls`.
- **`tcp`**: Standard DNS over TCP (2-byte length prefix). Connections can be reused across requests. Does not accept `tls`.
- **`dot`**: DNS over TLS (RFC 7858). Defaults to TLS 1.2 minimum; `tls.alpn_protocols` is usually omitted.
- **`doh`**: DNS over HTTPS (RFC 8484):
  - Uses `/dns-query`: GET via `/dns-query?dns=<base64url-no-pad>` and POST with `Content-Type: application/dns-message`.
  - Invalid DNS requests receive HTTP `400`; resource exhaustion may return `503` or close the connection. Clients should treat these as query failures.
  - Common `tls.alpn_protocols` settings:
    - Omitted or `["h2", "http/1.1"]`: TCP only, preferring HTTP/2 with HTTP/1.1 fallback.
    - `["h2"]`: HTTP/2 only; HTTP/1.1-only clients are disconnected.
    - `["h3"]`: DoH/3 over QUIC only (TLS 1.3 required).
    - `["h3", "h2", "http/1.1"]`: Both HTTP/3 and TCP DoH; TCP negotiates only `h2` / `http/1.1` in list order (`h3` does not participate in TCP negotiation).
- **`doq`**: DNS over QUIC (RFC 9250). Always uses TLS 1.3 and fixed `doq` ALPN:
  - Opens client bidirectional streams only; each stream accepts one complete length-prefixed DNS query processed after FIN. Extra or truncated data is rejected.
  - A client stream reset cancels the query and stops response transmission.

### Diagnosing concurrency limits

Start with the defaults. Each listener shares its `query_concurrency` (`512` by default) across all workers and enabled transports. For example, if a mixed DoH listener has 400 H2 queries in flight, at most 112 more queries can run concurrently. Cache hits, local rule replies, and `continue` actions (which retain the original slot) all use a query slot. Connection admission uses a separate shared limit per listener (initially equal to `query_concurrency`).

| Symptom | What to check |
| --- | --- |
| New connections fail with few active queries | Check idle connections and TLS handshakes. Connection slots are separate from query slots and stay occupied while connections remain open. |
| H2, H3 or DoQ connections close | Check stream and QUIC resource rejections under `connections.runtime` in `/stats`. Slow uploads and streams waiting to send or be acknowledged also occupy shared stream slots. |
| Forwarding slows down while local replies work | Check [upstream](/en/configuration/upstreams.md) rejections and timeouts. Raising listener limits does not increase upstream capacity. |
| CPU load concentrates on a few threads | Adjust only `worker_count` under comparable load and compare throughput, latency and CPU. A single QUIC connection stays on one thread. |

Compare counter deltas over the same interval using [monitoring](/en/configuration/metrics.md). Change one setting at a time and re-measure after restarting.

---

## Common errors

- **Missing `tls` or certificate fields**: `dot` / `doh` / `doq` without `tls`, or missing `cert_file` / `key_file`.
- **Unexpected `tls` on plain protocols**: Setting a non-null `tls` object on `udp` / `tcp`.
- **Invalid TLS version**: Setting listener `min_version` to `"1.0"` / `"1.1"`, or setting `"1.2"` on `doq` or `h3`-only `doh`.
- **Invalid ALPN list**: Setting `tls.alpn_protocols` to an empty array `[]`, or using values other than `http/1.1` / `h2` / `h3` for `doh`.
- **Duplicate names**: Multiple `listeners[*].name` entries share the same value.
- **Hostname as address**: `listeners[*].address` accepts only IPv4/IPv6 literals.
- **Port conflict**: Overlapping `address:port` bindings within the same transport family (including `global.metrics` on TCP).
