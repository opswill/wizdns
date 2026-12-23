#### Upstreams (upstreams)

`upstreams` defines two kinds of upstream DNS targets:

- `server`: One upstream server
- `group`: Multiple upstream servers scheduled by a strategy

Supported upstream protocols:

- `udp`
- `tcp`
- `dot` (DNS over TLS)
- `doh` (DNS over HTTPS; `tls.alpn_protocols` lists acceptable HTTP/1.1, HTTP/2 and HTTP/3 versions in preference order. The next candidate is tried only for unsupported protocols or ALPN negotiation mismatches)
- `doq` (DNS over QUIC)

---

#### 1. Behavior

- `upstreams` must be an array containing at least one direct `server` without `proxy`, for resolving proxy hostnames.
- Optional `default_upstream` selects the default target when no rule matches or `rules[]` is absent; it may reference a `server` or `group`.
- Optional `bootstrap_upstream` resolves SOCKS5 control-plane hostnames (`server.proxy.address` and proxy-returned UDP relay names). It must reference a direct `server` without `proxy`, never a `group`.
- Without `bootstrap_upstream`, WizDNS uses the first direct `server` without `proxy`. Without `default_upstream`, it uses the bootstrap upstream.
- Every upstream `name` (`server`/`group`) must be globally unique.
- `upstreams[*].server.address` accepts only IPv4/IPv6 addresses, not hostnames. For TLS upstreams, explicitly setting `server.tls.server_name` is recommended.
- Proxy `username` and `password` must both be present or both absent; each must encode to 1–255 UTF-8 bytes.
- `group.members` requires at least 2 distinct members, referencing defined upstream servers, and cannot reference itself.

> For TLS upstreams, put an IP in `address` and explicitly set the SNI hostname in `server.tls.server_name`.

Certificate chain and server identity verification are enabled by default. If `server_name` is set, its DNS name or IP is verified; otherwise the IP in `address` is verified. IP addresses are not sent as SNI. `insecure_skip_verify: true` explicitly disables certificate verification.

DoH `Host`/`:authority` uses `server.tls.server_name`, or `address` if unset. IPv6 receives brackets automatically, and non-default HTTPS ports are appended, for example `[2001:db8::1]:8443`.

---

#### 2. Structure example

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
				"name": "default-upstream",
				"members": ["ali-udp", "cf-dot"],
				"strategy": "failover"
			}
		}
	],
	"default_upstream": "default-upstream",
	"bootstrap_upstream": "ali-udp"
}
```

---

#### 3. `upstreams[*].server` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | Yes | Globally unique upstream name |
| `protocol` | `string` | Yes | `udp` / `tcp` / `dot` / `doh` / `doq` |
| `address` | `string` | Yes | Upstream address (IPv4/IPv6 only) |
| `port` | `integer` | Yes | Upstream port (1~65535) |
| `tls` | `object \| null` | No | TLS settings for encrypted protocols; secure defaults are generated if omitted |
| `proxy` | `object \| null` | No | SOCKS5 proxy settings |
| `timeout` | `integer \| null` | No | Query timeout in milliseconds; default `3000` |
| `query_concurrency` | `integer` | No | Per-server query budget base, range `1~4096`, default `64` |

Common protocol ports:

- `udp` / `tcp`: `53`
- `dot` / `doq`: `853`
- `doh`: `443`

---

#### 4. `server.tls` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `server_name` | `string \| null` | No | Certificate identity; DNS names also supply SNI. If unset, verifies the IP identity of `address` |
| `ca_file` | `string \| null` | No | CA certificate file |
| `ca_path` | `string \| null` | No | CA certificate directory |
| `cert_file` | `string \| null` | No | Client certificate for mTLS; requires `key_file` |
| `key_file` | `string \| null` | No | Client private key for mTLS; requires `cert_file` |
| `insecure_skip_verify` | `boolean` | No | Skip certificate verification (testing only) |
| `min_version` | `string \| null` | No | Minimum outbound TLS version: `1.0` / `1.1` / `1.2` / `1.3`. `doq` requires TLS 1.3, as does `doh` with an exclusively `h3` ALPN list. |
| `alpn_protocols` | `string[] \| null` | No | Advertised application protocols and DoH HTTP version preference. For `doh`: `http/1.1` / `h2` / `h3`. Defaults to preferring `h2`, falling back to `http/1.1` during single-request protocol discovery. Initial concurrent queries may fail before the protocol is known; configure an upstream group for fault tolerance. |

When H2 or H3 is preferred and HTTP/1.1 is allowed, WizDNS prepares extra HTTP/1.1 drivers and TLS contexts at startup. After confirmed fallback, it opens parallel connections on demand when the original connections are busy. They share the same server `query_concurrency` limit. Use `["h2"]` to avoid these reservations when only H2 is needed.

When verification is enabled, connections and DoH protocol candidates for the same upstream server share a CA trust store. Each connection verifies its peer independently. Different servers have separate trust stores.

> Upstream `tls` is optional. Protocol-specific defaults enable certificate verification, require at least TLS 1.2 over TCP, and use TLS 1.3 for QUIC. `min_version` controls the TLS minimum; `alpn_protocols` controls ALPN/DoH preferences.

DoH accepts only valid DNS responses with HTTP `200`. Connection, timeout and response errors fail the query without automatically resending to the same server. Use a `failover` group for failover.

---

#### 5. `server.proxy` fields

SOCKS5 proxies can carry upstream traffic. UDP, DoQ and HTTP/3 require UDP ASSOCIATE support and permission for UDP relay traffic; TCP-only proxies cannot carry them.

| Field | Type | Required | Description |
|---|---|---|---|
| `address` | `string` | Yes | SOCKS5 address: IPv4/IPv6 or hostname |
| `port` | `integer` | Yes | SOCKS5 port |
| `username` | `string \| null` | No | Username, paired with `password` |
| `password` | `string \| null` | No | Password, paired with `username` |

Proxy and returned relay hostnames are resolved by `bootstrap_upstream`. Prefer an IP proxy address to reduce DNS dependencies during connection establishment. A UDP association's TCP control connection must remain open; losing it fails related in-flight queries.

#### 6. Per-upstream concurrency

`query_concurrency` limits concurrent queries to this upstream. Default `64`, maximum `4096`.

- This directly affects outbound throughput. New queries are rejected and counted as upstream busy when the budget or available connection capacity is exhausted. Excessive settings may overload the upstream or exhaust local connections / socket buffers.
- Each server has its own independent `query_concurrency`, shared by all listeners, group subqueries and background refresh targeting that server. Increasing listener W or Q does not increase this budget.

Upstream runtimes are prepared during service startup; initialization failure aborts startup and rolls back. Fixed driver/owner pools remain until shutdown. Idle connections may still close on protocol deadlines and reconnect on their existing owner. Local budget rejection does not penalize remote health or open the circuit.

DoQ/H3 `ngtcp2` / `nghttp3` native allocations share one server allowance across all drivers and DoH auto candidates: 20 MiB plus 128 KiB per stable protocol object (2U objects in production). It is not preallocated and does not enlarge query U. Control packets or outstanding protocol borrows may exhaust it before U is full, failing the query or connection as a local resource failure without penalizing remote health or replaying requests. `wizdns_upstream_quic_native_*` reports this allowance; TLS and response backing retain their separate ownership.

**Protocol differences**

Concurrency differs by protocol:

- `udp`: Reuses a fixed UDP socket pool sized from the query budget.
- `tcp` / `dot`: Reuses connections with query pipelining; WizDNS manages connection counts.
- `doh`: HTTP/2 and HTTP/3 multiplex concurrent queries; HTTP/1.1 handles queries serially per connection and generally needs more connections for the same load.
- `doq`: Uses concurrent QUIC streams; runtime manages connection reuse and counts.

Actual concurrency also depends on upstream stream limits and connection readiness. `query_concurrency` is a query budget, not a promise to open that many connections.

**Suggested settings**

| Machine size | `query_concurrency` | Use case |
|---|---|---|
| **Small** | `32~64` | Home gateway, few clients |
| **Medium** | `64~256` | Internal DNS, self-hosted VPS |
| **Large** | `256~4096` | Public DNS, busy gateway |

**Tuning method**

- Inspect `wizdns_upstream_budget_rejected_total` in `/metrics`. Sustained growth indicates insufficient query budget or available connection capacity; assess connection state and upstream load before raising `query_concurrency`.
- If `wizdns_upstream_timeout_total` and `wizdns_upstream_failures_total` also increase after raising it, check upstream capacity, networking and proxies; distribute load through a group if needed.
- For HTTP/1.1, watch local FD limits: more concurrency may require more connections. Monitor connection counts, FD usage and errors together.

#### 7. `upstreams[*].group` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | Yes | Globally unique group name |
| `members` | `string[]` | Yes | At least 2 distinct upstream server names |
| `strategy` | `string` | Yes | Scheduling strategy |

Supported `strategy` values:

- `failover`: Try members in order until one succeeds
- `round_robin`: Distribute requests in rotation
- `race`: Submit to members concurrently, use the first successful response, and cancel the remaining requests. Each child independently acquires its target server’s `query_concurrency` slot; member capacity does not derive another fanout limit, and the listener query still uses one slot.
- `random`: Select a random member
- `qname_hash`: Hash the query name to a consistent member
- `adaptive_score`: Select dynamically using historical success rates and latency
- `least_inflight`: Prefer the member with the fewest in-flight requests

If the local process runs out of memory, file descriptors, or socket buffers, `failover` ends the query and preserves the original error. If a server has reached its query limit, the group can still try the next member.

After `race` returns the first successful response, other members release their slots when they finish processing cancellation. An individual upstream can therefore record a budget rejection even when the client receives a successful response.

---

#### 8. Complete examples

<!-- tabs:start -->

#### **server (UDP)**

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
				"name": "cf-dot",
				"protocol": "dot",
				"address": "1.1.1.1",
				"port": 853,
				"tls": {
					"server_name": "cloudflare-dns.com",
					"ca_file": "certs/ca.pem",
					"min_version": "1.2",
					"insecure_skip_verify": false
				},
				"timeout": 4000
			}
		}
	]
}
```

#### **server (DoH)**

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

#### **server (DoH over HTTP/3)**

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
	"$schema": "./config.schema.json",
	"listeners": [
		{
			"name": "udp-main",
			"protocol": "udp",
			"address": "0.0.0.0",
			"port": 53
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

#### **group (multiple protocols + proxy + race)**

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
                    "alpn_protocols": [
                        "h2"
                    ]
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
                    "alpn_protocols": [
                        "h3"
                    ]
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
                "members": [
                    "google-doh",
                    "cloudflare-doh-h3",
                    "adguard-doq"
                ],
                "strategy": "race"
            }
        }
    ]
}
```

<!-- tabs:end -->

---

#### 9. Common errors

- **Duplicate names**: `server.name` and `group.name` cannot conflict.
- **Hostname as server address**: `server.address` accepts only IP addresses.
- **Unknown group member**: `group.members` references an undefined upstream.
- **Self-reference**: `group.members` cannot contain its own `group.name`.
- **Misspelled strategy**: `strategy` must be a supported value.
- **Incomplete proxy authentication**: Only `username` or only `password` is set.
- **TLS identity verification failure**: Check that `server_name` matches the certificate and the CA is trusted. Public DNS services usually require their service hostname explicitly.
- **Incompatible DoH protocol**: Check upstream HTTP version support and adjust `tls.alpn_protocols`.
