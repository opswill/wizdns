#### Listeners (listeners)

`listeners` defines the entry points where WizDNS serves DNS requests.

Supported protocols are listed below. `port` must be explicit; listed ports are only conventional values:

| Protocol | Common port | TLS required | Description |
|---|---|---|---|
| `udp` | 53 | No | DNS over UDP |
| `tcp` | 53 | No | DNS over TCP |
| `dot` | 853 | Yes | DNS over TLS |
| `doh` | 443 | Yes | DNS over HTTPS; `tls.alpn_protocols` selects HTTP/1.1, HTTP/2 and HTTP/3 |
| `doq` | 853 | Yes | DNS over QUIC |

---

#### 1. Behavior

- `listeners` must be an array with at least one listener.
- `name` must be globally unique, for logs and troubleshooting.
- `address` accepts only IPv4/IPv6 literals, not hostnames.
- `dot` / `doh` / `doq` require `tls`.
- `dot` / `doh` / `doq` require both `tls.cert_file` and `tls.key_file`.
- Bind conflicts are checked by transport family:
	- TCP: `tcp` / `dot` / `doh(stream)` cannot listen on the same `address:port`
	- UDP: `udp` / `doh(h3)` / `doq` cannot listen on the same `address:port`
	- One `doh` listener may use both TCP and UDP according to `tls.alpn_protocols`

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
			"name": "doh-main",
			"protocol": "doh",
			"address": "0.0.0.0",
			"port": 443,
			"tls": {
				"cert_file": "certs/fullchain.pem",
				"key_file": "certs/privkey.pem",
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

---

#### 3. `listeners[*]` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | Yes | Globally unique listener name, used in logs |
| `protocol` | `string` | Yes | `udp` / `tcp` / `dot` / `doh` / `doq` |
| `address` | `string` | Yes | Bind IP address (IPv4/IPv6 literals only) |
| `port` | `integer` | Yes | Port (0~65535); 0 requests an OS-assigned port, reported in startup logs. DoH with both TCP/UDP gets separate assignments |
| `tls` | `object \| null` | Conditional | Required for `dot` / `doh` / `doq` |
| `worker_count` | `integer` | No | Per-listener I/O parallelism base, range `1~256`; when omitted, defaults by transport: UDP=`1`, TCP/DoT/DoQ/DoH3=`2`, DoH stream (H1/H2)=`4` (mixed DoH defaults to `4` for stream and `2` for H3) |
| `query_concurrency` | `integer` | No | Hard foreground DNS query limit shared by all workers and enabled transports, range `1~262144`, default `512` |

---

#### 4. `tls` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `cert_file` | `string` | Yes | Server certificate file path (PEM). |
| `key_file` | `string` | Yes | Server private key file path (PEM). |
| `min_version` | `string \| null` | No | Minimum accepted TLS version. `dot` defaults to TLS 1.2; `doq` uses TLS 1.3; the `doh` stream path defaults to TLS 1.2 and its H3 path always uses TLS 1.3. |
| `alpn_protocols` | `string[] \| null` | No | Supported application protocols. For `doh`, selects HTTP versions: TCP negotiates `http/1.1` / `h2` in list order, while QUIC negotiates `h3` separately. `doq` negotiation is fixed by the implementation; `dot` usually needs no setting. |

> Listener `min_version` controls the minimum TLS version, while `alpn_protocols` controls application protocol negotiation. For `doh`, ALPN also enables stream DoH, DoH/3 or both. Listener TLS does not support mTLS.

Servers resume TLS sessions through stateless session tickets and retain no session-ID cache from past connections. Clients that do not use tickets can still complete a full handshake.

---

#### 5. Protocol differences and capacity

##### 1) `udp`

- Standard DNS over UDP.
- Does not use `tls`.

##### 2) `tcp`

- Standard DNS over TCP (2-byte length prefix).
- Connections can be reused for multiple requests.
- Does not use `tls`.

##### 3) `dot`

- DNS over TLS (RFC 7858).
- Requires `tls.cert_file` and `tls.key_file`.
- TLS listener, with TLS 1.2 minimum by default unless `min_version` is explicitly set.
- `tls.alpn_protocols` is optional and usually omitted.

##### 4) `doh`

- DNS over HTTPS (RFC 8484).
- Requires `tls.cert_file` and `tls.key_file`.
- Uses the `/dns-query` request path:
	- GET: `/dns-query?dns=<base64url-no-pad>`
	- POST: `Content-Type: application/dns-message`
- Invalid DNS requests receive HTTP `400`; resource exhaustion may return `503` or close the connection. Clients should treat these as query failures.
- `tls.alpn_protocols` selects the HTTP versions served:
	- Omitted: enables `h2` + `http/1.1`
	- Including `http/1.1` / `h2` enables DoH over TCP
	- Including `h3` enables HTTP/3 over QUIC
	- TCP negotiates only the listed `h2` / `http/1.1` values in order; `h3` does not participate. Clients select TCP or QUIC separately; list order does not imply automatic switching between transports.
- Common settings:
	- `["h2", "http/1.1"]`: Prefer HTTP/2, with HTTP/1.1 compatibility
	- `["h2"]` serves HTTP/2 only. HTTP/1.1-only clients are disconnected. Add `http/1.1` to the same TCP listener to accept them. A separate H3 listener can stay in place.
	- `["h3"]`: DoH/3 only
	- `["h3", "h2", "http/1.1"]`: HTTP/3 and DoH over TCP, preferring HTTP/2 on TCP

##### 5) `doq`

- DNS over QUIC (RFC 9250).
- Requires `tls.cert_file` and `tls.key_file`.
- QUIC always uses TLS 1.3; ALPN is fixed to `doq` by the implementation, so `tls.alpn_protocols` is unnecessary.
- Each stream accepts one complete length-prefixed DNS query, processed after FIN. Extra or truncated data is rejected.
- A client stream reset cancels the query and stops its response transmission.

##### 6) Concurrency limits and overload

- `query_concurrency` is shared by all workers and enabled transports of one configured listener. Mixed DoH H1/H2/H3 uses one budget. Cache hits, local rule replies and forwarding all count; continue retains its slot, while background refresh has its own budget.
- Connection storage has a separate shared budget, initially Q slots. Queued connections, TLS handshakes and idle reusable connections retain a slot until final destruction. Mixed DoH TCP and H3 share this connection budget; completing a query keeps its connection slot. Stream ingress and H1/H2 handoff queues use shared storage rather than per-worker slices.
- Receiving, querying and sending H2 streams share bounded storage across the listener. Slow uploads or response backpressure can exhaust storage and close affected connections before active queries reach Q. Inspect `wizdns_listener_runtime_h2_stream_capacity`, `wizdns_listener_runtime_h2_stream_used` and `wizdns_listener_runtime_h2_stream_rejected_total` to identify this pressure.
- DoQ/H3 request streams share bounded listener storage from opening and receive through queries, send/ACK waits and close cleanup. Each connection does not receive its own Q slots. Exhaustion closes the connection that triggers it while other connections can progress. Inspect `wizdns_listener_runtime_quic_stream_capacity`, `wizdns_listener_runtime_quic_stream_used` and `wizdns_listener_runtime_quic_stream_rejected_total`; query Q is counted independently.
- DoQ/H3 `ngtcp2` / `nghttp3` native allocations also share a listener byte ceiling: 20 MiB plus 128 KiB per stable stream record (2Q records). This allowance is neither preallocated nor multiplied by workers or connections. Control packets, handshakes or retransmission may exhaust it before query Q is full, failing connection creation or closing the affected connection. The `quic_native_*` metrics identify this pressure; the allowance excludes TLS and total process memory.
- QUIC out-of-order stream ID history also uses bounded listener-wide storage. Ranges with unfilled gaps remain after requests finish and are released when gaps fill or connections end. Exhaustion closes the connection that triggers it. Inspect `wizdns_listener_runtime_quic_id_range_capacity`, `wizdns_listener_runtime_quic_id_range_used` and `wizdns_listener_runtime_quic_id_range_rejected_total`; active stream slots and query Q are counted separately.
- `worker_count` controls stream listener processing parallelism. TCP/DoT and DoH stream each use W pollers plus one accept thread (DoH stream performs TLS ALPN routing and drives HTTP/1.1 and HTTP/2 connections in-place on the same W poller threads, omitting protocol state for disabled HTTP versions). When `worker_count` is omitted, DoH stream defaults to W=4 (5 threads total), while H3 in mixed DoH independently defaults to W=2 (3 threads); an explicit `worker_count` overrides both.
- UDP defaults to `worker_count = 1`, handling socket I/O and queries on one thread. With `W > 1`, platforms with kernel UDP `SO_REUSEPORT` 4-tuple hash load balancing (Linux, FreeBSD) bind one `SO_REUSEPORT` socket per worker inline (W threads total, zero cross-thread handoffs), while macOS/Windows distribute datagrams round-robin across W query owners plus one socket thread (W+1 threads total). Queued queries count toward shared Q, and responses leave through the receiving socket.
- DoH3 and DoQ each use W connection owners. A connection keeps the same owner for Initials, retransmissions, Retry follow-ups, all CIDs and streams. At W=1, connection processing shares the socket thread; W>1 uses W connection threads plus one socket I/O thread. Owners share query Q, connection storage and stream storage without dividing capacity by W. Send snapshots have a separate shared bound. W does not guarantee parallel processing within one connection or linear throughput gains.
- New connections or requests may be rejected when capacity is exhausted. Use listener rejection counters in `/metrics` and `/stats` to decide whether to adjust capacity.
- Inbound capacity and per-upstream query budgets are independent. Increasing listener capacity does not automatically increase upstream concurrency.

##### 7) Tuning `worker_count` and `query_concurrency`

`worker_count` selects processing parallelism; `query_concurrency` independently limits foreground queries in flight. W may exceed Q; neither value is silently adjusted.

- `worker_count` controls I/O parallelism: higher values allow more threads to handle requests concurrently.
- `query_concurrency` limits queries being processed concurrently; additional requests are rejected.

> Listener admission limits the foreground work it can generate, but does not configure or increase the independent upstream budget. All listeners, group subqueries and refresh share each target server’s `query_concurrency`; one group race query may occupy slots on several servers.

**Suggested settings**

| Machine size | CPU | Memory | `worker_count` | `query_concurrency` | Use case |
|---|---|---|---|---|---|
| **Small** | 1~2 cores | 256MB~512MB | `1` | `128~256` | Home gateway, NAS, software router; fewer than 50 clients |
| **Medium** | 2~4 cores | 1GB~4GB | `2` | `512~1024` | Internal DNS or self-hosted VPS; tens to hundreds of clients |
| **Large** | 4~8+ cores | 4GB~16GB+ | `4~8` | `1024~4096` | Public DNS or busy gateway; hundreds to thousands of clients |

**Tuning method**

- Set `worker_count` according to CPU cores, generally no higher than the core count, then set `query_concurrency` for the load.
- Inspect `wizdns_listener_runtime_rejected_connections_total`, `wizdns_listener_runtime_rejected_ingress_queue_total` and `wizdns_listener_runtime_rejected_result_queue_total` in `/metrics` to distinguish connection, request admission and response delivery pressure.
- If CPU is idle but latency is high, check upstream budget rejections, latency and timeouts to investigate upstreams and networking before increasing listener capacity.
- More workers add threads and scheduling overhead. Assess benefits using throughput, latency and CPU usage under real load.
- Threads and query budgets add up across listeners. Count threads using the enabled transport topology.

---

#### 6. Complete examples

<!-- tabs:start -->

#### **udp**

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

#### **tcp**

```json
{
	"$schema": "./config.schema.json",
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

#### **dot**

```json
{
	"$schema": "./config.schema.json",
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

#### **doh**

```json
{
	"$schema": "./config.schema.json",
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

#### **doh (h3 only)**

```json
{
	"$schema": "./config.schema.json",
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

#### **doq**

```json
{
	"$schema": "./config.schema.json",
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

<!-- tabs:end -->

---

#### 7. Common errors

- **Missing TLS**: `dot` / `doh` / `doq` without `tls`.
- **Missing certificate fields**: `dot` / `doh` / `doq` without `cert_file` or `key_file` fails validation.
- **Duplicate names**: Multiple `listeners[*].name` fields use the same value.
- **Hostname as address**: `listeners.address` accepts only IP literals.
- **Port conflict**: Multiple listeners in the same transport family use the same `address:port`.
