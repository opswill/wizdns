#### Resources (resources)

`resources` loads external domain/IP/Zone data for reuse in rule matching and response construction.

Supported source types:

- `inline`: Inline data
- `local`: Local files
- `remote`: Remote HTTP/HTTPS URLs

Supported formats:

- `hosts`: `/etc/hosts` style (`IP domain [aliases...]`).
- `domain_list`: One domain per line, with regex lines supported.
- `addr_list`: IP/CIDR lists (IPv4, IPv6, CIDR).
- `sing_box`: sing-box SRS binary rule sets, preserving nested AND/OR and negation semantics. Explicitly empty IP sets do not become unconditional matches. Loading rejects varints exceeding 64 bits or 10 bytes, incomplete compact index trees, decompressed content after the declared rules, and invalid zlib Adler-32 checksums.
- `adguard`: AdGuard DNS rule format.
- `zone_file`: Zone files; `$ORIGIN` and `$TTL` each accept one argument and reject extras. TXT preserves quoted whitespace, supports backslash escapes and three-digit decimal byte escapes, and concatenates text segments in order. Both `$TTL` and record TTLs accept 0–2147483647 seconds.

Names are parsed after file tokenization. In `hosts`, `zone_file` and `domain_list`, `a\.b.test` and `a\046b.test` are equivalent. Escape delimiters numerically, for example `\032` for a space. Relative zone names must have complete escapes before `$ORIGIN` is appended.

- In `domain_list`, only an unescaped leading `*.` denotes a wildcard. Both `a\*.test` and `a\042.test` match the literal name `a*.test`.
- AdGuard supports escaped labels in wildcard rules. For example, `||*.a\.b.test^` matches `x.a\.b.test` and excludes `x.a.b.test`. The compact index reserves asterisks for wildcards and skips non-regex rules with escaped asterisks. Use a regex for a literal asterisk.
- SRS v1–v5 uses the binary indexes directly and checks suffixes at label boundaries. No automatic IDNA conversion occurs. Use the Punycode spelling sent by the client, such as `xn--fiq228c.test`. Raw UTF-8 bytes for `中文.test` produce the matching text `\228\184\173\230\150\135.test`, which does not match a Unicode string stored verbatim in SRS.

Unsupported SRS conditions (such as network cost state) remain indeterminate after negation and do not become matches. A definite matching OR branch or nonmatching AND branch can still determine the result; a final indeterminate result is treated as a resource miss.

---

#### 1. Behavior

- `resources` is optional; omission does not prevent startup.
- `resources[*].name` must be globally unique.
- `type` must match `source`:
	- `inline` → `source.data`
	- `local` → `source.path`
	- `remote` → `source.url`
- `remote` supports only `http://` / `https://`.
- With `auto_reload=true`, local resources periodically check file changes and reload automatically.
- Local files, remote response bodies and remote cache files are limited to 256 MiB; larger content is rejected.
- Downloads support absolute and relative HTTP/HTTPS redirects. Relative paths resolve against the original URL, without an additional 256-byte path limit, but still subject to HTTP response header limits.
- If a remote resource has cached data on initial load, startup uses it while fetching fresh content asynchronously in the background.
- Downloaded data updates the disk cache only after successful parsing and index construction. Invalid content preserves the old snapshot and cache. Cache updates invalidate old conditional-request metadata before replacing content; if invalidation fails, old content is retained. If subsequent metadata writing fails, the next download sends no old ETag/Last-Modified values.
- Disk caches are isolated by the full resource name and URL. Filename prefix replacement or truncation does not affect isolation. A cache miss requires downloading the resource.
- `remote.source.proxy` supports SOCKS5. Username and password must both be present or both absent, each encoding to 1–255 UTF-8 bytes.
- Proxy hostnames in `remote.source.proxy.address` are resolved through `bootstrap_upstream`, or the first `upstream.server` without `proxy` if not configured.

Loaded resources stay in memory for queries. After editing local files or updating remote content, wait for a successful automatic reload or restart WizDNS before rules can use the new data.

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
				"name": "ali-udp-v4",
				"protocol": "udp",
				"address": "223.5.5.5",
				"port": 53
			}
		}
	],
	"rules": [
		{
			"name": "block-ad-domains",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["ad-domains"]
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
		}
	],
	"resources": [
		{
			"name": "ad-domains",
			"type": "remote",
			"format": "domain_list",
			"source": {
				"url": "https://example.com/ad-domains.txt",
				"update_interval": "24h",
				"cache_path": ".cache/resources",
				"timeout": "30s",
				"retry": 3,
				"proxy": {
					"address": "127.0.0.1",
					"port": 1080
				}
			}
		}
	]
}
```

---

#### 3. `resources[*]` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | Yes | Globally unique resource name, referenced by rules |
| `type` | `string` | Yes | `inline` / `local` / `remote` |
| `format` | `string` | Yes | `hosts` / `domain_list` / `addr_list` / `sing_box` / `adguard` / `zone_file` |
| `source` | `object` | Yes | Source settings, depending on `type` |

---

#### 4. `source` fields

##### 1) `type = inline`

| Field | Type | Required | Description |
|---|---|---|---|
| `data` | `string[]` | Yes | Inline data lines, interpreted according to `format` |

##### 2) `type = local`

| Field | Type | Required | Description |
|---|---|---|---|
| `path` | `string` | Yes | Local file path |
| `auto_reload` | `boolean` | No | Enable automatic reload; default `false` |
| `watch_interval` | `string \| null` | No | File polling interval (`5s`/`1m`/`1h`/`1d`); default `60s` |

##### 3) `type = remote`

| Field | Type | Required | Description |
|---|---|---|---|
| `url` | `string` | Yes | Remote HTTP/HTTPS URL |
| `update_interval` | `string \| 0` | No | Automatic update interval (`5s`/`1m`/`1h`/`1d`); default `1d`; `0` disables automatic updates |
| `cache_path` | `string \| null` | No | Local cache directory (strongly recommended) |
| `timeout` | `string \| null` | No | Download timeout; default `30s`, supports `s/m` |
| `retry` | `integer` | No | Additional retries after recoverable initial download failures; default `0`. Out-of-memory, permanent HTTP 4xx, 429, invalid responses (including chunked encoding) and oversized responses are not retried. Backoff is capped by the download `timeout` and an internal 5-minute limit. `0` means one attempt only |
| `proxy` | `object \| null` | No | SOCKS5 proxy specific to this remote resource |

After a remote update is successfully activated and cached on disk, old `.cache` and `.meta` files no longer referenced by the current configuration are removed from that directory. Caches for all currently configured resources are retained. Startup waits for all resources to register before cleanup. Download, parse or cache write failures do not trigger cleanup. Ordinary files are not removed as caches, but do not store unrelated files with cache-style names there. Instances using different configurations should have separate cache directories to avoid deleting each other's caches.

##### 4) `proxy` for `type = remote`

| Field | Type | Required | Description |
|---|---|---|---|
| `address` | `string` | Yes | SOCKS5 address: IPv4/IPv6 or hostname |
| `port` | `integer` | Yes | SOCKS5 port |
| `username` | `string \| null` | No | Username, paired with `password` |
| `password` | `string \| null` | No | Password, paired with `username` |

---

#### 5. Referencing resources in rules

Rules can reference `resources[*].name` in these match conditions (all are string arrays):

- `rules[*].request[*].match.qname.resource`
- `rules[*].request[*].match.source_addr.resource`
- `rules[*].response[*].match.answer.name.resource` (also for `authority` / `additional`)
- `rules[*].response[*].match.answer.rdata.addr.resource` (also for `authority` / `additional`)
- `rules[*].response[*].match.answer.rdata.domain.resource` (also for `authority` / `additional`)

A `reply` action can also use `reply.resource` (a string) to generate a response from a resource.

> `reply.resource` currently supports only `hosts` and `zone_file`. See the [reply action](/en/configuration/rules/actions.md#3-reply) for supported Zone RR types.

Example (`qname.resource`):

```json
{
	"name": "match-ad-domains",
	"request": [
		{
			"match": {
				"qname": {
					"resource": ["ad-domains"]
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
}
```

---

#### 6. Complete examples

<!-- tabs:start -->

#### **inline + domain_list**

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
	],
	"resources": [
		{
			"name": "custom-domains",
			"type": "inline",
			"format": "domain_list",
			"source": {
				"data": [
					"example.com",
					"internal.local",
					"/^ad[0-9]+\\./"
				]
			}
		}
	],
	"rules": [
		{
			"name": "match-custom-domains",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["custom-domains"]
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
		}
	]
}
```

#### **inline + addr_list**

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
	],
	"resources": [
		{
			"name": "office-subnets",
			"type": "inline",
			"format": "addr_list",
			"source": {
				"data": [
					"192.168.10.0/24",
					"10.20.0.0/16"
				]
			}
		}
	],
	"rules": [
		{
			"name": "match-office-source-addr",
			"request": [
				{
					"match": {
						"source_addr": {
							"resource": ["office-subnets"]
						}
					},
					"actions": [
						{
							"forward": {
								"upstream": "ali-udp-v4"
							}
						}
					]
				}
			]
		}
	]
}
```

#### **remote + socks5 proxy**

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
				"name": "bootstrap",
				"protocol": "udp",
				"address": "223.5.5.5",
				"port": 53
			}
		}
	],
	"resources": [
		{
			"name": "remote-via-proxy",
			"type": "remote",
			"format": "domain_list",
			"source": {
				"url": "https://example.com/domains.txt",
				"cache_path": ".cache/resources",
				"timeout": "30s",
				"retry": 2,
				"proxy": {
					"address": "proxy.local",
					"port": 1080,
					"username": "user",
					"password": "pass"
				}
			}
		}
	]
}
```

#### **inline + hosts**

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
	],
	"resources": [
		{
			"name": "inline-hosts",
			"type": "inline",
			"format": "hosts",
			"source": {
				"data": [
					"1.2.3.4 ads.example.com",
					"5.6.7.8 mirror.example.com"
				]
			}
		}
	],
	"rules": [
		{
			"name": "reply-from-inline-hosts",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["inline-hosts"]
						}
					},
					"actions": [
						{
							"reply": {
								"rcode": "NOERROR",
								"resource": "inline-hosts"
							}
						}
					]
				}
			]
		}
	]
}
```

#### **inline + zone_file**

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
	],
	"resources": [
		{
			"name": "inline-zone",
			"type": "inline",
			"format": "zone_file",
			"source": {
				"data": [
					"$ORIGIN example.com.",
					"$TTL 300",
					"@ IN SOA ns1.example.com. admin.example.com. 1 3600 600 604800 300",
					"@ IN NS ns1.example.com.",
					"api IN A 10.10.10.10"
				]
			}
		}
	],
	"rules": [
		{
			"name": "reply-from-inline-zone",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["inline-zone"]
						}
					},
					"actions": [
						{
							"reply": {
								"rcode": "NOERROR",
								"resource": "inline-zone"
							}
						}
					]
				}
			]
		}
	]
}
```

#### **local + hosts**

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
	],
	"resources": [
		{
			"name": "local-hosts",
			"type": "local",
			"format": "hosts",
			"source": {
				"path": "/etc/hosts",
				"auto_reload": true,
				"watch_interval": "5m"
			}
		}
	],
	"rules": [
		{
			"name": "reply-from-local-hosts",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["local-hosts"]
						}
					},
					"actions": [
						{
							"reply": {
								"rcode": "NOERROR",
								"resource": "local-hosts"
							}
						}
					]
				}
			]
		}
	]
}
```

#### **local + zone_file**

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
	],
	"resources": [
		{
			"name": "local-zone",
			"type": "local",
			"format": "zone_file",
			"source": {
				"path": "zones/example.zone",
				"auto_reload": true,
				"watch_interval": "1m"
			}
		}
	],
	"rules": [
		{
			"name": "reply-from-local-zone",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["local-zone"]
						}
					},
					"actions": [
						{
							"reply": {
								"rcode": "NOERROR",
								"resource": "local-zone"
							}
						}
					]
				}
			]
		}
	]
}
```

#### **remote + sing_box**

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
	],
	"resources": [
		{
			"name": "remote-srs",
			"type": "remote",
			"format": "sing_box",
			"source": {
				"url": "https://example.com/geosite.srs",
				"update_interval": "24h",
				"cache_path": ".cache/resources",
				"timeout": "30s",
				"retry": 3
			}
		}
	],
	"rules": [
		{
			"name": "block-remote-srs",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["remote-srs"]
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
		}
	]
}
```

#### **remote + adguard**

Ordinary domain rules are case-insensitive. A trailing `|` preserves the end anchor: `|example.com|` does not match `example.com.evil`. Exception rules and `$important` rules use the same anchor semantics.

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
	],
	"resources": [
		{
			"name": "adguard-main",
			"type": "remote",
			"format": "adguard",
			"source": {
				"url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
				"update_interval": "24h",
				"cache_path": ".cache/resources",
				"timeout": "30s",
				"retry": 3
			}
		}
	],
	"rules": [
		{
			"name": "block-adguard-main",
			"request": [
				{
					"match": {
						"qname": {
							"resource": ["adguard-main"]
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
		}
	]
}
```

<!-- tabs:end -->
