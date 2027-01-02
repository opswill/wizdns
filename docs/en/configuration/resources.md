# Resources (resources)

`resources` loads external domain, IP or Zone data for reuse in rule matching and `reply` response construction. Choose the data format first, then the source: use `domain_list` for routing or blocking by name, `hosts` for local address overrides, and `zone_file` for multiple DNS record types. A resource takes effect only after it is referenced in `rules` (see also [Examples](/en/examples.md)).

Supported source types (`type`):

- `inline`: Inline data embedded in configuration (`source.data`, best for quick tests or small lists)
- `local`: Local files with optional `auto_reload`
- `remote`: Remote HTTP/HTTPS URLs with disk caching, scheduled updates and optional SOCKS5 proxy

Supported formats (`format`):

| Format | Syntax and scope | Rule matching | `reply.resource` |
| --- | --- | --- | --- |
| `hosts` | `/etc/hosts` style (`IP domain [aliases...]`) | Domain / IP | Yes |
| `domain_list` | Plain-text domain list, one per line, supporting `*.` wildcards and `/regex/` | Domain | No |
| `addr_list` | IP/CIDR list (IPv4, IPv6, CIDR) | IP | No |
| `sing_box` | sing-box SRS v1–v5 binary rule sets (`domain` and `ip_cidr` rules) | Domain / IP | No |
| `adguard` | AdGuard DNS rules (`\|\|domain^`, `@@` exceptions, `$important`, `/regex/`, hosts and plain domains) | Domain | No |
| `zone_file` | RFC 1035 Zone files (parses 30+ RR types; `$TTL` / record TTL range `0~2147483647` s) | Domain / IP | Yes (9 common RR types) |

---

## Quick start

This configuration requires no root privileges, external files, or remote downloads. It uses an inline `hosts` resource to answer an internal name directly and an inline `domain_list` resource to block ad domains:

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
      "type": "inline",
      "format": "hosts",
      "source": {
        "data": [
          "10.0.0.10 app.internal"
        ]
      }
    },
    {
      "name": "blocked-domains",
      "type": "inline",
      "format": "domain_list",
      "source": {
        "data": [
          "ads.example.com",
          "/^ad[0-9]+\\./"
        ]
      }
    }
  ],
  "rules": [
    {
      "name": "reply-local-hosts",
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
    },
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
    }
  ]
}
```

Save as `config.json` and start WizDNS:

```sh
./wizdns -c config.json
```

Verify in another terminal:

```sh
dig @127.0.0.1 -p 5353 app.internal A
dig @127.0.0.1 -p 5353 ads.example.com A
dig @127.0.0.1 -p 5353 example.com A
```

Expected results:
- `app.internal` returns `NOERROR` with `10.0.0.10` (answered locally from `local-hosts`)
- `ads.example.com` returns `NXDOMAIN` (blocked by `blocked-domains`)
- `example.com` forwards normally to the upstream and returns its answer

---

## Resource loading and publishing flow

```mermaid
flowchart TD
  S1["inline (config source.data)"] --> F["1. Source Fetch"]
  S2["local (local file + optional auto_reload)"] --> F
  S3["remote (HTTP/HTTPS + disk cache)"] --> F
  F --> D["2. Format Decode (256 MiB max per resource)"]
  D -->|"Parse error"| K["Keep previous snapshot and disk cache"]
  D -->|"Valid"| I["3. Index Build"]
  I --> P["4. Snapshot Publish (advances policy epoch)"]
  P --> M["5. Rule Matching and Reply Construction"]
```

---

## Field reference and rule usage

### Top-level `resources[*]`

| Field | Type | Required | Allowed / Constraints | Description |
| --- | --- | --- | --- | --- |
| `name` | `string` | Yes | Non-empty, globally unique | Resource name referenced by rules |
| `type` | `string` | Yes | `inline` / `local` / `remote` | Source type |
| `format` | `string` | Yes | `hosts` / `domain_list` / `addr_list` / `sing_box` / `adguard` / `zone_file` | Data format |
| `source` | `object` | Yes | Schema depends on `type` | Source settings |

### `source` (`type = "inline"`)

| Field | Type | Required | Constraints | Description |
| --- | --- | --- | --- | --- |
| `data` | `string[]` | Yes | At least 1 item | Inline data lines interpreted according to `format` |

### `source` (`type = "local"`)

| Field | Type | Required | Default / Format | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | Yes | Non-empty path | Absolute or relative local file path |
| `auto_reload` | `boolean` | No | `false` | Enable automatic reload on file changes |
| `watch_interval` | `string \| null` | No | `"60s"`; `[1-9][0-9]*[smhd]` | File polling interval (used only when `auto_reload: true`), such as `5s` / `1m` / `1h` / `1d` |

### `source` (`type = "remote"`)

| Field | Type | Required | Default / Format | Description |
| --- | --- | --- | --- | --- |
| `url` | `string` | Yes | `http://` or `https://` | Remote resource URL with a valid host |
| `update_interval` | `string \| 0` | No | `"1d"`; `0` / `"0"` or `[1-9][0-9]*[smhd]` | Automatic update interval; integer `0` or string `"0"` disables automatic updates |
| `cache_path` | `string \| null` | No | `null` (strongly recommended) | Local cache directory (non-empty string) |
| `timeout` | `string \| null` | No | `"30s"`; `[1-9][0-9]*[sm]` | Single-download timeout (`s` / `m` only) |
| `retry` | `integer` | No | `0` (`0~4294967295`) | Additional retries after recoverable initial download failures (`0` = one attempt only). Out-of-memory, permanent HTTP 4xx, 429, invalid responses (including chunked encoding) and oversized responses are not retried; backoff is capped by `timeout` and an internal 5-minute limit |
| `proxy` | `object \| null` | No | `null` | SOCKS5 proxy used only for this remote resource download |

`remote.source.proxy` fields:

| Field | Type | Required | Constraints | Description |
| --- | --- | --- | --- | --- |
| `address` | `string` | Yes | IPv4 / IPv6 or hostname | SOCKS5 proxy address |
| `port` | `integer` | Yes | `1~65535` | SOCKS5 proxy port |
| `username` | `string \| null` | No | 1–255 UTF-8 bytes | Username (must be paired with `password`) |
| `password` | `string \| null` | No | 1–255 UTF-8 bytes | Password (must be paired with `username`) |

### Referencing resources in rules

Rules can reference `resources[*].name` in these match fields (all string arrays, combined with OR across listed resources):

- `rules[*].request[*].match.qname.resource`
- `rules[*].request[*].match.source_addr.resource`
- `rules[*].response[*].match.answer.name.resource` (also `authority` / `additional`)
- `rules[*].response[*].match.answer.rdata.addr.resource` (also `authority` / `additional`)
- `rules[*].response[*].match.answer.rdata.domain.resource` (also `authority` / `additional`)

A `reply` action can also reference a resource via `reply.resource` (string) to construct a response:

> `reply.resource` currently supports only `hosts` and `zone_file`. See the [reply action](/en/configuration/rules/actions.md) for supported Zone RR types.

The following example references the `ad-domains` resource to block matching queries:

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
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ],
  "resources": [
    {
      "name": "ad-domains",
      "type": "inline",
      "format": "domain_list",
      "source": {
        "data": ["ads.example.com", "*.tracker.example.com"]
      }
    }
  ],
  "rules": [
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
  ]
}
```

---

## Common scenario examples

Each tab below is a **complete configuration** listening on `127.0.0.1:5353`. The `inline` tabs and `local + hosts` (on Linux/macOS) run out of the box; `local + zone_file` requires creating the referenced file, and remote templates using `example.com` require replacing the URL and proxy address with real values:

<!-- tabs:start -->

#### **inline + addr_list**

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

#### **inline + zone_file**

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

#### **remote + adguard**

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

#### **remote + sing_box**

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

#### **remote + SOCKS5 proxy**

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
        "update_interval": "24h",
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

<!-- tabs:end -->

---

## Advanced details and format parsing rules

### Lifecycle, caching and proxy behavior

- `resources` is optional and omitting it does not prevent startup. Every `resources[*].name` must be non-empty and globally unique.
- `type` must match `source`: `inline` → `source.data`, `local` → `source.path`, `remote` → `source.url`.
- The size limit is **256 MiB** per resource (applies to local files, remote response bodies and remote cache files); larger content is rejected.
- Remote downloads accept only `http://` / `https://` URLs with a valid host, and follow absolute and relative redirects (relative paths resolve against the original URL, subject to HTTP response header limits).
- On initial load, if a `remote` resource has cached data on disk, WizDNS starts with the cache and fetches fresh content asynchronously in the background. Without a cache, a failed initial download stops startup.
- **Snapshot and cache atomicity**: Downloaded content is published and written to the disk cache only after parsing and index construction succeed; invalid content preserves the previous snapshot and cache. Cache updates invalidate old conditional-request metadata (ETag / Last-Modified) before replacing content; if invalidation fails, old content is retained, and if writing new metadata fails, the next download omits stale conditional headers.
- **Cache isolation and cleanup**: Disk caches are isolated by full resource name and URL. After a remote update is activated and written to disk, stale `.cache` and `.meta` files no longer referenced by the current configuration are removed from that directory (startup waits until all resources are registered; download, parse or write failures do not trigger cleanup). Use separate `cache_path` directories for WizDNS instances with different configurations.
- **Hostname resolution and SOCKS5 proxy**: `remote.source.proxy` `username` and `password` must both be present or both absent (1–255 UTF-8 bytes each). Direct downloads with a domain URL host and proxies with a domain `proxy.address` are resolved through `bootstrap_upstream` (or the first direct `upstream.server` without `proxy` if omitted). When `proxy.address` is an IP literal, the target URL hostname is resolved remotely by the SOCKS5 proxy and no local bootstrap upstream is required.
- Direct IPv4 and IPv6 URLs such as `http://[::1]:8080/list.txt` need no DNS lookup. If a redirect points to a hostname, the download requires a direct bootstrap upstream. Without one, the download fails without consulting system DNS.
- Loaded resources stay in memory for queries. After editing local files or updating remote content, wait for a successful automatic reload or restart WizDNS before rules use the new data. Publishing a new snapshot advances the cache policy epoch.

### Format parsing and escaping details

| Format | Key parsing and edge-case rules |
|---|---|
| General escaping | In `hosts`, `zone_file`, and `domain_list`, `a\.b.test` equals `a\046b.test`; escape delimiters numerically (e.g., `\032` for space). |
| `domain_list` | Only an unescaped leading `*.` denotes a wildcard; `a\*.test` and `a\042.test` both match literal `a*.test`. |
| `adguard` | Ordinary domains are case-insensitive; trailing `\|` keeps end anchors (`\|example.com\|` does not match `example.com.evil`), including exceptions and `$important`. Escaped labels work after wildcards; non-regex rules with escaped `*` or unsupported modifiers are skipped. |
| `sing_box` (SRS v1–v5) | Preserves nested AND/OR and negation; empty IP sets never match unconditionally. Matches binary indexes at real label boundaries with no automatic IDNA conversion (use Punycode sent by clients). Unsupported conditions remain indeterminate after negation and fall back to miss. Rejects oversized varints, incomplete index trees, trailing decompressed data, or bad zlib Adler-32 checksums. |
| `zone_file` | `$ORIGIN` and `$TTL` accept exactly one argument; relative names need complete escapes before `$ORIGIN` is appended. TXT keeps quoted whitespace and concatenates segments in order. `$TTL` and record TTLs accept `0~2147483647` seconds. |

---

## Common errors

| Symptom / Error | Cause and fix |
|---|---|
| Duplicate or empty resource name | Ensure every `resources[*].name` is non-empty and globally unique. |
| Mismatched `type` and `source` | Pair `inline`→`data` (non-empty), `local`→`path`, and `remote`→`url` strictly. |
| Invalid duration format | Use `5s`/`1m`/`1h`/`1d` for `watch_interval` / `update_interval`; `timeout` accepts only `s`/`m`. |
| Startup fails on uncached remote fetch | Set `cache_path` on `remote` resources so startup can use cached data first. |
| `reply.resource` validation error | `reply.resource` supports only `hosts` and `zone_file`. |
| Cache files disappear across instances | Give WizDNS instances with different configs separate `cache_path` directories. |
