# Examples

Each tab contains a **complete, ready-to-run configuration**. Save any template as `config.json` and run `./wizdns -c config.json` from its directory (Windows: `.\wizdns.exe -c .\config.json`). Stop the previous instance before switching templates.

> Except for the DoH listener on `127.0.0.1:8443`, all templates listen only on local UDP `127.0.0.1:5353`. Ensure the configured upstreams are reachable from your network, or replace them with local servers. See [Installation](/en/install.md) to serve LAN clients.

## Scenario overview

| Template | What it demonstrates | Prerequisites |
| --- | --- | --- |
| Minimal configuration | Single UDP listener + single UDP upstream | None |
| DoH listener | Local HTTPS listener (HTTP/2 + HTTP/1.1) | PEM certificate and private key |
| Routing by domain suffix | Route `.cn` to UDP and everything else to Cloudflare DoH | Reachability to `223.5.5.5:53` and `1.1.1.1:443` |
| Ad blocking | Remote AdGuard filter list returning `NXDOMAIN` | Write access to `.cache/resources` |
| Upstream failover | `failover` group switching from UDP to DoT | Reachability to TCP `853` |
| Local Hosts overrides | Direct replies from local `hosts.txt`, forwarding misses | Create `hosts.txt` in working directory |

## Configuration templates

<!-- tabs:start -->

#### **Minimal configuration**

- **Goal**: Run a single local UDP listener forwarding to one UDP upstream for quick connectivity checks.
- **Verify**: Run `dig @127.0.0.1 -p 5353 example.com A` and confirm `NOERROR` with an A record.

```json
{
  "listeners": [
    {
      "name": "udp-main",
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
        "port": 53
      }
    }
  ]
}
```

#### **DoH listener**

- **Goal**: Test a local DoH (DNS over HTTPS) listener supporting both HTTP/2 and HTTP/1.1.
- **Prerequisites**: Replace `cert_file` and `key_file` with valid PEM certificate and private key paths.
- **Verify**: Configure a local DoH client with `https://dns.example.com:8443/dns-query` (using a hostname covered by the certificate and resolved to `127.0.0.1`), or run `dig @127.0.0.1 -p 8443 +https example.com A` with a DoH-capable `dig`. Only the client-to-WizDNS hop is encrypted here.

```json
{
  "listeners": [
    {
      "name": "doh-main",
      "protocol": "doh",
      "address": "127.0.0.1",
      "port": 8443,
      "tls": {
        "cert_file": "/path/to/fullchain.pem",
        "key_file": "/path/to/privkey.pem",
        "alpn_protocols": ["h2", "http/1.1"]
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **Routing by domain suffix**

- **Goal**: Route `.cn` domains to `ali-udp` and send all other queries to `default_upstream` (`cf-doh`).
- **Verify**: Add `"global": {"log": {"level": "debug"}}` at the top level and restart. Run `dig @127.0.0.1 -p 5353 example.cn A` and `dig @127.0.0.1 -p 5353 example.com A`, then check the selected upstream names in the logs. Routing is based strictly on the domain suffix, independent of returned IP location.

```json
{
  "listeners": [
    {
      "name": "udp-main",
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
        "port": 53
      }
    },
    {
      "server": {
        "name": "cf-doh",
        "protocol": "doh",
        "address": "1.1.1.1",
        "port": 443,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "alpn_protocols": ["h2"]
        }
      }
    }
  ],
  "default_upstream": "cf-doh",
  "rules": [
    {
      "name": "china-domains",
      "request": [
        {
          "match": {
            "qname": {
              "suffix": [".cn"]
            }
          },
          "actions": [
            {
              "forward": {
                "upstream": "ali-udp"
              }
            }
          ]
        }
      ]
    }
  ]
}
```

#### **Ad blocking**

- **Goal**: Block ad domains using a remote AdGuard filter list, refreshed every 24 hours and cached in `.cache/resources`.
- **Prerequisites**: Grant the process write access to `.cache/resources`.
- **Verify**: Pick a blocked domain from the loaded list with no matching exception and run `dig @127.0.0.1 -p 5353 <blocked-domain> A` (expect `NXDOMAIN`). Then run `dig @127.0.0.1 -p 5353 example.com A` to confirm unlisted domains still forward normally.

```json
{
  "listeners": [
    {
      "name": "udp-main",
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
        "port": 53
      }
    }
  ],
  "rules": [
    {
      "name": "block-ads",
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
      "format": "adguard",
      "source": {
        "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
        "update_interval": "24h",
        "cache_path": ".cache/resources"
      }
    }
  ]
}
```

#### **Upstream failover**

- **Goal**: Use a `failover` group so queries fall back from primary `ali-udp` to DoT backup `cf-dot` when the primary fails.
- **Verify**: Enable `debug` logging and run `dig @127.0.0.1 -p 5353 example.com A` to verify normal queries use `ali-udp`. In an isolated test environment, simulate an unreachable primary, repeat the query, and confirm logs switch to `cf-dot` (requires TCP port `853`).

```json
{
  "listeners": [
    {
      "name": "udp-main",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "default_upstream": "failover-group",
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
        "name": "cf-dot",
        "protocol": "dot",
        "address": "1.1.1.1",
        "port": 853,
        "tls": {
          "server_name": "cloudflare-dns.com"
        }
      }
    },
    {
      "group": {
        "name": "failover-group",
        "members": ["ali-udp", "cf-dot"],
        "strategy": "failover"
      }
    }
  ]
}
```

#### **Local Hosts overrides**

- **Goal**: Answer matching names directly from a local `hosts.txt` file, forwarding misses upstream and checking for changes every 5 minutes.
- **Prerequisites**: Create `hosts.txt` in the working directory containing `192.0.2.10 printer.test`.
- **Verify**: After startup, run `dig @127.0.0.1 -p 5353 printer.test A +short` and confirm it prints `192.0.2.10`.

```json
{
  "listeners": [
    {
      "name": "udp-main",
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
        "port": 53
      }
    }
  ],
  "rules": [
    {
      "name": "local-hosts",
      "request": [
        {
          "match": {
            "qname": {
              "resource": ["my-hosts"]
            }
          },
          "actions": [
            {
              "reply": {
                "rcode": "NOERROR",
                "resource": "my-hosts"
              }
            }
          ]
        }
      ]
    }
  ],
  "resources": [
    {
      "name": "my-hosts",
      "type": "local",
      "format": "hosts",
      "source": {
        "path": "./hosts.txt",
        "auto_reload": true,
        "watch_interval": "5m"
      }
    }
  ]
}
```

<!-- tabs:end -->

## Combining and extending templates

You can merge multiple templates into a single `config.json` (for example: local Hosts + ad blocking + domain routing + failover):

- **Merge by array**: Combine `listeners`, `upstreams`, `rules`, and `resources` entries while keeping each `name` unique within its array.
- **Order rules deliberately**: `rules` evaluate top to bottom; place `reply` (local Hosts) and `reject` (ad blocking) rules before `forward` (routing) rules.
- **Set a default upstream**: When configuring multiple upstreams, set top-level `default_upstream` so unmatched queries have an explicit target.
- **Add global features as needed**: Add `global.cache` (DNS cache), `global.log` (logging), and `global.metrics` (Prometheus metrics) at the top level; see [Global settings](/en/configuration/global.md).

## Troubleshooting

| Problem | Checks |
| --- | --- |
| Startup failure | Check field spelling, types, and the reported line/column |
| TLS connection failure | Verify certificate and private key paths and listener protocol settings |
| No query response | Test upstream connectivity in an isolated instance using the minimal configuration |
| Rules have no effect | Enable `debug` logs to inspect rule matching and action execution |
| Remote resource loading fails | Check URL, proxy settings, and cache directory permissions; first startup without a valid cache requires a successful download |

## Further reading

- [Upstreams](/en/configuration/upstreams.md): Configure DoH3, DoQ, SOCKS5 proxies, and additional group strategies.
- [Resources](/en/configuration/resources.md): Details on inline, local, and remote resource formats and caching.
- [Rule examples & common errors](/en/configuration/rules/examples.md): Response-phase rules, IP-based routing, and multi-stage matching.
