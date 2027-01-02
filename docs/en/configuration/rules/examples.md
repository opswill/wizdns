# Rule examples and common errors

This page provides **complete, directly runnable configurations** (all bound to `127.0.0.1:5353` so you can test without root privileges), followed by **invalid anti-patterns** and a **validation troubleshooting table**. For rule structure and flow, see [Rules](/en/configuration/rules/overview.md).

---

## Scenario index

| Scenario | Key features | Behavior |
|---|---|---|
| Split routing and combined logic | `qname`, `qtype`, `source_addr`, `and`/`or`/`not`, `forward` | Route queries to different upstreams by domain, record type, and client subnet |
| Ad-blocking and local answers | `reject`, `reply` (extensible with `resource`) | Block ad domains with `NXDOMAIN` and answer internal hosts directly |
| Response-phase fallback | `response`, `rcode`, `continue` + `mark`, `accept` | Automatically fall back to a backup upstream when the primary returns `SERVFAIL` |
| Add ECS and rewrite response TTL | `modify` (request ECS / response RDATA TTL), `forward`, `accept` | Attach ECS for specific domains and normalize response TTL to 60 seconds |
| Time-based routing | `time_range`, `forward` | Route to a specific upstream during business hours and default upstream otherwise |

> To inspect which rule branch matched, enable `debug` logging in [Logging](/en/configuration/log.md).

---

## Complete runnable examples

<!-- tabs:start -->

#### **Split routing and combined logic**

Forwards `.cn` domains to `ali-udp`, forwards `example.com` or `AAAA` queries from clients outside `192.168.1.0/24` to `cf-doh`, and falls back to the first upstream (`cf-doh`) for everything else.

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
          "alpn_protocols": ["h2"]
        }
      }
    },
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
      "name": "cn-domains",
      "request": [
        {
          "match": {
            "qname": {
              "suffix": [".cn", ".com.cn"]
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
    },
    {
      "name": "special-route",
      "request": [
        {
          "match": {
            "and": [
              {
                "listener": ["udp-local"]
              },
              {
                "or": [
                  {
                    "qname": {
                      "suffix": ["example.com"]
                    }
                  },
                  {
                    "qtype": ["AAAA"]
                  }
                ]
              },
              {
                "not": {
                  "source_addr": ["192.168.1.0/24"]
                }
              }
            ]
          },
          "actions": [
            {
              "forward": {
                "upstream": "cf-doh"
              }
            }
          ]
        }
      ]
    }
  ]
}
```

Verification commands:

```bash
# Matches cn-domains → ali-udp
dig @127.0.0.1 -p 5353 www.baidu.cn A

# Matches special-route (127.0.0.1 is outside 192.168.1.0/24) → cf-doh
dig @127.0.0.1 -p 5353 www.example.com A
dig @127.0.0.1 -p 5353 cloudflare.com AAAA
```

#### **Ad-blocking and local answers**

Blocks `ads.example.com` and its subdomains with `NXDOMAIN`, answers `internal.example.com` directly with `10.0.0.1` (`aa: true`, `ttl: 60`), and forwards everything else to `ali-udp`.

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
              "suffix": ["ads.example.com"]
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
    },
    {
      "name": "local-hosts-reply",
      "request": [
        {
          "match": {
            "qname": {
              "full": ["internal.example.com"]
            }
          },
          "actions": [
            {
              "reply": {
                "rcode": "NOERROR",
                "ttl": 60,
                "flags": {
                  "aa": true
                },
                "answer": [
                  {
                    "name": "internal.example.com",
                    "type": "A",
                    "data": "10.0.0.1"
                  }
                ]
              }
            }
          ]
        }
      ]
    }
  ]
}
```

Verification commands:

```bash
# Matches block-ads → status: NXDOMAIN
dig @127.0.0.1 -p 5353 pixel.ads.example.com A

# Matches local-hosts-reply → 10.0.0.1, TTL 60, with aa flag
dig @127.0.0.1 -p 5353 internal.example.com A

# Name exists without AAAA record → status: NOERROR with empty Answer
dig @127.0.0.1 -p 5353 internal.example.com AAAA
```

> For larger blocklists or host tables, define a `domain_list` (for `qname.resource`) or `hosts` / `zone_file` (for `reply.resource`) in [Resources](/en/configuration/resources.md).

#### **Response-phase fallback (`continue` + `mark`)**

Queries `primary` first for `example.com` and its subdomains. If `primary` responds with `SERVFAIL`, the `response` phase runs `continue` with a `mark` to re-enter the request phase, where the next rule forwards to `secondary`. (Note: upstream timeouts do not produce a matchable response; use upstream group strategies for timeout failover.)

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
        "name": "primary",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    },
    {
      "server": {
        "name": "secondary",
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
  "rules": [
    {
      "name": "primary-first",
      "request": [
        {
          "match": {
            "and": [
              {
                "qname": {
                  "suffix": ["example.com"]
                }
              },
              {
                "not": {
                  "mark": "primary_servfail"
                }
              }
            ]
          },
          "actions": [
            {
              "forward": {
                "upstream": "primary"
              }
            }
          ]
        }
      ],
      "response": [
        {
          "match": {
            "rcode": ["SERVFAIL"]
          },
          "actions": [
            {
              "continue": {
                "mark": "primary_servfail"
              }
            }
          ]
        },
        {
          "match": {
            "answer": {
              "type": ["A", "AAAA"]
            }
          },
          "actions": [
            {
              "accept": {}
            }
          ]
        }
      ]
    },
    {
      "name": "fallback-to-secondary",
      "request": [
        {
          "match": {
            "and": [
              {
                "mark": "primary_servfail"
              },
              {
                "qname": {
                  "suffix": ["example.com"]
                }
              }
            ]
          },
          "actions": [
            {
              "forward": {
                "upstream": "secondary"
              }
            }
          ]
        }
      ]
    }
  ]
}
```

Verification commands:

```bash
# Normal domain answered by primary and accepted
dig @127.0.0.1 -p 5353 www.example.com A

# To test fallback locally, point primary to a test upstream returning SERVFAIL
# and check debug logs for primary-first → continue(primary_servfail) → fallback-to-secondary
```

#### **Add ECS and rewrite response TTL**

Attaches ECS (`1.2.3.0/24`) in the request phase for `example.com` (whether the upstream honors ECS depends on upstream support), then rewrites `A` / `AAAA` record TTLs to `60` seconds in the response phase before `accept`.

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
          "alpn_protocols": ["h2"]
        }
      }
    },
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
      "name": "ecs-and-ttl-override",
      "request": [
        {
          "match": {
            "qname": {
              "suffix": ["example.com"]
            }
          },
          "actions": [
            {
              "modify": {
                "set": {
                  "edns": {
                    "ecs": "1.2.3.0/24"
                  }
                }
              }
            },
            {
              "forward": {
                "upstream": "ali-udp"
              }
            }
          ]
        }
      ],
      "response": [
        {
          "match": {
            "answer": {
              "type": ["A", "AAAA"]
            }
          },
          "actions": [
            {
              "modify": {
                "set": {
                  "rdata": {
                    "ttl": 60
                  }
                }
              }
            },
            {
              "accept": {}
            }
          ]
        }
      ]
    }
  ]
}
```

Verification commands:

```bash
# Confirm the returned A record TTL is rewritten to 60 (or decrements on subsequent cache hits)
dig @127.0.0.1 -p 5353 example.com A
```

#### **Time-based routing (`time_range`)**

Routes queries to `ali-udp` on weekdays from 09:00 to 18:00 (`UTC+08:00`), and falls back to the default upstream (`cf-doh`) at all other times.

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
          "alpn_protocols": ["h2"]
        }
      }
    },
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
      "name": "workday-route",
      "request": [
        {
          "match": {
            "time_range": [
              {
                "start_time": "09:00",
                "end_time": "18:00",
                "weekdays": [1, 2, 3, 4, 5],
                "timezone": "UTC+08:00"
              }
            ]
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

Verification commands:

```bash
# Query and inspect debug logs to confirm workday-route vs default upstream
dig @127.0.0.1 -p 5353 example.com A
```

<!-- tabs:end -->

---

## Invalid anti-patterns (do not use)

> Every fragment below fails configuration loading or validation and is shown only for troubleshooting reference.

**Anti-pattern 1: mixing multiple keys in one `match` object** (nest them with `and` / `or` instead)

```json
{
  "match": {
    "qname": { "suffix": ["example.com"] },
    "qtype": ["A"]
  }
}
```

**Anti-pattern 2: rule with `response` only and no `request`** (`response` must be paired with `request` in the same rule)

```json
{
  "name": "invalid-response-only",
  "response": [
    {
      "match": { "rcode": ["SERVFAIL"] },
      "actions": [{ "reject": { "rcode": "REFUSED" } }]
    }
  ]
}
```

**Anti-pattern 3: wrong action phase or missing terminal action** (`modify.set.rdata` and `accept` are invalid in `request`, and `modify` cannot be the last action)

```json
{
  "actions": [
    { "modify": { "set": { "rdata": { "addr": ["1.2.3.4"] } } } }
  ]
}
```

**Anti-pattern 4: conflicting `reject` fields** (`rcode` and `drop` are mutually exclusive, and `"drop": false` is invalid)

```json
{
  "actions": [
    { "reject": { "rcode": "REFUSED", "drop": true } }
  ]
}
```

---

## Validation troubleshooting

| Error | Cause | Fix |
|---|---|---|
| Empty or duplicate rule name | `rules[*].name` is empty or duplicated | Assign a non-empty, globally unique `name` to each rule |
| Missing `request` or response-only rule | `request` is required (at least 1 step); `response` cannot stand alone | Add `request` steps or move `response` into the matching forwarding rule |
| Multiple keys in `match` or nesting too deep | More than 1 key in one `match` object, or `and`/`or`/`not` depth exceeds 32 | Nest with `and`/`or`/`not` and keep depth at or below 32 |
| `NODATA` in request `rcode` | `NODATA` applies only to response matching | Use `NODATA` only in `response[*].match.rcode` |
| Empty `actions` or ending with `modify` | Missing actions, or last action is not terminal or `continue` | Ensure `actions` is non-empty and ends with a terminal action or `continue` |
| Terminal action or `continue` not last | Additional actions follow a terminal action or `continue` | Move the terminal action or `continue` to the end of `actions` |
| Invalid action for phase | `accept` or `modify.set.rdata` in `request`, or `forward` in `response` | Check the [Action comparison table](/en/configuration/rules/actions.md#action-comparison-table) |
| Empty or duplicate `continue.mark` | `continue.mark` must be non-empty and globally unique | Give each `continue.mark` a unique non-empty value |
| Conflicting `reject` fields | Both `rcode` and `drop` set, both omitted, or `"drop": false` | Set either `rcode` or `"drop": true`, never both |
| Conflicting or empty `modify` | Both `set.edns.ecs` and `remove: ["edns.ecs"]`, or neither `set` nor `remove` | Keep only one ECS operation and include at least one valid edit |
| Unknown reference or incompatible resource format | Undefined upstream/listener/resource, or mismatched resource format | Verify names; domain matchers forbid `addr_list`, address matchers require `addr_list`/`sing_box`, and `reply.resource` requires `hosts`/`zone_file` |

---

## Related documentation

- [Upstreams](/en/configuration/upstreams.md)
- [Resources](/en/configuration/resources.md)
- [Listeners](/en/configuration/listeners.md)
- [Logging](/en/configuration/log.md)
