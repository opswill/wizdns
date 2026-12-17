#### Rule examples and common errors

This page provides complete rule configurations and common errors.
For rule structure and processing flow, see [Rules](/en/configuration/rules/overview.md).

---

#### 1. Complete examples

<!-- tabs:start -->

#### **Basic rule (qname + forward)**

Route queries by domain name:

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
    "rules": [
        {
            "name": "china-domains",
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
            "name": "default-to-cf",
            "request": [
                {
                    "match": {
                        "qname": {
                            "regex": [".*"]
                        }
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

#### **Combined conditions (and/or/not)**

Combine logical conditions: forward to Cloudflare when the request comes through `udp-main`, queries `.example.com` or type AAAA, and does not originate from `192.168.1.0/24`:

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
    "rules": [
        {
            "name": "special-route",
            "request": [
                {
                    "match": {
                        "and": [
                            {
                                "listener": ["udp-main"]
                            },
                            {
                                "or": [
                                    {
                                        "qname": {
                                            "suffix": [".example.com"]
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
        },
        {
            "name": "default",
            "request": [
                {
                    "match": {
                        "qname": {
                            "regex": [".*"]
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

#### **modify + forward (add ECS)**

Attach EDNS Client Subnet to CDN domain queries before forwarding to improve CDN resolution:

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
    "rules": [
        {
            "name": "add-ecs-for-cdn",
            "request": [
                {
                    "match": {
                        "qname": {
                            "suffix": [".cdn.example.com"]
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
                                "upstream": "cf-doh"
                            }
                        }
                    ]
                }
            ]
        },
        {
            "name": "default",
            "request": [
                {
                    "match": {
                        "qname": {
                            "regex": [".*"]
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

#### **continue + mark (response fallback)**

Query the primary upstream first. If it returns SERVFAIL, use `continue` with a mark to reenter the rule engine; the next rule forwards to the backup upstream:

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
                                    "suffix": [".example.com"]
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
                                    "suffix": [".example.com"]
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

#### **reply / reject (direct answers and blocking)**

Block ads using a remote domain list (returning NXDOMAIN), and directly answer internal names with a specified IP:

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
                "port": 53
            }
        }
    ],
    "resources": [
        {
            "name": "ad-domains",
            "type": "remote",
            "format": "domain_list",
            "source": {
                "url": "https://example.com/ad-domains.txt",
                "update_interval": "24h"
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
        },
        {
            "name": "local-override",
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
        },
        {
            "name": "default",
            "request": [
                {
                    "match": {
                        "qname": {
                            "regex": [".*"]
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

#### **time_range (time-based routing)**

Use internal company DNS on weekdays from 9:00 to 18:00, and public DNS at other times:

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
                "name": "office-dns",
                "protocol": "udp",
                "address": "10.0.0.1",
                "port": 53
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
            "name": "workday-office-dns",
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
                                "upstream": "office-dns"
                            }
                        }
                    ]
                }
            ]
        },
        {
            "name": "default",
            "request": [
                {
                    "match": {
                        "qname": {
                            "regex": [".*"]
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

<!-- tabs:end -->

---

#### 2. Common errors

- **Duplicate rule names**: `rules[*].name` must be unique.
- **Missing request**: Every rule requires `request`.
- **Response only**: `response` without `request` is not allowed.
- **Empty actions**: `request[*].actions` / `response[*].actions` must not be empty arrays.
- **Nonterminal final action**: Each step must end with a terminal action or `continue`.
- **Continue before the end**: `continue` must be the final action.
- **Duplicate continue.mark**: `continue.mark` must be unique across all rules.
- **Unknown forward target**: `forward.upstream` must name a defined server/group.
- **Unknown reply resource**: `reply.resource` must name a defined resource.
- **Accept in request phase**: `accept` is response-only.
- **Forward in response phase**: `forward` is request-only.
- **Conflicting reject fields**: Specify exactly one of `rcode` and `drop`.

---

#### 3. Related documentation

- [Upstreams](/en/configuration/upstreams.md)
- [Resources](/en/configuration/resources.md)
- [Listeners](/en/configuration/listeners.md)
