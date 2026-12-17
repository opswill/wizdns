#### 规则示例与常见错误

本文提供完整的规则配置示例和常见错误参考。  
关于规则整体结构、处理流程，请参阅 [规则配置（rules）](/cn/configuration/rules/overview.md)。

---

#### 一、完整示例

<!-- tabs:start -->

#### **基础规则（qname + forward）**

根据查询域名路由到不同上游：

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

#### **条件组合（and/or/not）**

使用逻辑操作符组合多个条件——来自 `udp-main` 监听器、查询 `.example.com` 或 AAAA 类型、且来源不是 `192.168.1.0/24` 的请求，转发到 Cloudflare：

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

#### **modify + forward（添加 ECS）**

为 CDN 域名附加 EDNS Client Subnet 后转发到上游，优化 CDN 解析结果：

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

#### **continue + mark（响应回退）**

先转发到主上游，若响应 SERVFAIL 则 `continue` 打标记回到规则引擎，由下一条规则转发到备用上游：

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

#### **reply / reject（直接应答与拦截）**

使用远程广告域名列表拦截广告（返回 NXDOMAIN），并为内网域名直接返回指定 IP：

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

#### **time_range（时间段路由）**

工作日 9:00–18:00 走公司内网 DNS，其余时间走公共 DNS：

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

#### 二、常见错误

- **规则名称重复**：`rules[*].name` 不能重名。
- **缺少 request**：每条规则必须包含 `request`。
- **仅配置 response**：不允许只配置 `response` 而不配置 `request`。
- **actions 为空**：`request[*].actions` / `response[*].actions` 不能是空数组。
- **最后一个 action 非终止**：每个步骤的 `actions` 最后一个必须是终止动作或 `continue`。
- **continue 不在末尾**：`continue` 只能是 `actions` 的最后一个元素。
- **continue.mark 重复**：`continue.mark` 在全局所有规则中必须唯一。
- **forward 引用不存在的上游**：`forward.upstream` 必须是已定义的 server/group 名称。
- **reply.resource 引用不存在的资源**：`reply.resource` 必须是已定义的资源名称。
- **accept 用在请求阶段**：`accept` 仅在响应阶段可用。
- **forward 用在响应阶段**：`forward` 仅在请求阶段可用。
- **reject 的 rcode 与 drop 配置冲突**：必须二选一，不能同时配置或同时省略。

---

#### 三、相关文档

- [上游配置（upstreams）](/cn/configuration/upstreams.md)
- [资源配置（resources）](/cn/configuration/resources.md)
- [监听器配置（listeners）](/cn/configuration/listeners.md)
