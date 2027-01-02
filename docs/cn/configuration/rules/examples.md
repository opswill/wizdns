# 规则示例与常见错误

本文提供**可直接运行的完整配置**（全部监听 `127.0.0.1:5353`，无需 root 权限即可测试）以及**无效反例**与**校验排错速查表**。关于规则结构与流程，请参阅 [规则配置（rules）](/cn/configuration/rules/overview.md)。

---

## 场景索引

| 场景 | 核心特性 | 典型效果 |
|---|---|---|
| 分流路由与条件组合 | `qname`、`qtype`、`source_addr`、`and`/`or`/`not`、`forward` | 按域名、记录类型与来源网段选择不同上游 |
| 广告拦截与本地直答 | `reject`、`reply`（可扩展为 `resource`） | 拦截广告域名返回 `NXDOMAIN`，内网域名直接返回固定 IP |
| 响应阶段失败回退 | `response`、`rcode`、`continue` + `mark`、`accept` | 主上游返回 `SERVFAIL` 时自动回退到备用上游 |
| 添加 ECS 与改写 TTL | `modify`（请求 ECS / 响应 RDATA TTL）、`forward`、`accept` | 为 CDN 域名附加 ECS，并将上游响应 TTL 统一改写为 60 秒 |
| 按时间段路由 | `time_range`、`forward` | 工作日 09:00–18:00 走指定上游，其余时间回退默认上游 |

> 调试命中分支时，可在配置中开启 `debug` 日志，参见 [日志配置（log）](/cn/configuration/log.md)。

---

## 完整可运行示例

<!-- tabs:start -->

#### **分流路由与条件组合**

将 `.cn` 域名转发给 `ali-udp`；将非 `192.168.1.0/24` 来源的 `example.com` 或 `AAAA` 查询转发给 `cf-doh`；其余查询默认走第一个上游 `cf-doh`。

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

验证命令：

```bash
# 命中 cn-domains → ali-udp
dig @127.0.0.1 -p 5353 www.baidu.cn A

# 命中 special-route（本机 127.0.0.1 不在 192.168.1.0/24）→ cf-doh
dig @127.0.0.1 -p 5353 www.example.com A
dig @127.0.0.1 -p 5353 cloudflare.com AAAA
```

#### **广告拦截与本地直答**

拦截 `ads.example.com` 及其子域（返回 `NXDOMAIN`），为 `internal.example.com` 直接返回 `10.0.0.1`（`aa: true`，`ttl: 60`），其余查询走 `ali-udp`。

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

验证命令：

```bash
# 命中 block-ads → status: NXDOMAIN
dig @127.0.0.1 -p 5353 pixel.ads.example.com A

# 命中 local-hosts-reply → 10.0.0.1，TTL 60，带 aa 标志
dig @127.0.0.1 -p 5353 internal.example.com A

# 域名存在但无 AAAA 记录 → status: NOERROR，空 Answer
dig @127.0.0.1 -p 5353 internal.example.com AAAA
```

> 列表规模较大时，可在 `resources` 中定义 `domain_list`（用于 `qname.resource`）或 `hosts` / `zone_file`（用于 `reply.resource`），详见 [资源配置（resources）](/cn/configuration/resources.md)。

#### **响应阶段回退（`continue` + `mark`）**

对 `example.com` 及其子域先查 `primary`；若上游返回 `SERVFAIL`，在 `response` 阶段通过 `continue` + `mark` 回到请求阶段，由下一条规则转发到 `secondary`。（注：上游超时不会产生可匹配的响应，超时重试请使用上游组策略。）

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

验证命令：

```bash
# 正常域名由 primary 返回并被 accept
dig @127.0.0.1 -p 5353 www.example.com A

# 若需本地复现回退，可临时将 primary 指向返回 SERVFAIL 的测试上游，
# 结合 debug 日志确认 primary-first → continue(primary_servfail) → fallback-to-secondary
```

#### **添加 ECS 与改写响应 TTL**

请求阶段为 `example.com` 附加 ECS（`1.2.3.0/24`，上游是否采纳取决于上游支持），响应阶段将 `A` / `AAAA` 记录的 TTL 统一改写为 `60` 秒后 `accept`。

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

验证命令：

```bash
# 观察返回的 A 记录 TTL 已改写为 60（若命中缓存则随时间递减）
dig @127.0.0.1 -p 5353 example.com A
```

#### **按时间段路由（`time_range`）**

工作日 09:00–18:00（`UTC+08:00`）走 `ali-udp`，其余时间走默认上游 `cf-doh`。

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

验证命令：

```bash
# 发起查询并结合 debug 日志确认命中 workday-route 或默认上游
dig @127.0.0.1 -p 5353 example.com A
```

<!-- tabs:end -->

---

## 常见反例（无效片段，请勿使用）

> 以下片段均会在配置加载或校验阶段直接报错，仅作排错对照。

**反例 1：在同一 `match` 对象中混写多个键**（必须用 `and` / `or` 嵌套）

```json
{
  "match": {
    "qname": { "suffix": ["example.com"] },
    "qtype": ["A"]
  }
}
```

**反例 2：规则只有 `response` 而缺少 `request`**（`response` 必须绑定同规则的 `request`）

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

**反例 3：动作阶段越界或缺少终止动作**（请求阶段禁止 `modify.set.rdata` / `accept`，且 `modify` 不能作为最后一个动作）

```json
{
  "actions": [
    { "modify": { "set": { "rdata": { "addr": ["1.2.3.4"] } } } }
  ]
}
```

**反例 4：`reject` 同时设置 `rcode` 与 `drop`**（两者严格互斥，且不支持 `"drop": false`）

```json
{
  "actions": [
    { "reject": { "rcode": "REFUSED", "drop": true } }
  ]
}
```

---

## 校验排错速查表

| 错误场景 | 原因 | 修正方式 |
|---|---|---|
| 规则名重复或为空 | `rules[*].name` 为空或重复 | 为每条规则设置非空且全局唯一的 `name` |
| 缺少 `request` 或仅配 `response` | `request` 必填且至少 1 步，`response` 不能单独存在 | 补充 `request` 步骤，或将 `response` 合并到对应的转发规则中 |
| `match` 同层多键或嵌套超限 | 单层 `match` 超过 1 个键，或 `and`/`or`/`not` 嵌套超过 32 层 | 使用 `and`/`or`/`not` 拆层并控制嵌套深度 ≤ 32 |
| 请求阶段 `rcode` 写了 `NODATA` | `NODATA` 仅属于响应阶段语义 | 仅在 `response[*].match.rcode` 中使用 `NODATA` |
| `actions` 为空或末尾是 `modify` | 缺少动作，或最后一个动作不是终止动作 / `continue` | 确保 `actions` 非空且末尾为终止动作或 `continue` |
| 终止动作或 `continue` 不在末尾 | 终止动作或 `continue` 后仍有其他动作 | 将其移至 `actions` 最后一个元素 |
| 动作阶段不合法 | 请求阶段用 `accept` / `modify.set.rdata`，或响应阶段用 `forward` | 核对 [动作对比速查表](/cn/configuration/rules/actions.md#动作对比速查表) |
| `continue.mark` 为空或重复 | `continue.mark` 须非空且全局唯一 | 为每个 `continue.mark` 分配唯一非空名称 |
| `reject` 字段冲突 | 同时写了 `rcode` 与 `drop`、两者均省略或写了 `"drop": false` | 仅保留 `rcode` 或 `"drop": true` 之一 |
| `modify` 冲突或为空 | 同时对 `edns.ecs` 执行 `set` 与 `remove`，或 `set`/`remove` 均省略 | 仅保留一种操作并至少配置一个有效修改项 |
| 引用不存在或资源格式不兼容 | 引用了未定义的 upstream/listener/resource，或资源格式不匹配 | 核对名称；域名匹配禁 `addr_list`，地址匹配限 `addr_list`/`sing_box`，`reply.resource` 限 `hosts`/`zone_file` |

---

## 相关文档

- [上游配置（upstreams）](/cn/configuration/upstreams.md)
- [资源配置（resources）](/cn/configuration/resources.md)
- [监听器配置（listeners）](/cn/configuration/listeners.md)
- [日志配置（log）](/cn/configuration/log.md)
