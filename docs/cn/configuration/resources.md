# 资源配置（resources）

`resources` 用于接入外部域名、IP 或 Zone 数据，供规则匹配与 `reply` 响应构造复用。先决定要匹配或答复什么，再选择数据来源：按域名分流或拦截使用 `domain_list`，直接返回本地 IP 使用 `hosts`，需要多种 DNS 记录使用 `zone_file`。定义资源后还需在 `rules` 中引用才会生效（也可参考[场景示例](/cn/examples.md)）。

支持 3 种数据源类型（`type`）：

- `inline`：内联数据（配置中直接写 `source.data`，最适合快速测试或少量条目）
- `local`：本地文件（支持 `auto_reload` 定期检查变更）
- `remote`：远程 HTTP/HTTPS URL（支持本地磁盘缓存、定时更新与 SOCKS5 代理）

支持 6 种数据格式（`format`）：

| 格式 | 语法与说明 | 规则匹配 | `reply.resource` |
| --- | --- | --- | --- |
| `hosts` | `/etc/hosts` 风格（`IP domain [aliases...]`） | 域名 / IP | 支持 |
| `domain_list` | 纯文本域名列表，每行一条，支持 `*.` 通配符与 `/regex/` | 域名 | 不支持 |
| `addr_list` | IP/CIDR 列表（IPv4、IPv6、CIDR） | IP | 不支持 |
| `sing_box` | sing-box SRS v1–v5 二进制规则集（`domain` 与 `ip_cidr` 规则） | 域名 / IP | 不支持 |
| `adguard` | AdGuard DNS 规则（`\|\|domain^`、`@@` 例外、`$important`、`/regex/`、hosts 与纯域名） | 域名 | 不支持 |
| `zone_file` | RFC 1035 Zone 文件（解析 30+ 种 RR 类型，`$TTL` / 记录 TTL 范围 `0~2147483647` 秒） | 域名 / IP | 支持（9 种常用 RR） |

---

## 快速开始

以下配置无需 root 权限、本地文件或远程下载，使用内联 `hosts` 直接答复内网域名，同时用内联 `domain_list` 拦截广告域名：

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

保存为 `config.json` 并启动：

```sh
./wizdns -c config.json
```

在另一个终端验证查询：

```sh
dig @127.0.0.1 -p 5353 app.internal A
dig @127.0.0.1 -p 5353 ads.example.com A
dig @127.0.0.1 -p 5353 example.com A
```

预期结果：
- `app.internal` 返回 `NOERROR` 与 `10.0.0.10`（由 `local-hosts` 直答）
- `ads.example.com` 返回 `NXDOMAIN`（被 `blocked-domains` 拦截）
- `example.com` 正常转发上游并返回结果

---

## 资源加载与发布流程

```mermaid
flowchart TD
  S1["inline (配置内联 data)"] --> F["1. 数据获取 (source fetch)"]
  S2["local (本地文件 + 可选 auto_reload)"] --> F
  S3["remote (HTTP/HTTPS + 磁盘缓存)"] --> F
  F --> D["2. 格式解码 (format decode, 单资源上限 256 MiB)"]
  D -->|"解析失败"| K["保留旧快照与旧缓存"]
  D -->|"解析成功"| I["3. 索引构建 (index build)"]
  I --> P["4. 快照发布 (snapshot publish, 推进 policy epoch)"]
  P --> M["5. 规则匹配与 reply 响应"]
```

---

## 字段参考与规则引用

### 顶层 `resources[*]`

| 字段 | 类型 | 必填 | 可选值 / 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | `string` | 是 | 非空，全局唯一 | 资源名称，用于规则引用 |
| `type` | `string` | 是 | `inline` / `local` / `remote` | 数据源类型 |
| `format` | `string` | 是 | `hosts` / `domain_list` / `addr_list` / `sing_box` / `adguard` / `zone_file` | 数据格式 |
| `source` | `object` | 是 | 结构随 `type` 变化 | 数据源配置 |

### `source`（`type = "inline"`）

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `data` | `string[]` | 是 | 至少 1 项 | 内联数据行，按 `format` 解释 |

### `source`（`type = "local"`）

| 字段 | 类型 | 必填 | 默认值 / 格式 | 说明 |
| --- | --- | --- | --- | --- |
| `path` | `string` | 是 | 非空路径 | 本地文件绝对或相对路径 |
| `auto_reload` | `boolean` | 否 | `false` | 是否启用文件变更自动重载 |
| `watch_interval` | `string \| null` | 否 | `"60s"`；格式 `[1-9][0-9]*[smhd]` | 轮询间隔（仅 `auto_reload: true` 时生效），如 `5s` / `1m` / `1h` / `1d` |

### `source`（`type = "remote"`）

| 字段 | 类型 | 必填 | 默认值 / 格式 | 说明 |
| --- | --- | --- | --- | --- |
| `url` | `string` | 是 | `http://` 或 `https://` | 远程资源地址（须含有效主机） |
| `update_interval` | `string \| 0` | 否 | `"1d"`；`0` / `"0"` 或 `[1-9][0-9]*[smhd]` | 自动更新间隔；设为整数 `0` 或字符串 `"0"` 关闭自动更新 |
| `cache_path` | `string \| null` | 否 | `null`（强烈建议配置） | 本地缓存目录（非空字符串） |
| `timeout` | `string \| null` | 否 | `"30s"`；格式 `[1-9][0-9]*[sm]` | 单次下载超时（仅支持 `s` / `m`） |
| `retry` | `integer` | 否 | `0`（`0~4294967295`） | 首次下载发生可恢复错误后的额外重试次数；`0` 表示仅尝试一次。内存不足、永久 HTTP 4xx、429、非法响应（含 chunked 编码）及超限响应不重试；退避受单次 `timeout` 与内部 5 分钟上限约束 |
| `proxy` | `object \| null` | 否 | `null` | 仅用于该远程资源下载的 SOCKS5 代理 |

`remote.source.proxy` 字段：

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `address` | `string` | 是 | IPv4 / IPv6 或域名 | SOCKS5 代理地址 |
| `port` | `integer` | 是 | `1~65535` | SOCKS5 代理端口 |
| `username` | `string \| null` | 否 | 1~255 UTF-8 字节 | 用户名（须与 `password` 成对出现） |
| `password` | `string \| null` | 否 | 1~255 UTF-8 字节 | 密码（须与 `username` 成对出现） |

### 在规则中引用资源

`resources[*].name` 可在以下规则匹配字段中引用（均为字符串数组，多资源之间为 OR 关系）：

- `rules[*].request[*].match.qname.resource`
- `rules[*].request[*].match.source_addr.resource`
- `rules[*].response[*].match.answer.name.resource`（`authority` / `additional` 同理）
- `rules[*].response[*].match.answer.rdata.addr.resource`（`authority` / `additional` 同理）
- `rules[*].response[*].match.answer.rdata.domain.resource`（`authority` / `additional` 同理）

也可在 `reply` 动作中通过 `reply.resource`（字符串）构造响应：

> `reply.resource` 当前仅支持 `hosts` 和 `zone_file` 格式；`zone_file` 支持输出的 RR 类型见 [reply 动作](/cn/configuration/rules/actions.md)。

以下示例引用 `ad-domains` 资源拦截匹配域名：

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

## 常见场景示例

以下各标签页均为**完整配置**，默认监听 `127.0.0.1:5353`。其中 `inline` 与 `local + hosts`（Linux/macOS）可直接运行；`local + zone_file` 需先创建对应文件，使用 `example.com` 的远程模板需替换为真实可访问 URL 与代理地址：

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

#### **remote + SOCKS5 代理**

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

## 进阶细节与格式解析规则

### 生命周期、缓存与代理约定

- `resources` 为可选数组，省略不影响服务启动；`resources[*].name` 必须非空且全局唯一。
- `type` 与 `source` 必须严格对应：`inline` → `source.data`，`local` → `source.path`，`remote` → `source.url`。
- 单资源大小上限为 **256 MiB**（适用于本地文件、远程响应体及远程缓存文件），超限会被拒绝加载。
- 远程下载仅支持含有效主机的 `http://` / `https://` URL，支持绝对和相对重定向（相对路径按原 URL 合并，受 HTTP 响应头上限约束）。
- `remote` 首次加载若命中磁盘缓存，会先用缓存启动，再在后台异步拉取最新内容；若无缓存且首次下载失败，启动会中止。
- **快照与缓存原子性**：下载内容必须通过格式解码与索引构建后才会发布新快照并更新磁盘缓存；无效内容保留旧快照与旧缓存。缓存更新先失效旧条件请求元信息（ETag / Last-Modified），再替换内容；元信息失效失败时保留旧内容，若后续元信息写入失败，下次下载不携带旧条件请求头。
- **缓存隔离与清理**：磁盘缓存按完整资源名和 URL 隔离。远程更新成功生效且缓存落盘后，会清理该目录中不再被当前配置引用的旧 `.cache` / `.meta` 文件（启动阶段会等待全部资源注册完成后再清理；下载、解析或写盘失败不触发清理）。不同配置的 WizDNS 实例应使用独立 `cache_path`，避免互相清理。
- **域名解析与 SOCKS5 代理**：`remote.source.proxy` 的 `username` / `password` 必须成对出现或同时省略（各 1~255 UTF-8 字节）。当未配置 `proxy` 且 `remote.source.url` 主机为域名，或 `proxy.address` 为域名时，使用 `bootstrap_upstream` 解析（未配置时使用第一个不带 `proxy` 的直连 `upstream.server`）；配置了 IP 形式的 `proxy.address` 时，目标 URL 域名交由 SOCKS5 代理远端解析，无需本地 bootstrap 上游。
- 直连 IPv4 或 IPv6 地址（如 `http://[::1]:8080/list.txt`）无需解析。若重定向到域名，必须有直连 bootstrap 上游，否则本次下载失败，不会调用系统 DNS。
- 资源成功加载后会驻留内存供查询使用。修改本地文件或更新远程内容后，需等待自动重载成功或重启 WizDNS 才会生效；新快照发布后会推进缓存的 policy epoch。

### 格式解析与转义细节

| 格式 | 关键解析与边界规则 |
|---|---|
| 通用转义 | `hosts`、`zone_file` 与 `domain_list` 中 `a\.b.test` 等价于 `a\046b.test`；分词符可用三位十进制转义（如空格 `\032`）。 |
| `domain_list` | 仅开头未转义的 `*.` 表示通配符；`a\*.test` 与 `a\042.test` 均匹配字面名 `a*.test`。 |
| `adguard` | 普通域名不区分大小写；结尾 `\|` 保留结束锚点（`\|example.com\|` 不匹配 `example.com.evil`），例外与 `$important` 语义一致。通配符后支持转义标签；非正则规则含转义星号或不支持的 modifier 会被跳过。 |
| `sing_box`（SRS v1–v5） | 保留嵌套 AND/OR 与取反语义，空 IP 集不退化为全匹配；在真实标签边界按二进制索引匹配，不做 IDNA 转换（国际化域名请使用客户端发送的 Punycode）。不支持条件取反仍不可判定，最终按不命中处理。超长 varint、残缺索引树、多余尾部数据或 zlib Adler-32 校验失败均拒绝加载。 |
| `zone_file` | `$ORIGIN` 与 `$TTL` 仅接受单参数；相对名称拼接 `$ORIGIN` 前须完整转义。TXT 保留引号内空白并顺序拼接多段文本。`$TTL` 与记录 TTL 范围 `0~2147483647` 秒。 |

---

## 常见错误

| 现象 / 报错 | 原因与处理 |
|---|---|
| 资源名称重复或为空 | 确保每个 `resources[*].name` 非空且全局唯一。 |
| `type` 与 `source` 不匹配 | 严格对应 `inline`→`data`（非空）、`local`→`path`、`remote`→`url`。 |
| 时间间隔格式无效 | `watch_interval` / `update_interval` 使用 `5s`/`1m`/`1h`/`1d`；`timeout` 仅支持 `s`/`m`。 |
| 远程下载失败导致启动中止 | 为 `remote` 资源配置 `cache_path`，让冷启动可先用磁盘缓存启动。 |
| `reply.resource` 校验失败 | `reply.resource` 仅支持 `hosts` 与 `zone_file`。 |
| 多实例缓存文件互相消失 | 不同配置的 WizDNS 实例须使用独立 `cache_path`，避免成功更新后互相清理旧缓存。 |
