# 上游配置（upstreams）

`upstreams` 用于定义 WizDNS 转发查询的上游 DNS 目标，分为两类：

- `server`：单个上游服务器（只用一个 DNS 服务时配置一个 `server` 即可）
- `group`：上游组，由至少 2 个不重复的 `server` 组成并按策略调度（**禁止嵌套 `group`**）。需要主备切换时，将多个服务器加入 `failover` 组并将组名写入 `default_upstream`；选择 `race` 时同一查询会并发发给多个成员，需评估额外流量与域名披露范围。

支持以下 5 种上游协议：

| 协议 | 常用端口 | 说明 |
| --- | --- | --- |
| `udp` | 53 | 标准 DNS over UDP（禁止配置 `tls`） |
| `tcp` | 53 | 标准 DNS over TCP（禁止配置 `tls`） |
| `dot` | 853 | DNS over TLS |
| `doh` | 443 | DNS over HTTPS；通过 `tls.alpn_protocols` 声明 HTTP/1.1、HTTP/2、HTTP/3 偏好顺序，仅在协议不支持或 ALPN 协商阶段切换候选 |
| `doq` | 853 | DNS over QUIC（固定使用 TLS 1.3） |

---

## 快速开始

以下配置监听本机 `127.0.0.1:5353`，将直连 UDP 服务器与加密 DoT 服务器组成 `failover` 主备组，并显式指定 `default_upstream` 与 `bootstrap_upstream`：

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
        "name": "default-group",
        "members": ["ali-udp", "cf-dot"],
        "strategy": "failover"
      }
    }
  ],
  "default_upstream": "default-group",
  "bootstrap_upstream": "ali-udp"
}
```

保存为 `config.json` 并启动：

```sh
./wizdns -c config.json
```

在另一个终端验证查询：

```sh
dig @127.0.0.1 -p 5353 example.com A
```

预期返回 `status: NOERROR` 与对应 A 记录；当 `ali-udp` 不可达时会自动故障转移到 `cf-dot`。

---

## 上游路由与调度流程

```mermaid
flowchart TD
  Q["查询进入转发阶段"] --> R{"规则指定 upstream?"}
  R -->|"是"| T["目标 server 或 group"]
  R -->|"否"| D["default_upstream（省略时沿用 bootstrap_upstream，无则取首个上游）"]
  D --> T
  T -->|"group（至少 2 个 server，禁止嵌套）"| S["按策略调度 (failover / round_robin / race / random / qname_hash / least_inflight / adaptive_score)"]
  T -->|"server"| U["单 server 预算 (query_concurrency = U, 默认 64)"]
  S --> U
  U -->|"直连"| NET["远端 DNS 服务器"]
  U -->|"配置 proxy"| P["SOCKS5 代理"]
  P --> NET
  B["bootstrap_upstream（必须为无 proxy 的直连 server）"] -.->|"解析代理与 UDP relay 域名"| P
```

---

## 字段参考

### `upstreams[*].server`

| 字段 | 类型 | 必填 | 默认值 / 范围 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | `string` | 是 | 非空，全局唯一 | 上游名称 |
| `protocol` | `string` | 是 | `udp` / `tcp` / `dot` / `doh` / `doq` | 上游协议 |
| `address` | `string` | 是 | IPv4 / IPv6 字面量 | 上游服务器 IP（不支持域名） |
| `port` | `integer` | 是 | `1~65535` | 上游端口（不允许为 `0`） |
| `tls` | `object \| null` | 否 | 加密协议自动生成安全默认 | 仅适用于 `dot` / `doh` / `doq`；`udp` / `tcp` 必须省略或为 `null` |
| `proxy` | `object \| null` | 否 | `null` | SOCKS5 代理配置 |
| `timeout` | `integer \| null` | 否 | `>= 1`（毫秒）；默认 `3000` | 单次查询超时时间 |
| `query_concurrency` | `integer \| null` | 否 | `1~4096`；默认 `64` | 单个 upstream server 的查询预算基数 |

### `server.tls`

| 字段 | 类型 | 必填 | 默认值 / 可选值 | 说明 |
| --- | --- | --- | --- | --- |
| `server_name` | `string \| null` | 否 | `null` | 证书身份名称；域名同时用于 SNI，未设置时校验 `address` 的 IP 身份 |
| `ca_file` | `string \| null` | 否 | `null` | CA 证书文件（PEM） |
| `ca_path` | `string \| null` | 否 | `null` | CA 证书目录 |
| `cert_file` | `string \| null` | 否 | `null` | 客户端证书文件（mTLS，须与 `key_file` 成对配置） |
| `key_file` | `string \| null` | 否 | `null` | 客户端私钥文件（mTLS，须与 `cert_file` 成对配置） |
| `insecure_skip_verify` | `boolean` | 否 | `false` | 跳过证书校验（危险，仅测试用途） |
| `min_version` | `string \| null` | 否 | `"1.0"` / `"1.1"` / `"1.2"` / `"1.3"` | 出站握手最低 TLS 版本。TCP 加密默认 TLS 1.2；`doq` 以及 `alpn_protocols` 仅含 `h3` 的 `doh` 固定为 TLS 1.3（仅允许省略或设为 `"1.3"`） |
| `alpn_protocols` | `string[] \| null` | 否 | 非空数组（每项 1~255 字节） | 向上游声明的 ALPN 及 DoH 版本偏好。`doh` 可填 `http/1.1` / `h2` / `h3`（省略默认优先 `h2` 并可回退到 `http/1.1`）；`doq` 仅支持 `doq` |

> 建议：TLS 类上游在 `address` 填写 IP，并在 `server.tls.server_name` 显式指定证书域名作为 SNI 与身份校验目标。

### `server.proxy`

通过 SOCKS5 代理访问上游。`udp`、`doq` 与 HTTP/3 需要代理支持 `UDP ASSOCIATE` 并放行 UDP relay 流量；仅支持 TCP 的代理无法承载这些协议。

| 字段 | 类型 | 必填 | 默认值 / 范围 | 说明 |
| --- | --- | --- | --- | --- |
| `address` | `string` | 是 | IPv4 / IPv6 或域名 | SOCKS5 代理地址（建议直接填 IP，减少对 DNS 的依赖） |
| `port` | `integer` | 是 | `1~65535` | SOCKS5 代理端口 |
| `username` | `string \| null` | 否 | 1~255 UTF-8 字节 | 用户名（与 `password` 成对出现） |
| `password` | `string \| null` | 否 | 1~255 UTF-8 字节 | 密码（与 `username` 成对出现） |

### `upstreams[*].group`

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | `string` | 是 | 非空，全局唯一 | 上游组名称 |
| `members` | `string[]` | 是 | 至少 2 个，不可重复 | 成员名称列表，仅允许引用 `server`，**禁止嵌套 `group`** 或引用自身 |
| `strategy` | `string` | 是 | 7 种受支持策略之一 | 调度策略 |

支持的 7 种 `strategy`：

| 策略 | 调度行为 | 典型适用场景 |
| --- | --- | --- |
| `failover` | 按 `members` 顺序依次尝试，直到成功 | 主备容灾、优先本地/低延迟上游 |
| `round_robin` | 按顺序轮询分发请求 | 多个等价上游均匀分摊负载 |
| `race` | 向所有成员并发提交，取最快成功响应并取消其余请求 | 对尾延迟敏感、可接受多上游额外流量与隐私暴露 |
| `random` | 随机选择一个成员 | 简单无状态分散流量 |
| `qname_hash` | 按查询域名哈希固定路由到同一成员 | 提高上游侧缓存命中率 |
| `least_inflight` | 优先选择当前在途请求数最少的成员 | 上游处理耗时差异较大的负载均衡 |
| `adaptive_score` | 基于历史成功率与延迟动态评分选择 | 多上游质量波动时的自动择优 |

---

## 常见场景示例

以下示例均监听 `127.0.0.1:5353`（最后一个带代理的示例需先在本机 `1080` / `1081` 端口运行 SOCKS5 代理）：

<!-- tabs:start -->

#### **server（UDP）**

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
        "port": 53,
        "timeout": 2000
      }
    }
  ]
}
```

#### **server（TCP）**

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

#### **server（DoT）**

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
        "name": "cf-dot",
        "protocol": "dot",
        "address": "1.1.1.1",
        "port": 853,
        "tls": {
          "server_name": "cloudflare-dns.com",
          "min_version": "1.2",
          "insecure_skip_verify": false
        },
        "timeout": 4000
      }
    }
  ]
}
```

#### **server（DoH / HTTP/2）**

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

#### **server（DoH / HTTP/3）**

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

#### **server（DoQ）**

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

#### **group（多协议 + failover）**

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

#### **group（多协议 + SOCKS5 代理 + race）**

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
          "alpn_protocols": ["h2"]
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
          "alpn_protocols": ["h3"]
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
        "members": ["google-doh", "cloudflare-doh-h3", "adguard-doq"],
        "strategy": "race"
      }
    }
  ]
}
```

<!-- tabs:end -->

---

## 进阶细节与并发调优

### 路由与校验约定

- `upstreams` 必须是数组，至少包含一个上游；当配置存在需要域名解析的 SOCKS5 代理（`proxy.address` 为域名，或 `udp`/`doq`/允许 `h3` 的 `doh` 等可能使用 UDP association 的代理上游）或远程资源（直连下载的 URL 主机为域名，或远程资源 `proxy.address` 为域名）时，必须至少配置一个不使用 `proxy` 的直连 `server` 作为 bootstrap 上游。
- `default_upstream` 可选，指定规则未命中或未配置 `rules[]` 时的默认兜底上游；可引用 `server` 或 `group`。省略时沿用 `bootstrap_upstream`；若无直连 bootstrap 上游，则使用第一个配置的 upstream。
- `bootstrap_upstream` 可选，用于解析控制面域名（`server.proxy.address`、代理返回的 UDP relay 域名、远程资源的 `proxy.address`，以及直连下载远程资源时的 URL 主机域名）；必须引用不带 `proxy` 的直连 `server`，**不能引用 `group`**。省略时自动使用第一个不带 `proxy` 的直连 `server`；若当前配置无需 bootstrap 域名解析，也可以不配置直连 `server`。
- 所有上游（`server` 与 `group`）的 `name` 必须全局唯一。
- `upstreams[*].server.address` 仅支持 IPv4/IPv6 字面量，不支持域名。
- `udp` / `tcp` 上游不允许配置 `tls`（必须省略或为 `null`）；`dot` / `doh` / `doq` 省略 `tls` 时自动生成安全默认配置。
- `server.proxy` 若配置认证，`username` 与 `password` 必须同时出现或同时省略，且各自 UTF-8 编码后为 1~255 字节。
- `group.members` 至少需要 2 个不重复的已定义 `server` 名称，不能引用其他 `group` 或自身。

### 协议、TLS 与代理细节

- **证书校验与 SNI**：默认同时校验证书信任链与服务器身份：配置 `server_name` 时校验该域名或 IP，否则校验 `address` 的 IP（IP 地址不作为 SNI 发送）。`insecure_skip_verify: true` 可显式关闭证书验证（仅限测试）。
- **DoH Host / `:authority`**：使用 `server.tls.server_name`，未设置时使用 `address`；IPv6 自动添加方括号，非默认 HTTPS 端口（443）会附加在主机后，例如 `[2001:db8::1]:8443`。
- **DoH 自动回退与预留**：首选 `h2` / `h3` 且允许回退到 `http/1.1` 时，WizDNS 启动时会预备 HTTP/1.1 候选驱动与 TLS 上下文；仅在协议不支持或 ALPN 协商阶段切换候选。首批并发查询在协议发现完成前可能失败，需要容错请配合上游组。若只需要 `h2`，显式配置 `["h2"]` 可避免额外预留。
- **信任库隔离**：启用证书验证时，同一 server 的连接与 DoH 候选共享一份 CA 信任库，每条连接独立校验对端身份；不同 server 的信任库相互隔离。
- **Fail-Fast 原则**：出站连接、超时或 DoH 非 HTTP `200` / 无效响应会立即使本次查询失败，不会在同一 server 内自动重发；高可用与故障转移请使用 `group`。
- **SOCKS5 UDP 控制连接**：代理域名及代理返回的 relay 域名由 `bootstrap_upstream` 解析。UDP association 的 TCP 控制连接必须保持打开；控制连接断开时，相关在途查询会失败。

### 单 server 并发预算（`query_concurrency`）与组边界

`query_concurrency` 控制 WizDNS 同时向单个 `server` 发起的最大查询数（范围 `1~4096`，默认 `64`）：

- 每个 `server` 的预算相互独立；指向该 server 的所有 listener、group 子请求和后台缓存 refresh 共同竞争这 `U` 个名额。增大 listener 的 `worker_count` 或 `query_concurrency` 不会扩大此预算。
- 预算或可用连接容量不足时，新查询会被拒绝并计入上游繁忙统计；本地容量不足导致的拒绝不计入远端熔断。
- 上游初始化失败会中止启动。

不同协议的并发承载方式：

| 协议 | 并发承载方式 |
| --- | --- |
| `udp` | 复用按查询预算派生的固定 UDP socket 池发送并发查询 |
| `tcp` / `dot` | 复用连接并支持查询流水线，运行时自动管理连接数 |
| `doh` | HTTP/2、HTTP/3 通过多路复用承载并发；HTTP/1.1 单连接串行处理，相同负载通常需要更多连接 |
| `doq` | 通过 QUIC stream 并发查询，运行时自动管理连接复用与数量 |

实际并发仍受远端允许的 stream 数与连接就绪状态约束。例如两个监听器同时向同一默认配置 server 转发，各占 32 个名额时即达上限 64，即使监听器仍有空余名额，新转发也可能被拒绝。

- **调优建议**：
  - 观察 `/metrics` 中的 `wizdns_upstream_budget_rejected_total`：持续增长说明预算或可用连接不足，结合上游负载评估是否调大 `query_concurrency`。
  - 若调大后 `wizdns_upstream_timeout_total` 与 `wizdns_upstream_failures_total` 同步增长，应排查上游容量、网络或代理瓶颈，必要时用 `group` 分流。
  - HTTP/1.1 场景下调高并发可能增加连接数，需同时关注本机文件描述符限制。
- **`group` 边界行为**：
  - `failover` 遇到本机内存、文件描述符或套接字缓冲区耗尽时会直接结束查询并保留原始错误；若仅是单台 server 查询名额已满，仍会尝试下一成员。
  - `race` 的每个子请求独立占用目标 server 的 `query_concurrency`（不派生额外扇出限制），前台 listener 仍只占一个查询名额。首个响应返回后，其余成员需完成取消清理才会归还名额，因此前台成功时个别成员仍可能出现预算拒绝。

---

## 常见错误

- **缺少直连 bootstrap 上游**：配置了需要域名解析的 SOCKS5 代理（域名代理或可能使用 UDP association 的代理协议）或远程资源但所有 `server` 都配置了 `proxy`，或 `bootstrap_upstream` 引用了 `group` / 带 `proxy` 的 `server`。
- **upstream 名称重复**：`server.name` 与 `group.name` 之间存在重名。
- **server 地址写成域名**：`server.address` 仅支持 IPv4/IPv6 字面量。
- **明文协议误配 `tls`**：`udp` / `tcp` 上游配置了非空的 `tls`。
- **group 成员不合法**：成员少于 2 个、存在重复、引用不存在的上游、引用了自身或其他 `group`（禁止嵌套）。
- **mTLS 或 proxy 认证字段不完整**：只写了 `cert_file` / `key_file` 之一，或只写了 `username` / `password` 之一。
- **TLS 身份校验失败**：检查 `server_name` 是否与证书匹配及 CA 是否可信；公共加密 DNS 通常需显式填写服务域名。
- **DoH / DoQ TLS 配置不匹配**：对 `doq` 或纯 `h3` 的 `doh` 设置了低于 `"1.3"` 的 `min_version`，或 `alpn_protocols` 与上游支持版本不一致。
