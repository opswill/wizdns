#### 上游配置（upstreams）

`upstreams` 用于定义 WizDNS 的上游 DNS 目标，支持两类：

- `server`：单个上游服务器
- `group`：上游组（由多个上游组成，按策略调度）

upstream 支持协议：

- `udp`
- `tcp`
- `dot`（DNS over TLS）
- `doh`（DNS over HTTPS；通过 `tls.alpn_protocols` 声明可接受的 HTTP/1.1、HTTP/2、HTTP/3 顺序，仅在协议不支持或 ALPN 协商不匹配时尝试下一候选）
- `doq`（DNS over QUIC）

---

#### 一、行为约定

- `upstreams` 必须是数组，且至少配置一个不使用 `proxy` 的直连 `server`，供代理域名解析使用。
- `default_upstream` 可选，指定规则未命中或未配置 `rules[]` 时的默认兜底上游；可引用 `server` 或 `group`。
- `bootstrap_upstream` 可选，用于解析 SOCKS5 控制面域名（`server.proxy.address` 及代理返回的 UDP relay）；必须引用不带 `proxy` 的直连 `server`，不能引用 `group`。
- 如果省略 `bootstrap_upstream`，WizDNS 使用第一个不带 `proxy` 的直连 `server`；如果省略 `default_upstream`，默认沿用 bootstrap 上游。
- `upstreams` 中每个上游（`server`/`group`）的 `name` 必须全局唯一。
- `upstreams[*].server.address` 仅支持 IP（IPv4/IPv6），不支持域名；若使用 TLS 类上游，建议显式配置 `server.tls.server_name`。
- `server.proxy` 若配置用户名密码，`username` 与 `password` 必须同时出现或同时省略；两者 UTF-8 编码后均须为 1 到 255 字节。
- `group.members` 至少需要 2 个不重复成员，成员必须引用已定义上游 `server`，且不能引用自身。

> 建议：TLS 类上游请在 `address` 中填写 IP，并在 `server.tls.server_name` 中显式指定 SNI 域名。

默认同时校验证书信任链与服务器身份：配置 `server_name` 时校验该 DNS 名称或 IP，否则校验 `address` 的 IP。IP 地址不作为 SNI 发送。`insecure_skip_verify: true` 显式关闭证书验证。

DoH 的 `Host`/`:authority` 使用 `server.tls.server_name`，未设置时使用 `address`；IPv6 自动添加方括号，非默认 HTTPS 端口会附加到主机后，例如 `[2001:db8::1]:8443`。

---

#### 二、结构示例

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
				"name": "default-upstream",
				"members": ["ali-udp", "cf-dot"],
				"strategy": "failover"
			}
		}
	],
	"default_upstream": "default-upstream",
	"bootstrap_upstream": "ali-udp"
}
```

---

#### 三、`upstreams[*].server` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 是 | 上游名称（全局唯一） |
| `protocol` | `string` | 是 | `udp` / `tcp` / `dot` / `doh` / `doq` |
| `address` | `string` | 是 | 上游地址（仅支持 IPv4/IPv6） |
| `port` | `integer` | 是 | 上游端口（1~65535） |
| `tls` | `object \| null` | 否 | 加密协议的 TLS 参数；省略时自动生成安全默认配置 |
| `proxy` | `object \| null` | 否 | SOCKS5 代理配置 |
| `timeout` | `integer \| null` | 否 | 查询超时（毫秒）；省略默认 `3000` |
| `query_concurrency` | `integer` | 否 | 单个 upstream server 的查询预算基数，范围 `1~4096`，默认 `64` |

常用协议端口：

- `udp` / `tcp`：`53`
- `dot` / `doq`：`853`
- `doh`：`443`

---

#### 四、`server.tls` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `server_name` | `string \| null` | 否 | 证书身份名称；域名同时用于 SNI，未设置时校验 `address` 的 IP 身份 |
| `ca_file` | `string \| null` | 否 | CA 证书文件 |
| `ca_path` | `string \| null` | 否 | CA 证书目录 |
| `cert_file` | `string \| null` | 否 | 客户端证书文件（mTLS，必须与 `key_file` 同时配置） |
| `key_file` | `string \| null` | 否 | 客户端私钥文件（mTLS，必须与 `cert_file` 同时配置） |
| `insecure_skip_verify` | `boolean` | 否 | 跳过证书校验（仅测试用途） |
| `min_version` | `string \| null` | 否 | TLS 版本下限：控制出站握手最低允许版本。通用可选值为 `1.0` / `1.1` / `1.2` / `1.3`；`doq` 固定为 TLS 1.3；`protocol = "doh"` 且 `alpn_protocols` 固定为纯 `h3` 时也只能使用 TLS 1.3。 |
| `alpn_protocols` | `string[] \| null` | 否 | ALPN 协议列表：控制向上游声明的应用层协议，以及 `doh` 的 HTTP 版本优先顺序。`protocol = "doh"` 时可填写 `http/1.1` / `h2` / `h3`；省略时默认优先 `h2`，并在单请求协议发现阶段回退到 `http/1.1`。并发首批查询可能因协议尚未确定而失败；需要容错时配置上游组。 |

当首选 H2/H3 且允许回退到 HTTP/1.1 时，WizDNS 启动时会为额外的 HTTP/1.1 连接准备驱动和 TLS 上下文。确认回退且原连接繁忙后，按需建立并行连接。所有连接共享同一 server 的 `query_concurrency`。如果只需要 H2，可指定 `["h2"]` 以减少预留。

启用证书验证时，同一上游服务器的连接和 DoH 候选协议共享一份 CA 信任库，每条连接独立校验对端身份。不同服务器的信任库相互隔离。

> 说明：对上游 `server` 而言，`tls` 不是强制项。省略时会按协议自动补默认配置（启用证书验证，TCP 上最低 TLS 1.2，QUIC 使用 TLS 1.3）。其中 `min_version` 只控制 TLS 版本下限，`alpn_protocols` 只控制 ALPN/DoH 版本偏好；两者作用不同。

DoH 只接受 HTTP `200` 的有效 DNS 响应。连接、超时和响应错误会使本次查询失败，不会在同一服务器内自动重发；需要故障转移时使用 `failover` 上游组。

---

#### 五、`server.proxy` 字段说明

通过 SOCKS5 代理访问上游。UDP、DoQ 和 HTTP/3 需要代理支持 UDP ASSOCIATE，并允许 UDP relay 流量；仅支持 TCP 的代理无法承载这些协议。

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `address` | `string` | 是 | SOCKS5 代理地址（支持 IPv4/IPv6 或域名） |
| `port` | `integer` | 是 | SOCKS5 代理端口 |
| `username` | `string \| null` | 否 | 用户名（与 `password` 成对出现） |
| `password` | `string \| null` | 否 | 密码（与 `username` 成对出现） |

代理域名及代理返回的 relay 域名由 `bootstrap_upstream` 解析。建议代理地址使用 IP，减少连接建立对 DNS 解析的依赖。UDP association 的 TCP 控制连接必须保持打开；控制连接断开时，相关在途查询会失败。

#### 六、单 upstream 并发说明

`query_concurrency` 控制 WizDNS 同时向该上游发起的最大查询数。默认 `64`，上限 `4096`。

- 该值直接影响出站吞吐。预算或可用连接容量不足时，新查询会被拒绝，并计入上游繁忙统计。设得太大，可能让上游过载，或耗尽本机连接数 / socket buffer。
- 每个 upstream server 的 `query_concurrency` 独立生效，不与其他 upstream 共享；所有 listener、group 子请求和后台 refresh 共同使用该 server 的名额。增加 listener 的 W 或 Q 不扩大此预算。

上游 runtime 在服务启动阶段准备，初始化失败会中止启动并回滚。固定的 driver/owner 池保留到停机；空闲连接仍可按协议超时关闭，后续查询由原 owner 重建连接。本地预算拒绝不会增加远端失败惩罚或触发熔断。

DoQ/H3 的 `ngtcp2` / `nghttp3` 原生分配由同一 server 的全部 driver 和 DoH auto 候选共享字节额度：20 MiB 加每个稳定协议对象槽 128 KiB（生产槽数为 2U）。它不预分配、不扩大查询 U；控制包或尚未结束的协议借用可在 U 未满时耗尽额度，按本地资源失败结束查询或连接，不惩罚远端健康、不自动重投。`wizdns_upstream_quic_native_*` 观测该额度；TLS 和响应 backing 单独持有。

**协议差异**

不同协议的“并发”含义不同，设置时需要注意：

- `udp`：复用按查询预算派生的固定 UDP socket 池发送并发查询。
- `tcp` / `dot`：复用连接并支持查询流水线，WizDNS 自动管理连接数量。
- `doh`：HTTP/2、HTTP/3 通过多路复用承载并发；HTTP/1.1 每条连接串行处理查询，相同负载下通常需要更多连接。
- `doq`：通过 QUIC stream 并发查询，运行时管理连接复用与数量。

实际并发还受上游允许的 stream 数和连接就绪状态约束。`query_concurrency` 是查询预算，不表示一定建立同等数量的连接。

**建议配置**

| 机器规模 | `query_concurrency` | 适用场景 |
|---|---|---|
| **小型** | `32~64` | 家庭网关、少量客户端 |
| **中型** | `64~256` | 企业内网 DNS、VPS 自建 |
| **大型** | `256~4096` | 公共 DNS、高并发网关 |

**调优方法**

- 观察 `/metrics` 中的 `wizdns_upstream_budget_rejected_total`：持续增长说明查询预算或可用连接容量不足；结合连接状态与上游负载判断是否调大 `query_concurrency`。
- 调大后如果 `wizdns_upstream_timeout_total` 和 `wizdns_upstream_failures_total` 也同步增长，应检查上游容量、网络和代理状态，必要时通过 group 分流。
- HTTP/1.1 场景下注意本机 fd 限制：并发提高可能增加连接数量，需同时观察连接数、文件描述符占用和错误计数。

#### 七、`upstreams[*].group` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 是 | 上游组名称（全局唯一） |
| `members` | `string[]` | 是 | 成员上游名称列表（至少 2 个且不能重复） |
| `strategy` | `string` | 是 | 调度策略 |

支持的 `strategy`：

- `failover`：按成员顺序依次尝试，直到成功
- `round_robin`：轮询分配请求
- `race`：向成员并发提交请求，取最快成功响应并取消其余请求。每个子请求独立取得目标 server 的 `query_concurrency` 名额；不按成员容量派生额外扇出限制，listener 查询仍只占一个名额
- `random`：随机选择成员
- `qname_hash`：按查询域名哈希路由到固定成员
- `adaptive_score`：基于历史成功率与延迟动态选择
- `least_inflight`：优先选择当前并发请求数最少的成员

`failover` 遇到本机内存、文件描述符或套接字缓冲区耗尽时，会结束本次查询，保留原始错误。单台服务器的查询名额已满时，仍可尝试下一成员。

`race` 返回首个成功响应后，其他成员需要处理取消并完成清理，才能归还各自的名额。因此客户端查询成功时，个别上游仍可能出现预算拒绝。

---

#### 八、完整示例

<!-- tabs:start -->

#### **server（UDP）**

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
				"name": "cf-dot",
				"protocol": "dot",
				"address": "1.1.1.1",
				"port": 853,
				"tls": {
					"server_name": "cloudflare-dns.com",
					"ca_file": "certs/ca.pem",
					"min_version": "1.2",
					"insecure_skip_verify": false
				},
				"timeout": 4000
			}
		}
	]
}
```

#### **server（DoH）**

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

#### **server（DoH over HTTP/3）**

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
	"$schema": "./config.schema.json",
	"listeners": [
		{
			"name": "udp-main",
			"protocol": "udp",
			"address": "0.0.0.0",
			"port": 53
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

#### **group（多协议 + proxy + race）**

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
                    "alpn_protocols": [
                        "h2"
                    ]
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
                    "alpn_protocols": [
                        "h3"
                    ]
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
                "members": [
                    "google-doh",
                    "cloudflare-doh-h3",
                    "adguard-doq"
                ],
                "strategy": "race"
            }
        }
    ]
}
```

<!-- tabs:end -->

---

#### 九、常见错误

- **upstream 名称重复**：`server.name` 与 `group.name` 不能重名。
- **server 地址写成域名**：`server.address` 仅支持 IP。
- **group 引用不存在成员**：`group.members` 里出现未定义上游名称。
- **group 自引用**：`group.members` 不能包含自己的 `group.name`。
- **策略拼写错误**：`strategy` 必须是受支持值之一。
- **proxy 认证字段不完整**：只写 `username` 或只写 `password`。
- **TLS 身份校验失败**：检查 `server_name` 是否与证书匹配，以及 CA 是否可信；公共 DNS 服务通常需要显式填写服务域名。
- **DoH 协议不兼容**：检查上游支持的 HTTP 版本，并相应调整 `tls.alpn_protocols`。
