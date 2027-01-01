#### 资源配置（resources）

`resources` 用于接入域名/IP/Zone 规则等外部数据，供规则匹配与响应构造复用。

支持数据源类型：

- `inline`：内联数据
- `local`：本地文件
- `remote`：远程 URL（HTTP/HTTPS）

支持数据格式：

- `hosts`：`/etc/hosts` 风格（`IP domain [aliases...]`）。
- `domain_list`：域名列表（每行一个，支持正则行）。
- `addr_list`：IP/CIDR 列表（IPv4、IPv6、CIDR）。
- `sing_box`：sing-box SRS 二进制规则集，保留嵌套 AND/OR 和取反语义；显式空 IP 集合不会退化为无条件规则。变长整数超出 64 位或 10 字节、紧凑索引树结构不完整、声明规则之后仍有解压内容或 zlib Adler-32 校验失败时拒绝加载。
- `adguard`：AdGuard DNS 规则格式。
- `zone_file`：Zone 文件；`$ORIGIN` 和 `$TTL` 各接受一个参数，多余参数会导致加载失败。TXT 保留引号内空白，支持反斜杠转义和三位十进制字节转义，多段文本按顺序拼接。 `$TTL` 和记录 TTL 的范围为 0–2147483647 秒。

名称按文件格式分词后解析。`hosts`、`zone_file` 和 `domain_list` 中的 `a\.b.test` 与 `a\046b.test` 等价。分词符可用十进制转义，例如空格写成 `\032`。Zone 的相对名称在拼接 `$ORIGIN` 前必须有完整的转义。

- `domain_list` 中，只有开头未转义的 `*.` 表示通配符。`a\*.test` 和 `a\042.test` 都匹配字面名称 `a*.test`。
- AdGuard 可在通配符后使用转义标签。例如 `||*.a\.b.test^` 匹配 `x.a\.b.test`，不会匹配 `x.a.b.test`。星号在 AdGuard 紧凑索引中保留为通配符，含转义星号的非正则规则会被跳过。需要匹配字面星号时可用正则。
- SRS v1–v5 按原始二进制索引匹配，后缀从真实标签边界开始。查询不自动转换 IDNA。常规国际化域名请使用客户端实际发送的 Punycode，例如 `xn--fiq228c.test`。若直接发送 `中文.test` 的 UTF-8 字节，匹配文本为 `\228\184\173\230\150\135.test`，不会命中 SRS 中直接存储的 Unicode 文本。

SRS 中资源匹配不支持的条件（如网络费用状态）在逻辑取反后仍不可判定，不会因此命中。OR 中明确命中的分支、AND 中明确不命中的分支仍可决定结果；最终仍不可判定时按资源不命中处理。

---

#### 一、行为约定

- `resources` 为可选数组；未配置时不影响服务启动。
- `resources[*].name` 必须全局唯一。
- `type` 与 `source` 必须匹配：
	- `inline` → `source.data`
	- `local` → `source.path`
	- `remote` → `source.url`
- `remote` 仅支持 `http://` / `https://`。
- `local` 在 `auto_reload=true` 时会定期检查文件变更并自动重载。
- 本地文件、远程响应体和远程缓存文件最大为 256 MiB；超限内容会被拒绝加载。
- 远程下载支持绝对和相对 HTTP/HTTPS 重定向；相对路径按原 URL 合并，不受额外的 256 字节路径限制，仍受 HTTP 响应头上限约束。
- `remote` 在首次加载时若命中缓存，会先用缓存启动，再后台异步拉取最新内容。
- 下载内容通过格式解析与索引构建后才更新磁盘缓存；无效内容保留旧快照及旧缓存。缓存更新先失效旧条件请求元信息，再替换内容；元信息失效失败时保留旧内容。若后续元信息写入失败，下次下载不携带旧 ETag/Last-Modified。
- 磁盘缓存按完整资源名和 URL 隔离，文件名前缀的字符替换或截断不影响隔离。缓存未命中时需要下载资源。
- `remote.source.proxy` 支持 SOCKS5 代理；用户名和密码必须同时配置或同时省略，UTF-8 编码后均须为 1 到 255 字节。
- 当 `remote.source.proxy.address` 使用域名时，WizDNS 会使用 `bootstrap_upstream` 完成解析；未配置时使用第一个不带 `proxy` 的 `upstream.server`。

资源成功加载后会保存在内存中供查询使用。修改本地文件或更新远程内容后，需要等待自动重载成功，或重启 WizDNS，规则才能使用新内容。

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

#### 三、`resources[*]` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 是 | 资源名称（全局唯一，用于规则引用） |
| `type` | `string` | 是 | `inline` / `local` / `remote` |
| `format` | `string` | 是 | `hosts` / `domain_list` / `addr_list` / `sing_box` / `adguard` / `zone_file` |
| `source` | `object` | 是 | 数据源配置（结构随 `type` 变化） |

---

#### 四、`source` 字段说明

##### 1）`type = inline`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `data` | `string[]` | 是 | 内联数据行，按 `format` 解释 |

##### 2）`type = local`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `path` | `string` | 是 | 本地文件路径 |
| `auto_reload` | `boolean` | 否 | 是否启用自动重载，默认 `false` |
| `watch_interval` | `string \| null` | 否 | 文件轮询间隔（如 `5s`/`1m`/`1h`/`1d`）；未配置时默认按 `60s` 检查 |

##### 3）`type = remote`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `url` | `string` | 是 | 远程地址，仅支持 HTTP/HTTPS |
| `update_interval` | `string \| 0` | 否 | 自动更新间隔（如 `5s`/`1m`/`1h`/`1d`）；未配置时默认 `1d`；设为 `0` 关闭自动更新 |
| `cache_path` | `string \| null` | 否 | 本地缓存目录（强烈建议配置） |
| `timeout` | `string \| null` | 否 | 下载超时，默认 `30s`（支持 `s/m`） |
| `retry` | `integer` | 否 | 首次下载发生可恢复错误后的额外重试次数，默认 `0`（内存不足、永久 HTTP 4xx、429、非法响应（含 chunked 编码）及超限响应不重试；退避窗口不超过单次下载 `timeout` 和内部 5 分钟上限；`0` 表示仅尝试一次） |
| `proxy` | `object \| null` | 否 | 当前远程资源专用的 SOCKS5 代理配置 |

远程资源成功更新并生效、且缓存成功写入磁盘后，会清理该目录中不再被当前配置引用的旧 `.cache`、`.meta` 文件，保留所有当前配置资源的缓存。启动阶段会等待全部资源注册完成后再清理；下载、解析或缓存写入失败时不触发清理。目录中普通文件不会按缓存清理，但不要存放仿照缓存命名的其他文件。不同配置的 WizDNS 实例应使用独立缓存目录，避免互相清理。

##### 4）`type = remote` 下的 `proxy`

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `address` | `string` | 是 | SOCKS5 代理地址，支持 IPv4/IPv6 或域名 |
| `port` | `integer` | 是 | SOCKS5 代理端口 |
| `username` | `string \| null` | 否 | 用户名，需与 `password` 成对出现 |
| `password` | `string \| null` | 否 | 密码，需与 `username` 成对出现 |

---

#### 五、在规则中引用资源

`resources[*].name` 可在规则匹配条件中引用（以下字段均为字符串数组）：

- `rules[*].request[*].match.qname.resource`
- `rules[*].request[*].match.source_addr.resource`
- `rules[*].response[*].match.answer.name.resource`（`authority` / `additional` 同理）
- `rules[*].response[*].match.answer.rdata.addr.resource`（`authority` / `additional` 同理）
- `rules[*].response[*].match.answer.rdata.domain.resource`（`authority` / `additional` 同理）

也可在 `reply` 动作中通过 `reply.resource`（字符串）引用资源生成响应。

> 说明：`reply.resource` 当前仅支持 `hosts` 和 `zone_file` 格式资源；`zone_file` 可输出的 RR 类型见 [reply 动作](/cn/configuration/rules/actions.md#三reply)。

示例（`qname.resource`）：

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

#### 六、完整示例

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

普通域名规则不区分大小写；结尾 `|` 保留结束锚点，例如 `|example.com|` 不匹配 `example.com.evil`。例外规则和 `$important` 规则遵循相同的锚点语义。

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
