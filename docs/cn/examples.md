# 场景示例

本页提供常见使用场景的完整配置模板，可直接复制使用。

将所需模板保存为 `config.json`，再用 `wizdns -c config.json` 启动。需要证书、本地资源文件或 SOCKS5 代理的模板，请先按自己的环境修改对应路径和地址。

仓库根目录的 `config.json` 也提供了 UDP 监听与单上游配置；Linux systemd 托管部署注意事项见[安装](/cn/install.md)。

---

## 场景模板

<!-- tabs:start -->

#### **最小配置**

UDP 监听 + 单上游，最简可运行配置：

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
    ]
}
```

#### **DoH 监听**

对外提供 DoH 服务（需要 TLS 证书）：

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "doh-main",
            "protocol": "doh",
            "address": "0.0.0.0",
            "port": 443,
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

#### **国内外分流**

根据域名后缀路由到不同上游：`.cn` 域名使用 `ali-udp`，其余请求使用 `cf-doh`。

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
    "default_upstream": "cf-doh",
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
        }
    ]
}
```

#### **广告拦截**

使用远程域名列表拦截广告域名：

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

#### **上游容灾**

主上游失败时自动切换到备用上游：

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

#### **本地 Hosts 覆盖**

从本地 hosts 文件回复，未命中则转发上游：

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
                "path": "/etc/hosts",
                "auto_reload": true,
                "watch_interval": "5m"
            }
        }
    ]
}
```

<!-- tabs:end -->

---

## 排错建议

| 问题 | 排查步骤 |
|---|---|
| 启动失败 | 检查配置字段拼写与类型，查看错误信息中的行列号 |
| TLS 连接失败 | 检查证书路径、私钥路径与监听协议配置是否正确 |
| 查询无响应 | 先去掉规则，确认上游连通性 |
| 规则未生效 | 开启 `debug` 日志，查看规则匹配和动作执行详情 |
| 远程资源加载失败 | 检查 URL、代理和缓存目录权限；首次启动没有有效缓存时，必须成功下载资源 |
