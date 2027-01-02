# 场景示例

每个标签页均是一份**完整、可直接运行的配置**。复制任意模板保存为 `config.json`，在同目录执行 `./wizdns -c config.json`（Windows 为 `.\wizdns.exe -c .\config.json`）。切换模板前请先停止上一个实例。

> 除 DoH 模板监听 `127.0.0.1:8443` 外，其余模板均仅监听本机 UDP `127.0.0.1:5353`。请确认示例上游在当前网络可达，或替换为本地可用的 DNS 服务器。如需服务局域网，见[安装与部署](/cn/install.md)。

## 场景速览

| 模板 | 核心能力 | 前置要求 |
| --- | --- | --- |
| 最小配置 | 单 UDP 监听 + 单 UDP 上游 | 无 |
| DoH 监听 | 本地 HTTPS 监听（HTTP/2 + HTTP/1.1） | PEM 证书与私钥 |
| 按域名后缀分流 | `.cn` 走国内 UDP，其余走 Cloudflare DoH | 可访问 `223.5.5.5:53` 与 `1.1.1.1:443` |
| 广告拦截 | 加载远程 AdGuard 规则集并返回 `NXDOMAIN` | 进程可写入 `.cache/resources` |
| 上游容灾 | `failover` 上游组从 UDP 自动切换至 DoT | 可访问 TCP `853` |
| 本地 Hosts 覆盖 | 匹配本地 `hosts.txt` 直答，未命中转发上游 | 工作目录下创建 `hosts.txt` |

## 场景模板

<!-- tabs:start -->

#### **最小配置**

- **目标**：运行单个本地 UDP 监听器并转发至单个 UDP 上游，用于快速连通性测试。
- **验证**：执行 `dig @127.0.0.1 -p 5353 example.com A`，确认返回 `NOERROR` 与 A 记录。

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

#### **DoH 监听**

- **目标**：在本机验证 DoH（DNS over HTTPS）入站监听，同时支持 HTTP/2 与 HTTP/1.1。
- **前提**：将 `cert_file` 和 `key_file` 替换为实际 PEM 证书与私钥路径。
- **验证**：在本地 DoH 客户端填写 `https://dns.example.com:8443/dns-query`（将域名改为证书覆盖的名称并解析到 `127.0.0.1`），或用支持 DoH 的 `dig` 执行 `dig @127.0.0.1 -p 8443 +https example.com A`。此模板仅加密客户端到 WizDNS 的连接。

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

#### **按域名后缀分流**

- **目标**：`.cn` 域名转发至 `ali-udp`，其余请求走 `default_upstream`（`cf-doh`）。
- **验证**：在顶层加入 `"global": {"log": {"level": "debug"}}` 重启后，分别执行 `dig @127.0.0.1 -p 5353 example.cn A` 和 `dig @127.0.0.1 -p 5353 example.com A`，在日志中核对所选上游名称。分流仅依据域名后缀，与返回 IP 归属地无关。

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

#### **广告拦截**

- **目标**：使用远程 AdGuard 格式域名列表拦截广告域名，每 24 小时自动更新并缓存至 `.cache/resources`。
- **前提**：运行用户对 `.cache/resources` 目录具备写权限。
- **验证**：从已加载列表中任选一个被拦截且无例外规则的域名，执行 `dig @127.0.0.1 -p 5353 <blocked-domain> A` 应返回 `NXDOMAIN`；再执行 `dig @127.0.0.1 -p 5353 example.com A` 确认未命中域名仍正常转发。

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

#### **上游容灾**

- **目标**：通过 `failover` 上游组实现主备切换——主上游 `ali-udp` 不可用时自动切换至备用 DoT 上游 `cf-dot`。
- **验证**：开启 `debug` 日志并执行 `dig @127.0.0.1 -p 5353 example.com A`，确认正常走 `ali-udp`；在隔离环境中模拟主上游不可达后重试查询，确认日志切换至 `cf-dot`（需可访问 TCP `853`）。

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

#### **本地 Hosts 覆盖**

- **目标**：优先从本地 `hosts.txt` 直接回复，未命中则转发上游，每 5 分钟自动检查文件变更。
- **前提**：在工作目录新建 `hosts.txt`，写入 `192.0.2.10 printer.test`。
- **验证**：启动后执行 `dig @127.0.0.1 -p 5353 printer.test A +short`，预期输出 `192.0.2.10`。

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

## 组合与扩展模板

可以将多个模板合并到同一份 `config.json` 中（例如「本地 Hosts + 广告拦截 + 域名分流 + 上游容灾」）：

- **按数组合并**：分别合并 `listeners`、`upstreams`、`rules` 和 `resources`，确保每个条目在同类数组中的 `name` 唯一。
- **注意规则顺序**：`rules` 按从上到下顺序求值，通常将 `reply`（本地 Hosts）和 `reject`（广告拦截）放在 `forward`（分流路由）之前。
- **显式指定默认上游**：配置多个上游时，设置顶层 `default_upstream` 明确未命中规则时的转发目标。
- **按需启用全局能力**：可在顶层加入 `global.cache`（DNS 缓存）、`global.log`（运行日志）和 `global.metrics`（Prometheus 指标），详见[全局配置](/cn/configuration/global.md)。

## 排错建议

| 问题 | 排查步骤 |
| --- | --- |
| 启动失败 | 检查配置字段拼写与类型，根据报错中的行列号定位问题 |
| TLS 连接失败 | 核对证书路径、私钥路径与监听协议配置是否正确 |
| 查询无响应 | 在独立实例中改用最小配置排查上游连通性 |
| 规则未生效 | 开启 `debug` 日志，查看规则匹配与动作执行详情 |
| 远程资源加载失败 | 检查 URL、代理设置与缓存目录权限；首次启动无有效缓存时，必须成功下载资源 |

## 延伸阅读

- [上游配置](/cn/configuration/upstreams.md)：了解 DoH3、DoQ、SOCKS5 代理及更多上游组策略。
- [资源配置](/cn/configuration/resources.md)：了解内联、本地与远程资源的格式和缓存策略。
- [规则示例与常见错误](/cn/configuration/rules/examples.md)：查看响应阶段规则、IP 分流与多阶段匹配示例。
