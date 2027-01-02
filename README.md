<div align="center">

# WizDNS

**W**izDNS **I**s **Z**ig-powered **DNS**.

基于 Zig 构建的高性能、跨平台、多协议 DNS 代理服务器，支持规则分流、拦截、自定义回复、多策略上游与统一 DNS 缓存。

<p>
  <code>UDP</code> · <code>TCP</code> · <code>DoT</code> · <code>DoH/1–3</code> · <code>DoQ</code> · <code>SOCKS5</code>
  <br />
  <code>Rules</code> · <code>Resources</code> · <code>Cache</code> · <code>Metrics</code> · <code>JSON Schema</code>
</p>

<p>
  <a href="https://github.com/opswill/wizdns/actions/workflows/ci.yml"><img src="https://github.com/opswill/wizdns/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/opswill/wizdns/releases"><img src="https://img.shields.io/github/v/release/opswill/wizdns?include_prereleases&amp;label=release" alt="Release" /></a>
  <a href="https://opswill.github.io/wizdns/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-42b983?logo=githubpages&amp;logoColor=white" alt="Docs" /></a>
  <a href="https://ziglang.org/download/"><img src="https://img.shields.io/badge/Zig-0.17.1%2B-F7A41D?logo=zig&amp;logoColor=white" alt="Zig 0.17.1+" /></a>
</p>

<p>
  <strong>中文</strong> · <a href="README.en.md">English</a> · <a href="https://opswill.github.io/wizdns/#/cn/">在线文档</a>
</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#工作原理与配置">原理与配置</a> ·
  <a href="#docker-部署">Docker</a> ·
  <a href="#从源码构建">源码构建</a> ·
  <a href="#文档与-schema">文档与 Schema</a>
</p>

</div>

---

## 核心特性

| 能力 | 说明 |
|---|---|
| **多协议监听与转发** | 入站与上游均支持 `UDP`、`TCP`、`DoT`、`DoH`（通过 `tls.alpn_protocols` 控制 HTTP/1.1、HTTP/2、HTTP/3）和 `DoQ`；上游与远程资源支持通过 `SOCKS5` 代理访问。 |
| **两阶段规则引擎** | 支持请求阶段（域名、客户端 IP、查询类型、监听器、标志位、EDNS、时间段、标记）与响应阶段（响应码、标志位、Answer/Authority/Additional 记录）匹配；动作涵盖 `forward`、`reply`、`reject`（错误码或静默 `drop`）、`modify`、`continue` 与 `accept`。 |
| **多源外部资源** | 支持 `inline`、`local`（可自动重载）与 `remote`（可定时更新与本地缓存）三类来源，内置 `hosts`、`domain_list`、`addr_list`、`sing_box`（SRS v1–v5）、`adguard` 与 `zone_file` 六种格式。 |
| **多策略上游组** | 将多个独立 `server` 组合为 `group`（不支持嵌套），支持 `failover`、`race`、`round_robin`、`random`、`qname_hash`、`least_inflight` 与 `adaptive_score`，内置异常隔离与探测恢复。 |
| **路由后统一缓存** | 按逻辑上游与有效查询复用最终答复，支持 RFC 2308 负缓存、过期返回（`stale_ttl`）、后台预取（`prefetch_threshold`），并可在单条转发中通过 `cache: false` 绕过。 |
| **观测与配置校验** | 内置分级日志（`debug`/`info`/`warn`/`error`/`err`）与按大小/按天 gzip 轮转；开启 `global.metrics` 后提供 `/metrics`（Prometheus）、`/stats`（JSON）与 `/health`；提供中英文 [config.schema.json](config.schema.json)。 |

---

## 快速开始

### 1. 下载发布包

前往 [GitHub Releases](https://github.com/opswill/wizdns/releases) 下载对应平台与架构的归档并解压（支持 Linux、macOS、FreeBSD 与 Windows）。

### 2. 创建最小配置

将以下**完整配置**保存为 `config.json`（仅监听本机 UDP `5353`，无需 53 端口权限，查询转发至 `1.1.1.1`）：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

> [!TIP]
> 顶层 `"$schema"` 可在 VS Code 等编辑器中启用中英文补全与实时校验，WizDNS 启动时会自动忽略它；在本地仓库中可写为 `"./config.schema.json"`。

### 3. 启动与验证

启动代理（最小配置省略了 `global.log`，默认不输出运行日志）：

```sh
# Linux / macOS / FreeBSD
./wizdns -c config.json
```

```powershell
# Windows PowerShell
.\wizdns.exe -c .\config.json
```

在另一个终端显式指定地址和端口进行验证（不会改动系统 DNS）：

```sh
dig @127.0.0.1 -p 5353 example.com A
```

```powershell
nslookup -type=A -port=5353 example.com 127.0.0.1
```

使用 `dig` 时，确认 `SERVER` 为 `127.0.0.1#5353`、状态为 `NOERROR` 且 `ANSWER SECTION` 返回 A 记录；使用 `nslookup` 时，确认域名下方返回 IPv4 地址。

### 命令行参数

| 参数 | 说明 |
|---|---|
| `-c, --config <path>` | 指定配置文件路径（默认读取当前目录的 `config.json`） |
| `-h, --help` | 显示命令行帮助并退出 |
| `--version` | 显示 WizDNS 版本与构建所用 Zig 版本并退出 |

---

## 工作原理与配置

### 查询处理流程

WizDNS 的核心执行顺序是：**请求规则每次必走，选定目标上游后再查缓存**。缓存命中时直接返回已完成响应处理的最终答复；未命中或绕过缓存时才查询上游并执行对应规则的响应处理。

```mermaid
flowchart TD
  C["客户端请求"] --> L["Listener (UDP / TCP / DoT / DoH / DoQ)"]
  L --> REQ["请求规则与路由 (rules.request + resources)"]
  REQ -- "reply / reject(rcode)" --> RET["返回客户端"]
  REQ -- "reject(drop)" --> DROP["静默丢弃"]
  REQ -- "forward / default_upstream" --> CACHE{"DNS 缓存命中?"}
  CACHE -- "命中" --> RET
  CACHE -- "未命中或 cache: false" --> UP["查询上游 (server / group)"]
  UP --> RESP["响应规则 (rules.response)"]
  RESP -- "continue (可选 mark)" --> REQ
  RESP -- "完成" --> STORE["写入缓存 (若可复用)"] --> RET
```

### 顶层配置结构

配置文件为单个 JSON 对象，由 7 个顶层字段组成（仅前两项必填）：

| 字段 | 必填 | 作用 |
|---|---|---|
| `listeners` | 是 | 入站监听端点，定义协议、监听地址、端口与 TLS 证书 |
| `upstreams` | 是 | 上游服务器（`server`）及策略分组（`group`） |
| `default_upstream` | 否 | 未命中规则时的默认上游，可引用 `server` 或 `group` |
| `bootstrap_upstream` | 否 | 解析 SOCKS5 代理域名的直连上游（仅可引用无代理的 `server`） |
| `rules` | 否 | 按顺序执行的请求/响应匹配规则，首个终止动作生效 |
| `resources` | 否 | 供规则引用的域名、IP、hosts、SRS、AdGuard 与 Zone 数据源 |
| `global` | 否 | 全局日志（`log`）、DNS 缓存（`cache`）与监控端口（`metrics`） |

### 进阶完整配置示例

以下是一份**完整配置**，组合了日志、DNS 缓存（含过期返回与后台预取）、监控接口、内联拦截列表、后缀分流与加密上游故障切换组，可直接保存为 `config.json` 运行：

<details>
<summary>展开完整配置：分流 + 广告拦截 + 加密上游故障切换 + 缓存 + 监控</summary>

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "log": {
      "level": "info",
      "output": "console"
    },
    "cache": {
      "max_entries": 10000,
      "stale_ttl": 3600,
      "prefetch_threshold": 0.1
    },
    "metrics": {
      "address": "127.0.0.1",
      "port": 9153
    }
  },
  "listeners": [
    {
      "name": "local-udp",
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
          "alpn_protocols": ["h2", "http/1.1"]
        }
      }
    },
    {
      "server": {
        "name": "quad9-dot",
        "protocol": "dot",
        "address": "9.9.9.9",
        "port": 853,
        "tls": {
          "server_name": "dns.quad9.net"
        }
      }
    },
    {
      "group": {
        "name": "global-failover",
        "members": ["cf-doh", "quad9-dot"],
        "strategy": "failover"
      }
    }
  ],
  "default_upstream": "global-failover",
  "resources": [
    {
      "name": "blocked-domains",
      "type": "inline",
      "format": "domain_list",
      "source": {
        "data": ["ads.example.com", "tracker.example.net"]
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
    },
    {
      "name": "cn-direct",
      "request": [
        {
          "match": {
            "qname": {
              "suffix": ["cn"]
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

启动后可逐项验证：
- **拦截规则**：`dig @127.0.0.1 -p 5353 ads.example.com A` → 返回 `NXDOMAIN`
- **分流与默认组**：`dig @127.0.0.1 -p 5353 example.cn A`（走 `ali-udp`）、`dig @127.0.0.1 -p 5353 example.com A`（走 `global-failover`）
- **健康与统计**：`curl http://127.0.0.1:9153/health`、`curl http://127.0.0.1:9153/stats`

</details>

> [!NOTE]
> 局域网服务与 DoT / DoH / DoQ 加密监听器配置见 [安装与部署](docs/cn/install.md)、[监听器配置](docs/cn/configuration/listeners.md) 与 [场景示例](docs/cn/examples.md)。

---

## Docker 部署

官方多架构镜像（`linux/amd64`、`linux/arm64`）发布于 `ghcr.io/opswill/wizdns`。镜像内置 `/etc/wizdns/config.json`，在容器内监听 UDP `0.0.0.0:53` 并转发至 `223.5.5.5:53`（日志级别 `debug`）。

确认本机 UDP `5353` 空闲后，直接运行并验证：

```sh
docker run -d --name wizdns -p 127.0.0.1:5353:53/udp ghcr.io/opswill/wizdns:latest
docker logs wizdns
dig @127.0.0.1 -p 5353 example.com A
```

使用自定义配置时，只读挂载到 `/etc/wizdns/config.json`（`-v /path/to/config.json:/etc/wizdns/config.json:ro`）并映射相应端口。双协议监听、持久化挂载与 systemd 部署见 [安装与部署](docs/cn/install.md)。

---

## 从源码构建

- **环境要求**：[Zig 0.17.1+](https://ziglang.org/download/)，以及构建 C 依赖（BoringSSL、PCRE2、nghttp2、ngtcp2、nghttp3）所需的 Git、CMake、Ninja（Windows x86/x86_64 另需 NASM；macOS 需 Xcode Command Line Tools）。

```sh
zig build deps-fetch                       # 按 deps.lock 拉取第三方依赖源码
zig build deps                             # 构建当前目标的静态第三方依赖
zig build --release=fast -Dcpu=baseline    # 构建发布二进制，产物位于 zig-out/bin/
zig build test                             # 运行离线模块测试与架构边界检查
```

交叉编译、打包与依赖管理见 [构建与打包](docs/cn/development/build.md)，完整测试套件见 [测试体系](docs/cn/development/testing.md)。

---

## 文档与 Schema

- **在线文档**：[https://opswill.github.io/wizdns/](https://opswill.github.io/wizdns/)（支持中文 / English 切换）
- **JSON Schema**：[config.schema.json](config.schema.json)（内置中英文说明，支持编辑器自动补全与校验）
- **仓库内文档**：
  - [快速开始](docs/cn/quick-start.md) — 下载、启动、验证与常见排错
  - [安装与部署](docs/cn/install.md) — 发布包、Docker、systemd 与端口权限
  - [配置总览](docs/cn/configuration/overview.md) — 监听器、上游、规则、资源、缓存、日志与监控
  - [场景示例](docs/cn/examples.md) — 分流、去广告、故障切换、本地 hosts 与加密监听模板
  - [开发与测试](docs/cn/development/architecture.md) — [架构与开发规范](docs/cn/development/architecture.md) · [构建与打包](docs/cn/development/build.md) · [测试体系](docs/cn/development/testing.md) · [基准测试与内存工具](docs/cn/development/benchmark.md)
