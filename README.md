<div align="center">

# WizDNS

**W**izDNS **I**s **Z**ig-powered **DNS**.

一个基于 Zig 构建的高性能、跨平台、多协议 DNS 代理服务器，支持按规则分流、拦截、自定义回复、多策略上游与双层缓存。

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
  <a href="#docker-部署">Docker 部署</a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#文档与-schema">文档与 Schema</a>
</p>

</div>

---

## 核心特性

| 能力 | 说明 |
|---|---|
| **多协议接入与转发** | 同时支持 `UDP`、`TCP`、`DoT`、`DoH`（HTTP/1.1、HTTP/2、HTTP/3）和 `DoQ` 监听与上游转发，支持通过 SOCKS5 代理访问上游与远程资源。 |
| **规则与资源引擎** | 按域名、客户端地址、查询类型、EDNS、时间段、响应内容等条件匹配，支持转发、拒绝、自定义回复、报文改写与标记接力；内置 `hosts`、域名/IP 列表、`sing-box` SRS v1–v5、AdGuard 与 RFC 1035 Zone File 资源格式。 |
| **多策略上游组** | 支持故障切换（`failover`）、并发竞速（`race`）、轮询（`round_robin`）、随机（`random`）、域名哈希（`qname_hash`）、最小并发（`least_inflight`）与自适应评分（`adaptive_score`），自动屏蔽异常节点并探测恢复。 |
| **双层 DNS 缓存** | 提供规则前 `packet` 缓存与路由后 `response` 缓存，支持乐观缓存（serve-stale）与后台刷新。 |
| **观测与运维友好** | 内置结构化日志与自动轮转、Prometheus `/metrics`、JSON `/stats` 与 `/health` 探针，以及带中英文提示的 [config.schema.json](config.schema.json)。 |

---

## 快速开始

### 1. 下载发布包

前往 [GitHub Releases](https://github.com/opswill/wizdns/releases) 下载对应系统和 CPU 架构的归档并解压（支持 Linux、macOS、FreeBSD 和 Windows）。

### 2. 准备配置文件

将以下内容保存为 `config.json`（仅监听本机 UDP `5353`，将查询转发到 `1.1.1.1`）：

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
> 在配置顶层加入 `"$schema"` 字段后，VS Code 等编辑器会自动提供中英文补全和校验；如果已在本地克隆仓库，可将其改为 `"./config.schema.json"`。

### 3. 启动并验证

```sh
# Linux / macOS
./wizdns -c config.json

# Windows PowerShell
.\wizdns.exe -c .\config.json
```

在另一个终端验证解析：

```sh
dig @127.0.0.1 -p 5353 example.com A
```

### 命令行参数

| 参数 | 说明 |
|---|---|
| `-c, --config <path>` | 指定配置文件路径（默认当前目录下的 `config.json`） |
| `-h, --help` | 显示命令行帮助 |
| `--version` | 显示 WizDNS 版本与构建所用的 Zig 版本 |

> [!NOTE]
> 需要为局域网提供服务，或启用 DoT / DoH / DoQ 加密监听时，请查看 [安装与部署](docs/cn/install.md) 与 [监听器配置](docs/cn/configuration/listeners.md)。

---

## Docker 部署

```sh
docker run -d --name wizdns \
  --restart unless-stopped \
  -p 53:53/udp \
  -p 53:53/tcp \
  -v /path/to/config.json:/etc/wizdns/config.json:ro \
  ghcr.io/opswill/wizdns:latest
```

镜像默认执行 `wizdns -c /etc/wizdns/config.json`。如果启用了远程资源缓存、日志落盘或 TLS 证书，请将对应目录挂载进容器。详见 [安装与部署](docs/cn/install.md)。

---

## 从源码构建

### 环境要求

- **Zig**：[0.17.1+](https://ziglang.org/download/)
- **C 依赖构建工具**（构建 BoringSSL、PCRE2、nghttp2、ngtcp2、nghttp3）：Git、CMake、Ninja（Windows x86/x86_64 另需 NASM，macOS 需 Xcode Command Line Tools）

### 构建与测试

```sh
zig build deps-fetch                       # 按 deps.lock 拉取第三方依赖源码
zig build deps                             # 构建当前目标的静态第三方依赖
zig build --release=fast -Dcpu=baseline    # 构建发布二进制，产物安装到 zig-out/bin/
zig build test                             # 运行离线模块测试
```

<details>
<summary>更多构建、交叉编译与测试命令</summary>

```sh
# 全静态 Linux 二进制（musl）
zig build deps -Dtarget=x86_64-linux-musl
zig build --release=fast -Dcpu=baseline -Dtarget=x86_64-linux-musl

# 打包发布归档
zig build package -Dtarget=x86_64-linux-musl --release=fast -Dcpu=baseline

# 集成测试、全量测试与基准测试
zig build test-integration                 # 本地进程集成测试（离线）
zig build test-all                         # 运行当前配置下全部测试（含公网 test-network）
zig build test -Dtest-filter=config        # 按子串过滤用例
zig build bench -- proxy                   # 运行代理路径基准测试（需 Python 3）

# 诊断与清理
zig build doctor                           # 检查构建环境与依赖
zig build format -Dfmt-check=true          # 检查源码格式
zig build clean                            # 清理 zig-out/ 与 .zig-cache/
```

完整的跨平台编译选项与 macOS SDK 管理请见 [构建与打包](docs/cn/development/build.md)，测试说明请见 [测试体系](docs/cn/development/testing.md)。

</details>

---

## 文档与 Schema

- **在线文档（GitHub Pages）**：[https://opswill.github.io/wizdns/](https://opswill.github.io/wizdns/)（支持中文与 English 切换）
- **配置 Schema**：[config.schema.json](config.schema.json)（内置中英文说明，可用于编辑器自动补全与配置校验）
- **仓库内文档导航**：
  - [快速开始](docs/cn/quick-start.md) — 下载、启动与验证查询
  - [安装与部署](docs/cn/install.md) — 发布包、Docker、systemd 与权限说明
  - [配置总览](docs/cn/configuration/overview.md) — 监听器、上游、规则、资源、缓存与监控
  - [场景示例](docs/cn/examples.md) — 分流、去广告、容灾、本地 hosts 与加密监听模板
  - [开发与测试](docs/cn/development/architecture.md) — [架构与开发规范](docs/cn/development/architecture.md)、[构建与打包](docs/cn/development/build.md)、[测试体系](docs/cn/development/testing.md)、[基准测试与内存工具](docs/cn/development/benchmark.md)
