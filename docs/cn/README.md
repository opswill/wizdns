# WizDNS

WizDNS 是基于 Zig 构建的跨平台、多协议 DNS 代理服务器，支持 `UDP`、`TCP`、`DoT`、`DoH`（HTTP/1.1–3）与 `DoQ`。适用于本机或局域网转发、按规则分流、广告拦截、自定义回复、多策略上游与统一 DNS 缓存，运行于 Linux、macOS、FreeBSD 与 Windows。

## 第一次使用

建议先按[快速开始](/cn/quick-start.md)启动仅监听本机 UDP `5353` 的最小代理并验证 `example.com`（不改动系统 DNS），确认可用后再按需求进入对应章节：

| 我想做什么 | 推荐入口 |
| --- | --- |
| 让局域网设备共用 DNS | [安装与部署](/cn/install.md) — 局域网监听、Docker、systemd 与端口权限 |
| 加密客户端到 WizDNS 的连接 | [监听器配置](/cn/configuration/listeners.md) — 配置证书与 DoT、DoH（H1/H2/H3）或 DoQ |
| 加密上游、走代理或做容灾/竞速 | [上游配置](/cn/configuration/upstreams.md) — 协议、SOCKS5 代理与 7 种上游组策略 |
| 按域名分流、去广告或覆写内网域名 | [场景示例](/cn/examples.md) — 完整模板，配合[规则总览](/cn/configuration/rules/overview.md)与[资源配置](/cn/configuration/resources.md) |
| 降低延迟并观测命中与回源 | [缓存配置](/cn/configuration/cache.md)与[监控配置](/cn/configuration/metrics.md)（`/metrics`、`/stats`、`/health`） |
| 排查超时、回源异常或走错上游 | [日志配置](/cn/configuration/log.md)与[规则示例及常见错误](/cn/configuration/rules/examples.md) |

## 查询如何经过 WizDNS

请求规则每次查询都会执行；选定上游后再查缓存，命中时直接返回已完成响应处理的最终答复。

```mermaid
flowchart TD
  C["客户端请求"] --> L["Listener"]
  L --> REQ["请求规则与路由"]
  REQ -- "reply / reject(rcode)" --> RET["返回客户端"]
  REQ -- "reject(drop)" --> DROP["静默丢弃"]
  REQ -- "forward / 默认上游" --> CACHE{"缓存命中?"}
  CACHE -- "命中" --> RET
  CACHE -- "未命中或绕过" --> UP["查询上游"]
  UP --> RESP["响应规则"]
  RESP -- "continue" --> REQ
  RESP -- "完成" --> STORE["按配置缓存"] --> RET
```

## 配置与运维要点

- **配置文件**：默认读取工作目录中的 `config.json`，可通过 `wizdns -c <路径>` 指定其他文件。仅 `listeners` 与 `upstreams` 必填，详见[配置总览](/cn/configuration/overview.md)。
- **编辑器校验**：在配置顶层添加 `"$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json"`，可在 VS Code 等编辑器获得中英文补全与类型检查。
- **变更生效**：修改主配置后需重启 WizDNS；`local` 资源支持 `auto_reload`、`remote` 资源支持 `update_interval` 自动更新。

## 参与开发

[架构与开发规范](/cn/development/architecture.md) · [构建与打包](/cn/development/build.md) · [测试体系](/cn/development/testing.md) · [基准测试与内存工具](/cn/development/benchmark.md)
