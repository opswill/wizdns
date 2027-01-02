# 配置总览

WizDNS 使用单个 JSON 配置文件（默认路径为 `config.json`），通过 `listeners` 接收客户端请求，经 `rules` 和 `global`（日志、缓存、监控）处理后转发到 `upstreams`。

## 最小可运行配置

以下示例监听本机 `127.0.0.1:5353` 并将查询转发至 `1.1.1.1:53`（可替换为当前网络可达的 DNS 服务器）：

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

保存为 `config.json` 并启动 WizDNS：

```sh
./wizdns -c config.json
```

在另一个终端验证查询：

```sh
dig @127.0.0.1 -p 5353 example.com A
```

## 顶层字段

| 字段 | 类型 | 必填 | 默认值 / 省略行为 | 说明 |
|---|---|---|---|---|
| `$schema` | `string` | 否 | 忽略 | 编辑器校验用 Schema URI，运行时忽略 |
| `global` | `object` | 否 | 全部关闭 | 全局运行参数（[日志](/cn/configuration/log.md)、[缓存](/cn/configuration/cache.md)、[监控](/cn/configuration/metrics.md)） |
| `listeners` | `array` | 是 | — | 入站监听器列表（至少 1 项），支持 UDP / TCP / DoT / DoH / DoH3 / DoQ |
| `upstreams` | `array` | 是 | — | 上游列表（至少 1 项），每项为 `server` 或 `group`（禁止 group 嵌套） |
| `default_upstream` | `string` | 否 | 沿用 `bootstrap_upstream`（无则取首个上游） | 未命中规则或未配置 `rules` 时的默认转发目标，可引用 `server` 或 `group` |
| `bootstrap_upstream` | `string` | 否 | 第一个直连 `server`（按需必需） | 用于解析 SOCKS5 代理/UDP relay 域名及远程资源直连 URL 域名；必须引用不带 `proxy` 的 `server`，不能引用 `group` |
| `rules` | `array` | 否 | `[]` | 查询路由与改写规则，按顺序求值，首个终止动作生效 |
| `resources` | `array` | 否 | `[]` | 外部资源（域名列表、IP 列表、hosts、zone_file 等），供规则按名称引用 |

## 查询处理流程

每次请求都会先执行请求规则；选定逻辑上游后，允许缓存的路径可直接复用已完成响应处理的最终答复。

```mermaid
flowchart TD
  C["客户端请求"] --> L["监听器 (listeners)"]
  L --> R["请求规则与路由 (rules)"]
  R -->|"reply / reject (RCODE)"| RET["返回客户端"]
  R -->|"reject (drop)"| X["静默丢弃"]
  R -->|"forward / 默认上游"| S{"缓存命中?"}
  S -->|"命中"| RET
  S -->|"未命中 / 绕过"| U["查询上游 (upstreams)"]
  U --> A["响应规则处理"]
  A -->|"最终响应"| W["按配置缓存可复用响应"]
  W --> RET
  A -->|"reject (drop)"| X
  A -->|"continue (下一组)"| R
```

- 请求阶段的 `continue` 会从下一条规则继续匹配；响应阶段的 `continue` 会丢弃当前中间结果并从下一组规则重新路由与计算缓存键。
- `reject` 的 `drop` 模式不会向客户端返回任何响应。详细动作语义见[规则配置](/cn/configuration/rules/overview.md)。

> **`resources`（资源）** 为规则提供域名列表、IP 列表、hosts、zone_file 等数据源，在匹配或回复时按名称引用。
>
> **`global`（全局）** 控制日志、缓存与监控，贯穿整个请求生命周期。

## 增量扩展与校验说明

建议先运行[快速开始](/cn/quick-start.md)或上方的最小配置，再按需增量调整：

1. 在 `listeners` 中配置客户端连接的地址、端口和协议（至少 1 个）。
2. 在 `upstreams` 中配置至少一个上游（若使用需解析域名的 SOCKS5 代理或远程资源，需包含至少一个直连 `server`）。若添加了 `group`，需在 `default_upstream` 或规则的 `forward` 中引用组名才会生效。
3. 需要分流或本地答复时添加 `rules`；使用外部列表时先在 `resources` 定义数据源，再在规则中按名称引用。
4. 保存并重启 WizDNS。编辑器可校验字段类型与结构，启动时还会校验名称引用、端口冲突和协议组合等运行时约束。

> **配置示例说明**：各章节中的配置示例均为可直接保存运行的完整配置；仅 [Match 条件参考](/cn/configuration/rules/match.md) 与 [Action 动作参考](/cn/configuration/rules/actions.md) 中的语法示例展示单个 `match` / `actions` 子句。组合多个示例时，将各顶层字段合并到同一个 JSON 对象中，避免重复键。
>
> **编辑器 Schema 提示**：在顶层声明 `"$schema"` 可获得中英文双语字段补全与校验（配置加载器会忽略该字段）。在本地克隆仓库中编辑时可写 `"./config.schema.json"`；使用发布包时可指向对应版本的远程 Schema URL。

## 相关章节

- [全局配置（global）](/cn/configuration/global.md)
  - [日志（global.log）](/cn/configuration/log.md)
  - [缓存（global.cache）](/cn/configuration/cache.md)
  - [监控（global.metrics）](/cn/configuration/metrics.md)
- [监听器（listeners）](/cn/configuration/listeners.md)
- [上游（upstreams）](/cn/configuration/upstreams.md)
- [规则（rules）](/cn/configuration/rules/overview.md)
  - [Match 条件参考](/cn/configuration/rules/match.md)
  - [Action 动作参考](/cn/configuration/rules/actions.md)
  - [完整示例与常见错误](/cn/configuration/rules/examples.md)
- [资源（resources）](/cn/configuration/resources.md)
