## 配置

WizDNS 使用 JSON 格式的配置文件，默认路径为 `config.json`。

> 需要编辑器补全与校验时，可在配置文件顶部声明 `"$schema"`（Schema 标题与说明同时提供中文和英文）。如果使用本地仓库的 `config.schema.json`，可写 `"./config.schema.json"`；如果仅下载了发布包，可直接指向远程地址：
>
> ```json
> {
>   "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json"
> }
> ```

---

## 查询处理流程

未启用缓存时，请求按规则选择上游，再处理响应。启用缓存后，两种缓存分别在以下位置生效：

```mermaid
flowchart TD
  C[客户端请求] --> L[监听器]
  L --> P{Packet Cache 命中?}
  P -- 是 --> RET[返回客户端]
  P -- 否或未启用 --> R[请求规则与路由]
  R -- reply 或 reject --> RET
  R -- forward 或默认上游 --> S{Response Cache 命中?}
  S -- 是 --> RET
  S -- 否或未启用 --> U[查询上游]
  U --> A[命中规则的响应处理]
  A -- 完成 --> W[按配置缓存可复用响应]
  W --> RET
  A -- continue --> R
```

请求阶段的 `continue` 同样从下一条规则继续匹配；`reject` 的 `drop` 模式不会向客户端返回响应。具体动作见[规则配置](/cn/configuration/rules/overview.md)。

> **resources（资源）** 为规则匹配提供数据源（域名列表、IP 列表、hosts、zone_file 等），在规则匹配时被引用。

> **global（全局）** 控制日志、缓存与监控，贯穿整个请求生命周期。

---

## 配置结构

以下仅展示结构；实际启动时，`listeners` 和 `upstreams` 不能为空。

```json
{
    "$schema": "./config.schema.json",
    "global": {},
    "listeners": [],
    "upstreams": [],
    "rules": [],
    "resources": []
}
```

## 顶层字段说明

| 字段 | 必填 | 说明 |
|---|---|---|
| `global` | 否 | 全局配置（[日志](/cn/configuration/log.md)、[缓存](/cn/configuration/cache.md)、[监控](/cn/configuration/metrics.md)） |
| `listeners` | 是 | 监听器列表，接收 DNS 请求（UDP/TCP/DoT/DoH/DoH3/DoQ） |
| `upstreams` | 是 | 上游列表，DNS 查询转发目标（server 或 group） |
| `default_upstream` | 否 | 默认转发目标，可引用 server 或 group；省略时沿用 bootstrap 上游 |
| `bootstrap_upstream` | 否 | 代理域名解析上游，必须是不使用代理的 server；省略时选第一个直连 server |
| `rules` | 否 | 规则引擎，按顺序匹配并执行动作 |
| `resources` | 否 | 外部资源（域名/IP 列表等），供规则匹配引用 |

---

## 最小可运行配置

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
    ]
}
```

> 未配置 `rules` 时，请求使用 `default_upstream`；省略时沿用 `bootstrap_upstream`，两者都省略时使用第一个不带 `proxy` 的直连 `server`。

---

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
