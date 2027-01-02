# 规则配置（rules）

`rules` 定义 WizDNS 的规则引擎。规则按数组顺序从上到下评估，分为 **请求阶段（`request`）** 与 **响应阶段（`response`）**：

- **请求阶段**：按域名（`qname`）、记录类型（`qtype`）、来源 IP（`source_addr`）、监听器（`listener`）等条件分流到不同上游，或直接本地应答（`reply`）/ 拦截（`reject`）。
- **响应阶段**：收到上游答复后，按 `rcode`、`flags` 或 `answer` / `authority` / `additional` 记录内容改写响应，或通过 `continue` + `mark` 触发回退。

---

## 快速上手示例

以下示例监听 `127.0.0.1:5353`，拦截 `ads.example.com`（返回 `NXDOMAIN`），将 `.cn` 域名分流到阿里 DNS，其余查询默认走 Cloudflare DoH：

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
          "alpn_protocols": ["h2"]
        }
      }
    },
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
              "suffix": ["ads.example.com"]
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

启动 WizDNS 后，用 `dig` 验证不同分支：

```bash
# 1. 命中 block-ads，本地直接返回 NXDOMAIN
dig @127.0.0.1 -p 5353 tracker.ads.example.com A

# 2. 命中 cn-direct，转发到 ali-udp
dig @127.0.0.1 -p 5353 www.baidu.cn A

# 3. 未命中任何规则，回退到第一个上游 cf-doh
dig @127.0.0.1 -p 5353 example.com A
```

---

## 处理流程

一次 DNS 查询经过规则引擎时按以下顺序推进：

1. **请求阶段**：按数组顺序评估 `rules[*].request`，命中第一个匹配的步骤后执行其 `actions`。所有规则均未接管时回退到[默认上游](/cn/configuration/upstreams.md)。
2. **本地结束或查缓存**：请求阶段的 `reply` / `reject` 直接返回客户端，不查上游也不入缓存；命中 `forward` 且请求阶段未设置 `modify.set.cache: false` 时，先查全局 DNS 缓存，命中直接返回。
3. **上游查询与响应阶段**：缓存未命中时查询目标上游。收到答复后，**仅执行**请求阶段选中该上游的那条规则组内的 `response`。处理完成后返回最终答复，仅在两个阶段都允许时缓存可复用的答复。
4. **跨规则跳转（`continue`）**：保留已累积的 `mark` 集合、丢弃当前规则组内的 `modify` 修改，并从**下一条规则**重新匹配原始请求。响应阶段触发 `continue` 时还会丢弃当前上游答复，后续再次 `forward` 会按新路由重新查缓存。

```mermaid
flowchart TD
  A["客户端 DNS 请求"] --> B["按顺序评估 rules[*].request"]
  B --> C{"命中 request 步骤？"}
  C -- "否" --> D["使用默认上游"]
  C -- "是" --> E["执行 actions（可含前置 modify）"]

  E --> F{"末尾动作"}
  F -- "reply / reject" --> H["本地响应或静默丢弃（不入缓存）"]
  F -- "continue" --> J["记录 mark，丢弃本组 modify，跳至下一条规则"]
  J --> B
  F -- "forward" --> G["选定目标上游"]

  G --> CACHE{"允许缓存且命中？"}
  D --> CACHE
  CACHE -- "是" --> OUT["返回最终响应"]
  CACHE -- "否" --> UP["向上游查询并收到答复"]

  UP --> HASRESP{"命中规则包含 response？"}
  HASRESP -- "否" --> SAVE["策略允许时缓存可复用答复"] --> OUT
  HASRESP -- "是" --> RESP["评估该规则的 response 步骤"]

  RESP --> RACT{"末尾动作（未命中则默认 accept）"}
  RACT -- "accept / reply" --> SAVE
  RACT -- "reject" --> H
  RACT -- "continue" --> J
```

---

## 规则结构

### `rules[*]` 字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 是 | 规则名称，非空且全局唯一 |
| `request` | `array` | 是 | 请求阶段步骤列表，至少包含 1 项 |
| `response` | `array \| null` | 否 | 响应阶段步骤列表；配置时至少包含 1 项，且不能脱离 `request` 单独存在 |

### `request[*]` / `response[*]` 步骤结构

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `match` | `object` | 是 | 匹配条件对象，支持 `and` / `or` / `not` 逻辑组合 |
| `actions` | `array` | 是 | 有序动作链，至少包含 1 项；可在最终动作前串联多个 `modify` |

同一阶段内的多个步骤按数组顺序评估，命中第一个匹配步骤后执行其 `actions`，不再评估该阶段后续步骤。响应阶段若所有步骤均未命中，默认行为为 `accept`。

### 响应阶段绑定与 `continue` + `mark`

`response` 严格绑定到所属规则：只有当某条规则在请求阶段通过 `forward` 选中上游时，上游返回后才会执行该规则的 `response`，其他规则的 `response` 不会被评估。

若需要在上游返回 `SERVFAIL` 或异常结果时切换备用上游，可通过 `continue` 携带 `mark` 跳到下一条规则：

```mermaid
flowchart TD
  subgraph sg1 ["规则 1：主上游查询与检测"]
    R1["request 命中（未含 mark: primary-fail）"] --> F1["forward → 主上游"]
    F1 --> RESP1["收到答复：SERVFAIL"]
    RESP1 --> C1["response 执行 continue（mark: primary-fail）"]
  end

  C1 -.->|"丢弃答复与本组 modify，携带 mark: primary-fail"| sg2

  subgraph sg2 ["规则 2：备用上游兜底"]
    R2["request 命中（含 mark: primary-fail）"] --> F2["forward → 备用上游"]
    F2 --> OK["收到正常答复 → 入缓存并返回客户端"]
  end
```

> `marks` 在单次查询生命周期内去重累积。每次 `continue` 带 `mark` 会向集合追加标记，后续 `request.match.mark` 检查集合中是否包含该标记。

---

## 约束与边界

编写复杂规则时需满足以下校验与运行时限制：

- **单键约束**：每个 `match` 对象只能包含**一个**条件键（多条件需用 `and` / `or` 嵌套）；`actions` 中每个元素对象也只能包含**一个**动作键。
- **嵌套深度**：`match` 中 `and` / `or` / `not` 的最大递归嵌套深度为 **32** 层。
- **动作顺序**：终止动作（`forward` / `reply` / `reject` / `accept`）与 `continue` 只能出现在 `actions` 的**最后一项**。
- **重入上限**：单次客户端查询最多允许 **128 次**由响应阶段 `continue` 触发的请求阶段重入，第 129 次会终止处理。请求阶段的 `continue` 只向后推进规则，不计入该上限。
- **引用与唯一性**：
  - `forward.upstream` 必须引用已定义的 `server` 或 `group` 名称；`request.match.listener` 必须引用已定义的 `listener` 名称。
  - `continue.mark` 不能为空字符串，且在全局所有规则中必须唯一。
  - 所有 `*.resource` 与 `reply.resource` 必须引用已存在的资源且格式兼容（域名匹配禁止 `addr_list`；地址匹配仅支持 `addr_list` / `sing_box`；`reply.resource` 仅支持 `hosts` / `zone_file`）。

---

## 延伸阅读

- [Match 条件参考](/cn/configuration/rules/match.md) — 请求与响应阶段所有匹配条件速查与详解
- [Action 动作参考](/cn/configuration/rules/actions.md) — `forward` / `reply` / `reject` / `modify` / `continue` / `accept`
- [规则示例与常见错误](/cn/configuration/rules/examples.md) — 常见场景示例、反例对照与排错速查表
