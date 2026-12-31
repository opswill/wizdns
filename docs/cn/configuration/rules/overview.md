#### 规则配置（rules）

`rules` 用于定义 WizDNS 的规则引擎。规则按数组顺序评估，支持 **请求阶段（request）** 与 **响应阶段（response）** 两段处理。

核心能力：

- 在请求阶段根据 listener / qname / qtype / source_addr / edns / time_range 等条件路由到不同上游。
- 在响应阶段根据 rcode / flags / answer / authority / additional 中的 RR 内容做二次处理。
- 支持动作链（`actions`），以及 `continue` + `mark` 的"跨规则继续匹配"。

---

#### 一、处理流程

规则引擎的核心处理流程如下：

1. **请求阶段**：按数组顺序逐条评估 `rules[*].request`，命中第一个匹配的步骤后执行其 `actions`。
2. **转发上游**：若请求阶段的终止动作是 `forward`，则将 DNS 查询发送到指定上游。
3. **响应阶段**：收到上游响应后，**仅**评估"请求阶段命中的同名规则"的 `response` 部分。
4. **continue 跳转**：
- 请求阶段 `continue`：丢弃本规则内已执行的所有非终止动作的结果（如 `modify`），从下一条规则继续请求阶段匹配。
- 响应阶段 `continue`：丢弃当前响应及本规则内的所有修改结果，携带已有标记，用原始请求从下一条规则继续匹配。
5. **默认行为**：若没有任何规则匹配，使用 `default_upstream`；其省略规则见[上游配置](/cn/configuration/upstreams.md)。

> 每次客户端查询最多允许 128 次由响应阶段 `continue` 触发的请求阶段重入。第 129 次会终止处理。请求阶段的 `continue` 只向后推进规则，不计入这个上限。

##### 整体处理流程

```mermaid
flowchart TD
  A[客户端 DNS 请求] --> B[按数组顺序评估 rules]
  B --> C{"rules 中有匹配的<br>request 步骤?"}
  C -- 否 --> D["使用默认上游转发"]
  C -- 是 --> E["执行匹配步骤的 actions"]

  E --> F{"终止动作类型"}
  F -- forward --> G["转发到指定上游"]
  F -- reply --> H["直接构造响应<br>返回客户端"]
  F -- reject --> I{"drop?"}
  I -- rcode --> I1["返回指定 RCODE"]
  I -- drop --> I2["静默丢弃"]
  F -- continue --> J["累积 mark 到 marks 集合<br>丢弃本规则 modify 结果"]
  J --> B2["从下一条规则<br>继续请求阶段匹配"]
  B2 --> C

  G --> M["收到上游响应"]
  D --> M

  M --> N{"命中规则有<br>response 部分?"}
  N -- 否 --> O["直接返回响应给客户端"]
  N -- 是 --> P["评估 response 步骤"]

  P --> Q{"response 动作类型"}
  Q -- accept --> O
  Q -- reply --> H
  Q -- reject --> I
  Q -- modify --> R["修改响应包<br>继续后续动作"]
  R --> Q
  Q -- continue --> S["丢弃当前响应<br>累积 mark"]
  S --> K{"已重入请求阶段 128 次？"}
  K -- 否 --> B2
  K -- 是 --> L2["终止处理"]
```

##### continue + mark 跳转机制

```mermaid
flowchart TD
  subgraph sg1 ["规则 1 — 请求阶段"]
    R1["request match ✓"]
    R1 --> A1["continue, mark: tag-a"]
  end

  A1 -.->|"携带 marks: tag-a"| sg2

  subgraph sg2 ["规则 2 — 请求阶段 + 响应阶段"]
    R2["request match ✓ — 条件: mark = tag-a"]
    R2 --> A2["forward → 主上游"]
    A2 --> RESP2["收到响应: SERVFAIL"]
    RESP2 --> AC2["continue, mark: tag-b"]
  end

  AC2 -.->|"携带 marks: tag-a, tag-b"| sg3

  subgraph sg3 ["规则 3 — 请求阶段 + 响应阶段"]
    R3["request match ✓ — 条件: mark = tag-b"]
    R3 --> A3["forward → 备用上游"]
    A3 --> RESP3["收到响应: 正常"]
    RESP3 --> OK["accept → 返回客户端"]
  end
```

> marks 是累积的集合（去重），在整个请求生命周期内有效。每次 continue 带 mark 会向集合中追加值，后续 `match.mark` 检查的是"集合中是否包含该值"。

---

#### 二、引用约定

- `forward.upstream` 必须引用已存在的 upstream（server 或 group）名称。
- 所有 `*.resource` 引用必须引用已存在的资源名。
- `continue.mark` 在全局所有规则中必须唯一。

**响应阶段绑定规则**（重要）：

- 响应阶段只会评估"请求阶段命中的同名规则"的 `response`，不会评估其他规则的 `response`。
- 若响应阶段触发 `continue`，当前响应会被丢弃，并从下一条规则继续匹配。后续规则可以直接回复、拒绝或转发。只有需要转发且未命中响应缓存时才再次查询上游。

---

#### 三、结构示例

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
    "rules": [
        {
            "name": "cdn-traffic",
            "request": [
                {
                    "match": {
                        "qname": {
                            "suffix": ["cdn.example.com"]
                        }
                    },
                    "actions": [
                        {
                            "forward": {
                                "upstream": "cf-doh"
                            }
                        }
                    ]
                }
            ],
            "response": [
                {
                    "match": {
                        "answer": {
                            "type": ["A", "AAAA"]
                        }
                    },
                    "actions": [
                        {
                            "accept": {}
                        }
                    ]
                }
            ]
        }
    ]
}
```

---

#### 四、`rules[*]` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 是 | 规则名（全局唯一） |
| `request` | `array` | 是 | 请求阶段规则步骤列表（至少 1 项） |
| `response` | `array \| null` | 否 | 响应阶段规则步骤列表（至少 1 项） |

> `request` 是必填字段，`response` 是可选字段。
>
> - 如果两者同时存在，响应阶段会绑定到该请求阶段规则：仅当请求阶段命中此规则时，才会评估其 `response`。
> - 如果只有 `request`：规则只在请求阶段生效，不处理响应。

##### 响应阶段绑定机制

响应阶段**不是**独立评估所有规则，而是绑定到请求阶段命中的那一条规则。下图说明了这一机制：

```mermaid
flowchart TD
  A["客户端查询 example.com"] --> B["请求阶段：按顺序评估 rules"]
  B --> C{"rule-1<br>request match?"}
  C -- 否 --> D{"rule-2<br>request match?"}
  C -- 是 --> E["执行 rule-1 的 actions<br>如：forward → 上游 A"]
  D -- 否 --> F{"rule-3<br>..."}
  D -- 是 --> G["执行 rule-2 的 actions<br>如：forward → 上游 B"]

  E --> H["收到上游 A 的响应"]
  G --> I["收到上游 B 的响应"]

  H --> J{"rule-1 有<br>response 部分?"}
  J -- 是 --> K["仅评估 rule-1.response<br>不评估 rule-2/3 的 response"]
  J -- 否 --> L["直接返回客户端"]

  I --> M{"rule-2 有<br>response 部分?"}
  M -- 是 --> N["仅评估 rule-2.response<br>不评估 rule-1/3 的 response"]
  M -- 否 --> O["直接返回客户端"]
```

> 这种绑定设计确保了响应阶段的行为可预测：你不需要担心其他规则的 `response` 意外干扰当前请求的处理。

---

#### 五、`request[*]` / `response[*]` 结构

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `match` | `object` | 是 | 匹配条件（支持递归 `and/or/not`） |
| `actions` | `array` | 是 | 动作链（按顺序执行，最后一个必须是终止动作或 continue） |

一条规则的 `request` 或 `response` 若配置，必须至少包含一个步骤；可以包含多个步骤，按顺序评估，命中第一个匹配步骤后执行其 `actions`。

##### 步骤评估与 Action 执行流程

```mermaid
flowchart TD
  S["进入 request/response 阶段"] --> L{"遍历步骤列表<br>step 0, step 1, ..."}
  L --> M{"当前步骤<br>match 命中?"}
  M -- 否 --> N["下一个步骤"]
  N --> L
  M -- 是 --> A["按顺序执行 actions"]
  A --> T{"当前 action 类型"}
  T -- modify --> U["修改 DNS 包<br>更新 EDNS 状态"]
  U --> V["继续下一个 action"]
  V --> T
  T -- forward --> W["转发到上游 - 终止"]
  T -- reply --> X["构造响应 - 终止"]
  T -- reject --> Y["拒绝/丢弃 - 终止"]
  T -- accept --> Z["接受响应 - 终止<br>仅响应阶段"]
  T -- continue --> C["累积 mark<br>丢弃 modify 结果<br>跳出当前规则"]
  L -- 所有步骤均未命中 --> D["请求阶段：使用默认上游<br>响应阶段：接受响应"]
```

> 一个步骤中可以放多个 `modify` + 一个终止动作。例如：先 `modify`（添加 ECS）→ 再 `forward`（转发上游）。

##### `match` 逻辑评估（and / or / not）

`match` 支持通过 `and`、`or`、`not` 递归组合条件。评估规则如下：

```mermaid
flowchart TD
  E["评估 match 对象"] --> F{"match 类型"}
  F -- "and" --> G["依次评估每个子条件"]
  G --> G1{"子条件命中?"}
  G1 -- 否 --> G2["短路返回 false"]
  G1 -- 是 --> G3{"还有下一个?"}
  G3 -- 是 --> G
  G3 -- 否 --> G4["全部命中 → true"]

  F -- "or" --> H["依次评估每个子条件"]
  H --> H1{"子条件命中?"}
  H1 -- 是 --> H2["短路返回 true"]
  H1 -- 否 --> H3{"还有下一个?"}
  H3 -- 是 --> H
  H3 -- 否 --> H4["全部未命中 → false"]

  F -- "not" --> I["评估内部条件"]
  I --> I1["取反返回"]

  F -- "叶子条件" --> J["直接判断并返回<br>qname / qtype / listener ..."]
```

> 每个 `match` 对象中只能使用**一个**匹配字段（包括 `and/or/not` 和叶子条件），不能在同一层混合多个字段。复杂逻辑必须通过 `and/or/not` 嵌套组合。

---

#### 更多内容

- [Match 条件参考](/cn/configuration/rules/match.md) — 请求/响应阶段所有匹配字段详解
- [Action 动作参考](/cn/configuration/rules/actions.md) — forward/reply/reject/modify/continue/accept
- [规则示例与常见错误](/cn/configuration/rules/examples.md) — 完整场景配置与排错
