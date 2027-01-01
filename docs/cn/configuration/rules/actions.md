#### Action 动作参考

本文描述规则中 `actions` 数组支持的所有动作类型。  
关于规则整体结构和处理流程，请参阅 [规则配置（rules）](/cn/configuration/rules/overview.md)。

---

#### 一、动作总览

| Action | request | response | 终止 | 说明 |
|---|---|---|---|---|
| `forward` | ✅ | ❌ | 是 | 转发到指定上游 |
| `reply` | ✅ | ✅ | 是 | 直接构造响应 |
| `reject` | ✅ | ✅ | 是 | 拒绝（返回 rcode 或静默丢弃） |
| `modify` | ✅ | ✅ | 否 | 修改 DNS 包后继续后续动作 |
| `continue` | ✅ | ✅ | 否 | 跳出当前规则并继续下一规则 |
| `accept` | ❌ | ✅ | 是 | 明确接受当前响应 |

> **非终止动作**：`modify` 和 `continue` 是非终止动作，执行后会继续处理后续 action（`modify`）或跳到下一条规则（`continue`）。
>
> **终止动作**：`forward`、`reply`、`reject`、`accept` 是终止动作，执行后会结束当前阶段的规则评估。
>
> 一条 `actions` 的最后一个必须是终止动作或 `continue`。例如：先 `modify`（非终止）再 `forward`（终止）。

---

#### 二、`forward`

转发 DNS 查询到指定上游（仅请求阶段）：

```json
{
    "forward": {
        "upstream": "cf-doh"
    }
}
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `upstream` | `string` | 是 | 目标上游名称（必须引用已存在的 server 或 group） |
| `cache` | `boolean` | 否 | 省略或 `true` 遵循全局配置。`false` 仅在本轮转发跳过读取、写入和刷新。 |

---

#### 三、`reply`

直接构造 DNS 响应（不经过上游）：

<!-- tabs:start -->

#### **显式构造 RR**

```json
{
    "reply": {
        "rcode": "NOERROR",
        "ttl": 120,
        "flags": {
            "aa": true
        },
        "answer": [
            {
                "name": "example.com",
                "type": "A",
                "data": "1.2.3.4"
            },
            {
                "name": "example.com",
                "type": "AAAA",
                "data": "::1"
            }
        ]
    }
}
```

#### **引用资源**

```json
{
    "reply": {
        "rcode": "NOERROR",
        "resource": "my-hosts"
    }
}
```

<!-- tabs:end -->

`reply` 字段说明：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `rcode` | `string` | 是 | 响应码（见 [RCODE 参考](/cn/configuration/rules/match.md#四rcode-参考)） |
| `resource` | `string` | 否 | 从资源构建响应（仅支持 `hosts` / `zone_file` 格式） |
| `answer` | `RR[]` | 否 | Answer Section 的 RR 列表 |
| `authority` | `RR[]` | 否 | Authority Section 的 RR 列表 |
| `additional` | `RR[]` | 否 | Additional Section 的 RR 列表 |
| `ttl` | `integer` | 否 | 默认 TTL（当 RR 未指定 ttl 时使用，系统默认 `300`），范围 0–2147483647 秒 |
| `flags` | `object` | 否 | 响应 flags |

`reply.flags`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `aa` | `boolean` | Authoritative Answer |
| `ra` | `boolean` | Recursion Available |
| `ad` | `boolean` | Authenticated Data |
| `cd` | `boolean` | Checking Disabled |

`reply` 约束：

- `rcode` 必填。
- `resource` 与 `answer/authority/additional` 互斥（不能同时配置）。
- 使用 `resource` 时，`rcode` 必须是 `NOERROR`（或 `0`/`NODATA`）。
- 显式 RR 和 `zone_file` 资源响应支持类型：`A` / `AAAA` / `CNAME` / `NS` / `PTR` / `TXT` / `MX` / `SOA` / `SRV`。zone 文件中的其他类型仍可用于资源匹配，但不会由 `reply.resource` 输出。
- RR 的 `name` 可省略；省略时默认继承当前 Question 的 `qname`，显式填写时可覆盖 owner name。
- 显式 owner 和域名型 RDATA 与 `qname.full` 使用相同的 DNS 转义。例如 `"name": "a\\.b.test."` 将 `a.b` 写入一个标签。TXT 仍按文本处理。
- 构造响应时会做严格 QTYPE 过滤（仅保留与查询类型匹配的 RR，`CNAME` 始终保留；`ANY` 查询保留上述可输出类型）。域名存在但没有可输出的查询类型时返回 `NOERROR` 空 Answer；只有域名不存在时返回 `NXDOMAIN`。

---

#### 四、`reject`

拒绝请求或响应：

<!-- tabs:start -->

#### **返回 RCODE**

```json
{
    "reject": {
        "rcode": "NXDOMAIN"
    }
}
```

#### **静默丢弃**

```json
{
    "reject": {
        "drop": true
    }
}
```

<!-- tabs:end -->

| 字段 | 类型 | 说明 |
|---|---|---|
| `rcode` | `string` | 返回的 RCODE（与 `drop` 二选一） |
| `drop` | `boolean` | 只能配置为 `true`。静默丢弃，不返回任何响应（与 `rcode` 二选一）。<br>**注意**：客户端会因等不到响应而超时。 |

> `rcode` 与 `drop` 必须二选一，不能同时配置，也不能都省略。

---

#### 五、`modify`

修改 DNS 报文后继续执行后续动作（非终止）。请求阶段可设置或删除 EDNS（同一 `modify` 中不可同时对 `edns.ecs` 执行 `set` 和 `remove`）：

<!-- tabs:start -->

#### **设置 ECS**

```json
{
    "modify": {
        "set": {
            "edns": {
                "ecs": "1.2.3.0/24"
            }
        }
    }
}
```

#### **删除 ECS**

```json
{
    "modify": {
        "remove": ["edns.ecs"]
    }
}
```

<!-- tabs:end -->

响应阶段可按地址族改写 A/AAAA RDATA：

```json
{
    "modify": {
        "set": {
            "rdata": {
                "addr": ["9.9.9.9", "2001:db8::9"],
                "ttl": 60
            }
        }
    }
}
```

`modify` 字段说明：

| 字段 | 类型 | 说明 |
|---|---|---|
| `set` | `object` | 赋值类修改（如设置 ECS、改写 RDATA） |
| `remove` | `string[]` | 删除类修改（当前仅支持 `"edns.ecs"`） |

`modify.set.edns`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `ecs` | `string` | CIDR 字符串，表示设置/覆盖 ECS |

`modify.set.rdata`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `addr` | `string[]` | 仅用于响应阶段；可分别提供一个 IPv4 和一个 IPv6 地址，同族最多一个 |
| `ttl` | `integer` | 覆盖被修改记录的 TTL，范围 0–2147483647 秒 |

`modify.remove`：

| 值 | 说明 |
|---|---|
| `"edns.ecs"` | 删除 ECS 选项 |

> 请求阶段的 `modify` 仅支持 EDNS 修改，并通常需要跟一个终止动作（如 `forward`）；RDATA 修改仅用于响应阶段，并通常跟 `accept`。

---

#### 六、`continue`

跳出当前规则，继续评估下一条规则：

<!-- tabs:start -->

#### **不带 mark**

```json
{
    "continue": {}
}
```

#### **带 mark**

```json
{
    "continue": {
        "mark": "need-fallback"
    }
}
```

<!-- tabs:end -->

| 字段 | 类型 | 说明 |
|---|---|---|
| `mark` | `string` | 设置标记，后续规则可通过 `request.match.mark` 匹配 |

`continue` 行为说明：

- 跳出当前规则，从下一条规则继续匹配。
- 当前规则内已执行的所有非终止动作（如 `modify`）的结果**不会**带到后续规则（全部被丢弃）。
- `mark` 是累积的：每次 `continue(mark)` 都会将 mark 加入 marks 集合（去重），后续 `match.mark` 检查的是"集合中是否包含该值"。
- 响应阶段 `continue` 会丢弃当前上游响应及本规则内的所有修改结果，回到请求阶段从下一条规则重新开始。
- `continue` 是非终止动作，但因为其语义是"跳出当前规则"，必须作为 `actions` 的最后一个元素。

---

#### 七、`accept`（仅响应阶段）

```json
{
    "accept": {}
}
```

明确接受当前响应并结束响应阶段评估。如果之前有 `modify` 操作，返回修改后的响应。
