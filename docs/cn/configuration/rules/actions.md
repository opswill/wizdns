# Action 动作参考

本文档说明 `rules[*].request[*].actions` 与 `rules[*].response[*].actions` 支持的所有动作类型。下文示例均为**待合并的动作片段**。关于规则整体结构与流程，请参阅 [规则配置（rules）](/cn/configuration/rules/overview.md)。

---

## 动作对比速查表

按使用频率排序，快速选择如何收尾或改写查询：

| Action | 适用阶段 | 是否终止 | 典型用途 |
|---|---|---|---|
| `forward` | 仅请求 | 是 | 将查询转发到指定上游 |
| `reply` | 请求 / 响应 | 是 | 直接本地构造 DNS 应答（显式记录或引用 `hosts` / `zone_file`） |
| `reject` | 请求 / 响应 | 是 | 拦截查询，返回指定 RCODE（如 `NXDOMAIN`）或静默丢弃 |
| `modify` | 请求 / 响应 | 否 | 设置缓存策略或修改 ECS、IP、TTL，随后继续执行同一 `actions` 中的后续动作 |
| `continue` | 请求 / 响应 | 否（须在末尾） | 跳出当前规则并携带可选 `mark`，从下一条规则重新匹配 |
| `accept` | 仅响应 | 是 | 明确接受当前（或经 `modify` 改写后的）上游答复 |

---

## 常用动作

### `forward`（转发上游，仅请求）

将请求转发到指定上游（`server` 或 `group`）：

```json
{
  "forward": {
    "upstream": "cf-doh"
  }
}
```

| 字段 | 类型 | 必填 | 默认值 | 说明 |
|---|---|---|---|---|
| `upstream` | `string` | 是 | — | 目标上游名称（必须引用已存在的 `server` 或 `group`） |

### `reply`（本地应答，请求 / 响应）

直接构造 DNS 响应，不查询上游（或覆盖上游响应）。支持显式写明记录，或从 `hosts` / `zone_file` 资源生成：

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
        "name": "internal.example.com",
        "type": "A",
        "data": "10.0.0.1"
      },
      {
        "name": "internal.example.com",
        "type": "AAAA",
        "data": "fd00::1"
      }
    ]
  }
}
```

#### **引用资源（hosts / zone_file）**

```json
{
  "reply": {
    "rcode": "NOERROR",
    "resource": "my-hosts"
  }
}
```

<!-- tabs:end -->

`reply` 字段：

| 字段 | 类型 | 必填 | 默认值 | 说明 |
|---|---|---|---|---|
| `rcode` | `string` | 是 | — | 响应码（见 [RCODE 参考](/cn/configuration/rules/match.md#rcode-参考)） |
| `resource` | `string` | 否 | — | 从 `hosts` 或 `zone_file` 资源构造响应（与 `answer`/`authority`/`additional` 互斥） |
| `answer` | `ReplyRecord[]` | 否 | — | Answer Section 的 RR 列表 |
| `authority` | `ReplyRecord[]` | 否 | — | Authority Section 的 RR 列表 |
| `additional` | `ReplyRecord[]` | 否 | — | Additional Section 的 RR 列表 |
| `ttl` | `integer` | 否 | `300` | RR 未单独指定 `ttl` 时的默认 TTL（`0`–`2147483647` 秒） |
| `flags` | `object` | 否 | 仅继承请求 `RD` | 响应标志位：`aa` / `ra` / `ad` / `cd`（配置该对象时至少含 1 个布尔字段） |

`ReplyRecord`（显式 RR 结构）：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 否 | RR owner name；省略时继承当前 Question 的 `qname` |
| `type` | `string` | 是 | 允许 `A`、`AAAA`、`CNAME`、`NS`、`PTR`、`TXT`、`MX`、`SOA`、`SRV` |
| `ttl` | `integer` | 否 | 单条记录 TTL（`0`–`2147483647` 秒），省略时使用 `reply.ttl` |
| `data` | `string \| object` | 是 | `A`/`AAAA`/`CNAME`/`NS`/`PTR`/`TXT` 为字符串；`MX`（`priority`/`exchange`）、`SOA`（`mname`/`rname`/`serial`/`refresh`/`retry`/`expire`/`minimum`）、`SRV`（`priority`/`weight`/`port`/`target`）为对象 |

### `reject`（拒绝拦截，请求 / 响应）

返回指定 RCODE 或静默丢弃：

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
| `rcode` | `string` | 返回指定 RCODE（与 `drop` 二选一） |
| `drop` | `boolean` | 仅允许 `true`；静默丢弃且不发响应（客户端将等待直至超时） |

---

## 进阶动作

### `modify`（修改报文或缓存策略，请求 / 响应，非终止）

设置本轮缓存策略或修改 DNS 报文后继续执行同一 `actions` 中的后续动作。常见用法为在请求阶段添加/移除 ECS 后 `forward`，或在响应阶段改写 IP / TTL 后 `accept`。

<!-- tabs:start -->

#### **设置 ECS（请求 / 响应）**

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

#### **移除 ECS（请求 / 响应）**

```json
{
  "modify": {
    "remove": ["edns.ecs"]
  }
}
```

#### **改写 IP / TTL（仅响应）**

```json
{
  "modify": {
    "set": {
      "ttl": 60,
      "rdata": {
        "addr": ["9.9.9.9", "2001:db8::9"]
      }
    }
  }
}
```

#### **每次回源（请求动作链）**

```json
[
  { "modify": { "set": { "cache": false } } },
  { "forward": { "upstream": "cf-doh" } }
]
```

#### **只改客户端 TTL，禁止本地缓存（响应动作链）**

```json
[
  { "modify": { "set": { "cache": false, "ttl": 60 } } },
  { "accept": {} }
]
```

<!-- tabs:end -->

| 路径 | 适用阶段 | 类型 | 说明 |
|---|---|---|---|
| `set.edns.ecs` | 请求 / 响应 | `string` | CIDR 字符串（如 `1.2.3.0/24`、`2001:db8::/48`），设置或覆盖 ECS |
| `set.rdata.addr` | **仅响应** | `string[]` | 1–2 个 IP 字面量（IPv4 与 IPv6 每族最多 1 个），按地址族改写 `A`/`AAAA` |
| `set.cache` | 请求 / 响应 | `boolean` | 请求阶段设为 `false` 跳过本轮缓存读取、写入和刷新。响应阶段设为 `false` 禁止本轮最终答复入库，保留客户端 TTL |
| `set.ttl` | **仅响应** | `integer` | 覆盖 Answer 中所有普通记录及负响应 Authority 中 SOA 记录的 TTL（0–2147483647 秒），不改 SOA.MINIMUM、Additional 或 OPT |
| `remove` | 请求 / 响应 | `string[]` | 非空去重路径数组，当前仅支持 `["edns.ecs"]` |

同一动作链以最后一次 `set.cache` 赋值为准。省略时继承已有策略，`true` 不能覆盖全局关闭、请求阶段的禁用或报文本身的缓存限制。命中时不执行响应规则。响应 `reply` 使用自身的记录及 TTL，仍遵守本轮缓存策略。`continue` 丢弃本轮策略。

`set.ttl` 独立于 `rdata.addr`，也会修改 CNAME、TXT 等记录。设为 `0` 会让客户端看到零 TTL，并阻止该报文入库。带 SIG 或 TSIG 的报文拒绝改写。

### `continue`（跨规则跳转，请求 / 响应，非终止）

跳出当前规则，从**下一条规则**重新匹配原始请求。常与 `mark` 配合实现上游失败回退或请求阶段打标分流：

<!-- tabs:start -->

#### **带 mark**

```json
{
  "continue": {
    "mark": "need-fallback"
  }
}
```

#### **不带 mark**

```json
{
  "continue": {}
}
```

<!-- tabs:end -->

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `mark` | `string` | 否 | 非空且全局唯一的标记字符串；追加到 `marks` 集合供后续 `request.match.mark` 匹配 |

### `accept`（接受响应，仅响应）

明确接受当前上游响应（或前面 `modify` 修改后的响应）并结束响应阶段评估，必须为空对象 `{}`：

```json
{
  "accept": {}
}
```

---

## 阶段与组合约束

- **数组与位置规则**：`actions` 必须非空，每个元素只能包含**一个**动作键。终止动作（`forward` / `reply` / `reject` / `accept`）与 `continue` 只能出现在**最后一项**，`modify` 不能作为最后一个动作。
- **阶段边界**：`forward` 仅限请求阶段；`accept`、`modify.set.ttl` 与 `modify.set.rdata` 仅限响应阶段，越界会在加载时直接报错。
- **`reject` 互斥**：`rcode` 与 `drop` 严格二选一，且不支持 `"drop": false`。
- **`modify` 互斥与限制**：至少配置 `set` 或 `remove` 之一；同一 `modify` 中禁止同时 `set.edns.ecs` 与 `remove: ["edns.ecs"]`；`set.rdata.addr` 中 IPv4 与 IPv6 每族最多各 1 个。
- **`reply` 行为细节**：
  - `resource` 与 `answer` / `authority` / `additional` 互斥，仅支持 `hosts` / `zone_file`；使用 `resource` 时 `rcode` 必须为 `NOERROR`（或 `"0"` / `"NODATA"`）。
  - `zone_file` 输出支持 `A` / `AAAA` / `CNAME` / `NS` / `PTR` / `TXT` / `MX` / `SOA` / `SRV`；其他记录类型仅用于匹配。
  - 构造响应时按请求 `QTYPE` 严格过滤（`CNAME` 始终保留，`ANY` 保留全部可输出类型）；域名存在但无对应类型记录时返回 `NOERROR` 空 Answer，仅域名不存在时返回 `NXDOMAIN`。
  - 显式 `name` 与域名型 `data` 遵循与 `qname.full` 相同的 DNS 转义规则（如 `"a\\.b.test."`）；`TXT` 按普通文本处理。
- **`continue` 行为细节**：当前规则内已执行的 `modify` 修改会被**全部丢弃**；响应阶段执行 `continue` 还会丢弃当前上游答复，且单次查询最多允许 **128 次**响应阶段重入。
