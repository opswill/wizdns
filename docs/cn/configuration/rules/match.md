# Match 条件参考

本文档说明 `rules[*].request[*].match` 与 `rules[*].response[*].match` 支持的所有匹配条件。下文示例均为**待合并的规则片段**。关于规则整体结构与流程，请参阅 [规则配置（rules）](/cn/configuration/rules/overview.md)。

---

## 匹配条件速查表

按使用频率排序，快速定位可用字段与适用阶段：

| 条件字段 | 适用阶段 | 典型用途 |
|---|---|---|
| `qname` | 请求 | 按域名精确、后缀、前缀、关键字、正则或资源列表分流 |
| `qtype` | 请求 | 按记录类型筛选（如屏蔽 `AAAA` 或单独路由 `HTTPS`） |
| `source_addr` | 请求 | 按客户端 IP/CIDR 或地址资源区分网段策略 |
| `listener` | 请求 | 按入站监听器（如区分 DoH 与内网 UDP）应用不同规则 |
| `and` / `or` / `not` | 请求 / 响应 | 组合多个条件实现复杂逻辑判断 |
| `answer` | 响应 | 检查上游返回的 Answer 记录类型、域名、IP 或 TXT 内容 |
| `flags` | 请求 / 响应 | 检查 DNS 报文头标志位（`rd` / `ra` / `tc` / `ad` / `cd`） |
| `rcode` | 请求 / 响应 | 匹配响应状态码（如 `SERVFAIL`、`NXDOMAIN`、`NODATA`） |
| `edns` | 请求 | 匹配 EDNS 值（当前为 `dnssec_ok`） |
| `exists` | 请求 / 响应 | 检查 EDNS、选项（`ecs`/`cookie`/`padding`）、`mark` 或响应 section 是否存在 |
| `time_range` | 请求 | 按时间段、星期、日期范围与时区分流 |
| `mark` | 请求 | 检查 `marks` 集合是否包含上游规则通过 `continue` 留下的标记 |
| `authority` / `additional` | 响应 | 检查 Authority / Additional section 中的记录（语法同 `answer`） |

---

## 常用条件

### `qname`（域名匹配，仅请求）

使用 `DomainMatcher` 匹配查询域名。至少配置一个字段；**所有字段与数组元素之间均为 OR 逻辑**，匹配大小写不敏感。

| 字段 | 类型 | 说明 |
|---|---|---|
| `full` | `string[]` | 完整域名精确匹配 |
| `suffix` | `string[]` | 后缀匹配（按完整域名标签边界判断：`b.com` 含自身及子域，`.b.com` 仅匹配子域） |
| `prefix` | `string[]` | 前缀匹配（按完整域名标签边界判断） |
| `keyword` | `string[]` | 子串匹配 |
| `regex` | `string[]` | PCRE2 正则表达式 |
| `resource` | `string[]` | 引用域名类资源（多资源 OR；禁止 `addr_list` 格式） |

```json
{
  "match": {
    "qname": {
      "suffix": [".cn", ".com.cn"],
      "keyword": ["baidu"]
    }
  }
}
```

> `DomainMatcher` 同样复用于响应阶段的 `answer` / `authority` / `additional.name` 与 `rdata.domain`。

### `qtype`（查询类型，仅请求）

非空字符串数组，元素间为 **OR** 逻辑，不区分大小写：

```json
{
  "match": {
    "qtype": ["A", "AAAA"]
  }
}
```

常用查询类型：

| 类型 | 说明 | 类型 | 说明 |
|---|---|---|---|
| `A` | IPv4 地址 | `SOA` | 授权开始 |
| `AAAA` | IPv6 地址 | `PTR` | 反向解析 |
| `CNAME` | 规范名称 | `SRV` | 服务记录 |
| `MX` | 邮件交换 | `CAA` | CA 授权 |
| `TXT` | 文本记录 | `HTTPS` | HTTPS 服务绑定 |
| `NS` | 域名服务器 | `ANY` | 任意类型（也可写 `*`） |

> WizDNS 支持完整 DNS 类型列表（含 DNSSEC 类型）；未列出的数值类型可写 `TYPE<number>`（如 `TYPE65400`）。

### `source_addr`（来源地址，仅请求）

使用 `AddrMatcher` 匹配客户端 IP 或 CIDR。至少配置 `addrs` 或 `resource` 之一（或使用数组简写），多个条件间为 **OR** 逻辑。

| 字段 | 类型 | 说明 |
|---|---|---|
| `addrs` | `string[]` | 单个 IP 或 CIDR 列表（如 `8.8.8.8`、`192.168.1.0/24`、`::1/128`） |
| `resource` | `string[]` | 引用地址类资源（多资源 OR；仅支持 `addr_list` / `sing_box` 格式） |

<!-- tabs:start -->

#### **数组简写**

```json
{
  "match": {
    "source_addr": ["192.168.1.0/24", "fd00::/8"]
  }
}
```

#### **完整对象（含资源）**

```json
{
  "match": {
    "source_addr": {
      "addrs": ["192.168.1.0/24"],
      "resource": ["lan-cidrs"]
    }
  }
}
```

<!-- tabs:end -->

> `AddrMatcher` 同样复用于响应阶段的 `rdata.addr`。

### `listener`（监听器名称，仅请求）

非空字符串数组，元素间为 **OR** 逻辑；每个名称都必须引用已在 `listeners` 中定义的监听器：

```json
{
  "match": {
    "listener": ["udp-lan", "dot-public"]
  }
}
```

### `and` / `or` / `not`（逻辑组合，请求 / 响应）

每个 `match` 对象只能包含**一个**条件字段；组合多个条件时必须通过 `and`、`or`、`not` 嵌套表达。`and` 与 `or` 均支持短路求值且必须为非空数组。

```json
{
  "match": {
    "and": [
      {
        "qname": {
          "suffix": ["example.com"]
        }
      },
      {
        "or": [
          { "qtype": ["A"] },
          { "qtype": ["AAAA"] }
        ]
      },
      {
        "not": {
          "source_addr": ["192.168.1.0/24"]
        }
      }
    ]
  }
}
```

### `answer`（Answer 记录匹配，仅响应）

使用 `RRMatch` 匹配 Answer section 中的资源记录。至少配置一个字段；**同一条 RR 需同时满足所有已配置字段（AND 逻辑）**，section 内任意一条 RR 满足即命中。

| 字段 | 类型 | 说明 |
|---|---|---|
| `type` | `string[]` | RR 类型列表（非空，OR 逻辑，如 `A` / `AAAA` / `CNAME` / `TXT`） |
| `name` | `DomainMatcher` | RR owner name 匹配 |
| `rdata` | `RdataMatcher` | RR 数据内容匹配 |

`RdataMatcher`（至少配置一个字段）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `addr` | `AddrMatcher` | 匹配 `A` / `AAAA` 记录的 IP 地址（支持数组简写与 `addr_list` / `sing_box` 资源） |
| `domain` | `DomainMatcher` | 匹配 `CNAME` / `NS` / `PTR` / `MX` 等记录中的域名 |
| `text` | `TextMatcher` | 匹配 `TXT` 记录文本，支持 `full` / `keyword` / `regex`（OR 逻辑） |

示例：匹配 Answer 中位于 `198.18.0.0/15` 的 `A` 记录（常用于检测虚假 IP 或污染结果）

```json
{
  "match": {
    "answer": {
      "type": ["A"],
      "rdata": {
        "addr": ["198.18.0.0/15"]
      }
    }
  }
}
```

---

## 进阶与低频条件

### `flags`（报文头标志位，请求 / 响应）

至少配置一个布尔字段；未配置的标志位不参与判断，多个字段间为 **AND** 逻辑。

| 字段 | 适用阶段 | 说明 |
|---|---|---|
| `tc` | 请求 / 响应 | Truncation（报文截断） |
| `rd` | **仅请求** | Recursion Desired（期望递归） |
| `ra` | **仅响应** | Recursion Available（支持递归） |
| `ad` | 请求 / 响应 | Authenticated Data（DNSSEC 已验证） |
| `cd` | 请求 / 响应 | Checking Disabled（禁用校验） |

```json
{
  "match": {
    "flags": {
      "rd": true
    }
  }
}
```

### `rcode`（状态码，请求 / 响应）

非空字符串数组（OR 逻辑，不区分大小写）。常用于响应阶段检测 `SERVFAIL`、`NXDOMAIN` 或 `NODATA` 以触发回退。

```json
{
  "match": {
    "rcode": ["SERVFAIL", "REFUSED"]
  }
}
```

#### RCODE 参考

以下名称同样适用于 `reject.rcode` 与 `reply.rcode`：

| RCODE | 数值 | 说明 |
|---|---|---|
| `NOERROR` | 0 | 无错误 |
| `NODATA` | 0 | **仅响应匹配**：`NOERROR`、Answer 不含所请求类型且 Authority 含 SOA，例如查询 A 时 Answer 仅含 CNAME 和 RRSIG（action 中映射为 `NOERROR`） |
| `FORMERR` | 1 | 格式错误 |
| `SERVFAIL` | 2 | 服务器失败 |
| `NXDOMAIN` | 3 | 域名不存在 |
| `NOTIMP` | 4 | 未实现 |
| `REFUSED` | 5 | 拒绝 |
| `YXDOMAIN` | 6 | 域名不应存在但存在 |
| `YXRRSET` | 7 | RR 集不应存在但存在 |
| `NXRRSET` | 8 | RR 集应存在但不存在 |
| `NOTAUTH` | 9 | 未授权 |
| `NOTZONE` | 10 | 名称不在区域内 |
| `DSOTYPENI` | 11 | DSO 类型未实现 |

> 也支持数字字符串 `"0"`–`"15"` 及 `RESERVED12`–`RESERVED15`。`request.match.rcode` **禁止使用 `NODATA`**。

### `edns`（EDNS 值匹配，仅请求）

仅匹配 EDNS 字段值（判断存在性请使用 `exists.edns`）：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `dnssec_ok` | `boolean` | 是 | 匹配 EDNS DO（DNSSEC OK）标志值 |

```json
{
  "match": {
    "edns": {
      "dnssec_ok": true
    }
  }
}
```

### `exists`（存在性检查，请求 / 响应）

至少配置一个字段，多个字段间为 **AND** 逻辑。

| 字段 | 适用阶段 | 类型 | 说明 |
|---|---|---|---|
| `edns` | 请求 / 响应 | `boolean \| object` | 检查 EDNS OPT 是否存在，或进一步检查 `ecs` / `cookie` / `padding`（为对象时至少配置 1 项） |
| `mark` | **仅请求** | `boolean` | 是否存在任意 `continue` 标记 |
| `answer` | **仅响应** | `boolean` | Answer section 记录数是否 > 0 |
| `authority` | **仅响应** | `boolean` | Authority section 记录数是否 > 0 |
| `additional` | **仅响应** | `boolean` | Additional section 记录数是否 > 0 |

<!-- tabs:start -->

#### **请求阶段示例**

```json
{
  "match": {
    "exists": {
      "edns": {
        "ecs": true,
        "cookie": false
      },
      "mark": true
    }
  }
}
```

#### **响应阶段示例**

```json
{
  "match": {
    "exists": {
      "answer": true,
      "additional": false,
      "edns": true
    }
  }
}
```

<!-- tabs:end -->

### `time_range`（时间段，仅请求）

非空时间段数组，多个时间段间为 **OR** 逻辑：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `start_time` | `string` | 是 | 开始时间，24 小时制 `HH:MM` |
| `end_time` | `string` | 是 | 结束时间，24 小时制 `HH:MM`（小于 `start_time` 表示跨午夜，如 `22:00` 到 `06:00`） |
| `weekdays` | `integer[]` | 否 | 星期 `1`–`7`（1=周一，7=周日），1–7 项且不可重复 |
| `date_range.start_date` | `string` | 条件必填 | 开始日期 `YYYY-MM-DD`，须与 `end_date` 同时配置 |
| `date_range.end_date` | `string` | 条件必填 | 结束日期 `YYYY-MM-DD` |
| `timezone` | `string` | 否 | 时区，省略时使用系统本地时区 |

```json
{
  "match": {
    "time_range": [
      {
        "start_time": "09:00",
        "end_time": "18:00",
        "weekdays": [1, 2, 3, 4, 5],
        "timezone": "UTC+08:00"
      }
    ]
  }
}
```

> 推荐使用跨平台固定偏移 `UTC±HH:MM`（须含分钟，如 `+08:00`，不受夏令时影响）。Windows 仅支持 `UTC`、`GMT` 与 `UTC±HH:MM`；Linux/macOS/FreeBSD 另支持 IANA 名称（如 `Asia/Shanghai`），加载时若时区文件不可读会报错。默认系统时区在首次使用时解析（优先 `TZ` 环境变量，回退系统本地时区，POSIX 无 `/etc/localtime` 时为 UTC），变更时区后需重启 WizDNS。

### `mark`（标记匹配，仅请求）

非空字符串，检查当前查询累积的 `marks` 集合是否包含该值（由前面规则的 `continue.mark` 写入）：

```json
{
  "match": {
    "mark": "primary-fail"
  }
}
```

### `authority` / `additional`（其他响应 Section，仅响应）

结构与 `answer` 完全一致（复用 `RRMatch`），分别匹配 Authority 与 Additional section 中的记录：

```json
{
  "match": {
    "authority": {
      "type": ["SOA"]
    }
  }
}
```

---

## 约束与转义规则

- **单键与嵌套上限**：每个 `match` 对象只能有 **1** 个字段；`and` / `or` 必须非空；`and` / `or` / `not` 最大递归深度为 **32** 层。
- **DNS 名称转义（`full` / `suffix` / `prefix`）**：采用 DNS 名称语法。JSON 中的 `["a\\.b.com"]` 与 `["a\\046b.com"]` 均表示标签 `a.b` 与 `com`；字面反斜杠写成 `"\\\\"`；数字转义须为三位十进制数（`000`–`255`）；长度限制按解码后字节计算；未转义的末尾根点可省略。`suffix` 与 `prefix` 严格按标签边界匹配（`b.com` 和 `.b.com` 均不匹配 `a\.b.com`）。
- **展示文本匹配（`keyword` / `regex`）**：对 ASCII 小写展示文本匹配（字面点与反斜杠显示为 `\.` 和 `\\`，非打印或非 ASCII 字节显示为 `\DDD`），`regex` 使用 PCRE2 语法，不进行 DNS 名称解析。
- **日期与时间格式**：`time_range` 中的日期与时间数字字段仅接受 ASCII 数字，不接受正负号、空格或下划线；每个时间段独立使用自己的 `timezone`。
- **资源格式兼容**：域名匹配（`qname`、`rr.name`、`rdata.domain`）禁止引用 `addr_list` 格式资源；地址匹配（`source_addr`、`rdata.addr`）仅支持 `addr_list` / `sing_box` 格式资源。
- **RCODE 写入范围**：构建响应时 RCODE 按 4-bit（0–15）写入，不支持扩展 RCODE。
