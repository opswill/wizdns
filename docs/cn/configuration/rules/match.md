#### Match 条件参考

本文描述规则中 `match` 对象支持的所有匹配条件。  
关于规则整体结构、处理流程和 `and/or/not` 逻辑，请参阅 [规则配置（rules）](/cn/configuration/rules/overview.md)。

---

#### 一、请求阶段 Match（`request[*].match`）

请求阶段可用的所有匹配字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `and` | `RequestMatch[]` | 逻辑与（所有条件都满足） |
| `or` | `RequestMatch[]` | 逻辑或（任一条件满足） |
| `not` | `RequestMatch` | 逻辑非（条件不满足） |
| `rcode` | `string[]` | 请求头 RCODE 匹配（见 [RCODE 参考](#四rcode-参考)） |
| `flags` | `object` | 请求 Flags 匹配 |
| `listener` | `string[]` | 监听器名称匹配（OR 逻辑） |
| `mark` | `string` | 匹配 marks 集合中是否包含该值 |
| `qname` | `DomainMatcher` | 查询域名匹配 |
| `qtype` | `string[]` | 查询类型匹配（如 `A`/`AAAA`/`MX`） |
| `source_addr` | `AddrMatcher` | 客户端来源地址匹配 |
| `exists` | `object` | 字段存在性匹配（如 `edns`、`mark`） |
| `edns` | `object` | EDNS 值匹配（当前仅 `dnssec_ok`） |
| `time_range` | `TimeRange[]` | 时间范围匹配（OR 逻辑） |

> 每个 `match` 对象中只能使用**一个**匹配字段。需要组合多个条件时，使用 `and`/`or`/`not` 嵌套。

##### `request.flags`

| 字段 | 类型 | 说明 |
|---|---|---|
| `tc` | `boolean \| null` | Truncation |
| `rd` | `boolean \| null` | Recursion Desired |
| `ad` | `boolean \| null` | Authenticated Data |
| `cd` | `boolean \| null` | Checking Disabled |

示例：匹配客户端设置了 RD 标志的请求

```json
{ "match": { "flags": { "rd": true } } }
```

##### `request.qname`（DomainMatcher）

| 字段 | 类型 | 说明 |
|---|---|---|
| `full` | `string[]` | 完整域名匹配（精确相等） |
| `keyword` | `string[]` | 包含关键字（子串匹配） |
| `suffix` | `string[]` | 后缀匹配（域名边界判断） |
| `prefix` | `string[]` | 前缀匹配（域名边界判断） |
| `regex` | `string[]` | PCRE2 正则表达式 |
| `resource` | `string[]` | 在资源中匹配域名（多资源 OR） |

> - **各字段之间为 OR 逻辑**。命中任一字段中的任一值即为匹配。
> - 域名匹配**大小写不敏感**。
> - `full`、`suffix`、`prefix` 采用 DNS 名称写法。JSON 的 `["a\\.b.com"]` 和 `["a\\046b.com"]` 都表示标签 `a.b` 与 `com`，反斜杠本身写成 `"\\\\"`。数字转义必须是三位十进制数（000–255）。标签和名称的长度按解码后的字节计算。
> - `suffix` 的 `b.com` 匹配自身及子域，`.b.com` 仅匹配子域。两者都不会命中 `a\.b.com`。`prefix` 也必须在完整标签处结束，未转义的末尾根点可省略。
> - `keyword` 和 `regex` 直接匹配 ASCII 小写的展示文本 `a\.b.com`。其中点和反斜杠分别显示为 `\.` 和 `\\`，非打印和非 ASCII 字节显示为 `\DDD`。正则遵循 PCRE2 转义规则，不进行 DNS 名称解析。
> - **`DomainMatcher` 也复用于**响应阶段的 `answer/authority/additional.name` 和 `rdata.domain`。

示例：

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

##### `request.source_addr`（AddrMatcher）

| 字段 | 类型 | 说明 |
|---|---|---|
| `addrs` | `string[]` | IP/CIDR 列表（如 `1.2.3.0/24`、`::1/128`） |
| `resource` | `string[]` | 在资源中匹配地址（多资源 OR） |

> 支持简写：`"source_addr": ["192.168.1.0/24"]` 等价于 `{ "addrs": ["192.168.1.0/24"] }`。
>
> **`AddrMatcher` 也复用于**响应阶段的 `rdata.addr`。

##### `request.exists`（字段存在性）

<!-- tabs:start -->

#### **简单形式**

检测 EDNS 是否存在：

```json
{ "match": { "exists": { "edns": true } } }
```

#### **详细形式**

检测具体 EDNS 选项：

```json
{
    "match": {
        "exists": {
            "edns": {
                "ecs": true,
                "cookie": false,
                "padding": true
            },
            "mark": true
        }
    }
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `mark` | `boolean` | 是否存在任意 continue 标记 |
| `ecs` | `boolean` | ECS（EDNS Client Subnet）选项是否存在 |
| `cookie` | `boolean` | DNS Cookie 选项是否存在 |
| `padding` | `boolean` | EDNS Padding 选项是否存在 |

<!-- tabs:end -->

##### `request.edns`（值匹配）

`request.edns` 仅用于匹配值语义，不处理存在性。

```json
{
    "match": {
        "edns": {
            "dnssec_ok": true
        }
    }
}
```

##### `request.time_range`（TimeRange）

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `start_time` | `string` | 是 | 开始时间，格式 `HH:MM` |
| `end_time` | `string` | 是 | 结束时间，格式 `HH:MM` |
| `weekdays` | `int[]` | 否 | 星期几，`1-7`（1=周一，7=周日），不可重复 |
| `date_range.start_date` | `string` | 条件必填 | `YYYY-MM-DD`，需与 `end_date` 同时出现 |
| `date_range.end_date` | `string` | 条件必填 | `YYYY-MM-DD` |
| `timezone` | `string` | 否 | 时区（默认系统本地时区） |

> - `time_range` 为数组，多个时间段之间为 **OR** 逻辑；当 `end_time < start_time` 时表示跨午夜时间段（例如 `22:00` 到 `06:00`）。
> - 每个时间段独立使用自己的 `timezone`，省略时使用系统本地时区；混合时区时，数组顺序不影响匹配结果。
> - 时区推荐使用 `UTC±HH:MM` 跨平台通用写法，按固定偏移计算，不随夏令时变化。Windows 仅支持 `UTC`/`GMT` 及固定偏移 `UTC±HH:MM`；Linux/macOS/FreeBSD 另支持 IANA 名称（如 `Asia/Shanghai`），按系统时区数据库中的规则换算。显式 IANA 时区在加载配置时读取；名称不存在或时区文件不可读会导致配置加载失败。默认系统时区在首次使用时解析并保留到进程退出：优先读取 `TZ` 环境变量（支持与上述相同的时区格式，允许前导 `:`），若未设置或无效则回退到操作系统本地时区（POSIX 读取 `/etc/localtime`，缺失时为 UTC；Windows 使用系统本地时区）。修改时区、环境变量或更新时区数据库后，需重新启动 WizDNS 使时间规则使用新数据。
> - 日期和时间的数字字段只接受 ASCII 数字，不接受额外正负号、空格或下划线。
> - 偏移量必须使用完整格式 `±HH:MM`（如 `+08:00`），不支持省略分钟的简写。

示例：工作日 9:00-18:00 生效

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

---

#### 二、响应阶段 Match（`response[*].match`）

响应阶段可用的所有匹配字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `and` | `ResponseMatch[]` | 逻辑与 |
| `or` | `ResponseMatch[]` | 逻辑或 |
| `not` | `ResponseMatch` | 逻辑非 |
| `rcode` | `string[]` | 响应码匹配（见 [RCODE 参考](#四rcode-参考)） |
| `flags` | `object` | 响应 Flags 匹配 |
| `exists` | `object` | 字段存在性匹配（section 与响应 EDNS） |
| `answer` | `RRMatch` | Answer Section 中的 RR 匹配 |
| `authority` | `RRMatch` | Authority Section 中的 RR 匹配 |
| `additional` | `RRMatch` | Additional Section 中的 RR 匹配 |

##### `response.flags`

| 字段 | 类型 | 说明 |
|---|---|---|
| `tc` | `boolean \| null` | Truncation |
| `ra` | `boolean \| null` | Recursion Available |
| `ad` | `boolean \| null` | Authenticated Data |
| `cd` | `boolean \| null` | Checking Disabled |

##### `response.answer / authority / additional`（RRMatch）

| 字段 | 类型 | 说明 |
|---|---|---|
| `type` | `string[]` | RR 类型（如 `A`/`AAAA`/`CNAME`/`TXT`） |
| `name` | `DomainMatcher` | RR owner name 匹配 |
| `rdata` | `RdataMatcher` | RR 数据匹配 |

> `RRMatch` 的各字段之间为 **AND** 逻辑：`type`、`name`、`rdata` 同时满足才命中。

示例：匹配 Answer 中类型为 A 且 IP 在指定网段的记录

```json
{
    "match": {
        "answer": {
            "type": ["A"],
            "rdata": {
                "addr": {
                    "addrs": ["198.18.0.0/15"]
                }
            }
        }
    }
}
```

##### `response.exists`（字段存在性）

用于匹配响应中 section 或 EDNS 及其子选项是否存在。

```json
{
    "match": {
        "exists": {
            "answer": true,
            "additional": false,
            "edns": {
                "ecs": true,
                "cookie": false
            }
        }
    }
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `answer` | `boolean` | Answer section 是否存在（记录数 > 0） |
| `authority` | `boolean` | Authority section 是否存在（记录数 > 0） |
| `additional` | `boolean` | Additional section 是否存在（记录数 > 0） |
| `edns` | `boolean \| object` | EDNS 是否存在，或匹配 `ecs/cookie/padding` 子字段存在性 |

---

#### 三、RdataMatcher 与 TextMatcher

##### `RdataMatcher`

| 字段 | 类型 | 说明 |
|---|---|---|
| `addr` | `AddrMatcher` | 匹配 A/AAAA 的地址 |
| `domain` | `DomainMatcher` | 匹配 CNAME/NS/PTR/MX 中的域名 |
| `text` | `TextMatcher` | 匹配 TXT 记录文本 |

##### `TextMatcher`

| 字段 | 类型 | 说明 |
|---|---|---|
| `full` | `string[]` | 完整文本匹配 |
| `keyword` | `string[]` | 关键字匹配 |
| `regex` | `string[]` | PCRE2 正则表达式 |

---

#### 四、RCODE 参考

以下 RCODE 字符串可用于 `match.rcode`、`reject.rcode`、`reply.rcode` 等场景（不区分大小写）：

| RCODE 名称 | 数值 | 说明 |
|---|---|---|
| `NOERROR` | 0 | 无错误 |
| `NODATA` | 0 | 仅用于响应匹配：NOERROR、Answer 为空且 Authority 含 SOA；action 中映射为 NOERROR |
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

> 也支持直接使用数字 `"0"` ~ `"15"`，以及预留码 `RESERVED12` ~ `RESERVED15`。
>
> `request.match.rcode` 不能使用 `NODATA`，因为请求阶段没有响应 section 可供判断。
>
> 当前构建响应时会将 RCODE 截断为 4bit（0-15），不支持扩展 RCODE。

---

#### 五、常用查询类型（qtype）

以下是常用的 DNS 查询类型（不区分大小写）：

| 类型 | 说明 |
|---|---|
| `A` | IPv4 地址 |
| `AAAA` | IPv6 地址 |
| `CNAME` | 规范名称 |
| `MX` | 邮件交换 |
| `TXT` | 文本记录 |
| `NS` | 域名服务器 |
| `SOA` | 授权开始 |
| `PTR` | 反向解析 |
| `SRV` | 服务记录 |
| `CAA` | CA 授权 |
| `HTTPS` | HTTPS 资源 |
| `ANY` | 任意类型（也可写 `*`） |

> WizDNS 支持完整的 DNS 查询类型列表（包括 DNSSEC 相关类型）；未列出的数值类型使用 `TYPE<number>`，例如 `TYPE65400`。
