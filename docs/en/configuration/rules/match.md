#### Match reference

This page describes all supported rule `match` conditions.
For rule structure, processing flow and `and/or/not` logic, see [Rules](/en/configuration/rules/overview.md).

---

#### 1. Request matches (`request[*].match`)

Available request-phase fields:

| Field | Type | Description |
|---|---|---|
| `and` | `RequestMatch[]` | Logical AND: all conditions must match |
| `or` | `RequestMatch[]` | Logical OR: any condition may match |
| `not` | `RequestMatch` | Logical NOT: condition must not match |
| `rcode` | `string[]` | Request header RCODE (see [RCODE reference](#4-rcode-reference)) |
| `flags` | `object` | Request flags |
| `listener` | `string[]` | Listener names (OR) |
| `mark` | `string` | Whether the marks set contains this value |
| `qname` | `DomainMatcher` | Query name |
| `qtype` | `string[]` | Query types such as `A`/`AAAA`/`MX` |
| `source_addr` | `AddrMatcher` | Client source address |
| `exists` | `object` | Field presence, such as `edns` or `mark` |
| `edns` | `object` | EDNS values, currently only `dnssec_ok` |
| `time_range` | `TimeRange[]` | Time ranges (OR) |

> Each `match` object supports **one** matching field. Nest `and`/`or`/`not` to combine conditions.

##### `request.flags`

| Field | Type | Description |
|---|---|---|
| `tc` | `boolean \| null` | Truncation |
| `rd` | `boolean \| null` | Recursion Desired |
| `ad` | `boolean \| null` | Authenticated Data |
| `cd` | `boolean \| null` | Checking Disabled |

Example: match requests with the RD flag set

```json
{ "match": { "flags": { "rd": true } } }
```

##### `request.qname` (DomainMatcher)

| Field | Type | Description |
|---|---|---|
| `full` | `string[]` | Full domain name, exact equality |
| `keyword` | `string[]` | Substring match |
| `suffix` | `string[]` | Suffix match with domain boundary checks |
| `prefix` | `string[]` | Prefix match with domain boundary checks |
| `regex` | `string[]` | PCRE2 regular expressions |
| `resource` | `string[]` | Match domains in resources (OR across resources) |

> - **Fields use OR logic.** Any value in any field may match.
> - Domain matching is **case-insensitive**.
> - `full`, `suffix` and `prefix` use DNS name syntax. Both `["a\\.b.com"]` and `["a\\046b.com"]` in JSON represent the labels `a.b` and `com`. Write a literal backslash as `"\\\\"`. Numeric escapes require three decimal digits (000–255). Length limits apply to decoded bytes.
> - The suffix `b.com` includes the name itself and its subdomains. `.b.com` includes only subdomains. Neither matches `a\.b.com`. A prefix must end at a label boundary. An unescaped final root dot is optional.
> - `keyword` and `regex` operate on ASCII-lowercase presentation text such as `a\.b.com`. Literal dots and backslashes appear as `\.` and `\\`. Non-printable and non-ASCII bytes appear as `\DDD`. Regex patterns use PCRE2 syntax without DNS name parsing.
> - **`DomainMatcher` is also used** for response `answer/authority/additional.name` and `rdata.domain`.

Example:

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

##### `request.source_addr` (AddrMatcher)

| Field | Type | Description |
|---|---|---|
| `addrs` | `string[]` | IP/CIDR list, such as `1.2.3.0/24` or `::1/128` |
| `resource` | `string[]` | Match addresses in resources (OR across resources) |

> Shorthand is supported: `"source_addr": ["192.168.1.0/24"]` equals `{ "addrs": ["192.168.1.0/24"] }`.
>
> **`AddrMatcher` is also used** for response `rdata.addr`.

##### `request.exists` (field presence)

<!-- tabs:start -->

#### **Simple form**

Check whether EDNS is present:

```json
{ "match": { "exists": { "edns": true } } }
```

#### **Detailed form**

Check individual EDNS options:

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

| Field | Type | Description |
|---|---|---|
| `mark` | `boolean` | Whether any continue mark exists |
| `ecs` | `boolean` | Whether ECS (EDNS Client Subnet) exists |
| `cookie` | `boolean` | Whether DNS Cookie exists |
| `padding` | `boolean` | Whether EDNS Padding exists |

<!-- tabs:end -->

##### `request.edns` (value matching)

`request.edns` matches values only, not field presence.

```json
{
    "match": {
        "edns": {
            "dnssec_ok": true
        }
    }
}
```

##### `request.time_range` (TimeRange)

| Field | Type | Required | Description |
|---|---|---|---|
| `start_time` | `string` | Yes | Start time, `HH:MM` |
| `end_time` | `string` | Yes | End time, `HH:MM` |
| `weekdays` | `int[]` | No | Weekdays `1-7` (1=Monday, 7=Sunday), without duplicates |
| `date_range.start_date` | `string` | Conditional | `YYYY-MM-DD`, required together with `end_date` |
| `date_range.end_date` | `string` | Conditional | `YYYY-MM-DD` |
| `timezone` | `string` | No | Timezone; default is the system local timezone |

> - `time_range` is an array; ranges use **OR** logic. When `end_time < start_time`, the range spans midnight (for example, `22:00` to `06:00`).
> - Each range uses its own `timezone`, defaulting to the local timezone. With mixed timezones, array order does not affect matching.
> - Prefer portable `UTC±HH:MM` timezones, which use a fixed offset without daylight saving changes. Windows supports only `UTC`, `GMT`, and fixed offsets (`UTC±HH:MM`); Linux/macOS/FreeBSD also support IANA names such as `Asia/Shanghai` using the system timezone database. Explicit IANA zones are read during configuration loading; nonexistent names or unreadable timezone files fail loading. The default system timezone is resolved on first use and retained until exit: `TZ` is checked first (accepting the same formats above with an optional leading `:`), falling back to the OS local timezone (`/etc/localtime` on POSIX, or UTC if absent; native system timezone on Windows) when unset or unsupported. Restart WizDNS after changing the timezone, `TZ`, or timezone database.
> - Numeric date/time components accept ASCII digits only, without extra signs, spaces or underscores.
> - Offsets require the complete `±HH:MM` form (such as `+08:00`); omitting minutes is unsupported.

Example: weekdays from 9:00 to 18:00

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

#### 2. Response matches (`response[*].match`)

Available response-phase fields:

| Field | Type | Description |
|---|---|---|
| `and` | `ResponseMatch[]` | Logical AND |
| `or` | `ResponseMatch[]` | Logical OR |
| `not` | `ResponseMatch` | Logical NOT |
| `rcode` | `string[]` | Response code (see [RCODE reference](#4-rcode-reference)) |
| `flags` | `object` | Response flags |
| `exists` | `object` | Section and response EDNS presence |
| `answer` | `RRMatch` | Match RRs in the Answer section |
| `authority` | `RRMatch` | Match RRs in the Authority section |
| `additional` | `RRMatch` | Match RRs in the Additional section |

##### `response.flags`

| Field | Type | Description |
|---|---|---|
| `tc` | `boolean \| null` | Truncation |
| `ra` | `boolean \| null` | Recursion Available |
| `ad` | `boolean \| null` | Authenticated Data |
| `cd` | `boolean \| null` | Checking Disabled |

##### `response.answer / authority / additional` (RRMatch)

| Field | Type | Description |
|---|---|---|
| `type` | `string[]` | RR types such as `A`/`AAAA`/`CNAME`/`TXT` |
| `name` | `DomainMatcher` | RR owner name |
| `rdata` | `RdataMatcher` | RR data |

> `RRMatch` fields use **AND** logic: `type`, `name` and `rdata` must all match.

Example: match an A record in Answer whose IP is in the specified subnet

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

##### `response.exists` (field presence)

Checks whether response sections, EDNS or its suboptions are present.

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

| Field | Type | Description |
|---|---|---|
| `answer` | `boolean` | Answer section present (record count > 0) |
| `authority` | `boolean` | Authority section present (record count > 0) |
| `additional` | `boolean` | Additional section present (record count > 0) |
| `edns` | `boolean \| object` | EDNS present, or presence of `ecs/cookie/padding` subfields |

---

#### 3. RdataMatcher and TextMatcher

##### `RdataMatcher`

| Field | Type | Description |
|---|---|---|
| `addr` | `AddrMatcher` | A/AAAA addresses |
| `domain` | `DomainMatcher` | Domains in CNAME/NS/PTR/MX records |
| `text` | `TextMatcher` | TXT record text |

##### `TextMatcher`

| Field | Type | Description |
|---|---|---|
| `full` | `string[]` | Exact text match |
| `keyword` | `string[]` | Substring match |
| `regex` | `string[]` | PCRE2 regular expressions |

---

#### 4. RCODE reference

These case-insensitive RCODE strings are accepted by `match.rcode`, `reject.rcode`, `reply.rcode` and similar fields:

| RCODE | Value | Description |
|---|---|---|
| `NOERROR` | 0 | No error |
| `NODATA` | 0 | For response matching: NOERROR with empty Answer and SOA in Authority; maps to NOERROR in actions |
| `FORMERR` | 1 | Format error |
| `SERVFAIL` | 2 | Server failure |
| `NXDOMAIN` | 3 | Name does not exist |
| `NOTIMP` | 4 | Not implemented |
| `REFUSED` | 5 | Refused |
| `YXDOMAIN` | 6 | Name exists when it should not |
| `YXRRSET` | 7 | RR set exists when it should not |
| `NXRRSET` | 8 | RR set does not exist when it should |
| `NOTAUTH` | 9 | Not authoritative / not authorized |
| `NOTZONE` | 10 | Name is outside the zone |
| `DSOTYPENI` | 11 | DSO type not implemented |

> Numeric strings `"0"` through `"15"` and `RESERVED12` through `RESERVED15` are also supported.
>
> `request.match.rcode` cannot use `NODATA`, because response sections are unavailable during the request phase.
>
> Response construction currently truncates RCODE to 4 bits (0–15); extended RCODEs are unsupported.

---

#### 5. Common query types (qtype)

Common case-insensitive DNS query types:

| Type | Description |
|---|---|
| `A` | IPv4 address |
| `AAAA` | IPv6 address |
| `CNAME` | Canonical name |
| `MX` | Mail exchange |
| `TXT` | Text record |
| `NS` | Name server |
| `SOA` | Start of authority |
| `PTR` | Reverse lookup |
| `SRV` | Service record |
| `CAA` | Certification authority authorization |
| `HTTPS` | HTTPS resource |
| `ANY` | Any type (also accepts `*`) |

> WizDNS supports the full DNS query type list, including DNSSEC types. For unlisted numeric types use `TYPE<number>`, such as `TYPE65400`.
