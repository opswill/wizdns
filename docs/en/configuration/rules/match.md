# Match reference

This page documents all supported conditions for `rules[*].request[*].match` and `rules[*].response[*].match`. Code snippets below are **rule fragments** meant to be placed inside a rule step. For overall rule structure and flow, see [Rules](/en/configuration/rules/overview.md).

---

## Quick reference matrix

Ordered from most common to specialized:

| Matcher | Phase | Typical use |
|---|---|---|
| `qname` | Request | Route by exact domain, suffix, prefix, keyword, regex, or domain resource |
| `qtype` | Request | Filter by record type (such as blocking `AAAA` or routing `HTTPS`) |
| `source_addr` | Request | Apply policies per client IP, CIDR, or address resource |
| `listener` | Request | Apply different policies per inbound listener (such as DoH vs LAN UDP) |
| `and` / `or` / `not` | Request / Response | Combine multiple conditions into complex logic |
| `answer` | Response | Inspect upstream Answer records by type, owner name, IP, or TXT content |
| `flags` | Request / Response | Check DNS header flags (`rd` / `ra` / `tc` / `ad` / `cd`) |
| `rcode` | Request / Response | Match status codes (such as `SERVFAIL`, `NXDOMAIN`, `NODATA`) |
| `edns` | Request | Match EDNS values (currently `dnssec_ok`) |
| `exists` | Request / Response | Check presence of EDNS, options (`ecs`/`cookie`/`padding`), `mark`, or response sections |
| `time_range` | Request | Route by time window, weekdays, date range, and timezone |
| `mark` | Request | Check whether `marks` contains a tag set by an earlier rule's `continue` |
| `authority` / `additional` | Response | Inspect Authority or Additional records (same syntax as `answer`) |

---

## Common matchers

### `qname` (domain matching, request only)

Uses `DomainMatcher` to match the query name. Specify at least one field; **all fields and array items use OR logic**, and matching is case-insensitive.

| Field | Type | Description |
|---|---|---|
| `full` | `string[]` | Exact full domain name |
| `suffix` | `string[]` | Suffix match at DNS label boundaries (`b.com` matches itself and subdomains; `.b.com` matches subdomains only) |
| `prefix` | `string[]` | Prefix match at DNS label boundaries |
| `keyword` | `string[]` | Substring match |
| `regex` | `string[]` | PCRE2 regular expressions |
| `resource` | `string[]` | Domain resources (OR across resources; `addr_list` format is forbidden) |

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

> `DomainMatcher` is also reused for response `answer` / `authority` / `additional.name` and `rdata.domain`.

### `qtype` (query type, request only)

Non-empty string array using **OR** logic, case-insensitive:

```json
{
  "match": {
    "qtype": ["A", "AAAA"]
  }
}
```

Common query types:

| Type | Description | Type | Description |
|---|---|---|---|
| `A` | IPv4 address | `SOA` | Start of authority |
| `AAAA` | IPv6 address | `PTR` | Reverse lookup |
| `CNAME` | Canonical name | `SRV` | Service record |
| `MX` | Mail exchange | `CAA` | CA authorization |
| `TXT` | Text record | `HTTPS` | HTTPS service binding |
| `NS` | Name server | `ANY` | Any type (also accepts `*`) |

> WizDNS supports the full DNS query type list, including DNSSEC types. Use `TYPE<number>` (such as `TYPE65400`) for unlisted numeric types.

### `source_addr` (client source IP, request only)

Uses `AddrMatcher` to match client IPs or CIDRs. Specify at least one of `addrs` or `resource` (or use array shorthand); entries use **OR** logic.

| Field | Type | Description |
|---|---|---|
| `addrs` | `string[]` | Single IPs or CIDRs (such as `8.8.8.8`, `192.168.1.0/24`, `::1/128`) |
| `resource` | `string[]` | Address resources (OR across resources; supports only `addr_list` / `sing_box` formats) |

<!-- tabs:start -->

#### **Array shorthand**

```json
{
  "match": {
    "source_addr": ["192.168.1.0/24", "fd00::/8"]
  }
}
```

#### **Full object (with resource)**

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

> `AddrMatcher` is also reused for response `rdata.addr`.

### `listener` (listener name, request only)

Non-empty string array using **OR** logic. Every name must reference a listener defined in `listeners`:

```json
{
  "match": {
    "listener": ["udp-lan", "dot-public"]
  }
}
```

### `and` / `or` / `not` (logical composition, request / response)

Each `match` object may contain **only one** matcher key; combine multiple conditions by nesting `and`, `or`, and `not`. Both `and` and `or` short-circuit and require non-empty arrays.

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

### `answer` (Answer section records, response only)

Uses `RRMatch` to inspect Answer section resource records. Specify at least one field; **all configured fields must match the same RR (AND logic)**, and the condition succeeds if any RR in the section matches.

| Field | Type | Description |
|---|---|---|
| `type` | `string[]` | RR types (non-empty, OR, such as `A` / `AAAA` / `CNAME` / `TXT`) |
| `name` | `DomainMatcher` | RR owner name |
| `rdata` | `RdataMatcher` | RR data payload |

`RdataMatcher` (specify at least one field):

| Field | Type | Description |
|---|---|---|
| `addr` | `AddrMatcher` | Match `A` / `AAAA` IP addresses (supports array shorthand and `addr_list` / `sing_box` resources) |
| `domain` | `DomainMatcher` | Match domains in `CNAME` / `NS` / `PTR` / `MX` records |
| `text` | `TextMatcher` | Match `TXT` record text using `full` / `keyword` / `regex` (OR logic) |

Example: match an `A` record in Answer whose IP falls in `198.18.0.0/15` (useful for detecting bogon or poisoned answers)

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

## Advanced and specialized matchers

### `flags` (header flags, request / response)

Specify at least one boolean field; omitted flags are ignored, and multiple fields use **AND** logic.

| Field | Phase | Description |
|---|---|---|
| `tc` | Request / Response | Truncation |
| `rd` | **Request only** | Recursion Desired |
| `ra` | **Response only** | Recursion Available |
| `ad` | Request / Response | Authenticated Data |
| `cd` | Request / Response | Checking Disabled |

```json
{
  "match": {
    "flags": {
      "rd": true
    }
  }
}
```

### `rcode` (status code, request / response)

Non-empty, case-insensitive string array (OR logic). Commonly used in the response phase to catch `SERVFAIL`, `NXDOMAIN`, or `NODATA` for fallback.

```json
{
  "match": {
    "rcode": ["SERVFAIL", "REFUSED"]
  }
}
```

#### RCODE reference

These names are also accepted by `reject.rcode` and `reply.rcode`:

| RCODE | Value | Description |
|---|---|---|
| `NOERROR` | 0 | No error |
| `NODATA` | 0 | **Response matching only**: `NOERROR` with an SOA in Authority and no requested type in Answer, e.g. an A query answered with only CNAME and RRSIG (maps to `NOERROR` in actions) |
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

> Numeric strings `"0"`–`"15"` and `RESERVED12`–`RESERVED15` are also accepted. `request.match.rcode` **cannot use `NODATA`**.

### `edns` (EDNS value matching, request only)

Matches EDNS values only (use `exists.edns` for presence checks):

| Field | Type | Required | Description |
|---|---|---|---|
| `dnssec_ok` | `boolean` | Yes | Match the EDNS DO (DNSSEC OK) flag value |

```json
{
  "match": {
    "edns": {
      "dnssec_ok": true
    }
  }
}
```

### `exists` (field presence, request / response)

Specify at least one field; multiple fields use **AND** logic.

| Field | Phase | Type | Description |
|---|---|---|---|
| `edns` | Request / Response | `boolean \| object` | Check whether EDNS OPT exists, or check `ecs` / `cookie` / `padding` (at least 1 subfield when object) |
| `mark` | **Request only** | `boolean` | Whether any `continue` mark exists |
| `answer` | **Response only** | `boolean` | Whether the Answer section has records (count > 0) |
| `authority` | **Response only** | `boolean` | Whether the Authority section has records (count > 0) |
| `additional` | **Response only** | `boolean` | Whether the Additional section has records (count > 0) |

<!-- tabs:start -->

#### **Request phase**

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

#### **Response phase**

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

### `time_range` (time windows, request only)

Non-empty array of time windows evaluated with **OR** logic:

| Field | Type | Required | Description |
|---|---|---|---|
| `start_time` | `string` | Yes | Start time in 24-hour `HH:MM` format |
| `end_time` | `string` | Yes | End time in 24-hour `HH:MM` format (less than `start_time` spans midnight, e.g. `22:00` to `06:00`) |
| `weekdays` | `integer[]` | No | Weekdays `1`–`7` (1=Monday, 7=Sunday), 1–7 unique items |
| `date_range.start_date` | `string` | Conditional | Start date `YYYY-MM-DD`, required together with `end_date` |
| `date_range.end_date` | `string` | Conditional | End date `YYYY-MM-DD` |
| `timezone` | `string` | No | Timezone; defaults to the system local timezone |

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

> Prefer portable fixed offsets `UTC±HH:MM` (minutes required, e.g. `+08:00`; unaffected by DST). Windows supports only `UTC`, `GMT`, and `UTC±HH:MM`; Linux/macOS/FreeBSD also support IANA names (such as `Asia/Shanghai`), loaded at config load time (unreadable zone files fail loading). The default system timezone is resolved on first use (`TZ` first, then OS local timezone, or UTC if `/etc/localtime` is absent on POSIX); restart WizDNS after timezone changes.

### `mark` (mark membership, request only)

Non-empty string checking whether the query's accumulated `marks` set contains the given tag (set by an earlier rule's `continue.mark`):

```json
{
  "match": {
    "mark": "primary-fail"
  }
}
```

### `authority` / `additional` (other response sections, response only)

Identical structure to `answer` (`RRMatch`), inspecting records in the Authority or Additional section:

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

## Constraints and escaping rules

- **Single-key and nesting cap**: Each `match` object must contain **exactly 1** key; `and` / `or` must be non-empty; recursive `and` / `or` / `not` depth is capped at **32** levels.
- **DNS name escaping (`full` / `suffix` / `prefix`)**: Uses DNS name syntax. Both `["a\\.b.com"]` and `["a\\046b.com"]` in JSON represent labels `a.b` and `com`; a literal backslash is `"\\\\"`; numeric escapes require three decimal digits (`000`–`255`); length limits apply to decoded bytes; an unescaped trailing root dot is optional. `suffix` and `prefix` match strictly on label boundaries (neither `b.com` nor `.b.com` matches `a\.b.com`).
- **Presentation text matching (`keyword` / `regex`)**: Matches ASCII-lowercase presentation text (literal dots and backslashes appear as `\.` and `\\`, non-printable or non-ASCII bytes appear as `\DDD`). `regex` uses PCRE2 syntax without DNS name parsing.
- **Date and time parsing**: Numeric fields in `time_range` accept ASCII digits only (no signs, spaces, or underscores). Each range uses its own `timezone`, independent of array order.
- **Resource format compatibility**: Domain matchers (`qname`, `rr.name`, `rdata.domain`) forbid `addr_list` resources; address matchers (`source_addr`, `rdata.addr`) accept only `addr_list` / `sing_box` resources.
- **RCODE width**: Response construction writes 4-bit RCODEs (0–15); extended RCODEs are not supported.
