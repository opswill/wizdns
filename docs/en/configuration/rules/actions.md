#### Action reference

This page describes all supported actions in the `actions` array.
For rule structure and processing flow, see [Rules](/en/configuration/rules/overview.md).

---

#### 1. Action overview

| Action | request | response | Terminal | Description |
|---|---|---|---|---|
| `forward` | ✅ | ❌ | Yes | Forward to a specified upstream |
| `reply` | ✅ | ✅ | Yes | Build a response directly |
| `reject` | ✅ | ✅ | Yes | Reject with an RCODE or silently drop |
| `modify` | ✅ | ✅ | No | Modify the DNS message and continue actions |
| `continue` | ✅ | ✅ | No | Leave this rule and continue with the next rule |
| `accept` | ❌ | ✅ | Yes | Explicitly accept the current response |

> **Nonterminal actions**: `modify` continues with the next action; `continue` jumps to the next rule.
>
> **Terminal actions**: `forward`, `reply`, `reject` and `accept` end rule evaluation for the current phase.
>
> The final element of `actions` must be terminal or `continue`. For example: `modify` (nonterminal) followed by `forward` (terminal).

---

#### 2. `forward`

Forward the DNS query to a specified upstream (request phase only):

```json
{
    "forward": {
        "upstream": "cf-doh"
    }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `upstream` | `string` | Yes | Existing upstream server or group name |
| `cache` | `boolean` | No | Omit or set to `true` to follow global settings. Use `false` to skip lookup, storage and refresh for this step. |

---

#### 3. `reply`

Build a DNS response directly, without querying upstream:

<!-- tabs:start -->

#### **Explicit RRs**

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

#### **Resource reference**

```json
{
    "reply": {
        "rcode": "NOERROR",
        "resource": "my-hosts"
    }
}
```

<!-- tabs:end -->

`reply` fields:

| Field | Type | Required | Description |
|---|---|---|---|
| `rcode` | `string` | Yes | Response code (see [RCODE reference](/en/configuration/rules/match.md#4-rcode-reference)) |
| `resource` | `string` | No | Build from a resource (`hosts` / `zone_file` only) |
| `answer` | `RR[]` | No | RRs in the Answer section |
| `authority` | `RR[]` | No | RRs in the Authority section |
| `additional` | `RR[]` | No | RRs in the Additional section |
| `ttl` | `integer` | No | Default TTL for RRs without their own ttl; system default `300` (0–2147483647 seconds) |
| `flags` | `object` | No | Response flags |

`reply.flags`:

| Field | Type | Description |
|---|---|---|
| `aa` | `boolean` | Authoritative Answer |
| `ra` | `boolean` | Recursion Available |
| `ad` | `boolean` | Authenticated Data |
| `cd` | `boolean` | Checking Disabled |

`reply` constraints:

- `rcode` is required.
- `resource` and `answer/authority/additional` are mutually exclusive.
- With `resource`, `rcode` must be `NOERROR` (or `0`/`NODATA`).
- Explicit RRs and `zone_file` responses support `A` / `AAAA` / `CNAME` / `NS` / `PTR` / `TXT` / `MX` / `SOA` / `SRV`. Other Zone types remain available for resource matching but are not emitted by `reply.resource`.
- RR `name` is optional and defaults to the current Question's `qname`; an explicit value overrides the owner name.
- Explicit owners and domain-valued RDATA use the same DNS escapes as `qname.full`. For example, `"name": "a\\.b.test."` encodes `a.b` as one label. TXT remains plain text.
- Construction strictly filters by QTYPE: only matching types remain, with `CNAME` always retained; `ANY` retains all supported output types above. Existing names without records of the requested output type return `NOERROR` with empty Answer. Only nonexistent names return `NXDOMAIN`.

---

#### 4. `reject`

Reject a request or response:

<!-- tabs:start -->

#### **Return RCODE**

```json
{
    "reject": {
        "rcode": "NXDOMAIN"
    }
}
```

#### **Drop silently**

```json
{
    "reject": {
        "drop": true
    }
}
```

<!-- tabs:end -->

| Field | Type | Description |
|---|---|---|
| `rcode` | `string` | RCODE to return, mutually exclusive with `drop` |
| `drop` | `boolean` | Must be `true`. Drop silently without a response, mutually exclusive with `rcode`.<br>**Note**: Clients will time out waiting for a response. |

> Specify exactly one of `rcode` or `drop`; do not provide both or omit both.

---

#### 5. `modify`

Modify the DNS message, then continue with subsequent actions (nonterminal). Request-phase modification can set or remove EDNS (do not both `set` and `remove` `edns.ecs` in the same `modify` object):

<!-- tabs:start -->

#### **Set ECS**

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

#### **Remove ECS**

```json
{
    "modify": {
        "remove": ["edns.ecs"]
    }
}
```

<!-- tabs:end -->

Response-phase modification can rewrite A/AAAA RDATA by address family:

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

`modify` fields:

| Field | Type | Description |
|---|---|---|
| `set` | `object` | Assign values, such as ECS or RDATA |
| `remove` | `string[]` | Remove values; currently only `"edns.ecs"` |

`modify.set.edns`:

| Field | Type | Description |
|---|---|---|
| `ecs` | `string` | CIDR string to set or replace ECS |

`modify.set.rdata`:

| Field | Type | Description |
|---|---|---|
| `addr` | `string[]` | Response phase only; at most one IPv4 and one IPv6 address |
| `ttl` | `integer` | Override the modified records' TTL (0–2147483647 seconds) |

`modify.remove`:

| Value | Description |
|---|---|
| `"edns.ecs"` | Remove the ECS option |

> Request-phase `modify` supports EDNS only and normally precedes a terminal action such as `forward`. RDATA modification is response-only and normally precedes `accept`.

---

#### 6. `continue`

Leave the current rule and resume evaluation at the next rule:

<!-- tabs:start -->

#### **Without a mark**

```json
{
    "continue": {}
}
```

#### **With a mark**

```json
{
    "continue": {
        "mark": "need-fallback"
    }
}
```

<!-- tabs:end -->

| Field | Type | Description |
|---|---|---|
| `mark` | `string` | Add a mark for later `request.match.mark` matching |

`continue` behavior:

- Leave the current rule and resume matching at the next rule.
- Results of all nonterminal actions already executed in this rule, such as `modify`, are **discarded** and do not reach later rules.
- Marks accumulate: each `continue(mark)` adds a value to a deduplicated set. Later `match.mark` checks set membership.
- Response-phase `continue` discards the current upstream response and all modifications in this rule, then resumes the request phase at the next rule.
- `continue` is nonterminal, and because it leaves the current rule, it must be the last element in `actions`.

---

#### 7. `accept` (response phase only)

```json
{
    "accept": {}
}
```

Explicitly accept the current response and end response-phase evaluation. If earlier `modify` actions ran, return the modified response.
