# Action reference

This page documents all supported action types in `rules[*].request[*].actions` and `rules[*].response[*].actions`. Code snippets below are **action fragments** meant to be placed inside an `actions` array. For overall rule structure and flow, see [Rules](/en/configuration/rules/overview.md).

---

## Action comparison table

Ordered from most common to advanced:

| Action | Allowed phases | Terminates? | Typical use |
|---|---|---|---|
| `forward` | Request only | Yes | Forward the query to a named upstream |
| `reply` | Request / Response | Yes | Build a local DNS answer directly (explicit RRs or `hosts` / `zone_file` resource) |
| `reject` | Request / Response | Yes | Block the query with a specified RCODE (such as `NXDOMAIN`) or drop silently |
| `modify` | Request / response | No | Set cache policy or edit ECS, addresses or TTLs, then continue to the next action in the same `actions` array |
| `continue` | Request / Response | No (must be last) | Leave the current rule with an optional `mark` and resume matching at the next rule |
| `accept` | Response only | Yes | Explicitly accept the current (or `modify`-edited) upstream answer |

---

## Common actions

### `forward` (forward to upstream, request only)

Forward the query to a named upstream (`server` or `group`):

```json
{
  "forward": {
    "upstream": "cf-doh"
  }
}
```

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `upstream` | `string` | Yes | — | Target upstream name (must reference an existing `server` or `group`) |

### `reply` (local answer, request / response)

Build a DNS response directly without querying upstream (or replace an upstream answer). Supports explicit records or a `hosts` / `zone_file` resource:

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

#### **Resource reference (`hosts` / `zone_file`)**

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

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `rcode` | `string` | Yes | — | Response code (see [RCODE reference](/en/configuration/rules/match.md#rcode-reference)) |
| `resource` | `string` | No | — | Build response from a `hosts` or `zone_file` resource (mutually exclusive with `answer`/`authority`/`additional`) |
| `answer` | `ReplyRecord[]` | No | — | RRs in the Answer section |
| `authority` | `ReplyRecord[]` | No | — | RRs in the Authority section |
| `additional` | `ReplyRecord[]` | No | — | RRs in the Additional section |
| `ttl` | `integer` | No | `300` | Default TTL for RRs without an explicit `ttl` (`0`–`2147483647` seconds) |
| `flags` | `object` | No | Inherit request `RD` only | Response flags: `aa` / `ra` / `ad` / `cd` (at least 1 boolean field when present) |

`ReplyRecord` (explicit RR structure):

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | No | RR owner name; defaults to the current Question's `qname` when omitted |
| `type` | `string` | Yes | Allowed: `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `TXT`, `MX`, `SOA`, `SRV` |
| `ttl` | `integer` | No | Per-record TTL (`0`–`2147483647` seconds); defaults to `reply.ttl` |
| `data` | `string \| object` | Yes | String for `A`/`AAAA`/`CNAME`/`NS`/`PTR`/`TXT`; object for `MX` (`priority`/`exchange`), `SOA` (`mname`/`rname`/`serial`/`refresh`/`retry`/`expire`/`minimum`), and `SRV` (`priority`/`weight`/`port`/`target`) |

### `reject` (block query or response, request / response)

Return a specified RCODE or silently drop:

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
| `rcode` | `string` | RCODE to return (mutually exclusive with `drop`) |
| `drop` | `boolean` | Must be `true`; silently drops without replying (clients will time out) |

---

## Advanced actions

### `modify` (edit message or cache policy, request / response, non-terminal)

Set the cache policy for this step or edit the DNS message, then continue executing subsequent actions in the same `actions` array. Commonly used to add/strip ECS before `forward` in the request phase, or rewrite IPs/TTL before `accept` in the response phase.

<!-- tabs:start -->

#### **Set ECS (request / response)**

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

#### **Remove ECS (request / response)**

```json
{
  "modify": {
    "remove": ["edns.ecs"]
  }
}
```

#### **Rewrite IP / TTL (response only)**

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

#### **Always query upstream (request actions)**

```json
[
  { "modify": { "set": { "cache": false } } },
  { "forward": { "upstream": "cf-doh" } }
]
```

#### **Set client TTL and prevent local storage (response actions)**

```json
[
  { "modify": { "set": { "cache": false, "ttl": 60 } } },
  { "accept": {} }
]
```

<!-- tabs:end -->

| Path | Phase | Type | Description |
|---|---|---|---|
| `set.edns.ecs` | Request / Response | `string` | CIDR string (such as `1.2.3.0/24` or `2001:db8::/48`) to set or replace ECS |
| `set.rdata.addr` | **Response only** | `string[]` | 1–2 IP literals (at most one IPv4 and one IPv6) rewriting `A`/`AAAA` by address family |
| `set.cache` | Request / response | `boolean` | Request `false` bypasses reads, writes and refresh for this step. Response `false` prevents storage of the final answer without changing its TTL |
| `set.ttl` | **Response only** | `integer` | Set TTL (0–2147483647 seconds) on all ordinary Answer records and Authority SOA records in negative responses. Leaves SOA.MINIMUM, Additional and OPT unchanged |
| `remove` | Request / Response | `string[]` | Non-empty unique array of paths; currently supports only `["edns.ecs"]` |

The last `set.cache` assignment in each action chain wins. Omission inherits the current policy. A value of `true` cannot override a disabled global cache, a request bypass or packet eligibility checks. Hits skip response rules. Response `reply` builds its own records and TTLs while honoring this step’s cache policy. A `continue` discards the policy.

`set.ttl` applies independently of `rdata.addr`, including to CNAME and TXT records. Zero TTL reaches clients and prevents storage of the edited answer. Edits to messages carrying SIG or TSIG fail.

### `continue` (hand off to next rule, request / response, non-terminal)

Leave the current rule and resume request-phase matching at the **next rule**. Often paired with `mark` for upstream fallback or request-phase tagging:

<!-- tabs:start -->

#### **With a mark**

```json
{
  "continue": {
    "mark": "need-fallback"
  }
}
```

#### **Without a mark**

```json
{
  "continue": {}
}
```

<!-- tabs:end -->

| Field | Type | Required | Description |
|---|---|---|---|
| `mark` | `string` | No | Non-empty, globally unique mark added to `marks` for later `request.match.mark` checks |

### `accept` (accept answer, response only)

Explicitly accept the current upstream response (including edits from earlier `modify` actions in the same step) and end the response phase. Must be an empty object `{}`:

```json
{
  "accept": {}
}
```

---

## Phase and chaining rules

- **Array and position rules**: `actions` must be non-empty, and each element object must contain **exactly one** action key. Terminal actions (`forward` / `reply` / `reject` / `accept`) and `continue` must be the **last** element; `modify` cannot be last.
- **Phase boundaries**: `forward` is valid only in `request`; `accept`, `modify.set.ttl` and `modify.set.rdata` are valid only in `response`. Violations fail config validation.
- **`reject` mutual exclusion**: Specify either `rcode` or `"drop": true`, never both; `"drop": false` is invalid.
- **`modify` constraints**: Specify at least one of `set` or `remove`; do not simultaneously `set.edns.ecs` and `remove: ["edns.ecs"]` in the same action; `set.rdata.addr` accepts at most one IPv4 and one IPv6 address.
- **`reply` details**:
  - `resource` is mutually exclusive with `answer` / `authority` / `additional` and accepts only `hosts` / `zone_file`; when `resource` is set, `rcode` must be `NOERROR` (or `"0"` / `"NODATA"`).
  - `zone_file` output supports `A` / `AAAA` / `CNAME` / `NS` / `PTR` / `TXT` / `MX` / `SOA` / `SRV`; other zone types are used for matching only.
  - Responses are filtered strictly by `QTYPE` (`CNAME` is always kept; `ANY` keeps all supported output types). Existing names without matching record types return `NOERROR` with an empty Answer; only nonexistent names return `NXDOMAIN`.
  - Explicit `name` and domain-valued `data` use the same DNS escape rules as `qname.full` (such as `"a\\.b.test."`); `TXT` is handled as plain text.
- **`continue` details**: Any `modify` edits made earlier in the current rule are **discarded**. In the response phase, `continue` also discards the current upstream answer and counts toward the **128** response-phase re-entry limit per query.
