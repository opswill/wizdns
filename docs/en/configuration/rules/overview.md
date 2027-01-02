# Rules (rules)

`rules` defines the WizDNS rule engine. Rules are evaluated top-to-bottom in array order across two phases: **request** (`request`) and **response** (`response`).

- **Request phase**: Route queries to different upstreams by domain (`qname`), record type (`qtype`), client IP (`source_addr`), or listener (`listener`), or finish locally with `reply` / `reject`.
- **Response phase**: Inspect upstream answers by `rcode`, `flags`, or `answer` / `authority` / `additional` records to rewrite answers or trigger fallback with `continue` + `mark`.

---

## Quick-start example

The following is a **complete, runnable configuration** listening on `127.0.0.1:5353`. It blocks `ads.example.com` (`NXDOMAIN`), routes `.cn` domains to AliDNS, and sends all other queries to Cloudflare DoH by default:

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

Start WizDNS and verify each branch with `dig`:

```bash
# 1. Matches block-ads, returns NXDOMAIN locally
dig @127.0.0.1 -p 5353 tracker.ads.example.com A

# 2. Matches cn-direct, forwards to ali-udp
dig @127.0.0.1 -p 5353 www.baidu.cn A

# 3. Matches no rule, falls back to the first upstream (cf-doh)
dig @127.0.0.1 -p 5353 example.com A
```

---

## Processing flow

Each DNS query flows through the rule engine in four stages:

1. **Request phase**: Evaluate `rules[*].request` in array order; the first matching step executes its `actions`. If no rule takes over, WizDNS falls back to the [default upstream](/en/configuration/upstreams.md).
2. **Local finish or cache lookup**: Request-phase `reply` and `reject` return immediately without querying upstream or writing to cache. When `forward` selects an upstream (and `cache` is not `false`), WizDNS checks the global DNS cache first and returns immediately on a hit.
3. **Upstream query and response phase**: On a cache miss or bypass, WizDNS queries the upstream. Once an answer arrives, it evaluates **only** the `response` section of the rule that selected that upstream. Reusable final forwarded answers are stored in the cache.
4. **Cross-rule continuation (`continue`)**: Preserves accumulated marks, discards `modify` edits from the current rule, and resumes matching the original request at the **next rule**. In the response phase it also discards the current upstream answer; a subsequent `forward` checks the cache again under the new route.

```mermaid
flowchart TD
  A["Client DNS request"] --> B["Evaluate rules[*].request in order"]
  B --> C{"Request step matches?"}
  C -- "No" --> D["Select default upstream"]
  C -- "Yes" --> E["Run actions (including leading modify)"]

  E --> F{"Final action"}
  F -- "reply / reject" --> H["Local reply or silent drop (not cached)"]
  F -- "continue" --> J["Add mark, discard rule modify, advance to next rule"]
  J --> B
  F -- "forward" --> G["Select target upstream"]

  G --> CACHE{"Cache enabled and hit?"}
  D --> CACHE
  CACHE -- "Yes" --> OUT["Return final response"]
  CACHE -- "No" --> UP["Query upstream and receive answer"]

  UP --> HASRESP{"Matched rule has response?"}
  HASRESP -- "No" --> SAVE["Store reusable answer in cache"] --> OUT
  HASRESP -- "Yes" --> RESP["Evaluate that rule's response steps"]

  RESP --> RACT{"Final action (default accept if none match)"}
  RACT -- "accept" --> SAVE
  RACT -- "reply / reject" --> H
  RACT -- "continue" --> J
```

---

## Rule structure

### `rules[*]` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | Yes | Non-empty, globally unique rule name |
| `request` | `array` | Yes | Request-phase steps (at least 1 item) |
| `response` | `array \| null` | No | Response-phase steps (at least 1 item if present); cannot exist without `request` |

### `request[*]` / `response[*]` step structure

| Field | Type | Required | Description |
|---|---|---|---|
| `match` | `object` | Yes | Condition object; supports `and` / `or` / `not` logical composition |
| `actions` | `array` | Yes | Ordered action chain (at least 1 item); may chain multiple `modify` actions before the final action |

Steps within a phase are evaluated in array order. The first matching step runs its `actions` and stops evaluating remaining steps in that phase. If no response step matches, the default outcome is `accept`.

### Response binding and `continue` + `mark`

`response` is strictly bound to its parent rule: WizDNS evaluates a rule's `response` steps only when that rule's `request` phase forwarded the query to an upstream. Other rules' `response` sections are never evaluated for that answer.

To fall back to another upstream on `SERVFAIL` or unwanted answers, use `continue` with a `mark` to jump to the next rule:

```mermaid
flowchart TD
  subgraph sg1 ["Rule 1: primary lookup and check"]
    R1["request matches (without mark: primary-fail)"] --> F1["forward → primary upstream"]
    F1 --> RESP1["Receive answer: SERVFAIL"]
    RESP1 --> C1["response runs continue (mark: primary-fail)"]
  end

  C1 -.->|"Discard answer and edits, carry mark: primary-fail"| sg2

  subgraph sg2 ["Rule 2: backup upstream"]
    R2["request matches (with mark: primary-fail)"] --> F2["forward → backup upstream"]
    F2 --> OK["Valid answer → cache and return to client"]
  end
```

> `marks` accumulates as a deduplicated set over the query lifecycle. Each `continue` with a `mark` adds to the set, and later `request.match.mark` checks membership.

---

## Constraints and limits

Keep these validation and runtime rules in mind when authoring complex policies:

- **Single-key objects**: Each `match` object must contain **exactly one** condition key (nest multiple conditions with `and` / `or`), and each element in `actions` must contain **exactly one** action key.
- **Nesting depth**: Recursive `and` / `or` / `not` nesting in `match` is capped at **32** levels.
- **Action ordering**: Terminal actions (`forward` / `reply` / `reject` / `accept`) and `continue` must appear only as the **last** element of `actions`.
- **Re-entry limit**: A single client query may re-enter the request phase from the response phase via `continue` at most **128 times**; the 129th attempt stops processing. Request-phase `continue` only advances forward and does not count toward this cap.
- **References and uniqueness**:
  - `forward.upstream` must reference an existing `server` or `group`; `request.match.listener` must reference an existing `listener`.
  - `continue.mark` must be non-empty and globally unique across all rules.
  - Every `*.resource` and `reply.resource` must reference an existing resource with a compatible format (domain matchers reject `addr_list`; address matchers accept only `addr_list` / `sing_box`; `reply.resource` accepts only `hosts` / `zone_file`).

---

## Further reading

- [Match reference](/en/configuration/rules/match.md) — quick reference and details for all request and response matchers
- [Action reference](/en/configuration/rules/actions.md) — `forward` / `reply` / `reject` / `modify` / `continue` / `accept`
- [Rule examples and common errors](/en/configuration/rules/examples.md) — runnable scenarios, invalid anti-patterns, and troubleshooting
