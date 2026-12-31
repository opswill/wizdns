#### Rules (rules)

`rules` defines the WizDNS rule engine. Rules are evaluated in array order, with **request** and **response** processing phases.

Capabilities:

- Route requests by listener / qname / qtype / source_addr / edns / time_range and other conditions.
- Process responses using rcode / flags and RR contents in answer / authority / additional.
- Chain `actions` and use `continue` + `mark` to resume matching across rules.

---

#### 1. Processing flow

The rule engine processes queries as follows:

1. **Request phase**: Evaluate `rules[*].request` in array order and execute the `actions` of the first matching step.
2. **Forward upstream**: If the terminal request action is `forward`, send the DNS query to the specified upstream.
3. **Response phase**: After receiving the upstream response, evaluate **only** the `response` section of the rule matched in the request phase.
4. **Continue transitions**:
- Request-phase `continue`: Discard the results of all nonterminal actions already executed in this rule (such as `modify`) and resume request matching at the next rule.
- Response-phase `continue`: Discard the current response and all modifications in this rule, then resume matching at the next rule with the original request and accumulated marks.
5. **Default**: If no rule matches, use `default_upstream`. See [Upstreams](/en/configuration/upstreams.md) for omission behavior.

> Each client query can return from the response phase to the request phase up to 128 times. The 129th attempt stops processing. A request-phase `continue` only advances to the next rule and does not count toward this limit.

##### Overall flow

```mermaid
flowchart TD
  A[Client DNS request] --> B[Evaluate rules in array order]
  B --> C{"Matching request<br>step in rules?"}
  C -- No --> D["Forward using default upstream"]
  C -- Yes --> E["Execute matching step actions"]

  E --> F{"Terminal action type"}
  F -- forward --> G["Forward to specified upstream"]
  F -- reply --> H["Build response directly<br>Return to client"]
  F -- reject --> I{"drop?"}
  I -- rcode --> I1["Return specified RCODE"]
  I -- drop --> I2["Drop silently"]
  F -- continue --> J["Accumulate mark in marks set<br>Discard this rule's modify results"]
  J --> B2["Resume request matching<br>at next rule"]
  B2 --> C

  G --> M["Receive upstream response"]
  D --> M

  M --> N{"Matched rule has<br>response section?"}
  N -- No --> O["Return response to client"]
  N -- Yes --> P["Evaluate response steps"]

  P --> Q{"Response action type"}
  Q -- accept --> O
  Q -- reply --> H
  Q -- reject --> I
  Q -- modify --> R["Modify response<br>Continue actions"]
  R --> Q
  Q -- continue --> S["Discard response<br>Accumulate mark"]
  S --> K{"Already resumed the request phase 128 times?"}
  K -- No --> B2
  K -- Yes --> L2["Stop processing"]
```

##### continue + mark transitions

```mermaid
flowchart TD
  subgraph sg1 ["Rule 1 — request phase"]
    R1["request match ✓"]
    R1 --> A1["continue, mark: tag-a"]
  end

  A1 -.->|"Carry marks: tag-a"| sg2

  subgraph sg2 ["Rule 2 — request and response phases"]
    R2["request match ✓ — condition: mark = tag-a"]
    R2 --> A2["forward → primary upstream"]
    A2 --> RESP2["Response: SERVFAIL"]
    RESP2 --> AC2["continue, mark: tag-b"]
  end

  AC2 -.->|"Carry marks: tag-a, tag-b"| sg3

  subgraph sg3 ["Rule 3 — request and response phases"]
    R3["request match ✓ — condition: mark = tag-b"]
    R3 --> A3["forward → backup upstream"]
    A3 --> RESP3["Response: successful"]
    RESP3 --> OK["accept → return to client"]
  end
```

> Marks form a deduplicated set that persists throughout the request lifecycle. Each continue with a mark adds it to the set; subsequent `match.mark` checks set membership.

---

#### 2. References

- `forward.upstream` must reference an existing upstream server or group name.
- Every `*.resource` reference must name an existing resource.
- `continue.mark` must be unique across all rules.

**Response phase binding**:

- The response phase evaluates only the `response` section of the rule matched during the request phase, never other rules' response sections.
- A response-phase `continue` discards the current response and resumes request matching at the next rule. Later rules can reply, reject, or forward. Another upstream query is needed only when forwarding without a response cache hit.

---

#### 3. Structure example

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

#### 4. `rules[*]` fields

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | `string` | Yes | Globally unique rule name |
| `request` | `array` | Yes | Request-phase steps (at least 1) |
| `response` | `array \| null` | No | Response-phase steps (at least 1 if provided) |

> `request` is required; `response` is optional.
>
> - With both present, response processing is bound to the request rule: its `response` runs only when that rule matched the request.
> - With only `request`, the rule handles the request phase without response processing.

##### Response phase binding

The response phase is bound to the one matched request rule, rather than independently evaluating all rules:

```mermaid
flowchart TD
  A["Client queries example.com"] --> B["Request phase: evaluate rules in order"]
  B --> C{"rule-1<br>request match?"}
  C -- No --> D{"rule-2<br>request match?"}
  C -- Yes --> E["Execute rule-1 actions<br>e.g. forward → upstream A"]
  D -- No --> F{"rule-3<br>..."}
  D -- Yes --> G["Execute rule-2 actions<br>e.g. forward → upstream B"]

  E --> H["Receive upstream A response"]
  G --> I["Receive upstream B response"]

  H --> J{"rule-1 has<br>response section?"}
  J -- Yes --> K["Evaluate only rule-1.response<br>Skip rule-2/3 responses"]
  J -- No --> L["Return to client"]

  I --> M{"rule-2 has<br>response section?"}
  M -- Yes --> N["Evaluate only rule-2.response<br>Skip rule-1/3 responses"]
  M -- No --> O["Return to client"]
```

> This binding makes response behavior predictable: other rules' `response` sections cannot unexpectedly affect the current request.

---

#### 5. `request[*]` / `response[*]` structure

| Field | Type | Required | Description |
|---|---|---|---|
| `match` | `object` | Yes | Conditions, supporting recursive `and/or/not` |
| `actions` | `array` | Yes | Ordered action chain; last action must be terminal or `continue` |

A configured `request` or `response` must contain at least one step. Multiple steps are evaluated in order; the first matching step executes its `actions`.

##### Step evaluation and action execution

```mermaid
flowchart TD
  S["Enter request/response phase"] --> L{"Iterate steps<br>step 0, step 1, ..."}
  L --> M{"Current step<br>matches?"}
  M -- No --> N["Next step"]
  N --> L
  M -- Yes --> A["Execute actions in order"]
  A --> T{"Current action type"}
  T -- modify --> U["Modify DNS message<br>Update EDNS state"]
  U --> V["Next action"]
  V --> T
  T -- forward --> W["Forward upstream - terminal"]
  T -- reply --> X["Build response - terminal"]
  T -- reject --> Y["Reject/drop - terminal"]
  T -- accept --> Z["Accept response - terminal<br>Response phase only"]
  T -- continue --> C["Accumulate mark<br>Discard modify results<br>Leave current rule"]
  L -- No step matches --> D["Request: use default upstream<br>Response: accept response"]
```

> A step may contain multiple `modify` actions followed by one terminal action, for example `modify` (add ECS) → `forward` (query upstream).

##### `match` logic (and / or / not)

`match` supports recursive `and`, `or` and `not` combinations, evaluated as follows:

```mermaid
flowchart TD
  E["Evaluate match object"] --> F{"Match type"}
  F -- "and" --> G["Evaluate each child in order"]
  G --> G1{"Child matches?"}
  G1 -- No --> G2["Short-circuit false"]
  G1 -- Yes --> G3{"More children?"}
  G3 -- Yes --> G
  G3 -- No --> G4["All matched → true"]

  F -- "or" --> H["Evaluate each child in order"]
  H --> H1{"Child matches?"}
  H1 -- Yes --> H2["Short-circuit true"]
  H1 -- No --> H3{"More children?"}
  H3 -- Yes --> H
  H3 -- No --> H4["None matched → false"]

  F -- "not" --> I["Evaluate inner condition"]
  I --> I1["Return negated result"]

  F -- "Leaf condition" --> J["Test and return directly<br>qname / qtype / listener ..."]
```

> Each `match` object must contain **one** matching field, including `and/or/not` and leaf conditions. Do not mix fields at one level; nest `and/or/not` for complex logic.

---

#### Further reading

- [Match reference](/en/configuration/rules/match.md) — all request/response matching fields
- [Action reference](/en/configuration/rules/actions.md) — forward/reply/reject/modify/continue/accept
- [Rule examples and common errors](/en/configuration/rules/examples.md) — complete configurations and troubleshooting
