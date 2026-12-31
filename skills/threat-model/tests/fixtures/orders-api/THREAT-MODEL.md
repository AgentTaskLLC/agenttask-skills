# Threat model: Orders API (synthetic example)

Generated from `threat-model.json`. Edit that file and render again; do not edit this page.

Reviewed 2026-12-30 at example-base. Method: STRIDE per element.

`file:line` marks what the code or configuration shows. "Owner's claim" and "ASSUMPTION" mark what it does not show. "Inherited" means carried over from an earlier interview, document or model and not asked again. "Test written" means the test exists; only "test run" means a result is on record. A mitigated threat is one with working controls on record, not proof of safety.

## Open risks

| Threat | Rating | Status | What could happen | Owner | Next step | Review by |
|---|---|---|---|---|---|---|
| T-1 | high | open | Admin search text can change the database query | Orders team | Bind the filter as a parameter and add a test | 2027-01-15 |
| T-4 | high | open | Any signed event marks an order as paid | Finance and Orders team | List the subscribed events and check type and amount | 2027-01-15 |
| T-6 | high | partial | A stolen session cookie is used by someone else | Orders team | Read the sign-in service and cite its cookie settings | 2027-02-15 |
| T-10 | high | open | A support account is taken over | Orders team | Ask the sign-in owner whether a second factor exists | 2027-01-15 |
| T-11 | high | partial | The database is reached from outside the service | Platform team | Add the database section to the staging file | 2027-02-15 |
| T-7 | medium | partial | Requests exhaust the service | Orders team | Set a default limit for every route | 2027-02-15 |
| T-8 | medium | open | Nobody can tell which orders support staff read | Orders team | Log user, route and order numbers for admin reads | 2027-02-15 |
| T-9 | low | partial | A failed charge leaves an unpaid order behind | Orders team | Reuse the unpaid order on retry | 2027-03-30 |

## Scope

The orders service, its database and its link to the payment provider. The shop front end and the provider's own systems are outside.

Paths in scope: the whole repository.

| Environment | Description |
|---|---|
| production | Live service, deploy/production.toml |
| staging | Test service, deploy/staging.toml |

## How the system fits together

```mermaid
flowchart LR
  subgraph Z1["Z-1: Internet"]
    P1(["P-1: Customer"])
    P2(["P-2: Support staff"])
    P3(["P-3: Anonymous visitor"])
  end
  subgraph Z2["Z-2: Application"]
    K1["K-1: Orders API"]
  end
  subgraph Z3["Z-3: Private data network"]
    K2[("K-2: Orders database")]
  end
  subgraph Z4["Z-4: Payment provider"]
    K3[["K-3: Payment provider"]]
  end
  P1 -->|"D-1"| K1
  P2 -->|"D-2"| K1
  K1 -->|"D-3"| K2
  K1 -->|"D-4"| K3
  K3 -->|"D-5"| K1
```

An arrow points from the side that starts the exchange to the side it contacts. The reply travels back along the same arrow and has no arrow of its own. Box: process. Cylinder: data store. Double-edged box: external system. Rounded box: person or other actor. Frame: one zone.

| Flow | Name | From | To | Assets | Protocol | Crosses a boundary | Sources |
|---|---|---|---|---|---|---|---|
| D-1 | Customer places and reads orders | P-1 | K-1 | A-1, A-3 | HTTPS | yes | `orders/app.py:10`; `orders/app.py:23` |
| D-2 | Support searches orders | P-2 | K-1 | A-1, A-3 | HTTPS | yes | `orders/app.py:32` |
| D-3 | API reads and writes the database | K-1 | K-2 | A-1, A-2, A-3 | PostgreSQL | yes | `orders/db.py:7` |
| D-4 | API requests a charge | K-1 | K-3 | A-4 | HTTPS | yes | `orders/payments.py:12` |
| D-5 | Provider reports a payment | K-3 | K-1 | A-2 | HTTPS | yes | `orders/app.py:38` |

### Trust boundaries

| Boundary | Name | Between | Enforced by | Sources |
|---|---|---|---|---|
| B-1 | Public edge | Z-1 and Z-2 | M-1, M-3, M-4, M-5 | `deploy/production.toml:3` |
| B-2 | Database network | Z-2 and Z-3 | M-7 | `deploy/production.toml:8` |
| B-3 | Payment provider link | Z-2 and Z-4 | M-2, M-6 | `orders/payments.py:8` |

### Zones

| Zone | Name | Controlled by | Sources |
|---|---|---|---|
| Z-1 | Internet | Nobody we trust | `deploy/production.toml:3` |
| Z-2 | Application | Orders team | `deploy/production.toml:2` |
| Z-3 | Private data network | Platform team | `deploy/production.toml:8` |
| Z-4 | Payment provider | Outside company | `orders/payments.py:8` |

### Components

| Component | Name | Type | Zone | Paths | Sources |
|---|---|---|---|---|---|
| K-1 | Orders API | process | Z-2 | orders, deploy | `orders/app.py:7` |
| K-2 | Orders database | store | Z-3 |  | `orders/db.py:7`; `deploy/production.toml:7` |
| K-3 | Payment provider | external | Z-4 |  | `orders/payments.py:8` |

## What matters

| Asset | Name | Sensitivity | Owner | Why it matters | Sources |
|---|---|---|---|---|---|
| A-1 | Customer orders and email addresses | high | Orders team | Personal data of every customer | `orders/db.py:33`; owner's claim, 2026-12-28, confirmed in this review: Interview question 3, what matters |
| A-2 | Payment status of an order | high | Finance | Goods ship when an order is marked paid | `orders/db.py:39`; owner's claim, 2026-12-28, confirmed in this review: Interview question 3, what matters |
| A-3 | Sessions | high | Orders team | A session token acts as its user | `orders/db.py:27` |
| A-4 | Provider and webhook keys | high | Platform team | They allow charges and forged payment events | `orders/payments.py:13`; `orders/payments.py:18` |

## Who can act

| Actor | Name | Trust | Zone | Sources |
|---|---|---|---|---|
| P-1 | Customer | authenticated | Z-1 | owner's claim, 2026-12-28, confirmed in this review: Interview question 2, trust |
| P-2 | Support staff | privileged | Z-1 | `orders/app.py:32`; owner's claim, 2026-12-28, confirmed in this review: Interview question 2, trust |
| P-3 | Anonymous visitor | untrusted | Z-1 | `deploy/production.toml:3` |

## Entry points

| Entry point | Name | Component | Used by | Authentication | Reach | Sources |
|---|---|---|---|---|---|---|
| E-1 | POST /orders | K-1 | P-1 | Session cookie | production: internet, staging: internet | `orders/app.py:10` |
| E-2 | GET /orders/{id} | K-1 | P-1 | Session cookie, then an ownership check | production: internet, staging: internet | `orders/app.py:23` |
| E-3 | GET /admin/orders | K-1 | P-2 | Session cookie with the support role | production: internet, staging: internet | `orders/app.py:32` |
| E-4 | POST /webhooks/payment | K-1 | K-3, P-3 | Signature over the body | production: internet, staging: internet | `orders/app.py:38` |

## Threats

### T-2: A customer reads another customer's order

**Critical** (likelihood high, impact high), **mitigated**. Category: information disclosure, CWE-639.

- Where: E-2 GET /orders/{id}
- Assets: A-1 Customer orders and email addresses
- Scenario: Order numbers are whole numbers, so a signed-in customer can try other numbers.
- Rating reason: Easy to try and exposes personal data.
- Mitigations: M-1 Ownership check on order reads (verified by a written test, no run on record)
- What remains: New routes must repeat the check by hand.
- Owner: Orders team. Next: Move the check into the query. Review by 2027-03-30.
- Sources: `orders/app.py:23`; `orders/app.py:27`

### T-3: A forged payment event marks an order as paid

**Critical** (likelihood high, impact high), **mitigated**. Category: spoofing, CWE-347.

- Where: E-4 POST /webhooks/payment, K-3 Payment provider
- Assets: A-2 Payment status of an order
- Scenario: The webhook is public. Without a sender check anyone could report a payment.
- Rating reason: Public route, and goods ship on the result.
- Mitigations: M-2 Webhook signature check (verified)
- What remains: Depends on the webhook key staying secret.
- Owner: Orders team. Next: Agree how the key is rotated. Review by 2027-03-30.
- Sources: `orders/app.py:38`

### T-1: Admin search text can change the database query

**High** (likelihood medium, impact high), **open**. Category: tampering, CWE-89.

- Where: E-3 GET /admin/orders, K-2 Orders database
- Assets: A-1 Customer orders and email addresses, A-2 Payment status of an order, A-3 Sessions
- Scenario: The email filter is joined into the SQL text. Anyone holding a support session can read or alter any table the service can reach.
- Rating reason: Needs a support session, but reaches every table.
- Mitigations: M-8 Bound parameters in the admin search (planned)
- What remains: The whole weakness remains.
- Findings: F-1
- Owner: Orders team. Next: Bind the filter as a parameter and add a test. Review by 2027-01-15.
- Sources: `orders/db.py:34`

### T-4: Any signed event marks an order as paid

**High** (likelihood medium, impact high), **open**. Category: tampering, CWE-345.

- Where: E-4 POST /webhooks/payment, D-5 Provider reports a payment
- Assets: A-2 Payment status of an order
- Scenario: The handler does not look at the type of event or the amount. A signed failure or refund event would also mark the order paid.
- Rating reason: Depends on which events the provider sends, which was not confirmed.
- Mitigations: none
- What remains: The whole weakness remains.
- Owner: Finance and Orders team. Next: List the subscribed events and check type and amount. Review by 2027-01-15.
- Sources: `orders/app.py:42`

### T-5: A customer opens the admin list

**High** (likelihood medium, impact high), **mitigated**. Category: elevation of privilege, CWE-862.

- Where: E-3 GET /admin/orders
- Assets: A-1 Customer orders and email addresses
- Scenario: A normal session is used on the admin route.
- Rating reason: Simple request, exposes all orders.
- Mitigations: M-3 Support role check (verified by a written test, no run on record)
- What remains: One role covers all support staff.
- Owner: Orders team. Next: Review the list of support users. Review by 2027-03-30.
- Sources: `orders/app.py:32`

### T-6: A stolen session cookie is used by someone else

**High** (likelihood medium, impact high), **partial**. Category: spoofing, CWE-613.

- Where: P-1 Customer
- Assets: A-3 Sessions, A-1 Customer orders and email addresses
- Scenario: A copied cookie works from any device until it expires.
- Rating reason: Common attack, full account access.
- Mitigations: M-4 Expiring sessions over HTTPS (implemented)
- What remains: Cookie flags and session length were not in the code read.
- Owner: Orders team. Next: Read the sign-in service and cite its cookie settings. Review by 2027-02-15.
- Sources: `orders/auth.py:15`

### T-10: A support account is taken over

**High** (likelihood medium, impact high), **open**. Category: spoofing, CWE-308.

- Where: P-2 Support staff
- Assets: A-1 Customer orders and email addresses, A-3 Sessions
- Scenario: Support staff use the same session as customers, and no second factor was found in the sources read.
- Rating reason: One password opens every order.
- Mitigations: none
- What remains: The whole weakness remains.
- Owner: Orders team. Next: Ask the sign-in owner whether a second factor exists. Review by 2027-01-15.
- Sources: `orders/app.py:32`; owner's claim, 2026-12-28, confirmed in this review: Interview question 2, trust

### T-11: The database is reached from outside the service

**High** (likelihood medium, impact high), **partial**. Category: information disclosure, CWE-668.

- Where: K-2 Orders database, D-3 API reads and writes the database
- Assets: A-1 Customer orders and email addresses, A-2 Payment status of an order, A-3 Sessions
- Scenario: Someone connects to the database directly and skips every check in the API.
- Rating reason: Production limits clients. Staging has no database setting in the sources read, so its reach is unknown and low likelihood cannot be claimed.
- Mitigations: M-7 Private database network with a client list (implemented)
- What remains: Staging is unsettled.
- Findings: F-2
- Owner: Platform team. Next: Add the database section to the staging file. Review by 2027-02-15.
- Sources: `deploy/production.toml:8`

### T-7: Requests exhaust the service

**Medium** (likelihood medium, impact medium), **partial**. Category: denial of service, CWE-770.

- Where: E-1 POST /orders, E-2 GET /orders/{id}, E-4 POST /webhooks/payment, K-2 Orders database, D-3 API reads and writes the database
- Assets: A-1 Customer orders and email addresses
- Scenario: Only order creation is limited. Other routes reach the database without a limit.
- Rating reason: Easy to try, recoverable.
- Mitigations: M-5 Order rate limit (implemented)
- What remains: Read, admin and webhook routes have no limit.
- Owner: Orders team. Next: Set a default limit for every route. Review by 2027-02-15.
- Sources: `orders/app.py:12`

### T-8: Nobody can tell which orders support staff read

**Medium** (likelihood medium, impact medium), **open**. Category: repudiation, CWE-778.

- Where: P-2 Support staff, K-1 Orders API, K-2 Orders database
- Assets: A-1 Customer orders and email addresses
- Scenario: Order reads leave no record that names the reader.
- Rating reason: Misuse by staff could not be investigated.
- Mitigations: none
- What remains: No record exists in the sources read.
- Owner: Orders team. Next: Log user, route and order numbers for admin reads. Review by 2027-02-15.
- Sources: `orders/app.py:32`

### T-9: A failed charge leaves an unpaid order behind

**Low** (likelihood medium, impact low), **partial**. Category: denial of service.

- Where: D-4 API requests a charge
- Assets: A-2 Payment status of an order
- Scenario: The order is saved before the charge. If the provider is down the customer sees an error, tries again and creates a second order.
- Rating reason: Happens in outages, fixed by hand.
- Mitigations: M-6 Timeout on provider calls (implemented)
- What remains: The timeout limits waiting. It does not remove the unpaid order.
- Owner: Orders team. Next: Reuse the unpaid order on retry. Review by 2027-03-30.
- Sources: `orders/app.py:18`

## Mitigations

| Mitigation | Name | State | Owner | Where | Verified by | Limits |
|---|---|---|---|---|---|---|
| M-1 | Ownership check on order reads | verified by a written test, no run on record | Orders team | `orders/app.py:27` | test written: `tests/test_routes.py:4` (no run on record) | Written inside one route. A new route does not inherit it. |
| M-2 | Webhook signature check | verified | Orders team | `orders/app.py:40`; `orders/payments.py:19` | test written: `tests/test_routes.py:8`; test run 2026-12-29 at example-base, passed: Synthetic record for this example: python -m pytest tests/test\_routes.py, pasted by the owner | Proves who sent an event, not what it means. |
| M-3 | Support role check | verified by a written test, no run on record | Orders team | `orders/app.py:33`; `orders/auth.py:28` | test written: `tests/test_routes.py:13` (no run on record) |  |
| M-4 | Expiring sessions over HTTPS | implemented | Orders team | `orders/auth.py:16`; `deploy/production.toml:4` |  | Cookie flags are set where sessions are created, outside the code read. |
| M-5 | Order rate limit | implemented | Orders team | `orders/app.py:12` |  | Covers POST /orders only. |
| M-6 | Timeout on provider calls | implemented | Orders team | `orders/payments.py:12` |  |  |
| M-7 | Private database network with a client list | implemented | Platform team | `deploy/production.toml:8` |  | Production only. |
| M-8 | Bound parameters in the admin search | planned | Orders team | ASSUMPTION: Proposed by this model, not agreed yet |  |  |

## Considered and dismissed

| Where | Category | Reason | Sources |
|---|---|---|---|
| D-1, D-2 | tampering, information disclosure | The service forces HTTPS at the public edge. | `deploy/production.toml:4`; `deploy/staging.toml:4` |
| D-4, D-5 | tampering, information disclosure | The provider address uses HTTPS with certificate checks left on, and events are signed. T-4 covers what a signed event may do. | `orders/payments.py:8`; `orders/payments.py:12` |
| D-1, D-2, D-5 | denial of service | Covered at the entry points by T-7. | `orders/app.py:12` |
| D-3 | tampering | The network path is private. T-1 covers changed queries. | `deploy/production.toml:8` |
| P-1, K-3 | repudiation | Orders carry the customer number, and the provider keeps its own payment record. | `orders/db.py:17`; owner's claim, 2026-12-28, confirmed in this review: Interview question 2, trust |

## Deployment conditions

| Condition | Statement | Environment | Claim | Sources |
|---|---|---|---|---|
| C-1 | The admin route can be reached from the internet | production | met | `deploy/production.toml:3` |
| C-1 | The admin route can be reached from the internet | staging | met | `deploy/staging.toml:3` |
| C-2 | The database accepts connections from outside the service | production | not met | `deploy/production.toml:8` |
| C-2 | The database accepts connections from outside the service | staging | unknown | owner's claim, 2026-12-28, confirmed in this review: Interview question 1, reach: staging database unknown |

## Limits of this model

Read:

- README.md, all files
- orders, all files (4)
- deploy: production.toml, staging.toml
- tests/test\_routes.py
- Outside the project: owner interview, 2026-12-28

Not read:

| What | Why | What it could change |
|---|---|---|
| Values of DATABASE\_URL, PAYMENTS\_KEY and WEBHOOK\_KEY | Secrets are never opened | Staging could share production credentials, which would raise every staging risk |

Not found in the sources read:

| Looked for | Searched |
|---|---|
| A second sign-in factor for support staff | orders/ and the owner interview |
| A log of who read which order | orders/ and deploy/ |

Sources that disagree:

| Question | Positions | Treated as | Who can settle it |
|---|---|---|---|
| X-1: Who can reach staging? | Only people on the office network (owner's claim, 2026-09-15, inherited, not asked again: Staging handover note, reach. Not asked again in the interview) / Everyone, it is marked public (`deploy/staging.toml:3`) | Reachable from the internet, the less safe reading | Platform team |

## History

| Date | Commit | Change |
|---|---|---|
| 2026-12-30 | example-base | First model |

## Validation

- Check status: **ok** on 2026-12-30. Not scanned: 1 test file(s), 0 file(s) of a type the script does not know.
- Open design obligations: open or partial threats 8 (T-1, T-4, T-6, T-10, T-11, T-7, T-8, T-9); planned controls not built 1 (M-8); elements with unanswered questions 0.
- Unresolved deployment conditions: 1 (C-2 in staging: recorded as unknown).

The check compares this model with the code. "ok" means the two agree, not that the system is secure.
