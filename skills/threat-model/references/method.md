# Finding and rating threats

The method is STRIDE per element: take each element of the data-flow diagram and ask only the questions that apply to its type.

## Which questions apply

| Element | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
|---|---|---|---|---|---|---|
| Actor, external service | yes | | yes | | | |
| Process | yes | yes | yes | yes | yes | yes |
| Data store | | yes | yes | yes | yes | |
| Data flow | | yes | | yes | yes | |

Work through these first, in this order:

1. every entry point
2. every flow that crosses a trust boundary, and the element at each end
3. stores and processes that hold high-sensitivity assets

`check` lists unanswered questions for items 1 and 2 under `method_gaps`, in that order. An entry point needs at least one threat or dismissal, and its answers also count for its component. Elements inside one zone are listed for information only.

## Questions that find real threats

- **Spoofing.** How does this know who is calling? What if the session, key or webhook comes from someone else? How is an account recovered?
- **Tampering.** Which values does the caller choose, and where do they end up: a query, command, path, URL, template, price, status? What if the same message arrives twice or out of order?
- **Repudiation.** If staff or a customer misuse this, what record names them? Can they change that record?
- **Information disclosure.** Can one customer reach another's data by changing a number? What appears in errors, logs, exports, caches and third-party calls?
- **Denial of service.** What is expensive here, and what limits one caller? What happens when an outside service is slow?
- **Elevation of privilege.** Where is the permission checked, on every path? Can a caller set their own role, tenant or owner field?

Then two passes that STRIDE misses:

- **Business abuse** (`abuse`). Using the feature as built but for harm: free trials forever, refund loops, scraping, sending spam, spending the company's money on a paid API, making the server call internal addresses.
- **Privacy**, when personal data is involved. Use the LINDDUN headings: linking, identifying, non-repudiation, detecting, data disclosure, unawareness, non-compliance (`privacy_…` categories). Ask what is collected without need, how long it stays, who receives it and whether people know.

For AI features, treat model output and retrieved documents as untrusted input. Ask what tools the model can call and whose permissions it uses.

## Writing a threat

One threat is one scenario with one outcome. Merge entries that the same fix would close. Split entries that need different fixes or owners.

> Weak: "SQL injection is possible."
> Useful: "The email filter is joined into the SQL text. Anyone holding a support session can read or alter any table the service can reach." `orders/db.py:33`, CWE-89

Add a CWE when a specific one fits. It helps match findings later. A wrong CWE is worse than none.

If a question does not produce a realistic threat, dismiss it with a reason about this system and a source. "Not applicable" is not a reason. One dismissal may cover several elements when the same reason holds for each. Aim for the ten to twenty-five threats that matter in one service, not a hundred.

### Attack steps

For a critical threat, or one that needs several weaknesses in a row, work backwards from the attacker's goal: what must be true just before it, and before that? Put the shortest realistic path in `steps`, in plain words. A control that breaks a step shared by several paths is worth the most. Describe the path at design level. Do not write exploit code or payloads.

## Rating

| Likelihood | Meaning |
|---|---|
| high | Someone unauthenticated or any customer can do it with common tools. No special timing or knowledge. |
| medium | Needs a stolen or privileged session, inside access, a particular state, or real effort. |
| low | Needs several unlikely things together, or access that already gives the same power. |

| Impact | Meaning |
|---|---|
| high | Many people's data, money, control of the system, or a long outage. |
| medium | One or a few accounts, limited data, or a short outage. |
| low | Nuisance, quickly put right. |

| | Impact low | Impact medium | Impact high |
|---|---|---|---|
| **Likelihood high** | medium | high | critical |
| **Likelihood medium** | low | medium | high |
| **Likelihood low** | low | low | medium |

- Rate the threat **as if its mitigations failed**. The status shows how well it is handled. Otherwise a mitigated threat looks harmless and nobody notices when its control is removed.
- Unknown reach counts as reachable by anyone, so it cannot support a low likelihood. The same holds for any unsettled deployment fact the threat depends on, such as who can connect to a data store in staging.
- With several environments, rate the worst one in scope and say which.
- Give the reason in one sentence in `rating_reason`. If two people could disagree, write what would change your mind.
