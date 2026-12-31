# Rating severity

Read this when choosing the `cvss` value. The method is the public CVSS 3.1 base score. The script computes the number; you choose eight values and must be able to defend each one from the code.

| Metric | Ask | Values |
|---|---|---|
| AV | From where? | N any network, A same network segment, L needs local access or a file opened locally, P physical |
| AC | Does it depend on something the attacker cannot arrange? | L repeatable at will, H needs a race, a guess or a rare set-up |
| PR | What account is needed first? | N none, L ordinary account, H administrator |
| UI | Must a victim do something? | N no, R yes |
| S | Does the damage cross into another security authority? | U same component, C for example script running in the victim's browser, or escape from a sandbox |
| C / I / A | How much is read / changed / stopped? | H everything or the most sensitive part, L some, N none |

An account that anyone can create is PR:L. Do not count an attacker's own data as impact.

Bands: low 0.1–3.9, medium 4.0–6.9, high 7.0–8.9, critical 9.0–10.0.

Starting points, to adjust with the facts:

| Situation | Vector | Score |
|---|---|---|
| Anonymous SQL injection, read only | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 |
| Any user reads other users' records | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 |
| Stored script seen by other visitors | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` | 5.4 |
| Anonymous read of any server file | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 |
| Server-side request by a user, reply returned | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` | 6.4 |
| Takeover of a chosen account by guessing a code | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 7.4 |
| Signing key readable in the source | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 7.4 |
| Command execution without login | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 |
| Open redirect after login, reachable from a link | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N` | 4.7 |
| Race that duplicates credit | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N` | 5.3 |

Taking over any account the attacker chooses counts as H for C and I, because repeating it reaches every account.

Rules:
- Rate the weakness as the code stands, not the worst story you can tell. Unproven steps belong in `preconditions`, and raise AC or lower the impact.
- Severity is not certainty. A doubtful critical is `suspected`, not `medium`.
- The base score ignores business context. If the asset makes it matter more or less, say so in `impact`. Do not bend the vector.
- Style, missing comments and "best practice" without a consequence are not findings.
