# The format of threat-model.json

Start from [template.json](template.json) and remove what you do not need. A complete model is in [the example project](../tests/fixtures/orders-api/threat-model.json). The script rejects unknown fields, broken references and statuses without evidence, and lists every problem at once.

UTF-8 JSON. Dates are `YYYY-MM-DD`. Paths are relative to the project root with forward slashes. All text fields must be filled. Lists may be empty unless noted.

## Top level

| Field | Content |
|---|---|
| `schema` | `1` |
| `project`, `scope`, `method` | Name, what is inside and outside, "STRIDE per element" |
| `scope_paths` | Folders the model covers, or `["."]` for the whole repository. Routes elsewhere are counted, not checked |
| `reviewed_on`, `commit` | When, and which version of the code: a commit, or the `content-sha256:` value from the `digest` command when there is no version control |
| `environments` | `name`, `description`. At least one. Names are used elsewhere |
| `sources_read` | At least one entry. See below |
| `not_read` | `what`, `why`, `consequence` |
| `not_found` | `looked_for`, `searched` |
| `dismissed` | `targets`, `categories`, `reason`, `sources` |
| `retired` | `id`, `date`, `reason` for entries that were removed |
| `interview` | Optional. `question`, `answer`, `date`, `basis`. Every question asked, with its answer. See [evidence.md](evidence.md) |
| `revisions` | `date`, `commit`, `summary`. At least one. Add, never rewrite |

### `sources_read`

List files as objects, so that `check` can compare them with the project:

```json
[
  {"path": "orders", "read": "all", "count": 4},
  {"path": "deploy", "read": ["production.toml", "staging.toml"], "note": "service sections only"},
  {"path": "README.md", "read": "all"},
  "Outside the project: owner interview, 2026-12-28"
]
```

`read` is `all` or the files opened inside `path`. `count` is optional. Folder counts include subfolders and leave out links, secret-bearing files and generated folders. Plain text is allowed. File names, folders ending in `/` and counts such as "all five files" in it are checked too, unless it starts with "Outside the project". Count from a listing, not from memory.

## Entries with an ID

IDs are a letter, a hyphen and a number: `T-1`. They stay the same for life. Every entry except those in `conditions` and `disagreements` has `sources`, described in [evidence.md](evidence.md).

| List | ID | Fields besides `id` and `sources` |
|---|---|---|
| `assets` | A | `name`, `sensitivity` (low, medium, high), `owner`, `why` |
| `zones` | Z | `name`, `controlled_by` |
| `actors` | P | `name`, `trust` (untrusted, authenticated, privileged, third_party, internal), `zone`, optional `description` |
| `components` | K | `name`, `type` (process, store, external), `zone`, `paths` (files or folders; needed for a process), optional `description` |
| `entry_points` | E | `name`, `component`, `actors` (P or K), `authentication`, `reach`, optional `description` |
| `boundaries` | B | `name`, `between` (two zones), `enforcement` (M, may be empty) |
| `flows` | D | `name`, `from`, `to` (P or K), `assets`, optional `protocol`, `description` |
| `mitigations` | M | `name`, `state`, `owner`, optional `verification` (sources), `limits` |
| `threats` | T | See below |
| `conditions` | C | `statement`, `claims`, optional `targets` (P, K, E or D it concerns) |
| `disagreements` | X | `question`, `positions` (two or more of `claim`, `sources`), `treated_as`, `owner` |

- **Zone**: a place under one administration. The internet, your application, a database network and an outside company are four zones.
- **`reach`** gives every environment one of `internet`, `partner`, `internal`, `local`, `none` (not deployed there) or `unknown`: `{"production": "internet", "staging": "unknown"}`.
- **Flow direction**: `from` is the side that starts the exchange, `to` the side it contacts. A reply belongs to the same flow. Add a second flow only when the other side starts an exchange of its own, such as a webhook.
- **Boundary**: one entry for each pair of zones that a flow connects, in either direction.
- **Entry point sources** must cite the line that declares the route or handler. That is how `check` knows a route is modelled. In a large service, one entry point may stand for a group of routes with the same callers, authentication and kind of data. Cite every route in the group. Keep routes with weaker checks separate.
- **Component `paths`** should together cover all deployed code and deployment files. Changes inside the scope but outside every component are reported. Name folders or files. Patterns are not expanded and links are not followed: `check` reports a path that leads to no file.

## Threats

| Field | Content |
|---|---|
| `title`, `scenario` | What happens, and how |
| `category` | `spoofing`, `tampering`, `repudiation`, `information_disclosure`, `denial_of_service`, `elevation_of_privilege`, `abuse`, or `privacy_` plus `linking`, `identifying`, `non_repudiation`, `detecting`, `disclosure`, `unawareness`, `non_compliance` |
| `targets` | One or more of P, K, E, D. Use the most specific |
| `assets` | At least one |
| `likelihood`, `impact`, `rating_reason` | low, medium or high. The rating is calculated |
| `status` | `open`, `partial`, `mitigated`, `accepted`, `transferred` |
| `mitigations` | M IDs, including planned ones |
| `residual` | What is still possible |
| `owner`, `next_step`, `review_by` | A person or team, one action, a date. Write `unassigned` if nobody owns it. The check will flag it |
| `decision` | `by`, `date`, `reason`. Required for accepted and transferred |
| `cwe`, `steps`, `findings` | Optional lists: `CWE-89`, attack steps, IDs from a review |

## Mitigations

| `state` | Needs |
|---|---|
| `planned` | Any source |
| `implemented` | At least one `code` or `config` source |
| `verified` | The same, plus `verification`: a cited test, a `test_run`, or a dated `owner` or `external` record of a manual check |

Test code belongs in `verification`, not in `sources`. Two different things can stand there:

- **A written test**: a `code` source that cites the test. It shows what would be checked, not that it passes.
- **An executed test**: `{"type": "test_run", "ref": "CI job 812, tests/test_routes.py", "date": "2026-12-29", "commit": "4f2a91c", "result": "passed"}`. `result` is `passed` or `failed`. Use it only for a result you saw or the owner supplied, and say in `ref` where it comes from. If the latest run failed, the control cannot be `verified`.

Give both when you can. The page and `check` keep them apart and show runs made at another version.

## Conditions

A condition is one fact about the deployment that a finding depends on, such as "the database accepts connections from outside the service". Reuse it across findings. Each claim has an `environment`, a `stance` (`met`, `not_met`, `unknown`) and `sources`. Phrase it so that `met` is the unsafe case.

Name the elements the fact concerns in `targets`, for example the database. While a claim is `unknown`, or claims disagree, `check` then flags every threat on those elements that is rated low likelihood. Record the network reach of each data store this way, in every environment.

| Verdict | When, for the chosen environment |
|---|---|
| not met | Every claim says so, each cites a `config` line, and every line is still there |
| met | Every claim says so, and not only by assumption or practice answer |
| not established | Everything else: unknown, disagreement, a moved or changed line, no claim, or only someone's word that it is safe |

Mark `not_met` only when the cited line settles the statement by itself. If another file or a console setting could override it, use `unknown`.
