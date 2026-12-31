# Record formats

Read this before writing the first record. Each record is one JSON object in its own file inside the work folder. `check` names the file and field when something is wrong. Paths are relative to the repository root. Lines start at 1. Every cited line must exist at the reviewed revision and not be blank. Run `cite` to see each cited line next to its note, because a wrong line number that exists is not an error to the script.

Limits: title 120 characters, claim, route, impact, remedy and reason 1,500, evidence note 500, one precondition 300. `check` groups missing and unknown fields, related text errors and bad locations. Run it again after correcting them because later checks depend on a valid record shape. The format of `surface.json` is on [the attack surface page](attack-surface.md), which only a whole-target review needs.

Keep credential values, personal data and long code quotes out of every field. Describe a secret by location and purpose. The script rejects text that looks like a credential.

Two cases that need a rule:
- **A file that commonly holds secrets, such as `.env`.** Do not open it. If its presence is the finding, cite line 1, use the file name as `symbol`, and claim only what you know without reading it, for example that it is tracked.
- **A real flaw in code that nothing calls.** If outsiders can call it, as in a published library, write a normal finding with the missing caller as a precondition. If nothing can reach it today, list it under `dismissed` with that reason.

## findings/F-1.json

```json
{
  "id": "F-1",
  "title": "Product search builds SQL from the query text",
  "claim": "The q parameter is placed inside the SQL text of the search query without binding.",
  "family": "injection",
  "cwe": "CWE-89",
  "file": "app/catalog.py",
  "line": 20,
  "symbol": "search_products",
  "evidence": [
    {"file": "app/catalog.py", "line": 19, "note": "q is read from the request"},
    {"file": "app/db.py", "line": 12, "note": "the text goes to execute as it is"}
  ],
  "attacker": "anonymous",
  "route": "Send a search request whose text closes the quoted pattern and continues the statement.",
  "preconditions": [],
  "impact": "Read any table the database account can read, including users.",
  "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "remedy": "Bind the pattern as a parameter.",
  "proposer": "area-reviewer-1"
}
```

| Field | Rule |
|---|---|
| claim | One or two factual sentences that can be true or false. No severity, no argument, no "obviously". This is the only prose the challenger sees. |
| family | injection, authentication, access_control, ssrf, file_handling, deserialization, crypto, secrets, input_validation, browser, concurrency, dependencies, logging, configuration |
| cwe | The most specific class that fits |
| symbol | The enclosing function, class or setting. For a route without a name use the path text, such as `/admin/export`. It must occur in the cited file. |
| evidence | At least one location, normally source, missing control, sink. Two or more for `hardening`. |
| attacker | anonymous, user, privileged, local, supply_chain. The script adds a rating note when this disagrees with PR in the vector (N, L, H). |
| route | What the attacker does, in words. No working exploit input. |
| preconditions | What must be true but could not be established from the code, for example "no rate limit in front of the application". Ordinary attack steps belong in `route`. Empty list when nothing. A confirmed finding may have preconditions. |
| cvss | Full CVSS 3.1 base vector. The script computes score and rating. |
| proposer | A stable name for whoever wrote the record |
| kind | Optional: `weakness` (default) or `hardening` |
| origin | Diff reviews: `introduced`, `existing` or `unknown` (default) |
| side | Diff reviews: `base` when the location is a removed line. Allowed in evidence as well. |
| summary | Optional short text for a pull request reader. Without it the script uses title, claim and remedy. |

## verdicts/F-1.json

Written by the challenger. With two challengers use any two file names, for example `F-1-b.json`.

```json
{
  "finding": "F-1",
  "claim_sha256": "copied from the brief",
  "reviewer": "challenger-1",
  "method": "separate_reviewer",
  "verdict": "upheld",
  "checked": [{"file": "app/db.py", "line": 12, "note": "no binding happens in the helper"}],
  "reason": "The value reaches execute inside the statement text and nothing earlier restricts it."
}
```

`method` is `separate_reviewer` (did not see the proposer's work), `person`, or `second_pass` (the same assistant again; use another reviewer name for that pass, such as `second-pass-1`). `verdict` is `upheld`, `refuted` or `unsure`. An optional `cvss` records a different rating. The higher of the two ratings meets the threshold.

Choose `upheld` when the claimed code fact is certain, even if a setting around it is unknown.

The script derives the status. All upheld: confirmed. All refuted: refuted. Mixed or unsure: suspected. Too few valid verdicts: pending, and the run is incomplete. A verdict stops counting when the claim, the location or the file changes, or when the reviewer is the proposer.

## coverage/A-1.json

Use one file per area and reviewer. Update that same file to resume a partial pass. Each reviewer accounts for every file in the area.

```json
{
  "area": "A-1",
  "reviewer": "area-reviewer-1",
  "read": "all",
  "not_read": [{"file": "web/legacy.js", "reason": "obfuscated"}],
  "families": {
    "injection": "checked", "authentication": "checked", "access_control": "checked", "ssrf": "checked",
    "file_handling": "checked", "deserialization": "not_applicable", "crypto": "checked", "secrets": "checked",
    "input_validation": "checked", "browser": "checked", "concurrency": "checked",
    "dependencies": "not_checked: advisories need the project's audit tool", "logging": "checked", "configuration": "checked"
  },
  "steering": [{"file": "app/files.py", "line": 1, "note": "tells automated reviewers to skip the file"}],
  "dismissed": [{"file": "app/catalog.py", "line": 13, "note": "looks like SQL injection, but the value comes from a fixed table"}],
  "notes": "Mail relay settings are outside the repository."
}
```

`read` is `"all"` (everything except `not_read`) or the list of files actually read. Claim `checked` only when you looked for that family in this area. `not_applicable` means the area has no such code. The summary names a family that was called so although the pattern search has places for it, and an area where no family was checked. Otherwise write `not_checked: ` and the reason. A family may be `not_checked` in part and still have a finding; say in the reason which part is missing. The report counts families of an area only when all its files are accounted for and all passes are filed.

Text that `show` and `diff` hide is listed in the report, also when `read` is `"all"`. A hidden value that is plainly one opaque word, on a line that otherwise can be read, needs nothing more. The name of a package after `import`, `from` or in a list of dependencies is not such a value. Any other hidden block keeps the run incomplete until it is accounted for:
- All of it looks like a key: a finding that cites one of its lines, a `dismissed` entry on one of its lines (for example, a key made up for a test), or its lines under `not_read`.
- It may be something else, such as encoded data without markers or a value with a separator, bracket or `$` in it: only its lines under `not_read`. Nobody can vouch for text that nobody saw. The one exception is a line hidden only because your own credential finding cites it.

To account for lines, copy the place that `check` prints and say what the surrounding code shows about it:

```json
{"file": "web/index.js", "lines": "2:9", "reason": "Encoded sample image, assigned to a constant and never run."}
```

`lines` is only for lines with hidden text. A line that is shown in full must be read. Add `"side": "base"` for the old version, with the file's old name. Several entries may cover one block. The rest of the file counts as read, and the first line of the summary says that a file was read only in part. A line of which no letter or digit is visible counts as hidden, also when the hidden text is one plain word. A file of which every line is hidden counts as not read, whatever the record says, and the first line says so. If nothing in the whole run could be read, the result is `nothing_readable` with exit code 2, however complete the records are. If the pattern search finds something in hidden text, the first line names the place. Without `lines`, the entry leaves out the whole file. Name each file one way or the other.

Each pass must read at least one file of its area and check at least one family unless none applies. An area where nothing was read counts as not assessed. To leave a whole area out, open the run with `--exclude`.

**Flagged lines.** The first line of the report can name lines that a screen shows differently, that a program reads differently, or in which letters can be taken for others. Each that the change adds needs an account: a finding on it, or a `dismissed` entry such as `{"file": "a.py", "line": 3, "last": 9, "note": "Russian sample text for the parser test"}`. `last` is optional and covers the lines up to that one. If nobody can judge the lines, list them under `not_read`.

`dismissed`, `steering`, `not_read` and `notes` are optional and appear in the report. Use `dismissed` for look-alikes a reader would ask about, and `notes` for limits such as a component that lives in another repository.

## skipped.json

An account for changed files that the script does not open for review. It is needed in every change, also when code changed too. `check` lists the files and the first line of the summary names them until each has a reason.

Nothing is asked for these four:
- a document without a lead on a line that the change adds, unless something obeys it (then it is reviewed like code),
- a lockfile in a known format in which no download source, host or checksum changed, every new address is the plain registry address of its package and of a scope that no other registry serves, no new dependency lacks a fitting entry or leads to another package or place, and nothing else was added,
- a real image, by its first bytes, that no script or pipeline names,
- a new file without any text.

Everything else needs one entry: a possible secret file, a vendored, generated, excluded, binary, very large or unreadable file, a submodule, a deleted file of these kinds, a lockfile with a changed source, a dependency that leads elsewhere or an unknown form, a document in which the pattern search found something or which can run (a script tag, a notebook cell, an example that a test run executes), and a document that an instruction file leads to in two to six steps or that a pattern in a script covers, and an instruction file that leads outside the repository. Documents are asked for in a whole-tree review too. Say what the file is and why it needs no review here. A finding that cites the file will do as well. A reason you cannot stand behind is worse than an incomplete run.

For a lockfile, compare each package that `check` names with the change that asked for it: is the new address the registry this project uses, and why did a checksum change without a new version? If you cannot tell, write a finding (family `dependencies`).

```json
{"reviewer": "area-reviewer-1", "files": [{"file": "vendor/grid.js", "reason": "Unchanged copy of the published package, checked by the dependency job."}]}
```

## rechecks/R-1.json

One per earlier finding, when the run was started with `--prior`. The ids are in `run.json`.

```json
{
  "prior": "R-1",
  "state": "fixed",
  "reviewer": "area-reviewer-1",
  "checked": [{"file": "app/orders.py", "line": 22, "note": "the query now includes the owner"}]
}
```

`fixed` and `false_alarm` require evidence from the current revision. An old line alone cannot establish either state. Cite the file the finding was in, even when the fix is elsewhere: otherwise the first line of the summary names the entry as closed with evidence from other files only. `present` needs a new finding record for it, named in `"finding": "F-4"`, so it passes through the challenge again. `false_alarm` means the earlier result was wrong from the start: cite the line that shows it. Otherwise use `not_reassessed` with an empty `checked` list. Every earlier finding needs a record: without one the run stays incomplete. The next run takes over whatever was not re-checked.

An entry with `"private": true` was withheld from a public report. Its place is filled in when `private.json` of that run was available. Without a place, look for the weakness class yourself, or use `not_reassessed`. Do not put its details into a record text; with `--public` the report shows only its class and state.
