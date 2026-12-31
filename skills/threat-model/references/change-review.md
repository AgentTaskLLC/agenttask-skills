# Updating, reviewing a diff, checking findings

`SCRIPT` below is `scripts/check_model.py` in this skill folder, `PROJECT` the root of the code and `OUT` the folder that holds the model files. They may be the same folder. The script writes only the file named with `--out`, which `render`, `refresh` and `findings` accept. It replaces an existing file only if the command succeeds. Do not redirect with `>` onto an existing file: the shell empties it first, even if the script then fails. Add `--help` to any command for its options.

## Is the model still true?

```text
python3 -IB SCRIPT check --project PROJECT --model OUT/threat-model.json --document OUT/THREAT-MODEL.md
```

| In `attention` | Meaning | Do |
|---|---|---|
| `template_text_left` | A field still has the template text | Fill it in or remove the entry |
| `sources_read_mismatch` | A file, folder or count under `sources_read` does not match the project | List the folder again. Read what was missed, then correct the entry. Do not only change the number |
| `evidence_to_fix` | The cited text changed, is gone, or cannot be opened | Read the current code. Correct every statement in `used_by`, not only the line number |
| `evidence_moved` | Same text, new line | Look at what surrounds it now. If the meaning is the same, use `refresh` |
| `control_evidence_not_unique` | The text cited for a control appears more than once | Cite the next line too |
| `status_not_supported` | The threat claims more than its evidence | Lower the status, or cite the control that replaced the old one |
| `unmodelled_entry_points` | A route that no entry cites | Add an entry point and its threats. If it is not a real route, cite it in a dismissal with the reason |
| `method_gaps` | A STRIDE question without an answer | Add a threat or a dismissal |
| `review_overdue` | The review date passed | Ask the owner for a new decision. Do not just move the date |
| `old_answers` | An owner's or outside answer is older than `--max-age` | Ask again |
| `answers_wrongly_marked_confirmed` | An answer older than the previous revision is still marked confirmed | Mark it `inherited`, or ask again |
| `likelihood_not_supported` | Low likelihood that depends on an unknown reach or an unsettled condition | Settle the fact or raise the likelihood |
| `conditions_without_targets` | An unsettled condition does not say what it concerns, while some threats are rated low | Add `targets` |
| `content_changed_since_review` | `commit` holds a content digest and files in scope differ from it | Review what changed, then run `digest` and update `commit` and `reviewed_on` |
| `no_owner` | A live threat without an owner | Ask who owns it |
| `document` | `out_of_date`: the page differs from the model. `check_status_out_of_date`: the status at its end is no longer the result of the check | Print it again with `render --project PROJECT --out OUT/THREAT-MODEL.md` |

`validation` puts three things together: the check status, open design obligations (open or partial threats, planned controls, unanswered questions) and unresolved deployment conditions. `render --project PROJECT` prints the same three at the end of the page. Without `--project`, the page says that the check was not run. A status of `ok` does not mean that nothing is open: `status_note` says what is left. Quote it with the status.

`summary.interview_answers` counts the answers people gave. `summary.source_occurrences` counts the places where a statement rests on an answer, so one answer can count many times. Both are split into confirmed, inherited and practice. Never report the second as a number of answers. A practice page shows both under its banner. `practice_model` is true as soon as one answer is a practice answer. `summary.evidence_checked` counts citations, distinct cited blocks and distinct physical lines. `summary.verification` separates controls with a test run on record from those with only a written test. `version` compares a content digest when `commit` holds one.

`test_files` says how many test files were not scanned for routes and other signals. If a test folder holds code that is deployed, run `inventory --include-tests` and read it.

`for_information` holds what may be fine: signals nothing cites, questions inside one zone, files that were not opened. Skim it for missing stores and outside calls.

`refresh` prints the model with new line numbers for text that moved to exactly one other place. It exits 1 if other citations are still broken. Save it to a new file with `--out`, look at it, then replace the model. It refuses to write onto the model it reads.

## What does a diff change?

```text
git diff main...HEAD | python3 -IB SCRIPT change --model OUT/threat-model.json --diff -
```

The model must describe the "before" side of the diff. If `check` on the base version is not clean, fix that first or say the result may miss things. Run git in `PROJECT` so that paths match. An empty diff is an error, because it usually means the wrong command.

| Output | Decide |
|---|---|
| `model_work` | Is this a new entry point, flow, component or boundary? Where does its input go? |
| `routes_that_lost_a_check` | A route lost a name that looks like a check, or any decorator at all, or a decorator's arguments changed (`now`). Many are harmless. Find out what each did. Look at these first |
| `controls_removed` | Did the check move, or is it gone? Lines the model cites as controls are included even if no pattern knows them |
| `evidence_invalidated`, `status_not_supported_after_change` | Which statements are no longer true? Which threats reopen? |
| `modelled_code_changed` | Code of a component changed, even if no pattern matched. Read these files |
| `evidence_to_reread` | The code just below a cited line changed. Does the statement still hold? |
| `components_touched` | Go through `revisit_threats` with the diff open. Can someone new reach an old weakness? |
| `deployment_and_dependency_changes` | Does reach change? Does a new package handle secrets or untrusted input? |
| `code_outside_every_component`, `not_analysed` | Extend a component, or look by hand |
| `outside_the_model_scope` | Code the model does not cover. Say so in the report |
| `line_updates` | Use `refresh` after the merge |

Exit 1 means "read this", not "reject this". `no_model_impact_found` means that no component's code changed beyond comments and no pattern matched. You still read the hunks. A log line that names a code, token or password appears in `model_work` as a possible disclosure, never as a control.

Sort what you conclude into four groups: **adds** (new elements and threats), **invalidates** (statements and statuses that stop being true), **makes worse or better** (rating or reach of existing threats), **no effect** (say why, briefly).

Rules:

- A new entry point without any threat or dismissal is not reviewed yet, however small.
- A renamed or moved component keeps its ID. A component handed to another administrator changes zone or `controlled_by`, and every threat on its flows needs another look.
- When code is removed, first ask what happens to its data, keys, DNS names and accounts. Then retire the entries.
- A pull request that fixes a threat does not close it until the change is in the version the model describes.

## Check findings

```json
{
  "findings": [
    {
      "id": "F-2",
      "title": "Database reachable without the API",
      "cwe": "CWE-668",
      "path": "deploy/staging.toml",
      "line": 1,
      "preconditions": ["C-2"]
    }
  ]
}
```

Only `id` and `title` are required. Other fields are ignored. SARIF 2.1.0 works too, without conditions.

The findings can come from any separate code review. A `report.json` in the `agenttask-security-review/1` format can be used as it is. Its confirmed and suspected findings are compared. `notes` names those it withheld or set aside, and says when that review was incomplete, never started, or stopped before any area was reviewed. Its finding IDs start again in each run, so link a threat by the finding's `fingerprint`. A matching ID counts only when the weakness class matches as well.

`preconditions` lists what must **all** hold for the finding to matter: condition IDs or plain sentences, taken from the finding itself. A sentence equal to a condition's `statement` uses that condition. Any other sentence is shown as not established until you add it to `conditions` with claims for each environment. An ID the model does not have is an error. If a finding can happen in two different ways, enter it twice.

```text
python3 -IB SCRIPT findings --model OUT/threat-model.json --project PROJECT --findings findings.json --environment production --format markdown
```

| Result | Do |
|---|---|
| Linked to a live threat | Keep the link. Check that the scenario and rating still fit |
| Linked or matched to a mitigated or accepted threat | A contradiction. Read the code. If the finding is real, reopen the threat |
| Candidate threats only | Same weakness class. Link it in the threat's `findings` only if the scenario is the same |
| No threat | The model has a gap. Add the threat, or note why it is out of scope |
| Conditions not met | Lower priority **in that environment**. The weakness is still in the code |
| Not established | Treat as reachable. Say what would settle it |

This compares a list with the model. It does not confirm that a finding is real. Findings without a CWE or link cannot be matched, so compare those by reading.

## Before saving an update

Run `compare --model <new> --previous <old>`. `threat_ratings` holds likelihood, impact, rating and status of every changed threat, before and after. Copy those that moved into the report with the reason. `removed_without_a_retired_entry` and `revision_history_rewritten` mean something was lost. `revisit_threats` lists threats whose surroundings changed. Read `status_changes` aloud in the report: each one is a claim that risk went up or down.
