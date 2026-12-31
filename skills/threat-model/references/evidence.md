# Interview, sources and unknowns

## One interview

Read the code first, so the choices come from what is there. Then ask everything in one message. Give each question two to four choices taken from the project, plus "something else" and "I don't know".

1. **Reach.** Who can reach each entry point, in each environment? *For example: anyone on the internet, staff on the office network, only other services.*
2. **Trust.** Which users, services and partners are trusted, and with what? Can anyone sign up? Who has admin or database access?
3. **What matters.** What would hurt most: leaked data, changed records, lost money, downtime? Who owns each of these?
4. **Other sources.** What else may be read (architecture docs, cloud settings, past incidents), and what is off limits?

Add a question only when the code raises one that changes a rating, such as "deploy/staging.toml says public. Is that intended?"

Record each answer as an `owner` source with the date, the question and `"basis": "confirmed"`. When the answer is "I don't know", use the less safe reading and mark it: reach is `unknown`, a condition's stance is `unknown`. Do not turn an assumption into a fact later just because nobody objected.

### Answers from earlier

An answer found in an older interview, a hand-over note or the previous model was not given now. Keep its original date and mark it `"basis": "inherited"`. Repeat the ones that hold up a rating or a "not reachable" claim in the interview. When the owner confirms one, use the new date and `confirmed`. Without `basis`, an answer counts as inherited. A `confirmed` answer older than the previous revision also counts as inherited, and `check` lists it.

### Practice answers

In an exercise, a demonstration or a trial, nobody real may be there to answer. Invent the answers only if the user asked for that, and mark each one `"basis": "practice"`. They are shown with their questions and counted apart from confirmed and inherited answers. One practice answer makes the whole page a practice model, with a notice at the top.

A practice answer weighs no more than an assumption. It cannot verify a control or settle a deployment condition. When a real owner answers later, replace the text and the date as well as the basis.

### Keeping the whole interview

An answer about other sources, or "I don't know", may not belong to any element. To show every question on the page, add the optional list `interview` to the model:

```json
{
  "interview": [
    {"question": "Who can reach the notes API?", "answer": "Anyone on the internet", "date": "2026-12-30", "basis": "practice"}
  ]
}
```

Statements in the model still need their own `sources`. The list shows what was asked. It proves nothing by itself.

## Sources

Every entry has a `sources` list. If two parts of a statement rest on different sources, list both, or split the statement.

| `type` | Use for | Fields |
|---|---|---|
| `code` | Application code and tests | `path`, `line`, `text` |
| `config` | Deployment definitions: infrastructure files, service manifests, access rules | `path`, `line`, `text` |
| `owner` | Something a person said | `ref` (who or which question), `date`, `basis` (`confirmed`, `inherited` or `practice`) |
| `external` | A wiki page, console output pasted by the owner, a vendor document | `ref` (name and location), `date`, `basis` |
| `assumption` | Something you inferred | `ref` (why) |
| `test_run` | A result of tests that ran. Only in a mitigation's `verification` | `ref`, `date`, `commit`, `result` |

### Citing lines

```json
{
  "type": "code",
  "path": "orders/app.py",
  "line": 27,
  "text": "if order is None or order[\"customer_id\"] != g.user_id:\nabort(404)"
}
```

- `text` is a copy of the line. The check uses it to notice when the code changes. Spacing is ignored, so indentation does not matter.
- Join up to 10 consecutive lines with `\n`. Do this for controls: cite the check **and what it does or protects**, such as `@login_required` together with the function below it. A bare `@login_required` appears everywhere, and the check cannot tell which one you meant.
- Cite the line that does the work, not the import or a comment about it. In a Python file the script refuses a quoted passage with a line that is only a comment. In other files it cannot tell comments from code, so a control that rests only on a line that might be one is listed for you to look at.
- Never cite a line that contains a secret value. Cite where the name is used. The script refuses values it recognizes, by pattern, and cannot recognize all of them.
- A design document or README can support what a system is meant to do. Use `external` for it. It cannot show that a control exists.

## Disagreements

When sources conflict, do not pick one silently. Add an entry to `disagreements` with each position, its sources, how the model treats the question until it is settled (the less safe reading) and who can settle it.

*The owner says staging is limited to the office. `deploy/staging.toml:3` says `public = true`. Treated as reachable from the internet. The platform team can settle it.*

## What was not seen

- `sources_read`: what you actually read, as paths, file names and counts that `check` can compare with the project. Its format is in [model.md](model.md).
- `not_read`: what you did not open and what it could change. *"Values of DATABASE_URL. Staging could share the production database, which would raise every staging risk."*
- Deleting a whole condition also hides an open question, and `check` cannot notice it. Only `compare` with the previous model shows a deleted condition, so run it before every save.
- `not_found`: what you looked for and where. *"A record of staff reads. Searched orders/ and deploy/."*

## Commands for the owner

Suggest these when a cloud or runtime fact would settle something. The owner runs them and pastes the part that matters, with secrets removed. Explain what each answers. Never run them yourself, even if credentials are present.

```text
kubectl get ingress,service -A              which services are exposed
aws ec2 describe-security-groups            which addresses may connect
gcloud run services get-iam-policy <name>   who may call the service
psql -c '\du'                               which database roles exist
```

Record pasted output as `external` with a date. It can support "met" or raise a question. It cannot show that a condition is "not met", because nobody can re-check it later. For that, ask for the deployment file.
