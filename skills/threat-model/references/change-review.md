# Updating, reviewing a diff, checking findings

`SCRIPT` below is `scripts/check_model.py` in this skill folder, `PROJECT` the root of the code and `OUT` the folder that holds the model files. They may be the same folder. The script writes only the file named with `--out`, which `render`, `refresh` and `findings` accept. The file must stay inside `OUT`, the folder of `--model`; give `--out-dir FOLDER` for another one, or when the model comes from standard input. Links count as the place they lead to. The name must end in `.md` for a page and `.json` for JSON.

An existing file is replaced only if the command succeeds and the file was saved by the same command before: a page or findings sheet carries its own fixed line near the top, findings JSON carries `generated_by`, and `refresh` replaces only the same model with other line numbers. It must also belong to the same project (page) or the same environment (findings), and must not be read-only. Anything else, such as a hand-written `THREAT-MODEL.md`, is left alone: choose another name, or let the user move it. The script prints "Replaced the earlier" when it did replace a file. Limits: a hand-written file that starts with the same heading and carries the same fixed line counts as its own, and edits made by hand to a printed page are lost. If the command fails or is interrupted, the file that was there stays as it was.

Do not redirect with `>` onto an existing file: the shell empties it first, even if the script then fails. Add `--help` to any command for its options.

## Is the model still true?

```text
python3 -IB SCRIPT check --project PROJECT --model OUT/threat-model.json --document OUT/THREAT-MODEL.md
```

| In `attention` | Meaning | Do |
|---|---|---|
| `template_text_left` | A field still has the template text | Fill it in or remove the entry |
| `sources_read_mismatch` | A file, folder or count under `sources_read` does not match the project | List the folder again. Read what was missed, then correct the entry. Do not only change the number |
| `paths_not_found` | A path in `scope_paths` or in a component leads to no file: misspelled, moved, a pattern such as `src/*.py`, a link, or an empty folder. Changes there would be missed | Name the real folder or files. `why` names the target of a link inside the project |
| `evidence_to_fix` | The cited text changed, is gone, is only a comment in a Python file, or cannot be opened | Read the current code. Correct every statement in `used_by`, not only the line number |
| `evidence_needs_a_look` | Nothing cited for this control is surely live code. The line might stand in a comment or in a longer text, or this Python cannot read the file. See "What is a comment?" | Read it. If it is off, correct the control. If it is live, cite a second line that is surely code, such as the call that uses it, or add a passed `test_run` or a `confirmed` manual check under `verification` |
| `evidence_moved` | Same text, new line | Look at what surrounds it now. If the meaning is the same, use `refresh` |
| `control_evidence_not_unique` | The text cited for a control appears more than once | Cite the next line too |
| `status_not_supported` | The threat claims more than its evidence | Lower the status, or cite the control that replaced the old one |
| `unmodelled_entry_points` | A route that no entry cites. With `to_line`, its call goes on to that line or beyond, and a citation of one of these lines is enough. With `possibly_in_a_comment` or `inside_a_text` it may not be live: read it | Add an entry point and its threats. If it is not a real route, cite it in a dismissal with the reason |
| `method_gaps` | A STRIDE question without an answer | Add a threat or a dismissal |
| `review_overdue` | The review date passed | Ask the owner for a new decision. Do not just move the date |
| `old_answers` | An owner's or outside answer is older than `--max-age` | Ask again |
| `answers_wrongly_marked_confirmed` | An answer older than the previous revision is still marked confirmed | Mark it `inherited`, or ask again |
| `likelihood_not_supported` | Low likelihood that depends on an unknown reach or an unsettled condition | `needs` says what would settle it, usually a current deployment line for each environment listed. Otherwise raise the likelihood. An environment without a claim counts as unsettled, so deleting an "unknown" claim changes nothing |
| `conditions_without_targets` | An unsettled condition does not say what it concerns, while some threats are rated low | Add `targets` |
| `content_changed_since_review` | `commit` holds a content digest and files in scope differ from it | Review what changed, then run `digest` and update `commit` and `reviewed_on` |
| `no_owner` | A live threat without an owner | Ask who owns it |
| `document` | `out_of_date`: the page differs from the model. `check_status_out_of_date`: the status line at its end, with its count of files not scanned, is no longer the result of the check | Print it again with `render --project PROJECT --out OUT/THREAT-MODEL.md` |

`validation` puts three things together: the check status, open design obligations (open or partial threats, planned controls, unanswered questions) and unresolved deployment conditions. `render --project PROJECT` prints the same three at the end of the page. Without `--project`, the page says that the check was not run. A status of `ok` does not mean that nothing is open: `status_note` says what is left. Quote it with the status.

`summary.interview_answers` counts the answers people gave. `summary.source_occurrences` counts the places where a statement rests on an answer, so one answer can count many times. Both are split into confirmed, inherited and practice. Never report the second as a number of answers. A practice page shows both under its banner. `practice_model` is true as soon as one answer is a practice answer. `summary.evidence_checked` counts citations, distinct cited blocks and distinct physical lines. `summary.verification` separates controls with a test run on record from those with only a written test. `version` compares a content digest when `commit` holds one.

`test_files` says how many test files were not scanned for routes and other signals. If a test folder holds code that is deployed, run `inventory --include-tests` and read it.

`for_information` holds what may be fine: other citations that might be in a comment (`evidence_possibly_in_a_comment`), Python files this Python version cannot read (`comments_not_known`), files of a type the script does not know (`not_analysed`, by type, with examples), files with lines longer than 1,000 characters, of which only the start was read (`read_in_part`), signals nothing cites, questions inside one zone, files that were not opened. Skim it for missing stores and outside calls.

### What is a comment?

- **Python files** are read with Python's own tokenizer and parser. Comments and texts that stand on their own, such as docstrings, are known. They give no signal, and a cited line that is one is refused. A text given to a name or a call is not a comment: its lines are marked `inside_a_text`. If this Python version cannot read a file, everything in it is in doubt: run the script with a newer Python.
- **In every other language the script cannot tell comments from code.** It hides nothing. It marks a match `possibly_in_a_comment` if it stands after a comment mark on its line, or between an opening and a closing mark, even if the mark belongs to a text or a pattern such as `'/api/*'`. So most routes that were commented out are still listed: cite them in a dismissal. Some are not, because their pattern must start the line, such as `// @GetMapping("/debug")`, `// Route::get(` and `# get '/x'`. That hides no live route. A deployment condition that rests on such a line is "not established".

- **One live line can hide a control that was switched off.** If a control cites its definition and its use, and only the use now stands in a block comment, the definition settles the doubt and `check` can say `ok`. The same goes for a passed `test_run` or a confirmed manual check, however old. The line is then listed under `evidence_possibly_in_a_comment`, and `status_note` counts the controls concerned and names them (`controls_with_a_line_in_doubt`). Read those lines before you report `ok`.

The script does not know whether code is ever reached. A check behind `if False:`, or in a text of another language, looks live to it.

### Which routes are found

`inventory`, `check` and `change` know a route by its written form. A route that is missing there does not mean that there is no entry point. Find out how the project declares its routes, and read those places.

| Framework | Forms that are found, on one line or over several |
|---|---|
| Express and routers like it | `users.get('/x', handler)` with a receiver of any name, if the path begins with `/`, something follows it and the call is a statement of its own. With the names `app`, `router`, `server`, `fastify`, `api` or a name that ends in `Router`, the path is enough. `router.route('/x').get(a).post(b)`: one route for each method, on the line of the method, so cite each. A chain may go on with `.route(` or `.get(` on the next line |
| Fastify | The same, and `fastify.route({ method, url })` |
| Go | `HandleFunc("…")`, `Handle("…")`, `r.GET("…")`, and chi's `r.Get("/x", handler)`, also after `r.With(…)` |
| FastAPI, Flask | Decorators such as `@app.get("…")` and `@app.route("…")`, also with `path=` or `rule=`, and `app.add_url_rule("…", …)`, also with `rule=` |
| Django | `path('…')`, `re_path('…')` and `url('…')` at the start of a line, also `path(f'…')`, `path(_('…'))` and `path(route='…')` with `route` first. Or the first one on a line that begins with `urlpatterns`, or with `if …:` and then `urlpatterns`. Several on one line are listed as one |
| Spring | `@GetMapping`, `@PostMapping`, `@PutMapping`, `@PatchMapping`, `@DeleteMapping`, `@RequestMapping` at the start of a line, also after other annotations such as `@ResponseBody` |
| NestJS | `@Get(…)`, `@Post(…)`, `@Put(…)`, `@Patch(…)`, `@Delete(…)`, `@All(…)`, `@Head(…)`, `@Options('…')`, `@Sse(…)`, `@MessagePattern(…)`, `@EventPattern(…)` at the start of a line, also after other decorators such as `@UseGuards(…)` |
| Next.js | On one line: `export function GET`, `export async function GET`, `export const GET`, `export { handler as GET }`, `export const { GET, POST } = …`, with `GET`, `POST`, `PUT`, `PATCH` and `DELETE`. Several names on one line are one entry |
| Laravel | At the start of a line: `Route::` with `get`, `post`, `put`, `patch`, `delete`, `options`, `any`, `match`, `view`, `redirect`, `resource`, `resources`, `apiResource`, `apiResources`, also after other calls on that line, such as `Route::middleware(…)->get(…)` |
| Rails | At the start of a line, without brackets: `get`, `post`, `put`, `patch`, `delete`, `match`, `resource`, `resources` with a text or a symbol, `root '…'`, `root to: '…'`; `mount Name`, `mount '…'`, `mount ->` and `mount lambda` |
| ASP.NET | `[HttpGet]`, `[HttpPost]`, `[HttpPut]`, `[HttpPatch]`, `[HttpDelete]` at the start of a line; `app.MapGet(…)`, `MapPost`, `MapPut`, `MapPatch`, `MapDelete` |

**Not found:**

- a path in a constant or variable, an array of paths, `'*'`, a regular expression, or in JavaScript and Go a path that does not begin with `/`
- routes built at run time: in a loop, from a table, from file names, by a plugin
- frameworks and forms not named above, such as `add_api_route`, class-based views, chi's `Method` and `MethodFunc`, and `route({ method, path })`
- Django: a `path(…)` that stands after something else on its line, a `route=` that is not the first argument, a text made by a function without `_` in its name. Rails: `mount` before a variable. Spring: an annotation after a word such as `public`. NestJS: `@SubscribeMessage`, GraphQL resolvers. For both, a route after an annotation whose brackets are nested more than two deep
- Next.js: a list `export { … }` over several lines, `HEAD` and `OPTIONS`, files under `pages/api`, server actions
- Laravel: a chain that goes on with `->get(…)` on the next line, `Route::fallback`, `Route::singleton`. Rails: calls with brackets such as `get('/x')`, `devise_for`. ASP.NET: `[Authorize][HttpGet]`, `MapMethods`, `MapControllerRoute`, `MapHub`
- TypeScript type arguments that go on over several lines before the path, such as `fastify.get<{` with `}>('/x', …)` below
- the prefix of `app.use('/x', router)`, `include_router`, `Route("/x", …)` or a mount: the routes inside are listed without it. A plain handler mounted this way, `app.use('/webhook', handler)`, is an entry point that is not listed at all
- a path more than 20 lines below the start of its call, and methods more than 500 lines below their `.route('/x')`
- in `router.route('/x').get(…).post(…)`, the methods after a handler whose brackets the script cannot count: one that holds a template text inside another one, or a pattern with a single bracket or quote, such as `/\(/`, right after a closing bracket, an operator such as `+`, or a comment. After `(`, `,`, `=`, `:`, `!`, `&`, `|`, `=>`, `...` or `return` a pattern is known, also with spaces between. A later method after a pattern that ends in `\/\//` is listed with `possibly_in_a_comment`
- anything after the first 1,000 characters of a line. `inventory` and `change` name such files under `read_in_part`, `check` under `for_information`. A call over several lines is also read up to 1,000 characters
- in JavaScript and Go, with a receiver not named like a router: a call whose result is used (`return`, `await`, `=`, an argument, an arrow function without braces, `.then(`), a call whose last argument is a text, a number or an object without `handler`, and jQuery (`$`, `jQuery`), or a receiver whose name ends in a word for a client or a store: `client`, `http`, `https`, `axios`, `request`, `requests`, `fetcher`, `agent`, `cache`, `map`, `storage`, `cookies`, `page`, `service`, `config`, `params`, `headers`, `kv`, `got`, `ky`, `cy`, `nock`. These are mostly requests and lookups. A router with such a name is missed

Some calls that are no routes are listed, such as `store.put('/x', data)`, and the same with `sdk`, `session` or `fetchMock`, and in Laravel lookups such as `Route::getRoutes()->get('GET')`. Cite them in a dismissal.

### What is masked

Values are masked by pattern, not by understanding them:

- Values given to or compared with a name that holds a word such as password, secret, token, key, pw, psk, pat, pin or code. This covers code, configuration and env files, with or without quotes, so `DB_PASSWORD=hunter` and `getenv("INVITE_CODE", "4821")` are masked. Names that plainly mean something else, such as `status_code`, stay readable.
- Credentials inside an address of any kind, also without a user name: `redis://:…@cache:6379/0`. Host, port and path stay readable.
- `Authorization` and Bearer values, unusual defaults given to an environment lookup, and the key formats of many well-known services.

Ports, switches, plain numbers, short plain words, references to other variables and addresses without credentials stay readable, unless the name beside them speaks of a secret. **A secret can still be printed** if it stands under an ordinary name, in a key format the script does not know, or on a different line from its name. A harmless value under a name such as `sort_key` can be masked. Read the output before you share it.

`refresh` prints the model with new line numbers for text that moved to exactly one other place. It exits 1 if other citations are still broken. Save it to a new file with `--out`, look at it, then replace the model. It refuses to write onto the model it reads.

## What does a diff change?

```text
git diff --submodule=short --ignore-submodules=none main...HEAD | python3 -IB SCRIPT change --model OUT/threat-model.json --project PROJECT --diff -
```

The model must describe the "before" side of the diff. If `check` on the base version is not clean, fix that first or say the result may miss things. An empty diff is an error, because it usually means the wrong command.

**Give `--project`, with the old or the new side of the diff checked out there.** `PROJECT` may be a subfolder of its repository: paths from the repository root and paths made with `--relative` are both understood. The script checks which of the two fits the files. Where it cannot tell, it says so under `paths_not_matched`. Upper and lower case and accents are compared the way the disk does. If `PROJECT` is no existing folder, or leads out of its repository through a link, the exit code is 2. A project without version control works too: then `PROJECT` itself is the root. Without `--project` the result still lists what it found, but never says "no impact".

**A changed comment is still a change.** Any changed line in a component counts, because this script does not prove comment-only changes from a diff. There is one exception, for Python: the script rebuilds the whole file before and after, checks both against the file hashes in the diff, and reads both with Python's own tokenizer and parser. Only if nothing but comments and blank lines differs is the file listed under `only_comments_changed`. A diff without hashes, a file that is not at either side, or code this Python version cannot read is not proven. The same goes for a file that git converts on checkout, such as line endings.

| Output | Decide |
|---|---|
| `model_work` | Is this a new entry point, flow, component or boundary? Where does its input go? A call over several lines is read if the diff shows the line where it opens. A method added to `router.route('/x')` is seen only if the diff shows that line too |
| `routes_that_lost_a_check` | A route lost a name that looks like a check, or any decorator at all, or a decorator's arguments changed (`now`). Many are harmless. Find out what each did. Look at these first |
| `controls_removed` | Did the check move, or is it gone? Lines the model cites as controls are included even if no pattern knows them |
| `evidence_invalidated`, `status_not_supported_after_change` | Which statements are no longer true? Which threats reopen? |
| `paths_not_matched` | Paths that were not found under `PROJECT` or its repository, or that could mean two files. Check out the right side, or make the diff again. Until then nothing says these files are outside the model |
| `model_paths_not_found` | A path of the model leads to no file, see `paths_not_found` above. Until it is corrected the answer is never "no impact" |
| `modelled_code_changed` | A file of a component changed, was moved, copied, added or removed, or got another file mode, even if no pattern matched. Read these files |
| `files_moved_added_or_removed` | What happened to those files as a whole. The diff does not show what a moved or copied file already held, so its routes and checks are not in this output: read the whole file |
| `evidence_to_reread` | The code just below a cited line changed, or a changed line holds a mark that can open or close a comment or a longer text, so a cited line may no longer run. Does the statement still hold? |
| `why_it_counts` | For each changed component file, why it was not taken as a change of comments only |
| `only_comments_changed` | Python files proven to differ only in comments and blank lines. A comment can still hold an instruction for a tool the script does not know |
| `components_touched` | Go through `revisit_threats` with the diff open. Can someone new reach an old weakness? |
| `deployment_and_dependency_changes` | Does reach change? Does a new package handle secrets or untrusted input? |
| `code_outside_every_component` | Extend a component, or look by hand |
| `not_analysed` | A file type the script does not know, a document or test inside a component, a prompt or agent instruction, a link, a submodule, or a change or line of the diff it cannot read, with its number, also before the first file. The heading of `git show` or a mail patch is such a line, so use plain `git diff`. Read it by hand. It is never "no impact" |
| `read_in_part` | A changed line is longer than 1,000 characters. Only its start was read for routes, calls and checks. Read the rest by hand. This list alone does not change the exit code |
| `tests_changed_not_analysed`, `documents_changed` | Not analysed. Outside every component they do not change the exit code |
| `outside_the_model_scope` | Code the model does not cover. Say so in the report |
| `line_updates` | Use `refresh` after the merge |

Exit 1 means "read this", not "reject this". `no_model_impact_found` means that every changed file is either outside every component (a document, a test, or code outside the model's scope) or a Python file proven to differ only in comments and blank lines. It rests on three things:

- **Complete component `paths`.** A file that belongs to a component but is not listed there counts as outside. The script reports a path that leads nowhere. It cannot know that one is missing.
- **Paths that match `PROJECT`.** Otherwise the answer is never "no impact".
- **A diff that shows everything.** Git leaves out submodules that its settings ignore, files not yet added, and files marked as unchanged. The command above asks for submodules. **`git diff -w` and similar options (`-b`, `--ignore-blank-lines`, `-I`) are not supported**: they leave out changed spaces, and in Python an indent decides what a line belongs to. The script notices this only for a file that the diff shows in part, if `PROJECT` holds its old or new version: that file is then under `not_analysed`. A file that the option leaves out completely is never seen, and the answer can wrongly be `no_model_impact_found`.

A comment that a tool obeys is code. Adding, removing, changing or moving one counts as a change: `#!`, coding lines, `# type:`, `# noqa`, `# nosec`, `# pragma:`, notebook commands and cell marks, and every comment of the form `word: value`, `word=value` or `word[...]`. In a notebook file or a script with `# ///`, every comment counts. This goes by form and by the names of common tools, so an unusual one can still be missed. You still read the hunks. A match in `model_work` may stand in a comment. A log line that names a code, token or password appears in `model_work` as a possible disclosure, never as a control.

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

Run `compare --model <new> --previous <old>`. `threat_ratings` holds likelihood, impact, rating and status of every changed threat, before and after. Copy those that moved into the report with the reason. `removed_without_a_retired_entry` and `revision_history_rewritten` mean something was lost. So do `condition_claims_removed` and `environments_removed`: a claim that is gone hides an open question. If an environment really ended, name it in the new revision line. `revisit_threats` lists threats whose surroundings changed. Read `status_changes` aloud in the report: each one is a claim that risk went up or down.
