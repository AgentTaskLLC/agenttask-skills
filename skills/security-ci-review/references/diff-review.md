# Reviewing a change

Read this when the target is a branch, a commit or a range instead of the whole code.

| Target | Option |
|---|---|
| Current branch against main | `--base main` (compares with the common ancestor) |
| Another branch | `--base main --head feature` |
| One commit against its first parent | `--commit abc123` |
| A range | `--range old..new` |

Files are read at the head commit. Uncommitted edits are not included: commit them, or review the files on disk without a diff option. Read them with `show --work FOLDER --file PATH`, and the old version with `--side base`. That works when the head is not checked out.

## Steps

1. Read `changes` in `run.json`: per file the added lines (head numbering) and removed lines (base numbering). Print the change itself with `diff --work FOLDER`, or one file with `--file PATH`. Prefer these to running git yourself, because a repository's settings can make git start programs. Text shown as `[masked]` is not reviewed: heed the `[note]` below it. A file that was not reviewed before is printed whole: a new one, one that was binary or had a skipped name such as `notes.txt.md` or `.env`, and one that can now be started as a program. A file with another name or mode is printed whole too, with unchanged lines without a sign: read them, because the same lines can work differently in the new place. A link is announced as a link, whatever its name.

   Then look at what is not printed for review. `check` names every changed file that was skipped and needs an account in [skipped.json](records.md), and every package in a lockfile that now comes from another place or has another checksum. Documents that something obeys, such as `SKILL.md`, `AGENTS.md`, files in `.github` or a page that a script runs, are printed and reviewed like code: ask what the text makes the program or assistant do.
2. Say in one sentence what the change is for. Weaknesses often sit where the code does more, or less, than that.
3. For each changed block ask:
   - Does it add an entry point, parameter, sink, outbound call, permission or dependency? Take the matching weakness family.
   - Does it **remove or move** a check, a filter, a limit, a log entry or a test? Read the old version, and look at who relied on it.
   - Does it send new data into an old sink, or call an old helper whose assumptions no longer hold?
   - Does it change a default, a type, an error path or the order of middleware?
   - If one of several similar places was changed, were the others meant to change too?
4. Follow a value outside the diff only as far as needed to decide. Unrelated old code is out of scope.
5. Set `origin`:
   - `introduced`: the weakness did not exist, or was not reachable, before this change. At least one cited location must be a changed line; use `"side": "base"` for a removed line. The script checks this.
   - `existing`: it was there before. By default the script sets it aside: the report and the summary both name it with its rating and status, and it does not count toward the exit code. `--include-existing` treats it like any other finding. Record one only when you came across it anyway, because it still needs a verdict. If its line was added by the change, as with moved code, the first line of the summary says so.
   - `unknown`: you could not decide. It is reported.
6. Moved or renamed code is not introduced code.

In coverage records, `read` means the changed parts of the file plus the context you needed.
