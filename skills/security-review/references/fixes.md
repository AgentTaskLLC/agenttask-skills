# Proposing fixes

Read this when the user wants patches. The report already names the smallest fix for each finding, which is often enough.

Nothing here changes the user's files. Applying, committing, pushing and opening a pull request are the user's actions, or yours only after the user asks for that specific step.

1. **Choose** confirmed findings with the user. Credential findings get no patch, because the removed line would repeat the value. Describe instead: rotate, remove, load from the environment, decide about history.
2. **Open a separate copy** at the reviewed commit: `python3 -IB scripts/review.py fix-open --work WORK_FOLDER --finding F-1`. It lives in the work folder, has no remote, and takes over no settings, hooks or filters. This needs a git repository. Without one, show the diff in your reply and mark it as untested.
3. **Edit the copy.** Change as little as possible, follow the project's style, and fix the cause in the shared place when several callers have it. Add a test that fails without the fix if the project has tests.
4. **Save** with `fix-save` and the same options. It refuses files with key text and patches with credential values. Otherwise it writes `fixes/F-1.patch`, prints its fingerprint and checks whether it applies. Exit 1 means the draft conflicts. Exit 2 means the save failed. Never offer a previous draft after a failed save.
5. **Verify**, by a reviewer who did not write the fix: does the patch remove the weakness on every path, and keep the intended behaviour? Run the project's own tests in the copy only if the user agreed, because that executes project code. If not run, record `not_run`.
6. **Challenge**, by another reviewer who did neither: which path does the fix leave open, or open anew? Look at encodings, other callers, error paths, the old data already stored.
7. **Record** `fixes/F-1.json`:

```json
{
  "finding": "F-1",
  "patch_sha256": "copied from fix-save",
  "author": "fixer-1",
  "summary": "Binds the search pattern as a parameter.",
  "verifier": {"reviewer": "verifier-1", "method": "separate_reviewer", "verdict": "approve", "tests": "passed", "note": "Search still matches partial names."},
  "challenger": {"reviewer": "challenger-2", "method": "separate_reviewer", "verdict": "approve", "note": "No other caller builds this query."}
}
```

`tests` is `passed`, `failed`, `not_run` or `none_exist`.

8. If someone objects, revise **once**, save again and repeat both reviews. If an objection remains, stop: the report says that the patch was withheld and why.
9. Run `report` again. The script checks applicability again, both approvals, the test record and the patch hash. A patch is released only by a complete review. Disclose any missing tests. Always use `fix-close` with the same options to remove the copy, including after an objection or failure.

Give the user the patch path and the command `git apply --check PATCH`, then `git apply PATCH`. If the repository came from someone else, check its `.git/config` first, because git obeys it. Patches for the same file may need to be applied one at a time.
