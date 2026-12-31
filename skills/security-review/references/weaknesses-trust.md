# Weaknesses in identity, permission and shared state

Use this page for code that decides **who** someone is, **what** they may do, protects secrets, or changes shared state. These weaknesses are usually something missing, so searching for a dangerous call will not find them. Work from a list: every route, job and message handler, one row each, with the check that protects it.

Contents: authentication · access_control · crypto · secrets · concurrency

## authentication

**Look for.**
- Login: different answers or timing for unknown accounts, no limit on attempts, a second factor that can be skipped by calling the next step directly.
- Reset, invitation, magic-link and one-time codes: short or predictable values, no expiry, no attempt limit, reusable, not bound to the account, link host taken from the request.
- Sessions: identifier not renewed at login, still valid after logout, password change or role change, no maximum age.
- Tokens: decoded without verification, algorithm chosen by the token, issuer, audience or expiry not checked, a key fetched from an address named inside the token.
- Sign-in with another provider: missing `state` or nonce, accounts joined by an unverified email, redirect address not matched exactly.
- Service calls and webhooks: signature missing, compared before parsing in the wrong form, no timestamp against replay, a header trusted because a proxy usually sets it.

**Confirm in code.** Walk each flow as a sequence of requests and ask what happens if a step is skipped, repeated or done with another account. Compute how many guesses a code allows within its lifetime. Read the library's defaults for the installed version.

**Common false alarms.** Attempt limits enforced by a gateway or a decorator defined elsewhere: look before claiming, and if the evidence is outside the repository say so as a precondition. Tokens decoded only to read a key identifier and verified afterwards. Test-only login helpers that are not packaged.

**Classes.** CWE-287, CWE-306, CWE-307, CWE-294, CWE-345, CWE-347, CWE-384, CWE-613, CWE-620, CWE-640.
**Smallest fix.** Long random single-use values with expiry and an attempt counter; verify signature, algorithm, issuer, audience and expiry together; renew and revoke sessions on change.

## access_control

**Look for.**
- An object fetched by an identifier from the request with no owner, member or tenant condition. Check read, update, delete, export, file download, list filters and nested identifiers separately, because one is often missed.
- A role checked in the interface but not on the server. A check on one of two routes that reach the same action. Batch endpoints, GraphQL fields, background jobs and real-time channels without the check their HTTP twin has.
- Tenant taken from a header or body instead of the session. Row-level rules missing on a new table, or bypassed by a service credential.
- Checks that fail open: an exception, a null user or an unknown role ends in permission.
- Administrative or internal routes that depend on not being known. Permission checked on the parent while a child belonging to another parent is used.
- Workflow state: approving, refunding or publishing from a state that should not allow it.

**Confirm in code.** Build the table: route, required identity, ownership condition, where enforced. Compare neighbours. A handler that lacks the condition its sibling has is the strongest evidence. Read middleware and its order, framework defaults, database policies and the query helper before claiming absence. State which two accounts are involved and what one gets from the other.

**Common false alarms.** Ownership enforced in a scoped query, base class, middleware or database policy. Data meant to be public. Administrators who may see everything by design. An unguessable identifier is **not** a permission check, but it does change the attack complexity.

**Classes.** CWE-862 missing, CWE-863 wrong, CWE-639 identifier under user control, CWE-269 privilege, CWE-841 workflow, CWE-668 exposure.
**Smallest fix.** Put the owner or tenant in the query itself, in one shared helper; deny by default.

## crypto

**Look for.**
- Fast or unsalted hashes for passwords. Homemade constructions. Ciphers without authentication, repeated or constant nonces, ECB mode, keys derived from a password without a slow function.
- Non-cryptographic random numbers for tokens, codes, identifiers that act as secrets, or keys.
- Certificate or host-name checks switched off. Plain HTTP for credentials or updates.
- Secret values compared with ordinary equality where timing is observable. Signatures over only part of the message.

**Confirm in code.** Ask what the result protects. The same function is a flaw for a password and fine for a cache key. For random values, check whether someone gains anything by predicting them. For disabled certificate checks, find out whether the code path runs in production.

**Common false alarms.** MD5 or SHA-1 for cache keys, ETags, de-duplication or protocol compatibility. Ordinary random numbers for jitter, sampling, test data or display order. SHA-1 inside HMAC is outdated, not broken.

**Classes.** CWE-327, CWE-328, CWE-916, CWE-330, CWE-338, CWE-329, CWE-295, CWE-319, CWE-326.
**Smallest fix.** The platform's password-hashing function, its secure random source, and an authenticated cipher from a maintained library.

## secrets

**Look for.** Credentials, keys and tokens in source, configuration, tests, examples, container files, pipeline files, infrastructure state, client-side bundles and mobile code. Files that commonly hold secrets and are tracked by version control: the script lists them under "may hold secrets"; judge them by name and by whether they are tracked, without opening them. Secrets passed in URLs or command lines, sent to the browser through build-time variables, or given a working default when the variable is missing.

**Confirm in code.** Establish what the value opens, whether it looks live, and who can read the repository or bundle. A default such as `get("KEY", "dev")` matters when production would silently start with it. A removed secret is still in history.

**Never write the value**, or part of it, in a record, message, command or patch. Name the file, line and purpose. The rule applies to values that turn out to be fake too.

**Common false alarms.** Placeholders, published test keys, public identifiers and publishable client keys, public halves of key pairs, hashes used as checksums, local-only database passwords in a developer compose file (say so, and rate low if at all).

**Classes.** CWE-798, CWE-259, CWE-321, CWE-256, CWE-260, CWE-312, CWE-522.
**Smallest fix.** Rotate first, then remove, load from the environment or a secret store, and fail to start when missing. Rotation is the owner's action and history needs its own decision.

## concurrency

**Look for.** Read, decide, then write, with no lock or condition in the write: balances, stock, quotas, coupons, seats, one-time codes, unique names. A file checked by name and then opened. Shared mutable state in a server process, including request data stored on a singleton. Retries and webhooks handled twice. Locks that expire during the work.

**Confirm in code.** Write out two interleaved requests line by line and show the wrong end state. Check isolation level, unique constraints, row locks and conditional updates (`... WHERE balance >= ?` with the affected-row count checked). State what someone gains by sending two requests at once.

**Common false alarms.** An atomic update whose row count is checked. A unique constraint that makes the second write fail. Single-threaded code with no await between check and act. Duplicate work that is harmless.

**Classes.** CWE-362, CWE-367, CWE-841.
**Smallest fix.** Move the condition into the write, or take a row lock in one transaction; add the constraint; use an idempotency key.
