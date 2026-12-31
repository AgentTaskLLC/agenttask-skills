# Weaknesses in dependencies, logging and configuration

Use this page for manifests, build files, pipelines, container and infrastructure definitions, server settings and logging code.

Contents: dependencies · logging · configuration

## dependencies

**Look for.** Pipeline files belong here, including privileged triggers, even where a lead is labelled configuration.
- Versions left open in an application without a lockfile, a lockfile that does not match its manifest, packages from a branch or bare URL.
- Names that look like a typing variant of a known package, internal names that could be fetched from a public index, a second index with equal priority.
- Install and post-install scripts, downloads piped into a shell, artifacts used without a checksum.
- Pipeline steps referenced by a movable tag, pipelines that run a contributor's code with secrets or a write token, untrusted text placed directly in a script step, caches shared between trusted and untrusted runs.
- Base images without a digest, abandoned packages in a sensitive position, copied third-party code with no origin.

**Confirm in code.** This review is offline, so it **cannot** tell you which versions have published advisories. Never state from memory that a version is vulnerable as a confirmed finding. Record "not checked: advisories need the project's own audit tool" and name the command the owner can run. What you can confirm offline is how the package is used and how it is fetched.

**Common false alarms.** Version ranges in a published library. Development-only tools. First-party actions pinned by tag, which is a hardening item rather than a weakness.

**Classes.** CWE-1395, CWE-1357, CWE-1104, CWE-494, CWE-829.
**Smallest fix.** Commit the lockfile, install from it exactly, pin by digest or commit, separate untrusted builds from secrets.

## logging

**Look for.** Passwords, tokens, session identifiers, authorization headers, card or health data in logs, error trackers, analytics, traces and crash reports. Whole request bodies or header sets logged. Stack traces or internal details returned to callers. Line breaks from input written into text logs. The opposite gap: no record of sign-in failures, permission changes, exports or administrator actions.

**Confirm in code.** Read the logger's redaction list and the serializer of the logged object. Check the level that production uses. Name who can read the log and what they gain that they did not have.

**Common false alarms.** Identifiers that are not secrets. Redaction applied in the logging layer. Debug lines removed from release builds. Missing audit logs in a tool with a single user.

**Classes.** CWE-532, CWE-209, CWE-117, CWE-778, CWE-200.
**Smallest fix.** Log a named set of fields, redact in one place, return a generic error with a reference number.

## configuration

**Look for.**
- Debug modes, interactive consoles, sample accounts, directory listings and API explorers that ship enabled. Active debug code behind a header or parameter.
- Services bound to every interface, databases and caches without authentication, storage readable by everyone, security groups open to any address.
- Containers running as root or privileged, the container engine's socket mounted, host paths mounted, wide cloud permissions, wildcard actions or resources.
- Missing transport security, permissive content policies, weak cookie defaults, proxy headers trusted from any sender.
- Settings that are safe one by one and unsafe together, for example "trust proxy headers" plus "admin allowed from the internal range".
- Behaviour when a setting is missing or misspelled: does it fail closed?

**Confirm in code.** Establish which environment the file configures and which value wins when files, variables and defaults overlap. Cite the line that sets it and, for a default, the line that reads it. If deployment is not in the repository, say that as a precondition.

**Common false alarms.** Binding to all interfaces inside a container, which is normal; exposure is decided by the published port or ingress. Development compose files. Debug turned on only by a local-only variable. Headers set by a proxy that is also in the repository.

**Classes.** CWE-489, CWE-1188, CWE-276, CWE-732, CWE-250, CWE-693, CWE-444.
**Smallest fix.** Safe value as the default, explicit opt-in for the exception, start-up failure when a required setting is missing.
