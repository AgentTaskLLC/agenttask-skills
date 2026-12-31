# AgentTask skills

Skills written by AgentTask for Claude and Codex. Each folder under `skills/` is one skill: a `SKILL.md` the assistant reads, reference pages, small Python scripts (standard library only, Python 3.9 or later) and the skill's own tests.

| Skill | What it does |
|---|---|
| `threat-model` | Creates and maintains a threat model for a software project from its code, configuration and docs. |
| `google-ads-strategy` | Plans and reviews Google Ads from the owner's own numbers, and says plainly when a plan would lose money. |
| `meta-ads-strategy` | Plans and reviews Meta ads from the owner's own numbers and exports, and says plainly when a plan would lose money. |
| `security-review` | Reviews your own source code for security weaknesses, read-only and offline, and has each proposed finding challenged before it is reported. |
| `security-ci-review` | The same review for a pull request or scheduled checkout in a pipeline, with nobody present: fixed exit codes, and it stops when it cannot judge a change. |

## Using a skill

Copy the skill's folder into your assistant's skills folder (for example `.claude/skills/` in a project), then ask for the job in plain words. The scripts need no network and install nothing.

## What to know before you rely on one

- The ads skills work from numbers you give them. They do not connect to an ad account, and platform features and limits change, so check the current platform documentation.
- The two security review skills help an assistant read a change. They do not prove a change is free of flaws, they read registry and package settings with patterns and not with the package managers' own parsers, and each skill's `references/commands.md` lists what they do not look at.
- The threat-model skill reasons about design. It does not find or confirm individual code flaws.
- These skills have unit tests and have been tried on small samples. They have not been tried on a large codebase or a live ad account, or on Windows or Linux.
- Nothing here is financial, legal or security advice.

## Tests

From a skill's folder: `python3 -IB -m unittest discover -s tests`

## Licence

MIT. See `LICENSE`.
