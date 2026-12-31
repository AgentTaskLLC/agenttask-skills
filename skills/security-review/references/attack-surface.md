# The attack surface map and the hardening pass

Read this for a review of a whole repository or checkout, before looking for weaknesses. A review of a change needs no map. The map decides where reading time goes.

## Map

Find each kind from the code, not from the README. One row per item, or per group of items that share the same protection.

| Kind | Where to look | Note to write |
|---|---|---|
| entry_point | Route tables, handlers, queue consumers, scheduled jobs, command-line entry, webhooks, upload and import, real-time channels, GraphQL or RPC schema, deep links | What it accepts, and what protects it |
| trust_boundary | Proxy to application, application to worker, service to service, tenant to tenant, plugin to host, application to language model | What is trusted on each side, and why |
| data_store | Database, cache, object storage, search index, local files | Most sensitive data in it, and who can write |
| authentication | Login, session, token check, middleware registration | Which routes it covers, and which it skips |
| secret_handling | Where keys are loaded, defaults, rotation | What happens when missing |
| dependency | Manifests, install scripts, base images, pipeline steps | Pinned or movable |
| configuration | Server settings, container, infrastructure, feature switches | Default value and which environment |

Exposure is one of `anonymous`, `authenticated`, `privileged`, `internal`, `local`, `unknown`. If you cannot establish it, write `unknown` and treat it as anonymous while reading.

Write `surface.json` in the work folder:

```json
{
  "hardening_pass": false,
  "entries": [
    {"kind": "entry_point", "name": "Product search", "file": "app/catalog.py", "line": 17,
     "exposure": "anonymous", "note": "Query text from the q parameter, no login"}
  ]
}
```

If there is really nothing to map, leave `entries` empty and add `"none_because": "reason"`. An empty map without a reason is rejected.

Then order the work: anonymous entry points that change state or reach a sensitive sink first, then authenticated ones that take identifiers, then internal ones.

If the repository has a threat model or architecture note, use it to understand intent. It does not prove that a control exists; the code does.

## Hardening pass

Needed for `deep`, useful before a release. It asks a different question: what does the default set-up expose that default use never needs?

1. **Exposed but not needed.** For each entry point and listener that is on by default, name the default feature that uses it. If there is none, it is a candidate.
2. **Reachable too early.** Read the start-up and middleware order. List what runs before authentication, before the tenant is known, or before the state change that should gate it: body parsing, file upload, decompression, webhooks, error pages, health and metrics routes.
3. **Unsafe combinations.** List the settings that weaken a control. Take them in pairs and ask whether two that are each reasonable defeat a control together.

Record a result as a finding with `"kind": "hardening"`. It needs at least two evidence locations that form a trace: the line that enables or exposes it, and the line that shows it is reachable or that the control is missed. It goes to the challenger like any other finding. When a fix is made, add a regression test that fails if the exposure returns. When the three questions have been worked through, set `hardening_pass` to `true`, also when nothing was found.
