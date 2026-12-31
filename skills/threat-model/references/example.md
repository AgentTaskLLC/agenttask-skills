# Worked example: a small orders API

The project is in [tests/fixtures/orders-api](../tests/fixtures/orders-api/README.md). It is synthetic and never run. Its finished model is [threat-model.json](../tests/fixtures/orders-api/threat-model.json) and the page people read is [THREAT-MODEL.md](../tests/fixtures/orders-api/THREAT-MODEL.md).

## 1. Read

`inventory` lists four routes, one database connection, one outside call, one query built from text and two public settings. Reading the routes shows customers, support staff and a payment provider. Following `list_orders` into `db.search_orders` shows the email filter joined into the SQL text.

An earlier hand-over note says staging is limited to the office. `deploy/staging.toml:3` says `public = true`. That becomes disagreement X-1, treated as public. The note was not confirmed in the interview, so it is marked `inherited`.

The folder listing shows four files in `orders`, and `sources_read` says four.

## 2. Draw

Four zones: internet, application, private data network, payment provider. Five flows, all crossing a boundary. The webhook is its own flow, because the provider calls back and anyone on the internet can try the same address.

## 3. Ask

A few of the answers:

| Element | Question | Answer |
|---|---|---|
| E-2 read an order | Information disclosure | T-2. Any customer could try other numbers. `orders/app.py:27` compares the owner, and a test covers it. Critical, **mitigated** |
| E-4 webhook | Spoofing | T-3. The signature is checked and tested. **Mitigated** |
| E-4 webhook | Tampering | T-4. The signature proves who sent the event, but nothing checks what it says. A refund event would mark the order paid. High, **open** |
| E-3 admin list | Tampering | T-1. SQL built from the filter. High, **open** |
| P-1 customer | Spoofing | T-6. Sessions expire, but no test or cookie settings were found. High, so **partial** |
| K-2 database | Information disclosure | T-11. Production limits clients. Staging has no database section, so condition C-2 is unknown there. Low likelihood is not allowed on an unknown, so medium. High, **partial** |
| D-4 to the provider | Tampering | Dismissed. HTTPS address with certificate checks left on |

M-1, M-2 and M-3 each cite a written test. Only M-2 has a test run on record, and the page shows the difference.

T-3 and T-4 show why one control should not be stretched over a neighbouring threat.

## 4. A change arrives

[add-export.diff](../tests/fixtures/add-export.diff) adds `POST /orders/export` and edits `read_order`. From the skill folder:

```text
python3 -IB scripts/check_model.py change --model tests/fixtures/orders-api/threat-model.json --project tests/fixtures/orders-api --diff tests/fixtures/add-export.diff
```

| Found by | Result |
|---|---|
| Script | New route at line 39 with no check beside it. New outbound call at line 42 |
| Script | The ownership comparison at line 27 was removed. M-1 has no evidence, so T-2 falls from mitigated to open |
| Reading | The caller chooses the callback address. Rows can be sent anywhere, and the service can be made to call internal addresses |
| Reading | The export calls `search_orders`, so the SQL weakness in T-1 no longer needs a support session. Its likelihood goes from medium to high, its rating to critical |

The model update:

- **Adds** E-5 (the route), K-4 (the callback address, on the internet), D-6 (the export flow), T-12 "Anyone can export every customer's orders" (CWE-306, critical) and T-13 "The export route calls addresses inside the private network" (CWE-918, critical).
- **Invalidates** M-1 and the mitigated status of T-2.
- **Makes worse** T-1.
- **No effect** on T-3 and T-5. Their cited lines moved and their code is the same.

After the update, `check` still asks about spoofing and repudiation for K-4 and about tampering and denial of service for D-6. Those need answers, or the callback goes away. The advice to the team is not to merge: restore the ownership check, require the support role on the export and return the file to the caller instead of posting it.

## 5. Findings arrive

[findings.json](../tests/fixtures/findings.json), judged for production:

| Finding | Result |
|---|---|
| F-1 SQL in the admin search | Linked to T-1. Its condition is met: `deploy/production.toml:3` |
| F-2 Database reachable without the API | **Not met** in production, because `deploy/production.toml:8` limits the network. **Not established** in staging, where nothing was found |
| F-3 Cross-site request on order creation | No threat covers it. The model missed this. Add it |
| F-4 Order read without an ownership check | Matches T-2, which is recorded as mitigated. Read the code. In the version the model describes, the check is there |
