# Building the Meta plan

Read this after the brief to choose structure, objective, budget and test design. These assumptions date from 2026-12-30. For availability, account rules and changes to learning, check the current platform documentation. The finished shape is [plan-example.json](plan-example.json). Give every recommendation a reason, an assumption and the sign that would prove it wrong.

## 1. What is different here

Nobody on Facebook or Instagram is searching for you. The ad interrupts, so the picture and the first line decide who stops. The creative does most of the targeting; the settings do less than people expect. Expect to spend most of the effort on what to say and show.

## 2. Look after the account

An account can be restricted, and getting it back can take long or fail. Tell the user:

- **New account:** start with a small budget and check daily. There is no official warm-up recipe; the aim is to find billing, page or policy problems while little is at stake.
- **Payment:** a failed payment can interrupt delivery and unresolved billing issues can restrict or disable the account. Resolve any outstanding balance and confirm restored status before restarting. The owner should have a valid main and backup payment method.
- **Edits:** large budget jumps, switching off and on, and changing audience, creative or goal can restart learning. Make few changes, and write down when.
- **Rejected ads:** read the reason, correct it or appeal through the platform. Do not re-upload the same ad or open a new account to get around a decision. Trouble can spread from one ad to the ad account, the business and the personal profile behind it.
- **Access:** two people with full access and two-step login, so that one locked profile does not stop the business.

How strict each of these is changes over time: check the current platform documentation.

## 3. Measurement before spend

With a date and a name for each. [setup.md](setup.md) lists the events for a shop, enquiries and subscriptions, and a scheme for link tags.

1. The website sends a base event, then one event per step: view → cart or form start → checkout → purchase or lead.
2. A purchase carries the real value and currency, and matches the receipt.
3. If the site and a server both report the same purchase, it is counted once.
4. A test order appears in the platform's event tool, once, also after a refresh.
5. Every ad link carries campaign, ad set and ad tags, so the shop's own analytics can check the platform. No personal data in tags.
6. Consent requirements are met. People who refuse are not measured, so platform and shop will differ. Note the attribution setting and do not change it during a test.

If this is not in place, plan it first. A sales campaign without tested tracking learns from noise.

## 4. Objective

| The business wants | Objective | Watch out |
|---|---|---|
| Orders | Sales, optimised for purchases | If purchases are very rare, an earlier step gives more signal but a weaker link to money. Say so. The checker marks common names for such steps, such as add to cart, with a `check` |
| Enquiries | Leads, optimised for the lead | Check quality weekly: cheap leads are often poor leads |
| App use | App promotion | Judge by use after a week, not installs |
| People to know a local place | Awareness | Do not expect to see it in orders |
| Readers | Traffic, optimised for page views, not link clicks | Clicks are not customers |

Choose by the result you want to be judged on. The platform finds people who do what you ask for, and little more.

## 5. Audience

- **Start broad** within the real limits: where you deliver, legal age, language. It gives the system room, costs less to reach and leaves the choosing to the creative. This is a starting assumption, not a law: say what would disprove it.
- Add interests only for a reason you can state, and as a separate test.
- **Past visitors** deserve their own ad set only if there are enough of them, they agreed to it, and you have something different to say. Their results look better because they already knew you. Never use them as the standard for new customers.
- **Lookalikes** need a good, permitted customer list. A small or mixed list gives a poor copy.
- Leave existing customers out if the offer is for new ones.
- Housing, jobs, credit, politics and some other categories have special rules that limit targeting. The owner must declare them.

Name for each audience who they are, why, the assumption, and how much they know: unaware of the problem, aware of it, comparing solutions, or ready and waiting for a last answer. The message follows from that (see the creative guide).

## 6. Structure and budget

- Start with one campaign for one result and market. Separate objectives, currencies, service areas or binding budget boundaries. Add a set only if it changes who can see the ad or tests a distinct delivery hypothesis. Keep variations of the same proposition together. Avoid fragmenting identical broad audiences. Use the smaller number of complete tests at planning and target cost as a cautious ceiling. If zero fit, calculate a single baseline or stay in preparation.
- Fill in `days` and `conversion_delay_days`. The checker then shows budget, daily amount, evidence needed and decision day for each ad set **and each version inside the test**. Each version needs its own conversions (ten, by this skill's own rule). If the table says NO at the target cost, compare fewer versions, add money, or tell the owner beforehand that the test may end without an answer.
- With a campaign budget let delivery shift across sets only if efficiency matters more than equal exposure. In the plan leave each set's budget null in this case. The checker estimates an equal split of the remaining money. For fixed allocations, give each set its amount and use the campaign budget as their total. Do not enter the same budget twice in the interface. Equal caps alone cannot randomize an audience.
- Use automatic placements unless a placement cannot show the product or breaks a rule. State the reason if you limit them. Supply a vertical and a feed version either way.
- Do not start before a holiday or sale unless that is the point: prices and behaviour differ. Start on a day when someone can check the first 24 hours.
- Names you can read in the report: campaign `Goal_Product_Month`, ad set `Place_Audience`, ad `Angle_Hook_Format_v1`. A winner should be clear from its name.

### Build in the owner's interface

1. Campaign — select one objective, declare any special category, choose manual or automated shopping deliberately, select a budget level and disable unwanted automatic changes. Use `sales`, `leads`, `app_promotion`, `awareness`, `traffic` or `engagement` in a plan. Engagement is appropriate only when the intended result is engagement. Do not use a purchase target to score reach or clicks.
2. Ad set — confirm destination type, correct data source, performance goal, optimization event, attribution, dates, time zone and spend cap. Prefer volume bidding within a fixed cap while learning. Test a cost or value control only with mature comparable results, accurate values and a plan for underdelivery. Do not raise bids just to spend.
3. Audience — record `broad`, `interests`, `past_visitors`, `lookalike` or `customers`. For first-party audiences document `permission`, recency window and exclusions. Avoid overlap by excluding recent purchasers and separating warm visitors where permitted. Check which settings are hard controls and which are suggestions. Use `automatic` placements unless a documented `placements_reason` warrants limits.
4. Ad — select Page and profile, link each file to the intended placement, confirm the destination, button, tracking and tags. Review automated cropping, text options and enhancements. Disable changes that would invalidate proof or the test. Preview each placement silently and on a phone.
5. Save drafts. Have the owner verify policy status, test events, billing and offer availability. Record who can stop overspend and when the first check occurs. For a new account use a supervised small portion of the authorized cap, avoid abrupt increases and recalculate the funded window after that period.

**Practice calculation.** The initial two-set idea needs GBP 1,280 at planning cost and 1,260 at target. To model the narrower draft, use a working copy of the brief with `markets[0].channels.meta.test_groups` set to `1`. Keep `versions_per_group` at `2`. The calculator now shows GBP 640 at base, 630 at target and only 600 available, so it still blocks the plan. For a fundable baseline set versions to `1`, retain the size-guide ad only and remove `test` from the set. Recheck the plan. The two-ad example intentionally shows what an inconclusive test costs.

## 7. Testing

1. **One change at a time.** Test the opening first (first frame or first line), then the format, then the offer. Keep everything else identical.
2. **No more versions than the money can judge.** Two honest candidates beat eight starved ones.
3. **Write the rule before starting:** the question, the date, how much data, what you will do with each outcome, including "no clear answer".
4. Set a minimum of one full business week for this exercise, longer for a slower buying cycle. This is a planning choice. Then wait for sufficient mature results per variant plus the reporting delay. Significant changes can restart learning. Date each edit and begin a fresh observation window.
5. For a fair comparison, prefer a platform experiment if available with randomized non-overlapping exposure and fixed allocation. Otherwise treat delivery as observational. Report unequal spend, inconclusive results and confounders. A CTR difference alone never proves better purchase cost.

Use `test.changes` from `hook`, `primary_text`, `headline`, `description`, `format`, `seconds`, `shape`, `offer`, `landing_page`, `call_to_action` or `angle`. For a hook test the angle label describes the opening. Keep all subsequent copy, duration, visuals, audience and page fixed. An angle test is a message package and cannot isolate individual wording. Keep two to four versions at most as a planning preference. Plan evidence defaults to ten conversions per version. Copy any custom `conversions_per_group` into the plan. The checker uses the entire plan period, so use the calculator for shorter funding windows.

**Precommit the decision.** Require enough delivery on each version, a mature result within the business goal, acceptable customer quality and a meaningful improvement supported by the experiment. If tied or delivery was skewed, keep a baseline without claiming superiority. If both fail, diagnose before testing another opening. Hold at the cash cap regardless of sample size. See [pacing](pacing.md).

**Stop at once, without waiting for data:** page or checkout broken, tracking stopped, wrong price or claim in the ad, policy warning, spending above plan, or the agreed loss limit reached.

## 8. Check, then write it up

```sh
python3 -IB scripts/check_plan.py --plan references/plan-example.json --practice
```

**Proof for claims.** `proof` in the plan holds general facts as text, or an object that backs one claim:

```json
{"claim": "Collection in Bristol only", "proof": "Brief: restrictions"}
```

`claim` is the exact wording in the ad, and only that wording is cleared. The checker treats "only" in two ways: "collection only" limits the offer (`restriction`: check it matches the brief, then attach the source), while "the only bakery that ..." says nobody else does it (`exclusivity`: needs proof attached to that exact claim, or other words).

It checks text that will be cut off, field names it does not know (a misspelt field would otherwise be ignored; put remarks in `notes`), wording that needs proof or sounds personal, shapes and captions, tests that change two things, thin budgets and missing reasons. Fix everything marked `fix`, decide on everything marked `check`. It finds common traps by pattern; it is not a policy approval.
