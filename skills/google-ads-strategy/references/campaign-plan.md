# Building the Google Search plan

Read this after confirming the brief and before drafting or rebuilding campaigns. These are planning assumptions from general knowledge, recorded 2026-12-30. For match behavior, eligibility, bidding and all asset limits, check the current platform documentation. The finished shape is [plan-example.json](plan-example.json). Give every recommendation a reason, an assumption and the sign that would prove it wrong.

## 1. How the money works

- As a mental model, combine bid × predicted engagement × relevance. This is not an auction formula. Eligibility, context, thresholds and expected asset impact can also change the result. An ad's position depends on the bid **and** on how likely people are to click, how well the ad matches the search and how good the page is. A more relevant ad can win the same place for less. Improve relevance before raising bids.
- Automatic bidding learns from recorded conversions. If those are wrong, it gets better at finding the wrong people. So tracking comes first.
- A keyword is what you ask for. A search term is what a person typed. You pay for search terms.

## 2. Tracking before spend

All of these, with a date and a name:

1. The main conversion is the step closest to money that happens often enough to count. Page views and "time on site" are never the main conversion. An early step, such as add to cart, begin checkout, a started form or a brochure download, gets a `check`: confirm with the owner that results are too rare to steer by, or name the order or enquiry. The checker knows common English names for such steps, not every one.
2. A test order or enquiry was recorded once, not twice, also after refreshing the thank-you page.
3. Orders carry their real value and currency. Phone calls or offline sales have an agreed way to be counted, or are named as a blind spot.
4. Consent requirements for the country are met. If customer details are sent to improve matching, see below.
5. Someone will compare platform conversions with the business's own list every week.

**Which conversions steer the bidding.** Let one conversion, or one per real goal, steer bidding: the paid order or the qualified enquiry. Record earlier steps, such as a basket or a brochure download, for observation only. If both an order and its basket steer, one customer counts twice and the system learns to collect baskets. Write in the plan which is which, and check it again after anyone adds a new conversion.

**Better matching.** The platform can match more sales to ads if the site also sends customer details, normally scrambled, such as an email address. It needs the customer's consent, a privacy notice that says so, and the owner's decision, with legal advice if unsure. Never handle those details yourself. Expect recorded conversions to rise when it starts, so do not compare the weeks before and after as if the ads had improved.

If any is missing, hold delivery and follow [the setup checks](setup.md).

## 3. Find the searches

Use owner-supplied or redacted copies of reviews, emails and sales calls; the words competitors use on their pages; the suggestions a search box offers; the business's own search console queries; and past search terms reports. Keep the source next to each one. The platform's keyword planner can add price and volume ranges; quote them as estimates with the date. Do not state volumes you have not seen.

Start a worksheet with phrase, verbatim source and date, market, intent, page, supporting evidence and status. Keep inferred variants in a separate column until validated. Pair a product noun with a job, qualifier or occasion. For example, “schedule repairs” from a sales call might lead to “repair scheduling software pricing” as a hypothesis. Compare actual query costs with organic search language before paying for estimates. Flag terms with ambiguous meanings for human review.

Sort each one.

| Intent | Sounds like | What to do |
|---|---|---|
| `buy` | order, book, price, near me, the product plus a place | Bid on it |
| `compare` | best, versus, alternative, reviews | Bid if budget remains after `buy`, with a page that compares honestly |
| `brand` | your own name | Separate campaign or report line. Bid only if others appear above you |
| `learn` | how to, what is, ideas | Write a page or article. Not paid clicks |
| `support` | login, opening hours, refund | Help page. Usually exclude |

## 4. Group them

One group = one need, one message, one page. Test: can one honest headline answer every keyword in the group? If not, split it. Signs that a group has become two: it needs two pages, two prices, or its search terms fall into two piles. A small budget wants few groups: use the number of groups the calculator says the money covers.

### Where the money lives

A campaign controls budget, bidding and serving boundaries. A group holds related keywords and ads. Split campaigns for different goals, economics, services, markets, languages or spend controls. Avoid cloning the same intent by device or match type when the data is thin. Use names such as `GB_EN_Search_New_Cakes` and `Birthday_Collection`. Apply local presence, language and schedule choices from [setup](setup.md).

Start with the strongest non-brand buying group. Reserve conversions needed × versions × planning CPA for each independently judged group, then check at target CPA too. If the available window is shorter than the funded period, divide that reserve by the fraction of days available. Do not assume groups can receive guaranteed shares from one campaign. Allocate remaining funds only where query evidence, capacity and margin justify the risk. Keep a reserve if they do not. Enter campaign totals as `budget`, convert each to daily spend over its actual days and check their sum against the channel cap.

| Campaign | When and how to test | What stops or reverses it |
|---|---|---|
| New demand | Core product and buying terms first. Exclude brand and any separately funded competitor names here | Service mismatch, poor lead quality or cost above the ceiling on mature conversions |
| Own name | Protect a contested name or measure incremental orders. Separate brand variants and common spellings. Estimate funding from observed eligible clicks × observed click cost and cap it independently | Compare total paid plus organic sales in matched locations or periods, holding promotions constant. If paid clicks just replace organic orders, reduce or end the test |
| Competitor | Only with spare learning funds, owner-approved loss cap, narrow company-name plus alternative queries, a fair comparison page and legal review. Exclude login, support and careers. Avoid trademarked copy or implied affiliation | Stop at the loss cap or a mature miss. Inspect switching objections and qualified customers separately. Competitors may respond |
| Comparison | Start only with documented proof, enough budget and a page addressing the decision | Route learning queries to content. Withdraw if comparison clicks fail to produce qualified sales |

For each optional campaign, use the smaller of approved residual funds and its loss cap. If that cannot support the intended evidence, defer. In the practice plan two groups at 10 × GBP 31.50 need GBP 630 together. The example keeps the entire GBP 900 in the buying campaign, an average GBP 30 daily. A notional GBP 15 per group per day is a forecast. No separate campaign is funded.

## 5. Match types

| Situation | Start with |
|---|---|
| No conversion record, or a budget for one or two groups | Exact and phrase |
| Steady conversions, clean search terms for a month | Widen the best groups with phrase |
| Good tracking, a solid conversion record, someone reviewing search terms weekly, money that can be lost | One bounded broad match test beside the original |

All three match by meaning to some degree, so exact is not literal. Say what would end a wider test: cost per conversion above target after enough data, or a clear rise in unrelated searches.

## 6. Negatives before launch

Go through these categories, in every language customers use. The word lists in [negative-themes.json](negative-themes.json) are a starting point.

1. Job seekers. 2. People who want to learn or do it themselves. 3. Looking for free, open-source or pirated versions. 4. Definitions and homework. 5. Existing customers who need help. 6. Second-hand. 7. Places you do not serve. 8. Things you do not sell that share a word with what you do. 9. Other meanings of your name. 10. Competitor names, only if you decided not to bid on them.

Rules that prevent costly mistakes:

- For each negative write the reason and one valuable search that must still get through (`must_not_block`). It may not be empty. Pick the one most at risk: a search you sell to that shares a word or a neighbour with the negative. The checker tests it against that negative and against every other negative that could apply: shared, campaign and group. A search stopped on every route is a `fix`; one that still has another campaign or group to show in is a `check`.
- Which plurals, misspellings and close forms a negative covers has changed over time: check the current platform rules. Until you have, list the forms you mean.
- `free` alone would block "gluten free cake" and "free delivery". Block the longer wording.
- Exact blocks only that search. Phrase blocks anything containing those words in that order. Broad blocks anything containing all the words in any order.
- Put a negative at group level if another group wants that search; in the shared list only if nobody ever does.

## 7. Bidding

| Evidence | Approach | Change when |
|---|---|---|
| Tracking not proven | Hold spend and test events | A new order is recorded exactly once |
| Tracking proven, few or no conversions | Maximise conversions with a fixed budget, no target | About 30 conversions in 30 days (this skill's own rule of thumb; check what the platform advises today) |
| Steady conversions | Target cost per conversion, set near the real recent cost, then lowered in small steps | Volume drops sharply: the target is too tight |
| Orders of very different value, values recorded correctly | Maximise value or target return | Compare the target with the calculator's ROAS, not with a benchmark |

Use `bidding.approach` values `maximise_clicks` or `manual_cpc` only for a monitored traffic experiment with tested measurement and a CPC ceiling from the calculator. Use `maximise_conversions` for action volume, `target_cpa` for a supported cost goal, `maximise_value` or `target_roas` for reliable order values. Set `values_tested` only after reconciling currency and revenue. Document the numerical bid or target and adjustment trigger. If recent costs exceed the sustainable ceiling, repair the economics first. A tight target can suppress delivery.

An average daily budget can be exceeded on single days. Tell the user to check the platform's current rule and to set a calendar reminder for the total.

## 8. Ads and assets

Draft at least 8 headlines and 3 descriptions per group. Each has a job, and each must make sense alone, because the platform combines them:

| Job | Headlines | Example |
|---|---|---|
| Echo the search | 2 | Birthday Cakes in Bristol |
| What is different, or who it is for | 2–3 | Pick Size, Flavour, Message |
| Proof that is on the page | 1–2 | See Prices Before You Order |
| Next step | 1–2 | Order Your Cake Online |

**Fixing positions.** Normally leave the headlines free, because fixing one removes many combinations. Fix a position only for text that must always show, such as a legal condition, or to stop a combination that would mislead. Then give that position two or three alternatives, and write the reason in the plan.

**What may appear together.** Test abbreviated displays as well as combinations of up to three headlines and two descriptions. Check the current platform documentation before relying on any position. Do not put a mandatory condition only in a slot that might be omitted. Look for a price beside "free", two next steps, a condition separated from its offer, or a claim that is only true for one product. If a pair fails, rewrite one of them, or fix both to the same position so that they never meet.

**Text and changes made by the platform.** The platform may offer to write extra headlines, take pictures or text from the site, choose another page, or apply its own recommendations. Before launch the owner decides on each: off for regulated products, exact claims or prices that change; otherwise only if someone reads the results weekly. Put in the build list: look through the campaign's and the account's automatic settings, note what is on, and check the change history every week. Names and places of these settings change: check the current platform documentation.

If two say the same thing, rewrite one. No invented deadlines, "best" or statistics without proof. Add sitelinks to different, useful pages, callouts for short facts, and structured snippets for lists. Use a call button only in staffed hours.

**Proof for claims.** `proof` in the plan holds general facts as text, or an object that backs one claim:

```json
{"claim": "Collection in Bristol only", "proof": "Brief: restrictions"}
```

`claim` is the exact wording in the ad, and only that wording is cleared. The checker treats "only" in two ways: "collection only" limits the offer (`restriction`: check it matches the brief, then attach the source), while "the only bakery that ..." says nobody else does it (`exclusivity`: needs proof attached to that exact claim, or other words).

Lengths are draft constraints from [ad-limits.json](ad-limits.json). Always check the current platform documentation and preview. The checker estimates wide characters at double width. For local updates, copy the data file, record the owner’s source and date, preserve its fields and use `--limits` with that file.

## 9. Check, then write it up

```sh
python3 -IB scripts/check_plan.py --plan references/plan-example.json --practice
```

It checks lengths, repeated wording, a `primary_conversion` that is missing, undecided ("TBD") or only counts visits ("Page view"; it knows common English wordings, so read others yourself), field names it does not know (a misspelt field would otherwise be ignored; put remarks in `notes`), negatives that block your own keywords, keywords in two groups, missing pages, bidding that is too early, budgets that do not add up, protected searches that some other negative stops, and recommendations without reasons. Fix everything marked `fix`, decide on everything marked `check`. It cannot tell whether a claim is true or a page is good.

Then turn the plan into the document described in SKILL.md, plus a build list the owner can follow in the platform's own interface: campaign → location and language → budget and bidding → ad groups and keywords → negatives → ads → assets → conversion check → review dates.
