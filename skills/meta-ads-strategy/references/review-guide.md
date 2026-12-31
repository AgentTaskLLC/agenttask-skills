# Reviewing Meta ads exports

Read this to request delivery data, diagnose performance, judge a test or decide whether to scale. For fields, attribution settings, placement names and features, check the current platform documentation. Numerical review thresholds are working choices.

## What to ask for

At **ad level**, four full weeks, **broken down by week**, ending long enough ago for late results to be in.

| Columns | Why |
|---|---|
| Campaign name, Ad set name, Ad name, Amount spent, Impressions | Needed |
| Reach, Link clicks | Frequency and a fair click-through rate |
| Purchases and Purchases conversion value, **or** Results and Result indicator | What was achieved |
| Landing page views, Checkouts initiated | Shows where people drop out |
| Objective or Result indicator | What each campaign is judged by. Without either there is no verdict, only a **Check**. For any goal but sales, Results is needed too: a column named after the goal, such as "Leads", is not read |
| Week (or Day), Attribution setting, Reporting starts, Reporting ends | Trends and like-for-like comparison |
| Campaign ID, Ad set ID, Ad ID | Proves which one is meant when names repeat |
| 3-second video plays, Video plays at 50%, Video plays at 100%, ThruPlays | For videos: a weak opening or a weak offer |

In the reporting view choose ads, select dates in the account time zone, customize columns, choose the time breakdown, then download the original CSV. Keep IDs as text. Export a separate placement breakdown if needed for diagnosis. Avoid summing it with the main report. Check whether refunded or new-customer sales are available in the business records.

Export as CSV, in one currency, with no age, gender or placement breakdown for the main review. Leave out customer lists.

## Run it

```sh
python3 -IB scripts/review_meta.py --csv tests/data/ads-weekly.csv --target-cpa 31.50 --result-type purchase --practice
```

- `--target-cpa` or `--target-roas`: take it from the calculator. Without one the script compares with the file's own average and says so. "Better than average" is not "profitable". Equal results read "at the average" or "shares the best result".
- `--previous OLDER.csv`: the period before, same length and columns, if there is no weekly breakdown.
- **Each campaign is judged by its own kind of result.** The script takes it from the Result indicator, then from the Objective (sales, leads, traffic, awareness, engagement, app). If the file has neither, a named campaign is read as a sales campaign only if it recorded at least five purchases and no other results, and, below ten purchases, did not pay over five times as much for each as the other campaigns. The five, ten and five times are this skill's own working choices. **That reading is a guess, so it never leads to a verdict or an action on their results.** Such a campaign is listed under "purchases (a guess)", its row reads "check the goal; if it is sales: …", the report asks what it was meant to bring, and the exit code is 1. Ask the owner. If every row was meant to sell, run again with `--result-type purchase`; otherwise export the Objective. A note says what each campaign was read as and why (`result_type_from` in the JSON). Without campaign names there is no guess at all. Anything else, such as one stray purchase or a campaign with none, reads "result type unknown, not judged" with its spend, and the exit code is 1. Kinds are never added together.
- `--target-cpa` or `--target-roas` then applies to purchases, or to the only kind in the file. With several kinds and no purchases it is not applied, and a **Check** says so. Give each kind its own with `--target-for lead=12.50`, repeatable. Name the kind as the report prints it. Without a target of its own, a kind is only compared with its own average. `lead`, `leads` and `actions:lead` are one kind; other lead indicators stay apart.
- `--result-type "..."`: review one kind only. In a file without a Result indicator it is your statement of what every result is; `--result-type purchase` then uses the Purchases column, or Results if there is no Purchases column. Needed if the Results column mixes kinds and the file has no campaign column.
- For a file of lead campaigns only, with both Purchases and Results, pass `--result-type` with the exact lead indicator. Without an indicator, objective or this option the script cannot know that leads were the goal. Verify that blank-type rows belong to this goal. Use qualified leads and a corresponding CPA ceiling. The checker omits purchase revenue and checkout steps for non-purchase Results. For a localized purchase indicator, use a dedicated Purchases column or explicitly map the verified purchase column.
- `--map 'purchases=Compras'` names a column with another title. Run `--help` for field names.
- `--practice`: for a made-up export. It puts a practice label on the report, which the file alone cannot show. Always use it when the business is invented.
- `--by ad_set`, `--hide-labels`, `--format json` change the level, hide names, or give every figure.

Exit code 0 is a clean review, 1 means read the **Check** lines before trusting the conclusions (also when no result is recorded at all, or so many that they may be counted twice), 2 means the file cannot be used.

**What it copes with:** the export's own summary row, ads without delivery, blank results, UTF-8 and UTF-16, comma, semicolon or tab, `1,234.50` and `1.234,50`, currency codes in the header. Blank results count as zero, because the export leaves them empty when nothing was recorded; if tracking was off, that zero is wrong.

**What it refuses or warns about:** mixed currencies, mixed kinds of result without campaign names, several attribution settings, dates such as 03/04/2026 that could be read two ways.

The JSON field `at_stake` is spend above target for supported misses, recent spend for a fatigue check, or the affected spend for an investigation or baseline. Amounts overlap. A baseline is considered after corrective actions.

## How it decides

- **Spent, no result / misses target:** given the spend, that few results would happen by luck at most 1 time in 20 if the ad really met the target. With no results at all, that means spending about three times the target cost.
- **With `--target-roas`** the caution is the same. The script takes the ad's own average value per result, works out how many results the target return would have needed, and calls a miss only if so few would happen by luck at most 1 time in 20. An ad without results is held to the file's average value. If only the order value is low, not the number of orders, it also waits for ten results, but when more than one order's allowance is at stake the ad reads "check order values" and appears in the actions with low confidence.
- **The amount in question** is the spend minus what the results allow: results × target cost, or revenue ÷ target return. It is never below zero, and the report prints the sum.
- **What the file covers** stands under the summary: dates, attribution setting, campaigns and ad sets with their IDs. Copy it into your document. If something is "not in the file", ask for it.
- **Reach** counts people, and one person appears in many rows. Added-up reach is labelled "not unique" and must never be quoted as a number of people. Use the export's own total line, if there is one, or export the whole period as one row.
- **Meets target:** at least 10 results (`--min-conversions`) and within target.
- **Everything else is "too little data" or "unproven".** Do not turn it into a verdict. When dozens of ads are judged, one or two will be flagged by luck alone.
- **CTR against the others** is tested inside one ad set only, where audience and budget are shared. "No clear difference" means exactly that.
- **The weak step** compares each step with all other rows of the file added together. The ad's own rows are left out, because they would hide its weakness. A step is named only if it is at least 15% worse and, for rates, the gap is more than luck. Every such step is listed, worst first: repeat them all, since repairing the last step helps little if most people leave before it. No outside benchmarks.
- **Results without a value** cannot be judged by return. If no result in the file has one, the return is unknown, not zero.
- **Ties.** Ads whose cost or return prints the same share first place. The report names them all and says what separated them, usually more results. That makes one better tested, not better.
- **Click-through rate** is link clicks ÷ impressions (times shown). It says nothing about page views or video plays.

## Read in this order

1. Confirm spend and period, outcome, source, time zone, conversion delay and attribution. Check flagged rows and compare paid orders, lead quality or refunds with business records. A large unexplained mismatch blocks a verdict.
2. Compare mature like-for-like segments. Cost per thousand impressions (CPM) equals spend × 1,000 ÷ impressions. Link click-through rate (CTR) equals link clicks ÷ impressions. For a consistent click funnel, CPA equals CPM ÷ (1,000 × CTR × conversions per click). This is an arithmetic decomposition. View credit or missing events can break a literal funnel interpretation.
3. Split the movement into impression price, response and on-site completion. Check whether the same shift appears across account campaigns and markets. Use owner-supplied platform status or change notices, promotion dates and seasonal history. A shared break calls for investigation before replacing ads.
4. Recheck the same audience and placement. A whole-file comparison can mix cold prospects with returning buyers. Compare creative only within the same set. Suppress a winner if names collide, IDs change, objectives differ or delivery was not comparable. A higher CTR may still bring worse customers.

## From symptom to action

| What the file shows | Likely cause | Do |
|---|---|---|
| Dear impressions, normal clicks and results | Season, competition, narrow audience | Compare other campaigns in the same weeks. Often: nothing yet |
| Low click-through rate | The opening does not stop people | New opening, same offer |
| Clicks, but few page views | Slow page, accidental taps, blocked measurement | Test the page on a phone |
| Page views, but few checkouts | Page does not match the ad; price surprise | Put the ad's promise and price at the top of the page |
| Checkouts, but few purchases | Broken or long checkout, delivery cost, lost tracking | Buy something yourself; compare with shop orders |
| Good clicks, no results at all | Curious people, not buyers; or tracking | Check tracking, then make the opening more specific |
| Everything fell in the same week | Season, sale elsewhere, tracking change | Find the shared cause before replacing ads |
| One ad takes nearly all the spend | Normal delivery behaviour | The others are untested, not beaten |

## Videos: opening or offer?

With the video columns, the script compares each video with the other videos in its ad set, as shares of all impressions (times shown).

| Reading | Do |
|---|---|
| weak opening | New first two seconds, same video after that |
| opening holds, few click | People watch and are not tempted: another benefit, proof or offer |
| watched and clicked | The ad does its job. Look at page, price and checkout |
| no clear weakness, nothing to compare with | No verdict. Do not turn a percentage into one |

An average watch time cannot be added up over rows, so the script ignores that column. Read it for one ad at a time, beside the length of the video.

## Tired ads

The script splits complete weeks into equal earlier and later groups, leaving an odd middle week out. Daily rows need at least two complete consecutive weeks. For separate files, confirm comparable dates, metric definitions, identities and breakdowns. If any are missing, treat a trend as provisional. Changing attribution or comparing different weekdays can create a false trend.

| Reading | Rule | Do |
|---|---|---|
| tiring | Frequency up 20% or more **and** click-through rate down 20% or more, beyond luck | Prepare a new opening now, switch when cost per result passes the target |
| response falling, frequency steady | Only response fell | Look for placement mix, season, a competing offer |
| seen more often, response holding | Only frequency rose | Leave it |
| too little delivery to compare | Under 1,000 impressions in one half | Wait |
| no earlier period | The ad started in the later half | Nothing to compare yet. Wait for a full period on each side |
| not shown in the later period | Rows exist but no delivery in the later half | Not a trend. Find out why it stopped |
| response steady, frequency unknown | Response held, but the export has no reach | Add the reach column before calling it fresh |

The 20% and 1,000 marks are this skill's own cautious settings. Frequency here divides total impressions by summed row reach. It is a reach-weighted row average, weekly only for weekly rows of a single ad. Do not report it as unique period frequency. If CPM holds while response weakens and frequency rises, prepare a replacement. If CPM alone jumps, examine auction or placement changes first. A dominant ad can starve alternatives. Rotate one controlled challenger and preserve the last good version. There is no frequency number that is bad by itself.

## Patience

Judge full weeks, not days. Wait for the first decision day from the calculator, including late results. Before blaming the ads, check the calendar, stock, price and page changes, and whether the shop's own orders moved too. Do not wait in an emergency: broken checkout, stopped tracking, policy warning, or the loss limit reached.

Use [the stop rules](pacing.md) daily. At each weekly review note what changed, spend still at risk and the next cohort that will mature. If one version received most of the spend, leave the rest unjudged and consider a properly funded split test.

**More budget** only if: results are within target on enough mature data; shop orders confirm them; new customers are among them, not only past visitors; frequency is not climbing; the business can deliver more. This skill's own cautious pace, not a platform rule: raise by 10 to 20%, change nothing else, then wait for a full week, enough results to judge and the delay for late ones. Large jumps can restart learning. Judge the *extra* money: added cost ÷ added results. For return targets compare extra mature revenue with extra spend. Name the figure that sends you back one step. The remaining cap, staffing and owner’s tolerable loss always take precedence.

Platform results follow its attribution rules. They can include people who would have bought anyway, and never prove the ad caused the sale. Do not add Meta's and Google's conversions together: both may claim the same order.
