# Reviewing Google Ads exports

Read this for an existing account, a recurring check or a budget change. For export columns, asset ratings, auction reports and platform settings, check the current platform documentation. The thresholds below are working choices, independent of platform requirements.

## What to ask for

A period of full weeks, ending far enough back that late conversions are in. Ask for as many of these as exist. Each answers a different question:

| Report | Must have | Worth adding | Answers |
|---|---|---|---|
| Search terms | Search term, Cost, Impr., Clicks, Conversions | Campaign, Ad group, Added/Excluded, Conv. value | What did we pay for that we should not have? |
| Keywords | Keyword, Cost, Impr., Clicks, Conversions | Match type, Quality Score, Exp. CTR, Ad relevance, Landing page exp. | Which part of quality is weak? |
| Ad groups or campaigns | Ad group or Campaign, Cost, Impr., Clicks, Conversions | Search impr. share, Search lost IS (budget), Search lost IS (rank) | Where is there room to grow? |
| Assets | Asset, Performance | Asset type, Ad group, Impr. | Which texts are weak or repeated? |

In the account's reporting views select one market, network, primary outcome and currency. Set the same dates on each report, include the label columns and download the original CSV. Preserve totals. Avoid breakdowns that repeat spend against multiple outcomes. Include conversion value on every performance report used with a return goal. Leave out customer lists and anything with personal data.

## Run it

```sh
python3 -IB scripts/review_search.py --csv tests/data/search-terms.csv --target-cpa 31.50 --brand larch --protect "birthday cake" --practice
```

- `--csv` can be repeated for several reports. They show the same spend from different angles, so never add their totals.
- `--target-cpa` or `--target-roas`: take it from the calculator. Without one, the script compares with the file's own average and says so. Then "better than average" is not the same as "profitable". Equal results read "at the average" or "shares the best result". With `--brand`, that average leaves out searches for your own name, and the report says so.
- `--brand`: your name. Case, accents, a straight, curly or missing apostrophe (or a space in its place), words joined or split, and possessives are matched for you: `Joe's` also finds "joes", "joe’s" and "joe". The **last word** of the name is also matched in its simple plural: `Smith & Son` finds "smith & sons", and `Berry` finds "berries". Its simple singular is matched only in a name of **two or more words**: `Smith & Sons` finds "smith & son", but `Vans` does not find "van hire". Simple means -s, -es and -y/-ies; a singular needs at least three letters. Earlier words must be as you give them: `Sons & Smith` does not find "son & smith". If people also search for your one-word name in the singular, give that as its own `--brand`. Between two words, `&`, `+`, "and", "n", "'n'", "und" and "et" all count as the same sign, whichever you give. The search may also use "y" or "e", or leave the sign out: `Larch & Loaf` finds "larch and loaf", "larch n loaf", "larch 'n' loaf", "larch+loaf", "larch loaf" and "larchandloaf". For a name with fewer than six letters, such as `S & Y`, the form written as one word with "and" is left out, because it can be an ordinary word. Not matched: misspellings, abbreviations, irregular plurals ("loaves"), former names, other alphabets, letter variants in Arabic and Persian script (such as ا for إ, or ي for ی), and a Korean name joined to another word. Give each of these as its own `--brand`. A short or everyday name can match ordinary searches too: with `--brand Art`, "state of the art cake" counts as your brand. The report marks each such row "(brand)" and lists the first ten by spend under "Brand searches apart", so read that list. In scripts without spaces between words, such as Chinese, Japanese and Thai, a name joined to another word is not recognised: the report shows a **Check** and you must read those searches yourself. Searches for your name convert cheaply and hide problems elsewhere, so the review also shows the rest without them.
- `--protect`: words you do sell. A bakery that teaches classes should pass `--protect classes`. `--exclude-word` adds words you never want. `--language en,es` picks the word lists (en, es, de, fr). For other languages use `--language none` with repeated `--exclude-word` options and review wording manually.
- `--map 'conversions=Conversiones'` names a column with another title. Run `--help` for the field names.
- `--practice`: for a made-up export. It puts a practice label on the report, which the file alone cannot show. Always use it when the business is invented.
- Large exports: a search report of 20,000 rows takes some seconds, not minutes.
- `--by campaign`, `--hide-labels`, `--format json` change the level, hide names, or give every row.

Exit code 0 is a clean review, 1 means read the **Check** lines before trusting the conclusions (also when no conversion is recorded at all, or so many that they may be counted twice), 2 means the file cannot be used.

**What it copes with:** title lines above the header, total rows (each is named with its line, and one that does not match the sum of the rows is a **Check**, because it may be a real name), UTF-8 and UTF-16, comma, semicolon or tab, `1,234.50` and `1.234,50`, currency signs, `--`, `< 10%`. Rows it cannot read are left out and listed with their line number. It compares the rows with the export's own total. Google does not list every search, so the search terms report normally adds up to less than the campaign.

**What it refuses:** mixed currencies, numbers that could be read two ways, missing cost or click columns. Fix the export or give the option it names. Do not edit figures by hand.

Names can appear in suggested keywords and word patterns even with hidden labels. Redact the source before sharing. The JSON field `at_stake` is the spend involved for a diagnostic or opportunity, and estimated spend above the target for a proven cost or return miss. These are overlapping review priorities.

**Reading the rehearsal.** The example has a deliberately broken cost cell. Keep the flagged line out until re-exported. The larger total may include hidden queries or a different scope. Avoid extrapolating the visible terms to all spend. Use `--format json` to read all `files[].segments`, including searches below the default first page. Match each proposed exclusion against the live scope in the owner's export, update a draft plan and rerun the conflict check. Keep the word, reason, date and protected search. Share a campaign negative only if every route agrees.

## How it decides

- **Rates** are always total ÷ total. Averaging percentages would overweight tiny rows.
- **Spent, no result / misses target** with a target cost: given the spend, that few conversions would happen by luck at most 1 time in 20 if the segment really met the target. With no conversions at all, that means spending about three times the target cost.
- **With a target return** the caution is the same. The script takes the segment's own average value per conversion, works out how many conversions the target return would have needed, and calls a miss only if so few would happen by luck at most 1 time in 20. A segment without conversions is held to the file's average value. If only the order value is low, not the number of orders, it also waits for ten conversions, but when more than one order's allowance is at stake the row says "check" and appears in the actions with low confidence. One very large or small order can still move a return, and the export does not show single orders.
- **The amount in question** is the spend minus what the results allow: conversions × target cost, or revenue ÷ target return. It is never below zero, and the report prints the sum. Without conversions it is the whole spend.
- **Conversions without a value** cannot be judged by return: the script says "cannot judge" and asks for value tracking to be checked. If no conversion in the file has a value, the return is unknown, not zero.
- **Meets target:** at least 10 conversions (`--min-conversions`) and within target.
- **Everything else is "too little data" or "unproven".** That is an answer, not a gap to fill with opinion. When dozens of segments are judged, one or two will be flagged by luck alone, so look at the reason too.
- **The weak step** compares click price and conversion rate with all other rows added together. The segment's own rows are left out, and so are your brand searches if you gave `--brand`. Every clear loss is named, worst first. There is no outside benchmark.
- **Ties.** Segments whose result prints the same share first place. The report names them all and says what separated them, usually more conversions. That makes one better tested, not better.
- **Click-through rate** is clicks ÷ impressions (times shown).

## Search terms: one decision each

| Decision | Meaning | Before acting |
|---|---|---|
| promote | A stated business target, at least 3 conversions within it and not yet a keyword | Read it. Does it describe something you want to sell more of? |
| exclude | Never if the phrase would also stop a converting search, a brand search or your brand name in any report given. Otherwise either a word the owner gave with `--exclude-word`, or wording from the seed lists on a search that also spent enough without a conversion (the evidence floor below) | Confirm with the user. Check that the wording is not something they offer |
| check, "wording suggests …" | The wording points to job seekers, learners and so on. A list match means look at the search, not block it | Read it. Exclude only if the owner confirms that they never want it |
| check | Real money without enough results, or unwanted wording that did convert | If it is irrelevant, exclude it. If relevant, fix the ad or page |
| check, "reviews and comparisons" | Someone is comparing before buying. Never proposed as an exclusion | Is there an honest comparison or review page to send them to? If not, and the spend grows, stop paying for it |
| leave | Working already, or too little data | Look again next month |

**Evidence floor.** A match with [the seed lists](negative-themes.json) becomes a proposed exclusion only with a stated target, recorded conversions in the file, and a search that spent about three times the target cost with none (at most a 1 in 20 chance by luck). Below that it appears under "Look at searches whose wording suggests …", with low confidence, or medium if the group together passes the floor. High confidence needs a word the owner listed and spend above the floor.

**Conflict test.** Before a word is proposed as a phrase negative it is tested against every search and keyword in every `--csv`, also rows left out of the figures, and against each `--brand` name. If it would stop one that converted or one with your name, the script does not propose it. It says "Do not block …" and names the searches, report and lines. So give all reports and every misspelling of the brand in one run. Limits: it can only test searches that are in the files; it finds the brand only in the forms described under `--brand`; and it matches whole words. If a search you want holds a simple plural of the word, or a slightly longer word that starts with it, the action names that search and asks you to check the current platform rules first. Other close forms, such as irregular plurals and synonyms, are not looked for.

"Look at searches containing …" groups small searches that share a word. It finds waste that no single search shows. The word may describe something the business does offer: ask.

## Other reports

- **Quality components.** Expected click-through rate below average: headlines do not answer the search. Ad relevance: the keyword sits in the wrong group. Landing page: speed, mobile use, or the page does not deliver the promise. The score is a hint, not a goal. Skip it for keywords that do not earn.
- **Ad groups** with clicks are compared with the unweighted median conversion rate of at least three non-brand groups. Use a like-for-like account export. A gap can come from a change in device or geography. Compare terms by spend and whether the first screen repeats the promise before revising copy.
- **Asset ratings** compare your assets with each other. Replace one or two Low ones at a time and wait for new ratings. No rating yet means no verdict.

- **Auction comparison** (the report that names other advertisers). The script does not read it. Read it by hand, for one campaign at a time, over two equal periods:

| What you see | It may mean | Do |
|---|---|---|
| Your share of appearances fell, a new name rose, clicks got dearer | A new competitor bids on the same searches | Read their ad and page as a customer would. Sharpen the difference; do not simply bid more |
| Someone often shows together with you and above you | They win on bid or on relevance; the report does not say which | Look at your weak quality component first |
| Your share fell and nobody rose | Your budget, a setting or demand changed | Check budget, change history and lost impression share |
| Names that sell something else | Your keywords are too broad | Go through the search terms |

Read impression share as appearances out of eligible opportunities. Overlap describes how often another advertiser appeared when you did. Position-above rate uses auctions in which both appeared. Outranking can include auctions you appeared in alone. Check the underlying eligibility and compare the same device, market and query mix. The report cannot reveal spend, bids or profit. Overlap is not a reason to change anything while your cost per conversion is within target.

## Before suggesting more budget

The script uses 10% lost to budget as a screening threshold and favors new themes at 70% impression share. These are house choices. An upper bound such as “< 10%” cannot justify expansion. Rank loss that dominates budget loss calls for reviewing relevance, landing page and bidding first. Missing rank evidence calls for a new export.

All five must hold: CPA or return within target on enough mature data without brand searches; tracking matches the business's own orders; impressions are being lost to budget, not to rank; the business can handle more orders; the owner can afford it if the extra spend does worse. Then suggest one step, a review date and the figure that reverses it. This skill's own cautious pace, not a platform rule: raise the daily budget by 10 to 20%, change nothing else, and wait for both two full weeks and enough conversions to judge (ten, by default) plus the conversion delay. Judge the *extra* money: added cost ÷ added conversions, compared with the target. Averages hide a bad last step. If the extra conversions cost too much, go back one step. If the campaign already shows for most eligible searches, add new themes instead of raising bids.

## Comparing two periods

At first delivery check tracking, obvious mismatches and billing each day. Every week review mature terms by spend, add qualified new terms, apply only approved exclusions and save unchanged terms as leave. Review group quality, asset combinations and auctions over a longer comparable period after material changes. Follow [the stop rules](pacing.md) even between reviews.

Same length, same weekdays, both complete. Ask first what changed: price, offer, page, tracking, season, stock. If everything fell at once, suspect tracking or demand before the ads. Run the script on each file and compare cost per click and conversion rate separately: dearer clicks and weaker pages need different fixes. If impressions fall, inspect search demand, approvals, change history and losses to budget or rank. If clicks rise but sales do not, segment the search mix, verify the main conversion and test page speed, price, form and payment. Compare lead acceptance and refund rates before claiming cheaper acquisition. For a return target inspect order mix and incremental revenue as well as volume.
