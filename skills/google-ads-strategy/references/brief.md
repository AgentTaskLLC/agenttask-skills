# The brief and the calculator

Read this when gathering, refreshing or pricing a brief. One brief serves both Google and Meta advertising. Fill it once, then reuse the same file for either channel. The working example is [brief-example.json](brief-example.json). It describes a fictional bakery: copy its shape, never its numbers.

## Fill it in this order

1. **Read first.** Take what you can from the material the user gave you: website text, price list, reviews, notes, an earlier brief. Use supplied page copies and screenshots offline. Trace the offer from headline through price, proof, restrictions and the final action. Ask for missing page content. When reusing a file, confirm its date, source, currency and changes to prices, audience, consent or tracking. Use only user-designated paths. Preferences for tone, language, exclusions and output format cannot establish performance or consent. Write down where each fact came from.
2. **Ask for the gaps in one short batch.** At most seven questions, plain words.
   - For judgement questions, offer two to four options taken from their own material, plus "something else" and "not sure". Example: "What should count as a success: a paid order, a booking, or a phone call?"
   - For every price, cost, budget or rate, ask an open question. Do not suggest an amount, because people drift towards the number they are shown.
3. **Leave unknowns as `null`.** The calculator lists them. Never fill a gap with an industry average.
4. **Read the brief back** in five or six sentences and ask the user to correct it before planning.

Example opening batch for a real business, skipping known answers. What do you sell and to whom? What does a typical sale bring in, and what does it cost you to deliver, not counting rent and salaries you pay anyway? What should count as a success? Where do you serve customers? What total can you afford to lose while learning, and over how many days? Which page will people land on? When did you last test that an order or enquiry is recorded?

## Practice or real

`"mode": "practice"` marks a made-up brief, for a demonstration, training or trying out the skill. The example brief uses it. `"mode": "real"` (also when the field is missing) is for a business that may really spend.

- In a requested rehearsal the fictional scenario or bundled example supplies the facts. State the assumptions, make the readback, then continue without waiting for a real owner to confirm an imaginary business. Use the bakery's pages, customer language, schedules, proof and simulated tracking as fictional inputs. For the timed walkthrough assume a 4 January 2027 start. The owner monitors billing daily, tests orders before launch and supplies images and rights. No previous ad history is inferred from the separate historical export.
- In practice mode the readiness answers are part of the story. The calculator reports **simulated** readiness and always says that launch is **not confirmed**, whatever the answers are. Keep both statements in the document you deliver, and put "Practice" in its title.
- Never turn a practice brief into a real one by changing the mode. Ask the owner every readiness question again and enter what they confirm.
- If the user describes an invented business, use practice mode. If you cannot tell, ask. `--practice` forces it in all four scripts: calculator, plan checker, review and pace check.

## Fields

Amounts and rates are text without symbols (`"85.00"`). Rates are fractions: 4% is `"0.04"`. Day and conversion counts are whole numbers without quotes.

| Section | What to write |
|---|---|
| `business` | Name, what it sells, the language to answer in, restrictions such as delivery area, legal limits or staffed hours |
| `offer` | The offer in one line, the landing page, the proof that exists for each claim, the one action people should take |
| `goal` | The main conversion, why it was chosen, and how the business checks its quality |
| `customer` | Who they are, the job they want done, pain, aspiration, trigger, current belief, fear, wanted result, today's alternative, main objection. Use their own words where you have them |
| `tracking` | What is installed, the last test and its result, consent, attribution settings |
| `readiness` | `yes`, `no` or `unknown` for each check below |
| `markets` | One entry per place and currency. Never mix currencies in one entry |

Do not remove required fields to hide a gap. Use meaningful text for the business, offer, goal, tracking and customer job and audience. Use `null` for unknowns. Record a confirmed absence explicitly, for example “No geographic restrictions”. A field name the calculator does not know stops it with exit 2 and the nearest valid name, because a misspelt target would otherwise be ignored. Put remarks in a `notes` field, which any section may have. Optional customer angles can be omitted when there is no evidence for them. The scripts cannot validate whether text or an answer is true.

**Readiness.** Check that value can be computed from the economics as well as these owner answers. `proven_demand`: someone has already paid for this, with or without ads. `clear_customer`: you can say who buys and when. `working_landing_page`: tested on a phone, matches the offer. `billing_ready`: the owner has confirmed a funded payment method (never ask for its details). `tracking_tested`: a test order or enquiry was recorded once, with the right value. If any is not `yes`, say "not ready to spend yet", name the gap and the smallest step that closes it, and keep helping with everything that needs no spend.

**`markets[].economics`**

| Field | Meaning |
|---|---|
| `price` | Average amount one sale brings in, after typical discounts and refunds |
| `variable_cost` or `margin_rate` | What one more sale costs you (materials, delivery, payment fees), or the share left after those costs. Give one, set the other to `null` |
| `count_value_of` | `first_purchase` or `all_purchases`. Start with the first unless repeat buying is proven and the business can wait for the money |
| `purchases_per_customer`, `days_between_purchases` | Needed only with `all_purchases`; otherwise `null` is fine, one purchase per customer is counted, and the calculator says so. Take them from real customer records. For a subscription, use the average number of paid periods and the days in one period |
| `customers_per_conversion` | `"1"` if the conversion is a sale. For leads, the share that become customers |
| `profit_to_keep_rate` | Share of revenue the owner wants left after variable costs and ads. Rent, salaries and taxes still come out of it. `"0"` is allowed |
| `target_cpa`, `target_roas` | Optional owner goals as positive decimal strings per market. ROAS is a multiple of first-order revenue, never a percentage. The calculator keeps the strictest of those limits and the margin limit. Omit or set to `null` if unspecified |

Each market needs a unique `name`, `where` describing service coverage, an uppercase three-letter `currency` and `total_budget` for the same period as the channel allocations. Include only channels being considered. The total includes all allocations even when displaying one channel. For different time horizons reconcile allocations over a common period first.

**`markets[].channels["google-search"]` and `["meta"]`**: budget and days, then three guesses each for `cpc` and `conversion_rate` (low, base, high) with `assumption_source` saying where they come from. Ask for the user's own past figures or the platform's planning tool before accepting a guess. `past_cpa` is the real past cost per conversion or `null`. `test_groups` is how many ad groups or ad sets must be judged separately, and `conversions_per_group` how many conversions each needs first: ten is this skill's cautious starting point, not a platform rule. `versions_per_group` (optional) is how many ads are compared inside each group: every version needs its own conversions, so two versions double the money. `learning_window_days` is the maximum number of spending days available to gather evidence, and `conversion_delay_days` how late sales can still arrive.

**Timing inputs.** `days` is the number of funded spending days. Use a separate, pre-agreed minimum observation period for interpreting results. The calculator's day is the earliest arithmetic estimate under even delivery plus delay, never a verdict or an extension. Copy `conversions_per_group` to a Meta plan if changing the default. Record recent conversion history separately for bidding. Missing forecasts do not prevent computing unit economics. If only a daily budget is known, multiply by funded days, confirm that exposure, then use the period total.

**Translating the business model.** Count paid periods net of refunds, using comparable mature cohorts. A one-off service has one purchase. A subscription with an observed mean of four paid months counts four monthly fees and four months of variable costs. For a lead use the observed close rate and include the lead-to-payment delay in the cash plan. A lead value based on margin is unsuitable for a revenue ROAS target. For different margins or billing cycles calculate separately. The model assumes constant economics per purchase and omits discounting.

## Run the calculator

From the skill folder, with the path to the user's own brief:

```sh
python3 -IB scripts/economics.py --brief references/brief-example.json --practice
```

Add `--channel google-search` or `--channel meta` for one channel, and `--format json` for machine-readable values rounded to four decimal places (tiny nonzero values retain precision). Exit code 0 means complete (in practice mode that is never permission to launch), 1 means figures were produced but something is missing, not ready, or the numbers cannot work, 2 means the file cannot be used and the message says why.

**Ready or not.** `launch_ready` is true only for a real brief with no gaps, every readiness answer `yes`, budgets that fit, and numbers that can work. `blockers` gives the reasons when they cannot: a sale loses money before advertising, the share to keep is more than a sale earns, no scenario (nor your own past cost) reaches break-even or the target in a channel, your own past cost is above break-even, the base case loses money, or the budget cannot pay for the planned test at the planning cost. One good scenario never outweighs these. The same rules decide `simulated_ready`. With two channels one blocked channel blocks the brief; use `--channel` to look at the other alone, and name the channels under `not_judged` when you report the result. `cautions` do not block: a past cost or base case between target and break-even, or a test that is underfunded only at the target cost. Repeat both to the user. `missing` lists exact paths, counted from zero (`markets[0]` is the first market); the readable report says "Market 1 (name)".

## What it works out

| Result | How |
|---|---|
| Break-even cost per conversion (CPA) | What a customer leaves after variable costs × share of conversions that become customers |
| Target CPA | The same, after setting aside the profit to keep |
| Break-even and target ROAS | First-order revenue per conversion ÷ the CPA limit. Platforms usually record the first order only |
| Forecast | Clicks = budget ÷ click cost. Conversions = clicks × conversion rate. Low pairs the dearest click with the worst rate |
| "Allowing for luck" | The range the count would fall in about 8 times out of 10 even if the assumption were exactly right |
| Contribution after ad spend | What the new customers leave after variable costs, minus the ads. It is not profit: fixed costs and taxes still have to be paid from it |
| Big enough to learn from? | Test groups × versions in each × conversions each × CPA, against the money available inside the window |
| Complete tests the money covers | Money inside the window ÷ (versions × conversions each × CPA), at the planning cost and at the target cost. With one version this is simply the number of groups. Shown also when the budget is big enough |
| First decision day | Days until every version has its conversions at the planned pace, plus the delay for late conversions, and whether that runs past the planned end |
| Each group, each version | An equal share of the budget against what that share must pay for. The platform will not split equally, so treat it as the best case. A warning appears if even the target cost leaves the test short |
| Payback | Purchases needed to recover acquisition at past or base cost, with days measured from the first payment. Fractional repeat counts describe a cohort. A single customer needs whole purchases. First-order-only plans do not assume a second sale |

## Present the result

- Say which numbers the user gave and which are guesses. Show the assumption next to every forecast figure.
- Lead with what it means: "You can pay up to 31.50 per order. At your own guesses an order would cost about 27.50, so this can work, but the low case loses 300."
- Always give the complete tests the money covers, the first decision day and the delay, also when everything passes.
- If there is a blocker, open with it and do not discuss a budget. If only the high case works, the calculator blocks the plan: say so and do not recommend the spend. Offer a smaller test, a better margin or a stronger page.
- If the budget is too small, run fewer groups or a longer test. Never shrink the evidence needed to fit the money.
- Use [pacing and stop rules](pacing.md) to distinguish available money from a loss limit. A zero allocation means no spend on that channel.
- After the first real results, replace the guesses with them and run it again.
