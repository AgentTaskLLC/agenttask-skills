# Spending checks and stop decisions

Read this before committing a budget, at the first delivery check and at each review. The owner controls all changes. Features and billing rules vary by account. Always check the current platform documentation.

## Write the limits before launch

Use one line per campaign or shared budget. Record currency, billing time zone, the first and last spending dates, media cap after reserving fees and taxes, the owner's maximum tolerable loss, staff member on watch and next check. Include other campaigns drawing on the same cap. Ask what the owner can afford to lose, without suggesting an amount. Never treat a payment threshold as a spending limit.

Keep these three quantities separate.

- **Spend** is the money charged for delivery. Include pending charges once. Use an account or billing total, never the sum of overlapping exports.
- **Cash at risk** is spend and commitments less contribution already received from confirmed customers. Exclude speculative repeat sales. If orders cannot be matched, reserve for losing the whole spend.
- **Excess over target** is a diagnostic for mature results. For example, spend minus conversions × target CPA, floored at zero. It is neither a refund nor a guaranteed saving. Do not add overlapping action amounts.

## Check pace

Calculate the original daily average as cap ÷ spending days. At the close of each account day, compare cumulative spend with elapsed days × that average. A platform daily budget may allow uneven delivery. Use any available hard spending controls, an end date, notifications and a buffer for reporting delay. If the owner cannot absorb a possible overrun, hold delivery before the cap.

```sh
python3 -IB scripts/pace.py --currency GBP --budget 600 --days 30 --elapsed 10 --spent 210 --pending 10 --practice
```

Here 220 is committed against 200 planned. At the recorded pace, 210 ÷ 10 × 30 projects 630 before additional commitments. Only 380 remains for 20 days, so the owner should review delivery immediately. The suggested ceiling is the smaller of the original daily average and remaining funds ÷ days left. Round down to the account's billing increment. A zero ceiling means no further spend.

Use `--pending` only for amounts outside the recorded spend. Omit it only if none are outstanding. The tool assumes an even plan. For uneven promotions compare against the dated allocation and run it on the current block with that block's cap. If behind, check approvals, schedule, audience eligibility, bids and demand. Never rush to spend the difference. Exit 0 means on schedule or behind, 1 means ahead or stop, 2 means invalid inputs. It cannot see the loss limit, orders or actual account settings.

## Which action comes first?

| Situation | Owner's action | When to reconsider |
|---|---|---|
| Broken destination, purchase or tracking, wrong price, unsafe claim, account warning or runaway charges | Stop affected delivery immediately. Keep the error, timestamp and last working configuration | Correct the cause and pass a new end-to-end check |
| Spending period finished, cap committed, loss limit reached or no one available to monitor risk | End the test, reconcile charges and wait out the conversion delay | Only with a fresh decision and explicitly funded plan |
| No conversions on mature spend near three times the CPA ceiling | Investigate tracking, search or audience fit, page and payment. Hold further risk until explained | Zero results at three expected is about a 5% event under a simple independent count model. This is a diagnostic, never permission to spend that much. For ROAS use the review's value basis or wait for valid values |
| Valid tracking and persistent loss on mature data | Reduce or stop the losing segment. Change the first demonstrated weak step and define a new capped test | Reopen after the fix can be measured |
| Small sample, one bad day, unequal delivery or unresolved attribution | Keep the approved plan unchanged only while inside the limits | Close as inconclusive if time or money runs out |

## Calendar and scaling

Count the launch date as day one. For a 30-day practice plan starting 4 January 2027, spending ends 2 February. Five days for reporting make 7 February the final read. A result observed on day 24 can inform only the cohorts whose delay has elapsed. For decisions use the later of the preset minimum observation window and enough actual delivery per version, then allow the reporting delay. Prefer full comparable weeks. An unfunded decision day is a warning to redesign.

Apply the channel review guide's growth conditions first. Derive the largest affordable step from confirmed extra funds ÷ days left and fulfillment capacity. Start no higher than the smallest of that amount, the owner's accepted downside and the guide's cautious step. Record the old and new amounts, one change, date, control and reversal rule. Compare mature periods with the same weekdays. Divide extra spend by additional conversions for incremental CPA, or extra revenue by extra spend for incremental ROAS. If extra spend buys no additional results, roll back after the agreed window. If timing, mix or season changed, label the comparison inconclusive.
