"""Compare one campaign or channel with its approved spending cap in one currency.
Use complete days in the account time zone. This offline calculation cannot enforce a cap."""
import argparse
import re
import sys
from decimal import Decimal, ROUND_DOWN
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ads_common import PRACTICE, ZERO, money, plan_money, positive, require, run, table, to_json


def assess(args):
    require(0 <= args.elapsed <= args.days and args.days > 0,
            "Use positive --days and --elapsed from zero through that number of days.")
    require(re.fullmatch("[A-Z]{3}", args.currency), "Give a three-letter currency such as GBP.")
    spent, pending = plan_money(args.spent, "spent"), plan_money(args.pending, "pending")
    left = args.days - args.elapsed
    available = args.budget - spent - pending
    scheduled = args.budget * args.elapsed / args.days
    projected = spent * args.days / args.elapsed if args.elapsed else None
    # Never advise catching up by increasing spend. Reserve pending commitments once.
    allowance = min(args.budget / args.days, max(available, ZERO) / left) if left else ZERO
    if available <= 0 or not left:
        state, advice = "stop", "Stop further spend. The approved money or time has run out. Reconcile charges and wait for late results."
    elif spent + pending > scheduled:
        state, advice = "ahead", "Check commitments and lower the pace before more delivery. A daily average cannot enforce a cap."
    elif spent + pending < scheduled:
        state, advice = "behind", "Inspect delivery, eligibility and demand. Leave the unspent amount in reserve."
    else:
        state, advice = "on schedule", "Keep monitoring charges and the separate loss limit."
    return {"mode": "practice" if args.practice else "real", "currency": args.currency, "state": state,
            "budget": args.budget, "spent": spent, "pending": pending, "planned_to_date": scheduled,
            "projected_at_observed_pace": projected, "remaining": available, "days_left": left,
            "daily_ceiling": allowance.quantize(Decimal("0.01"), rounding=ROUND_DOWN), "advice": advice}


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Exit 0 on or behind schedule, 1 ahead or stop, 2 invalid input.")
    parser.add_argument("--currency", required=True, help="Three-letter currency code")
    parser.add_argument("--budget", type=positive, required=True, help="Approved total media spend for the period")
    parser.add_argument("--days", type=int, required=True, help="Number of spending days in the plan")
    parser.add_argument("--elapsed", type=int, required=True, help="Complete spending days so far")
    parser.add_argument("--spent", required=True, help="Spend recorded through those days")
    parser.add_argument("--pending", default="0", help="Additional committed costs outside recorded spend (default 0)")
    parser.add_argument("--practice", action="store_true", help="Label fictional inputs")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    data = assess(args)
    if data["mode"] == "practice":
        title = "# Budget pace (practice)\n\n" + PRACTICE
    else:
        title = "# Budget pace"
    if args.format == "json":
        print(to_json(data))
    else:
        rows = [(key.replace("_", " ").capitalize(), money(data[key], args.currency))
                for key in ("budget", "spent", "pending", "planned_to_date", "projected_at_observed_pace", "remaining", "daily_ceiling")]
        print("\n".join([title, "", f"**{data['state'].capitalize()}** {data['advice']}", ""] +
                        table(("Measure", "Amount"), rows) +
                        ["", f"{data['days_left']} spending days left. Projection uses recorded spend alone. "
                         "Daily ceiling rounds down to two decimals. Round down again to the billing unit."]))
    return int(data["state"] in ("stop", "ahead"))


if __name__ == "__main__":
    run(main)
