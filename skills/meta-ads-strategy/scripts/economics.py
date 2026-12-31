"""Work out what a conversion may cost, whether a budget is big enough to learn from, and a low, base
and high forecast. Reads one brief file and prints the answer with every assumption beside it.
Planning arithmetic only: nothing here is a prediction, and nothing is sent anywhere."""
import argparse
import re
import sys
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ads_common import (PRACTICE, clean, early_step, known_only, mask, masked, money, over, percent, plain, shorten,  # noqa: E402
                        output_for, practice_mode, read_json, require, run, table, times, to_json)

CHANNELS = {"google-search": "Google Search", "meta": "Meta (Facebook and Instagram)"}
SECTIONS = ("business", "offer", "goal", "customer", "tracking", "readiness", "markets")
REQUIRED_TEXT = {
    "business": ("name", "sells", "language", "restrictions"),
    "offer": ("summary", "landing_page", "one_action"),
    "goal": ("main_conversion", "why", "quality_check"),
    "customer": ("who", "job"),
    "tracking": ("installed", "last_test", "consent", "attribution"),
}
KNOWN = {
    "brief": ("version", "when_to_read", "mode", *SECTIONS),
    "business": REQUIRED_TEXT["business"], "goal": REQUIRED_TEXT["goal"], "tracking": REQUIRED_TEXT["tracking"],
    "offer": (*REQUIRED_TEXT["offer"], "proof"),
    "customer": (*REQUIRED_TEXT["customer"], "pain", "aspiration", "trigger", "belief", "fear", "result", "alternative", "objection"),
    "market": ("name", "currency", "where", "total_budget", "economics", "channels"),
    "economics": ("price", "variable_cost", "margin_rate", "count_value_of", "purchases_per_customer", "days_between_purchases",
                  "customers_per_conversion", "profit_to_keep_rate", "target_cpa", "target_roas"),
    "channel": ("budget", "days", "cpc", "conversion_rate", "assumption_source", "past_cpa", "conversions_last_30_days", "test_groups",
                "versions_per_group", "conversions_per_group", "learning_window_days", "conversion_delay_days"),
}
READY = ("proven_demand", "clear_customer", "working_landing_page", "billing_ready", "tracking_tested")
PARTS = {"google-search": ("ad group", "ad version"), "meta": ("ad set", "test version")}
CASES = (("low", "high", "low"), ("base", "base", "base"), ("high", "low", "high"))


class Reader:
    """Read values from the brief. Unknown (null) is allowed and recorded; wrong is not."""

    def __init__(self, data, where, gaps):
        require(isinstance(data, dict), f"{where} must be an object. See references/brief.md.")
        self.data, self.where, self.gaps = data, where, gaps

    def get(self, name):
        value = self.data.get(name)
        if value is None:
            self.gaps.append(f"{self.where}.{name}")
        return value

    def amount(self, name, zero=False, fraction=False, optional=False):
        value = self.data.get(name) if optional else self.get(name)
        if value is None:
            return None
        where = f"{self.where}.{name}"
        require(isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,8})?", value),
                f"{where}: write the number as text without symbols, for example \"85.00\", or null if unknown.")
        value = Decimal(value)
        require(zero or value > 0, f"{where} must be above zero.")
        require(not fraction or value <= 1, f"{where} is a fraction: write 4% as \"0.04\".")
        return value

    def count(self, name, least=1, optional=False):
        value = self.data.get(name) if optional else self.get(name)
        require(value is None or (type(value) is int and least <= value <= 1_000_000),
                f"{self.where}.{name} must be a whole number of at least {least}, without quotes.")
        return value

    def choice(self, name, options):
        value = self.get(name)
        require(value is None or value in options, f"{self.where}.{name} must be one of: {', '.join(options)}.")
        return value

    def triple(self, name, fraction=False):
        value = self.get(name)
        if value is None:
            return None
        inner = Reader(value, f"{self.where}.{name}", self.gaps)
        known_only(value, ("low", "base", "high"), inner.where)
        numbers = [inner.amount(case, fraction=fraction) for case in ("low", "base", "high")]
        if None in numbers:
            return None
        require(numbers == sorted(numbers), f"{self.where}.{name}: low, base and high must be in rising order.")
        return dict(zip(("low", "base", "high"), numbers))


def ceiling(value):
    return int(value.to_integral_value(rounding=ROUND_CEILING))


def unit_economics(read):
    """What one conversion is worth to the business, before advertising."""
    price = read.amount("price")
    cost = read.amount("variable_cost", zero=True, optional=True)
    margin = read.amount("margin_rate", fraction=True, optional=True)
    require(cost is None or margin is None,
            f"{read.where}: give variable_cost or margin_rate, not both.")
    if cost is None and margin is None:
        read.gaps.append(f"{read.where}.variable_cost (or margin_rate)")
    basis = read.choice("count_value_of", ("first_purchase", "all_purchases"))
    repeat = basis == "all_purchases"  # only then does a second purchase enter any figure
    purchases = read.amount("purchases_per_customer", optional=not repeat)
    require(purchases is None or purchases >= 1, f"{read.where}.purchases_per_customer must be at least 1.")
    buys = read.amount("customers_per_conversion", fraction=True)
    keep = read.amount("profit_to_keep_rate", zero=True, fraction=True)
    cap = read.amount("target_cpa", optional=True)
    floor = read.amount("target_roas", optional=True)
    if None in (price, basis, buys, keep) or (repeat and purchases is None) or (cost is None and margin is None):
        return None
    per_sale = price - cost if cost is not None else price * margin
    counted = purchases if repeat else Decimal(1)
    if repeat:
        applied = f"{plain(purchases)} purchases per customer are counted, as the brief states."
    else:
        applied = "One purchase per customer is counted, because the brief counts the first purchase only. " + (
            f"The {plain(purchases)} purchases per customer in the brief are not used." if purchases else
            "Repeat purchases are unknown and add nothing here.")
    revenue, contribution = price * counted, per_sale * counted
    break_even = contribution * buys
    target = (contribution - revenue * keep) * buys
    reported = price * buys  # platforms normally record the first order only
    owner_limit = min((n for n in (cap, over(reported, floor)) if n is not None), default=None)
    margin_limit = target
    if owner_limit:
        target = min(target, owner_limit)
    return {"revenue_counted": revenue, "margin_limit": margin_limit, "owner_limit": owner_limit,
            "price": price, "contribution_per_sale": per_sale, "margin": per_sale / price, "purchases": counted,
            "contribution_counted": contribution, "customers_per_conversion": buys, "keep": keep,
            "value_basis": basis, "purchases_assumption": applied, "revenue_per_conversion": reported,
            "break_even_cpa": break_even if break_even > 0 else None, "target_cpa": target if target > 0 else None,
            "break_even_roas": over(reported, break_even) if break_even > 0 else None,
            "target_roas": over(reported, target) if target > 0 else None}


def forecast(unit, spend, cpc, rate):
    out = {}
    for name, cost_case, rate_case in CASES:
        price, chance = cpc[cost_case], rate[rate_case]
        clicks = spend / price
        conversions = clicks * chance
        cpa = price / chance
        out[name] = {"cpc": price, "conversion_rate": chance, "clicks": clicks, "conversions": conversions,
                     "cpa": cpa, "roughly_from": None, "roughly_to": None}
        if unit:
            out[name].update(customers=conversions * unit["customers_per_conversion"],
                             first_order_revenue=conversions * unit["revenue_per_conversion"],
                             roas=over(unit["revenue_per_conversion"], cpa),
                             contribution_after_ads=conversions * unit["contribution_counted"] *
                             unit["customers_per_conversion"] - spend,
                             within_target=bool(unit["target_cpa"] and cpa <= unit["target_cpa"]))
        out[name]["roughly_from"], out[name]["roughly_to"] = luck_range(conversions)
    return out


def luck_range(expected):
    """Even if the assumptions are right, the count will vary. Central 80% of a Poisson count."""
    if expected > 5000:
        spread = expected.sqrt() * Decimal("1.2816")
        return int(expected - spread), int(expected + spread)
    low = count = 0
    found_low = False
    chance = term = (-expected).exp()
    while True:
        if not found_low and chance >= Decimal("0.1"):
            low, found_low = count, True
        if chance >= Decimal("0.9"):
            return low, count
        count += 1
        term = term * expected / count
        chance += term


def funding(budget, plan_days, days, need, lag):
    """Can one share of the budget pay for its evidence inside the window, and when is it complete?"""
    pace = ceiling(need * plan_days / budget) if budget else None  # multiply first, so exact cases stay exact
    return {"money_needed": need, "enough": budget * days / plan_days >= need, "days_needed": pace,
            "first_decision_day": pace + lag if pace else None}


def learning(read, plan, unit, predicted):
    cells, needed = read.count("test_groups"), read.count("conversions_per_group")
    window, lag = read.count("learning_window_days"), read.count("conversion_delay_days", 0)
    versions = read.count("versions_per_group", optional=True)
    past = read.amount("past_cpa", optional=True)
    if None in (cells, needed, window, lag, plan["budget"], plan["days"]):
        return None
    if past:
        cpa, source = past, "your own past cost per conversion"
    elif predicted:
        cpa, source = predicted["base"]["cpa"], "the base-case assumption"
    elif unit and unit["target_cpa"]:
        cpa, source = unit["target_cpa"], "your target, which is a hope rather than evidence"
    else:
        return None
    budget, length, days = plan["budget"], plan["days"], min(window, plan["days"])
    available, each = budget * days / length, versions or 1
    target = unit["target_cpa"] if unit else None
    # A test is complete only when every version in every group has its own conversions.
    whole = funding(budget, length, days, cpa * needed * cells * each, lag)
    at_target = funding(budget, length, days, target * needed * cells * each, lag) if target else None

    def fits(cost, parts):
        return int(available / (cost * needed * parts)) if cost else None
    split = []
    for scope, parts in (("group", cells), ("version", cells * each)):
        if scope == "group" or each > 1:
            part = budget / parts
            split.append({"scope": scope, "count": parts, "budget": part, "daily": part / length,
                          "money_in_window": part * days / length, "conversions": needed,
                          "at_planning_cost": funding(part, length, days, cpa * needed, lag),
                          "at_target_cost": funding(part, length, days, target * needed, lag) if target else None})
    pace = whole["days_needed"]
    return {"cpa_used": cpa, "cpa_source": source, "test_groups": cells, "versions_per_group": versions,
            "conversions_per_group": needed, "days_counted": days, "money_in_window": available,
            "money_needed": whole["money_needed"], "enough": whole["enough"],
            "groups_affordable": fits(cpa, each), "groups_affordable_at_target": fits(target, each),
            "groups_affordable_one_version": fits(cpa, 1), "groups_affordable_one_version_at_target": fits(target, 1),
            "days_needed_at_this_pace": pace, "first_decision_day": whole["first_decision_day"],
            "first_decision_day_at_target": at_target["first_decision_day"] if at_target else None,
            "conversion_delay_days": lag, "days_past_plan": max(pace - length, 0) if pace else None, "split": split}


def payback(read, unit, cpa):
    """Days until the contribution from repeat purchases has repaid the cost of the customer."""
    if not unit or cpa is None:
        return None
    gap = read.count("days_between_purchases") if unit["purchases"] > 1 else 0
    earned = unit["contribution_per_sale"] * unit["customers_per_conversion"]
    if gap is None or earned <= 0:
        return None
    orders = ceiling(cpa / earned)
    return {"purchases_needed": orders, "days": (orders - 1) * gap if gap or orders == 1 else None,
            "recovered": cpa <= earned * unit["purchases"]}


def channel_result(name, data, unit, economics, where, gaps):
    read = Reader(data, where, gaps)
    known_only(data, KNOWN["channel"], where)
    budget, days = read.amount("budget", zero=True), read.count("days")
    plan = {"budget": budget, "days": days, "daily": over(budget, days)}
    cpc, rate = read.triple("cpc"), read.triple("conversion_rate", fraction=True)
    source = read.get("assumption_source")
    require(source is None or (isinstance(source, str) and source.strip()), f"{where}.assumption_source must be text.")
    predicted = forecast(unit, budget, cpc, rate) if None not in (budget, cpc, rate) else None
    past = read.amount("past_cpa", optional=True)
    result = {"channel": name, **plan, "assumption_source": source, "past_cpa": past, "forecast": predicted,
              "learning": learning(read, plan, unit, predicted)}
    if unit and unit["target_cpa"] and rate and cpc:
        result["highest_affordable_cpc"] = unit["target_cpa"] * rate["base"]
        result["conversion_rate_needed"] = cpc["base"] / unit["target_cpa"]
    cpa = past or (predicted["base"]["cpa"] if predicted else None)
    result["payback"] = payback(economics, unit, cpa)
    return result


def obstacles(market):
    """Reasons this market's numbers cannot work, and warnings that do not decide by themselves.

    The best evidence decides, not the best hope. A channel is blocked if no scenario reaches the limit, if its own
    past cost or its base case is above break-even, or if the budget cannot pay for the planned test."""
    unit, cur, place, blockers, cautions = market["unit"], market["currency"], market["market"], [], []
    if market["over_budget"]:
        blockers.append(f"{place}: the channels add up to {money(market['planned_budget'], cur)}, more than the "
                        f"{money(market['total_budget'], cur)} total.")
    if unit and unit["break_even_cpa"] is None:
        blockers.append(f"{place}: a sale loses money or earns nothing before any advertising. Fix price or cost first; no budget can help.")
    elif unit and unit["target_cpa"] is None:
        blockers.append(f"{place}: the share you want to keep is more than a sale earns. Lower that goal or raise the margin.")
    shared = len(blockers)  # reasons that stop every channel of this market
    for item in market["channels"]:
        where, study, before = f"{place}, {CHANNELS[item['channel']]}", item["learning"], len(blockers)
        item["blocked"] = bool(shared)
        if item["budget"] == 0:
            cautions.append(f"{where}: no budget is planned.")
            continue
        past, base = item["past_cpa"], item["forecast"]["base"]["cpa"] if item["forecast"] else None
        costs = [case["cpa"] for case in (item["forecast"] or {}).values()] + ([past] if past else [])
        if unit and unit["target_cpa"] and costs:
            best, limit, target = min(costs), unit["break_even_cpa"], unit["target_cpa"]
            if best > limit:
                blockers.append(f"{where}: every scenario loses money. The best one costs {money(best, cur)} per conversion and "
                                f"break-even is {money(limit, cur)}.")
            else:
                if best > target:
                    blockers.append(f"{where}: no scenario meets your target. The best one costs {money(best, cur)} per conversion "
                                    f"and the target is {money(target, cur)}.")
                if past and past > limit:
                    blockers.append(f"{where}: your own past cost, {money(past, cur)} per conversion, is above the {money(limit, cur)} "
                                    "break-even. It counts for more than any scenario. Find out what has changed since before spending again.")
                if base and base > limit:
                    blockers.append(f"{where}: the base case loses money, at {money(base, cur)} per conversion against a break-even of "
                                    f"{money(limit, cur)}. A better scenario does not justify the spend.")
            if past and target < past <= limit:
                cautions.append(f"{where}: your own past cost, {money(past, cur)} per conversion, is above the "
                                f"{money(target, cur)} target. Trust it more than the scenarios.")
            if base and target < base <= limit:
                cautions.append(f"{where}: the base case misses the target. Do not rely on the high case to justify spend.")
        if study and study["enough"] and study["groups_affordable_at_target"] is not None and \
                study["groups_affordable_at_target"] < study["test_groups"]:
            cautions.append(f"{where}: the test fits at the planning cost but is underfunded at the target cost.")
        if study and not study["enough"]:
            blockers.append(f"{where}: the budget is too small for the planned test, which needs {money(study['money_needed'], cur)} "
                            f"and has {money(study['money_in_window'], cur)}. Plan a smaller test or do not start.")
        item["blocked"] = bool(shared) or len(blockers) > before
    return blockers, cautions


def calculate(brief, only=None, practice=False):
    require(isinstance(brief, dict) and brief.get("version") == 2, "This is not a version 2 brief. See references/brief.md.")
    known_only(brief, KNOWN["brief"], "The brief")
    absent = [name for name in SECTIONS if name not in brief]
    require(not absent, "The brief has no section: " + ", ".join(absent) + ". See references/brief.md.")
    practice, gaps = practice_mode(brief, practice), []
    for name, required in REQUIRED_TEXT.items():
        section = brief[name]
        require(isinstance(section, dict), f"{name} must be an object.")
        known_only(section, KNOWN[name], name)
        for field in set(required) | (section.keys() - {"notes"}):
            value = section.get(field)
            if value is None or value == [] or value == {} or (isinstance(value, str) and not value.strip()):
                gaps.append(f"{name}.{field}")
            elif field in required:
                require(isinstance(value, str), f"{name}.{field} must be text or null.")
    ready = Reader(brief["readiness"], "readiness", gaps)
    known_only(brief["readiness"], READY, "readiness")
    answers = {name: ready.choice(name, ("yes", "no", "unknown")) for name in READY}
    not_ready = [name for name, value in answers.items() if value != "yes"]
    require(isinstance(brief["markets"], list) and brief["markets"], "Add at least one entry to markets.")
    markets, names, left_out = [], set(), []
    for index, entry in enumerate(brief["markets"]):
        where = f"markets[{index}]"
        read = Reader(entry, where, gaps)
        known_only(entry, KNOWN["market"], where)
        name, currency = read.get("name"), read.get("currency")
        require(isinstance(name, str) and name.strip() and name not in names, f"{where}.name must be text and unique.")
        names.add(name)
        if not isinstance(entry.get("where"), str) or not entry["where"].strip():
            gaps.append(f"{where}.where")
        require(isinstance(currency, str) and re.fullmatch("[A-Z]{3}", currency),
                f"{where}.currency must be a three-letter code such as GBP.")
        economics = Reader(entry.get("economics", {}), f"{where}.economics", gaps)
        known_only(economics.data, KNOWN["economics"], economics.where)
        unit = unit_economics(economics)
        channels = entry.get("channels")
        require(isinstance(channels, dict) and channels, f"{where}.channels needs google-search, meta or both.")
        unknown = set(channels) - set(CHANNELS)
        require(not unknown, f"{where}.channels: use only {' and '.join(CHANNELS)}.")
        limit = read.amount("total_budget", zero=True)
        budgets = [Reader(c, f"{where}.channels.{key}", gaps).amount("budget", zero=True)
                   for key, c in channels.items()]
        planned = sum(b for b in budgets if b is not None)
        chosen = {key: value for key, value in channels.items() if only in (None, key)}
        require(chosen, f"{where} has no {only} channel.")
        left_out += [f"{name}, {CHANNELS[key]}" for key in channels if key not in chosen]
        markets.append({"market": name, "currency": currency, "unit": unit, "total_budget": limit,
                        "planned_budget": planned, "over_budget": bool(limit is not None and planned > limit),
                        "channels": [channel_result(key, value, unit, economics, f"{where}.channels.{key}", gaps)
                                     for key, value in chosen.items()]})
    found = [obstacles(market) for market in markets]
    blockers, cautions = ([text for pair in found for text in pair[place]] for place in (0, 1))
    main = brief["goal"].get("main_conversion")
    if isinstance(main, str) and early_step(main):
        cautions.append(f"The main conversion '{clean(main)}' is a step before the sale or enquiry, not the result. Check that the figures below are for the result itself.")
    if all(c["budget"] == 0 for m in markets for c in m["channels"]):
        blockers.append("There is no budget for the selected channels. Keep this as a draft.")
    complete = not (not_ready or gaps or blockers)
    return {"mode": "practice" if practice else "real", "launch_ready": complete and not practice,
            "simulated_ready": complete if practice else None, "not_ready": not_ready,
            "not_judged": left_out, "blockers": blockers, "cautions": cautions, "missing": sorted(set(gaps)), "markets": markets}


def show_unit(unit, cur):
    if not unit:
        return ["The value of a sale cannot be worked out until the missing items below are filled in."]
    sale = "first purchase only" if unit["value_basis"] == "first_purchase" else "all expected purchases"
    lines = table(("Your numbers", ""), [
        ("Price per sale", money(unit["price"], cur)),
        ("Left after variable costs", f"{money(unit['contribution_per_sale'], cur)} ({percent(unit['margin'])})"),
        ("Revenue counted per customer", money(unit["revenue_counted"], cur)),
        ("Contribution counted per customer before ads", money(unit["contribution_counted"], cur)),
        ("Value counted", f"{sale}. {unit['purchases_assumption']}"), ("Conversions that become customers", percent(unit["customers_per_conversion"])),
        ("Share of revenue to keep after ads, before fixed costs and taxes", percent(unit["keep"]))])
    if unit["owner_limit"]:
        lines += [f"\nYour stated goal allows {money(unit['owner_limit'], cur)} per conversion. "
                  f"The margin allows {money(unit['margin_limit'], cur)}. The lower limit applies."]
    lines += [""] + table(("Limit", "Break-even", "Target"), [
        ("Most you can pay per conversion (CPA)", money(unit["break_even_cpa"], cur), money(unit["target_cpa"], cur)),
        ("Revenue needed per unit of ad spend (ROAS, first order)", times(unit["break_even_roas"]),
         times(unit["target_roas"]))])
    if unit["break_even_cpa"] is None:
        lines.append("\n**A sale loses money or earns nothing before any advertising.** Fix price or cost first; no budget can help.")
    elif unit["target_cpa"] is None:
        lines.append("\n**The share you want to keep is more than a sale earns.** Lower that goal or raise the margin.")
    if unit["value_basis"] == "all_purchases":
        lines.append("\nThese limits count repeat purchases that have not happened yet. Check that repeat rate "
                     "against real customers, and that you can wait for the money.")
    return lines


def show_learning(item, cur):
    """Always shown, also when the budget passes: what fits, when it can be judged, and what delays it."""
    study, (group, version) = item["learning"], PARTS[item["channel"]]
    if not study:
        return ["\n**Affordable groups and first decision day cannot be worked out** until the missing items below are filled in."]
    each = study["versions_per_group"] or 1
    lines = [f"\n**Is the budget big enough to learn from? {'Yes' if study['enough'] else 'No'}.** "
             f"{study['test_groups']} {group}(s) x " + (f"{each} {version}s x " if each > 1 else "") +
             f"{study['conversions_per_group']} conversions x "
             f"{money(study['cpa_used'], cur)} (from {study['cpa_source']}) needs "
             f"{money(study['money_needed'], cur)}. You have {money(study['money_in_window'], cur)} in "
             f"{study['days_counted']} days."]
    if study["enough"] and item["blocked"]:
        lines[0] += " This only counts conversions. It is no reason to spend: the plan is blocked for the reasons at the top."
    fit, at_target = study["groups_affordable"], study["groups_affordable_at_target"]
    day, late = study["first_decision_day"], study["days_past_plan"]
    by_target = study["first_decision_day_at_target"]
    if each > 1:
        lines[0] += (f" That pays for {fit} complete test(s) at the planning cost, each comparing {each} {version}s" +
                     (f". The first fair comparison is around day {day}." if study["enough"] and day else ". No funded comparison at this pace."))
    lines.append("")

    def costs(planning, wanted):
        return f"{planning} at the planning cost" + (f", {wanted} at the target cost" if wanted is not None else "")
    if each > 1:
        single = costs(study["groups_affordable_one_version"], study["groups_affordable_one_version_at_target"])
        planned = [(f"Complete tests the money covers (one {group} with {each} {version}s)", costs(fit, at_target)),
                   (f"{group.capitalize()}s planned", f"{study['test_groups']}, each comparing {each} {version}s"),
                   (f"{group.capitalize()}s covered with only one {version} each, so nothing is compared", single)]
    else:
        planned = [(f"{group.capitalize()}s planned", study["test_groups"]),
                   (f"{group.capitalize()}s the money covers", costs(fit, at_target))]
    lines += table(("Evidence and timing", ""), planned + [
        ("Spending days needed", study["days_needed_at_this_pace"] or "never at this pace"),
        ("Delay for late conversions", f"{study['conversion_delay_days']} days"),
        (("First fair decision" if study["enough"] else "Unfunded decision estimate") +
         (f" between {version}s" if each > 1 else ""),
         f"around day {day} at the planning cost" + (f", day {by_target} at the target cost" if by_target else "")
         if day else "none: there is no daily budget"),
        ("Against the planned end", "n/a" if late is None else f"{late} days of spending past the planned budget" if late else
         f"the spending needed fits inside the planned {item['days']} days")])
    if not study["enough"]:
        lines.append("\n**Unfunded dates are illustrations only.** Stop at the approved cap. Waiting alone buys no more conversions.")
        lines.append("\nTry fewer groups or versions. If one still cannot be judged, revise the plan before spending.")

    def cell(result):
        if not result:
            return "n/a", "n/a"
        return (f"{money(result['money_needed'], cur)}, {'enough' if result['enough'] else 'NOT ENOUGH'}",
                f"day {result['first_decision_day']}" if result["first_decision_day"] else "never")
    lines += ["", "Shared out equally, which is an assumption: the platform decides the real split.", ""]
    lines += table(("Each", "How many", "Budget", "Per day", "Needs at planning cost", "Judge on", "Needs at target cost", "Judge on"),
                   [(version if part["scope"] == "version" else f"{group}, its versions added together" if each > 1 else group, part["count"], money(part["budget"], cur),
                     money(part["daily"], cur), *cell(part["at_planning_cost"]), *cell(part["at_target_cost"]))
                    for part in study["split"]])
    short = [part for part in study["split"] if part["at_target_cost"] and not part["at_target_cost"]["enough"]]
    if short:
        part = short[-1]
        name = group if part["scope"] == "group" else version
        lines.append(f"\n**Warning: the test is underfunded even if every conversion costs only your target.** Each {name} has "
                     f"{money(part['money_in_window'], cur)} and needs {money(part['at_target_cost']['money_needed'], cur)} for "
                     f"{part['conversions']} conversions. Plan fewer {name}s or expect no clear answer.")
    if item["channel"] == "meta" and study["versions_per_group"] is None:
        lines.append("\n`versions_per_group` is not in the brief, so each ad set is counted as one ad. Add it if ads will be compared.")
    return lines


def show_channel(item, unit, cur):
    lines = [f"### {CHANNELS[item['channel']]}", ""]
    if item["daily"] is not None:
        lines.append(f"Planned: {money(item['budget'], cur)} over {item['days']} days, "
                     f"about {money(item['daily'], cur)} a day on average.")
    if item["forecast"]:
        cases = [item["forecast"][case] for case in ("low", "base", "high")]

        def row(title, key, show):
            return (title, *(show(case.get(key)) if key in case else "n/a" for case in cases))
        lines += ["", f"Assumed click costs and conversion rates come from: "
                      f"{clean(item['assumption_source'] or 'NOT STATED', 200)}", ""]
        lines += table(("If these assumptions hold", "Low", "Base", "High"), [
            row("Assumed cost per click", "cpc", lambda v: money(v, cur)),
            row("Assumed conversions per click", "conversion_rate", lambda v: percent(v, 2)),
            row("Clicks", "clicks", lambda v: plain(v, 0)), row("Conversions", "conversions", lambda v: plain(v, 1)),
            ("Conversions, allowing for luck", *(f"{c['roughly_from']} to {c['roughly_to']}" for c in cases)),
            row("Cost per conversion", "cpa", lambda v: money(v, cur)),
            row("New customers", "customers", lambda v: plain(v, 1)),
            row("First-order revenue", "first_order_revenue", lambda v: money(v, cur)),
            row("ROAS on first orders", "roas", times),
            row("Contribution after ad spend, before fixed costs and taxes", "contribution_after_ads", lambda v: money(v, cur)),
            row("Within target?", "within_target", lambda v: "yes" if v else "no")])
        if unit and unit["target_cpa"]:
            base = item["forecast"]["base"]
            lines.append(f"\nIn the base case a conversion costs {money(base['cpa'], cur)} against a target of "
                         f"{money(unit['target_cpa'], cur)}. To meet the target at the base click cost, "
                         f"{percent(item['conversion_rate_needed'], 2)} of clicks must convert; at the base rate, the "
                         f"most a click may cost is {money(item['highest_affordable_cpc'], cur)}.")
    lines += show_learning(item, cur)
    back = item["payback"]
    if back:
        timing = (f"about {back['days']} days after the first purchase" if back["days"] is not None
                  else "no payback from the first purchase")
        lines.append(f"\nPayback at past or base cost: {back['purchases_needed']} purchase(s) per acquired customer, {timing}. "
                     + ("Expected contribution covers acquisition across the cohort." if back["recovered"] else
                        "**Expected contribution does not cover acquisition.**"))
    return lines + [""]


def markdown(result):
    practice = result["mode"] == "practice"
    lines = ["# What the numbers allow" + (" (practice)" if practice else ""), ""]
    if practice:
        lines += [f"**{PRACTICE}**", ""]
    if result["blockers"]:
        lines += ["**Do not spend: as it stands, this plan cannot work.**", ""] + \
            [f"- {clean(text, 400)}" for text in result["blockers"]] + [""]
    if practice:
        state = "passes with the made-up answers" if result["simulated_ready"] else "does not pass"
        lines += table(("Readiness", "Status"), [
            ("Simulated", f"{state}" + (", open: " + ", ".join(n.replace("_", " ") for n in result["not_ready"])
                                        if result["not_ready"] else "")),
            ("Confirmed for launch", "NO. Fill in a brief with real, checked answers and set mode to \"real\"")]) + [""]
    elif result["not_ready"]:
        lines += ["**Not ready to spend yet.** Not confirmed: " +
                  ", ".join(name.replace("_", " ") for name in result["not_ready"]) + ".", ""]
    elif result["launch_ready"] or not result["blockers"]:
        lines += [("The readiness checks are all marked yes, as confirmed by whoever filled in the brief. A person still "
                   "decides whether to spend.") if result["launch_ready"] else
                  "**Not ready to spend yet.** The readiness checks are marked yes, but the brief has open points below.", ""]
    if result["not_judged"]:
        lines += [f"This covers one channel only. Not judged here: {clean('; '.join(result['not_judged']), 400)}.", ""]
    if result["cautions"]:
        lines += ["Before you decide:", ""] + [f"- {clean(text, 400)}" for text in result["cautions"]] + [""]
    for market in result["markets"]:
        cur = market["currency"]
        lines += [f"## {clean(market['market'])} ({cur})", ""] + show_unit(market["unit"], cur) + [""]
        if market["over_budget"]:
            lines += [f"**The channels add up to {money(market['planned_budget'], cur)}, more than the "
                      f"{money(market['total_budget'], cur)} total.**", ""]
        elif market["total_budget"] is not None:
            lines += [f"Total budget {money(market['total_budget'], cur)}; "
                      f"{money(market['total_budget'] - market['planned_budget'], cur)} not allocated.", ""]
        for item in market["channels"]:
            lines += show_channel(item, market["unit"], cur)
    def in_words(gap):
        """The JSON output keeps the exact path. People count from one."""
        found = re.match(r"markets\[(\d+)\]\.?", gap)
        if not found:
            return gap
        index = int(found.group(1))
        return f"Market {index + 1} ({shorten(mask(result['markets'][index]['market']), 60)}): {gap[found.end():]}"
    if result["missing"]:
        lines += ["## Missing from the brief", "", "Not guessed. Ask for these:"] + \
            [f"- {clean(in_words(gap), 200)}" for gap in result["missing"]] + [""]
    lines += ["## How to read this", "",
              "- Low pairs the dearest click with the lowest conversion rate; high pairs the cheapest with the best.",
              "- These are scenarios built from the assumptions above, not predictions and not platform estimates.",
              "- Fixed costs, tax and discounting are not included. Use prices and costs on the same tax basis."]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="Exit codes: 0 complete (in practice mode this never means ready to launch), 1 calculated but not ready: items are "
                                            "missing, a readiness check fails or the numbers cannot work, 2 the brief cannot be used.")
    parser.add_argument("--brief", required=True, help="Path to the brief JSON file")
    parser.add_argument("--channel", choices=CHANNELS, help="Show one channel only")
    parser.add_argument("--practice", action="store_true", help="Treat the brief as fictional, whatever it says")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    output_for(args.format)
    result = calculate(read_json(args.brief), args.channel, args.practice)
    print(to_json(masked(result)) if args.format == "json" else markdown(result))
    return int(not (result["launch_ready"] or result["simulated_ready"]))


if __name__ == "__main__":
    run(main)
