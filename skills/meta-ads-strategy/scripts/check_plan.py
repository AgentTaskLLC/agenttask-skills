"""Check a drafted Meta ads plan before anyone builds it: text that will be cut off, wording that needs proof
or may break policy, picture shapes, silent viewing, tests that change two things at once, and budgets.
Finds mechanical problems only. Whether the plan is wise, true and allowed is for a person to judge."""
import argparse
import re
import sys
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ads_common import (ZERO, clean, copy_flags, early_step, field_flags, flag, items, money, norm, objects, output_for, plan_money,  # noqa: E402
                        practice_mode, read_json, read_limits, read_proof, report_flags, require, run, table, text_width, wants)

LIMITS = Path(__file__).resolve().parents[1] / "references/creative-limits.json"
OBJECTIVES = ("awareness", "traffic", "engagement", "leads", "app_promotion", "sales")
AUDIENCES = ("broad", "interests", "lookalike", "past_visitors", "customers")
ANGLES = ("pain", "aspiration", "trigger", "belief", "fear", "result", "comparison", "objection")
FORMATS = ("image", "video", "carousel")
TEST_FIELDS = ("hook", "primary_text", "headline", "description", "format", "offer", "landing_page", "call_to_action", "shape", "seconds")
KNOWN = {
    "plan": ("when_to_read", "version", "mode", "channel", "currency", "total_budget", "days", "conversion_delay_days", "target_cpa",
             "conversions_per_group", "proof", "campaigns", "recommendations"),
    "campaign": ("name", "objective", "optimise_for", "locations", "quality_check", "budget", "tracking_tested",
                 "restricted_category", "reason", "assumption", "ad_sets"),
    "ad_set": ("name", "budget", "placements", "placements_reason", "audience", "test", "ads", "reason", "assumption"),
    "audience": ("type", "who", "reason", "assumption", "permission", "recency", "exclusions"),
    "test": ("changes", "question", "decide_when", "decision_rule"),
    "ad": ("name", "angle", "hook", "proof", "primary_text", "benefit", "headline", "description", "offer", "landing_page",
           "call_to_action", "format", "seconds", "captions", "shapes", "file_sizes"),
    "recommendation": ("what", "reason", "assumption", "wrong_if"), "proof": ("claim", "proof"),
}
SENSITIVE = (r"overweight|obese|fat|depress\w*|anxi\w*|diabet\w*|disab\w*|sick|ill|pregnan\w*|infertil\w*|bald\w*|debts?|"
             r"broke|bankrupt\w*|unemployed|jobless|divorc\w*|single|lonely|gay|lesbian|transgender|muslim|christian|jewish|"
             r"hindu|atheist|immigrant|black|asian|latino|criminal record|addict\w*|alcoholic|old|elderly|over \d\d|poor")
PERSON = r"(?:m[uo]m|mother|dad|father|parent|person|man|woman)"
GROUPS = (r"(?:muslim|christian|jew|hindu|atheist|gay|lesbian|diabetic|immigrant|pensioner|divorcee|single (?:m[uo]m|mother|dad|"
          r"father|parent)|widow|veteran|addict)s?")
PERSONAL = re.compile(rf"\b(?:are|were) you (?:\w+ ){{0,2}}(?:{SENSITIVE})\b|\byou(?:'re| are) (?:\w+ )?(?:{SENSITIVE})\b|"
                      rf"\byour (?:\w+ )?(?:{SENSITIVE}|weight|illness|disease|religion|race|age|criminal|medical condition)\b|"
                      rf"\b(?:struggling|suffering|living) (?:with|from) (?:\w+ )?(?:{SENSITIVE})\b|"
                      r"\byou (?:\w+ )?(?:over|under|aged?) \d\d\b|\byou people\b|"
                      rf"\bas an? (?:\w+ )?(?:{SENSITIVE}) {PERSON}\b|"
                      rf"\b(?:for|hey|dear|calling all|attention) (?:{SENSITIVE}) {PERSON}s? (?:like|such as) you\b|"
                      rf"(?:^|[.!?]\s+)(?:hey |dear |calling all |attention )?{GROUPS}\s*[:,!?]|"
                      rf"\bas an? {GROUPS}\b|\bsingles near you\b", re.I)
# Results shown as a change in someone's body, looks or money: often restricted, always in need of proof.
CHANGE = re.compile(r"\bbefore\s?(?:-|\u2013|/|&|and|to)\s?after\b|"
                    r"\b(?:lose|lost|losing|drop|dropped|shed) (?:up to )?\d+\s?(?:kg|kilos?|lbs?|pounds?|stone|inches|cm)\b|"
                    r"\bfrom \S+(?: \w+)? to \S+(?: \w+)? in (?:just |only )?\d+ (?:days?|weeks?|months?)\b", re.I)


def check_ad(ad, where, limits, proof, flags):
    wants(ad, ("hook", "primary_text", "headline", "offer", "landing_page", "call_to_action", "proof"), where, flags)
    field_flags(ad, KNOWN["ad"], where, flags)
    require(ad.get("angle") in ANGLES, f"{where}: angle must be one of {', '.join(ANGLES)}.")
    require(ad.get("format") in FORMATS, f"{where}: format must be one of {', '.join(FORMATS)}.")
    for field in ("hook", "primary_text", "headline", "description", "offer", "call_to_action"):
        require(ad.get(field) is None or isinstance(ad[field], str), f"{where}: {field} must be text.")
    for field, limit in limits["visible_characters"].items():
        text = ad.get(field) or ""
        require(isinstance(text, str), f"{where}: {field} must be text.")
        size = text_width(text)
        if size > limit:
            flags.append(flag(where, "cut_off", f"{field} has {size} characters; about {limit} are visible before it is "
                                                "cut", "check"))
    benefit = ad.get("benefit")
    if isinstance(benefit, str) and benefit.strip():
        primary = ad.get("primary_text") or ""
        place = primary.find(benefit)
        if place < 0:
            flags.append(flag(where, "benefit", f"the benefit '{clean(benefit)}' is not in the primary text"))
        elif text_width(primary[:place + len(benefit)]) > limits["visible_characters"]["primary_text"]:
            flags.append(flag(where, "benefit", "the benefit comes after the point where the text is cut off"))
    else:
        flags.append(flag(where, "missing", "fill in 'benefit' with the words of the primary text that state it"))
    for field in ("hook", "primary_text", "headline", "description", "offer", "call_to_action"):
        text = ad.get(field) or ""
        flags.extend(copy_flags(text, f"{where} > {field}", proof))
        found = PERSONAL.search(text)
        if found:
            flags.append(flag(f"{where} > {field}", "personal", f"'{clean(found.group())}' suggests you know something private "
                              "about the viewer. Describe the product or situation instead"))
        found = CHANGE.search(text)
        if found:
            flags.append(flag(f"{where} > {field}", "before_after", f"'{clean(found.group())}' promises a before-and-after change. "
                              "Such claims are often restricted: check the current policy and the proof", "check"))
    shapes = items(ad, "shapes")
    if not shapes:
        flags.append(flag(where, "missing", "no picture shape given, for example 9:16"))
    suited, known = set(), [s for s in shapes if isinstance(s, str) and s in limits["shapes"]]
    for shape in shapes:
        if shape not in known:
            flags.append(flag(where, "shape", f"shape '{clean(shape)}' is not one of the planned ones: {', '.join(limits['shapes'])}"))
    for shape in known:
        suited |= set(limits["shapes"][shape]["suits"])
    sized = set()
    for size in items(ad, "file_sizes"):
        found = re.fullmatch(r"(\d{2,5})x(\d{2,5})", size) if isinstance(size, str) else None
        require(found, f"{where}: file_sizes look like \"1080x1920\".")
        wide, high = map(int, found.groups())
        match = [s for s in known if wide * int(s.split(":")[1]) == high * int(s.split(":")[0])]
        sized.update(match)
        if not match and len(known) == len(shapes):
            flags.append(flag(where, "shape", f"{size} is not any of the planned shapes"))
        elif match and wide < limits["shapes"][match[0]]["make_at_least"][0]:
            flags.append(flag(where, "shape", f"{size} is small for {match[0]} and may look soft", "check"))
    if len(known) == len(shapes):
        for shape in sorted(set(known) - sized):
            flags.append(flag(where, "resolution", f"give pixel dimensions in file_sizes for {shape}"))
    if shapes and not {"stories", "reels"} & suited:
        flags.append(flag(where, "placement", "no vertical version: full-screen placements will crop or pad it", "check"))
    if shapes and "feed" not in suited:
        flags.append(flag(where, "placement", "no feed version (4:5 or 1:1)", "check"))
    if ad["format"] == "video":
        seconds = ad.get("seconds")
        require(type(seconds) is int and seconds > 0, f"{where}: give the video length in whole seconds.")
        if ad.get("captions") is not True:
            flags.append(flag(where, "silent", "no captions: many people watch without sound"))
        if seconds > limits["house_rules"]["longest_video_seconds"]:
            flags.append(flag(where, "long", f"{seconds} seconds is long for a first test", "check"))


def check_test(ad_set, where, flags):
    """A test answers a question only if one thing differs."""
    test, ads = ad_set.get("test"), objects(ad_set, "ads")
    if len(ads) < 2:
        return
    if not isinstance(test, dict):
        flags.append(flag(where, "missing", "several ads but no 'test' saying what is compared"))
        return
    wants(test, ("question", "decide_when", "decision_rule"), f"{where} > test", flags)
    field_flags(test, KNOWN["test"], f"{where} > test", flags)
    variable = test.get("changes")
    require(variable in TEST_FIELDS + ("angle",), f"{where}: test.changes must be one of angle, {', '.join(TEST_FIELDS)}.")
    linked = {"format": {"format", "seconds"}, "angle": {"hook", "primary_text", "headline", "description"}}.get(variable, {variable})
    def value(ad, field):
        if field == "shape":
            # Unsupported shapes are already a fix. Do not turn one typo into a second error.
            return tuple(sorted(str(s) for s in ad.get("shapes", [])))
        return norm(str(ad.get(field, "")))
    different = {field for field in TEST_FIELDS if len({value(a, field) for a in ads}) > 1}
    if any(f["kind"] == "shape" and f["level"] == "fix" and f["where"].startswith(clean(where)) for f in flags):
        different.discard("shape")
    if not different & linked or (variable == "format" and "format" not in different):
        flags.append(flag(where, "test", f"the ads do not differ in {variable}, which is what the test is about"))
    elif len({tuple(value(ad, field) for field in sorted(linked)) for ad in ads}) < len(ads):
        flags.append(flag(where, "test", "two versions repeat the same test input"))
    if variable == "angle" and len({ad["angle"] for ad in ads}) < len(ads):
        flags.append(flag(where, "test", "each angle needs a different angle label and message"))
    extra = sorted(different - linked)
    if extra:
        flags.append(flag(where, "test", f"the test is about {variable}, but the ads also differ in {', '.join(extra)}; "
                                         "the result could not be explained"))


def share(where, name, budget, need, days, lag, assumed):
    """One share of the money against the evidence it must buy at the target cost."""
    daily = budget / days if days else None
    pace = int((need * days / budget).to_integral_value(rounding=ROUND_CEILING)) if need and daily else None
    return {"where": where, "what": name, "budget": budget, "per_day": daily, "needed_at_target": need,
            "enough_at_target": budget >= need if need else None, "days_needed": pace,
            "first_decision_day": pace + lag if pace and lag is not None else None, "equal_split_assumed": assumed}


def funding(name, sets, whole, target, days, lag, rules, currency, flags):
    """Budget and timing for each ad set and each ad compared inside it."""
    rows, given = [], [plan_money(s.get("budget"), name) for s in sets]
    open_sets = given.count(None)
    rest = max(whole - sum((g for g in given if g is not None), ZERO), ZERO) if whole is not None else None
    for entry, own in zip(sets, given):
        where, versions = f"{name} > {entry['name']}", len(objects(entry, "ads"))
        budget = own if own is not None else rest / open_sets if rest is not None else None
        if budget is None:
            continue
        need = target * rules["conversions_per_ad_set"] if target else None
        rows.append(share(where, "ad set", budget, need, days, lag, own is None))
        if versions < 2:
            continue
        each = target * rules["conversions_per_version"] if target else None
        row = share(where, f"each of {versions} test versions", budget / versions, each, days, lag, True)
        rows.append(row)
        if row["enough_at_target"] is False:
            flags.append(flag(where, "underfunded_test", f"the test is underfunded even at the target cost: each of {versions} "
                              f"versions gets about {money(row['budget'], currency)} and needs {money(each, currency)} for "
                              f"{rules['conversions_per_version']} conversions. Compare fewer versions, add money, or accept that "
                              "the test may give no answer", "check"))
    return rows


def show_funding(rows, currency, days, lag):
    lines = ["## Budget and timing", "", f"Over {days or '?'} days, plus {lag if lag is not None else '?'} days for late conversions. Money is split "
             "equally between versions, which is an assumption: the platform decides the real split.", ""]
    return lines + table(("Ad set", "Share", "Budget", "Per day", "Needs at target cost", "Enough?", "Judge on"), [
        (clean(r["where"], 100), r["what"], money(r["budget"], currency), money(r["per_day"], currency),
         money(r["needed_at_target"], currency), {True: "yes", False: "NO", None: "n/a"}[r["enough_at_target"]],
         f"day {r['first_decision_day']}" if r["first_decision_day"] else "n/a") for r in rows]) + [""]


def whole_number(plan, name, least):
    value = plan.get(name)
    require(value is None or (type(value) is int and value >= least), f"{name} must be a whole number of at least {least}.")
    return value


def check_ad_set(entry, where, limits, proof, target, flags):
    audience = entry.get("audience")
    require(isinstance(audience, dict) and audience.get("type") in AUDIENCES,
            f"{where}: audience.type must be one of {', '.join(AUDIENCES)}.")
    wants(audience, ("who", "reason", "assumption"), f"{where} > audience", flags)
    field_flags(audience, KNOWN["audience"], f"{where} > audience", flags)
    field_flags(entry, KNOWN["ad_set"], where, flags)
    if audience["type"] in ("past_visitors", "customers", "lookalike") and not audience.get("permission"):
        flags.append(flag(f"{where} > audience", "missing", "state on what consent or permission this audience is built"))
    if entry.get("placements") != "automatic":
        wants(entry, ("placements", "placements_reason"), where, flags)
    ads, names = objects(entry, "ads"), set()
    if not ads:
        flags.append(flag(where, "empty", "no ads drafted"))
    if len(ads) > limits["house_rules"]["ads_per_ad_set"]:
        flags.append(flag(where, "too_many", f"{len(ads)} ads share one budget; most will get too little to judge", "check"))
    for ad in ads:
        name = ad.get("name")
        require(isinstance(name, str) and name.strip(), f"{where}: every ad needs a name.")
        if norm(name) in names:
            flags.append(flag(where, "repeated", f"two ads are called '{clean(name)}'; results could not be told apart"))
        names.add(norm(name))
        check_ad(ad, f"{where} > {name}", limits, proof, flags)
    check_test(entry, where, flags)
    budget = plan_money(entry.get("budget"), where)
    need = limits["house_rules"]["conversions_per_ad_set"]
    if budget is not None and target and budget < target * need:
        flags.append(flag(where, "thin", f"the budget pays for about {int(budget / target)} conversions at target cost; "
                                         f"this skill plans for {need} before judging (its own rule)", "check"))
    return budget


def check(plan, limits):
    require(isinstance(plan, dict) and plan.get("channel") == "meta" and plan.get("version") == 1,
            "This is not a version 1 meta plan. See references/campaign-plan.md.")
    flags, planned, names, rows = [], ZERO, set(), []
    campaigns, currency = objects(plan, "campaigns"), str(plan.get("currency", ""))
    require(campaigns, "The plan has no campaigns.")
    field_flags(plan, KNOWN["plan"], "plan", flags)
    for entry in items(plan, "proof"):
        field_flags(entry, KNOWN["proof"], "proof", flags)
    proof = read_proof(plan)
    ceiling, target = plan_money(plan.get("total_budget"), "total_budget"), plan_money(plan.get("target_cpa"), "target_cpa")
    days, lag = whole_number(plan, "days", 1), whole_number(plan, "conversion_delay_days", 0)
    custom = whole_number(plan, "conversions_per_group", 1)
    if custom:
        limits = {**limits, "house_rules": {**limits["house_rules"], "conversions_per_version": custom,
                                           "conversions_per_ad_set": custom}}
    if not re.fullmatch("[A-Z]{3}", currency) or not ceiling:
        flags.append(flag("budget", "missing", "give a currency code and a positive total_budget for this channel"))
        currency = currency if re.fullmatch("[A-Z]{3}", currency) else ""  # never print an unchecked one
    if target == 0:
        flags.append(flag("plan", "target", "target_cpa must be positive"))
    for value, field in ((days, "days"), (lag, "conversion_delay_days"), (target, "target_cpa")):
        if value is None:
            flags.append(flag("plan", "missing", f"give '{field}', otherwise funding and timing of the test cannot be shown", "check"))
    for campaign in campaigns:
        name = campaign.get("name")
        require(isinstance(name, str) and name.strip(), "Every campaign needs a name.")
        if norm(name) in names:
            flags.append(flag(name, "repeated", "two campaigns have the same name"))
        names.add(norm(name))
        require(campaign.get("objective") in OBJECTIVES, f"{name}: objective must be one of {', '.join(OBJECTIVES)}.")
        wants(campaign, ("optimise_for", "locations", "quality_check", "reason", "assumption"), name, flags)
        field_flags(campaign, KNOWN["campaign"], name, flags)
        if campaign["objective"] in ("sales", "leads") and campaign.get("tracking_tested") is not True:
            flags.append(flag(name, "tracking", "this objective learns from conversions, but tracking is not marked as tested"))
        if campaign["objective"] in ("sales", "leads") and isinstance(campaign.get("optimise_for"), str) and early_step(campaign["optimise_for"]):
            flags.append(flag(name, "tracking", f"'{clean(campaign['optimise_for'])}' is a step before the sale or enquiry, not the result. Optimise for the order or lead. "
                                                "If those are too rare to learn from, say so in the reason and confirm it with the owner", "check"))
        if type(campaign.get("restricted_category")) is not bool:
            flags.append(flag(name, "missing", "say whether this is housing, jobs, credit, politics or another category "
                                               "with special rules (restricted_category true or false)"))
        elif campaign["restricted_category"]:
            flags.append(flag(name, "category", "special rules limit targeting here: confirm them before building", "check"))
        whole, sets = plan_money(campaign.get("budget"), name), objects(campaign, "ad_sets")
        if not sets:
            flags.append(flag(name, "empty", "no ad sets"))
        parts, set_names = [], set()
        for entry in sets:
            require(isinstance(entry.get("name"), str) and entry["name"].strip(), f"{name}: every ad set needs a name.")
            if norm(entry["name"]) in set_names:
                flags.append(flag(name, "repeated", f"two ad sets are called '{clean(entry['name'])}'"))
            set_names.add(norm(entry["name"]))
            parts.append(check_ad_set(entry, f"{name} > {entry['name']}", limits, proof, target, flags))
        given = [p for p in parts if p is not None]
        if whole is None and len(given) < max(len(sets), 1):
            flags.append(flag(name, "missing", "give a budget for the campaign or for every ad set"))
        if whole is not None and sum(given, ZERO) > whole:
            flags.append(flag(name, "over_budget", f"ad sets add up to {money(sum(given, ZERO), currency)}, more than the "
                                                   f"campaign's {money(whole, currency)}"))
        if whole is not None and not given and target and sets and \
                whole / len(sets) < target * limits["house_rules"]["conversions_per_ad_set"]:
            flags.append(flag(name, "thin", f"{len(sets)} ad sets share {money(whole, currency)}: too little each to judge", "check"))
        rows += funding(name, sets, whole, target, days, lag, limits["house_rules"], currency, flags)
        planned += whole if whole is not None else sum(given, Decimal(0))
    if ceiling is not None and planned > ceiling:
        flags.append(flag("budget", "over_budget", f"campaigns add up to {money(planned, currency)}, more than the "
                                                   f"{money(ceiling, currency)} total"))
    for index, entry in enumerate(objects(plan, "recommendations"), 1):
        wants(entry, ("what", "reason", "assumption", "wrong_if"), f"recommendation {index}", flags)
        field_flags(entry, KNOWN["recommendation"], f"recommendation {index}", flags)
    if not objects(plan, "recommendations"):
        flags.append(flag("plan", "missing", "no recommendations with reason, assumption and what would prove them wrong"))
    return flags, rows, show_funding(rows, currency, days, lag)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="Exit codes: 0 nothing to fix (points to check may remain), 1 something to "
                                            "fix, 2 the plan cannot be read.")
    parser.add_argument("--plan", required=True, help="Path to the plan JSON file")
    parser.add_argument("--limits", default=str(LIMITS), help="Another limits file, if the platform's limits changed")
    parser.add_argument("--practice", action="store_true", help="Treat the plan as fictional, whatever it says")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    output_for(args.format)
    limits, plan = read_limits(LIMITS, args.limits), read_json(args.plan)
    flags, rows, lines = check(plan, limits)
    return report_flags(flags, limits, args.format, practice_mode(plan, args.practice), lines, {"funding": [{**row, "where": clean(row["where"], 100)} for row in rows]})


if __name__ == "__main__":
    run(main)
