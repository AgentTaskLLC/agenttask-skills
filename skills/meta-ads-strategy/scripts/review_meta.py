"""Review a Meta (Facebook and Instagram) ads export: cost, results, waste, creative comparison, and signs
that people have seen an ad too often. The script reads the CSV files you name, computes every figure
from their rows and prints a prioritised action list. It changes nothing."""
import argparse
import datetime
import re
import sys
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ads_common as ads  # noqa: E402
from ads_common import ZERO, money, percent, plain, require  # noqa: E402

ALIASES = {
    "campaign": ("Campaign name", "Campaign"), "ad_set": ("Ad set name", "Ad set", "Adset name"),
    "ad": ("Ad name", "Ad"), "spend": ("Amount spent", "Spend"), "impressions": ("Impressions",), "reach": ("Reach",),
    "link_clicks": ("Link clicks",), "all_clicks": ("Clicks (all)", "Clicks"),
    "landing_views": ("Landing page views", "Website landing page views"),
    "checkouts": ("Checkouts initiated", "Website checkouts initiated"),
    "purchases": ("Purchases", "Website purchases"), "results": ("Results",),
    "value": ("Purchases conversion value", "Purchase conversion value", "Website purchases conversion value"),
    "result_type": ("Result indicator", "Result type"), "attribution": ("Attribution setting",),
    "currency": ("Currency",), "account": ("Account ID", "Account name"),
    "day": ("Day", "Date"), "week": ("Week",), "month": ("Month",),
    "starts": ("Reporting starts",), "ends": ("Reporting ends",),
    "campaign_id": ("Campaign ID",), "ad_set_id": ("Ad set ID", "Adset ID"), "ad_id": ("Ad ID",),
    "plays_3s": ("3-second video plays", "Video plays (3 seconds)"), "plays_50": ("Video plays at 50%",),
    "plays_100": ("Video plays at 100%",), "thruplays": ("ThruPlays", "ThruPlay"),
}
COUNTS = ("impressions", "reach", "link_clicks", "all_clicks", "landing_views", "checkouts", "purchases",
          "plays_3s", "plays_50", "plays_100", "thruplays")
NUMERIC = ("spend", *COUNTS, "results", "value")
EMPTY_IS_ZERO = ("results", "purchases", "value", "link_clicks", "all_clicks", "landing_views", "checkouts", "spend")
LEVELS = ("ad", "ad_set", "campaign")
PARENTS = {"ad": ("campaign", "ad_set", "ad"), "ad_set": ("campaign", "ad_set"), "campaign": ("campaign",)}
NAMES = {"ad": "ad", "ad_set": "ad set", "campaign": "campaign"}
STAGES = (
    ("price of being shown (CPM)", "cpm", None, "compare the same weeks in other campaigns first: season, competition and "
                                                "a narrow audience all raise it"),
    ("clicks per impression (CTR)", "ctr", ("clicks", "impressions"), "test a new opening image or first line; the offer stays the same"),
    ("page views per click", "arrive", ("landing_views", "clicks"), "check that the page loads fast on a phone; many clicks never arrive"),
    ("checkouts per page view", "start", ("checkouts", "landing_views"), "check that the page repeats the ad's offer and price"),
    ("purchases per checkout", "finish", ("conversions", "checkouts"), "test the checkout yourself, and check that purchases are tracked"),
    ("results per page view", "land", ("conversions", "landing_views"), "check that the page repeats the ad's offer and price, then test the checkout"),
    ("results per click", "cvr", ("conversions", "clicks"), "check that the landing page delivers what the ad promised"))
DATES = ("%Y-%m-%d", "%b %d, %Y", "%B %d, %Y", "%d %b %Y", "%d %B %Y")


def funnel(rows, total_spend=None):
    return steps(ads.measure(rows, total_spend))


def steps(item):
    item["arrive"] = ads.over(item.get("landing_views"), item.get("clicks"))
    item["start"] = ads.over(item.get("checkouts"), item.get("landing_views"))
    item["finish"] = ads.over(item.get("conversions"), item.get("checkouts")) if item.get("checkouts") else None
    item["land"] = ads.over(item.get("conversions"), item.get("landing_views"))
    return item


def choose_columns(export, args):
    """Settle which clicks and which results are counted, and say so."""
    columns = export.columns
    clicks = "link_clicks" if "link_clicks" in columns else "all_clicks" if "all_clicks" in columns else None
    if clicks == "all_clicks":
        export.problems.append("only 'Clicks (all)' is present, which includes likes, profile taps and expands. Add "
                               "'Link clicks' for a fair click-through rate")
    if not clicks:
        export.problems.append("no click column, so click-through rate and results per click are missing")
    if "link_clicks" in columns and "all_clicks" in columns:
        export.notes.append("Click figures use Link clicks, not all clicks.")
    outcome = None
    if args.result_type:
        require("result_type" in columns and "results" in columns, "--result-type needs the Results and Result indicator columns.")
        outcome = "results"
    elif "purchases" in columns:
        outcome = "purchases"
        export.notes.append("Conversions are the Purchases column.")
    elif "results" in columns:
        outcome = "results"
        kinds = sorted({row["result_type"] for row in export.rows
                        if row.get("result_type") and ads.norm(row["result_type"]) not in ads.BLANKS})
        require(len(kinds) < 2, "The Results column mixes different kinds of result, which cannot be added up: " +
                ", ".join(ads.clean(k) for k in kinds) + ". Choose one with --result-type.")
        export.notes.append("Conversions are the Results column" + (f" ({ads.clean(kinds[0])})." if kinds else
                            ". The file does not say what a result is: confirm it is a sale or lead, not a click or view."))
    else:
        export.problems.append("no Purchases or Results column, so cost per result, waste and winners cannot be worked out")
    if args.result_type:
        wanted = ads.norm(args.result_type)
        require(wanted not in ads.BLANKS, "Give a non-empty --result-type, such as lead.")
        require(not any(r.get("results") and ads.norm(r["result_type"]) in ads.BLANKS for r in export.rows),
                "Some positive results have no result indicator. Label or separate them before filtering.")
        kept = [r for r in export.rows if ads.norm(r["result_type"]) in ads.BLANKS or wanted == ads.norm(r["result_type"])]
        require(any(ads.norm(r["result_type"]) == wanted for r in kept), "No row has that result type.")
        if len(kept) < len(export.rows):
            export.notes.append(f"Only rows with result type '{ads.clean(args.result_type)}' or none recorded are reviewed; "
                                f"{len(export.rows) - len(kept)} rows with other results are left out.")
        export.rows = kept
    for row in export.rows:
        row["clicks"] = row.get(clicks) if clicks else None
        row["conversions"] = row.get(outcome) if outcome else None
    kinds = {ads.norm(row["result_type"]) for row in export.rows if ads.norm(row.get("result_type", "")) not in ads.BLANKS}
    export.outcome = ("purchases",) if outcome == "purchases" or (outcome == "results" and kinds and
                       all("purchase" in kind for kind in kinds)) else (outcome, *sorted(kinds))
    export.clicks = clicks
    if export.outcome != ("purchases",):
        require(not args.target_roas, "--target-roas needs Purchases or a purchase result indicator with matching revenue.")
        for row in export.rows:
            row.pop("value", None)
            row.pop("checkouts", None)
        if "value" in columns or "checkouts" in columns:
            export.notes.append("Purchase value and checkout columns omitted. Confirm the result is a purchase before using them.")


def parse_day(text):
    first = text.split(" - ")[0].strip()
    for style in DATES:
        try:
            return datetime.datetime.strptime(first, style).date()
        except ValueError:
            pass
    return None


def periods(export):
    """Split a day or week breakdown into an earlier and a later half."""
    for field in ("day", "week", "month", "starts"):
        if field not in export.columns:
            continue
        found = {row[field] for row in export.rows if ads.norm(row[field]) not in ads.BLANKS}
        if len(found) < 2:
            continue
        dated = {text: parse_day(text) for text in found}
        if None in dated.values():
            export.problems.append(f"the dates in '{ALIASES[field][0]}' could not be read safely (day or month first?). Export "
                                   "them as 2026-11-30, or the check for tired ads is skipped")
            return None
        order = sorted(set(dated.values()))
        if len(order) < 2:
            continue
        if any(r[field] not in dated for r in export.rows):
            export.problems.append("some rows have no date. Supply complete periods before comparing fatigue")
            return None
        if field in ("day", "week"):
            length = 1 if field == "day" else 7
            if any((b - a).days != length for a, b in zip(order, order[1:])):
                export.problems.append("dates have gaps. Supply consecutive full weeks before comparing fatigue")
                return None
            if field == "week" and any(" - " in t and parse_day(t.split(" - ")[-1]) != d + datetime.timedelta(days=6)
                                       for t, d in dated.items()):
                export.problems.append("partial or unreadable week. Supply full weeks before comparing fatigue")
                return None
            if field == "day" and (len(order) < 14 or len(order) % 7):
                export.notes.append("Daily data needs at least two full weeks. Export whole weeks to check fatigue.")
                return None
        half = (len(order) // 14) * 7 if field == "day" else len(order) // 2
        early, late = set(order[:half]), set(order[-half:])
        rows = [r for r in export.rows if r[field] in dated]
        return ([r for r in rows if dated[r[field]] in early], [r for r in rows if dated[r[field]] in late],
                f"{half} {'reporting period' if field == 'starts' else field}(s) from {order[0]} against {half} from {order[-half]}")
    return None


def change(new, old):
    return new / old - 1 if new is not None and old else None


def signed(value):
    if value is None:
        return "n/a"
    points = int(ads.rounded(value * 100, 0))
    return f"{points:+d}%" if points else "no change"


NOT_COMPARED = ("too little delivery to compare", "missing click data", "no earlier period", "not shown in the later period")


def fatigue(key, early, late):
    """Tired ads: people see them more often AND respond less. One sign alone is not enough."""
    before, after = {}, {}
    for rows, store in ((early, before), (late, after)):
        for row in rows:
            store.setdefault(key(row), []).append(row)
    out = {}
    for name in sorted(after):
        old, new = funnel(before.get(name, [])), funnel(after[name])
        if not old.get("impressions") or not new["impressions"]:  # started or stopped in between: nothing to compare
            started = not old.get("impressions")
            if started and not new["impressions"]:
                continue
            out[name] = {"frequency_before": None if started else ads.over(old["impressions"], old.get("reach")),
                         "frequency_after": ads.over(new["impressions"], new.get("reach")) if started else None,
                         "ctr_before": old["ctr"], "ctr_after": new["ctr"], "cpm_change": None, "cpa_change": None, "ctr_change": None,
                         "reading": "no earlier period" if started else "not shown in the later period", "spend_after": new["spend"]}
            continue
        often_old, often_new = ads.over(old["impressions"], old.get("reach")), ads.over(new["impressions"], new.get("reach"))
        enough = min(old["impressions"], new["impressions"]) >= 1000
        rise, drop = change(often_new, often_old), change(new["ctr"], old["ctr"])
        fell = drop is not None and drop <= Decimal("-0.2") and ads.differs(old["clicks"], old["impressions"],
                                                                           new["clicks"], new["impressions"])
        rose = rise is not None and rise >= Decimal("0.2")
        if old["ctr"] is None or new["ctr"] is None:
            reading = "missing click data"
        elif not enough:
            reading = "too little delivery to compare"
        elif rose and fell:
            reading = "tiring"
        elif fell:
            reading = "response falling" + (", frequency steady" if rise is not None else ", frequency unknown")
        elif rose:
            reading = "seen more often, response holding"
        else:
            reading = "steady" if rise is not None else "response steady, frequency unknown"
        out[name] = {"frequency_before": often_old, "frequency_after": often_new, "ctr_before": old["ctr"],
                     "ctr_after": new["ctr"], "cpm_change": change(new["cpm"], old["cpm"]),
                     "cpa_change": change(new["cpa"], old["cpa"]), "ctr_change": drop, "reading": reading,
                     "spend_after": new["spend"]}
    return out


def parent_name(members, fields, many_campaigns, number, hide):
    """Name the ad set from its own columns. Never cut it out of an ad label, which leaves out repeated names."""
    row = members[0]["rows"][0]
    if hide:
        return f"group {number}"
    campaign = ads.clean(row["campaign"], 60) or "campaign without a name" if "campaign" in fields else ""
    if "ad_set" in fields:
        name = ads.clean(row["ad_set"], 60) or "ad set without a name"
        return f"{campaign} > {name}" if campaign and many_campaigns else name
    return f"campaign {campaign} (the file has no ad set names)" if campaign else "the whole file (it has no ad set names)"


def next_baseline(members, goal, name):
    """Which ad to test against. Ads with the same result are named together, with what separated them."""
    top = goal.leaders(members)
    if not top:
        return None
    shared, rule = [m["short"] for m in top["tied"]], "it falls out of target in the next comparable period"
    effect = "One new opening tested against a known ad shows what the change did."
    pick = top["pick"] or top["tied"][0]
    if len(shared) == 1:
        title, evidence = f"Use {pick['short']} in {name} as the baseline for the next test", pick["reason"] + "."
    elif top["pick"]:
        title = f"Use {pick['short']} in {name} as the baseline for the next test, although it only ties for best"
        evidence = (f"{', '.join(shared)} tie at {top['score']}. {pick['short']} is suggested only because it has "
                    f"{top['tie_broken_by']}, which makes it better tested, not better.")
    else:
        title = f"Choose {' or '.join(shared)} in {name} as the baseline for the next test"
        evidence = f"They tie at {top['score']} with {plain(pick['conversions'])} conversions each. Nothing in the file separates them."
    return ads.action(pick["spend"], title, evidence, effect, "Medium", rule)


def compare_creatives(segments, goal, currency, fields, hide):
    """Compare ads inside one ad set only: elsewhere the audience and budget differ too."""
    sets, lines, actions = {}, [], []
    many = "campaign" in fields and len({s["key"][0] for s in segments}) > 1
    for item in segments:
        sets.setdefault(item["key"][:-1], []).append(item)
    for number, members in enumerate(sets.values(), 1):
        if len(members) < 2:
            continue
        name = parent_name(members, fields, many, number, hide)
        spend = sum((m["spend"] for m in members), ZERO)
        members.sort(key=lambda m: -m["spend"])
        top = members[0]
        rows = []
        for item in members:
            rest = [m for m in members if m is not item]
            clicks_differ = item.get("clicks") is not None and ads.differs(
                item["clicks"], item["impressions"], sum((m["clicks"] for m in rest), ZERO),
                sum((m["impressions"] for m in rest), ZERO))
            rest_ctr = ads.over(sum(((m.get("clicks") or ZERO) for m in rest), ZERO), sum((m["impressions"] for m in rest), ZERO))
            item["ctr_reading"] = "no clear difference" if not clicks_differ else "higher" if item["ctr"] > rest_ctr else "lower"
            item["share_of_set"] = ads.over(item["spend"], spend)
            rows.append((item["short"], money(item["spend"], currency), percent(item["share_of_set"], 0), percent(item["ctr"], 2),
                         item["ctr_reading"], plain(item.get("conversions")), money(item["cpa"], currency), item["reading"]))
        lines += [f"**{name}**", ""] + ads.table(("Ad", "Spend", "Share", "CTR (per impression)", "CTR against the others", "Results",
                                                  "Cost per result", "Reading"), rows) + [""]
        others = [m for m in members[1:] if m["verdict"] == "thin"]
        if others and top["share_of_set"] and top["share_of_set"] >= Decimal("0.7"):
            actions.append(ads.action(spend - top["spend"], f"Do not judge the smaller ads in {name} yet",
                                      f"{top['short']} received {percent(top['share_of_set'], 0)} of the spend. "
                                      f"{len(others)} other ad(s) have too little data for a verdict.",
                                      "Avoids dropping an ad that was never really tested.", "High",
                                      "you run a test that gives each ad its own share of the budget"))
        baseline = next_baseline(members, goal, name) if goal.stated else None
        if baseline:
            actions.append(baseline)
    return lines, actions


def tired_actions(readings, segments, currency):
    actions = []
    names = {item["key"]: item["label"] for item in segments}
    judged = {name: r for name, r in readings.items() if r["reading"] not in NOT_COMPARED}
    falling = [name for name, r in judged.items() if r["reading"].startswith(("tiring", "response falling"))]
    if len(judged) >= 3 and len(falling) * 3 >= len(judged) * 2:
        spend = sum((readings[n]["spend_after"] for n in falling), ZERO)
        return [ads.action(spend, "Look for a shared cause before replacing any ad",
                           f"{len(falling)} of {len(judged)} ads lost response at the same time.",
                           "Season, a sale elsewhere, a tracking change or an audience used up explains this better than "
                           "several ads tiring in the same week.", "Medium", "only one or two ads are still falling next week")]
    for name in falling:
        r = readings[name]
        often = f"frequency {plain(r['frequency_before'])} to {plain(r['frequency_after'])}, " if r["frequency_after"] else ""
        evidence = (f"Between the two halves: {often}CTR {percent(r['ctr_before'], 2)} to {percent(r['ctr_after'], 2)}, "
                    f"cost per result {signed(r['cpa_change'])}, CPM {signed(r['cpm_change'])}.")
        if r["reading"] == "tiring":
            title = f"Prepare a replacement opening for {names[name]}"
            effect = "Keeps the offer alive while the audience gets something new. Prepare it before results collapse."
        else:
            title = f"Find out why fewer people click {names[name]}"
            effect = "Placement mix, season or a competing offer may be the cause; frequency does not show wear."
        actions.append(ads.action(r["spend_after"], title, evidence, effect, "Medium",
                                  "response recovers in the next comparable week"))
    return actions


def result_actions(segments, total, goal, currency, level):
    actions = []
    for item in segments:
        if item["low_value"]:
            actions.append(ads.low_value_action(item, goal, NAMES[level], total, currency))
        if not goal.stated or item["verdict"] not in ("waste", "loser"):
            continue
        rest = steps(ads.without(total, item))
        # Use the finest steps the file has, and never name the same loss twice.
        skip = {"cvr"} if item["arrive"] is not None else {"land"}
        if "checkouts" in total:
            skip.add("land")
        found = item["weak_steps"] = ads.weak_steps(item, rest, [s for s in STAGES if s[1] not in skip])
        excess, detail = goal.excess(item), ads.weak_text(found, rest, currency)
        actions.append(ads.action(excess, f"Rework or stop the {NAMES[level]} {item['label']}" +
                                  (f": {found[0]['advice']}" if found else ""),
                                  f"{money(item['spend'], currency)} spent, {item['reason']}.{detail}",
                                  ads.freed(excess, total, currency) + " " + goal.excess_basis(item), "Medium",
                                  "late results arrive, or your own orders show sales the platform missed"))
    return actions


def label_maker(fields, hide):
    def make(name, members):
        if hide:
            return f"line {members[0]['line']}" + (f" and {len(members) - 1} more" if len(members) > 1 else "")
        parts = [ads.clean(members[0][field], 60) for field in fields if members[0].get(field)]
        return " > ".join(parts)
    return make


def load(path, args, level):
    options = argparse.Namespace(**vars(args))
    options.labels, options.must = (level,), ()
    export = ads.Export(path, ALIASES, NUMERIC, COUNTS, ("spend", "impressions", level), options, EMPTY_IS_ZERO)
    export.reconcile()
    export.single("attribution", "attribution settings")
    export.single("account", "accounts")
    choose_columns(export, args)
    return export


def detail_level(path, args):
    """The most detailed label column present, unless the user chose one."""
    if args.by:
        return args.by
    for level in LEVELS:
        try:
            options = argparse.Namespace(**vars(args))
            options.labels, options.must = (level,), ()
            ads.Export(path, ALIASES, NUMERIC, COUNTS, ("spend", "impressions", level), options, EMPTY_IS_ZERO)
            return level
        except ads.Invalid as error:
            if level == LEVELS[-1] or "has no column for" not in str(error) and "No header row" not in str(error):
                raise


def period_text(export):
    """The reporting dates, or the days and weeks in the rows when those columns are missing."""
    for fields in (("starts", "ends"), ("day",), ("week",), ("month",)):
        dates = {part.strip() for row in export.rows for f in fields if ads.norm(row.get(f, "")) not in ads.BLANKS
                 for part in row[f].split(" - ")}
        known = sorted(d for d in map(parse_day, dates) if d)
        if known and (len(fields) == 1 or "ends" in export.columns):
            last, note = known[-1], ""
            if fields == ("week",) and not any(" - " in row["week"] for row in export.rows):
                last, note = last + datetime.timedelta(days=6), " (the file names only the first day of each week)"
            elif fields == ("month",) and not any(" - " in row["month"] for row in export.rows):
                last = (last.replace(day=1) + datetime.timedelta(days=32)).replace(day=1) - datetime.timedelta(days=1)
                note = " (the file names only the first day of each month)"
            return f"{known[0]} to {last}{note}"
        if dates and not known:
            return "; ".join(sorted(map(ads.clean, dates))[:4])
    return None


def show_id(text):
    """Account objects have long numeric IDs. clean() would mask them as phone numbers."""
    return text if re.fullmatch(r"(?:[a-z]{1,2}:)?\d{4,25}", text) else ads.clean(text, 30)


def coverage(export, hide):
    """What the figures cover: dates, attribution and the campaigns and ad sets they belong to."""
    def distinct(field):
        return sorted({ads.clean(r[field], 100) for r in export.rows if ads.norm(r.get(field, "")) not in ads.BLANKS})
    out = {"period": period_text(export), "attribution_settings": distinct("attribution"), "campaigns": [], "ad_sets": []}
    lines = [f"- Dates: {out['period'] or 'not in the file. Confirm them before acting'}",
             "- Attribution setting: " + ("; ".join(out["attribution_settings"]) or
                                          "not in the file. Add the 'Attribution setting' column")]
    for field, key, title in (("campaign", "campaigns", "Campaign"), ("ad_set", "ad_sets", "Ad set")):
        if field not in export.columns:
            lines.append(f"- {title}: not in the file")
            continue
        ident = field + "_id"
        found = {}
        for row in export.rows:
            parent = ads.norm(row.get("campaign", "")) if field == "ad_set" else ""
            slot = found.setdefault((parent, ads.norm(row[field])), (ads.clean(row[field], 60) or "(no name)", set()))
            if ads.norm(row.get(ident, "")) not in ads.BLANKS:
                slot[1].add(row[ident])
        out[key] = [{"name": "hidden" if hide else name, "ids": [] if hide else sorted(map(show_id, ids))}
                    for name, ids in found.values()]
        shown = [f"{name} (ID {', '.join(sorted(map(show_id, ids))) or 'not in the file'})" for name, ids in found.values()]
        lines.append(f"- {title}: " + (f"{len(found)}, names and IDs hidden" if hide else "; ".join(shown[:5]) +
                                       (f"; and {len(shown) - 5} more" if len(shown) > 5 else "")))
        if ident not in export.columns:
            lines[-1] += f". Add the '{title} ID' column to be sure which one this is" if not hide else ""
        twice = sum(len(ids) > 1 for _, ids in found.values())
        if twice:
            export.problems.append(f"{twice} {title.lower()} name(s) belong to more than one ID, so different {title.lower()}s "
                                   "are added together here. Rename them or export them separately")
        if any(re.fullmatch(r"[\d.,]+E\+?\d+", i, re.I) for _, ids in found.values() for i in ids):
            export.problems.append(f"the '{title} ID' column was shortened by a spreadsheet program, so its IDs are wrong. "
                                   "Use the CSV as downloaded")
    twins = {}
    for row in export.rows:
        if ads.norm(row.get("ad_id", "")) not in ads.BLANKS and "ad" in export.columns:
            twins.setdefault(tuple(ads.norm(row.get(f, "")) for f in LEVELS), set()).add(row["ad_id"])
    if any(len(ids) > 1 for ids in twins.values()):
        export.problems.append("some ads share a name inside one ad set but have different IDs, so their results are added "
                               "together here. Give each ad its own name")
    return out, lines


def reach_line(export, total):
    """Reach counts people. The same person appears in many rows, so added-up reach is not a number of people."""
    if total.get("reach") is None:
        return None, []
    single = len(export.rows) == 1
    stated = next((r["reach"] for r in export.total_rows if r.get("reach") is not None and
                   abs(r["spend"] - total["spend"]) <= max(Decimal("0.05"), total["spend"] / 1000)), None)
    note = "one row, as the platform reports it" if single else \
        f"sum of {len(export.rows)} rows, NOT unique people: anyone in several rows is counted several times"
    rows = [("Reach" if single else "Reach, rows added up (not unique)", plain(total["reach"], 0))]
    if stated is not None and not single:
        rows.append(("Reach, from the export's own total line", plain(stated, 0)))
    return {"value": total["reach"], "unique": single, "note": note, "stated_by_export_total": stated}, \
        ["| " + " | ".join(row) + " |" for row in rows]


def watching(segments):
    """Video figures separate a weak opening from a weak offer. Compared inside one ad set, like clicks."""
    films = [s for s in segments if s.get("plays_3s") and s["impressions"]]
    sets, rows, actions = {}, [], []
    for item in films:
        sets.setdefault(item["key"][:-1], []).append(item)
    for members in sets.values():
        for item in members:
            rest = [m for m in members if m is not item]
            shown = sum((m["impressions"] for m in rest), ZERO)

            def lower(field):
                other = sum((m.get(field) or ZERO for m in rest), ZERO)
                return bool(rest) and item.get(field) is not None and all(m.get(field) is not None for m in rest) and \
                    ads.differs(item[field], item["impressions"], other, shown) and \
                    item[field] / item["impressions"] < other / shown
            if not rest:
                reading = "nothing to compare with"
            elif lower("plays_3s"):
                reading = "weak opening"
            elif lower("clicks"):
                reading = "opening holds, few click: look at the offer"
            elif item["verdict"] in ("waste", "loser") and item.get("clicks"):
                reading = "watched and clicked: look at the page and price"
            else:
                reading = "no clear weakness"
            item["video_reading"] = reading
            for name in ("plays_3s", "plays_50", "plays_100", "thruplays"):
                item[name + "_rate"] = ads.over(item.get(name), item["impressions"])
            rows.append((item["label"], *(percent(item[f"{n}_rate"]) for n in ("plays_3s", "plays_50", "plays_100", "thruplays")),
                         reading))
            if reading == "weak opening":
                actions.append(ads.action(item["spend"], f"Test a new first two seconds for {item['label']}",
                                          f"{percent(item['plays_3s_rate'])} of impressions reach three seconds, clearly fewer than for "
                                          "the other videos in the same ad set.", "More people see the offer. Keep the rest of "
                                          "the video the same.", "Medium", "the new opening holds no more people than this one"))
    lines = ["### Do people keep watching the videos?", "", "Shares of all impressions. Definitions of a play differ between "
             "platforms and change over time.", ""] + ads.table(("Ad", "3 seconds", "Half", "To the end", "ThruPlay", "Reading"), rows) + \
        [""] if rows else []
    return lines, actions


def review(args):
    level = detail_level(args.csv, args)
    export = load(args.csv, args, level)
    covered, cover_lines = coverage(export, args.hide_labels)
    total = funnel(export.rows)
    require(total["spend"], f"{export.name} shows no spend, so there is nothing to review.")
    goal, cur = ads.Goal(args, total, export.currency), export.currency
    fields = [f for f in PARENTS[level] if f in export.columns]

    def key(row):
        return tuple(ads.norm(row[f]) for f in fields)
    segments = ads.segment(export.rows, key, label_maker(ads.varying(export.rows, fields), args.hide_labels), total, goal)
    for item in segments:
        item.update({k: v for k, v in funnel(item["rows"]).items() if k in ("arrive", "start", "finish", "land")})
        item["short"] = item["label"] if args.hide_labels else ads.clean(item["rows"][0][level], 60) or "(no name)"
        if item.get("reach") is not None:
            item["reach_is_unique"] = len(item["rows"]) == 1
    ads.value_gaps(segments, goal, export)
    first = ads.tracking_action(total, cur, goal)
    ads.counting_problem(export, total)
    actions = result_actions(segments, total, goal, cur, level)
    body = ["### Results by " + NAMES[level], ""] + ads.segment_table(segments, cur, args.top) + [""]
    funnel_rows = [("Clicks per impression (CTR)", total["ctr"]), ("Page views per click", total["arrive"]),
                   ("Checkouts per page view", total["start"]), ("Results per checkout", total["finish"])]
    if any(value is not None for _, value in funnel_rows[1:]):
        body += ["### Where people drop out", ""] + ads.table(("Step", "Whole file"), [(n, percent(v, 2)) for n, v in funnel_rows]) + [""]
        losses = [(s["label"], w["step"], money(w["here"], cur) if w["kind"] == "price" else percent(w["here"], 2),
                   money(w["other_rows"], cur) if w["kind"] == "price" else percent(w["other_rows"], 2))
                  for s in segments for w in s.get("weak_steps", [])]
        if losses:
            body += ["Every clear loss of an ad that misses or has no result, against all other rows of the file added together "
                     "(its own rows are left out):", ""] + ads.table(("Segment", "Step", "Here", "Other rows"), losses) + [""]
    creative = []
    if level == "ad":
        creative, more = compare_creatives(segments, goal, cur, fields, args.hide_labels)
        video, opening = watching(segments)
        actions += more + opening
        body += video
        if creative:
            body += ["### Ads compared inside each ad set", ""] + creative
    if args.previous:
        old = load(args.previous, args, level)
        require(old.currency == export.currency, "The two files use different currencies.")
        require([f for f in PARENTS[level] if f in old.columns] == fields, "The two files name their ads differently. "
                "Export both with the same columns.")
        halves = (old.rows, export.rows, f"{old.name} against {export.name}")
        before = coverage(old, args.hide_labels)[0]
        export.problems += [f"{old.name}: {p}" for p in old.problems]
        if old.outcome != export.outcome or old.clicks != export.clicks:
            export.problems.append("the files measure different clicks or results. Supply matching columns to compare fatigue")
            halves = None
        if before["period"] and covered["period"]:
            def bounds(label):
                parts = label.split()
                if len(parts) >= 3 and parts[1] == "to":
                    return parse_day(parts[0]), parse_day(parts[2])
                return None, None
            a, b = bounds(before["period"])
            c, d = bounds(covered["period"])
            if None in (a, b, c, d) or b >= c or b - a != d - c or (c - a).days % 7:
                export.problems.append("the dates are not separate, equal periods with matching weekdays. Fatigue comparison skipped")
                halves = None
        covered["previous_period"] = before["period"]
        cover_lines.append(f"- Earlier period, {old.name}: {before['period'] or 'dates not in the file'}")
        if before["attribution_settings"] != covered["attribution_settings"]:
            halves = None
            export.problems.append("the two files do not show the same attribution setting, so a change in results may only be "
                                   "a change in counting")
    else:
        halves = periods(export)
    if len(covered["attribution_settings"]) > 1 or any("more than one ID" in p or "share a name" in p for p in export.problems):
        halves = None
    readings = {}
    body += ["### Are people tired of the ads?", ""]
    if halves:
        readings = fatigue(key, halves[0], halves[1]) if total.get("clicks") is not None else {}
        tired = tired_actions(readings, segments, cur)
        actions += tired
        names = {item["key"]: item["label"] for item in segments}
        shown = sorted((n for n in readings if n in names), key=lambda n: -readings[n]["spend_after"])
        body += [f"Compared: {halves[2]}. Frequency is total impressions divided by summed row reach in each half, a reach-weighted row average. It cannot measure unique people across rows.", ""]
        body += ads.table(("Segment", "Frequency", "CTR (per impression)", "Cost per result", "CPM", "Reading"),
                          [(names[n], f"{plain(readings[n]['frequency_before'])} to {plain(readings[n]['frequency_after'])}",
                            f"{percent(readings[n]['ctr_before'], 2)} to {percent(readings[n]['ctr_after'], 2)}",
                            signed(readings[n]["cpa_change"]), signed(readings[n]["cpm_change"]), readings[n]["reading"])
                           for n in shown[:args.top]])
    else:
        often = ads.over(total["impressions"], total.get("reach"))
        body.append("Cannot be judged from one period. Use comparable full weeks or give the earlier period with "
                    "--previous." + (f" For information, the rows show each person about {plain(often)} impressions on average "
                                     "(people in several rows are counted more than once)." if often else ""))
    if first and not total.get("conversions"):
        actions = [a for a in actions if a["action"].startswith(("Prepare", "Look for", "Find out"))]
    # A comparison baseline has no recoverable loss. Put it after corrective actions.
    actions.sort(key=lambda a: ("as the baseline for the next test" in a["action"], -a["at_stake"]))
    actions = ([first] if first else []) + actions
    reach, reach_rows = reach_line(export, total)
    title = ["# Meta ads review", ""] if not args.practice else ["# Meta ads review (practice)", "", f"**{ads.PRACTICE}**", ""]
    lines = [*title, ads.summary(total, segments, goal, cur, actions), "", *cover_lines, "",
             "## What to do, most important first", ""] + ads.action_list(actions, 10)
    lines += ["", "## What this is based on", ""] + ads.basis(export, total, goal, covered["period"]) + [""]
    lines += ads.totals_table(total, cur) + reach_rows + [""] + body
    lines += ["", "Platform results depend on its attribution rules and do not prove the ad caused the sale. "
                  "Compare with your own orders.", "",
              "Nothing in the account was changed. Each action needs a person to approve and apply it."]
    data = {"mode": "practice" if args.practice else "real", "file": export.name, "level": level, "currency": cur, "goal": goal.text(), "covers": covered, "totals": total, "reach": reach,
            "best": ads.best_result(segments, goal),
            "segments": [ads.public(s) for s in segments], "notes": export.notes, "problems": export.problems,
            "fatigue": [{"segment": ads.clean(" > ".join(n), 160), **r} for n, r in readings.items()] if not args.hide_labels
            else list(readings.values()), "actions": actions}
    return data, lines


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="Exit codes: 0 reviewed, 1 reviewed but the data has problems that limit "
                                            "the conclusions, 2 a file cannot be used.")
    parser.add_argument("--csv", required=True, help="Export to review")
    parser.add_argument("--previous", help="Export of the earlier, equally long period, same columns")
    parser.add_argument("--by", choices=LEVELS, help="Level to review. Default: the most detailed in the file")
    parser.add_argument("--result-type", help="Which result to count, if the Results column mixes several")
    ads.export_options(parser, ALIASES)
    args = parser.parse_args()
    data, lines = review(args)
    print(ads.to_json(data) if args.format == "json" else "\n".join(lines))
    return int(bool(data["problems"]))


if __name__ == "__main__":
    ads.run(main)
