"""Review Google Ads exports: cost, results, waste, search terms, quality and room to grow.
Give one or more CSV files (search terms, keywords, ad groups, campaigns or assets). The script reads
them, computes every figure from their rows and prints a prioritised action list. It changes nothing."""
import argparse
import bisect
import json
import re
import sys
from decimal import Decimal
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ads_common as ads  # noqa: E402
from ads_common import ZERO, money, percent, plain, require, times  # noqa: E402

ALIASES = {
    "campaign": ("Campaign", "Campaign name"), "ad_group": ("Ad group", "Ad group name"),
    "keyword": ("Keyword", "Search keyword"), "term": ("Search term", "Search terms", "Query"),
    "match_type": ("Match type", "Search terms match type", "Keyword match type", "Search keyword match type"),
    "added": ("Added/Excluded", "Added / Excluded"), "asset": ("Asset", "Asset text"),
    "asset_type": ("Asset type", "Asset field type"), "rating": ("Performance", "Performance label", "Asset performance"),
    "spend": ("Cost", "Spend"), "impressions": ("Impr.", "Impressions", "Impr"),
    "clicks": ("Clicks",), "conversions": ("Conversions",),
    "value": ("Conv. value", "Conversion value", "Conversions value", "Total conv. value"),
    "currency": ("Currency code", "Currency"), "event": ("Conversion action", "Conversion action name"),
    "account": ("Customer ID", "Account", "Account name"), "network": ("Network", "Network (with search partners)"),
    "quality": ("Quality Score", "Quality score", "Qual. score"),
    "expected_ctr": ("Exp. CTR", "Expected CTR", "Expected click-through rate"),
    "relevance": ("Ad relevance",), "page": ("Landing page exp.", "Landing page experience"),
    "impression_share": ("Search impr. share", "Search impression share"),
    "lost_budget": ("Search lost IS (budget)", "Search Lost IS (budget)"),
    "lost_rank": ("Search lost IS (rank)", "Search Lost IS (rank)"),
}
NUMERIC = ("spend", "impressions", "clicks", "conversions", "value")
LEVELS = ("term", "keyword", "ad_group", "campaign")
PARENTS = {"term": ("term",), "keyword": ("campaign", "ad_group", "keyword", "match_type"),
           "ad_group": ("campaign", "ad_group"), "campaign": ("campaign",)}
NAMES = {"term": "search term", "keyword": "keyword", "ad_group": "ad group", "campaign": "campaign"}
STAGES = (("click price", "cpc", None, "check match types and ad relevance; lower the bid limit only if both are sound"),
          ("conversion after the click", "cvr", ("conversions", "clicks"), "compare what was searched, what the ad promises and what the "
                                                       "landing page shows"))
COMPONENTS = {"expected_ctr": ("expected click-through rate", "rewrite headlines so they answer this search more directly"),
              "relevance": ("ad relevance", "move these keywords to a group with their own ad text"),
              "page": ("landing page experience", "check the page for speed, mobile use and whether it delivers the ad's promise")}
SMALL_WORDS = set("a an and at best buy by cheap for from i in is me my near of on or online order price prices shop "
                  "the to with your de la le el en der die das und et y".split())


OWN_WORDS = "words you listed"
FLOOR = "about three times the target cost without a conversion"  # what the 1 in 20 rule in Goal.judge comes to


def contains(text, phrase, same=None):
    """Whole words, in order: how a phrase negative reads a search. `same` compares two words, if equal is too strict."""
    have, need = ads.folded(text), ads.folded(phrase)
    if not need or not same and need[0] not in have:
        return False
    return any(all(map(same, need, have[i:])) if same else have[i:i + len(need)] == need for i in range(len(have) - len(need) + 1))


def alike(word, other):
    return word == other or ads.close_forms(word, other)


def load_themes(language, extra):
    data = json.loads((Path(__file__).resolve().parents[1] / "references/negative-themes.json").read_text("utf-8"))
    themes = {OWN_WORDS: list(extra)} if extra else {}  # first, so the owner's decision wins over a seed list
    for code in ([] if language == "none" else language.split(",")):
        require(code in data and isinstance(data[code], dict), f"No theme list for '{code}'. Use --exclude-word instead.")
        for name, entries in data[code].items():
            themes.setdefault(name, []).extend(entries)
    return themes, ([] if language == "none" else data["not_when"]), data["look_only"]


# ---------------------------------------------------------------- would a phrase block stop something you want?

class Wanted:
    """Every search and keyword of every report given, so that no block is proposed from one report alone."""

    def __init__(self, loaded, args):
        self.brand, self.hide, self.reports, found = args.brand, args.hide_labels, 0, {}
        self.names = ads.Brand(args.brand)
        self.spelled = {name: ads.spellings(name) for name in args.brand}
        for level, export in loaded:
            fields = [f for f in ("term", "keyword") if f in export.columns]
            self.reports += bool(fields)
            # Rows left out of the figures were still searched for. Their conversions may be unknown.
            for row in export.rows + export.left_out if fields else []:
                for field in fields:
                    if ads.folded(row.get(field, "")):
                        found.setdefault((export.name, field, ads.norm(row[field])), []).append(row)
        self.entries = [{"file": name, "kind": NAMES[field], "text": rows[0][field], "lines": sorted({r["line"] for r in rows}),
                         "brand": self.names.named(rows[0][field]),
                         "conversions": sum((r.get("conversions") or ZERO for r in rows), ZERO),
                         "unknown": any(r.get("conversions") is None for r in rows),
                         "excluded": all(ads.norm(r.get("added", "")).startswith("excluded") for r in rows)}
                        for (name, field, _), rows in found.items()]
        # Which searches hold a word, and which hold two words in a row. Looking a phrase up must not mean reading every search again.
        self.index = {}
        for place, entry in enumerate(self.entries):
            have = ads.folded(entry["text"])
            for part in {*((word,) for word in have), *zip(have, have[1:])}:
                self.index.setdefault(part, []).append(place)
        self.vocabulary = sorted(part[0] for part in self.index if len(part) == 1)
        self.cache, self.close = {}, {}

    def caught(self, phrase):
        need = ads.folded(phrase)
        if len(need) < 3:
            return [self.entries[n] for n in self.index.get(need, ())]
        rarest = min((self.index.get(pair, ()) for pair in zip(need, need[1:])), key=len)
        return [self.entries[n] for n in rarest if contains(self.entries[n]["text"], phrase)]

    @staticmethod
    def valued(entry):
        return entry["brand"] or entry["conversions"] and not entry["excluded"]

    def stops_wanted(self, phrase):
        """The same question as conflicts(), answered at the first hit."""
        return any(self.in_name(name, phrase) for name in self.brand) or any(self.valued(e) for e in self.caught(phrase))

    def in_name(self, name, phrase, same=None):
        return any(contains(text, phrase, same) for text in self.spelled[name])

    def describe(self, e):
        why = " and ".join(["brand"] * e["brand"] + [f"{plain(e['conversions'])} conversions"] * bool(e["conversions"]))
        return {"what": f"the {e['kind']}" + ("" if self.hide else f" '{ads.clean(e['text'])}'") + f" ({why})", "file": e["file"], "lines": e["lines"]}

    def brand_names(self, names):
        return [{"what": "your brand name" if self.hide else f"your brand name '{ads.clean(name)}'", "file": None, "lines": []} for name in names]

    def conflicts(self, phrase):
        """Converting searches, brand searches and brand names that a phrase negative with these words would stop."""
        if phrase not in self.cache:
            self.cache[phrase] = self.brand_names(n for n in self.brand if self.in_name(n, phrase)) + \
                [self.describe(e) for e in self.caught(phrase) if self.valued(e)]
        return self.cache[phrase]

    def near(self, phrase):
        """Wanted searches with a plural or longer form of the words. Whether a block stops them too is for the platform's rules to say."""
        if phrase not in self.close:
            need, first = ads.folded(phrase), set()
            for form in {need[0]} | ads.plurals(need[0]) | {need[0][:-1], need[0][:-2], need[0][:-3] + "y"} if need else ():
                first.update(self.index.get((form,), ()) if alike(need[0], form) else ())
            if need and len(need[0]) > 3:
                for word in self.vocabulary[bisect.bisect_left(self.vocabulary, need[0]):]:
                    if not word.startswith(need[0]):
                        break
                    first.update(self.index[word,])
            self.close[phrase] = self.brand_names(n for n in self.brand if self.in_name(n, phrase, alike) and not self.in_name(n, phrase)) + \
                [self.describe(e) for e in (self.entries[n] for n in sorted(first)) if self.valued(e) and
                 contains(e["text"], phrase, alike) and not contains(e["text"], phrase)]
        return self.close[phrase]

    def told(self, conflicts, most=4):
        parts = [c["what"] + (f" in {c['file']}, line {', '.join(map(str, c['lines'][:3]))}" if c["file"] else "") for c in conflicts[:most]]
        return "; ".join(parts) + (f"; and {len(conflicts) - most} more" if len(conflicts) > most else "")

    def tested(self, phrases):
        """What the test covered, and what it could not see."""
        text = f" Tested against all {len(self.entries)} searches and keywords in {self.reports} report(s): none that converted" + \
            (" and none that is recognised as your brand." if self.brand else ". No --brand was given, so searches for your own name were not tested.")
        blind = len({id(e) for p in phrases for e in self.caught(p) if e["unknown"]})
        close = [c for p in phrases for c in self.near(p)]
        if close:
            text += (f" Not tested: close forms of the word in searches you want, such as {self.told(close, 3)}. Check the current platform "
                     "rules for whether the block stops these too, before you add it.")
        return text + (f" {blind} matching row group(s) have no conversion figures, so read them first." if blind else "")


def label_maker(fields, hide):
    def make(name, members):
        if hide:
            shown = ", ".join(str(row["line"]) for row in members[:4])
            return f"line {shown}" + (f" and {len(members) - 4} more" if len(members) > 4 else "")
        row = members[0]
        parts = [ads.clean(row[field], 60) for field in fields if row.get(field)]
        return " > ".join(parts) if parts else "(no name)"
    return make


# ---------------------------------------------------------------- search terms

def theme_hit(term, themes, unless, protect):
    exceptions = [p for p in unless if contains(term, p)]
    for name, entries in themes.items():
        for word in entries:
            if contains(term, word) and not any(contains(p, word) for p in [*protect, *exceptions]):
                return name, word
    return None


def decide_terms(segments, goal, args, tracked, wanted):
    """One decision per search term: promote, exclude, check, leave, or already handled.

    A match with the seed lists means "look at this". It becomes a proposed exclusion only if the search itself also
    spent enough without a conversion at a stated target, in a file that records conversions (`tracked`). A word the
    owner listed is the owner's own decision, so it is proposed without that. Neither is proposed if the phrase would
    also stop a converting search or a brand search in any report given (`wanted`)."""
    themes, unless, look_only = load_themes(args.language, args.exclude_word)
    for item in segments:
        states = {ads.norm(row.get("added", "")) for row in item["rows"]}
        term = item["rows"][0]["term"]
        hit = None if item["brand"] else theme_hit(term, themes, unless, args.protect)
        count = item.get("conversions")
        if hit and hit[0] in look_only and count:
            hit = None  # comparing before buying is normal: judge it by its results
        item["theme"], item["theme_word"] = hit or (None, None)
        item["enough_spend"] = bool(goal.stated and tracked and item["verdict"] == "waste")
        item["wording_only"] = False
        if all(state.startswith("excluded") for state in states):
            item["decision"], item["why"] = "leave", "already excluded"
        elif any(state.startswith("excluded") for state in states):
            item["decision"], item["why"] = "check", "excluded on only some rows. Inspect the original campaign and group routes"
        elif count is None:
            item["decision"], item["why"] = ("check", f"wording suggests {hit[0]}") if hit else \
                ("leave", "no conversion figures")
        elif count and hit:
            item["decision"], item["why"] = "check", f"wording suggests {hit[0]}, yet it converted: check the quality"
        elif hit and hit[0] in look_only:
            item["decision"], item["why"] = "check", f"wording suggests {hit[0]}: a buyer comparing, or someone to answer on another page?"
            item["theme"] = None  # judged by its spend like any other search
        elif hit and hit[0] == OWN_WORDS:
            item["decision"], item["why"] = "exclude", f"contains a word you listed ('{ads.clean(hit[1])}'), no conversions"
        elif hit and item["enough_spend"]:
            item["decision"], item["why"] = "exclude", f"wording suggests {hit[0]}, and {item['reason']}"
        elif hit:
            item["decision"], item["wording_only"] = "check", True
            item["why"] = f"wording suggests {hit[0]}. Only a reason to look: not enough evidence to exclude it"
        elif item["verdict"] in ("waste", "loser") or item["low_value"]:
            item["decision"], item["why"] = "check", item["reason"]
        elif item["verdict"] == "unknown":
            item["decision"], item["why"] = "check", item["reason"]
        elif item["brand"]:
            item["decision"], item["why"] = "leave", "brand search: report it separately"
        elif count >= args.promote_conversions and goal.stated and goal.met(item):
            if any(state.startswith("added") for state in states):
                item["decision"], item["why"] = "leave", "already a keyword and within target"
            else:
                item["decision"], item["why"] = "promote", f"{plain(count)} conversions within target"
        elif not goal.stated:
            item["decision"], item["why"] = "leave", "confirm a business target before promoting"
        elif item["verdict"] == "watch":
            item["decision"], item["why"] = "leave", f"unproven: {item['reason']}"
        else:
            item["decision"], item["why"] = "leave", "relevant or unclear, and too little data"
        item["block_conflicts"] = wanted.conflicts(hit[1]) if item["decision"] == "exclude" else []
        if item["block_conflicts"]:
            item["decision"] = "check"
            item["why"] += f". Not proposed as a block: '{ads.clean(hit[1])}' would also stop searches you want"


def word_waste(segments, goal, args, wanted):
    """Words that keep appearing in searches with no conversions, even if each search is small."""
    if not goal.cpa:
        return []
    found = {}
    for item in segments:
        if item["why"] == "already excluded" or item["decision"] == "exclude" or item["wording_only"]:
            continue
        # Cut at masked spots first: the pieces of a phone number are not words.
        pieces = [ads.words(part) for part in ads.mask(item["rows"][0]["term"], "\n").split("\n")]
        tokens = [token for piece in pieces for token in piece]
        pairs = [" ".join(piece[i:i + 2]) for piece in pieces for i in range(len(piece) - 1)]
        for word in set(t for t in tokens if t not in SMALL_WORDS and len(t) > 1) | \
                {p for p in pairs if not set(p.split()) <= SMALL_WORDS}:
            found.setdefault(word, []).append(item)
    out = []
    for word, group in found.items():
        if len(group) < 2:
            continue
        spend = sum((s["spend"] for s in group), ZERO)
        if any(s["conversions"] for s in group) or any(s["brand"] for s in group) or \
                any(contains(p, word) for p in args.protect) or ads.chance_at_most(ZERO, spend / goal.cpa) > ads.CHANCE or \
                wanted.stops_wanted(word):
            continue
        single = any(s["verdict"] == "waste" for s in group)
        out.append({"word": word, "note": "" if single else " Each one alone is too small to judge.", "terms": len(group), "spend": spend, "lines": {id(s) for s in group}})
    out.sort(key=lambda w: (-w["spend"], -len(w["word"].split()), w["word"]))
    kept, where = [], {}  # where: search -> the kept entries it is already in
    for entry in out:  # skip a pair or word that describes the same searches again
        if not set.intersection(*(where.get(line, set()) for line in entry["lines"])):
            for line in entry["lines"]:
                where.setdefault(line, set()).add(len(kept))
            kept.append(entry)
    return kept


def wording_actions(segments, total, goal, currency, tracked, wanted):
    """Searches that only match a word list: something to read, never a proposed exclusion."""
    actions, groups = [], {}
    for item in segments:
        if item["wording_only"]:
            groups.setdefault(item["theme"], []).append(item)
    for theme, members in groups.items():
        spend = sum((s["spend"] for s in members), ZERO)
        chosen = sorted({s["theme_word"] for s in members})
        words, warning = ", ".join(map(ads.clean, chosen)), ""
        for word in chosen:
            if wanted.conflicts(word):
                warning += f" Never block '{ads.clean(word)}' as a phrase: it would also stop {wanted.told(wanted.conflicts(word))}."
        enough = goal.stated and tracked and goal.cpa and ads.chance_at_most(ZERO, spend / goal.cpa) <= ads.CHANCE
        actions.append(ads.action(
            spend, f"Look at searches whose wording suggests {theme}",
            f"{len(members)} search(es), {money(spend, currency)}, no conversions. Matched words: {words}. Examples: "
            f"{'; '.join(s['label'] for s in members[:3])}. " +
            ("Together they spent enough to judge, but no single one did." if enough else
             f"The wording is the only reason for this: the spend is below the evidence floor ({FLOOR})." if goal.stated and tracked else
             "The wording is the only reason for this: without a target and recorded conversions, spend proves nothing.") + warning,
            ads.freed(spend, total, currency) + " Only if you do not want these people.",
            "Medium: wording, and joint spend without a conversion" if enough else "Low: wording only",
            "you do sell to these people. Read each search before you exclude any"))
    return actions


def refused_blocks(segments, currency, wanted):
    """Words that met the bar for a block, but would take wanted searches with them."""
    groups, actions = {}, []
    for item in segments:
        if item["block_conflicts"]:
            groups.setdefault(item["theme_word"], []).append(item)
    for word, members in groups.items():
        spend = sum((s["spend"] for s in members), ZERO)
        actions.append(ads.action(
            spend, f"Do not block '{ads.clean(word)}' as a phrase: it would also stop searches you want",
            f"{len(members)} search(es) with it cost {money(spend, currency)} without a conversion: "
            f"{'; '.join(s['label'] for s in members[:3])}. The same phrase appears in {wanted.told(members[0]['block_conflicts'])}.",
            "Keeps the wanted searches. To stop the others, choose a longer wording that appears in none of these, and test it with "
            "--exclude-word.", "High: the conflict is in the reports or the brand names you gave",
            "you no longer want the searches named here"))
    return actions


def term_actions(segments, waste_words, total, goal, currency, tracked, wanted):
    actions, groups = wording_actions(segments, total, goal, currency, tracked, wanted) + refused_blocks(segments, currency, wanted), {}
    live = [s for s in segments if s["why"] != "already excluded" and not s["block_conflicts"]]
    for item in segments:
        if item["decision"] == "exclude":
            groups.setdefault(item["theme"], []).append(item)
    for theme, members in groups.items():
        spend = sum((s["spend"] for s in members), ZERO)
        chosen = sorted({s["theme_word"] for s in members})
        title = f"Exclude searches from {theme}" if theme != OWN_WORDS else "Exclude searches with words you listed"
        title += f": add phrase negative{'s' if len(chosen) > 1 else ''} " + ", ".join(f'"{ads.clean(word)}"' for word in chosen)
        if any(wanted.near(word) for word in chosen):
            title += ", after checking the close forms named below"
        examples = "; ".join(s["label"] for s in members[:3])
        evidence = f"{len(members)} search(es), {money(spend, currency)}, no conversions. Examples: {examples}."
        evidence += wanted.tested(chosen)
        enough = all(s["enough_spend"] for s in members)
        evidence += f" Each search spent enough to judge ({FLOOR})." if enough else \
            " You listed the word. The spend alone would be too little to judge."
        actions.append(ads.action(spend, title, evidence, ads.freed(spend, total, currency),
                                  "High: you listed the word, and the spend is enough to judge" if enough and theme == OWN_WORDS else
                                  "Medium: wording and spend agree, but confirm that you do not sell this" if enough else
                                  "Medium: you listed the word, the spend proves little",
                                  "you do sell to these people, or the blocked wording also covers a search you want. "
                                  "Check the current platform rules for which plurals, misspellings and close forms a negative covers"))
    for entry in waste_words[:5]:
        actions.append(ads.action(entry["spend"], f"Look at searches containing '{ads.clean(entry['word'])}'",
                                  f"{entry['terms']} different searches, {money(entry['spend'], currency)} together, no "
                                  "conversions." + entry["note"],
                                  ads.freed(entry["spend"], total, currency) + " Only if the word is irrelevant to you.",
                                  "Medium", "the word describes something you sell: then improve the ad and page instead"))
    for item in live:
        if goal.stated and item["decision"] == "check" and (item["verdict"] in ("waste", "loser") or item["low_value"]) and \
                not item.get("theme"):
            excess = goal.excess(item)
            actions.append(ads.action(excess, f"Decide on the search '{item['label']}'", f"{money(item['spend'], currency)} "
                                      f"spent: {item['reason']}.", ads.freed(excess, total, currency) + " " +
                                      goal.excess_basis(item) + " If it is relevant, a better matching ad and page is the alternative.",
                                      "Low: few orders" if item["low_value"] else "Medium",
                                      "late conversions arrive, or enquiries from it turn out to be good customers"))
    promote = [s for s in segments if s["decision"] == "promote"]
    if promote:
        spend = sum((s["spend"] for s in promote), ZERO)
        count, together = sum((s["conversions"] for s in promote), ZERO), ads.measure([r for s in promote for r in s["rows"]])
        actions.append(ads.action(spend, "Test converting searches as their own exact-match keywords: " +
                                  "; ".join(s["label"] for s in promote[:5]),
                                  f"{len(promote)} search(es) brought {plain(count)} conversions at "
                                  f"{money(spend / count, currency)} each" + (f" and {goal.score(together)}" if goal.roas else "") +
                                  ", not marked as added.",
                                  "Lets you give them their own ad text and see them separately. Volume may not grow.",
                                  "Medium" if any(s["verdict"] == "winner" for s in promote) else
                                  "Low: few conversions each", ("their return falls below" if goal.roas else
                                                               "their cost per conversion rises above") +
                                  " target over the next comparable period"))
    return actions


# ---------------------------------------------------------------- other reports

def performance_actions(segments, total, goal, currency, level, no_brand=False):
    """`total` leaves out brand rows if `no_brand`, so a brand segment is not part of it."""
    where = "the other rows" + (" without your own name" if no_brand else "")
    actions = []
    if not goal.stated:
        return actions
    for item in segments:
        if item["verdict"] == "waste":
            actions.append(ads.action(item["spend"], f"Reduce or rework the {NAMES[level]} {item['label']}",
                                      f"{money(item['spend'], currency)} spent: {item['reason']}.",
                                      ads.freed(item["spend"], total, currency) + " " + goal.excess_basis(item), "Medium",
                                      "conversions arrive late, or tracking missed them"))
        elif item["verdict"] == "loser":
            rest = total if no_brand and item["brand"] else ads.without(total, item)
            found = item["weak_steps"] = ads.weak_steps(item, rest, STAGES)
            excess, detail = goal.excess(item), ads.weak_text(found, rest, currency, where)
            actions.append(ads.action(excess, f"Fix the {NAMES[level]} {item['label']}: " +
                                      (found[0]["advice"] if found else "check the offer and its margin before the ads"),
                                      item["reason"][0].upper() + item["reason"][1:] + "." + detail,
                                      f"{money(excess, currency)} is the amount in question over a period "
                                      f"like this one. {goal.excess_basis(item)}", "Medium", "the next comparable period is back within target"))
        elif item["low_value"]:
            actions.append(ads.low_value_action(item, goal, NAMES[level], total, currency))
    return actions


def share_of(rows, field, style):
    """Impression shares cannot be added up, so only a segment with one row has one."""
    if len(rows) != 1 or not rows[0].get(field):
        return None
    try:
        return ads.share(rows[0][field], style)
    except ads.Invalid:
        return None


def growth_actions(segments, export, goal, currency):
    actions, stated = [], goal.stated
    for item in segments:
        budget, rank, held = (share_of(item["rows"], f, export.style) for f in ("lost_budget", "lost_rank", "impression_share"))
        item["impression_share"], item["lost_to_budget"], item["lost_to_rank"] = \
            (v[0] + percent(v[1]) if v else None for v in (held, budget, rank))
        if item["verdict"] != "winner" or not stated:
            continue  # more money needs a real target, not a file average
        # A censored upper bound ("<10%") cannot establish a lower bound.
        if held and held[0] != "<" and held[1] >= Decimal("0.7"):
            actions.append(ads.action(item["spend"], f"Look for new search themes beyond {item['label']}",
                                      f"It already appears for {held[0]}{percent(held[1])} of eligible searches, so a higher "
                                      "bid has little left to win.", "Check for new demand before bidding more.", "Medium",
                                      "impression share falls well below this level"))
        elif budget and budget[0] != "<" and budget[1] >= Decimal("0.1") and \
                rank and rank[0] != ">" and rank[1] < budget[1]:
            actions.append(ads.action(item["spend"], f"Check eligibility for a small budget increase for {item['label']}",
                                      f"{item['reason']}, lost to budget {budget[0]}{percent(budget[1])} and to rank "
                                      f"{rank[0]}{percent(rank[1])}. Confirm all five conditions in references/review-guide.md first.",
                                      "Test extra traffic within the approved cap. Its cost and volume are unknown.", "Medium",
                                      ("incremental return falls below target" if goal.roas else
                                       "incremental cost per conversion passes the target") +
                                      " after two full weeks, enough conversions and the reporting delay"))
    return actions


def median_actions(segments, total, currency):
    """Compare each ad group's conversion rate with the account's middle group."""
    rated = [s for s in segments if s["cvr"] is not None]
    if len(rated) < 3:
        return []
    middle, actions = median(s["cvr"] for s in rated), []
    for item in rated:
        item["median_cvr"] = middle
        item["cvr_vs_median"] = ads.over(item["cvr"], middle)
        due = item["clicks"] * middle
        if item["cvr"] < middle and ads.chance_at_most(item["conversions"], due) <= ads.CHANCE and \
                item["verdict"] not in ("waste", "loser", "winner"):
            actions.append(ads.action(item["spend"], f"Compare searches, ad and page for {item['label']}",
                                      f"{percent(item['cvr'], 2)} of clicks convert; the middle ad group reaches "
                                      f"{percent(middle, 2)}. {plain(item['conversions'])} conversions where "
                                      f"{plain(due, 1)} would be usual here.", "Shows whether the group mixes different "
                                      "needs or sends people to the wrong page.", "Medium", "the gap closes with more data"))
    return actions


def quality_actions(segments, currency):
    actions = []
    for field, (name, advice) in COMPONENTS.items():
        weak = [s for s in segments if any(ads.norm(r.get(field, "")) == "below average" for r in s["rows"])]
        if weak:
            spend = sum((s["spend"] for s in weak), ZERO)
            actions.append(ads.action(spend, f"Improve {name}: {advice}",
                                      f"{len(weak)} keyword(s) with {money(spend, currency)} of spend are rated below average "
                                      f"on this. Largest: {'; '.join(s['label'] for s in weak[:3])}.",
                                      "Better relevance can lower the price of a click. The size of the gain cannot be "
                                      "worked out from this file.", "Medium", "the keyword is not worth keeping anyway"))
    return actions


def review_assets(export, args):
    rows = [row for row in export.rows if ads.norm(row.get("rating", "")) not in ads.BLANKS]
    lines, actions, counts, seen = [], [], {}, {}
    for row in rows:
        rating = ads.norm(row["rating"])
        counts[rating] = counts.get(rating, 0) + 1
    shown = [f"line {r['line']}" if args.hide_labels else ads.clean(r["asset"], 90) for r in rows]
    low = [name for row, name in zip(rows, shown) if ads.norm(row["rating"]) == "low"]
    if low:
        actions.append(ads.action(ZERO, "Replace the lowest-rated assets, one or two at a time: " + "; ".join(low[:5]),
                                  f"{len(low)} of {len(rows)} rated assets are marked Low by Google.",
                                  "Gives the ad stronger parts to combine. The rating compares assets with each other; "
                                  "it does not measure sales.", "Low to medium",
                                  "a Low asset carries wording you must show, such as a legal condition"))
    for row in export.rows:
        key = (row.get("campaign"), row.get("ad_group"), row.get("asset_type"), " ".join(sorted(set(ads.words(row["asset"])))))
        seen.setdefault(key, []).append(row)
    twins = [group for group in seen.values() if len(group) > 1 and group[0]["asset"]]
    if twins:
        actions.append(ads.action(ZERO, "Rewrite assets that repeat each other", f"{len(twins)} sets use the same words "
                                  f"in the same ad group. First: lines {', '.join(str(r['line']) for r in twins[0])}.",
                                  "Each slot does a different job.", "High", "n/a"))
    lines += ads.table(("Rating", "Assets"), sorted(counts.items())) if counts else \
        ["No asset has a rating yet. Do not guess ratings from clicks."]
    return {"level": "asset", "ratings": counts}, lines, actions


# ---------------------------------------------------------------- one file

def level_of(columns, asked):
    if asked:
        require(asked in columns, f"--by {asked} needs that column in the file.")
        return asked
    if "asset" in columns and "rating" in columns:
        return "asset"
    found = [level for level in LEVELS if level in columns]
    require(found, "No campaign, ad group, keyword or search term column was found.")
    return found[0]


def peek(path, args):
    """Find the columns first, so that the right label column can be required."""
    needed = ("campaign", "ad_group", "keyword", "term", "asset")
    raw = ads.read_bytes(path)
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
    mapping, best = ads.parse_map(args.map, ALIASES), {}
    for mark in ([ads.SEPARATORS[args.separator]] if args.separator else ads.SEPARATORS.values()):
        for _, row in ads.Export.parse(text, mark)[:30]:
            columns, _ = ads.match_columns(row, ALIASES, mapping)
            if len(columns) >= 2 and set(needed) & set(columns) and len(columns) > len(best):
                best = columns
                break
    require(best, f"No header row found in {ads.clean(Path(path).name)}. Expected columns such as Campaign, Cost and Clicks.")
    return best


def load(path, args):
    """Read one report. All of them are read before any is reviewed, so that each block is tested against every one."""
    level = level_of(peek(path, args), args.by)
    options = argparse.Namespace(**vars(args))
    if level == "asset":
        options.labels, options.must = ("asset",), ()
        return level, ads.Export(path, ALIASES, ("impressions",), ("impressions",), ("asset", "rating"), options)
    options.labels = (level,)
    options.must = ("conversions",)
    return level, ads.Export(path, ALIASES, NUMERIC, ("impressions", "clicks"), ("spend", "impressions", "clicks"), options)


def review(level, export, args, wanted):
    if level == "asset":
        data, body, actions = review_assets(export, args)
        heading = [f"## {export.name}: asset ratings", ""] + [f"- **Check:** {p}." for p in export.problems] + [""]
        return {**data, "file": export.name, "problems": export.problems, "actions": actions}, heading + body, actions
    if "value" in export.columns:
        for row in export.rows:
            if row["value"] is None:
                # Preserve the cost and conversions even if the value was not recorded.
                row["value"] = ZERO
    export.reconcile(partial=level == "term")
    export.single("event", "conversion actions")
    export.single("account", "accounts")
    fields = [f for f in PARENTS[level] if f in export.columns]
    for row in export.rows:
        row["brand"] = any(wanted.names.named(row[field]) for field in fields)
    total = ads.measure(export.rows)
    others = [row for row in export.rows if not row["brand"]]
    base = ads.measure(others) if others and len(others) < len(export.rows) else None
    typical = base or total  # brand searches would flatter every comparison
    require(total["spend"], f"{export.name} shows no spend, so there is nothing to review.")
    if "conversions" not in export.columns:
        export.problems.append("no Conversions column, so cost per conversion, waste and winners cannot be worked out")
    if "value" not in export.columns:
        export.notes.append("No conversion value column, so return on ad spend is not shown.")
    if wanted.names.blind:
        export.problems.append(f"{len(wanted.names.blind)} --brand name(s) are in a script written without spaces. They are found only where they stand "
                               "alone, not joined to another word, so read the searches yourself before you block anything")
    if not args.brand:
        export.notes.append("No --brand was given. Searches for your own name may flatter the averages below.")
    goal, cur = ads.Goal(args, typical, export.currency, "brand searches" if base else ""), export.currency
    segments = ads.segment(export.rows, lambda r: tuple(ads.norm(r[f]) for f in fields),
                           label_maker(ads.varying(export.rows, fields), args.hide_labels), total, goal)
    for item in segments:
        item["brand"] = all(row["brand"] for row in item["rows"])
    ads.value_gaps(segments, goal, export)
    first = ads.tracking_action(total, cur, goal)
    ads.counting_problem(export, total)
    extra, body = {}, []
    if level == "term":
        tracked = bool(total.get("conversions"))
        decide_terms(segments, goal, args, tracked, wanted)
        waste = word_waste(segments, goal, args, wanted) if tracked else []
        found = term_actions(segments, waste, typical, goal, cur, tracked, wanted)
        for item in segments:
            item["theme_word"] = item["theme_word"] and ads.clean(item["theme_word"])
        body += ["### Decision per search, by spend", ""] + ads.table(
            ("Search", "Spend", "Clicks", "Conv.", "ROAS" if goal.roas else "CPA", "Decision", "Why"),
            [(ads.branded(s), money(s["spend"], cur), plain(s["clicks"], 0), plain(s.get("conversions")),
              times(s["roas"]) if goal.roas else money(s["cpa"], cur), s["decision"], s["why"]) for s in segments[:args.top]])
        if len(segments) > args.top:
            body.append(f"\n{len(segments) - args.top} more searches are in the JSON output.")
        counts = {}
        for s in segments:
            slot = counts.setdefault(s["decision"], [0, ZERO])
            slot[0] += 1
            slot[1] += s["spend"]
        body += [""] + ads.table(("Decision", "Searches", "Spend"), [(k, v[0], money(v[1], cur)) for k, v in sorted(counts.items())])
        extra["word_patterns"] = [{k: v for k, v in w.items() if k not in ("lines", "note")} for w in waste]
    else:
        found = performance_actions(segments, typical, goal, cur, level, bool(base))
        body += ["### Results by " + NAMES[level], ""] + ads.segment_table(segments, cur, args.top)
        if level in ("campaign", "ad_group"):
            found += growth_actions([s for s in segments if not s["brand"]], export, goal, cur)
        if level == "ad_group" and total.get("conversions"):
            eligible = [s for s in segments if not s["brand"]]
            found += median_actions(eligible, typical, cur)
            rated = [s for s in eligible if "median_cvr" in s]
            if rated:
                body += ["", "### Conversion rate against the non-brand group median", ""]
                body += ads.table(("Group", "CVR", "Median CVR"), [
                    (s["label"], percent(s["cvr"], 2), percent(s["median_cvr"], 2)) for s in rated[:args.top]])
        if level == "keyword":
            found += quality_actions(segments, cur)
            if any(f in export.columns for f in ("quality", *COMPONENTS)):
                def labels(item, field):
                    return ", ".join(sorted({ads.clean(r[field]) for r in item["rows"] if r.get(field)})) or "n/a"
                for item in segments:
                    item["quality"] = {f: labels(item, f) for f in ("quality", *COMPONENTS)}
                body += ["", "### Keyword diagnostics", ""]
                body += ads.table(("Keyword", "Quality score", "Expected CTR", "Relevance", "Page"),
                                  [(s["label"], *s["quality"].values()) for s in segments[:args.top]])
    if args.brand:
        body += brand_split(export.rows, total, cur, goal, segments)
    if first and not total.get("conversions"):
        found = [a for a in found if level == "term" and a["action"].startswith(("Exclude", "Do not block", "Look at searches whose"))]
    found.sort(key=lambda a: -a["at_stake"])
    actions = ([first] if first else []) + found
    head = [f"## {export.name}: by {NAMES[level]}", "", ads.summary(total, segments, goal, cur, actions, base), "",
            "### What this is based on", ""]
    period = next((line for line in export.preamble if re.search(r"\d{4}|\d{1,2}[./]\d", line)), None)
    head += ads.basis(export, total, goal, period) + [""] + ads.totals_table(total, cur) + [""]
    data = {"file": export.name, "level": level, "currency": cur, "period": period, "goal": goal.text(), "totals": total, "totals_without_brand": base, "best": ads.best_result(segments, goal),
            "segments": [ads.public(s) for s in segments], "notes": export.notes, "problems": export.problems,
            "actions": actions, **extra}
    return data, head + body, actions


def brand_split(rows_in, total, currency, goal, segments):
    rows, own = [], [s for s in segments if any(row["brand"] for row in s["rows"])]
    if not own:
        return ["", "### Brand searches apart", "", "Nothing in this report was read as your brand."]
    for name, wanted in (("Your brand", True), ("Everything else", False)):
        members = [row for row in rows_in if row["brand"] is wanted]
        if members:
            item = ads.measure(members, total["spend"])
            rows.append((name, money(item["spend"], currency), plain(item.get("conversions")), times(item["roas"]) if goal.roas else money(item["cpa"], currency)))
    return ["", "### Brand searches apart", "", "People who search your name already know you. Judge the rest without them.", "",
            f"Read as your brand, by spend: {'; '.join(s['label'] for s in own[:10])}" + (f"; and {len(own) - 10} more, marked in the JSON output" if len(own) > 10 else "") +
            ". Read this list: a short or everyday name also catches searches that do not mean you.", ""] + ads.table(("Searches", "Spend", "Conv.", "ROAS" if goal.roas else "CPA"), rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="Exit codes: 0 reviewed, 1 reviewed but the data has problems that limit "
                                            "the conclusions, 2 a file cannot be used.")
    parser.add_argument("--csv", action="append", required=True, help="Export to review. Repeat for more reports")
    parser.add_argument("--by", choices=LEVELS, help="Level to review. Default: the most detailed in the file")
    parser.add_argument("--brand", action="append", default=[], help="Your brand name. Case, accents, apostrophes, spaces, the simple "
                        "plural of its last word, and & + and n between two words are taken care of. The simple singular of its last word is too, but "
                        "only in a name of two or more words. Give misspellings and short forms as well. Repeatable")
    parser.add_argument("--protect", action="append", default=[], help="Wording you do sell and never want blocked. Repeatable")
    parser.add_argument("--exclude-word", action="append", default=[], help="Extra unwanted word, any language. Repeatable")
    parser.add_argument("--language", default="en", help="Theme lists: en, es, de, fr, several as en,es, or none for only your own words")
    parser.add_argument("--promote-conversions", type=ads.positive, default=Decimal(3),
                        help="Conversions before a search is worth its own keyword (default 3)")
    ads.export_options(parser, ALIASES)
    args = parser.parse_args()
    results, blocks, actions = [], [], []
    ads.output_for(args.format)
    loaded = [load(path, args) for path in args.csv]
    wanted = Wanted(loaded, args)
    for level, export in loaded:
        data, text, found = review(level, export, args, wanted)
        results.append(data)
        blocks += text + [""]
        actions += [{**a, "file": data["file"]} for a in found]
    lead = {"Add a conversions column and export again", "Check conversion tracking before judging any ad", "Check for double counting",
            "Record the value of each conversion before judging the return"}
    require(len({r["currency"] for r in results if r.get("currency")}) <= 1,
            "The reports use different currencies. Review each currency separately.")
    actions.sort(key=lambda a: (a["action"] not in lead, -a["at_stake"]))
    if args.format == "json":
        print(ads.to_json({"mode": "practice" if args.practice else "real", "files": results, "actions": actions}))
    else:
        lines = ["# Google Ads review", ""] if not args.practice else ["# Google Ads review (practice)", "", f"**{ads.PRACTICE}**", ""]
        if len(args.csv) > 1:
            lines += ["The reports below overlap: they show the same spend from different angles. Never add them up.", ""]
        lines += ["## What to do, most important first", ""] + ads.action_list(actions, 10) + [""] + blocks
        lines.append("Nothing in the account was changed. Each action needs a person to approve and apply it.")
        print("\n".join(lines))
    return int(any(data["problems"] for data in results))


if __name__ == "__main__":
    ads.run(main)
