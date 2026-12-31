"""Check a drafted Google Search plan before anyone builds it: text lengths, repeated wording, negatives
that would block your own keywords, missing pages, budgets, and recommendations without a reason.
Finds mechanical problems only. Whether the plan is wise, true and allowed is for a person to judge."""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ads_common import (ZERO, clean, copy_flags, early_step, field_flags, flag, folded, items, money, norm, objects, output_for, plan_money,  # noqa: E402
                        practice_mode, read_json, read_limits, read_proof, report_flags, require, run, text_width, wants, words)

LIMITS = Path(__file__).resolve().parents[1] / "references/ad-limits.json"
MATCHES = ("exact", "phrase", "broad")
BIDDING = ("maximise_clicks", "maximise_conversions", "target_cpa", "maximise_value", "target_roas", "manual_cpc")
INTENTS = ("buy", "compare", "brand", "learn", "support")
KNOWN = {
    "plan": ("when_to_read", "version", "mode", "channel", "currency", "total_budget", "proof", "shared_negatives", "campaigns",
             "recommendations"),
    "campaign": ("name", "purpose", "locations", "language", "budget", "conversions_last_30_days", "tracking_tested",
                 "primary_conversion", "observe_only", "values_tested", "reason", "assumption", "bidding", "negatives", "sitelinks",
                 "callouts", "structured_snippets", "ad_groups"),
    "bidding": ("approach", "reason", "assumption", "change_when", "target_cpa", "target_roas", "max_cpc"),
    "ad_group": ("name", "theme", "landing_page", "reason", "assumption", "keywords", "negatives", "ads"),
    "keyword": ("text", "match", "intent", "source"), "ad": ("headlines", "descriptions", "paths"),
    "negative": ("text", "match", "reason", "must_not_block"), "sitelink": ("text", "landing_page", "descriptions"),
    "snippet": ("header", "values"), "recommendation": ("what", "reason", "assumption", "wrong_if"), "proof": ("claim", "proof"),
}


def blocks(negative, match, keyword):
    """Would this negative stop a search typed exactly like this keyword?"""
    have, need = list(folded(keyword)), list(folded(negative))
    if not need:
        return False
    if match == "exact":
        return have == need
    if match == "phrase":
        return any(have[i:i + len(need)] == need for i in range(len(have) - len(need) + 1))
    return set(need) <= set(have)


def shown_text(text):
    """Keyword insertion such as {KeyWord:Birthday Cake} counts as its fallback text."""
    return re.sub(r"\{keyword:([^}]*)\}", r"\1", text, flags=re.I)


def check_text(values, name, limit, where, flags):
    seen = {}
    for text in values:
        require(isinstance(text, str), f"{where}: every {name} must be text.")
        size = text_width(shown_text(text))
        if not text.strip():
            flags.append(flag(where, "empty", f"an empty {name}"))
        elif size > limit["max"]:
            flags.append(flag(where, "too_long", f"{name} '{clean(text)}' has {size} characters, limit {limit['max']}"))
        key = " ".join(sorted(set(words(text))))
        if key and key in seen:
            flags.append(flag(where, "repeated", f"{name}s '{clean(seen[key])}' and '{clean(text)}' use the same words"))
        seen.setdefault(key, text)
        letters = re.sub(r"[^A-Za-z]", "", text)
        if len(letters) > 5 and letters.isupper():
            flags.append(flag(where, "style", f"{name} '{clean(text)}' is all capitals", "check"))
        if re.search(r"[!?.]{2,}", text) or (name == "headline" and "!" in text):
            flags.append(flag(where, "style", f"punctuation in {name} '{clean(text)}' is likely to be rejected", "check"))
    if len(values) < limit.get("at_least", 0):
        flags.append(flag(where, "too_few", f"{len(values)} {name}s; at least {limit['at_least']} are needed"))
    elif len(values) < limit.get("aim_for", 0):
        flags.append(flag(where, "thin", f"{len(values)} {name}s; {limit['aim_for']} distinct ones give more to combine", "check"))
    if len(values) > limit.get("at_most", 99):
        flags.append(flag(where, "too_many", f"{len(values)} {name}s; at most {limit['at_most']} are allowed"))


def check_ad(ad, group, where, limits, proof, flags):
    field_flags(ad, KNOWN["ad"], where, flags)
    headlines, descriptions = items(ad, "headlines"), items(ad, "descriptions")
    check_text(headlines, "headline", limits["headline"], where, flags)
    check_text(descriptions, "description", limits["description"], where, flags)
    check_text(items(ad, "paths"), "path", limits["path"], where, flags)
    for text in headlines + descriptions:
        flags += copy_flags(text, where, proof)
    # At least one headline should echo the way people search in this group.
    common = [set(words(k["text"])) for k in objects(group, "keywords") if isinstance(k.get("text"), str)]
    if common and headlines and not any(len(keyword & set(words(shown_text(h)))) >= min(2, len(keyword))
                                        for keyword in common for h in headlines):
        flags.append(flag(where, "no_echo", "no headline repeats the words people search for in this group", "check"))


def check_negatives(holder, where, keywords, flags):
    for entry in objects(holder, "negatives"):
        text, match = entry.get("text"), entry.get("match")
        require(isinstance(text, str) and words(text) and match in MATCHES, f"{where}: each negative needs text and match "
                f"({', '.join(MATCHES)}).")
        wants(entry, ("reason",), f"{where} > negative '{text}'", flags)
        field_flags(entry, KNOWN["negative"], f"{where} > negative '{text}'", flags)
        for own_where, own in keywords:
            if blocks(text, match, own):
                flags.append(flag(own_where, "blocked", f"keyword '{clean(own)}' would be blocked by the {match} "
                                                        f"negative '{clean(text)}' in {where}"))
        protects = entry.get("must_not_block", [])
        require(isinstance(protects, list) and all(isinstance(p, str) for p in protects),
                f"{where}: must_not_block is a list of searches.")
        if not any(words(p) for p in protects):
            flags.append(flag(f"{where} > negative '{text}'", "unprotected", "name at least one valuable search in must_not_block "
                              "that has to keep getting through"))
        for search in protects:
            if blocks(text, match, search):
                flags.append(flag(where, "blocked", f"the {match} negative '{clean(text)}' blocks '{clean(search)}', "
                                                    "which you marked as valuable"))


def check_protected(plan, campaigns, flags):
    """A search one negative must let through can still be stopped by another: test every route it could take."""
    def listed(holder, where):
        return [(where, n["text"], n["match"], n.get("must_not_block", [])) for n in objects(holder, "negatives")]
    shared = listed({"negatives": plan.get("shared_negatives", [])}, "shared negatives")
    routes = []
    for campaign in campaigns:
        own = listed(campaign, campaign["name"])
        for group in objects(campaign, "ad_groups") or [{}]:
            where = f"{campaign['name']} > {group.get('name')}"
            routes.append((where if group else campaign["name"], shared + own + (listed(group, where) if group else [])))
    seen = set()
    for source, text, match, protects in [entry for _, entries in routes for entry in entries]:
        for search in protects:
            if (source, norm(search)) in seen or blocks(match=match, negative=text, keyword=search):
                continue  # blocked by its own negative: already reported
            seen.add((source, norm(search)))
            open_to = [(name, entries) for name, entries in routes if any(e[0] == source for e in entries)]
            stops = {name: [e for e in entries if blocks(e[1], e[2], search)] for name, entries in open_to}
            blockers = sorted({(e[0], e[1], e[2]) for found in stops.values() for e in found})
            if not blockers:
                continue
            by = "; ".join(f"the {kind} negative '{clean(word)}' in {clean(place)}" for place, word, kind in blockers)
            free = [name for name, found in stops.items() if not found]
            if free:
                flags.append(flag(source, "partly_blocked", f"protected search '{clean(search)}' is stopped by {by}, and can "
                                  f"only show through {clean(', '.join(free))}. Is that intended?", "check"))
            else:
                flags.append(flag(source, "blocked", f"protected search '{clean(search)}' is blocked everywhere it applies, by {by}"))


def check_group(group, where, limits, proof, seen, flags):
    wants(group, ("theme", "landing_page", "reason", "assumption"), where, flags)
    field_flags(group, KNOWN["ad_group"], where, flags)
    keywords = objects(group, "keywords")
    if not keywords:
        flags.append(flag(where, "empty", "no keywords"))
    if len(keywords) > limits["house_rules"]["keywords_per_group"]:
        flags.append(flag(where, "too_wide", f"{len(keywords)} keywords; check whether this is really two themes", "check"))
    theme = set(words(str(group.get("theme") or "")))
    for entry in keywords:
        text, match, intent = entry.get("text"), entry.get("match"), entry.get("intent")
        require(isinstance(text, str) and text.strip() and match in MATCHES,
                f"{where}: each keyword needs text and match ({', '.join(MATCHES)}).")
        require(intent in INTENTS, f"{where}: keyword '{clean(text)}' needs intent: {', '.join(INTENTS)}.")
        field_flags(entry, KNOWN["keyword"], f"{where} > keyword '{text}'", flags)
        if text_width(text) > limits["keyword"]["max"] or len(text.split()) > limits["keyword"]["max_words"]:
            flags.append(flag(where, "too_long", f"keyword '{clean(text)}' exceeds the draft limit"))
        if intent in ("learn", "support"):
            flags.append(flag(where, "intent", f"'{clean(text)}' is a {intent} search; answer it with a page, not paid clicks"))
        if theme and not theme & set(words(text)):
            flags.append(flag(where, "off_theme", f"'{clean(text)}' shares no word with the theme "
                                                  f"'{clean(group['theme'])}'; does it need its own group?", "check"))
        key = (norm(text), match)
        if key in seen:
            flags.append(flag(where, "repeated", f"{match} keyword '{clean(text)}' is also in {clean(seen[key], 120)}"))
        seen.setdefault(key, where)
    ads = objects(group, "ads")
    if not ads:
        flags.append(flag(where, "empty", "no ad drafted"))
    for index, ad in enumerate(ads, 1):
        check_ad(ad, group, f"{where} > ad {index}", limits, proof, flags)


def check_assets(campaign, where, limits, proof, flags):
    links = objects(campaign, "sitelinks")
    check_text([link.get("text", "") for link in links], "sitelink text", {**limits["sitelink_text"]}, where, flags)
    for link in links:
        wants(link, ("landing_page",), f"{where} > sitelink '{link.get('text')}'", flags)
        field_flags(link, KNOWN["sitelink"], f"{where} > sitelink '{link.get('text')}'", flags)
        descriptions = items(link, "descriptions")
        check_text(descriptions, "sitelink description", limits["sitelink_description"], where, flags)
        for text in [link.get("text", "")] + descriptions:
            flags += copy_flags(text, f"{where} > sitelink", proof)
    pages = [norm(str(link["landing_page"])) for link in links if link.get("landing_page")]
    if len(set(pages)) < len(pages):
        flags.append(flag(where, "repeated", "two sitelinks lead to the same page"))
    callouts = items(campaign, "callouts")
    check_text(callouts, "callout", limits["callout"], where, flags)
    for text in callouts:
        flags += copy_flags(text, where, proof)
    for snippet in objects(campaign, "structured_snippets"):
        wants(snippet, ("header",), where, flags)
        field_flags(snippet, KNOWN["snippet"], f"{where} > snippet", flags)
        check_text(items(snippet, "values"), "snippet value", limits["snippet_value"], where, flags)
        for text in items(snippet, "values"):
            flags += copy_flags(text, f"{where} > snippet", proof)
    if not links and not callouts:
        flags.append(flag(where, "thin", "no sitelinks or callouts drafted", "check"))


UNDECIDED = re.compile(r"|tb[acd]|to ?do|n ?/? ?a|none|null|unknown|undecided|pending|placeholder|event|conversions?|(?:main|primary) conversions?|x+|test|"
                       r"to be (?:decided|confirmed|determined|defined|agreed)|not (?:sure|decided|set|known|defined)(?: yet)?")
NO_RESULT = re.compile(r"(?:all |any |website |web ?site |site |landing |home ?|key )*(?:page ?views?|page ?loads?|page ?visits?|views?|sessions?|visits?|visitors?|users?|traffic|"
                       r"impressions?|clicks?|scrolls?|scroll depth|session start|first visit|engaged sessions?|user engagement|time on (?:site|page))")


def plain_event(text):
    return " ".join(re.sub(r"[^\w/]|_", " ", norm(text)).split())


def check_bidding(campaign, where, matches, rules, flags):
    bidding = campaign.get("bidding")
    require(isinstance(bidding, dict) and bidding.get("approach") in BIDDING,
            f"{where}: bidding needs an approach: {', '.join(BIDDING)}.")
    wants(bidding, ("reason", "assumption", "change_when"), f"{where} > bidding", flags)
    field_flags(bidding, KNOWN["bidding"], f"{where} > bidding", flags)
    history, tested = campaign.get("conversions_last_30_days"), campaign.get("tracking_tested")
    require(history is None or (type(history) is int and history >= 0), f"{where}: conversions_last_30_days is a nonnegative whole number or null.")
    approach = bidding["approach"]
    if approach in ("target_cpa", "target_roas") and (history or 0) < rules["conversions_before_target_bidding"]:
        flags.append(flag(where, "too_early", f"a target needs a conversion record: {history or 0} in 30 days, and this skill "
                                              f"waits for {rules['conversions_before_target_bidding']} (its own rule)"))
    if tested is not True:
        flags.append(flag(where, "tracking", "test the main conversion before spending, including with click bidding"))
    if approach in ("maximise_value", "target_roas") and campaign.get("values_tested") is not True:
        flags.append(flag(where, "values", "value bidding needs verified order amounts and currency. Confirm values_tested"))
    if "broad" in matches and approach in ("maximise_clicks", "manual_cpc"):
        flags.append(flag(where, "breadth", "keep exact and phrase until conversion bidding can guide a broad test"))
    main, observed = campaign.get("primary_conversion"), items(campaign, "observe_only")
    require(all(isinstance(event, str) for event in observed), "observe_only needs a list of event names.")
    if not isinstance(main, str) or not main.strip():
        flags.append(flag(where, "missing", "fill in 'primary_conversion': the one event this campaign bids for and is judged by"))
    elif UNDECIDED.fullmatch(plain_event(main)):
        flags.append(flag(where, "missing", f"'{clean(main)}' names no event. Decide the one event this campaign bids for and is judged by"))
    elif NO_RESULT.fullmatch(plain_event(main)):
        flags.append(flag(where, "tracking", f"'{clean(main)}' counts visits, not results. Bid for an order, enquiry, call or booking, and list this under observe_only"))
    elif early_step(main):
        flags.append(flag(where, "tracking", f"'{clean(main)}' is a step before the sale or enquiry, not the result. Bid for the order, enquiry, call or booking, and "
                                             "list this under observe_only. If results are too rare to steer by, say so in the reason and confirm it with the owner", "check"))
    if isinstance(main, str) and norm(main) in {norm(event) for event in observed}:
        flags.append(flag(where, "tracking", "the bidding event also appears in observe_only"))
    if "broad" in matches and (history or 0) < rules["conversions_before_broad_match"]:
        flags.append(flag(where, "too_early", "broad match before there is a conversion record can spend on loose matches; "
                                              "start with exact and phrase"))


def check(plan, limits):
    require(isinstance(plan, dict) and plan.get("channel") == "google-search" and plan.get("version") == 1,
            "This is not a version 1 google-search plan. See references/campaign-plan.md.")
    flags, campaigns, currency = [], objects(plan, "campaigns"), str(plan.get("currency", ""))
    require(campaigns, "The plan has no campaigns.")
    field_flags(plan, KNOWN["plan"], "plan", flags)
    for entry in items(plan, "proof"):
        field_flags(entry, KNOWN["proof"], "proof", flags)
    proof = read_proof(plan)
    ceiling, planned, seen, names = plan_money(plan.get("total_budget"), "total_budget"), ZERO, {}, set()
    if not re.fullmatch("[A-Z]{3}", currency) or not ceiling:
        flags.append(flag("budget", "missing", "give a currency code and a positive total_budget for this channel"))
        currency = currency if re.fullmatch("[A-Z]{3}", currency) else ""  # never print an unchecked one
    shared = [(f"{c.get('name')} > {g.get('name')}", k["text"]) for c in campaigns for g in objects(c, "ad_groups")
              for k in objects(g, "keywords") if isinstance(k.get("text"), str)]
    for campaign in campaigns:
        name = campaign.get("name")
        require(isinstance(name, str) and name.strip(), "Every campaign needs a name.")
        if norm(name) in names:
            flags.append(flag(name, "repeated", "two campaigns have the same name"))
        names.add(norm(name))
        wants(campaign, ("purpose", "locations", "language", "reason", "assumption"), name, flags)
        field_flags(campaign, KNOWN["campaign"], name, flags)
        budget = plan_money(campaign.get("budget"), name)
        if budget is None:
            flags.append(flag(name, "missing", "no budget"))
        planned += budget or ZERO
        groups = objects(campaign, "ad_groups")
        if not groups:
            flags.append(flag(name, "empty", "no ad groups"))
        group_names = set()
        for group in groups:
            require(isinstance(group.get("name"), str) and group["name"].strip(), f"{name}: every ad group needs a name.")
            if norm(group["name"]) in group_names:
                flags.append(flag(name, "repeated", f"two ad groups are called '{clean(group['name'])}'"))
            group_names.add(norm(group["name"]))
            where = f"{name} > {group['name']}"
            check_group(group, where, limits, proof, seen, flags)
            check_negatives(group, where, [(where, k["text"]) for k in objects(group, "keywords")], flags)
        check_negatives(campaign, name, [e for e in shared if e[0].startswith(f"{name} > ")], flags)
        if not objects(campaign, "negatives") and not objects(plan, "shared_negatives"):
            flags.append(flag(name, "thin", "no negatives planned before launch", "check"))
        check_assets(campaign, name, limits, proof, flags)
        check_bidding(campaign, name, {k.get("match") for g in groups for k in objects(g, "keywords")},
                      limits["house_rules"], flags)
    check_negatives({"negatives": plan.get("shared_negatives", [])}, "shared negatives", shared, flags)
    check_protected(plan, campaigns, flags)
    if ceiling is not None and planned > ceiling:
        flags.append(flag("budget", "over_budget", f"campaigns add up to {money(planned, currency)}, more than the "
                                                   f"{money(ceiling, currency)} total"))
    for index, entry in enumerate(objects(plan, "recommendations"), 1):
        wants(entry, ("what", "reason", "assumption", "wrong_if"), f"recommendation {index}", flags)
        field_flags(entry, KNOWN["recommendation"], f"recommendation {index}", flags)
    if not objects(plan, "recommendations"):
        flags.append(flag("plan", "missing", "no recommendations with reason, assumption and what would prove them wrong"))
    return flags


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
    return report_flags(check(plan, limits), limits, args.format, practice_mode(plan, args.practice))


if __name__ == "__main__":
    run(main)
