"""Calculator and shared number reading. The same file is used in both advertising skills."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal as D
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPT = SKILL / "scripts/economics.py"
spec = importlib.util.spec_from_file_location("ads_common_under_test", SKILL / "scripts/ads_common.py")
ads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ads)


class EconomicsTests(unittest.TestCase):
    def setUp(self):
        self.brief = json.loads((SKILL / "references/brief-example.json").read_text(encoding="utf-8"))
        self.market = self.brief["markets"][0]
        self.search, self.meta = (self.market["channels"][name] for name in ("google-search", "meta"))
        self.meta.update(test_groups=1, versions_per_group=1)  # affordable, so that a test sees only its own change

    def shipped_meta(self):
        """The example as it ships: its Meta test costs more than the budget."""
        self.meta.update(test_groups=2, versions_per_group=2)

    def run_brief(self, *args, code=0, brief=None):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "brief.json"
            path.write_text(json.dumps(self.brief if brief is None else brief), encoding="utf-8")
            done = subprocess.run([sys.executable, "-IB", str(SCRIPT), "--brief", str(path), *args],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        return done

    def result(self, code=0):
        return json.loads(self.run_brief("--format", "json", code=code).stdout)

    def test_limits_by_hand(self):
        # 85 - 45 = 40 left per sale. Keep 10% of 85 = 8.50, so 31.50 may be spent.
        unit = self.result()["markets"][0]["unit"]
        self.assertEqual((unit["break_even_cpa"], unit["target_cpa"]), ("40", "31.5"))
        self.assertEqual((unit["break_even_roas"], unit["target_roas"]), ("2.125", "2.6984"))

    def test_an_early_step_as_the_goal_is_a_caution(self):
        self.brief["goal"]["main_conversion"] = "Add to cart"
        self.assertIn("a step before the sale", str(self.result()["cautions"]))
        self.brief["goal"]["main_conversion"] = "Paid cake order"
        self.assertNotIn("a step before the sale", str(self.result()["cautions"]))

    def test_forecast_by_hand(self):
        channel = self.result()["markets"][0]["channels"][0]
        low, base, high = (channel["forecast"][k] for k in ("low", "base", "high"))
        # Low: 900 / 1.50 = 600 clicks x 2.5% = 15 orders at 60. 15 x 40 - 900 = -300.
        self.assertEqual([low[k] for k in ("clicks", "conversions", "cpa", "first_order_revenue", "contribution_after_ads")],
                         ["600", "15", "60", "1275", "-300"])
        self.assertEqual(base["cpa"], "27.5")
        # High: 900 / 0.80 = 1125 clicks x 5.5% = 61.875 orders.
        self.assertEqual((high["clicks"], high["conversions"]), ("1125", "61.875"))
        self.assertEqual([c["within_target"] for c in (low, base, high)], [False, True, True])
        self.assertLess(low["roughly_from"], 15)
        self.assertGreater(low["roughly_to"], 15)
        self.assertEqual(channel["conversion_rate_needed"], "0.0349")  # 1.10 / 31.50
        self.assertEqual(channel["highest_affordable_cpc"], "1.26")    # 31.50 x 4%

    def test_budget_sufficiency(self):
        self.shipped_meta()
        google, meta = self.result(code=1)["markets"][0]["channels"]
        self.assertEqual((google["learning"]["money_needed"], google["learning"]["enough"]), ("550", True))
        # 2 ad sets x 2 versions x 10 x 32 = 1,280. One complete test needs 640, more than the 600 there is.
        self.assertEqual((meta["learning"]["money_needed"], meta["learning"]["enough"]), ("1280", False))
        self.assertEqual((meta["learning"]["groups_affordable"], meta["learning"]["first_decision_day"]), (0, 69))
        self.assertEqual(meta["learning"]["groups_affordable_one_version"], 1)
        self.search["past_cpa"] = "50"
        google = self.result(code=1)["markets"][0]["channels"][0]
        self.assertEqual((google["learning"]["money_needed"], google["learning"]["enough"]), ("1000", False))

    def test_groups_day_and_delay_are_shown_when_the_budget_passes(self):
        # 900 at 27.50 x 10 = 3.27 groups; 550 / 30 a day = 19 days, plus 5 late = day 24.
        text = self.run_brief("--channel", "google-search").stdout
        self.assertIn("learn from? Yes", text)
        for part in ("Ad groups the money covers | 3 at the planning cost, 2 at the target cost", "Spending days needed | 19",
                     "Delay for late conversions | 5 days", "First fair decision | around day 24", "fits inside the planned 30 days"):
            self.assertIn(part, text)
        self.search["budget"] = "0"
        self.assertIn("none: there is no daily budget", self.run_brief("--channel", "google-search", code=1).stdout)
        self.search["conversion_delay_days"] = None
        self.assertIn("cannot be worked out", self.run_brief("--channel", "google-search", code=1).stdout)

    def test_headline_counts_complete_tests(self):
        # 1,120 over 28 days, 10 conversions per version, 0.90 / 3.6% = 25 a conversion, target 30. Two versions
        # need 500 at 25 and 600 at 30: 2 and 1 complete tests. 20 a day each: 13 and 15 days, plus 7.
        self.market["total_budget"] = None
        self.market["economics"].update(price="90", variable_cost="51")
        meta = self.market["channels"]["meta"]
        meta.update(budget="1120", days=28, test_groups=1, versions_per_group=2, learning_window_days=28, conversion_delay_days=7,
                    cpc={"low": "0.8", "base": "0.9", "high": "1"}, conversion_rate={"low": "0.03", "base": "0.036", "high": "0.04"})
        study = self.result(code=1)["markets"][0]["channels"][1]["learning"]
        self.assertEqual([study[k] for k in ("groups_affordable", "groups_affordable_at_target", "first_decision_day",
                                             "first_decision_day_at_target")], [2, 1, 20, 22])
        self.market["total_budget"] = "5000"
        text = self.run_brief("--channel", "meta").stdout
        self.assertIn("pays for 2 complete test(s) at the planning cost, each comparing 2 test versions. The first fair comparison is around day 20", text)
        self.assertIn("covers (one ad set with 2 test versions) | 2 at the planning cost, 1 at the target cost", text)
        self.assertLess(text.index("Complete tests"), text.index("covered with only one test version"))
        self.assertNotIn("day 14", text.split("Shared out equally")[0])

    def test_exactly_enough_money_is_enough(self):
        # 1,000 over 3 days: a rounded daily amount times 3 falls just short of 1,000.
        self.search.update(budget="1000", days=3, past_cpa="25", test_groups=4, learning_window_days=3)
        self.market["total_budget"] = "2000"
        study = self.result()["markets"][0]["channels"][0]["learning"]
        self.assertEqual((study["enough"], study["groups_affordable"], study["days_needed_at_this_pace"]), (True, 4, 3))

    def test_plan_that_cannot_work_is_never_ready(self):
        """No scenario works: not launch-ready in the field, the exit code or the first lines."""
        for mode in ("real", "practice"):
            for change, reason in (({"variable_cost": "90"}, "loses money or earns nothing"), ({"variable_cost": "85"}, "loses money or earns nothing"),
                                   ({"variable_cost": "80", "profit_to_keep_rate": "0.2"}, "more than a sale earns"),
                                   ({"variable_cost": "75", "profit_to_keep_rate": "0"}, "every scenario loses money"),
                                   ({"variable_cost": "70", "profit_to_keep_rate": "0.1"}, "no scenario meets your target")):
                with self.subTest(mode=mode, change=change):
                    self.brief["mode"] = mode
                    economics = self.market["economics"]
                    before = dict(economics)
                    economics.update(change)
                    result = json.loads(self.run_brief("--format", "json", "--channel", "google-search", code=1).stdout)
                    self.assertFalse(result["launch_ready"])
                    self.assertFalse(result["simulated_ready"])
                    self.assertIn(reason, " ".join(result["blockers"]))
                    text = self.run_brief("--channel", "google-search", code=1).stdout
                    self.assertIn("**Do not spend", "\n".join(text.splitlines()[:5]))
                    self.assertNotIn("all marked yes", text)
                    self.assertNotIn("n/ax", text)
                    economics.clear()
                    economics.update(before)

    def test_a_missed_target_above_break_even_warns_and_does_not_block(self):
        self.brief["mode"] = "real"
        self.search["past_cpa"] = "35"  # above the 31.50 target, below the 40 break-even
        result = self.result()
        self.assertTrue(result["launch_ready"])
        self.assertIn("own past cost, 35.00 GBP", " ".join(result["cautions"]))

    def test_ready_never_stands_above_a_loss_or_an_unfunded_test(self):
        """One good scenario is a hope. Past cost, the base case and the price of the test decide."""
        cases = (({"past_cpa": "120", "budget": "9000"}, {}, "own past cost, 120.00 GBP per conversion, is above the 40.00 GBP break-even"),
                 ({}, {"variable_cost": "66", "profit_to_keep_rate": "0"}, "the base case loses money, at 27.50 GBP per conversion against a break-even of 19.00 GBP"),
                 ({"budget": "40"}, {}, "needs 550.00 GBP and has 40.00 GBP"),
                 ({"budget": "549"}, {}, "needs 550.00 GBP and has 549.00 GBP"),
                 ({"budget": "0"}, {}, "no budget for the selected channels"))
        self.market["total_budget"] = "20000"
        channel, economics = dict(self.search), dict(self.market["economics"])
        for mode in ("real", "practice"):
            for change, unit, reason in cases:
                with self.subTest(mode=mode, change=change, unit=unit):
                    self.brief["mode"] = mode
                    self.search.update(change)
                    self.market["economics"].update(unit)
                    result = json.loads(self.run_brief("--format", "json", "--channel", "google-search", code=1).stdout)
                    self.assertIs(result["launch_ready"], False)
                    self.assertIs(result["simulated_ready"], False if mode == "practice" else None)
                    self.assertIn(reason, " ".join(result["blockers"]))
                    self.assertEqual(len(result["blockers"]), 1, result["blockers"])
                    text = self.run_brief("--channel", "google-search", code=1).stdout
                    self.assertIn("**Do not spend", "\n".join(text.splitlines()[:5]))
                    self.assertNotIn("all marked yes", text)
                    self.assertNotIn("| Simulated | passes", text)
                    self.search.update(channel)
                    self.market["economics"].update(economics)
        self.brief["mode"] = "real"
        self.search["budget"] = "550"  # exactly the price of the test
        self.assertTrue(self.result()["launch_ready"])

    def test_enough_money_to_learn_is_no_reason_to_spend(self):
        note = "It is no reason to spend"
        self.assertNotIn(note, self.run_brief().stdout)
        self.market["economics"]["variable_cost"] = "90"
        text = self.run_brief(code=1).stdout
        self.assertIn("learn from? Yes", text)
        self.assertIn(note, text)

    def test_a_result_for_one_channel_names_the_other(self):
        self.brief["mode"] = "real"
        self.shipped_meta()
        self.assertFalse(self.result(code=1)["launch_ready"])
        result = json.loads(self.run_brief("--format", "json", "--channel", "google-search").stdout)
        self.assertEqual((result["launch_ready"], result["not_judged"]), (True, ["Bristol, Meta (Facebook and Instagram)"]))
        self.assertIn("Not judged here: Bristol, Meta", self.run_brief("--channel", "google-search").stdout)
        self.assertEqual(self.result(code=1)["not_judged"], [])

    def test_repeat_purchases_are_asked_for_only_when_used(self):
        economics = self.market["economics"]
        economics.update(purchases_per_customer=None, days_between_purchases=None)
        result = self.result()
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["markets"][0]["unit"]["target_cpa"], "31.5")
        self.assertIn("One purchase per customer is counted", result["markets"][0]["unit"]["purchases_assumption"])
        self.assertIn("One purchase per customer is counted", self.run_brief().stdout)
        economics["purchases_per_customer"] = "1.3"
        self.assertIn("1.3 purchases per customer in the brief are not used", self.run_brief().stdout)
        economics.update(count_value_of="all_purchases", purchases_per_customer=None)
        self.assertEqual(self.result(code=1)["missing"], ["markets[0].economics.purchases_per_customer"])

    def test_missing_paths_are_valid_and_readable(self):
        second = copy.deepcopy(self.market)
        second.update(name="Eugene", currency="USD")
        second["economics"]["price"] = None
        self.brief["markets"].append(second)
        path, = self.result(code=1)["missing"]
        self.assertEqual(path, "markets[1].economics.price")
        text = self.run_brief(code=1).stdout
        self.assertIn("- Market 2 (Eugene): economics.price", text)
        self.assertNotIn("markets[", text)
        second["economics"]["price"] = 85
        self.assertIn("markets[1].economics.price", self.run_brief(code=2).stderr)

    def test_contribution_is_not_called_profit(self):
        text = self.run_brief().stdout
        self.assertIn("Contribution after ad spend, before fixed costs and taxes", text)
        self.assertNotIn("Profit after ad", text)

    def test_budget_and_timing_per_group_and_version(self):
        # Meta: 600 over 30 days, 2 ad sets with 2 ads each = 150 per ad, 5 a day. 10 x 31.50 = 315 = 63 days + 5.
        self.shipped_meta()
        group, version = self.result(code=1)["markets"][0]["channels"][1]["learning"]["split"]
        self.assertEqual((group["scope"], group["count"], group["budget"], group["daily"]), ("group", 2, "300", "10"))
        self.assertEqual((version["scope"], version["count"], version["budget"], version["daily"]), ("version", 4, "150", "5"))
        self.assertEqual(version["at_target_cost"], {"money_needed": "315", "enough": False, "days_needed": 63,
                                                     "first_decision_day": 68})
        text = self.run_brief("--channel", "meta", code=1).stdout
        self.assertIn("underfunded even if every conversion costs only your target", text)
        meta = self.market["channels"]["meta"]
        meta.update(test_groups=1, versions_per_group=1)
        self.assertNotIn("underfunded", self.run_brief("--channel", "meta").stdout)
        meta["versions_per_group"] = 2  # one ad set is funded, its two versions are not (300 against 315)
        self.assertIn("Each test version has 300.00 GBP and needs 315.00 GBP", self.run_brief("--channel", "meta", code=1).stdout)
        del meta["versions_per_group"]
        self.assertIn("`versions_per_group` is not in the brief", self.run_brief("--channel", "meta").stdout)

    def test_practice_is_never_launch_readiness(self):
        result = self.result()
        self.assertEqual((result["mode"], result["simulated_ready"], result["launch_ready"]), ("practice", True, False))
        text = self.run_brief().stdout
        for part in ("(practice)", "PRACTICE MODE", "| Simulated | passes", "| Confirmed for launch | NO."):
            self.assertIn(part, text)
        self.brief["readiness"]["billing_ready"] = "no"
        self.assertIn("does not pass, open: billing ready", self.run_brief(code=1).stdout)
        self.brief["readiness"]["billing_ready"] = "yes"
        for brief_mode in ("real", None):
            self.brief.pop("mode", None)
            if brief_mode:
                self.brief["mode"] = brief_mode
            result = self.result()
            self.assertEqual((result["mode"], result["simulated_ready"], result["launch_ready"]), ("real", None, True))
            self.assertNotIn("PRACTICE", self.run_brief().stdout)
        self.assertIn("PRACTICE MODE", self.run_brief("--practice").stdout)
        self.brief["tracking"]["consent"] = None  # answers are yes, but the brief has a gap
        self.assertFalse(self.result(code=1)["launch_ready"])
        self.assertIn("Not ready to spend yet", self.run_brief(code=1).stdout)
        self.brief["mode"] = "demo"
        self.assertIn("mode must be", self.run_brief(code=2).stderr)

    def test_every_assumption_is_shown(self):
        text = self.run_brief().stdout
        for part in ("Owner's guess from 2025 order-page analytics", "Assumed cost per click", "1.50 GBP", "2.50%",
                     "not predictions", "Fixed costs"):
            self.assertIn(part, text)

    def test_leads_and_margin_rate(self):
        # A lead: 25% become customers, 40% margin on 1,000, keep 10% -> (400 - 100) x 0.25 = 75.
        self.market["economics"].update(price="1000", variable_cost=None, margin_rate="0.4", customers_per_conversion="0.25")
        unit = self.result()["markets"][0]["unit"]
        self.assertEqual((unit["break_even_cpa"], unit["target_cpa"], unit["break_even_roas"]), ("100", "75", "2.5"))

    def test_repeat_purchases_and_payback(self):
        self.market["economics"].update(count_value_of="all_purchases", purchases_per_customer="3", days_between_purchases=30)
        self.search.update(past_cpa="90", budget="1800")
        self.market["total_budget"] = "5000"
        market = self.result()["markets"][0]
        self.assertEqual((market["unit"]["break_even_cpa"], market["unit"]["target_cpa"]), ("120", "94.5"))
        self.assertEqual(market["channels"][0]["payback"], {"purchases_needed": 3, "days": 60, "recovered": True})
        self.assertIn("have not happened yet", self.run_brief().stdout)

    def test_unprofitable_offer(self):
        self.market["economics"]["variable_cost"] = "90"
        self.assertIsNone(self.result(code=1)["markets"][0]["unit"]["break_even_cpa"])
        self.assertIn("loses money or earns nothing before any advertising", self.run_brief(code=1).stdout)
        self.market["economics"].update(variable_cost="80", profit_to_keep_rate="0.2")
        self.assertIn("more than a sale earns", self.run_brief(code=1).stdout)

    def test_unknowns_are_listed_not_guessed(self):
        self.market["economics"]["variable_cost"] = None
        self.search["cpc"] = {"low": None, "base": "1", "high": "2"}
        self.brief["tracking"]["last_test"] = None
        result = self.result(code=1)
        for gap in ("markets[0].channels.google-search.cpc.low", "tracking.last_test",
                    "markets[0].economics.variable_cost (or margin_rate)"):
            self.assertIn(gap, result["missing"])
        self.assertIsNone(result["markets"][0]["unit"])
        self.assertIsNone(result["markets"][0]["channels"][0]["forecast"])
        self.assertIn("Not guessed", self.run_brief(code=1).stdout)

    def test_not_ready_and_over_budget(self):
        self.brief["mode"] = "real"
        self.brief["readiness"]["tracking_tested"] = "unknown"
        self.market["total_budget"] = "1000"
        text = self.run_brief(code=1).stdout
        self.assertIn("Not ready to spend yet", text)
        self.assertIn("more than the 1,000.00 GBP total", text)

    def test_zero_budget_and_two_currencies(self):
        self.search["budget"] = "0"
        second = copy.deepcopy(self.market)
        second.update(name="Dublin", currency="EUR")
        self.brief["markets"].append(second)
        result = self.result()
        self.assertEqual([m["currency"] for m in result["markets"]], ["GBP", "EUR"])
        self.assertEqual(result["markets"][0]["channels"][0]["forecast"]["base"]["conversions"], "0")

    def test_bad_values_are_explained(self):
        cases = [(self.market["economics"], "price", 85, "as text"), (self.market["economics"], "price", "85 GBP", "without symbols"),
                 (self.search, "conversion_rate", {"low": "2.5", "base": "4", "high": "5"}, "fraction"),
                 (self.search, "cpc", {"low": "3", "base": "2", "high": "1"}, "rising order"),
                 (self.search, "days", 0, "at least 1"), (self.market, "currency", "pounds", "three-letter"),
                 (self.market["economics"], "margin_rate", "0.4", "not both"), (self.brief, "version", 1, "version 2")]
        for holder, key, value, message in cases:
            with self.subTest(key=key, value=value):
                old = holder[key]
                holder[key] = value
                self.assertIn(message, self.run_brief(code=2).stderr)
                holder[key] = old

    def test_help_and_missing_file(self):
        for args, code in ((["--help"], 0), (["--brief", "no-such-file.json"], 2), ([], 2)):
            done = subprocess.run([sys.executable, "-IB", str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, code)
            self.assertNotIn("Traceback", done.stderr)


class GoalTests(unittest.TestCase):
    """A return target gets the same small-sample caution as a cost target."""

    def goal(self, value="4000", conversions="160", left_out="", **targets):
        args = type("Args", (), {"min_conversions": D(10), "target_cpa": None, "target_roas": None, **targets})()
        rows = [{"spend": D(1000), "conversions": D(conversions), "value": D(value)}]
        return ads.Goal(args, ads.measure(rows), "GBP", left_out)

    def verdict(self, goal, spend, conversions, value):
        item = ads.measure([{"spend": D(spend), "conversions": D(conversions), "value": D(value)}])
        return (*goal.judge(item), goal.excess(item), goal.excess_basis(item))

    def test_near_misses_could_be_luck(self):
        goal = self.goal(target_roas=D(3))
        verdict, reason, excess, basis = self.verdict(goal, 100, 11, 295)
        self.assertEqual(verdict, "watch")
        self.assertIn("2.95x against 3x", reason)
        self.assertIn("could still be luck", reason)
        verdict, reason, excess, basis = self.verdict(goal, 200, 24, 599)
        self.assertEqual(verdict, "watch")
        self.assertIn("2.995x against 3x", reason)  # never "3x against 3x"
        self.assertEqual(self.verdict(goal, 200, 24, 600)[0], "winner")

    def test_clear_misses_are_still_found(self):
        goal = self.goal(target_roas=D(3))  # 25 a conversion in the file, so 8.33 may be spent on one
        self.assertEqual(self.verdict(goal, 100, 3, 75)[0], "loser")   # 12 due at 25 each
        self.assertEqual(self.verdict(goal, 25, 0, 0)[0], "waste")     # 3 due
        self.assertEqual(self.verdict(goal, 20, 0, 0)[0], "thin")
        self.assertEqual(self.verdict(goal, 20, 4, 100)[0], "thin")    # good return, few conversions
        self.assertEqual(self.verdict(goal, 100, 9, 45)[0], "watch")   # usual number, low value, under ten
        self.assertEqual(self.verdict(goal, 100, 12, 60)[0], "loser")  # the same with enough conversions
        self.assertEqual(self.verdict(goal, 100, 12, 0)[0], "unknown")
        self.assertEqual(self.goal(value="0", target_roas=D(3)).judge(
            {"spend": D(500), "conversions": D(0), "value": D(0), "roas": D(0)})[0], "unknown")

    def test_both_targets_agree_when_every_order_is_worth_the_same(self):
        by_return, by_cost = self.goal(target_roas=D(4)), self.goal(target_cpa=D("6.25"))  # 25 / 4
        for spend in (5, 18, 20, 60, 100, 150, 300):
            for count in (0, 1, 5, 9, 10, 16, 30):
                case = (spend, count, count * 25)
                first, second = self.verdict(by_return, *case), self.verdict(by_cost, *case)
                self.assertEqual((first[0], first[2]), (second[0], second[2]), case)

    def test_amount_is_never_negative_and_explained(self):
        goal = self.goal(target_roas=D(3))
        for case, amount in (((100, 20, 150), 50), ((100, 20, 270), 10), ((100, 20, 600), 0), ((100, 0, 0), 100)):
            self.assertEqual(self.verdict(goal, *case)[2], D(amount), case)
        self.assertIn("less the 50.00 GBP that revenue of 150.00 GBP allows at 3x", self.verdict(goal, 100, 20, 150)[3])
        self.assertIn("whole 100.00 GBP", self.verdict(goal, 100, 0, 0)[3])
        cost = self.goal(target_cpa=D(10))
        self.assertIn("20.00 GBP that 2 conversions may cost at 10.00 GBP", self.verdict(cost, 100, 2, 0)[3])

    def test_missing_values_do_not_lower_the_average(self):
        args = type("Args", (), {"min_conversions": D(10), "target_cpa": None, "target_roas": D(3)})()
        rows = [{"spend": D(100), "conversions": D(10), "value": D(600)}, {"spend": D(100), "conversions": D(10), "value": D(0)}]
        total = ads.measure(rows)
        goal = ads.Goal(args, total, "GBP")
        self.assertEqual(goal.value_each, D(60))  # not 30
        self.assertIsNone(goal.unjudged(total))   # 3x is already met by the values there are
        goal.roas = D(4)
        self.assertIn("10 of the 20 conversions have no recorded value", goal.unjudged(total))

    def test_ties_are_named(self):
        goal = self.goal(target_cpa=D(30))
        def ad(name, spend, count):
            item = ads.measure([{"spend": D(spend), "conversions": D(count), "value": D(0)}])
            return {**item, "label": name, "verdict": goal.judge(item)[0]}
        first, second, third = ad("one", 280, 14), ad("two", 320, 16), ad("three", 320, 16)
        top = goal.leaders([first, second, ad("dear", 290, 10)])
        self.assertEqual(([s["label"] for s in top["tied"]], top["pick"]["label"]), (["two", "one"], "two"))
        self.assertIn("16 against 14", top["tie_broken_by"])
        top = goal.leaders([first, second, third])
        self.assertEqual((top["pick"], top["tie_broken_by"]), (None, None))
        self.assertEqual(ads.best_result([ad("dear", 290, 10), first], goal)["tie"], False)
        self.assertIsNone(goal.leaders([]))

    def segments(self, goal, *figures):
        rows = [{"ad": name, "spend": D(spend), "conversions": D(count), "value": D(value)} for name, spend, count, value in figures]
        return {s["label"]: s for s in ads.segment(rows, lambda r: r["ad"], lambda name, _: name, ads.measure(rows), goal)}

    def test_equal_results_are_not_better_than_average(self):
        goal = self.goal(value="0", conversions="50")  # no target: 20 a conversion on average
        found = self.segments(goal, ("one", 500, 25, 0), ("two", 500, 25, 0))
        self.assertEqual([(s["reading"], s["verdict"]) for s in found.values()], [("at the average", "average")] * 2)
        self.assertIsNone(ads.best_result(list(found.values()), goal))
        found = self.segments(goal, ("one", 300, 20, 0), ("two", 300, 20, 0), ("dear", 400, 10, 0))
        self.assertEqual([found[k]["reading"] for k in ("one", "two")], ["shares the best result"] * 2)
        self.assertEqual(found["dear"]["reading"], "worse than average")
        found = self.segments(goal, ("one", 300, 20, 0), ("two", 320, 20, 0), ("dear", 380, 10, 0))
        self.assertEqual([found[k]["reading"] for k in ("one", "two")], ["better than average"] * 2)

    def test_low_order_values_are_flagged_only_if_they_matter(self):
        goal = self.goal(value="6000", conversions="10", target_roas=D(6))  # 600 a conversion, so 100 may be spent on one
        found = self.segments(goal, ("big", 300, 3, 57), ("crumb", 20, 1, 1), ("near", 300, 3, 1700))
        self.assertEqual([(found[k]["verdict"], found[k]["low_value"]) for k in ("big", "crumb", "near")],
                         [("watch", True), ("watch", False), ("watch", False)])
        self.assertEqual(found["big"]["reading"], "below target return, check order values")

    def test_the_average_says_what_it_leaves_out(self):
        for goal in (self.goal(left_out="brand searches"), self.goal(left_out="brand searches", target_roas=D(3))):
            said = goal.rule() + (goal.text() if not goal.stated else goal.judge(
                {"spend": D(100), "conversions": D(0), "value": D(0), "roas": D(0)})[1])
            self.assertEqual(said.count("(brand searches left out)"), 2, said)
        self.assertNotIn("left out", self.goal(target_roas=D(3)).rule())

    def test_meeting_a_target_on_few_conversions_is_not_a_plain_yes(self):
        goal = self.goal(target_cpa=D(30))
        few, enough = (ads.measure([{"spend": D(count * 20), "conversions": D(count), "value": D(0)}]) for count in (2, 20))
        self.assertIn("meets your target 30.00 GBP per conversion. That is too few conversions to rely on.", ads.summary(few, [], goal, "GBP", []))
        self.assertNotIn("too few", ads.summary(enough, [], goal, "GBP", []))

    def test_printed_rule_is_the_rule_used(self):
        rule = self.goal(target_roas=D(3)).rule()
        for part in ("return of 3x", "own average value per conversion", "1 time in 20", "25.00 GBP each", "8.33 GBP"):
            self.assertIn(part, rule)
        self.assertNotIn("average value", self.goal(target_cpa=D(10)).rule())


class NumberTests(unittest.TestCase):
    def test_formats(self):
        for raw, style, value in (("1,234.50", ".", "1234.50"), ("1.234,50 \u20ac", ",", "1234.50"), ("$1,234", ".", "1234"),
                                  ("CA$12.10", ".", "12.10"), ("1 234,5", ",", "1234.5"), ("1'234.50", ".", "1234.50"),
                                  ("GBP 7", ".", "7"), (".5", ".", "0.5"), ("\u00a30.00", ".", "0")):
            self.assertEqual(ads.number(raw, style), D(value), raw)
        for raw in ("", " --", "-", "n/a"):
            self.assertIsNone(ads.number(raw))
        for raw in ("12k", "1e5", "pending", "-5", "1,23,456", "1.2.3", "=1+1", "$"):
            with self.assertRaises(ads.Invalid, msg=raw):
                ads.number(raw)
        with self.assertRaises(ads.Invalid):
            ads.number("1.5", whole=True)

    def test_decimal_style_is_proven_or_refused(self):
        self.assertEqual(ads.find_style([("1.234,50", False)]), ",")
        self.assertEqual(ads.find_style([("1,234", True), ("2,500", False)]), ".")
        self.assertEqual(ads.find_style([("12", True)]), ".")
        for cells in ([("1,234", False)], [("1.5", False), ("1,5", False)]):
            with self.assertRaises(ads.Invalid):
                ads.find_style(cells)

    def test_shares(self):
        self.assertEqual(ads.share("< 10%"), ("<", D("0.1")))
        self.assertEqual(ads.share("31,40%", ","), ("", D("0.314")))
        self.assertIsNone(ads.share("--"))

    def test_evidence_rule(self):
        # No conversions after three times the target cost: e^-3 = 4.98%, just inside 1 in 20.
        self.assertLessEqual(ads.chance_at_most(D(0), D(3)), ads.CHANCE)
        self.assertGreater(ads.chance_at_most(D(0), D("2.9")), ads.CHANCE)
        self.assertAlmostEqual(float(ads.chance_at_most(D(2), D(4))), 0.2381, places=4)
        self.assertTrue(ads.differs(D(50), D(1000), D(20), D(1000)))
        self.assertFalse(ads.differs(D(5), D(100), D(3), D(100)))

    def test_labels_are_made_safe(self):
        self.assertEqual(ads.clean("cake | sam@example.com\n+44 7700 900123"), "cake / [email removed #1] [number removed #1]")
        self.assertEqual(ads.clean("2026-11-02 - 2026-11-29"), "2026-11-02 - 2026-11-29")
        self.assertEqual(len(ads.clean("x" * 500)), 80)


    def test_large_counts_and_tiny_rates(self):
        self.assertAlmostEqual(float(ads.chance_at_most(D(200000), D(200000))), 0.5, places=2)
        self.assertEqual(ads.chance_at_most(D(200000), D(400000)), 0)
        self.assertEqual(ads.chance_at_most(D(400000), D(200000)), 1)
        self.assertEqual(json.loads(ads.to_json(D("0.000001"))), "0.000001")
        self.assertEqual(ads.rounded(D("1e30")), D("1e30"))


if __name__ == "__main__":
    unittest.main()
