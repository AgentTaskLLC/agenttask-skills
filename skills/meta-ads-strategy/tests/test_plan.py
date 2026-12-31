"""Meta plan and creative checks."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((SKILL / "references/plan-example.json").read_text(encoding="utf-8"))
        self.campaign = self.plan["campaigns"][0]
        self.ad_set = self.campaign["ad_sets"][0]
        self.ad = self.ad_set["ads"][0]

    def check(self, code):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "plan.json"
            path.write_text(json.dumps(self.plan), encoding="utf-8")
            done = subprocess.run([sys.executable, "-IB", str(SKILL / "scripts/check_plan.py"), "--plan", str(path),
                                   "--format", "json"], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        return done.stderr if code == 2 else json.loads(done.stdout)

    def kinds(self, code=1):
        return {f["kind"] for f in self.check(code)["flags"]}

    def test_example_is_clean_and_names_its_limits(self):
        result = self.check(0)
        self.assertEqual([f["kind"] for f in result["flags"]], ["underfunded_test"])  # left open on purpose, see SKILL.md
        self.assertIn("check the current platform documentation", result["limits_note"])

    def test_personal_wording(self):
        for text in ("Are you overweight?", "Struggling with debt? We help", "Fix your depression today", "You're broke",
                     "You people over 50 with diabetes", "As a single mum you need this", "Muslims: meet singles near you"):
            self.ad["hook"] = text
            self.assertIn("personal", self.kinds(), text)
        for text in ("Your order, your message", "Birthday cake for a single table", "What size cake feeds 14 people?",
                     "As a single payment, no extras", "Cakes for people over 50 guests", "Single tier or two tiers?"):
            self.ad["hook"] = text
            self.assertNotIn("personal", self.kinds(0), text)

    def test_an_early_step_as_the_goal_is_a_check(self):
        for value in ("Add to cart", "AddToCart", "InitiateCheckout", "Form start"):
            self.campaign["optimise_for"] = value
            found = [f for f in self.check(0)["flags"] if "a step before the sale" in f["message"]]
            self.assertEqual([f["level"] for f in found], ["check"], value)
        self.campaign["optimise_for"] = "Purchase"
        self.assertNotIn("a step before the sale", str(self.check(0)))

    def test_before_and_after(self):
        for text in ("See the before and after", "Lose 10 kg with us", "From broke baker to owner in 6 weeks"):
            self.ad["hook"] = text
            self.assertIn("before_after", json.dumps(self.check(0)), text)
        self.ad["hook"] = "Order before Friday, collect after lunch"
        self.assertNotIn("before_after", json.dumps(self.check(0)))

    def test_claims_pressure_and_cut_off(self):
        self.ad.update(hook="The best cake. Only 3 left!", headline="H" * 41, benefit="not in the text")
        self.assertLessEqual({"claim", "pressure", "cut_off", "benefit"}, self.kinds())
        self.ad.update(primary_text="x" * 130 + " easy sizes", benefit="easy sizes")
        self.assertIn("cut off", " ".join(f["message"] for f in self.check(1)["flags"]))

    def test_video_and_shapes(self):
        self.ad.update(captions=False, shapes=["1:1"], file_sizes=["1920x1080"], seconds=90)
        self.assertLessEqual({"silent", "shape", "placement", "long"}, self.kinds())

    def test_unknown_shape_is_one_flag_and_a_long_headline_only_a_check(self):
        self.ad.update(shapes=["16:9", "4:5", "9:16"], file_sizes=["1920x1080"], headline="H" * 41)
        self.ad_set["ads"][1]["headline"] = "H" * 41
        found = self.check(1)["flags"]
        self.assertEqual([f["kind"] for f in found if f["level"] == "fix"], ["shape"])
        self.assertEqual({f["level"] for f in found if f["kind"] == "cut_off"}, {"check"})

    def test_one_change_at_a_time(self):
        self.ad["offer"] = "Ten percent off"
        self.assertIn("also differ in offer", json.dumps(self.check(1)))
        self.ad["offer"] = self.ad_set["ads"][1]["offer"]
        self.ad["hook"] = self.ad_set["ads"][1]["hook"]
        self.assertIn("do not differ in hook", json.dumps(self.check(1)))

    def test_audience_tracking_and_budget(self):
        self.ad_set["audience"]["type"] = "past_visitors"
        self.ad_set["budget"] = "700"
        self.campaign.update(tracking_tested=False, restricted_category=None)
        self.assertLessEqual({"missing", "tracking", "over_budget"}, self.kinds())

    def test_thin_ad_sets(self):
        second = json.loads(json.dumps(self.ad_set))
        second["name"] = "Bristol_Parents"
        self.campaign["ad_sets"].append(second)
        self.ad_set["budget"] = second["budget"] = "300"
        self.assertEqual(self.kinds(0), {"thin", "underfunded_test"})

    def test_budget_and_timing_per_ad_set_and_version(self):
        # 600 over 30 days, 2 ads: 300 each, 10 a day. 10 x 31.50 = 315: 32 days + 5 late = day 37.
        result = self.check(0)
        whole, version = result["funding"]
        self.assertEqual((whole["what"], whole["budget"], whole["first_decision_day"], whole["enough_at_target"]),
                         ("ad set", "600", 21, True))
        self.assertEqual((version["budget"], version["per_day"], version["needed_at_target"], version["first_decision_day"],
                          version["enough_at_target"]), ("300", "10", "315", 37, False))
        self.assertIn("each of 2 versions gets about 300.00 GBP and needs 315.00 GBP", result["flags"][0]["message"])
        self.plan["target_cpa"] = "30"  # exactly enough
        self.assertEqual(self.check(0)["flags"], [])
        self.ad_set["budget"] = None  # then the campaign budget is shared out
        self.assertTrue(self.check(0)["funding"][0]["equal_split_assumed"])
        del self.plan["days"]
        self.assertEqual(self.kinds(0), {"missing"})

    def test_practice_plan(self):
        result = self.check(0)
        self.assertEqual((result["mode"], result["launch_approved"]), ("practice", False))
        self.plan["mode"] = "real"
        self.assertEqual(self.check(0)["mode"], "real")
        done = subprocess.run([sys.executable, "-IB", str(SKILL / "scripts/check_plan.py"), "--plan",
                               str(SKILL / "references/plan-example.json")], capture_output=True, text=True, timeout=60)
        self.assertIn("PRACTICE MODE", done.stdout)
        self.assertIn("each of 2 test versions", done.stdout)

    def test_only_as_a_restriction_or_as_a_claim(self):
        def kinds(text):
            self.ad["hook"] = text
            return {f["kind"] for f in self.check(0)["flags"]} & {"claim", "exclusivity", "restriction"}
        for text, kind in (("Pickup in Eugene only", "restriction"), ("Collection only", "restriction"),
                           ("We deliver only in Bristol", "restriction"), ("The only cake shop here", "exclusivity"),
                           ("Only we bake at night", "exclusivity"), ("Free pickup. The only one", "exclusivity")):
            self.assertEqual(kinds(text), {kind}, text)
        # General proof that contains the word does not back an exclusivity claim.
        self.plan["proof"].append("Collection only, stated on the order page")
        self.assertEqual(kinds("The only cake shop here"), {"exclusivity"})

    def test_proof_attached_to_one_claim(self):
        self.ad["hook"] = "Pickup in Eugene only"
        self.plan["proof"].append({"claim": "Pickup in Eugene only", "proof": "Brief, restrictions"})
        self.assertFalse({f["kind"] for f in self.check(0)["flags"]} & {"claim", "exclusivity", "restriction"})
        self.ad["hook"] = "The best in Eugene"  # the same proof backs nothing else
        self.assertIn("claim", {f["kind"] for f in self.check(0)["flags"]})
        self.plan["proof"].append({"claim": "best in Eugene", "proof": ""})
        self.assertIn("'claim' (the exact words in the ad) and 'proof'", self.check(2))

    def test_unusable_plan(self):
        self.campaign["objective"] = "virality"
        self.assertIn("awareness, traffic", self.check(2))
        self.plan = {"channel": "google-search", "version": 1}
        self.assertIn("campaign-plan.md", self.check(2))


    def test_trial_budgets_and_custom_evidence(self):
        for budget, target, day, funded in (("840", "48", 39, False), ("1120", "30", 22, True)):
            self.plan.update(total_budget=budget, target_cpa=target, days=28, conversion_delay_days=7, currency="USD")
            self.campaign["budget"] = self.ad_set["budget"] = budget
            row = self.check(0)["funding"][-1]
            self.assertEqual((row["first_decision_day"], row["enough_at_target"]), (day, funded))
        self.plan.update(conversions_per_group=20, conversion_delay_days=None)
        row = self.check(0)["funding"][-1]
        self.assertEqual((row["first_decision_day"], row["needed_at_target"]), (None, "600"))
        self.plan.update(target_cpa="0", total_budget=None)
        self.assertLessEqual({"target", "missing"}, self.kinds())

    def test_shape_test_and_hidden_changes(self):
        self.ad.update(shapes=["1:1", "9:16"], file_sizes=["1080x1080", "1080x1920"], seconds=15, description="Other")
        self.assertIn("description, seconds, shape", json.dumps(self.check(1)))
        self.ad_set["test"]["changes"] = "shape"
        self.ad.update(hook=self.ad_set["ads"][1]["hook"], seconds=12, description="5 days' notice")
        self.assertNotIn("test", self.kinds(0))
        self.ad["file_sizes"] = ["1080x1920"]
        self.assertIn("resolution", self.kinds())

    def test_invalid_hook_duplicate_version_and_wide_benefit(self):
        self.ad.update(hook={"line": "oops"})
        self.assertIn("hook must be text", self.check(2))
        self.ad.update(hook="Pick a colour", primary_text="花" * 65 + " Fast", benefit="Fast", call_to_action="Hurry")
        self.ad_set["ads"].append(dict(self.ad, name="Another"))
        issues = self.check(1)["flags"]
        self.assertLessEqual({"benefit", "pressure", "test"}, {x["kind"] for x in issues})
        self.assertIn("repeat the same", str(issues))


if __name__ == "__main__":
    unittest.main()
