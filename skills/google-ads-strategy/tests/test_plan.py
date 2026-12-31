"""Google Search plan checks."""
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
        self.group = self.campaign["ad_groups"][0]
        self.ad = self.group["ads"][0]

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
        self.assertEqual(result["flags"], [])
        self.assertIn("check the current platform documentation", result["limits_note"])

    def test_main_conversion_is_required(self):
        """Missing, null, blank or not text: the plan does not say what it bids for."""
        for value in ("TBD", "to be decided", "n/a", "?", "todo", "main conversion"):
            self.campaign["primary_conversion"] = value
            self.assertIn("names no event", str(self.check(code=1)["flags"]), value)
        for value in ("Page view", "page_view", "PageView", "All sessions", "Clicks", "Website visits"):
            self.campaign["primary_conversion"] = value
            self.assertIn("counts visits, not results", str(self.check(code=1)["flags"]), value)
        self.campaign["observe_only"] = ["Page view"]  # the example lists early steps there, which would be a second flag
        for value in ("Add to cart", "add_to_cart", "AddToCart", "Added a cake to the basket", "Begin checkout", "InitiateCheckout", "checkout started", "Checkout", "Cart", "View item",
                      "Form start", "Started the enquiry form", "Brochure download", "Add payment info", "In den Warenkorb"):
            self.campaign["primary_conversion"] = value
            result = self.check(code=0)
            self.assertEqual([f["level"] for f in result["flags"] if "a step before the sale" in f["message"]], ["check"], value)
        for value in ("Paid cake order", "Lead form sent", "Store visit booked", "Click to call", "Test drive booked", "Purchase", "Checkout completed", "Quote request submitted", "App install"):
            self.campaign["primary_conversion"] = value
            self.assertNotIn("primary_conversion", str(self.check(0)["flags"]), value)
        self.campaign.pop("primary_conversion")
        for value in ("absent", None, " ", 3):
            if value != "absent":
                self.campaign["primary_conversion"] = value
            found = [f["message"] for f in self.check(1)["flags"] if f["level"] == "fix"]
            self.assertEqual([m[:28] for m in found], ["fill in 'primary_conversion'"], value)

    def test_example_does_not_state_a_platform_rule_about_plurals(self):
        text = (SKILL / "references/plan-example.json").read_text(encoding="utf-8")
        self.assertNotIn("do not cover plurals", text)
        self.assertIn("check the current platform rules", text)

    def test_length_edges(self):
        self.ad["headlines"][0] = "Birthday Cake " + "x" * 16  # exactly 30
        self.check(0)
        self.ad["headlines"][0] += "x"
        self.assertIn("too_long", self.kinds())
        self.ad["headlines"][0] = "{KeyWord:Birthday Cakes Bristol}"  # fallback text is 22
        self.check(0)
        self.ad["headlines"][1] = "\u8a95\u751f\u65e5\u30b1\u30fc\u30ad" * 3  # 18 wide characters count as 36
        self.assertIn("36 characters", json.dumps(self.check(1)))

    def test_copy(self):
        self.ad["headlines"] = ["Birthday Cakes in Bristol", "Bristol Birthday Cakes In"]
        self.ad["descriptions"][0] = "The best cakes in town. Hurry!! 98% of customers agree."
        self.assertLessEqual({"repeated", "too_few", "claim", "pressure", "style"}, self.kinds())
        self.ad["paths"] = ["one", "two", "three"]
        self.assertIn("too_many", self.kinds())

    def test_negatives_that_hurt(self):
        self.campaign["negatives"].append({"text": "cake", "match": "broad", "reason": "test", "must_not_block": ["bread"]})
        self.assertIn("would be blocked", json.dumps(self.check(1)))
        self.campaign["negatives"][-1] = {"text": "free birthday", "match": "phrase", "reason": "test",
                                          "must_not_block": ["gluten free birthday cake"]}
        self.assertIn("you marked as valuable", json.dumps(self.check(1)))
        self.campaign["negatives"][-1]["match"] = "exact"
        self.check(0)

    def test_every_negative_needs_a_protected_search(self):
        for value in ([], ["  "], None):
            entry = {"text": "vacancy", "match": "phrase", "reason": "People looking for work"}
            if value is not None:
                entry["must_not_block"] = value
            for holder, key in ((self.plan, "shared_negatives"), (self.campaign, "negatives"), (self.group, "negatives")):
                with self.subTest(value=value, key=key):
                    holder[key].append(entry)
                    self.assertEqual(self.kinds(), {"unprotected"})
                    holder[key].pop()

    def test_protected_searches_meet_every_applicable_negative(self):
        # Protected by a shared negative, stopped by one on the campaign.
        self.plan["shared_negatives"][0]["must_not_block"] = ["wedding cake bristol"]
        found = self.check(1)["flags"]
        self.assertEqual([f["kind"] for f in found], ["blocked"])
        self.assertIn("phrase negative 'wedding' in Bristol", found[0]["message"])
        # A second campaign without that negative leaves one route open: a question, not an error.
        second = json.loads(json.dumps(self.campaign))
        second.update(name="Weddings", budget="0", negatives=[])
        for group in second["ad_groups"]:
            group["keywords"] = [{**k, "match": "exact", "text": k["text"] + " party"} for k in group["keywords"]]
        self.plan["campaigns"].append(second)
        found = self.check(0)["flags"]
        self.assertEqual([(f["kind"], f["level"]) for f in found], [("partly_blocked", "check")])
        self.assertIn("Weddings", found[0]["message"])
        # A negative in one group does not apply to a search protected in another.
        self.plan["campaigns"].pop()
        self.plan["shared_negatives"][0]["must_not_block"] = ["birthday cake bristol"]
        self.group["negatives"] = [{"text": "anniversary", "match": "phrase", "reason": "Other group", "must_not_block": ["birthday cake"]}]
        self.campaign["ad_groups"][1]["negatives"] = [{"text": "birthday", "match": "phrase", "reason": "Other group",
                                                       "must_not_block": ["anniversary cake bristol"]}]
        self.assertNotIn("blocked", {f["kind"] for f in self.check(0)["flags"]})

    def test_practice_plan(self):
        result = self.check(0)
        self.assertEqual((result["mode"], result["launch_approved"]), ("practice", False))
        self.plan["mode"] = "real"
        self.assertEqual(self.check(0)["mode"], "real")
        example = str(SKILL / "references/plan-example.json")
        done = subprocess.run([sys.executable, "-IB", str(SKILL / "scripts/check_plan.py"), "--plan", example],
                              capture_output=True, text=True, timeout=60)
        self.assertIn("PRACTICE MODE", done.stdout)
        self.assertIn("never confirms that a campaign is ready to launch", done.stdout)

    def test_structure(self):
        self.group["landing_page"] = ""
        self.group["keywords"] += [dict(self.group["keywords"][0]), {"text": "how to bake", "match": "phrase", "intent": "learn"}]
        self.assertLessEqual({"missing", "repeated", "intent", "off_theme"}, self.kinds())

    def test_bidding_needs_evidence(self):
        self.campaign["bidding"]["approach"] = "target_cpa"
        self.group["keywords"][2]["match"] = "broad"
        self.campaign["tracking_tested"] = False
        self.assertLessEqual({"too_early", "tracking"}, self.kinds())
        self.campaign.update(conversions_last_30_days=45, tracking_tested=True)
        self.check(0)

    def test_budget_and_reasons(self):
        self.campaign["budget"] = "901"
        self.plan["recommendations"][0]["wrong_if"] = ""
        self.assertLessEqual({"over_budget", "missing"}, self.kinds())

    def test_only_as_a_restriction_or_as_a_claim(self):
        def kinds(text):
            self.ad["headlines"][0] = text
            return {f["kind"] for f in self.check(0)["flags"]} & {"claim", "exclusivity", "restriction"}
        for text, kind in (("Pickup in Eugene only", "restriction"), ("Collection only", "restriction"),
                           ("We deliver only in Bristol", "restriction"), ("The only cake shop here", "exclusivity"),
                           ("Only we bake at night", "exclusivity"), ("Free pickup. The only one", "exclusivity")):
            self.assertEqual(kinds(text), {kind}, text)
        # General proof that contains the word does not back an exclusivity claim.
        self.plan["proof"].append("Collection only, stated on the order page")
        self.assertEqual(kinds("The only cake shop here"), {"exclusivity"})

    def test_proof_attached_to_one_claim(self):
        self.ad["headlines"][0] = "Pickup in Eugene only"
        self.plan["proof"].append({"claim": "Pickup in Eugene only", "proof": "Brief, restrictions"})
        self.assertFalse({f["kind"] for f in self.check(0)["flags"]} & {"claim", "exclusivity", "restriction"})
        self.ad["headlines"][0] = "The best in Eugene"  # the same proof backs nothing else
        self.assertIn("claim", {f["kind"] for f in self.check(0)["flags"]})
        self.plan["proof"].append({"claim": "best in Eugene", "proof": ""})
        self.assertIn("'claim' (the exact words in the ad) and 'proof'", self.check(2))

    def test_unusable_plan(self):
        self.group["keywords"][0]["match"] = "fuzzy"
        self.assertIn("exact, phrase, broad", self.check(2))
        self.plan = []
        self.assertIn("campaign-plan.md", self.check(2))


    def test_bidding_event_and_permission_to_spend(self):
        self.campaign.update(conversions_last_30_days=32, values_tested=False, observe_only=["Paid cake order"])
        self.campaign["bidding"]["approach"] = "target_roas"
        self.assertLessEqual({"tracking", "values"}, self.kinds())
        self.campaign.update(tracking_tested=False, observe_only=[])
        self.campaign["bidding"]["approach"] = "manual_cpc"
        self.group["keywords"][0]["match"] = "broad"
        self.assertLessEqual({"tracking", "breadth"}, self.kinds())
        self.campaign["conversions_last_30_days"] = -1
        self.assertIn("nonnegative", self.check(2))

    def test_missing_cap_group_name_and_empty_negative(self):
        self.plan.pop("total_budget")
        self.campaign["ad_groups"][1]["name"] = self.group["name"]
        self.assertLessEqual({"missing", "repeated"}, self.kinds())
        self.campaign["negatives"][0]["text"] = " "
        self.assertIn("negative needs text", self.check(2))

    def test_assets_also_need_proof(self):
        self.campaign["sitelinks"][0]["text"] = "Best cakes"
        self.campaign["structured_snippets"][0]["values"][0] = "Guaranteed"
        self.plan["proof"] = ["Best dressed staff award"]
        self.assertEqual([x["kind"] for x in self.check(0)["flags"]], ["claim", "claim"])

    def test_trials_one_group_four_terms_and_protected_pickup(self):
        self.plan.update(currency="USD", total_budget="840")
        self.campaign.update(budget="840", ad_groups=[self.group], locations="Eugene")
        self.group.update(theme="flower pickup", landing_page="/pickup",
                          keywords=[dict(text=q, match="phrase", intent="buy") for q in
                                    ("flower pickup", "order flower pickup", "local flower pickup", "flower pickup online")])
        self.ad.update(headlines=["Flower Pickup in Eugene", "Pickup in Eugene only", "Choose a Bouquet",
                                  "Reserve Flowers Online", "See Available Pickup Times", "Choose a Card",
                                  "Pick Your Flowers", "See Prices Before Ordering"],
                       descriptions=["Choose a bouquet today.", "See pickup dates online.", "Order with a card."], paths=["pickup"])
        self.plan["shared_negatives"] = [dict(text="jobs", match="phrase", reason="Hiring", must_not_block=["flower pickup"])]
        self.campaign.update(negatives=[], callouts=[], structured_snippets=[], sitelinks=[
            dict(text="Sizes", landing_page="/sizes"), dict(text="Hours", landing_page="/hours")])
        self.assertIn("restriction", self.kinds(0))
        self.plan["proof"] = [dict(claim="Pickup in Eugene only", proof="Practice brief")]
        self.assertEqual(self.check(0)["flags"], [])


if __name__ == "__main__":
    unittest.main()
