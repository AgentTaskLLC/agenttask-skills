"""Offline acceptance checks for the shared brief, walkthrough, pacing and CLI contracts."""
import copy
import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HOME = Path(__file__).resolve().parents[1]
REF = HOME / "references"
GOOGLE = (HOME / "scripts/review_search.py").is_file()
CHANNEL = "google-search" if GOOGLE else "meta"


class Workflow(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "input with spaces.json"
        self.brief = json.loads((REF / "brief-example.json").read_text(encoding="utf-8"))
        self.market = self.brief["markets"][0]
        self.unit = self.market["economics"]
        self.google, self.meta = (self.market["channels"][k] for k in ("google-search", "meta"))
        self.meta.update(test_groups=1, versions_per_group=1)  # the shipped Meta test is underfunded on purpose

    def command(self, script, *args, code=0):
        run = subprocess.run([sys.executable, "-IB", str(HOME / "scripts" / script), *map(str, args)],
                             capture_output=True, text=True, timeout=30, cwd=self.path.parent)
        self.assertNotIn("Traceback", run.stderr)
        self.assertEqual(run.returncode, code, run.stderr + run.stdout[:500])
        return run.stderr if code == 2 else run.stdout

    def calculate(self, *args, code=0):
        self.path.write_text(json.dumps(self.brief), encoding="utf-8")
        return json.loads(self.command("economics.py", "--brief", self.path, "--format", "json", *args, code=code))

    def test_all_scripts_explain_themselves(self):
        for script in (HOME / "scripts").glob("*.py"):
            self.assertIn("usage:", self.command(script.name, "--help"))

    def test_documents_and_walkthrough(self):
        entry = (HOME / "SKILL.md").read_text(encoding="utf-8")
        self.assertLess(len(entry.splitlines()), 150)
        self.assertLess(len(entry.splitlines()[2]), 1024)
        for ref in REF.iterdir():
            self.assertIn("(references/" + ref.name + ")", entry)
            if ref.suffix == ".md":
                self.assertIn("Read this", ref.read_text(encoding="utf-8")[:300])
        commands = re.findall(r"\x60{3}sh\n(.*?)\n\x60{3}", entry, re.S)
        self.assertEqual(len(commands), 4)
        handoff = (REF / "practice.md").read_text(encoding="utf-8")
        outputs = []
        for line, expected in zip(commands, (int(not GOOGLE), 0, 1, int(GOOGLE))):
            parts = shlex.split(line)
            self.assertEqual(parts[:2], ["python3", "-IB"])
            run = subprocess.run([sys.executable] + parts[1:], cwd=HOME, capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, expected, run.stderr)
            self.assertIn("PRACTICE MODE", run.stdout)
            outputs.append(run.stdout)
        self.assertIn("Check:" if GOOGLE else "Bristol_Broad", run.stdout)
        facts = [("27.50", "14.55", "409.09", "1,575.00"), (), ("28.50",),
                 ("138.47", "136.65", "104.92", "29.39", "35.62")] if GOOGLE else [
                 ("32.00", "14.29", "150.00", "1,080.00"), ("315",), ("19.00",),
                 ("948.90", "24.33", "143.80", "28.67%", "81.99%", "8.54%", "18.35%")]
        for report, values in zip(outputs, facts):
            for value in values:
                self.assertIn(value, report)
                self.assertIn(value, handoff)
        for path in [HOME / "SKILL.md", *REF.glob("*.md")]:
            for link in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
                dest = (path.parent / link).resolve()
                self.assertTrue(dest.is_file() and HOME in dest.parents, link)

    def test_invalid_custom_limits_and_empty_trial_files(self):
        self.path.write_text("", encoding="utf-8")
        self.assertIn("Cannot read", self.command("economics.py", "--brief", self.path, code=2))
        self.path.write_text("{}", encoding="utf-8")
        self.assertIn("missing", self.command("check_plan.py", "--plan", REF / "plan-example.json",
                                              "--limits", self.path, code=2))
        data = json.loads((REF / ("ad-limits.json" if GOOGLE else "creative-limits.json")).read_text(encoding="utf-8"))
        data.update(before_use="Local overrides.")
        self.path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("check the current platform documentation",
                      self.command("check_plan.py", "--plan", REF / "plan-example.json", "--limits", self.path))

    def test_missing_sections_and_other_budget_cannot_pass_readiness(self):
        self.brief.update(mode="real", business={}, customer={}, goal={}, offer={"landing_page": "   "}, tracking={})
        self.meta["budget"] = None
        self.market.pop("where")
        data = self.calculate("--channel", "google-search", code=1)
        self.assertFalse(data["launch_ready"])
        self.assertLessEqual({"offer.landing_page", "business.sells", "customer.who", "tracking.last_test",
                              "goal.main_conversion", "markets[0].where", "markets[0].channels.meta.budget"}, set(data["missing"]))

    def test_owner_goal_can_only_tighten_the_ceiling(self):
        self.unit.update(target_cpa="30", target_roas="3.4")
        data = self.calculate()["markets"][0]["unit"]
        self.assertEqual((data["owner_limit"], data["target_cpa"], data["target_roas"]), ("25", "25", "3.4"))
        self.assertIn("The lower limit applies", self.command("economics.py", "--brief", self.path))
        self.unit.update(target_cpa="50", target_roas=None)
        self.assertEqual(self.calculate()["markets"][0]["unit"]["target_cpa"], "31.5")
        self.unit.update(target_cpa="1")
        self.assertTrue(self.calculate(code=1)["blockers"])

    def test_practice_is_documented_for_every_script_that_takes_it(self):
        scripts = [p for p in (HOME / "scripts").glob("*.py") if p.name != "ads_common.py"]
        self.assertEqual(len(scripts), 4)
        for path in scripts:
            done = subprocess.run([sys.executable, "-IB", str(path), "--help"], capture_output=True, text=True, timeout=60)
            self.assertIn("--practice", done.stdout, path.name)
        self.assertIn("forces it in all four scripts", (HOME / "references/brief.md").read_text(encoding="utf-8"))

    def test_first_order_payback_and_fractional_lifetime(self):
        self.google["past_cpa"] = "45"  # above the 40 break-even
        data = self.calculate(code=1)["markets"][0]
        self.assertEqual(data["unit"]["revenue_counted"], "85")
        self.assertEqual(data["channels"][0]["payback"], {"days": None, "purchases_needed": 2, "recovered": False})
        self.assertEqual(data["channels"][1]["payback"]["days"], 0)
        self.unit["count_value_of"] = "all_purchases"
        data = self.calculate()["markets"][0]
        self.assertEqual(data["unit"]["contribution_counted"], "52")
        self.assertEqual(data["channels"][0]["payback"], {"days": 180, "purchases_needed": 2, "recovered": True})

    def test_zero_budget_and_warning_at_target(self):
        self.brief["mode"] = "real"
        self.google.update(budget="0")
        self.assertIn("no budget", str(self.calculate("--channel", "google-search", code=1)["blockers"]))
        self.google.update(budget="560")
        self.assertIn("underfunded at the target", str(self.calculate()["cautions"]))

    def test_check_one_two_markets_subscription_and_missing_projection(self):
        self.unit.update(price="60", variable_cost="10", count_value_of="all_purchases",
                         purchases_per_customer="4", days_between_purchases=30)
        self.google.update(past_cpa="140")
        second = copy.deepcopy(self.market)
        second.update(name="Ireland", currency="EUR")
        second["channels"]["google-search"]["cpc"] = None
        self.brief["markets"].append(second)
        data = self.calculate(code=1)
        self.assertEqual(data["missing"], ["markets[1].channels.google-search.cpc"])
        uk, eu = data["markets"]
        self.assertEqual((uk["currency"], eu["currency"]), ("GBP", "EUR"))
        self.assertIsNone(eu["channels"][0]["forecast"])
        self.assertEqual((uk["unit"]["break_even_cpa"], uk["unit"]["target_cpa"]), ("200", "176"))
        self.assertEqual(uk["channels"][0]["payback"]["days"], 60)

    def test_trial_one_service(self):
        self.market.update(name="Portland", currency="USD", total_budget="1680")
        self.unit.update(price="120", variable_cost="54", profit_to_keep_rate="0.15")
        self.meta["versions_per_group"] = 2
        for channel, cpc in ((self.google, "2"), (self.meta, "1.5")):
            channel.update(days=28, budget="840", test_groups=1, conversion_delay_days=7,
                           cpc=dict.fromkeys(("low", "base", "high"), cpc),
                           conversion_rate=dict.fromkeys(("low", "base", "high"), "0.05"))
        data = self.calculate("--practice")["markets"][0]
        self.assertEqual((data["unit"]["break_even_cpa"], data["unit"]["target_cpa"]), ("66", "48"))
        g, m = data["channels"]
        self.assertEqual((g["forecast"]["base"]["cpa"], m["forecast"]["base"]["cpa"]), ("40", "30"))
        self.assertEqual(g["learning"]["groups_affordable"], 2)
        self.assertEqual(m["learning"]["split"][0]["at_planning_cost"]["first_decision_day"], 17)
        self.assertEqual(m["learning"]["first_decision_day_at_target"], 39)
        self.assertIn("underfunded", self.command("economics.py", "--brief", self.path, "--channel", "meta"))

    def test_trial_two_florist(self):
        self.market.update(name="Eugene", currency="USD", total_budget="1960")
        self.unit.update(price="90", variable_cost="51", purchases_per_customer=None, days_between_purchases=None)
        self.meta["versions_per_group"] = 2
        for channel, budget, cpc, rate in ((self.google, "840", "1.25", "0.05"), (self.meta, "1120", "0.9", "0.036")):
            channel.update(days=28, budget=budget, test_groups=1, conversion_delay_days=7,
                           cpc=dict.fromkeys(("low", "base", "high"), cpc),
                           conversion_rate=dict.fromkeys(("low", "base", "high"), rate))
        data = self.calculate()["markets"][0]
        self.assertEqual([data["unit"][k] for k in ("break_even_cpa", "target_cpa", "target_roas")], ["39", "30", "3"])
        g, m = data["channels"]
        self.assertEqual([(c["forecast"]["base"]["contribution_after_ads"], c["learning"]["first_decision_day"])
                          for c in (g, m)], [("470.4", 16), ("627.2", 20)])
        self.assertEqual(m["learning"]["first_decision_day_at_target"], 22)

    def test_budget_pace(self):
        def pace(spent, elapsed, pending="0", code=0):
            output = self.command("pace.py", "--currency", "GBP", "--budget", "900", "--days", 30,
                                  "--elapsed", elapsed, "--spent", spent, "--pending", pending,
                                  "--practice", "--format", "json", code=code)
            return output if code == 2 else json.loads(output)
        ahead = pace(315, 10, 15, 1)
        self.assertEqual([ahead[k] for k in ("state", "mode", "planned_to_date", "projected_at_observed_pace",
                                             "remaining", "daily_ceiling")], ["ahead", "practice", "300", "945", "570", "28.5"])
        self.assertIsNone(pace(0, 0)["projected_at_observed_pace"])
        self.assertEqual(pace(300, 10)["state"], "on schedule")
        self.assertEqual(pace(200, 10)["daily_ceiling"], "30")
        self.assertEqual(pace(300, 30, code=1)["state"], "stop")
        self.assertEqual(pace(899, 23, code=1)["daily_ceiling"], "0.14")
        self.assertEqual(pace(875, 10, 25, 1)["daily_ceiling"], "0")
        self.assertIn("elapsed", pace(1, 31, code=2))
        self.assertIn("spent", pace("-1", 1, code=2))


    def test_near_return_is_not_rounded_to_its_target(self):
        if GOOGLE:
            head = "Campaign,Cost,Impr.,Clicks,Conversions,Conv. value"
            script = "review_search.py"
        else:
            head = "Objective,Campaign name,Spend,Impressions,Link clicks,Purchases,Purchases conversion value"
            script = "review_meta.py"
        self.path.write_text(head + ("\n" if GOOGLE else "\nSales,") + "Small gap,599.99,10000,120,14,1199.97\n", encoding="utf-8")
        text = self.command(script, "--csv", self.path, "--target-roas", "2", "--practice")
        self.assertIn("1.999983x", text)
        self.assertIn("could still be luck", text)
        self.assertNotIn("with a return of 2x", text)
        data = json.loads(self.command(script, "--csv", self.path, "--target-roas", "2.00001", "--format", "json"))
        self.assertIn("against 2.00001x", (data["files"][0] if GOOGLE else data)["segments"][0]["reason"])
        self.assertFalse(data["actions"])

    def test_unfunded_dates_are_explicit_and_reduction_works(self):
        self.meta.update(test_groups=1, versions_per_group=2)
        cost = self.calculate("--channel", "meta", code=1)["markets"][0]["channels"][0]["learning"]
        self.assertEqual((cost["money_needed"], cost["first_decision_day"]), ("640", 37))
        output = self.command("economics.py", "--brief", self.path, "--channel", "meta", code=1)
        self.assertIn("Unfunded decision estimate", output)
        self.assertNotIn("The first fair comparison is around day 37", output)
        self.meta["versions_per_group"] = 1
        baseline = self.calculate("--channel", "meta")["markets"][0]["channels"][0]["learning"]
        self.assertEqual((baseline["enough"], baseline["money_needed"]), (True, "320"))
        if not GOOGLE:
            plan = json.loads((REF / "plan-example.json").read_text(encoding="utf-8"))
            group = plan["campaigns"][0]["ad_sets"][0]
            del group["ads"][1], group["test"]
            self.path.write_text(json.dumps(plan), encoding="utf-8")
            checked = json.loads(self.command("check_plan.py", "--plan", self.path, "--format", "json"))
            self.assertEqual(checked["flags"], [])

    def test_errors_never_reach_standard_output(self):
        page = self.path.with_name("report.md")
        review = "review_search.py" if GOOGLE else "review_meta.py"
        for script, args in ((review, ("--csv", "missing.csv")), ("economics.py", ("--brief", "missing.json", "--channel", CHANNEL)),
                             ("check_plan.py", ("--plan", "missing.json")), ("pace.py", ("--budget", "x"))):
            with page.open("w", encoding="utf-8") as out:
                run = subprocess.run([sys.executable, "-IB", str(HOME / "scripts" / script), *args], stdout=out,
                                     stderr=subprocess.PIPE, text=True, timeout=30, cwd=self.path.parent)
            self.assertEqual((run.returncode, page.read_text(encoding="utf-8")), (2, ""), script)
            self.assertTrue(run.stderr.strip(), script)

    def test_masking_does_what_the_guide_says_and_no_more(self):
        code = "import sys; sys.path.insert(0, sys.argv[1]); import ads_common; print(ads_common.clean(sys.argv[2]))"

        def clean(text):
            return subprocess.run([sys.executable, "-IB", "-c", code, str(HOME / "scripts"), text],
                                  capture_output=True, text=True, timeout=30, check=True).stdout.strip()
        for number in ("0117 496 0000", "(0117) 496 0000", "+44 (0)117 496 0000", "(555) 010-4477", "+1 (555) 010-4477"):
            shown = clean("cake " + number)
            self.assertIn("[number removed #1]", shown)
            self.assertNotRegex(shown.replace("#1", ""), r"\d")
        self.assertEqual(clean("cake sam@example.com"), "cake [email removed #1]")
        for kept in ("Spring 2026-12-30 - 2027-01-05", "cake for Sam Example", "555-0142"):
            self.assertEqual(clean(kept), kept)
        entry = (HOME / "SKILL.md").read_text(encoding="utf-8")
        for part in ("Reports repeat names from the export", "nine or more digits", "[number removed #1]", "not to paste or share output"):
            self.assertIn(part, entry)

    def test_licence_travels_with_the_folder(self):
        text = (HOME / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License\n\nCopyright (c) 2026 AgentTask LLC\n"))
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS"', text)

    def test_reference_contracts(self):
        for path in REF.glob("*.json"):
            ref = json.loads(path.read_text(encoding="utf-8"))
            self.assertTrue(ref.get("when_to_read"), path.name)
            if "limits" in path.name:
                self.assertIn("check the current platform documentation", ref["before_use"])
        setup = (REF / "setup.md").read_text(encoding="utf-8")
        for key in ("currency", "time zone", "consent", "utm_content", "check the current platform documentation"):
            self.assertIn(key, setup.lower())
        for key in (("primary_conversion", "observe_only", "transaction ID", "offline leads") if GOOGLE
                    else ("InitiateCheckout", "StartTrial", "content_ids", "event ID", "Lead")):
            self.assertIn(key, setup)
        campaign = (REF / "campaign-plan.md").read_text(encoding="utf-8")
        for topic in (("Competitor", "Fixing positions", "match", "brand") if GOOGLE
                      else ("payment", "placements", "learning", "split", "delivery")):
            self.assertIn(topic, campaign)
        if not GOOGLE:
            creative = (REF / "creative.md").read_text(encoding="utf-8")
            for key in ("captions", "file type", "maximum bytes", "duration", "safe-zone", "proof", "switch"):
                self.assertIn(key, creative)


if __name__ == "__main__":
    unittest.main()
