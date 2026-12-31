"""What the shared helpers promise about text that comes from a file. The same tests ship in both advertising skills."""
import copy
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ads_common_under_test", SKILL / "scripts/ads_common.py")
ads = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(ads)
PHONES = ("0117 496 0123", "0117 - 496 - 0123", "0117/496/0123", "0117 / 496 / 0123", "+44 (0)117 496 0123", "0117.496.0123",
          "0117_496_0123", "0117|496|0123", "01174960123", "0117 \u2013 496 \u2013 0123", "(0117) 496-0123", "0 1 1 7 4 9 6 0 1 2 3")
HOSTILE = ("![x](http://e.example/a.png)", "[click](javascript:alert(1))", "<img src=x onerror=alert(1)>", "**bold** _it_ ~~no~~",
           "# Title", "- item", "1. one", "https://e.example/x", "www.e.example", "a | b `c` \\[d](e)", "&lt;b&gt;", "<!-- hidden", "> quote")


class Labels(unittest.TestCase):
    def setUp(self):
        self.addCleanup(ads.output_for, "json")

    def test_numbers_are_masked_however_they_are_split(self):
        for fmt in ("json", "markdown"):
            ads.output_for(fmt)
            for phone in PHONES:
                shown = ads.clean("cake " + phone + " sam@example.com")
                self.assertRegex(shown, r"number removed #\d+", phone)
                self.assertRegex(shown, r"email removed #\d+", phone)
                self.assertNotRegex(re.sub(r"removed #\d+", "", shown), r"\d")

    def test_names_that_differ_only_in_hidden_text_stay_two_names(self):
        for fmt in ("json", "markdown"):
            ads.output_for(fmt)
            for one, two in (("Sale 12345678901", "Sale 12345678902"), ("a@example.com", "b@example.com"), ("x" * 200 + "a", "x" * 200 + "b"),
                             ("offsite_conversion.custom.120210000000000001", "offsite_conversion.custom.120210000000000002")):
                first, second = ads.clean(one), ads.clean(two)
                self.assertNotEqual(first, second)
                self.assertEqual((ads.clean(one), ads.clean(two)), (first, second))  # the same name keeps its number
                self.assertLessEqual(len(ads.clean(two, 40).replace("\\", "")), 40)
        ads.output_for("json")
        self.assertEqual(ads.clean("Call 0117 496 0123"), ads.clean("Call 0117 496 0123 "))

    def test_a_hidden_piece_never_joins_the_digits_beside_it(self):
        for fmt, mark in (("json", ""), ("markdown", "\\")):
            ads.output_for(fmt)
            for text, rest in (("a@example.com 12345678", " 12345678"), ("a@example.com 1234567", " 1234567")):
                once = ads.clean(text)
                self.assertRegex(once, "^" + re.escape(mark + "[email removed #") + r"\d+" + re.escape(mark + "]" + rest) + "$")
                self.assertEqual(ads.mask(once), once)  # a second pass, as for JSON, changes nothing
            both = ads.clean("0117 496 0123 a@example.com 0117 496 0124")
            self.assertEqual((both.count("number removed"), both.count("email removed")), (2, 1), both)

    def test_two_words_joined_by_a_sign_are_one_brand(self):
        forms = ("{} & {}", "{}&{}", "{} + {}", "{} and {}", "{} n {}", "{} 'n' {}", "{}'n'{}", "{} n' {}", "{} \u2019n\u2019 {}", "{} \uff06 {}", "{} {}", "{}{}", "{}and{}", "{}n{}",
                 "{} und {}", "{} et {}", "{} y {}", "{} e {}", "cheap {} and {} jobs")
        for one, two in (("Larch", "Loaf"), ("Smith", "Sons")):
            for name in ("{} & {}", "{} and {}", "{} + {}", "{} 'n' {}", "{} n {}", "{}&{}"):
                brand = ads.Brand([name.format(one, two)])
                self.assertEqual([f for f in forms if not brand.named(f.format(one.lower(), two))], [], name)
                self.assertFalse(brand.named(f"{one} jobs") or brand.named(f"{two} jobs") or brand.named(f"{one} his {two}"))
        for name, yes, no in (("H&M", ("h and m jeans", "hnm", "hm"), ("hem trousers", "hand made")), ("S & Y", ("s and y jobs",), ("sandy beach", "say")), ("O & E", ("o and e",), ("one cake",)),
                              ("Rock'n'Roll Cakes", ("rock and roll cakes",), ("rock cakes",)), ("Vitamin E Shop", ("vitamin e shop",), ("vitamin shop",)), ("Larch & Co.", ("larch and co",), ("larch",))):
            brand = ads.Brand([name])
            self.assertEqual(([s for s in yes if not brand.named(s)], [s for s in no if brand.named(s)]), ([], []), name)

    def test_the_last_word_of_a_brand_matches_in_plural_and_singular(self):
        pairs = (("son", "sons"), ("bakery", "bakeries"), ("box", "boxes"), ("shoe", "shoes"), ("dish", "dishes"), ("potato", "potatoes"), ("glass", "glasses"))
        for one, many in pairs:
            for name in ("{}", "Smith & {}", "smith {}", "Larch, Loaf & Oak and {}"):
                for given, typed in ((one, many), (one, one), (many, many)) + ((many, one),) * (name != "{}"):  # one word alone: no singular
                    self.assertTrue(ads.Brand([name.format(given.title())]).named("cheap " + name.format(typed) + " leeds"), (name, given, typed))
        self.assertTrue(ads.Brand(["Smith & Son's"]).named("smith and son") and ads.Brand(["Smith-Sons"]).named("smith son"))
        for name, search in (("Sons & Smith", "son & smith"), ("The Glass", "the glas"), ("The Gas", "the ga"), ("Oak Loaves", "oak loaf"), ("Oak Sons", "oak song"),
                             ("Smith & Sons", "smith & so")):
            self.assertFalse(ads.Brand([name]).named(search), (name, search))

    def test_a_brand_of_one_word_matches_its_plural_but_not_its_singular(self):
        for name, search in (("Vans", "van hire"), ("Boots", "hiking boot"), ("Berries", "berry cake"), ("Boxes", "box"), ("Boots!", "boot"), ("& Vans", "van")):
            self.assertFalse(ads.Brand([name]).named(search), (name, search))
        for name, search in (("Berry", "berries cake"), ("Joe", "joes cake"), ("Box", "boxes"), ("Van", "vans for sale"), ("Vans", "vans store"), ("Vans", "van's store"), ("Vans", "VANS"), ("Joe's", "joe cake"), ("Joe's", "joes cake"), ("Larch", "larch's cake")):
            self.assertTrue(ads.Brand([name]).named(search), (name, search))

    def test_early_steps_are_told_from_results(self):
        self.assertTrue(all(map(ads.early_step, ("Add to cart", "AddToCart", "add_to_basket", "Begin checkout", "Form start"))))
        self.assertFalse(any(map(ads.early_step, ("Paid cake order", "Purchase", "Lead form sent", "Checkout completed", "Call from ad"))))

    def test_what_is_kept(self):
        ads.output_for("json")
        for text in ("Spring 2026-12-30 - 2027-01-05", "30.11.2026", "20261230", "555-0142", "cake for Sam Example", "Size 12 14 16", "Bristol_Broad"):
            self.assertEqual(ads.clean(text), text)
        self.assertIn("removed", ads.clean("2026-12-30 0117 496 0123"))

    def test_markdown_is_escaped_and_json_is_not(self):
        for text in HOSTILE:
            ads.output_for("markdown")
            shown = ads.clean(text)
            self.assertNotRegex(shown, r"(?<!\\)[\[\]*~]|<|`|\|", text)
            self.assertNotRegex(shown, r"^(?:[#>+-]|\d+[.)]\s)", text)
            self.assertNotRegex(shown, r"(?i)https?://|www\.|&lt;b&gt;", text)
            ads.output_for("json")
            self.assertEqual(ads.clean("<b>*x*</b>"), "<b>*x*</b>")
        ads.output_for("markdown")
        self.assertEqual(ads.clean("Bristol_Broad"), "Bristol_Broad")
        self.assertEqual(ads.clean("_x_"), "\\_x\\_")

    def test_nearest_name(self):
        self.assertEqual(ads.nearest("target_cap", ("target_cpa", "price")), " Did you mean 'target_cpa'?")
        self.assertEqual(ads.nearest("zzz", ("target_cpa", "price")), "")


class Files(unittest.TestCase):
    """Put hostile text and a phone number in every text field of the two example files, and read both formats."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def tool(self, script, option, data, *args):
        path = self.root / "input.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        done = subprocess.run([sys.executable, "-IB", str(SKILL / "scripts" / script), option, str(path), *args],
                              capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", done.stderr)
        return done

    def texts(self, node, path=()):
        for key, value in node.items() if isinstance(node, dict) else enumerate(node):
            if isinstance(value, (dict, list)):
                yield from self.texts(value, path + (key,))
            elif isinstance(value, str):
                yield path + (key,)

    def sweep(self, script, option, name):
        base, seen = json.loads((SKILL / "references" / name).read_text(encoding="utf-8")), 0
        for path in list(self.texts(base)):
            data = copy.deepcopy(base)
            holder = data
            for key in path[:-1]:
                holder = holder[key]
            holder[path[-1]] = "<b>![x](http://e.example) 0117 - 496 / 0123 " + str(holder[path[-1]])
            for fmt in ("markdown", "json"):
                done = self.tool(script, option, data, "--format", fmt)
                text = done.stdout + done.stderr
                self.assertNotRegex(text, r"0117 - 496", path)
                if fmt == "markdown":
                    self.assertNotRegex(done.stdout, r"<b>|(?<!\\)\[x|http://", path)
                    seen += "\\[x" in done.stdout
        return seen

    def test_brief(self):
        self.assertGreater(self.sweep("economics.py", "--brief", "brief-example.json"), 0)

    def test_plan(self):
        self.assertGreater(self.sweep("check_plan.py", "--plan", "plan-example.json"), 5)

    def test_misspelt_brief_field_stops_the_calculator(self):
        base = json.loads((SKILL / "references/brief-example.json").read_text(encoding="utf-8"))
        places = {("markets", 0, "economics"): ("target_cap", "target_cpa"), ("markets", 0): ("total_budjet", "total_budget"),
                  ("markets", 0, "channels", "meta"): ("conversion_dely_days", "conversion_delay_days"), (): ("tracing", "tracking"),
                  ("customer",): ("tigger", "trigger"), ("markets", 0, "channels", "meta", "cpc"): ("lo", "low")}
        for path, (wrong, right) in places.items():
            data = copy.deepcopy(base)
            holder = data
            for key in path:
                holder = holder[key]
            holder["notes"] = "a remark is fine"
            self.assertNotEqual(self.tool("economics.py", "--brief", data).returncode, 2)
            holder[wrong] = "20"
            done = self.tool("economics.py", "--brief", data)
            self.assertEqual((done.returncode, done.stdout), (2, ""))
            self.assertIn(f"'{wrong}' is not a field. Did you mean '{right}'?", done.stderr)

    def test_unknown_plan_field_is_a_fix_at_every_level(self):
        base = json.loads((SKILL / "references/plan-example.json").read_text(encoding="utf-8"))

        def holders(node):
            if isinstance(node, dict):
                yield node
            for value in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
                yield from holders(value)
        count = len(list(holders(base)))
        for index in range(count):
            data = copy.deepcopy(base)
            holder = list(holders(data))[index]
            holder["notes"] = "a remark"
            self.assertEqual(self.tool("check_plan.py", "--plan", data).returncode, 0)
            holder["resaon"] = "x"
            done = self.tool("check_plan.py", "--plan", data, "--format", "json")
            self.assertEqual(done.returncode, 1, holder)
            self.assertEqual([f["kind"] for f in json.loads(done.stdout)["flags"] if f["level"] == "fix"], ["unknown_field"], holder)
        base["total_budgte"] = base.pop("total_budget")
        self.assertRegex(self.tool("check_plan.py", "--plan", base).stdout, r"Did you mean 'total_budget'")


if __name__ == "__main__":
    unittest.main()
