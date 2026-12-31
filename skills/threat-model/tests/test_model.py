"""Offline tests. Run from the skill folder: python3 -IB -m unittest"""
import copy
import difflib
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPT = SKILL / "scripts/check_model.py"
FIXTURES = SKILL / "tests/fixtures"
PROJECT = FIXTURES / "orders-api"
DIFF = FIXTURES / "add-export.diff"
DAY = "2026-12-30"
MODEL = json.loads((PROJECT / "threat-model.json").read_text(encoding="utf-8"))


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name).resolve()
        self.repo = self.tmp / "repo"
        shutil.copytree(str(PROJECT), str(self.repo))
        self.model = copy.deepcopy(MODEL)

    def call(self, *args, stdin=None):
        proc = subprocess.run([sys.executable, "-IB", str(SCRIPT), *map(str, args)], input=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertNotIn(b"Traceback", proc.stderr, proc.stderr.decode()[-1500:])
        if proc.returncode == 2:  # errors must never land in a page that standard output is redirected to
            self.assertEqual(proc.stdout, b"")
            return 2, proc.stderr.decode("utf-8")
        return proc.returncode, proc.stdout.decode("utf-8")

    def save(self, name="model.json", doc=None):
        path = self.tmp / name
        path.write_text(json.dumps(self.model if doc is None else doc), encoding="utf-8")
        return path

    def json(self, *args, **kwargs):
        code, out = self.call(*args, **kwargs)
        return code, json.loads(out)

    def check(self, *extra):
        return self.json("check", "--repo", self.repo, "--model", self.save(), "--on", DAY, *extra)

    def invalid(self, expected):
        code, out = self.check()
        self.assertEqual(code, 2, out)
        self.assertTrue(any(re.search(expected, p) for p in out["problems"]), out["problems"])

    def row(self, key):
        return next(r for g in self.model.values() if type(g) is list for r in g
                    if type(r) is dict and r.get("id") == key)

    def edit(self, name, old, new):
        path = self.repo / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def change(self, text, project=None):
        text = text if type(text) is bytes else text.encode("utf-8")
        return self.json("change", "--model", self.save(), "--diff", "-", *(("--project", project) if project else ()), stdin=text)

    @staticmethod
    def git_diff(path, old, new, context=3):
        """What git prints for one changed file, with the short content names of both versions."""
        old, new = (x if type(x) is bytes else x.encode("utf-8") for x in (old, new))
        names = [hashlib.sha1(b"blob %d\0" % len(x) + x).hexdigest()[:10] for x in (old, new)]
        sides = [[row + b"\n" for row in x.split(b"\n")[:-1]] + ([x.split(b"\n")[-1] + b"\n\\ No newline at end of file\n"] if not x.endswith(b"\n") else [])
                 for x in (old, new)]
        rows = list(difflib.diff_bytes(difflib.unified_diff, *sides, b"a/" + path.encode(), b"b/" + path.encode(), n=context, lineterm=b"\n"))
        return ("diff --git a/%s b/%s\nindex %s..%s 100644\n" % (path, path, *names)).encode() + b"".join(rows)

    def edited(self, path, old, new, context=3, there="new", prefix=""):
        """`change` for one edited file, with the project at the new (or old) side of the diff."""
        old, new = (x if type(x) is bytes else x.encode("utf-8") for x in (old, new))
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(new if there == "new" else old)
        return self.change(self.git_diff(prefix + path, old, new, context), self.repo)


class ModelRules(Base):
    def test_example_is_clean_and_document_matches(self):
        code, out = self.check("--document", self.repo / "THREAT-MODEL.md")
        self.assertEqual((code, out["status"]), (0, "ok"), out["attention"])
        self.assertEqual(out["open_threats"][0]["id"], "T-1")
        self.assertIn("does not mean the system is safe: %d open or partial threats" % len(out["open_threats"]), out["status_note"])

    def test_template_is_valid_shape(self):
        code, out = self.json("compare", "--model", SKILL / "references/template.json",
                              "--previous", SKILL / "references/template.json")
        self.assertEqual(code, 0, out)
        out = self.json("check", "--model", SKILL / "references/template.json", "--repo", self.repo)[1]
        self.assertIn("A-1.name", out["attention"]["template_text_left"])
        self.assertIn("T-1", out["attention"]["no_owner"])

    def test_all_problems_are_listed_together(self):
        self.row("T-1")["likelihood"] = "certain"
        self.row("A-1")["owner"] = ""
        code, out = self.check()
        self.assertEqual((code, len(out["problems"])), (2, 2))

    def test_unknown_reference_and_reused_id(self):
        self.row("T-1")["targets"] = ["K-99"]
        self.invalid("T-1: targets refers to K-99")
        self.model = copy.deepcopy(MODEL)
        self.model["retired"] = [{"id": "T-1", "date": DAY, "reason": "x"}]
        self.invalid("must not be used again")

    def test_crossing_needs_a_boundary(self):
        self.model["boundaries"] = [b for b in self.model["boundaries"] if b["id"] != "B-3"]
        self.invalid("D-4: crosses .* no boundary")

    def test_mitigated_rules(self):
        self.row("T-1")["status"] = "mitigated"  # only a planned control
        self.invalid("T-1: status mitigated is not supported: M-8 is only planned")
        self.model = copy.deepcopy(MODEL)
        self.row("T-6")["status"] = "mitigated"  # high rating, control not verified
        self.invalid("needs at least one verified mitigation")
        self.model = copy.deepcopy(MODEL)
        self.row("T-10")["status"] = "partial"  # nothing linked
        self.invalid("no mitigation is linked")
        self.model = copy.deepcopy(MODEL)
        self.row("T-9")["status"] = "mitigated"  # low rating, implemented control is enough
        self.assertEqual(self.check()[0], 0)

    def test_owner_word_is_not_a_control(self):
        self.row("M-4")["sources"] = [{"type": "owner", "ref": "It is done", "date": DAY}]
        self.invalid("M-4: an implemented mitigation needs a code or config source")

    def test_acceptance_needs_a_decision(self):
        self.row("T-8")["status"] = "accepted"
        self.invalid("T-8: accepted needs a decision")
        self.row("T-8")["decision"] = {"by": "Lead", "date": DAY, "reason": "Low use"}
        self.assertEqual(self.check()[0], 0)

    def test_secrets_never_echoed(self):
        value = "sk_live_" + "a1b2c3d4e5f6"
        self.row("A-4")["why"] = "Key is " + value
        code, out = self.check()
        self.assertEqual(code, 2)
        self.assertNotIn(value, json.dumps(out))
        self.assertIn("A-4", json.dumps(out))
        self.model = copy.deepcopy(MODEL)
        self.row("A-4")["sources"] = [{"type": "config", "path": ".env", "line": 1, "text": "PAYMENTS_KEY="}]
        self.invalid("secret-bearing file")

    def test_paths_stay_inside(self):
        for path in ("../x.py", "/etc/hosts", "a/../b.py", "C:/x.py", "a\\b.py"):
            self.model = copy.deepcopy(MODEL)
            self.row("K-1")["sources"][0]["path"] = path
            self.invalid("path must be relative")

    def test_unknown_reach_cannot_support_low_likelihood(self):
        self.row("E-1")["reach"]["staging"] = "unknown"
        self.row("T-7")["likelihood"] = "low"
        code, out = self.check()
        self.assertEqual((code, out["attention"]["likelihood_not_supported"][0]["threat"]), (1, "T-7"))

    def test_strange_values_never_crash(self):
        def leaves(node, path=()):
            yield path
            items = node.items() if type(node) is dict else enumerate(node[:2]) if type(node) is list else ()
            for key, child in items:
                yield from leaves(child, path + (key,))

        sys.path.insert(0, str(SCRIPT.parent))
        self.addCleanup(sys.path.remove, str(SCRIPT.parent))
        import check_model
        count = 0
        for path in list(leaves(MODEL))[1:]:
            for value in (None, 7, "", "zz", [], [None], [[]], {}, {"id": []}):
                doc = copy.deepcopy(MODEL)
                node = doc
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                checker = check_model.Checker(doc).run()
                if not checker.problems:
                    check_model.render(doc)
                    check_model.method_gaps(doc, checker.rows)
                count += 1
        self.assertGreater(count, 1000)

    def test_bad_json(self):
        path = self.tmp / "x.json"
        for text in ("{", '{"a": 1, "a": 2}', "[]", "[" * 100000, "\udcff"):
            path.write_bytes(text.encode("utf-8", "surrogateescape"))
            self.assertEqual(self.json("render", "--model", path)[0], 2)


class Drift(Base):
    def test_moved_line_and_refresh(self):
        self.edit("orders/app.py", "app = Flask", "# note\n\napp = Flask")
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertEqual(set(out["attention"]), {"evidence_moved"})
        code, new = self.json("refresh", "--model", self.save(), "--repo", self.repo)
        self.assertEqual(code, 0)
        self.model = new
        self.assertEqual(self.check()[0], 0)

    def test_removed_control_downgrades_the_threat(self):
        self.edit("orders/app.py", ' or order["customer_id"] != g.user_id', "")
        code, out = self.check()
        self.assertEqual(code, 1)
        item, = out["attention"]["status_not_supported"]
        self.assertEqual((item["threat"], item["supported"]), ("T-2", "open"))
        self.assertIn("T-2", out["threats_without_working_mitigation"] + [item["threat"]])
        self.assertEqual(self.json("refresh", "--model", self.save(), "--repo", self.repo)[0], 1)

    def test_same_decorator_elsewhere_is_not_accepted_as_moved(self):
        # Two routes share @login_required. Removing one must not point the citation at the other.
        self.row("M-4")["sources"] = [{"type": "code", "path": "orders/app.py", "line": 24, "text": "@login_required"}]
        code, out = self.check()
        self.assertEqual(out["attention"]["control_evidence_not_unique"][0]["used_by"], ["M-4"])

    def test_removed_test_removes_verification(self):
        (self.repo / "tests/test_routes.py").unlink()
        out = self.check()[1]
        self.assertEqual({i["threat"]: i["supported"] for i in out["attention"]["status_not_supported"]},
                         {"T-2": "partial", "T-3": "partial", "T-5": "partial"})

    def test_new_route_is_unmodelled(self):
        with (self.repo / "orders/app.py").open("a") as stream:
            stream.write('\n\n@app.delete("/orders/<int:order_id>")\ndef remove(order_id):\n    pass\n')
        out = self.check()[1]
        self.assertEqual([i["text"] for i in out["attention"]["unmodelled_entry_points"]],
                         ['@app.delete("/orders/<int:order_id>")'])

    def test_a_new_route_over_several_lines_is_unmodelled_until_one_of_its_lines_is_cited(self):
        path = self.repo / "orders/app.py"
        before = path.read_text(encoding="utf-8")
        path.write_text(before + '\n\n@app.get(\n    "/reports/all",\n    defaults={"full": True},\n)\ndef all_orders():\n    return ""\n', encoding="utf-8")
        code, out = self.check()
        line = before.count("\n") + 3
        self.assertEqual((code, [(e["line"], e["text"]) for e in out["attention"]["unmodelled_entry_points"]]), (1, [(line, '@app.get("/reports/all", defaults={"full": True})')]))
        for number, text in ((line, "@app.get("), (line + 1, '"/reports/all",')):
            self.model["threats"][0]["sources"] = [dict(MODEL["threats"][0]["sources"][0], type="code", path="orders/app.py", line=number, text=text)]
            self.assertNotIn("unmodelled_entry_points", self.check()[1]["attention"], text)

    def test_scope_limits_drift_but_is_reported(self):
        (self.repo / "other").mkdir()
        (self.repo / "other/api.js").write_text("app.get('/x', h)\n")
        self.assertIn("unmodelled_entry_points", self.check()[1]["attention"])
        self.model["scope_paths"] = ["orders", "deploy"]
        code, out = self.check()
        self.assertEqual((code, out["for_information"]["entry_points_outside_scope"]), (0, 1))
        out = self.change("--- a/other/api.js\n+++ b/other/api.js\n@@ -0,0 +1 @@\n+x\n", self.repo)[1]
        self.assertEqual((out["outside_the_model_scope"], out["status"]), (["other/api.js"], "no_model_impact_found"))

    def test_method_gap(self):
        self.model["dismissed"] = [d for d in self.model["dismissed"] if d["targets"] != ["D-3"]]
        out = self.check()[1]
        self.assertEqual(out["attention"]["method_gaps"], [{"element": "D-3", "unanswered": ["tampering"]}])

    def test_overdue_old_and_threshold(self):
        code, out = self.json("check", "--repo", self.repo, "--model", self.save(), "--on", "2027-08-01")
        self.assertEqual(code, 1)
        self.assertTrue({"review_overdue", "old_answers"} <= set(out["attention"]))
        self.assertEqual(self.check("--fail-on-open", "critical")[0], 0)
        self.assertEqual(self.check("--fail-on-open", "high")[1]["attention"]["open_at_or_above_high"],
                         ["T-1", "T-4", "T-6", "T-10", "T-11"])

    def test_document_out_of_date(self):
        self.row("T-1")["residual"] = "Changed."
        out = self.check("--document", self.repo / "THREAT-MODEL.md")[1]
        self.assertEqual(out["attention"], {"document": "out_of_date"})

    def test_linked_file_is_not_followed(self):
        target = self.repo / "orders/app.py"
        target.rename(self.tmp / "app.py")
        target.symlink_to(self.tmp / "app.py")
        self.assertTrue(self.check()[1]["attention"]["evidence_to_fix"])

    def test_nothing_is_written(self):
        def state():
            return {p: p.read_bytes() for p in self.repo.rglob("*") if p.is_file()}
        before = state()
        model = self.repo / "threat-model.json"
        self.call("inventory", "--repo", self.repo)
        self.call("check", "--repo", self.repo, "--model", model, "--on", DAY)
        self.call("render", "--model", model)
        self.call("refresh", "--repo", self.repo, "--model", model)
        self.call("change", "--model", model, "--diff", DIFF)
        self.assertEqual(before, state())


class Saving(Base):
    def setUp(self):
        super().setUp()
        self.page = self.tmp / "THREAT-MODEL.md"

    def leftovers(self):
        return [p.name for p in self.tmp.iterdir() if p.name.endswith(".tmp")]

    def test_a_failure_leaves_the_saved_page_alone(self):
        self.page.write_text("the page from last month", encoding="utf-8")
        broken = copy.deepcopy(MODEL)
        del broken["threats"]
        for model in (self.save("broken.json", broken), self.tmp / "missing.json"):
            code, out = self.call("render", "--project", self.repo, "--model", model, "--out", self.page)
            self.assertEqual((code, json.loads(out)["status"]), (2, "invalid"))
            self.assertEqual(self.page.read_text(encoding="utf-8"), "the page from last month")
        self.assertEqual(self.leftovers(), [])

    def test_success_creates_and_replaces_the_page(self):
        args = ("render", "--project", self.repo, "--model", self.save(), "--on", DAY)
        printed = self.call(*args)[1]
        for word in ("Saved", "Replaced the earlier"):
            code, out = self.call(*args, "--out", self.page)
            self.assertEqual((code, out), (0, "%s %s\n" % (word, self.page)))
            self.assertEqual(self.page.read_text(encoding="utf-8"), printed)
            self.page.write_text(printed.replace("orders", "older"), encoding="utf-8")
        self.assertEqual(self.leftovers(), [])

    def test_a_name_that_is_too_long_is_refused(self):
        for length in (256, 400, 5000):
            self.assertEqual(self.out("render", self.tmp / ("a" * length + ".md"))[0], 2)
        self.assertEqual(self.call("render", "--project", self.repo, "--model", self.tmp / ("a" * 400 + ".json"))[0], 2)
        self.assertEqual(self.leftovers(), [])

    def test_another_environment_project_or_read_only_file_is_not_replaced(self):
        findings = "findings", "--findings", FIXTURES / "findings.json", "--environment"
        for name, extra in (("s.md", ("--format", "markdown")), ("s.json", ())):
            target = self.tmp / name
            self.assertIn(self.out(*findings[:1], target, *findings[1:], "staging", *extra)[0], (0, 1))
            before = target.read_bytes()
            self.assertEqual(self.out(*findings[:1], target, *findings[1:], "production", *extra)[0], 2)
            self.assertEqual(target.read_bytes(), before)
        self.assertEqual(self.out("render", self.page)[0], 0)
        other = copy.deepcopy(MODEL)
        other["project"] = "Another project"
        self.assertEqual(self.out("render", self.page, model=self.save("other.json", other))[0], 2)
        self.page.chmod(0o444)
        code, out = self.out("render", self.page)
        self.assertEqual(code, 2)
        self.assertIn("read-only", out)

    def test_out_refuses_inputs_links_and_missing_folders(self):
        model = self.save()
        before = model.read_bytes()
        link = self.tmp / "link.md"
        link.symlink_to(model)
        for target in (model, link, self.repo, self.tmp / "nowhere/x.md"):
            self.assertEqual(self.call("refresh", "--project", self.repo, "--model", model, "--out", target)[0], 2, target)
        self.assertEqual(model.read_bytes(), before)
        self.assertEqual(self.leftovers(), [])

    def out(self, command, target, *extra, model=None):
        return self.call(command, "--project", self.repo, "--model", model or self.save(), *extra, "--out", target)

    def test_only_its_own_files_are_replaced(self):
        findings = "findings", "--findings", FIXTURES / "findings.json", "--environment", "production"
        for name, args in (("a.md", ("render",)), ("b.json", ("refresh",)), ("c.md", (*findings, "--format", "markdown")), ("d.json", findings)):
            for text in ("# My notes\n", "", '{"threats": []}', "[1]", "\x00\xff"):
                target = self.tmp / name
                target.write_text(text, encoding="utf-8")
                code, out = self.out(args[0], target, *args[1:])
                self.assertEqual(code, 2, (name, text))
                self.assertIn("was not saved by this command", out)
                self.assertEqual(target.read_text(encoding="utf-8"), text)
            target.unlink()
            for _ in range(2):  # new, then replacing its own
                self.assertIn(self.out(args[0], target, *args[1:])[0], (0, 1), name)
        # A page is not a findings sheet, and a list of findings is not a model.
        self.assertEqual(self.out("render", self.tmp / "c.md")[0], 2)
        self.assertEqual(self.out("refresh", self.tmp / "d.json")[0], 2)
        # Another model is not replaced by a refreshed one; the same model with old line numbers is.
        other = copy.deepcopy(MODEL)
        other["threats"][0]["likelihood"] = "low"
        self.assertEqual(self.out("refresh", self.save("b.json", other))[0], 2)
        self.assertEqual(self.leftovers(), [])

    def test_out_stays_inside_one_folder(self):
        outside = self.tmp / "outside"
        inside = self.tmp / "models"
        (inside / "sub").mkdir(parents=True)
        outside.mkdir()
        (inside / "way-out").symlink_to(outside, target_is_directory=True)
        model = self.save("models/threat-model.json")
        for target in (self.page, inside / "../x.md", inside / "way-out/x.md", outside / "x.md"):
            code, out = self.out("render", target, model=model)
            self.assertEqual(code, 2, target)
            self.assertIn("must be inside", out)
        for name in ("x.txt", "x", ".x.md", "x.json", "x.sh"):
            self.assertEqual(self.out("render", inside / name, model=model)[0], 2, name)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(self.out("render", inside / "sub/x.md", model=model)[0], 0)
        self.assertEqual(self.out("render", outside / "x.md", "--out-dir", outside, model=model)[0], 0)
        proc = ("render", "--project", self.repo, "--model", "-", "--out", outside / "y.md")
        text = json.dumps(MODEL).encode()
        self.assertIn("--out-dir", self.call(*proc, stdin=text)[1])
        self.assertEqual(self.call(*proc, "--out-dir", outside, stdin=text)[0], 0)

    def test_interruption_leaves_nothing_behind(self):
        model = self.save()
        code = ("import os, signal, sys, runpy\n"
                "def replace(a, b):\n    assert os.path.exists(a)\n    %s\n"
                "os.replace = replace\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
        for action, expected in (("raise KeyboardInterrupt", 130), ("os.kill(os.getpid(), signal.SIGTERM)", 143), ("raise OSError(28, 'full')", 2)):
            proc = subprocess.run([sys.executable, "-IB", "-c", code % action, str(SCRIPT), "render", "--project", str(self.repo),
                                   "--model", str(model), "--out", str(self.page)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual((proc.returncode, proc.stdout), (expected, b""), proc.stderr)
            self.assertNotIn(b"Traceback", proc.stderr)
            self.assertFalse(self.page.exists())
            self.assertEqual(self.leftovers(), [])

    def test_documented_saving_never_redirects(self):
        text = "".join(p.read_text(encoding="utf-8") for p in [SKILL / "SKILL.md", *(SKILL / "references").glob("*.md")])
        self.assertIn("--out OUT/THREAT-MODEL.md", text)
        self.assertNotRegex(text, r"> ?OUT/")

    def test_check_says_that_test_files_were_not_scanned(self):
        code, out = self.check()
        self.assertEqual((code, out["test_files"]["not_scanned"]), (0, 1))
        self.assertIn("1 test file(s) were not scanned", out["test_files"]["note"])
        self.assertIn("1 test files not scanned", out["status_note"])
        self.edit("orders/db.py", "def ", "# moved\ndef ")
        self.assertIn("test_files", self.check()[1])  # also when something else needs attention


class Inventory(Base):
    def test_routes_in_common_frameworks(self):
        lines = {
            "a.js": ["app.get('/a', h)", "router.post(`/b`, h)", "import x from 'y'", "cache.get('key')"],
            "route.ts": ["export async function POST(req: Request) {", "export const GET = handler"],
            "a.go": ['http.HandleFunc("/x", h)', 'r.GET("/y", h)'],
            "A.java": ['@PostMapping("/x")', "@Override"],
            "urls.py": ["path('x/', view),", "x = path"],
            "routes.rb": ["get '/x', to: 'y#z'", "resources :orders"],
            "r.php": ["Route::get('/x', 'Y@z');"],
            "C.cs": ['[HttpGet("x")]', 'app.MapPost("/x", H);'],
        }
        for name, body in lines.items():
            (self.repo / name).write_text("\n".join(body) + "\n")
        out = self.json("inventory", "--repo", self.repo, "--kind", "entry_point")[1]
        found = {}
        for item in out["signals"]:
            found[item["path"]] = found.get(item["path"], 0) + 1
        self.assertEqual({k: found.get(k) for k in lines},
                         {"a.js": 2, "route.ts": 2, "a.go": 2, "A.java": 1, "urls.py": 1, "routes.rb": 2,
                          "r.php": 1, "C.cs": 2})

    # The same call as a formatter writes it on one line and, when it is long, on several: (file, lines before, one line, several lines).
    CALLS = (
        ("fast.py", "", '@router.get("/admin/users", response_model=list[User], dependencies=[Depends(admin_only)])',
         '@router.get(\n    "/admin/users",\n    response_model=list[User],\n    dependencies=[Depends(admin_only)],\n)'),
        ("flask_app.py", "", '@app.route("/reports/<int:year>", methods=["GET", "POST"])', '@app.route(\n    "/reports/<int:year>",\n    methods=["GET", "POST"],\n)'),
        ("urls.py", "urlpatterns = [\n", "    path('export/', views.export, name='export'),", "    path(\n        'export/',\n        views.export,\n        name='export',\n    ),"),
        ("a.js", "", "router.post('/admin/export', requireAuth, limit({ max: 5 }), exportEverything);",
         "router.post(\n  '/admin/export',\n  requireAuth,\n  limit({ max: 5 }),\n  exportEverything,\n);"),
        ("b.ts", "", "app.get('/orders/:id', requireAuth, async (req, res) => {", "app.get(\n  // one order\n  '/orders/:id',\n\n  requireAuth,\n  async (req, res) => {"),
        ("a.go", "", 'r.HandleFunc("/admin/export", guard(export))', 'r.HandleFunc(\n\t"/admin/export",\n\tguard(export),\n)'),
        ("b.go", "", 'v1.POST("/orders", create)', 'v1.POST(\n\t"/orders",\n\tcreate,\n)'),
    )

    def test_a_route_over_several_lines_reads_as_the_one_line_it_would_be(self):
        ends = {"urls.py": "\n]", "b.ts": "\n});"}
        for form in (2, 3):
            for name, *rest in self.CALLS:
                tail = "\ndef f():\n    pass\n" if name in ("fast.py", "flask_app.py") else ends.get(name, "") + "\n"
                (self.repo / name).write_text(rest[0] + rest[form - 1] + tail, encoding="utf-8")
            signals = self.json("inventory", "--project", self.repo, "--kind", "entry_point")[1]["signals"]
            for name, before, one, _ in self.CALLS:
                found = [s for s in signals if s["path"] == name]
                self.assertEqual([(s["line"], s["text"].replace("// one order ", "")) for s in found], [(before.count("\n") + 1, " ".join(one.split()))], (name, form))
                self.assertNotIn("possibly_in_a_comment", found[0])
                self.assertEqual("to_line" in found[0], form == 3, name)

    # Routes that one pattern cannot know: (file, one line, several lines, the text of each route found, their first lines in the second form).
    FORMS = (
        ("a.js", "router.route('/x').get(auth, list).post(add).delete(wipe);", "router.route('/x')\n  .get(auth, list)\n  // adds one, it's new\n  .post(add)\n  .delete(\n    wipe,\n  );",
         ["router.route('/x').get(auth, list)", "router.route('/x').post(add)", "router.route('/x').delete(wipe)"], [1, 4, 5]),
        ("b.ts", "router.route(\"/x\").get(list);", "router\n  .route(\"/x\")\n  .get(list);", ["router.route(\"/x\").get(list)"], [2]),
        ("c.js", "users.get('/x', auth, list);", "users.get(\n  '/x', // it's one\n  auth,\n  list,\n);", ["users.get('/x', auth, list);"], [1]),
        ("d.js", "api2.post('/x', add)", "api2\n  .post('/x', add)", ["api2.post('/x', add)"], [2]),
        ("e.js", "users.put('/x', { schema }, add)", "users.put('/x', {\n  schema\n}, add)", ["users.put('/x', { schema }, add)"], [1]),
        ("f.go", 'r.Get("/x", list)', 'r.Get(\n\t"/x",\n\tlist,\n)', ['r.Get("/x", list)'], [1]),
        ("g.go", 'r.With(auth).Delete("/x", wipe)', 'r.With(auth).\n\tDelete("/x", wipe)', ['r.With(auth).Delete("/x", wipe)'], [2]),
        ("h.ts", "fastify.get('/x', list)", "fastify.get(\n  '/x',\n  list\n)", ["fastify.get('/x', list)"], [1]),
        ("i.ts", "fastify.get<{ Params: P }>('/x', list)", "fastify\n  .get<{ Params: P }>('/x', list)", ["fastify.get<{ Params: P }>('/x', list)"], [2]),
        ("j.js", "fastify.route({ method: 'GET', url: '/x', preHandler: auth, handler: list })", "fastify.route({\n  method: 'GET',\n  url: '/x',\n  preHandler: auth,\n  handler: list\n})",
         ["fastify.route({ method: 'GET', url: '/x', preHandler: auth, handler: list })"], [1]),
        ("k.py", '@app.get(path="/x", tags=["a"])\ndef k(): pass', '@app.get(\n    path="/x",  # it\'s one\n    tags=["a"],\n)\ndef k(): pass', ['@app.get(path="/x", tags=["a"])'], [1]),
        ("l.py", 'app.add_url_rule("/x", view_func=one)', 'app.add_url_rule(\n    "/x",\n    view_func=one,\n)', ['app.add_url_rule("/x", view_func=one)'], [1]),
        ("m.py", 'bp.add_url_rule(endpoint="a", rule="/x")', 'bp.add_url_rule(\n    endpoint="a",\n    rule="/x",\n)', ['bp.add_url_rule(endpoint="a", rule="/x")'], [1]),
    )

    def routes(self, files):
        for name, body in files.items():
            (self.repo / name).write_text(body, encoding="utf-8")
        signals = self.json("inventory", "--project", self.repo, "--kind", "entry_point")[1]["signals"]
        return {name: [s for s in signals if s["path"] == name] for name in files}

    def test_route_forms_that_need_more_than_one_pattern(self):
        for form in (1, 2):
            found = self.routes({f[0]: f[form] + "\n" for f in self.FORMS})
            for name, _, body, texts, lines in self.FORMS:
                self.assertEqual([s["text"] for s in found[name]], texts, (name, form))
                self.assertEqual([s["line"] for s in found[name]], [1] * len(texts) if form == 1 else lines, (name, form))
                self.assertFalse([s for s in found[name] if "possibly_in_a_comment" in s or "inside_a_text" in s])
                self.assertEqual("to_line" in found[name][-1], form == 2 and name not in ("d.js", "g.go", "i.ts"), (name, form))

    def test_a_new_route_in_each_form_needs_attention_in_check_and_change(self):
        for form in (1, 2):
            for name, *forms, texts, _ in self.FORMS:
                path = "orders/" + name
                before = "x = 1\n" * 5
                out = self.edited(path, before, before + forms[form - 1] + "\n")[1]
                self.assertEqual([w["text"] for w in out["model_work"]], texts, (name, form))
                self.assertEqual([i["text"] for i in self.check()[1]["attention"]["unmodelled_entry_points"]], texts, (name, form))
                (self.repo / path).unlink()

    def test_the_two_ways_to_write_a_route_are_the_same_change(self):
        rest = "x = 1\n" * 5
        for name, one, several, _, _ in self.FORMS:
            for old, new in ((one, several), (several, one)):
                out = self.edited("orders/" + name, rest + old + "\n", rest + new + "\n")[1]
                self.assertEqual((out["model_work"], out["routes_that_lost_a_check"]), ([], []), name)
            (self.repo / "orders" / name).unlink()

    def test_a_check_lost_from_a_route_in_these_forms(self):
        rest = "x = 1\n" * 5
        for name, one, several, _, _ in self.FORMS:
            for old in (one, several):
                new = re.sub(r"\n?\s*(?:preHandler: )?\bauth,(?: (?=l))?", "", old).replace("With(auth)", "With(x)")
                if new != old:
                    out = self.edited("orders/" + name, rest + old + "\n", rest + new + "\n")[1]
                    self.assertEqual([(r["route"], "auth" in r["check_only_on_the_old_line"]) for r in out["routes_that_lost_a_check"]], [("/x", True)], old)
                    (self.repo / "orders" / name).unlink()
        out = self.edited("orders/k.py", '@app.get(tags=["a"], path="/x")\n@signed_in\ndef k(): pass\n', '@app.get(tags=["a"], path="/x")\ndef k(): pass\n')[1]
        self.assertEqual([r["was"] for r in out["routes_that_lost_a_check"]], ["@signed_in"])

    def test_a_method_added_to_a_path_is_a_new_route(self):
        self.model["threats"][0]["sources"] = [dict(MODEL["threats"][0]["sources"][0], type="code", path="orders/a.js", line=2, text=".get(list)")]
        old = "router.route('/x')\n  .get(list)\n  .put(edit);\n"
        out = self.edited("orders/a.js", old, old.replace("  .put", "  .delete(wipe)\n  .put"))[1]
        self.assertEqual([(w["for"], w["text"]) for w in out["model_work"]], [("orders/a.js:3", "router.route('/x').delete(wipe)")])
        self.assertEqual([i["line"] for i in self.check()[1]["attention"]["unmodelled_entry_points"]], [3, 4])

    def test_long_handlers_do_not_hide_the_next_method(self):
        body = "async (req, res) => {\n" + "    res.send(')');\n" * 60 + "  }"
        found = self.routes({"a.js": "router.route('/x')\n  .get(%s)\n  .post(%s);\nconst one = router.route('/y');\n" % (body, body)})["a.js"]
        self.assertEqual([(s["line"], s["text"]) for s in found], [(1, "router.route('/x').get(async (req, res) => {"), (64, "router.route('/x').post(async (req, res) => {"),
                                                                   (126, "const one = router.route('/y')")])

    def test_these_routes_in_comments_are_marked(self):
        found = self.routes({"a.js": "// users.get('/a', h)\n// users.get(\n//   '/b',\n//   h)\n/*\nusers.get('/c', h)\n*/\nusers.get('/d', h) // it's\n",
                             "b.py": '# app.add_url_rule("/x", view_func=f)\n"""\napp.add_url_rule("/x", view_func=f)\n"""\nT = """\napp.add_url_rule("/x", view_func=f)\n"""\n'})
        self.assertEqual([(s["line"], "possibly_in_a_comment" in s) for s in found["a.js"]], [(1, True), (2, True), (6, True), (8, False)])
        self.assertEqual([(s["line"], "inside_a_text" in s) for s in found["b.py"]], [(6, True)])

    def test_lookalikes_of_routes_are_not_listed(self):
        calls = ["map.get('/x');", "map.get('/x', other);", "users.get('/x');", "const a = users.get('/x', b);", "const a = await users.get('/x', b);", "return users.get('/x', b);",
                 "run(() => users.get('/x', b));", "users.post('/x', b).then(c);", "users.post('/x', { a: 1 });", "users.get('/x', 'y');", "axios.get('/x', b);",
                 "axios\n  .post('/x', b)\n  .then(c);", "this.http.post('/x', b);", "myClient.get('/x', b);", "page.route('/x', b);", "users.get('x', b);"]
        found = self.routes({"a.js": "\n".join(calls) + "\n", "a.go": 'a, err := s.Get("/x", b)\nm.Get("/x")\nclient.Post("/x", "text/plain", b)\n',
                             "a.py": 'client.get(path="/x")\ncache.get("/x", b)\n@app.get(summary="path=\'/x\'")\ndef f(): pass\n'})
        self.assertEqual(found, {"a.js": [], "a.go": [], "a.py": []})

    def test_the_route_forms_that_are_not_covered_are_stated(self):
        found = self.routes({"a.js": "router.get(PATH, h);\nrouter.route(PATH).get(h);\nrouter.get(['/a', '/b'], h);\nrouter.get('*', h);\nfor (const p of all) router[p.verb](p.path, p.run);\n",
                             "a.py": "app.add_url_rule(PATH, view_func=f)\n@app.get(path=PATH)\ndef f(): pass\n"})
        self.assertEqual(found, {"a.js": [], "a.py": []})
        skill = " ".join((SKILL / "SKILL.md").read_text(encoding="utf-8").split())
        guide = " ".join((SKILL / "references/change-review.md").read_text(encoding="utf-8").split())
        for text in ("A missing route in `inventory` does not mean there is no entry point", "a path in a constant or variable", "an array of paths", "`'*'`", "routes built at run time",
                     "every framework not named here", "`router.route('/x').get(…).post(…)`", "`fastify.route({ method, url })`", "`r.Get(\"/x\", …)`", "`path=`", "`add_url_rule`"):
            self.assertIn(text, skill)
        for text in ("does not mean that there is no entry point", "a path in a constant or variable, an array of paths, `'*'`", "routes built at run time", "frameworks and forms not named above"):
            self.assertIn(text, guide)
        listed = re.search(r"NO_ROUTER = set\(\"([^\"]+)\"", SCRIPT.read_text(encoding="utf-8")).group(1)
        self.assertEqual([w for w in listed.split() if "`%s`" % w not in guide], [])

    # Forms of frameworks that a pattern knows: (file, text, lines of the routes found, words both guides use for the form).
    KNOWN_FORMS = (
        ("r.php", "Route::middleware('auth:sanctum')->get('/user', fn ($r) => $r->user());\nRoute::apiResource('photos', P::class);\nRoute::middleware(['a', 'b'])->prefix('c')->post('/x', h);\n",
         [1, 2, 3], "Route::middleware(…)->"),
        ("r2.php", "Route::apiResources(['a' => A::class]);\nRoute::view('/w', 'w');\nRoute::redirect('/a', '/b');\nRoute::options('/x', h);\n", [1, 2, 3, 4], ""),
        ("route.ts", "const handler = NextAuth(o);\nexport { handler as GET, handler as POST };\n", [2], "export { handler as GET }"),
        ("route2.ts", "export const { GET, POST } = handlers;\nexport { GET, POST } from '@/auth';\nexport { handler as GET };\n", [1, 2, 3], "export const { GET, POST } = …"),
        ("urls.py", 'urlpatterns = [path("admin/export/", views.export_all)]\n', [1], "`urlpatterns`"),
        ("urls2.py", "urlpatterns = [path('a', v),\n    path('b', w),\n]\nurlpatterns += router.urls + [re_path(r'^c$', v)]\n", [1, 2, 4], ""),
        ("urls3.py", "urlpatterns = [\n    path('a', v),\n    path('b', w),\n]\n", [2, 3], ""),
        ("urls4.py", "urlpatterns = i18n_patterns(\n    path('a', v),\n)\nurlpatterns += [path(\n    'b',\n    w,\n)]\n", [2, 4], ""),
        ("routes.rb", "Rails.application.routes.draw do\n  root 'home#index'\n  match '/admin/export', to: 'a#b', via: :all\n  root to: 'a#b'\n  mount Jobs::Web => '/jobs'\nend\n", [2, 3, 4, 5], "root '…'"),
        ("a.controller.ts", "@UseGuards(G) @Get('x')\n@UseGuards(AuthGuard('jwt')) @Roles('a') @Post()\n@Head('x')\n@Sse('x')\n@Options('x')\n@UseGuards(\n  A,\n) @Get('y')\n", [1, 2, 3, 4, 5, 6], "NestJS"),
        ("M.java", '@ResponseBody @GetMapping("/c")\n@PreAuthorize("hasRole(\'A\')") @PostMapping("/c")\n', [1, 2], "`@GetMapping`"),
        ("rule.py", '@app.route(rule="/x")\ndef a(): pass\n@bp.route(\n    methods=["GET"],\n    rule="/y",\n)\ndef b(): pass\n', [1, 3], "`rule=`"),
    )
    # Forms that the seventh check found missing: (file, text, lines of the routes found).
    MORE_FORMS = (
        ("m1.py", 'urlpatterns = [\n    path(f"{API}/export/", v.a),\n    path(_("admin/"), v.b),\n    path(route="wipe/", view=v.c),\n    re_path(rf"^{X}$", v.d),\n    path(\n        gettext_lazy("e/"), v.e),\n]\n', [2, 3, 4, 5, 6]),
        ("m2.py", 'if DEBUG: urlpatterns += [path("wipe/", v.wipe)]\n', [1]),
        ("m3.py", 'urlpatterns = static("/m/") + [path("wipe/", v.wipe)]\n', [1]),
        ("m4.ts", 'class A {\n  @Options(\n    "o",\n  )\n  o() {}\n  @Options() p() {}\n}\n', [2, 6]),
        ("m5.ts", "class A {\n  @UseGuards(G)@Get('x') a() {}\n  @ApiOperation({ summary: 'a) b' }) @Get('y') b() {}\n  @A(b(\"it's (\")) @Get('z') c() {}\n}\n", [2, 3, 4]),
        ("M5.java", '@Doc("a) b")@GetMapping("/x")\n', [1]),
        ("m6.rb", "mount ->(env) { X.call(env) }, at: '/up'\nmount lambda { |e| X }, at: '/y'\nmount engine\n", [1, 2]),
        ("m7.ts", "export const { auth: { x }, GET } = h;\nexport const { auth, handlers: {GET, POST}, y } = h;\nexport const { a: { b: { c } }, POST } = h;\nexport const { auth: { x }, GET: y } = h;\n", [1, 2, 3]),
    )

    def test_forms_that_the_seventh_check_found_missing(self):
        found = self.routes({name: body for name, body, _ in self.MORE_FORMS})
        self.assertEqual({k: [s["line"] for s in v] for k, v in found.items()}, {name: lines for name, _, lines in self.MORE_FORMS})
        for name, body, lines in self.MORE_FORMS:
            self.edited("orders/" + name, "x = 1\n", body)
            code, out = self.check()
            self.assertEqual((code, [i["line"] for i in out["attention"]["unmodelled_entry_points"] if i["path"] == "orders/" + name]), (1, lines), name)
            (self.repo / "orders" / name).unlink()
        guide = (SKILL / "references/change-review.md").read_text(encoding="utf-8")
        for words in ("`path(f'…')`", "`path(_('…'))`", "`path(route='…')`", "`mount` before a variable", "`...`", "`Route::getRoutes()->get('GET')`"):
            self.assertIn(words, guide)

    def test_django_forms_are_routes_in_python_files_only(self):
        body = 'path("a")\nre_path("a")\nurl("a")\npath(f"a")\nurlpatterns = [path("a")]\nif x: urlpatterns = [path("a")]\n'
        found = self.routes({"a" + ends: body for ends in (".js", ".ts", ".rb", ".php", ".go", ".kt", ".swift", ".rs", ".sh", ".py")})
        self.assertEqual([s["line"] for s in found.pop("a.py")], [1, 2, 3, 4, 5, 6])
        self.assertEqual([k for k, v in found.items() if v], [])

    # The same frameworks in forms that the finer guide says are not found: (file, text, words of that guide).
    UNKNOWN_FORMS = (
        ("u.php", "Route::middleware('auth')\n    ->get('/x', h);\nRoute::fallback(h);\nRoute::singleton('p', P::class);\nRoute::middleware('auth')->group(function () {\n", "`Route::singleton`"),
        ("u.ts", "export {\n  handler as GET,\n};\nexport function HEAD() {\nexport { GET as handler };\nexport { GETTER, POSTS };\n", "a list `export { … }` over several lines, `HEAD` and `OPTIONS`"),
        ("u.rb", "get('/x', to: 'a#b')\ndevise_for :users\nroot = 'x'\n", "`devise_for`"),
        ("u.py", "urlpatterns = [\n    x, path('a', v)]\n@app.route(rule=X)\ndef f(): pass\n", "a `path(…)` that stands after something else on its line"),
        ("U.java", 'public @ResponseBody @GetMapping("/c") X c()\n@Options(useGeneratedKeys = true)\n', "after a word such as `public`"),
        ("n.ts", "@A(b(c(d))) @Get('x')\n@SubscribeMessage('x')\n", "nested more than two deep"),
        ("u.cs", '[Authorize][HttpGet]\napp.MapMethods("/x", m, h);\n', "`[Authorize][HttpGet]`, `MapMethods`"),
        ("u.js", "app.use('/webhook', handler);\n", "`app.use('/webhook', handler)`, is an entry point that is not listed at all"),
    )

    def test_framework_forms_are_found_as_both_guides_say(self):
        found = self.routes({name: body for name, body, *_ in self.KNOWN_FORMS + self.UNKNOWN_FORMS})
        skill, guide = (" ".join((SKILL / n).read_text(encoding="utf-8").split()) for n in ("SKILL.md", "references/change-review.md"))
        for name, _, lines, words in self.KNOWN_FORMS:
            self.assertEqual([s["line"] for s in found[name]], lines, name)
            self.assertIn(words, skill)
            self.assertIn(words, guide)
        for name, _, words in self.UNKNOWN_FORMS:
            self.assertEqual(found[name], [], name)
            self.assertIn(words, guide)
        for words in ("Covered only in these forms", "`app.use('/x', handler)`", "other forms of the frameworks above", "hide the methods after it"):
            self.assertIn(words, skill)

    def test_a_new_route_in_a_framework_form_needs_attention(self):
        for name, body, lines, words in self.KNOWN_FORMS:
            if words:
                out = self.edited("orders/" + name, "x = 1\n", "x = 1\n" + body)[1]
                self.assertEqual(sorted(int(w["for"].rsplit(":", 1)[1]) - 1 for w in out["model_work"]), lines, name)
                code, out = self.check()
                self.assertEqual((code, out["status"], [i["line"] - 1 for i in out["attention"]["unmodelled_entry_points"]]), (1, "attention", lines), name)
                (self.repo / "orders" / name).unlink()

    def test_a_check_lost_from_a_framework_form(self):
        for name, old, new, route, gone in (
                ("r.php", "Route::middleware('auth')->get('/x', h)->name('n');", "Route::get('/x', h)->name('n');", "/x", "middleware"),
                ("r.php", "Route::middleware('auth')->match(['get'], '/x', h);", "Route::match(['get'], '/x', h);", "/x", "middleware"),
                ("a.ts", "@UseGuards(AuthGuard('jwt')) @Get('x')", "@Get('x')", "x", "AuthGuard"),
                ("A.java", '@PreAuthorize("hasRole(\'A\')") @GetMapping(value = "/x")', '@GetMapping(value = "/x")', "/x", "PreAuthorize"),
                ("f.py", '@app.route(methods=["GET"], rule="/x", view=guard(a))\ndef f(): pass', '@app.route(methods=["GET"], rule="/x", view=a)\ndef f(): pass', "/x", "guard")):
            out = self.edited("orders/" + name, "x = 1\n" + old + "\n", "x = 1\n" + new + "\n")[1]
            self.assertEqual([(r["route"], gone in r["check_only_on_the_old_line"]) for r in out["routes_that_lost_a_check"]], [(route, True)], old)
            (self.repo / "orders" / name).unlink()

    LINKS = ("router\n  .route('/links')\n  .get((req, res) => {\n    if (!/^https?:\\/\\//.test(req.query.u)) return res.sendStatus(400);\n    res.json(list(req.query.u));\n  })\n")

    def test_a_pattern_in_a_handler_does_not_hide_the_next_method(self):
        out = self.edited("orders/a.js", self.LINKS, self.LINKS + "  .delete(wipeEverything);\n", context=9)[1]
        self.assertEqual([(w["for"], w["text"]) for w in out["model_work"]], [("orders/a.js:7", "router.route('/links').delete(wipeEverything)")])
        found = self.routes({"b.js": "users.get('/x', /,(/);\nusers.get('/y', /[,(]/, 'z');\nusers.get('/z', { a: 1 }, limit(/\\(/), h);\n"})["b.js"]
        self.assertEqual([s["text"] for s in found], ["users.get('/x', /,(/);", "users.get('/z', { a: 1 }, limit(/\\(/), h);"])  # the last argument decides
        (self.repo / "b.js").unlink()
        self.model["threats"][0]["sources"] = [dict(MODEL["threats"][0]["sources"][0], type="code", path="orders/a.js", line=2, text=".route('/links')")]
        code, out = self.check()
        self.assertEqual((code, [i["line"] for i in out["attention"]["unmodelled_entry_points"]]), (1, [7]))
        handlers = (r"if (/\(/.test(a)) b();", r"const r = /[(/]/g;", r"return /\(/.test(a);", r"a.split(/['\"]/);", r"a.replace(/`/g, '(');", r"b(x => /\(/.test(x));", "b(a,\n /\\)/);",
                    r"b(a && /\{/.test(b) || /\}/.test(c));", r"const o = { a: /\(/, b: 1 };", r"x = 1; /\(/.test(a);",
                    r"if ( ! /\(/.test(a) ) return b();", "b(!\n /\\(/.test(a));", r"b(.../\(/.exec(a));", r"b([... /\(/.exec(a)]);",
                    "const h = a / (b + 1) / c;", "const h = (a) / (b / (c));", "const h = a! / (b + (c / 2));", "const h = a[1] / 2; // (", "x({ a: 1 } / 2, (b / 3));", "res.send(<p>{a} / {b}</p>);")
        found = self.routes({"h%d.tsx" % n: "router.route('/x')\n  .get((req, res) => {\n    %s\n  })\n  .delete(wipe);\n" % h for n, h in enumerate(handlers)})
        for n, handler in enumerate(handlers):
            self.assertEqual([s["line"] for s in found["h%d.tsx" % n]], [1, 5 + handler.count("\n")], handler)

    def test_what_still_hides_the_next_method_is_stated(self):
        handlers = (r"if (a) /\(/.test(b);", r"a = 1 + /\(/.lastIndex;", r"return /* c */ /\(/;", "b(`a ${x ? `(${y}` : ''}`);")
        found = self.routes({"h%d.js" % n: "router.route('/x')\n  .get((req, res) => {\n    %s\n  })\n  .delete(wipe);\n" % h for n, h in enumerate(handlers)})
        self.assertEqual([[s["line"] for s in v] for v in found.values()], [[1]] * len(handlers))
        guide = " ".join((SKILL / "references/change-review.md").read_text(encoding="utf-8").split())
        self.assertIn("a template text inside another one, or a pattern with a single bracket or quote", guide)
        self.assertIn("right after a closing bracket, an operator such as `+`, or a comment", guide)

    def test_jquery_calls_are_not_routes(self):
        calls = ["$.post('/save', data, function (r) { show(r) });", "$.get('/load', render);", "jQuery.get('/load', render);", "window.$.get('/load', render);", "window.jQuery.post('/a', b, c);",
                 "$\n  .get('/a', b);", "$.post(\n  '/a',\n  b,\n  c,\n);", "$('#x').get('/a', b);"]
        found = self.routes({"a.js": "\n".join(calls) + "\n", "b.js": "$router.get('/a', b);\napp$.get('/b', b);\nmyQuery.get('/c', b);\n"})
        self.assertEqual((found["a.js"], [s["line"] for s in found["b.js"]]), ([], [1, 2, 3]))

    def test_long_lines_are_named_as_read_in_part(self):
        long = "x(); " * 320 + "router.get('/x', h);"
        body = "a();\n" + long + "\n" + long + "\n"
        for name in ("SKILL.md", "references/change-review.md"):
            self.assertIn("first 1,000 characters of a line", " ".join((SKILL / name).read_text(encoding="utf-8").split()))
        self.assertNotIn("have lines longer than", self.check()[1]["status_note"])
        out = self.edited("lib/a.js", "a();\n", body)[1]
        self.assertEqual([(p["path"], p["line"], p["side"]) for p in out["read_in_part"]], [("lib/a.js", 2, "new"), ("lib/a.js", 3, "new")])
        out = self.json("inventory", "--project", self.repo)[1]
        self.assertEqual([(p["path"], p["lines"], p["first"]) for p in out["read_in_part"]], [("lib/a.js", 2, 2)])
        self.assertFalse([s for s in out["signals"] if s["path"] == "lib/a.js"])
        code, out = self.check()
        self.assertEqual((code, [p["path"] for p in out["for_information"]["read_in_part"]]), (0, ["lib/a.js"]))
        self.assertIn("1 file(s) have lines longer than 1,000 characters", out["status_note"])
        self.model["scope_paths"] = ["orders", "deploy", "README.md", "tests"]
        self.assertEqual(self.check()[1]["for_information"]["read_in_part"], [])

    def test_lines_full_of_backslashes_brackets_and_slashes_stay_fast(self):
        lines = {"a.js": "router.get('/x', a" + ",/a\\/" * 150, "b.js": "router.route('/x').get(" + ",/[" * 320, "c.js": "x = '\\d" + "\\d" * 400 + "; user_id == 1", "d.ts": "@a(b) " * 160,
                 "e.ts": "export {" + " a," * 320, "f.php": "Route::a" + ")->" * 320, "g.py": "urlpatterns " + "path " * 190, "h.py": "path(" + "_" * 990, "i.py": "urlpatterns " + "'' " * 300, "j.ts": "@a(" + "'x' (y) " * 120,
                 "k.ts": "export {" + " a }," * 190, "l.py": "if a" + ": a" * 320, "m.ts": "@a" * 480}
        for name, line in lines.items():
            (self.repo / name).write_text((line + "\n") * 60, encoding="utf-8")
        self.json("inventory", "--project", self.repo)  # ends well within the time limit of call()

    def test_the_example_project_gives_the_results_it_always_gave(self):
        signals = self.json("inventory", "--project", PROJECT)[1]["signals"]
        text = "\n".join("|".join((s["path"], str(s["line"]), str(s.get("to_line", "")), s["kind"], s["text"])) for s in signals)
        self.assertEqual([s["line"] for s in signals if s["kind"] == "entry_point"], [10, 23, 32, 38])
        self.assertEqual((len(signals), hashlib.sha256(text.encode("utf-8")).hexdigest()), (31, "b7731d7f3439560ca57f1054b3aa411000d79d31fbd6eced52bbf85f0bf6fdda"))

    def test_spring_routes_over_several_lines_are_listed_once(self):
        (self.repo / "A.java").write_text('@RestController\n@RequestMapping(\n    path = "/api"\n)\nclass A {\n  @GetMapping(\n      value = "/reports",\n      produces = "text/csv"\n  )\n'
                                          '  @PreAuthorize(\n      "hasRole(\'ADMIN\')")\n  String all() { return ""; }\n}\n', encoding="utf-8")
        signals = [s for s in self.json("inventory", "--project", self.repo)[1]["signals"] if s["path"] == "A.java"]
        self.assertEqual([(s["kind"], s["line"]) for s in signals], [("entry_point", 2), ("entry_point", 6), ("control", 10)])

    def test_other_signals_over_several_lines(self):
        cases = {"a.py": ('key = os.environ.get(\n    "STRIPE_SECRET_KEY",\n)\n', "secret_use"), "b.py": ("abort(\n    403\n)\n", "control"),
                 "c.py": ('f = open(\n    name,\n    "w",\n)\n', "possible_local_store"), "d.py": ('app.add(\n    M,\n    allow_origins=[\n        "*",\n    ],\n)\n', "exposure_setting"),
                 "e.js": ("console.log(\n  'the reset token is',\n  value,\n);\n", "sensitive_log")}
        for name, (body, _) in cases.items():
            (self.repo / name).write_text(body, encoding="utf-8")
        signals = self.json("inventory", "--project", self.repo)[1]["signals"]
        for name, (_, kind) in cases.items():
            self.assertEqual([s["kind"] for s in signals if s["path"] == name], [kind], name)

    def test_a_call_ends_where_it_ends(self):
        apart = {"a.js": "app.get(\n  name,\n);\nlist('/x');\n", "b.js": "app.get(function () {\n  use('/x');\n});\n", "c.js": "x(')');\nmap.get(\n  '/x',\n);\n",
                 "d.js": "if (customer_id, () => {\n  a == b;\n});\n", "a.py": "db.get(\n    '/x',\n)\n@app.get(\n    PATH,\n)\ndef f(): return '/x'\n",
                 "e.js": "app.get(\n" + "  a,\n" * 25 + "  '/x');\n"}
        for name, body in apart.items():
            (self.repo / name).write_text(body, encoding="utf-8")
        self.assertEqual([s for s in self.json("inventory", "--project", self.repo)[1]["signals"] if s["path"] in apart], [])

    def test_a_secret_on_the_next_line_is_masked_in_the_joined_text(self):
        (self.repo / "a.js").write_text('app.get(\n  "/x",\n  check({ password:\n    "hunter22x" }),\n);\n', encoding="utf-8")
        code, out = self.call("inventory", "--project", self.repo)
        self.assertIn('app.get(\\"/x\\"', out)
        self.assertNotIn("hunter22x", out)

    def test_calls_that_never_end_stay_fast(self):
        for name, text in (("a.js", "foo(\n" * 60000), ("b.js", "foo(" + "\n" * 900000), ("c.js", ("x(" + '"\\"' * 300 + "\n") * 700), ("d.py", "x = [\n" + "f(\n1),\n" * 60000 + "]\n")):
            (self.repo / name).write_text(text, encoding="utf-8")
        self.json("inventory", "--project", self.repo)  # ends well within the time limit of call()

    def test_lookalikes_are_not_signals(self):
        (self.repo / "main.tf").write_text('resource "aws_s3_bucket" "x" {\n')
        (self.repo / "re.js").write_text("const m = PATTERN.exec(text)\n")
        signals = self.json("inventory", "--repo", self.repo)[1]["signals"]
        self.assertFalse([s for s in signals if s["path"] in ("main.tf", "re.js")])

    def test_local_stores_are_listed_for_a_person_to_classify(self):
        lines = {"m.py": (["documents = {}", "seen: set = set()", "by_user = defaultdict(list)", 'with open(name, "wb") as out:',
                           "Path(name).write_text(body)", 'db = shelve.open("x")'],
                          ["    totals = {}", "with open(name) as stream:", 'open(name, "rb")', "__all__ = []", "TIMEOUT = 5"]),
                 "m.ts": (["const sessions = new Map<string, User>()", "export const cache: Cache = {}",
                           "localStorage.setItem('a', b)", "await fs.writeFile(name, body)"],
                          ["  const parts = new Map()", "const limit = 5", "await fs.readFile(name)"])}
        for name, (stores, others) in lines.items():
            (self.repo / name).write_text("\n".join(stores + others) + "\n")
        out = self.json("inventory", "--repo", self.repo, "--kind", "possible_local_store")[1]
        found = {name: [s["line"] for s in out["signals"] if s["path"] == name] for name in lines}
        self.assertEqual(found, {name: list(range(1, len(stores) + 1)) for name, (stores, _) in lines.items()})
        self.assertIn("Classify each possible_local_store by hand", out["note"])

    def test_total_and_returned_are_counted_apart(self):
        full = self.json("inventory", "--repo", self.repo)[1]
        self.assertEqual(full["counts"]["total"], full["counts"]["returned"])
        out = self.json("inventory", "--repo", self.repo, "--kind", "entry_point", "--kind", "data_store")[1]
        self.assertEqual(out["counts"]["total"], full["counts"]["total"])
        self.assertEqual(out["counts"]["total"]["signals"], len(full["signals"]))
        self.assertEqual(out["counts"]["returned"], {"signals": len(out["signals"]), "by_kind": {"entry_point": 4, "data_store": 1}})
        self.assertLess(len(out["signals"]), len(full["signals"]))

    def test_lookups_named_fetch_are_not_outbound_calls(self):
        (self.repo / "app.rb").write_text('KEY = ENV.fetch("API_KEY")\nurl = PLANS.fetch(name)\nraw = ENV["DB_PASSWORD"]\n')
        (self.repo / "q.py").write_text("rows = cursor.fetch(10)\n")
        (self.repo / "q.php").write_text("$row = $st->fetch();\n")
        (self.repo / "a.ts").write_text("await fetch(url)\nawait env.SERVICE.fetch(req)\nwindow.fetch(url)\n")
        signals = self.json("inventory", "--repo", self.repo)[1]["signals"]
        calls = [(s["path"], s["line"]) for s in signals if s["kind"] == "outbound_call" and "/" not in s["path"]]
        self.assertEqual(calls, [("a.ts", 1), ("a.ts", 2), ("a.ts", 3)])
        self.assertEqual([s["line"] for s in signals if s["path"] == "app.rb" and s["kind"] == "secret_use"], [1, 3])

    def test_nested_repository_and_long_lines(self):
        nested = self.repo / "copy"
        shutil.copytree(str(PROJECT / "orders"), str(nested))
        (nested / ".git").write_text("gitdir: elsewhere\n")
        (self.repo / "min.js").write_text("SELECT a where x; user_id " * 30000)
        out = self.json("inventory", "--repo", self.repo)[1]
        self.assertFalse([s for s in out["signals"] if s["path"].startswith("copy/")])
        self.assertIn("copy/", [s["path"] for s in out["skipped"]])

    def test_secrets_are_not_opened_or_printed(self):
        (self.repo / ".env").write_text("PAYMENTS_KEY=topsecretvalue\n")
        (self.repo / "orders/key.py").write_text('password = "hunter2hunter2" or os.environ["X_KEY"]\n')
        out = self.call("inventory", "--repo", self.repo)[1]
        self.assertNotIn("topsecretvalue", out)
        self.assertNotIn("hunter2", out)
        self.assertEqual(json.loads(out)["not_opened_secret_files"], [".env"])


    def test_secret_defaults_are_masked_in_common_languages(self):
        secret = "hunter2 xyz"
        lines = {
            "a.py": ['os.getenv("DB_PASSWORD", "%s")', 'os.environ.get("X", "%s")', 'os.environ["X"] or "%s"', 'getenv(key="X", default="%s")',
                     'env.str("KEY", default="%s")', 'config("SECRET_KEY", default="%s")', 'password: str = "%s"', 'conf.get("api_token", "%s")'],
            "a.js": ["process.env.JWT || '%s'", "process.env['JWT'] ?? '%s'", 'const { JWT = "%s" } = process.env', "import.meta.env.VITE_KEY || `%s`"],
            "a.rb": ['ENV.fetch("X", "%s")', 'ENV["X"] || "%s"'], "a.go": ['getEnv("X", "%s")', 'password := "%s"'],
            "a.java": ['System.getenv().getOrDefault("X", "%s")', '@Value("${db.password:%s}")'], "a.kt": ['System.getenv("X") ?: "%s"'],
            "a.php": ["env('X', '%s')", "getenv('X') ?: '%s'"], "a.rs": ['env::var("X").unwrap_or("%s".to_string())'],
            "a.cs": ['Environment.GetEnvironmentVariable("X") ?? "%s"'], "a.sh": ["P=${DB_PASSWORD:-%s}", "P=${X-%s}"],
        }
        for name, body in lines.items():
            for line in body:
                # One line that a pattern reports, with the default on it.
                text = 'requests.get("https://a.example/x"); fetch("https://a.example/x"); open("x.db", "w"); ' + line % secret
                out = self.call("change", "--model", self.save(), "--diff", "-", stdin=(
                    "--- a/orders/%s\n+++ b/orders/%s\n@@ -0,0 +1 @@\n+%s\n" % (name, name, text)).encode())[1]
                self.assertNotIn("hunter2", out, line)
                (self.repo / "orders" / name).write_text(text + "\n", encoding="utf-8")
                self.assertNotIn("hunter2", self.call("inventory", "--project", self.repo)[1], line)
            (self.repo / "orders" / name).unlink()

    def shown(self, line, name="a.py"):
        """One line as `inventory` prints it. The call at its start makes a pattern report the line."""
        (self.repo / "orders" / name).write_text('requests.get(u); fetch(u); ' + line + "\n", encoding="utf-8")
        found = [i["text"] for i in self.json("inventory", "--project", self.repo)[1]["signals"] if i["path"] == "orders/" + name]
        self.assertTrue(found, line)
        return found[0]

    def test_bearer_tokens_and_known_key_forms_are_masked(self):
        body = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"
        # Put together here, so that no scanner takes this file for a leak.
        keys = ["AI" + "za" + body[:35], "github" + "_pat_" + body[:30], "gl" + "pat-" + body[:20], "gl" + "rt-" + body[:20], "ya" + "29." + body,
                "GOC" + "SPX-" + body[:28], "xo" + "xe.xoxp-" + body, "xa" + "pp-1-" + body, "S" + "G." + body[:22] + "." + body, "sk" + "_test_" + body[:24],
                "wh" + "sec_" + body[:32], "sq0" + "atp-" + body[:22], "sh" + "pat_" + body[:32], "np" + "m_" + body[:36], "py" + "pi-" + body, "do" + "p_v1_" + body,
                "h" + "f_" + body[:34], "gs" + "k_" + body, "xa" + "i-" + body, "li" + "n_api_" + body, "fi" + "gd_" + body, "hv" + "s." + body, "AS" + "IA" + "ABCDEFGH12345678",
                "https://hooks.sla" + "ck.com/services/T0/B0/" + body, "123456789:" + body[:35], "S" + "K" + "0123456789abcdef" * 2]
        for key in keys:
            self.assertNotIn(key[-14:], self.shown('send("%s")' % key), key[:8])
        lines = ['h = {"Authorization": "Bearer %s"}', "curl -H 'Authorization: Bearer %s'", 'h = {"Authorization": "Basic %s"}', 'h["Authorization"] = "%s"',
                 'h = "X-Api-Key: %s"', 'c = "Server=db;Password=%s;"', 'u = "https://a.example/?token=%s"', 'SESSION_KEY="%s"', 'SIGNING_KEY = "%s"', 'DB_PASS = "%s"',
                 'if token != "%s": stop()', 'if "%s" == password: go()', 'if request.headers.get("X-Token") != "%s": stop()', 'if (token !== "%s") stop()']
        for line in lines:
            for value in ("s3cretvalue99", "hunterhunter"):
                self.assertNotIn(value, self.shown(line % value), line)
        self.assertIn("Bearer {token}", self.shown('h = {"Authorization": f"Bearer {token}"}'))
        source = next(s for s in self.row("M-1")["sources"] if s["type"] == "code")
        source["text"] = 'h = "Bearer s3cretvalue99"'
        self.assertEqual(self.check()[0], 2)
        source["text"] = "# Bearer authentication is required\nx = 1"
        self.assertEqual(self.check()[0], 1)  # not refused as a secret

    def test_plainly_harmless_defaults_are_shown(self):
        for line in ('p = os.getenv("PORT", "8080")', 'p = System.getenv().getOrDefault("PORT", "8080")', 'f = os.getenv("FEATURE_ON", "false")', 'c = field(default="GBP")',
                     'process.env.BASE_URL || "https://api.example.com/v1"', 'r = os.getenv("REGION", "eu-west-1")', 'm = os.getenv("MODE", "standalone")', 'f(max_tokens="4096")',
                     't = os.getenv("TIMEOUT", "30s")', 'm = os.getenv("MAX_TOKENS", "4096")', "P=${PORT:-8080}", "M=${LOG_LEVEL:-info}", 'const { PORT = "8080" } = process.env'):
            self.assertNotIn("redacted", self.shown(line), line)
        for line in ('os.getenv("DB_PASSWORD", "123456")', 'os.getenv("API_KEY", "standalone")', 'password = "1234"', 'env("DB_PASSWORD", default="123456")', 'f(default="hunter")',
                     'os.getenv("PIN", "1234")', 'os.getenv("X", "tr0ub4dor")', 'os.getenv("SENTRY_URL", "https://a1b2c3d4@example.com/1")', "P=${DB_PASSWORD:-1234}",
                     'os.getenv("DB_URL", "postgres://u:hunter2@db/x")', 'const { DB_PASS = "hunter" } = process.env'):
            self.assertIn("[redacted]", self.shown(line), line)

    def test_credentials_in_any_address_are_masked(self):
        for line in ("redis://:%s@cache:6379/0", "amqps://bob:pa/%s@mq.example/vh", "postgresql+asyncpg://u:a@%s@db/x", "https://%s@api.example/x", "//u:%s@cdn.example/x",
                     "redis://a:6379,redis://:%s@b:6379", "mongodb://a:%s@h1:27017,h2:27017/x"):
            for text in ('u = "%s"' % line, "URL=" + line):
                self.assertNotIn("sunshine", self.shown(text % "sunshine"), line)
        for line in ("redis://cache:6379/0", "http://localhost:3000/react@18", "ssh://git@github.com/a/b", "https://api.example.com/v1", "postgres://{user}:{password}@db/x"):
            self.assertIn(line, self.shown('u = "%s"' % line))
        source = next(s for s in self.row("M-1")["sources"] if s["type"] == "code")
        source["text"] = 'u = "redis://:sunshine@cache/0"'
        self.assertEqual(self.check()[0], 2)

    def test_values_under_secret_names_are_masked_with_and_without_quotes(self):
        lines = []
        for name in ("DB_PASSWORD", "MYSQL_PW", "WIFI_PSK", "GITHUB_PAT", "ACCESS_CODE", "INVITE_CODE", "ADMIN_PIN", "API_KEY", "KEY", "wifiPsk", "accessCode", "adminPin", "gate-code"):
            for value in ("sunshine", "482913"):
                for line in ("%s=%s", "export %s=%s", "%s: %s", "%s = %s", '%s = "%s"', 'os.getenv("%s", "%s")', "%s=%s, host=x", "run --%s %s", '"%s": "%s"'):
                    lines.append(line % (name, value))
        for line, out in zip(lines, self.masked(lines + ["DB_PASSWORD=correct sunshine(battery"])):
            self.assertNotRegex(out, "sunshine|482913", line)

    def test_ports_switches_references_and_code_stay_readable(self):
        lines = ("PORT=8080", "TOKEN_PORT=8443", "USE_TOKEN=true", "primary_key=True", "max_tokens=500", "status_code = 200", "error_code: 42", 'country_code = "US"', "password: str",
                     "SECRET_STORE_URL=https://vault.example.com", "DB_PASSWORD=${DB_PASSWORD}", "password = get_password(user)", 'token = request.headers.get("X")', "API_KEY: ${{ secrets.API_KEY }}",
                     "password = self.password", 'keyboard = "us"', 'pattern = "abc"', "def login(user, password):")
        self.assertEqual(self.masked(lines), list(lines))

    @staticmethod
    def masked(lines):
        code = "import json, sys; sys.path.insert(0, sys.argv[1]); import check_model; print(json.dumps([check_model.redact(x) for x in json.load(sys.stdin)]))"
        return json.loads(subprocess.run([sys.executable, "-IB", "-c", code, str(SCRIPT.parent)], input=json.dumps(list(lines)).encode(), stdout=subprocess.PIPE, check=True).stdout.decode())

    def test_long_lines_are_masked_and_stay_fast(self):
        long = ['requests.get("https://a.example/x"); password = "hunter2%s"' % ("x" * 9000),
                'requests.get("https://a.example/x"); ' + "password_" * 9000, 'requests.get("https://a.example/x"); ' + 'os.getenv("a" ' * 9000]
        for line in long:
            out = self.call("change", "--model", self.save(), "--diff", "-", stdin=(
                "--- a/orders/x.py\n+++ b/orders/x.py\n@@ -0,0 +1 @@\n+%s\n" % line).encode())[1]  # the call has a time limit
            self.assertNotIn("hunter2", out)

    def test_a_secret_default_cannot_enter_a_model_but_a_port_can(self):
        source = next(s for s in self.row("M-1")["sources"] if s["type"] == "code")
        source["text"] = 'os.getenv("DB_PASSWORD", "changeme")'
        code, out = self.check()
        self.assertEqual(code, 2)
        self.assertNotIn("changeme", json.dumps(out))
        source["text"] = 'os.getenv("PORT", "8080")'
        self.assertEqual(self.check()[0], 1)

    def test_secret_files_are_known_by_the_words_in_their_names(self):
        secret = ("secrets.prod.yaml", "db-credentials.json", "my.token.txt", "prod.env", "app.env.local", ".envrc", "key.pem.bak",
                  "terraform.tfstate.backup", "api-keys.csv", "apiKey.json", "client_secret_123.json", "secrets.yaml.enc", "passwords.txt")
        code = ("tokens.py", "key.py", "secrets.ts", "keyboard.json", "monkey.yaml", "turkey.json")
        for name in secret + code:
            (self.repo / "orders" / name).write_text('app.get("/x")  # canary\n', encoding="utf-8")
        out = self.json("inventory", "--project", self.repo)[1]
        self.assertEqual({p.split("/")[-1] for p in out["not_opened_secret_files"]} & set(secret + code), set(secret))


class Comments(Base):
    def test_a_commented_out_setting_is_not_evidence(self):
        self.assertEqual(self.check()[0], 0)
        path = self.repo / "deploy/production.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("network =", "# network ="), encoding="utf-8")
        out = self.check()[1]
        self.assertIn("M-7", sum((e["used_by"] for e in out["attention"]["evidence_to_fix"]), []))
        self.assertIn("status_not_supported", out["attention"])
        findings = ("findings", "--project", self.repo, "--findings", FIXTURES / "findings.json", "--environment", "production")
        self.assertNotIn('"not_met"', self.call(*findings, "--model", self.save())[1])
        # Citing the comment as it now stands does not help. Outside Python the script cannot be sure that it is one, so a person must look.
        for source in self.sources():
            if source.get("path") == "deploy/production.toml":
                source["text"] = source["text"].replace("network =", "# network =")
        code, out = self.check()
        self.assertEqual((code, out["status"]), (1, "attention"))
        self.assertEqual([(e["line"], e["used_by"]) for e in out["attention"]["evidence_needs_a_look"]], [(8, ["M-7"])])
        self.assertNotIn('"not_met"', self.call(*findings, "--model", self.save())[1])

    def sources(self, node=None):
        node = self.model if node is None else node
        for child in node.values() if type(node) is dict else node if type(node) is list else []:
            yield from self.sources(child) if type(child) in (dict, list) else ()
        if type(node) is dict and "path" in node:
            yield node

    def test_a_block_comment_or_docstring_around_a_control_is_not_evidence(self):
        self.edit("orders/app.py", '@app.get("/admin/orders")', '"""\n@app.get("/admin/orders")')
        with open(str(self.repo / "orders/app.py"), "a", encoding="utf-8") as stream:
            stream.write('"""\n')
        attention = self.check()[1]["attention"]
        self.assertIn("status_not_supported", attention)
        self.assertIn("only a comment", json.dumps(attention["evidence_to_fix"]))

    def signals(self, files, *extra):
        """{(file, line): why it is marked, or ""} for the files written here."""
        for name, body in files.items():
            (self.repo / name).write_bytes((body if type(body) is str else "\n".join(body) + "\n").encode("utf-8"))
        found = {}
        for item in self.json("inventory", "--project", self.repo, *extra)[1]["signals"]:
            if item["path"] in files:
                found[item["path"], item["line"]] = next((k for k in ("possibly_in_a_comment", "inside_a_text") if k in item), "")
        return found

    ROUTES = ("--kind", "entry_point")
    MAYBE, TEXT = "possibly_in_a_comment", "inside_a_text"

    def test_a_signal_is_never_hidden_outside_python(self):
        found = self.signals({"a.js": ['app.get("/a//b", h)', 'const g = "src/*.js"', "app.get('/c', h)", "/* app.get('/no', h)", " * app.get('/no', h)",
                                       "*/ app.get('/d', h) // x", "app.get('/e', h)", "// app.get('/f', h)"]}, *self.ROUTES)
        self.assertEqual(found, {("a.js", 1): "", ("a.js", 3): self.MAYBE, ("a.js", 4): self.MAYBE, ("a.js", 5): self.MAYBE, ("a.js", 6): "", ("a.js", 7): "",
                                 ("a.js", 8): self.MAYBE})
        route = {"js": 'app.get("/x", h);', "go": 'r.GET("/x", h)', "java": '@GetMapping("/x")', "php": "Route::get('/x', 'Y@z');", "rb": "get '/x', to: 'y#z'"}
        # Marks in a pattern, a template, nested quotes, an address, a glob or a list of types, with a real comment further down.
        before = ["app.use(/^\\/assets\\/*/, serve);", "const q = `/* ${a} `;", "x = \"it's '/*' \";", "u = 'http://a.example/*';", 'g = "src/**/*.ts"; h = "*/*";',
                  "=begin", "<!--", "{# x", "#if 0", "re = /[\"'`]/;"]
        files = {"r%d_%d.%s" % (n, m, suffix): [start, line, after] for suffix, line in route.items() for n, start in enumerate(before)
                 for m, after in enumerate(("/** Adds up. */", "*/", "=end", "-->", "#}", "#endif"))}
        found = self.signals(files, *self.ROUTES)
        self.assertEqual([body for name, body in files.items() if (name, 2) not in found], [])

    def test_python_itself_says_what_is_a_comment(self):
        app = ["import os", "from flask import Flask, request", "app = Flask(__name__)", 'SCHEMA = """', "CREATE TABLE notes (body TEXT);", '"""', '@app.get("/debug/run")',
               "def debug():", '    return os.popen(request.args["cmd"]).read()', '@app.get("/notes")', "def notes():", '    """Return the notes."""', '    return ""']
        self.assertEqual(self.signals({"n.py": app}), {("n.py", 7): "", ("n.py", 9): "", ("n.py", 10): ""})
        head = 'X = "# no"; app = 1\n'
        dec = '@app.get("/x")\ndef f(): pass\n'
        for text, want in ((head + '@app.get("/e#f")\ndef f(): pass\n', {2: ""}), (head + "#" + dec.split("\n")[0] + "\n", {}), (head + '"""\n' + dec + '"""\n', {}),
                           (head + "('''\n" + dec + "''')\n", {}), (head + 'Y = """\n' + dec + '"""\n', {3: self.TEXT}), (head + 'Y = (1,\n"""\n' + dec + '""")\n', {4: self.TEXT}),
                           (head + "Y = \"it's '''\"\n" + dec + "Z = \"'''\"\n", {3: ""}), (head + "Y = r'/* \"\"\" '\n" + dec + '"""*/"""\n', {3: ""}),
                           (head + 'Y = f"""\n{app}\n"""\n' + dec + '"""a"""\n', {5: ""}), (head + "# x\r" + dec, {3: ""}), (head + "Y = 'é'; 'é'; '''\n" + dec + "'''\n", {}),
                           # What this Python cannot read, or reads in another alphabet, is listed and marked. So is what a notebook runs.
                           (head + "print 'old'\n" + dec, {3: self.MAYBE}), ("# coding: utf-7\n" + dec, {2: self.MAYBE}), (head + "# MAGIC app.get('/x')\n", {2: self.MAYBE})):
            self.assertEqual({line: mark for (_, line), mark in self.signals({"p.py": text}, *self.ROUTES).items()}, want, text)
        (self.repo / "p.py").write_text("print 'old'\n", encoding="utf-8")
        self.assertEqual([p["path"] for p in self.json("inventory", "--project", self.repo)[1]["comments_not_known"]], ["p.py"])

    def test_a_route_after_a_text_constant_is_unmodelled(self):
        with open(str(self.repo / "orders/app.py"), "a", encoding="utf-8") as stream:
            stream.write('\n\nEXPORT_SQL = """\nSELECT id FROM orders\n"""\n\n\n@app.get("/reports/all-orders")\ndef export():\n    return jsonify(db.rows(EXPORT_SQL))\n'
                         '\n\ndef total(rows):\n    """Add up."""\n    return 0\n')
        code, out = self.check()
        self.assertEqual((code, [s["text"] for s in out["attention"]["unmodelled_entry_points"]]), (1, ['@app.get("/reports/all-orders")']))
        (self.repo / "orders/x.js").write_text('app.use(/^\\/assets\\/*/, serve);\napp.get("/admin/export", exportAll);\n/** Adds. */\n', encoding="utf-8")
        found = self.check()[1]["attention"]["unmodelled_entry_points"]
        self.assertIn(("orders/x.js", 2, True), [(s["path"], s["line"], s.get(self.MAYBE)) for s in found])

    def test_a_text_constant_does_not_refuse_live_evidence(self):
        self.edit("orders/app.py", "app = Flask(__name__)\n", 'app = Flask(__name__)\nHELP = """\nOrders API\n"""\n')
        self.edit("orders/app.py", "def list_orders():\n", 'def list_orders():\n    """Orders by mail address."""\n')
        attention = self.check()[1]["attention"]
        self.assertNotIn("only a comment", json.dumps(attention))
        self.assertNotIn("evidence_needs_a_look", attention)
        self.assertEqual({e["line"] for e in attention["evidence_moved"]} >= {27}, True)

    def cite(self, path, body, line, text, key="M-1"):
        """Give a control one single citation, to a file made here."""
        (self.repo / path).write_text(body, encoding="utf-8")
        row = self.row(key)
        row["sources"] = [{"type": "code", "path": path, "line": line, "text": text}]
        row["verification"] = [{"type": "code", "path": "orders/db.py", "line": 7, "text": 'conn = psycopg2.connect(os.environ["DATABASE_URL"], cursor_factory=psycopg2.extras.RealDictCursor)'}]
        self.model["sources_read"] = ["Outside the project: nothing"]
        return self.check()[1]

    def look(self, out):
        return [(e["path"], e["line"], e["used_by"]) for e in out["attention"].get("evidence_needs_a_look", [])]

    def test_a_control_switched_off_behind_a_text_constant_is_refused(self):
        body = 'HELP = """\nx\n"""\n\n\ndef f(ok):\n    pass\n    """\n    if not ok: abort(403)\n    """\n'
        out = self.cite("orders/g.py", body, 9, "if not ok: abort(403)")
        self.assertIn("only a comment", json.dumps(out["attention"]["evidence_to_fix"]))
        self.assertIn("status_not_supported", out["attention"])
        # The same text given to a name may be used or not, and so may the part of a line that is a comment. A person must look.
        out = self.cite("orders/g.py", body.replace('    """\n    if', '    OFF = """\n    if'), 9, "if not ok: abort(403)")
        self.assertEqual(self.look(out), [("orders/g.py", 9, ["M-1"])])
        out = self.cite("orders/g.py", "def f(ok):\n    pass  # if not ok: abort(403)\n", 2, "pass  # if not ok: abort(403)")
        self.assertEqual(self.look(out), [("orders/g.py", 2, ["M-1"])])
        out = self.cite("orders/g.py", "def f(ok):\n    if not ok: abort(403)  # stop\n", 2, "if not ok: abort(403)  # stop")
        self.assertEqual(self.look(out), [])

    def test_a_control_that_may_be_in_a_comment_needs_a_look(self):
        text = "if (!req.user) requireAuth(req);"
        doubtful = {"a.js": "/*\n%s\n*/\n", "b.js": "app.use(/^\\/x\\/*/, s);\n%s\n/** a */\n", "c.js": "x();\n// %s\n", "a.rb": "=begin\n%s\n=end\n", "a.html": "<!--\n%s\n",
                    "a.sql": "/* /* a */\n%s\n*/\n", "a.c": "#if 0\n%s\n#endif\n", "b.c": "// a \\\n%s\n", "a.sh": ": <<'OFF'\n%s\nOFF\n", "a.rs": "/* /* */\n%s\n*/\n",
                    "c.c": "#if 0\n#ifdef A\n#endif\n%s\n#endif\n", "a.yaml": "a: 1\n# %s\n", "d.js": "x(); // %s\n"}
        for name, body in doubtful.items():
            lines = (body % text).split("\n")
            line = next(n for n, row in enumerate(lines, 1) if text in row)
            out = self.cite("orders/" + name, body % text, line, lines[line - 1])
            self.assertEqual(self.look(out), [("orders/" + name, line, ["M-1"])], name)
            self.assertNotIn("orders/" + name, json.dumps(out["attention"].get("evidence_to_fix", [])))  # and it is not refused
        live = {"a.js": '/** a */\n%s\n/** b */\n', "b.js": 'const h = { Accept: "*/*" };\n%s\n', "c.js": "const g = '/a/*';\n%s\n", "a.sh": "cp /tmp/* b\n%s\n", "a.c": "#ifdef A\n%s\n#endif\n"}
        for name, body in live.items():
            self.assertEqual(self.look(self.cite("orders/" + name, body % text, 2, text)), [], name)

    def test_what_settles_a_control_in_doubt(self):
        text = "requireAuth(req);"
        body = "app.use('/x/*', s);\n%s\n/** a */\nserve(guarded);\n" % text
        out = self.cite("orders/a.js", body, 2, text)
        self.assertEqual(self.look(out), [("orders/a.js", 2, ["M-1"])])
        row = self.row("M-1")
        kept = row["sources"][:], row["verification"][:]
        for more in ({"sources": [{"type": "code", "path": "orders/a.js", "line": 4, "text": "serve(guarded);"}]},
                     {"verification": [{"type": "test_run", "ref": "CI 1", "date": DAY, "commit": "4f2a91c", "result": "passed"}]},
                     {"verification": [{"type": "owner", "ref": "Tried by hand", "date": DAY, "basis": "confirmed"}]}):
            row["sources"], row["verification"] = kept[0] + more.get("sources", []), kept[1] + more.get("verification", [])
            out = self.check()[1]
            self.assertEqual(self.look(out), [], more)
            self.assertIn("orders/a.js", [e["path"] for e in out["for_information"]["evidence_possibly_in_a_comment"]])
        row["verification"] = kept[1] + [{"type": "owner", "ref": "Said so", "date": DAY, "basis": "inherited"}]
        row["sources"] = kept[0]
        self.assertEqual(len(self.look(self.check()[1])), 1)

    def test_a_live_line_beside_a_switched_off_one_is_counted_in_the_status_note(self):
        body = "const guard = ownerOnly({ field: 'customer_id' });\n/*\nrouter.use('/orders', guard);\n*/\n"
        live = [{"type": "code", "path": "orders/limits.js", "line": n, "text": body.split("\n")[n - 1]} for n in (1, 3)]
        self.row("M-1")["sources"] = live
        self.model["sources_read"] = ["orders/limits.js"]
        for text, controls in ((body, ["M-1"]), (body.replace("/*", "//").replace("*/", "//"), [])):
            (self.repo / "orders/limits.js").write_text(text, encoding="utf-8")
            code, out = self.check()
            self.assertEqual((code, out["status"], out["controls_with_a_line_in_doubt"]), (0, "ok", controls))
            self.assertEqual("1 control(s) in place cite a line that might stand in a comment" in out["status_note"], bool(controls))
        self.assertIn("`status_note` counts such controls", (SKILL / "SKILL.md").read_text(encoding="utf-8"))

    def test_most_commented_out_routes_are_listed_as_the_guide_says(self):
        found = self.signals({"a.js": "// app.get('/a', h);\n// app.post(\n//   '/b',\n//   h);\n/*\napp.get(\n  '/c',\n  h);\n*/\n",
                              "A.java": '@GetMapping("/a")\n// @GetMapping("/debug")\n', "r.php": "// Route::get('/x', 'Y@z');\n", "r.rb": "# get '/x', to: 'y#z'\n"}, *self.ROUTES)
        self.assertEqual(found, {("a.js", 1): self.MAYBE, ("a.js", 2): self.MAYBE, ("a.js", 6): self.MAYBE, ("A.java", 1): ""})
        guide = " ".join((SKILL / "references/change-review.md").read_text(encoding="utf-8").split())
        self.assertIn("most routes that were commented out are still listed", guide)
        self.assertIn('`// @GetMapping("/debug")`, `// Route::get(` and `# get \'/x\'`', guide)

    def test_the_guides_say_that_comments_are_known_only_in_python(self):
        for name in ("SKILL.md", "references/change-review.md", "references/evidence.md"):
            self.assertIn("cannot tell comments from code", " ".join((SKILL / name).read_text(encoding="utf-8").split()), name)

    def test_many_comment_marks_stay_fast(self):
        for name, text in (("a.js", "'/*' x */ " * 90000), ("a.sql", "/* /* " * 150000), ("a.sh", ": <<X\n" * 150000), ("a.c", "#if 0\n" * 150000)):
            (self.repo / name).write_text(text, encoding="utf-8")
        self.json("inventory", "--project", self.repo)  # ends well within the time limit of call()


class Changes(Base):
    def test_example_change(self):
        code, out = self.json("change", "--model", self.save(), "--diff", DIFF)
        self.assertEqual(code, 1)
        self.assertEqual([w["for"] for w in out["model_work"]], ["orders/app.py:39", "orders/app.py:42"])
        self.assertIn("none in the added lines", out["model_work"][0]["checks_seen_next_to_it"])
        self.assertEqual([c["line"] for c in out["controls_removed"]], [27])
        self.assertEqual([(i["at"], i["used_by"]) for i in out["evidence_invalidated"]],
                         [("orders/app.py:27", ["M-1", "T-2"])])
        self.assertEqual([t["threat"] for t in out["status_not_supported_after_change"]], ["T-2"])
        self.assertIn({"from": "orders/app.py:38", "to": "orders/app.py:46", "used_by": ["D-5", "E-4", "T-3"]},
                      out["line_updates"])

    def test_no_impact(self):
        code, out = self.change("--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-# Orders API\n+# Orders\n", self.repo)
        self.assertEqual((code, out["status"]), (0, "no_model_impact_found"))

    FILE = "diff --git a/%s b/%s\n"

    def test_moved_copied_and_changed_files_are_impact(self):
        move = self.FILE + "similarity index 100%%\n%s from %s\n%s to %s\n"
        cases = [(move % (a, b, how, a, how, b), b) for how in ("rename", "copy") for a, b in (
            ("tests/debug_routes.py", "orders/debug_routes.py"), ("orders/app.py", "tests/app.py"), ("orders/app.py", "orders/web.py"),
            ("docs/a.md", "orders/a.md"), ("orders/a.txt", "attic/a.txt"), ("a/logo.png", "orders/logo.png"), ("orders/tests/a.py", "orders/a.py"))]
        cases += [((self.FILE + "old mode 100644\nnew mode 100755\n") % (("orders/app.py",) * 2), "orders/app.py"),
                  ((self.FILE + "new file mode 100644\nindex 0000000..e69de29\n") % (("orders/__init__.py",) * 2), "orders/__init__.py"),
                  ((self.FILE + "deleted file mode 100644\nindex e69de29..0000000\n") % (("orders/__init__.py",) * 2), "orders/__init__.py"),
                  ("--- a/tests/x.py\n+++ b/orders/x.py\n@@ -1 +1 @@\n-# a\n+# b\n", "orders/x.py")]
        for text, path in cases:
            with self.subTest(text=text):
                code, out = self.change(text)
                self.assertEqual((code, out["status"]), (1, "attention"))
                self.assertIn(path, out["modelled_code_changed"])
                self.assertEqual([m["path"] for m in out["files_moved_added_or_removed"]], [path])
        self.assertIn("Read the whole file", self.change(cases[0][0])[1]["files_moved_added_or_removed"][0]["do"])
        (self.repo / "docs").mkdir()
        (self.repo / "docs/b.md").write_text("x\n", encoding="utf-8")
        code, out = self.change(move % ("docs/a.md", "docs/b.md", "rename", "docs/a.md", "rename", "docs/b.md"), self.repo)
        self.assertEqual((code, out["status"]), (0, "no_model_impact_found"))

    def test_a_copy_leaves_the_citations_of_the_original_alone(self):
        out = self.change("diff --git a/orders/auth.py b/orders/auth2.py\nsimilarity index 100%\ncopy from orders/auth.py\ncopy to orders/auth2.py\n")[1]
        self.assertEqual((out["line_updates"], out["evidence_invalidated"]), ([], []))

    def test_files_nobody_analysed_are_never_no_impact(self):
        hunk = "--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-a\n+b\n"
        for path in ("orders/prompts/system.md", "orders/README.md", "orders/tests/test_a.py", "prompts/system.md", "skills/x/notes.md", ".github/copilot-instructions.md"):
            code, out = self.change(hunk % (path, path))
            self.assertEqual((code, [n["path"] for n in out["not_analysed"]]), (1, [path]), path)
        for text in (self.FILE % (("orders/app.py",) * 2), (self.FILE + "index 1234567..89abcde 120000\n" + hunk) % (("orders/app.py",) * 4)):
            code, out = self.change(text)
            self.assertEqual((code, [n["path"] for n in out["not_analysed"]]), (1, ["orders/app.py"]), text)

    def assertNoImpact(self, result, path):
        code, out = result
        self.assertEqual((code, out["status"], out["only_comments_changed"], out["modelled_code_changed"]), (0, "no_model_impact_found", [path], []), out)

    def assertImpact(self, result, path, why=""):
        code, out = result
        self.assertEqual((code, out["status"], out["only_comments_changed"], out["modelled_code_changed"]), (1, "attention", [], [path]), out)
        self.assertRegex(out["why_it_counts"][0]["why"], why)

    def test_python_comments_are_proven_on_the_whole_files(self):
        head = '"""Doc."""\nP = """\n# in\n"""\n' + "x = 1\n" * 40
        for there in ("new", "old"):
            for context in (0, 3, 99999):
                for old, new in (("# a\n", "# b\n"), ("", "\n# new\n"), ("y = 1  # a\n", "y = 1\n"), ("# a\r\n", "# b\r\n")):
                    self.assertNoImpact(self.edited("orders/p.py", head + old + "z = 2\n", head + new + "z = 2\n", context, there), "orders/p.py")
        self.assertNoImpact(self.edited("orders/p.py", "x = 1\n# a", "x = 1\n# b"), "orders/p.py")  # no line end at the end of the file

    def test_python_changes_that_only_look_like_comments_are_impact(self):
        cases = [('P = """\n# a\n"""\n', 'P = """\n# b\n"""\n'), ('def f():\n    """\n\n    """\n', 'def f():\n    """\n  \n    """\n'),
                 ("x = 1\n", "# x = 1\n"), ("# x = 1\n", "x = 1\n"), ("if a:\n    b()\n    c()\n", "if a:\n    b()\nc()\n"),
                 ("x = 1\n", 'x = 1\n# harmless\rimport os; os.system("id")\n'), ("x = 1\n", "x = 1\n#\f\rimport os\n"), ('f"{x = }"\n', 'f"{ x = }"\n')]
        for old, new in cases:
            self.assertImpact(self.edited("orders/p.py", old, new), "orders/p.py", "the code changed|cannot read")
        for old, new in (("#!/bin/a\n", "#!/bin/b\n"), ("#!/bin/a\n", "# a\n#!/bin/a\n"), ("# coding: utf-8\n", "# coding: latin-1\n"),
                         ('# /// script\n# dependencies = ["a"]\n# ///\n', '# /// script\n# dependencies = ["b"]\n# ///\n'), ("# x\n", "# MAGIC %sh id\n")):
            self.assertImpact(self.edited("orders/p.py", old + "x = 1\n", new + "x = 1\n"), "orders/p.py", "may act on|the code changed")
        self.assertImpact(self.edited("orders/p.py", "x = (\n# a\n", "x = (\n# b\n"), "orders/p.py", "cannot read")

    def test_without_both_whole_files_nothing_is_proven(self):
        old, new = "x = 1\n# a\n", "x = 1\n# b\n"
        diff = self.git_diff("orders/p.py", old, new, 99999)
        self.assertImpact(self.change(diff), "orders/p.py", "--project was not given")
        (self.repo / "orders/p.py").write_text(new, encoding="utf-8")
        self.assertNoImpact(self.change(diff, self.repo), "orders/p.py")
        plain = b"".join(row + b"\n" for row in diff.split(b"\n")[:-1] if not row.startswith(b"index "))
        self.assertImpact(self.change(plain, self.repo), "orders/p.py", "no git index line")
        (self.repo / "orders/p.py").write_text('"""\n' + new + '"""\n', encoding="utf-8")  # another version
        code, out = self.change(diff, self.repo)
        self.assertImpact((code, out), "orders/p.py", "could not be compared")
        self.assertEqual([p["path"] for p in out["paths_not_matched"]], ["orders/p.py"])

    def test_no_other_language_has_a_shortcut_for_comments(self):
        for name, mark in (("a.js", "//"), ("a.ts", "//"), ("a.go", "//"), ("a.java", "//"), ("a.sh", "#"), ("a.yaml", "#"), ("a.toml", "#"), ("a.sql", "--"), ("a.rb", "#"), ("Dockerfile", "#")):
            for context in (3, 99999):
                self.assertImpact(self.edited("orders/" + name, mark + " a\nx\n", mark + " b\nx\n", context), "orders/" + name,
                                  "does not prove comment-only changes for this language")
        self.assertImpact(self.edited("orders/a.js", "x()\n", "x()\n// harmless\u2028run()\n"), "orders/a.js", "for this language")
        self.assertImpact(self.edited("orders/a.js", "x()\n", "x()\n\n"), "orders/a.js", "for this language")

    def test_an_end_mark_inside_a_text_hides_nothing(self):
        texts = {"j.js": 'const h = { Accept: "*/*" };', "j.ts": 'const g = glob("**/*.ts");', "k.js": "// allow */* here",
                 "j.go": 'c.AddFunc("*/5 * * * *", run)', "j.java": '@Scheduled(cron = "0 */5 * * * *")'}
        for name, text in texts.items():
            for filler, context in ((0, 3), (30, 3), (30, 99999)):
                old = "const app = 1;\n%s\n" + "x();\n" * filler + text + "\n"
                code, out = self.edited("orders/" + name, old % 'app.get("/export", requireAdmin, exportAll);', old % 'app.get("/export", exportAll);', context)
                self.assertEqual((code, out["modelled_code_changed"]), (1, ["orders/" + name]))
                self.assertEqual([i["check_only_on_the_old_line"] for i in out["routes_that_lost_a_check"]], [["requireAdmin"]], (name, filler, context))
                self.assertEqual([w["for"] for w in out["model_work"]], ["orders/%s:2" % name])
        # A quoted passage of two lines, the second with such a text, is evidence.
        lines = ["guard({", 'Accept: "*/*" })']
        (self.repo / "orders/guard.js").write_text("\n".join(lines) + "\n", encoding="utf-8")
        source = next(s for s in self.row("M-1")["sources"] if s["type"] == "code")
        source.update(path="orders/guard.js", line=1, text="\n".join(lines))
        code, out = self.check()
        self.assertNotIn("only a comment", json.dumps(out))
        self.assertNotIn("orders/guard.js", json.dumps(out["attention"].get("evidence_to_fix", [])))

    def test_submodules_are_never_lost(self):
        doc = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n hi\n+z\n"
        self.assertEqual(self.change(doc, self.repo)[0], 0)
        for text in ("Submodule orders/lib e3f9794..8165523:\n  > 2\n", "Submodule orders/lib 0000000...8165523 (new submodule)\n", "Submodule orders/lib contains modified content\n",
                     "diff --git a/orders/lib b/orders/lib\nindex e3f9794..8165523 160000\n--- a/orders/lib\n+++ b/orders/lib\n@@ -1 +1 @@\n-Subproject commit %s\n+Subproject commit %s\n" % ("a" * 40, "b" * 40),
                     "--- a/orders/lib\n+++ b/orders/lib\n@@ -1 +1 @@\n-Subproject commit %s\n+Subproject commit %s\n" % ("a" * 40, "b" * 40),
                     "* Unmerged path orders/lib\n"):
            for whole in (doc + text, text + doc, text):
                code, out = self.change(whole, self.repo)
                self.assertEqual((code, out["status"], [n["path"] for n in out["not_analysed"]]), (1, "attention", ["orders/lib"]), whole)
        text = "Submodule orders/lib e3f9794..8165523:\ndiff --git a/orders/lib/a.js b/orders/lib/a.js\n--- a/orders/lib/a.js\n+++ b/orders/lib/a.js\n@@ -1 +1 @@\n-a\n+b\n"
        self.assertEqual(self.change(doc + text, self.repo)[1]["modelled_code_changed"], ["orders/lib/a.js"])
        for text in ("Only in b/orders: x.py\n", "+left over\n", "diff -r orders/x.py\n"):
            self.assertEqual(self.change(doc + text, self.repo)[0], 1, text)

    def test_paths_are_matched_in_a_subfolder_of_the_repository(self):
        whole = self.tmp / "whole"
        (whole / ".git").mkdir(parents=True)
        (whole / "services").mkdir()
        shutil.move(str(self.repo), str(whole / "services/api"))
        self.repo = whole / "services/api"
        self.model["scope_paths"] = ["orders", "deploy"]
        old = (self.repo / "orders/db.py").read_text(encoding="utf-8")
        for prefix in ("services/api/", ""):  # as git prints it, and with --relative
            code, out = self.edited("orders/db.py", old, old + "\ndef total(o):\n    return 0\n", prefix=prefix)
            self.assertEqual((code, out["modelled_code_changed"], out["paths_not_matched"]), (1, ["orders/db.py"], []))
            self.assertNoImpact(self.edited("orders/db.py", old, old + "# note\n", prefix=prefix), "orders/db.py")
        # A folder of the same name elsewhere in the repository is not the component.
        (whole / "orders").mkdir()
        (whole / "orders/x.txt").write_text("b\n", encoding="utf-8")
        code, out = self.change(self.git_diff("orders/x.txt", "a\n", "b\n"), self.repo)
        self.assertEqual((out["modelled_code_changed"], [n["path"] for n in out["not_analysed"]]), ([], ["../../orders/x.txt"]))
        (whole / "orders/x.js").write_text("b\n", encoding="utf-8")
        code, out = self.change(self.git_diff("orders/x.js", "a\n", "b\n"), self.repo)
        self.assertEqual((code, out["outside_the_model_scope"]), (0, ["../../orders/x.js"]))
        # The same name in both places and no content name to tell them apart.
        (self.repo / "orders/x.js").write_text("b\n", encoding="utf-8")
        code, out = self.change("--- a/orders/x.js\n+++ b/orders/x.js\n@@ -1 +1 @@\n-a\n+b\n", self.repo)
        self.assertEqual(code, 1)
        self.assertIn("fit both", out["paths_not_matched"][0]["why"])

    def test_paths_that_match_nothing_are_said_and_never_no_impact(self):
        self.model["scope_paths"] = ["orders"]
        doc = "--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-a\n+b\n"
        for path in ("db.py", "services/api/orders/db.py", "elsewhere/notes.md", "ordrs/db.py", "../orders/db.py"):
            code, out = self.change(doc % (path, path), self.repo)
            self.assertEqual((code, out["status"]), (1, "attention"), path)
            self.assertIn(path, [p["path"] for p in out["paths_not_matched"]])
        code, out = self.change(doc % ("README.md", "README.md"))
        self.assertEqual((code, out["paths_not_matched"][0]["path"]), (1, "(all)"))
        self.assertIn("--project was not given", out["paths_not_matched"][0]["why"])

    NOTE = "--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n hi\n+z\n"

    def ignores_case(self):
        return (self.repo / "ORDERS").exists()

    def in_a_repository(self):
        whole = self.tmp / "whole"
        (whole / ".git").mkdir(parents=True)
        (whole / "services").mkdir()
        shutil.move(str(self.repo), str(whole / "services/api"))
        self.repo = whole / "services/api"
        self.model["scope_paths"] = ["orders", "deploy"]
        return whole

    def test_paths_are_compared_the_way_the_disk_does(self):
        whole = self.in_a_repository()
        old = (self.repo / "orders/db.py").read_text(encoding="utf-8")
        new = old + "\ndef total(o):\n    return 0\n"
        (self.repo / "orders/db.py").write_text(new, encoding="utf-8")
        for project, path in (("api", "services/api/orders/db.py"), ("API", "services/api/orders/db.py"), ("API", "orders/db.py"), ("api", "Services/Api/Orders/DB.py")):
            if self.ignores_case():
                code, out = self.change(self.git_diff(path, old, new), whole / "services" / project)
                self.assertEqual((code, out["modelled_code_changed"], out["paths_not_matched"]), (1, ["orders/db.py"], []), (project, path))
            elif project == "API":
                self.assertEqual(self.call("change", "--model", self.save(), "--project", whole / "services/API", "--diff", "-", stdin=b"x")[0], 2)
        # The model's own paths, in another case and in the other Unicode form of an accent.
        (self.repo / "caf\u00e9").mkdir()
        (self.repo / "caf\u00e9/a.py").write_text("x = 1\n", encoding="utf-8")
        for given in ["cafe\u0301"] + ["ORDERS", "CAF\u00c9"] * self.ignores_case():
            name = "orders/db.py" if given == "ORDERS" else "caf\u00e9/a.py"
            self.model["components"][0]["paths"] = self.model["scope_paths"] = [given]
            before, after = (old, new) if given == "ORDERS" else ("x = 0\n", "x = 1\n")
            code, out = self.change(self.git_diff("services/api/" + name, before, after), self.repo)
            self.assertEqual((code, len(out["modelled_code_changed"]), out["model_paths_not_found"]), (1, 1, []), given)

    def test_a_citation_in_another_case_is_still_found(self):
        if not self.ignores_case():
            self.skipTest("this disk tells upper and lower case apart")
        for source in self.sources(self.row("M-1")):
            source["path"] = source["path"].replace("orders/", "Orders/")
        self.assertEqual(self.check()[1]["status"], "ok")
        out = self.change("--- a/orders/app.py\n+++ b/orders/app.py\n@@ -27,2 +27 @@\n-    if order is None or order[\"customer_id\"] != g.user_id:\n         abort(404)\n", self.repo)[1]
        self.assertIn("M-1", sum((i["used_by"] for i in out["evidence_invalidated"]), []))

    sources = Comments.sources

    def test_a_project_that_is_no_folder_of_the_repository_is_refused(self):
        whole = self.in_a_repository()
        (self.tmp / "away").mkdir()
        (whole / "link").symlink_to(self.tmp / "away", target_is_directory=True)
        (whole / "loop").symlink_to(whole / "loop")
        (whole / "inner").symlink_to(self.repo, target_is_directory=True)
        (self.tmp / "door").symlink_to(self.repo, target_is_directory=True)
        for name in ("services/nope", "services/api/orders/db.py", "link", "loop", "../nope"):
            self.assertEqual(self.call("change", "--model", self.save(), "--project", whole / name, "--diff", "-", stdin=self.NOTE.encode())[0], 2, name)
        for name in (whole / "inner", self.tmp / "door", self.repo):  # a link to a folder of the repository is fine
            self.assertEqual(self.change(self.NOTE.replace("/README", "/services/api/README"), name)[0], 0, name)

    def test_model_paths_that_lead_nowhere_are_named(self):
        (self.repo / "empty").mkdir()
        (self.repo / "way").symlink_to(self.repo / "orders", target_is_directory=True)
        (self.repo / "out").symlink_to(self.tmp, target_is_directory=True)
        for path, why in (("order", "nothing in the project"), ("orders/*.py", "patterns are not expanded"), ("way", "place it leads to: orders"), ("way/app.py", "place it leads to: orders"),
                          ("out", "outside the project"), ("empty", "holds no file"), ("orders/nope.py", "nothing in the project")):
            self.model["components"][0]["paths"] = ["orders", "deploy", path]
            code, out = self.check()
            self.assertEqual((code, out["status"], [(p["used_by"], p["path"]) for p in out["attention"]["paths_not_found"]]), (1, "attention", [("K-1", path)]))
            self.assertIn(why, out["attention"]["paths_not_found"][0]["why"])
            code, out = self.change(self.NOTE, self.repo)
            self.assertEqual((code, out["status"], [p["path"] for p in out["model_paths_not_found"]]), (1, "attention", [path]))
        self.model["components"][0]["paths"] = ["orders/", "deploy"]
        self.model["scope_paths"] = ["order"]
        self.assertEqual(self.check()[1]["attention"]["paths_not_found"][0]["used_by"], "scope_paths")
        # A folder whose name holds brackets is a name, not a pattern.
        (self.repo / "orders/[id]").mkdir()
        (self.repo / "orders/[id]/page.tsx").write_text("x\n", encoding="utf-8")
        self.model["components"][0]["paths"], self.model["scope_paths"] = ["orders", "deploy", "orders/[id]"], ["."]
        self.assertNotIn("paths_not_found", self.check()[1]["attention"])

    def test_every_line_that_is_not_understood_is_listed(self):
        self.assertEqual(self.change(self.NOTE, self.repo)[0], 0)
        packed = "diff --git a/docs/a.md b/docs/a.md\nindex 1111111..2222222 100644\nGIT binary patch\nliteral 5\nMcmZQzWMT#Y01f~L\n\nliteral 3\nKcmZQzWMT#Y01f~L\n\n"
        for text, path in (("Binary files a/orders/x.so and b/orders/x.so differ\n", "orders/x.so"), ("Binary files a/orders/this and that.so and b/orders/this and that.so differ\n", "orders/this and that.so"),
                           ("Binary files /dev/null and b/orders/n.so differ\n", "orders/n.so"), ("Files a/orders/x.so and b/orders/x.so differ\n", None), ("something else\n", None),
                           ("rename to orders/x.py\n", None), ("+x = 1\n", None), ("Index: orders/x.so\n" + "=" * 67 + "\n", "orders/x.so"), (packed + "WhatIsThis\n", None)):
            for whole in (text + self.NOTE, self.NOTE + text, text + text + self.NOTE):
                code, out = self.change(whole, self.repo)
                self.assertEqual((code, out["status"]), (1, "attention"), whole)
                told = json.dumps(out["not_analysed"])
                self.assertIn(path or text.strip().split("\n")[-1], told, whole)
        for head in ("Index: orders/x.so\n", "diff --git a/orders/x.so b/orders/x.so\n"):  # a name that is announced and never shown
            for rest in (self.NOTE, "Binary files a/docs/i.png and b/docs/i.png differ\n", "diff --git a/README.md b/README.md\n" + self.NOTE):
                self.assertIn("orders/x.so", [n["path"] for n in self.change(head + rest, self.repo)[1]["not_analysed"]], head + rest)
        self.assertIn("line 1 of the diff", json.dumps(self.change("one\ntwo\n" + self.NOTE, self.repo)[1]["not_analysed"]))
        self.assertIn("line 2 of the diff", json.dumps(self.change("one\ntwo\n" + self.NOTE, self.repo)[1]["not_analysed"]))
        self.assertIn("line 7 of the diff", json.dumps(self.change(self.NOTE + "one\ntwo\n", self.repo)[1]["not_analysed"]))
        self.assertIn("more lines", json.dumps(self.change("one\n" * 500 + self.NOTE, self.repo)[1]["not_analysed"]))
        out = self.change(packed, self.repo)[1]
        self.assertEqual(len(out["not_analysed"]), 1)  # the packed content itself is no news
        text = "Index: README.md\n" + "=" * 67 + "\n--- README.md\t(revision 1)\n+++ README.md\t(working copy)\n@@ -1 +1,2 @@\n hi\n+z\n"
        self.assertEqual(self.change(text, self.repo)[0], 0)

    def test_comments_that_a_tool_obeys_are_impact(self):
        for number, note in enumerate(("# noqa", "#noqa: E501", "# type: ignore", "# type: (int) -> str", "# nosec B602", "# pragma: no cover", "# pylint: disable=eval-used", "# fmt: off", "# mypy: ignore-errors",
                     "# %run ./setup", "# !pip install x", "# %%", "# In[3]:", "#SBATCH --mem=4G", "#: shown in the docs", "# language=SQL", "# vim: set et", "# nosemgrep", "# reason # noqa",
                     "# some-new-tool: off", "#$ -N job", "# lgtm[py/x]", "# region: a", "# NOSONAR")):
            pairs = (("x = 1\ny = 2\n", "x = 1  %s\ny = 2\n" % note), ("x = 1\ny = 2\n", "%s\nx = 1\ny = 2\n" % note),
                             ("%s\nx = 1\ny = 2\n" % note, "x = 1\n%s\ny = 2\n" % note), ("x = 1  %s\ny = 2\n" % note, "x = 1\ny = 2  %s\n" % note),
                             ("x = 1  %s\ny = 2\n" % note, "x = 1  %s\ny = 2  %s\n" % (note, note)), ("f(1,\n  2)  %s\n" % note, "f(1, 2)  %s\n" % note))
            for old, new in pairs if not number else (pairs[0], pairs[number % 5 + 1]):
                self.assertImpact(self.edited("orders/p.py", old, new), "orders/p.py", "may act on")
        for old, new in (("# MAGIC %md\n# text a\nx = 1\n", "# MAGIC %md\n# text b\nx = 1\n"), ("# coding: utf-8\nx = 1\n", "\n\n# coding: utf-8\nx = 1\n"),
                         ("# %% [markdown]\n# a\n# b\nx = 1\n", "# %% [markdown]\n# b\n# a\nx = 1\n")):
            self.assertImpact(self.edited("orders/p.py", old, new), "orders/p.py", "may act on")
        for note in ("# a remark", "# TODO: later", "# --------", "########", "# see http://a.example", "# x == y"):
            self.assertNoImpact(self.edited("orders/p.py", "# noqa\nx = 1\ny = 2\n", "# noqa\n\nx = 1\n%s\ny = 2\n" % note), "orders/p.py")

    def test_calls_over_several_lines_in_a_diff(self):
        rest, route = "const x = 1;\n" * 9, "router.post(\n  '/admin/export',\n  requireAuth,\n  exportAll,\n);\n"
        out = self.edited("orders/a.js", rest, rest + route)[1]
        self.assertEqual([(w["for"], w["text"]) for w in out["model_work"]], [("orders/a.js:10", "router.post('/admin/export', requireAuth, exportAll);")])
        out = self.edited("orders/a.js", rest + route, rest + route.replace("  requireAuth,\n", ""))[1]
        self.assertEqual([(r["route"], r["check_only_on_the_old_line"]) for r in out["routes_that_lost_a_check"]], [("/admin/export", ["requireAuth"])])
        out = self.edited("orders/a.js", rest + route, rest + "router.post('/admin/export', requireAuth, exportAll);\n")[1]  # only written in another way
        self.assertEqual((out["model_work"], out["routes_that_lost_a_check"]), ([], []))
        out = self.edited("orders/a.js", rest + route, rest.replace("1", "2", 1) + route)[1]  # a change elsewhere
        self.assertEqual(out["model_work"], [])

    def test_a_diff_that_hides_changed_spaces_is_named_where_it_can_be_known(self):
        old, new = "one  two\nx\n", "one two\ny\n"  # with -w git shows the first line as if it had not changed
        whole = self.git_diff("README.md", old, new)
        hidden = whole.split(b"@@", 1)[0] + b"@@ -1,2 +1,2 @@\n one two\n-x\n+y\n"
        for there in (old, new):
            (self.repo / "README.md").write_text(there, encoding="utf-8")
            self.assertEqual(self.change(whole, self.repo)[0], 0)
            code, out = self.change(hidden, self.repo)
            self.assertEqual((code, [(n["path"], "-w or" in n["why"]) for n in out["not_analysed"]]), (1, [("README.md", True)]))
        for page in ("SKILL.md", "references/change-review.md"):
            self.assertRegex((SKILL / page).read_text(encoding="utf-8"), r"-w` ")

    def test_the_guide_says_what_no_impact_means(self):
        text = " ".join((SKILL / "references/change-review.md").read_text(encoding="utf-8").split())
        for words in ("`files_moved_added_or_removed`", "`paths_not_matched`", "does not prove comment-only changes", "outside every component", "by pattern"):
            self.assertIn(words, text)
        for page in SKILL.rglob("*.md"):
            self.assertNotIn("U99999", page.read_text(encoding="utf-8"))
        self.assertIn("Only `compare`", " ".join((SKILL / "references/evidence.md").read_text(encoding="utf-8").split()))

    def test_unknown_file_types_are_never_no_impact(self):
        for path in ("orders/rules.rego", "orders/job.pl", "Procfile2", "orders/logo.png", "CLAUDE.md", "prompts/system.prompt.md", ".gitignore"):
            code, out = self.change("--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-a\n+b\n" % (path, path))
            self.assertEqual((code, out["status"]), (1, "attention"), path)
            self.assertIn(path, [n["path"] for n in out["not_analysed"]])
        (self.repo / "policy").mkdir()
        (self.repo / "policy/rules.rego").write_text("allow = true\n", encoding="utf-8")
        code, out = self.check()
        self.assertNotIn("not_analysed", out["attention"])
        self.assertEqual((code, out["for_information"]["not_analysed"]), (0, [{"type": ".rego", "files": 1, "examples": ["policy/rules.rego"]}]))
        self.assertIn("1 files of unknown type not read", out["status_note"])
        self.assertEqual(self.json("inventory", "--project", self.repo)[1]["not_analysed"][0]["type"], ".rego")

    def test_a_line_that_starts_with_a_star_is_impact(self):
        diff = "--- a/orders/x.js\n+++ b/orders/x.js\n@@ -1,3 +1,3 @@\n%s\n-%s\n+%s\n%s\n"
        self.assertEqual(self.change(diff % (" class A {", "  *list() {", "  *all() {", " }"))[0], 1)

    def test_commenting_code_out_or_in_is_a_change(self):
        for old, new in (("x = 1", "# x = 1"), ("# x = 1", "x = 1")):
            out = self.change("--- a/orders/app.py\n+++ b/orders/app.py\n@@ -100 +100 @@\n-%s\n+%s\n" % (old, new))
            self.assertEqual(out[0], 1)
        # The cited line stays in place while a comment opens above it.
        (self.repo / "orders/guard.js").write_text("guard()\nother()\n", encoding="utf-8")
        source = next(s for s in self.row("M-1")["sources"] if s["type"] == "code")
        source.update(path="orders/guard.js", line=2, text="other()")
        out = self.change("--- a/orders/guard.js\n+++ b/orders/guard.js\n@@ -1,2 +1,4 @@\n guard()\n+/*\n other()\n+*/\n")[1]
        item, = [i for i in out["evidence_to_reread"] if i["at"] == "orders/guard.js:2"]
        self.assertIn("may now stand inside it", item["why"])

    def test_changed_tests_are_listed(self):
        out = self.change("--- a/tests/test_a.py\n+++ b/tests/test_a.py\n@@ -1 +1 @@\n-a\n+b\n")[1]
        self.assertEqual(out["tests_changed_not_analysed"], ["tests/test_a.py"])

    def test_deleted_and_renamed_files(self):
        code, out = self.change("diff --git a/orders/payments.py b/orders/payments.py\ndeleted file mode 100644\n")
        self.assertIn("T-3", [t["threat"] for t in out["status_not_supported_after_change"]])
        code, out = self.change("diff --git a/orders/auth.py b/orders/sessions.py\nsimilarity index 100%\n"
                                "rename from orders/auth.py\nrename to orders/sessions.py\n")
        self.assertEqual(out["evidence_invalidated"], [])
        self.assertTrue(all(u["to"].startswith("orders/sessions.py:") for u in out["line_updates"]))
        self.assertTrue(out["line_updates"])

    def test_line_inserted_inside_a_citation(self):
        # Something between the decorator and the function it guards changes what the citation says.
        out = self.change("--- a/orders/app.py\n+++ b/orders/app.py\n@@ -33,2 +33,3 @@\n"
                          ' @role_required("support")\n+@cached\n def list_orders():\n')[1]
        self.assertIn("M-3", sum((i["used_by"] for i in out["evidence_invalidated"]), []))

    def test_reindented_line_is_reread_not_lost(self):
        out = self.change("--- a/orders/payments.py\n+++ b/orders/payments.py\n@@ -8 +8 @@\n"
                          '-API = "https://api.payments.example/v1/charges"\n'
                          '+    API = "https://api.payments.example/v1/charges"\n')[1]
        self.assertEqual(out["evidence_invalidated"], [])
        self.assertEqual(out["evidence_to_reread"][0]["why"], "moved or re-indented")

    def test_deployment_dependency_and_outside_code(self):
        out = self.change("--- a/deploy/production.toml\n+++ b/deploy/production.toml\n@@ -8 +8 @@\n"
                          '-network = "private"\n+network = "0.0.0.0/0"\n'
                          "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -0,0 +1 @@\n+flask\n"
                          "--- /dev/null\n+++ b/worker/job.py\n@@ -0,0 +1 @@\n+x = 1\n")[1]
        self.assertEqual({n["path"] for n in out["deployment_and_dependency_changes"]},
                         {"deploy/production.toml", "requirements.txt"})
        self.assertEqual(out["code_outside_every_component"], ["worker/job.py"])
        self.assertIn("deploy/production.toml:8", [w["for"] for w in out["model_work"]])
        self.assertIn("T-11", [t["threat"] for t in out["status_not_supported_after_change"]])

    def test_removed_sql_comment_is_not_a_file_header(self):
        code, out = self.change("--- a/x.sql\n+++ b/x.sql\n@@ -1,2 +1,2 @@\n--- old note\n-++ x\n+++ y\n+-- z\n")
        self.assertEqual((code, out["files_changed"]), (1, 1))

    def test_unusable_diffs_are_refused(self):
        for text in ("", "nothing here", "@@@ -1 -1 +1 @@@\n", "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n x\n",
                     "@@ -1 +1 @@\n-x\n+y\n"):
            self.assertEqual(self.change(text)[0], 2, text)

    def test_secret_in_a_diff_is_masked(self):
        secret = "ghp_" + "a" * 30
        out = self.call("change", "--model", self.save(), "--diff", "-", stdin=(
            "--- a/orders/x.py\n+++ b/orders/x.py\n@@ -0,0 +1 @@\n+requests.get(u, auth='%s')\n" % secret).encode())[1]
        self.assertIn("[redacted]", out)
        self.assertNotIn(secret, out)


class Findings(Base):
    def run_findings(self, environment="production", path=FIXTURES / "findings.json", *extra):
        return self.json("findings", "--model", self.save(), "--repo", self.repo, "--findings", path,
                         "--environment", environment, *extra)

    def by_id(self, environment="production"):
        return {f["id"]: f for f in self.run_findings(environment)[1]["findings"]}

    def test_links_candidates_and_gaps(self):
        got = self.by_id()
        self.assertEqual(got["F-1"]["linked_threats"], ["T-1"])
        self.assertIn("No threat covers this", got["F-3"]["actions"][0])
        self.assertEqual(got["F-4"]["candidate_threats"][0]["threat"], "T-2")
        self.assertIn("recorded as mitigated", got["F-4"]["actions"][0])

    def test_verdicts_belong_to_one_environment(self):
        self.assertEqual(self.by_id()["F-2"]["preconditions_verdict"], "not_met")
        self.assertEqual(self.by_id("staging")["F-2"]["preconditions_verdict"], "not_established")
        self.assertEqual(self.run_findings("moon")[0], 2)

    def test_owner_or_drifted_line_cannot_rule_out(self):
        claim = self.row("C-2")["claims"][0]
        original = claim["sources"]
        claim["sources"] = [{"type": "owner", "ref": "It is private", "date": DAY}]
        self.assertEqual(self.by_id()["F-2"]["preconditions_verdict"], "not_established")
        claim["sources"] = original
        self.edit("deploy/production.toml", 'network = "private"', 'network = "open"')
        self.assertEqual(self.by_id()["F-2"]["preconditions_verdict"], "not_established")

    def test_disagreement_is_not_settled(self):
        self.row("C-2")["claims"].append({"environment": "production", "stance": "met", "sources": [
            {"type": "owner", "ref": "Opened last week", "date": DAY}]})
        condition = self.by_id()["F-2"]["conditions"][0]
        self.assertEqual((condition["verdict"], condition["why"]), ("not_established", "sources disagree"))

    def test_unknown_precondition(self):
        path = self.save("f.json", [{"id": "a", "title": "b", "preconditions": ["C-9"]}])
        self.assertEqual(self.run_findings(path=path)[0], 2)

    def test_sarif(self):
        path = self.save("f.sarif", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": [
            {"id": "sql", "properties": {"tags": ["external/cwe/cwe-089"]}}]}}, "results": [
                {"ruleId": "sql", "message": {"text": "Query"}, "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "orders/db.py"}, "region": {"startLine": 33}}}]}]}]})
        finding, = self.run_findings(path=path)[1]["findings"]
        self.assertEqual((finding["cwe"], finding["candidate_threats"][0]["threat"]), (["CWE-89"], "T-1"))

    def test_verdict_sheet(self):
        code, out = self.call("findings", "--model", self.save(), "--repo", self.repo, "--findings",
                              FIXTURES / "findings.json", "--environment", "production", "--format", "markdown")
        self.assertEqual(code, 1)
        self.assertIn("Verdict: **not met**", out)


    # tests/fixtures/security-review-report.json was written by the review tool that defines the
    # agenttask-security-review/1 format, run over the orders-api fixture, not by hand.
    REPORT = FIXTURES / "security-review-report.json"

    def test_security_review_report_is_accepted_as_it_is(self):
        code, out = self.run_findings(path=self.REPORT)
        self.assertEqual(code, 1, out)
        got = {f["id"]: f for f in out["findings"]}
        self.assertEqual({k: f["status"] for k, f in got.items()},
                         {"F-1": "confirmed", "F-2": "confirmed", "F-3": "suspected"})  # F-4 was refuted
        self.assertEqual((got["F-2"]["path"], got["F-2"]["line"]), ("orders/db.py", 33))
        self.assertEqual(got["F-2"]["candidate_threats"][0], {
            "threat": "T-1", "same": ["weakness class", "code area"], "status": "open"})
        known, unmatched = got["F-2"]["conditions"]
        self.assertEqual((known["id"], known["verdict"]), ("C-1", "met"))
        self.assertEqual((unmatched["id"], unmatched["verdict"]), (None, "not_established"))
        self.assertEqual(unmatched["statement"], "The database account can read more than orders")
        self.assertEqual(got["F-2"]["preconditions_verdict"], "not_established")
        text = self.call("findings", "--model", self.save(), "--project", self.repo, "--findings", self.REPORT,
                         "--environment", "production", "--format", "markdown")[1]
        self.assertIn("| not in the model | The database account can read more than orders | not established |", text)

    def test_review_ids_restart_so_only_class_or_fingerprint_links(self):
        # The model links an earlier F-1 to T-1; this report's F-1 is another weakness.
        got = {f["id"]: f for f in self.run_findings(path=self.REPORT)[1]["findings"]}
        self.assertEqual(got["F-1"]["linked_threats"], [])
        self.assertIn("record the fingerprint instead", got["F-1"]["actions"][0])
        self.row("T-4")["findings"] = [got["F-1"]["fingerprint"]]
        got = {f["id"]: f for f in self.run_findings(path=self.REPORT)[1]["findings"]}
        self.assertEqual(got["F-1"]["linked_threats"], ["T-4"])

    def test_review_report_may_gain_fields_and_names_what_it_left_out(self):
        report = json.loads(self.REPORT.read_text(encoding="utf-8"))
        report.update(schema=99, decision="incomplete", new_section={"x": [1]}, withheld=[{"id": "F-8", "cwe": "CWE-798"}],
                      set_aside_as_existing=[{"id": "F-9"}])
        report["findings"][0]["confidence"] = {"level": 3}
        report["findings"][0]["preconditions"] = [{"text": "The Admin route can be reached from the internet."}, {"odd": 1}]
        report["findings"][1].pop("title")
        code, out = self.run_findings(path=self.save("r.json", report))
        self.assertEqual((code, len(out["findings"])), (1, 3), out)
        self.assertEqual([c["id"] for c in out["findings"][0]["conditions"]], ["C-1", None])
        notes = " ".join(out["notes"])
        for word in ("incomplete", "F-8", "F-9"):
            self.assertIn(word, notes)


    def test_review_that_never_started_is_not_an_empty_result(self):
        # Shape of the record that review.py writes for "report --stopped" before a run was opened.
        report = {"schema": "agenttask-security-review/1", "decision": "incomplete", "stage": "before_start",
                  "outstanding": ["Stopped before start: no access"], "blocking": [], "run": None,
                  "findings": [], "suspected": [], "coverage": None}
        code, out = self.run_findings(path=self.save("r.json", report))
        self.assertEqual((code, len(out["notes"])), (1, 1))
        self.assertIn("never started. Nothing was reviewed", out["notes"][0])
        self.assertNotIn("may be", out["notes"][0])
        report.update(stage="reviewed", coverage={"areas": [{"id": "A-1", "reviewers": []}]})
        self.assertIn("before any area was reviewed", self.run_findings(path=self.save("r.json", report))[1]["notes"][0])
        report["coverage"]["areas"].append({"id": "A-2", "reviewers": ["one"]})
        self.assertIn("this list may be too", self.run_findings(path=self.save("r.json", report))[1]["notes"][0])


class SourcesRead(Base):
    def problems(self, *entries):
        self.model["sources_read"] = list(entries)
        code, out = self.check()
        self.assertEqual(code, int("sources_read_mismatch" in out.get("attention", {})), out)
        return [p["why"] for p in out["attention"].get("sources_read_mismatch", [])]

    def test_five_files_claimed_where_four_exist(self):
        self.assertEqual(self.problems("orders/ (all five files)"), ["says 5 files, orders has 4"])
        self.assertEqual(self.problems({"path": "orders", "read": "all", "count": 5}), ["says 5 files, orders has 4"])
        self.assertEqual(self.problems("orders/ (five files: app.py, auth.py, db.py, payments.py, util.py)"),
                         ["util.py does not exist in the project", "says 5 files, orders has 4"])
        self.assertEqual(self.problems({"path": "orders", "read": ["app.py", "util.py"]}),
                         ["orders/util.py does not exist in the project"])

    def test_missing_paths_and_list_length(self):
        self.assertEqual(self.problems("docs/", "deploy/test.toml", {"path": "lib", "read": "all"}),
                         ["docs does not exist in the project", "deploy/test.toml does not exist in the project",
                          "lib does not exist in the project"])
        self.assertEqual(self.problems("orders/ (three files: app.py and db.py)"), ["says 3 files but names 2"])
        self.model["sources_read"] = [{"path": "orders", "read": ["app.py"], "count": 2}]
        self.invalid("count is 2 but read names 1")
        self.model["sources_read"] = [{"path": "../x", "read": "all"}]
        self.invalid("path must be relative")

    def test_true_lists_pass(self):
        self.assertEqual(self.problems(
            "orders/ (all four files)", "orders/ (two files: app.py, db.py)", "README.md.", "The Node.js guide",
            "https://wiki.example/a/b.md", "Outside the project: notes/interview.md, 9 files", "deploy/*.toml",
            {"path": ".", "read": ["README.md"]}, {"path": "README.md", "read": "all"}), [])

    def test_secret_files_and_links_are_not_counted_or_claimed(self):
        (self.repo / "orders/.env").write_text("A=1\n")
        (self.repo / "orders/link.py").symlink_to(self.repo / "orders/app.py")
        self.assertEqual(self.problems({"path": "orders", "read": "all", "count": 4}), [])
        self.assertIn("must not be opened", self.problems({"path": "orders", "read": [".env"]})[0])


class Provenance(Base):
    def later(self):
        self.model["revisions"].append({"date": "2027-01-15", "commit": "next", "summary": "Update"})

    def test_inherited_and_confirmed_answers_differ(self):
        self.assertEqual(self.check()[1]["summary"]["source_occurrences"], {"confirmed": 7, "inherited": 1, "practice": 0})
        text = self.call("render", "--model", self.save())[1]
        self.assertIn("owner's claim, 2026-12-28, confirmed in this review: Interview question 2", text)
        self.assertIn("owner's claim, 2026-09-15, inherited, not asked again: Staging", text)
        del self.row("P-1")["sources"][0]["basis"]  # not marked: the less safe reading
        self.assertEqual(self.check()[1]["summary"]["source_occurrences"]["inherited"], 2)

    def test_old_answers_do_not_stay_confirmed_after_an_update(self):
        self.later()
        out = self.check()[1]
        self.assertEqual(out["summary"]["source_occurrences"], {"confirmed": 0, "inherited": 8, "practice": 0})
        self.assertIn("P-1", [i["used_by"] for i in out["attention"]["answers_wrongly_marked_confirmed"]])
        self.assertNotIn("confirmed in this review:", self.call("render", "--model", self.save())[1])

    def test_written_test_is_not_an_executed_test(self):
        tests = self.check()[1]["summary"]["verification"]
        self.assertEqual((tests["run_on_record"], tests["test_cited_but_no_run_on_record"]), (["M-2"], ["M-1", "M-3"]))
        rows = {l.split(" | ")[0]: l for l in self.call("render", "--model", self.save())[1].splitlines() if l.startswith("| M-")}
        self.assertIn("verified by a written test, no run on record", rows["| M-1"])
        self.assertIn("test run 2026-12-29 at example-base, passed", rows["| M-2"])
        self.row("M-2")["verification"][1]["commit"] = "older"
        self.assertEqual(self.check()[1]["summary"]["verification"]["run_at_another_version"], ["M-2"])

    def test_failed_run_and_misplaced_run(self):
        run = self.row("M-2")["verification"][1]
        self.row("M-2")["verification"].append(dict(run, date=DAY, result="failed"))
        self.invalid("M-2: the latest test run on record failed")
        self.model = copy.deepcopy(MODEL)
        self.row("M-1")["sources"].append(run)
        self.invalid("M-1 source 2: type must be one of")


class Practice(Base):
    QUESTIONS = ("Who can reach it?", "Who is trusted?", "What matters?", "What else may be read?")

    def practise(self):
        for _, group in self.model.items():
            for row in group if type(group) is list else []:
                if type(row) is dict:
                    for source in row.get("sources", []) + [s for c in row.get("claims", []) for s in c["sources"]]:
                        if source["type"] in ("owner", "external"):
                            source["basis"] = "practice"
        self.model["disagreements"] = []
        self.model["dismissed"] = [d for d in self.model["dismissed"] if all(s["type"] != "owner" for s in d["sources"])]
        self.model["interview"] = [{"question": q, "answer": "Invented answer %d" % n, "date": DAY, "basis": "practice"}
                                   for n, q in enumerate(self.QUESTIONS, 1)]

    def test_the_labelled_page_can_be_saved_again(self):
        self.practise()
        args = ("render", "--model", self.save(), "--out", self.tmp / "page.md")
        self.assertEqual([self.call(*args)[0] for _ in range(2)], [0, 0])
        self.assertIn("practice", (self.tmp / "page.md").read_text(encoding="utf-8").lower())

    def test_every_answer_is_shown_and_none_counts_as_an_owner_answer(self):
        self.practise()
        out = self.check()[1]
        answers = out["summary"]["source_occurrences"]
        self.assertEqual((answers["confirmed"], answers["inherited"]), (0, 0))
        self.assertGreater(answers["practice"], 0)
        self.assertEqual(out["summary"]["interview_answers"], {"confirmed": 0, "inherited": 0, "practice": 4})
        self.assertTrue(out["practice_model"])
        text = self.call("render", "--model", self.save())[1]
        for number, question in enumerate(self.QUESTIONS, 1):
            self.assertIn("| %s | Invented answer %d | %s | invented, not from the owner |" % (question, number, DAY), text)
        banner = " ".join(text.splitlines()[2:5])
        self.assertIn("4 of 4 answers in the interview list (`interview_answers`)", banner)
        self.assertIn("%d of them on an invented one (`source_occurrences`)" % answers["practice"], banner)
        self.assertNotIn("confirmed in this review:", text)
        self.assertNotIn("owner's claim, 2", text)

    def test_page_is_labelled_by_a_single_practice_answer(self):
        notice = "> **PRACTICE MODEL.**"
        self.assertNotIn(notice, self.call("render", "--model", self.save())[1])
        self.row("P-1")["sources"][0]["basis"] = "practice"
        self.assertIn(notice, self.call("render", "--model", self.save())[1].splitlines()[2])
        out = self.json("findings", "--model", self.save(), "--repo", self.repo, "--findings", FIXTURES / "findings.json",
                        "--environment", "production")[1]
        self.assertIn("Practice model", out["notes"][-1])
        self.model = copy.deepcopy(MODEL)
        self.model["interview"] = [{"question": "Q", "answer": "A", "date": DAY, "basis": "practice"}]
        self.assertIn(notice, self.call("render", "--model", self.save())[1])

    def test_practice_answer_is_no_evidence(self):
        invented = {"type": "owner", "ref": "Invented", "date": DAY, "basis": "practice"}
        self.row("M-1")["verification"] = [invented]
        self.invalid("M-1: a practice answer is not verification")
        self.model = copy.deepcopy(MODEL)
        for claim in self.row("C-2")["claims"]:
            claim.update(stance="not_met", sources=[invented])
        self.row("T-11")["likelihood"] = "low"
        out = self.check()[1]
        self.assertEqual(out["attention"]["likelihood_not_supported"][0]["condition"], "C-2")
        for claim in self.row("C-2")["claims"]:
            claim["stance"] = "met"
        facts = self.check()[1]["validation"]["unresolved_deployment_conditions"]
        self.assertEqual([f["why"] for f in facts], ["rests on practice answers only"] * 2)

    def test_interview_entries_are_validated(self):
        self.model["interview"] = [{"question": "Q", "answer": "", "date": DAY, "basis": "guess"}]
        code, out = self.check()
        self.assertEqual((code, len(out["problems"])), (2, 2))
        self.model["interview"] = {}
        self.invalid("interview: must be a list")


class Validation(Base):
    def page(self, *extra):
        return self.call("render", "--model", self.save(), *extra)[1]

    def test_blocks_and_physical_lines_are_counted_apart(self):
        places = {(s["path"], s["line"], s["text"]) for s in self.citations()}
        lines = {(p, n + i) for p, n, text in places for i in range(text.count("\n") + 1)}
        got = self.check()[1]["summary"]["evidence_checked"]
        self.assertEqual(got, {"citations": len(self.citations()), "distinct_blocks": len(places), "distinct_physical_lines": len(lines)})
        self.assertGreater(len(lines), len(places))
        # A block inside another block adds a block and no line.
        source = next(s for s in self.citations() if "\n" in s["text"])
        self.row("A-1")["sources"].append(dict(source, line=source["line"], text=source["text"].split("\n")[0]))
        more = self.check()[1]["summary"]["evidence_checked"]
        self.assertEqual((more["distinct_blocks"], more["distinct_physical_lines"]), (len(places) + 1, len(lines)))

    def citations(self, node=None):
        node = self.model if node is None else node
        if type(node) is dict and node.get("type") in ("code", "config") and "line" in node:
            return [node]
        items = node.values() if type(node) is dict else node if type(node) is list else ()
        return [s for item in items for s in self.citations(item)]

    def test_footer_shows_the_three_together(self):
        self.row("E-1")["reach"]["staging"] = "unknown"
        out = self.check()[1]["validation"]
        self.assertEqual(out["check_status"], "ok")
        self.assertEqual(out["open_design_obligations"], {
            "open_or_partial_threats": ["T-1", "T-4", "T-6", "T-10", "T-11", "T-7", "T-8", "T-9"],
            "planned_controls": ["M-8"], "elements_with_unanswered_questions": []})
        self.assertEqual([(f["id"], f["environment"]) for f in out["unresolved_deployment_conditions"]],
                         [("C-2", "staging"), ("E-1", "staging")])
        footer = self.page("--project", self.repo, "--on", DAY).split("## Validation")[1]
        for words in ("Check status: **ok** on " + DAY, "threats 8 (T-1,", "not built 1 (M-8)", "C-2 in staging", "E-1 in staging"):
            self.assertIn(words, footer)
        self.assertIn("Not scanned: 1 test file(s), 0 file(s) of a type the script does not know.", footer)
        self.assertIn("Check status: not run", self.page())
        self.assertEqual(self.call("render", "--model", self.save(), "--on", DAY)[0], 2)

    def test_stale_or_edited_status_is_noticed(self):
        page = self.tmp / "page.md"
        page.write_text(self.page("--project", self.repo, "--on", DAY), encoding="utf-8")
        self.assertEqual(self.check("--document", page)[0], 0)
        self.edit("orders/app.py", "app = Flask", "# note\n\napp = Flask")
        self.assertEqual(self.check("--document", page)[1]["attention"]["document"], "check_status_out_of_date")
        page.write_text(self.page("--project", self.repo, "--on", DAY), encoding="utf-8")
        self.assertIn("**attention** on %s: evidence moved (" % DAY, page.read_text(encoding="utf-8"))
        self.assertNotIn("document", self.check("--document", page)[1]["attention"])
        page.write_text(re.sub(r"Check status: .*", "Check status: **ok**, certified secure.", self.page()), encoding="utf-8")
        self.assertEqual(self.check("--document", page)[1]["attention"]["document"], "out_of_date")

    def test_a_new_unscanned_file_makes_the_printed_status_old(self):
        page = self.tmp / "page.md"
        page.write_text(self.page("--project", self.repo, "--on", DAY), encoding="utf-8")
        (self.repo / "tests/test_more.py").write_text("x = 1\n", encoding="utf-8")
        self.assertEqual(self.check("--document", page)[1]["attention"]["document"], "check_status_out_of_date")

    def test_diagram_says_what_arrows_mean(self):
        after = self.page().split("```mermaid")[1].split("```")[1]
        self.assertTrue(after.strip().startswith("An arrow points from the side that starts the exchange to the side it contacts."))


class Deployment(Base):
    def test_low_likelihood_on_an_unsettled_data_store(self):
        self.row("T-11")["likelihood"] = "low"  # C-2 is unknown in staging and concerns K-2
        code, out = self.check()
        item, = out["attention"]["likelihood_not_supported"]
        self.assertEqual((code, item["threat"], item["condition"], item["environments"]), (1, "T-11", "C-2", ["staging"]))
        del self.row("C-2")["targets"]
        self.assertEqual(self.check()[1]["attention"]["conditions_without_targets"][0]["condition"], "C-2")

    def test_settled_condition_supports_low(self):
        self.row("T-11")["likelihood"] = "low"
        settled = copy.deepcopy(self.row("C-2")["claims"][0])
        settled["environment"] = "staging"
        self.row("C-2")["claims"][-1] = settled
        self.assertNotIn("likelihood_not_supported", self.check()[1]["attention"])

    def test_deleting_the_unknown_claim_does_not_help(self):
        old = self.save("old.json")
        self.row("T-11")["likelihood"] = "low"
        self.row("C-2")["claims"].pop()
        item, = self.check()[1]["attention"]["likelihood_not_supported"]
        self.assertEqual(item["environments"], ["staging"])
        self.assertIn("no claim for this environment", item["why"])
        self.assertIn("current deployment line", item["needs"])
        self.row("C-2")["claims"] = []
        self.assertEqual(self.check()[0], 2)  # a condition without any claim is not a valid model
        self.row("C-2")["claims"] = copy.deepcopy(MODEL["conditions"][[c["id"] for c in MODEL["conditions"]].index("C-2")]["claims"][:1])
        out = self.json("compare", "--model", self.save(), "--previous", old)[1]
        self.assertEqual(out["attention"]["condition_claims_removed"], [{"condition": "C-2", "environments": ["staging"]}])


class Places(Base):
    """The project is read, the output folder is separate, and a commit is optional."""

    def test_project_and_output_folder_are_separate(self):
        out_dir = self.tmp / "out"
        out_dir.mkdir()
        (self.repo / "threat-model.json").unlink()
        (self.repo / "THREAT-MODEL.md").unlink()
        model = self.save("out/threat-model.json")
        (out_dir / "THREAT-MODEL.md").write_text(self.call("render", "--model", model)[1], encoding="utf-8")
        code, out = self.json("check", "--project", self.repo, "--model", model, "--document", out_dir / "THREAT-MODEL.md", "--on", DAY)
        self.assertEqual((code, out["status"]), (0, "ok"), out)

    def test_content_digest_replaces_a_commit(self):
        (self.repo / ".env").write_text("A=1\n")
        first = self.json("digest", "--project", self.repo)[1]
        self.assertEqual(first["left_out_secret_files"], [".env"])
        self.model["commit"] = first["digest"]
        self.assertEqual(self.check()[1]["version"], "content is the same as when reviewed")
        (self.repo / "THREAT-MODEL.md").write_text("x")  # the model's own files and secrets do not count
        (self.repo / ".env").write_text("A=2\n")
        self.assertEqual(self.json("digest", "--project", self.repo, "--model", self.save())[1], first)
        self.edit("orders/db.py", "synthetic", "changed")
        code, out = self.check()
        self.assertEqual((code, out["status"], out["version"]), (1, "attention", "content changed since the review"))
        self.assertIn("content_changed_since_review", out["attention"])
        self.assertNotIn("status_note", out)
        self.model["commit"] = "content-sha256:abc"
        self.invalid("not a content digest")
        self.assertEqual(self.json("digest", "--project", self.repo, "--path", "nope")[0], 2)

    def test_first_run_looks_for_an_existing_model(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        start = text[text.index("## Start here"):text.index("## Choose the job")]
        for words in ("Look for an existing model", "Do not start over", "Only a prose model", "digest --project PROJECT", "`OUT`"):
            self.assertIn(words, start)
        self.assertLess(text.index("## Start here"), text.index("## Create"))


class LostChecks(Base):
    def test_owner_condition_dropped_from_a_query(self):
        out = self.change('--- a/orders/x.go\n+++ b/orders/x.go\n@@ -1 +1 @@\n'
                          '-db.Query("SELECT * FROM notes WHERE id = $1 AND owner = $2", id, user)\n'
                          '+db.Query("SELECT * FROM notes WHERE id = $1", id)\n')[1]
        self.assertEqual([c["line"] for c in out["controls_removed"]], [1])

    def test_cited_control_counts_even_without_a_pattern(self):
        out = self.change("--- a/orders/payments.py\n+++ b/orders/payments.py\n@@ -12 +12 @@\n"
                          '-    response = requests.post(API, timeout=5, json={"reference": order_id, "method": payment_method},\n'
                          '+    response = requests.post(API, json={"reference": order_id, "method": payment_method},\n')[1]
        self.assertEqual([(c["kind"], c["used_by"]) for c in out["controls_removed"]], [("cited_control", ["M-6"])])

    def test_wrapper_removed_from_a_route(self):
        diff = '--- a/orders/x.go\n+++ b/orders/x.go\n@@ -1 +1 @@\n-mux.HandleFunc("/n", withAuth(notes))\n+mux.HandleFunc("/n", %s)\n'
        item, = self.change(diff % "notes")[1]["routes_that_lost_a_check"]
        self.assertEqual((item["route"], item["check_only_on_the_old_line"]), ("/n", ["withAuth"]))
        self.assertEqual(self.change(diff % "withAuth(list)")[1]["routes_that_lost_a_check"], [])

    ROUTE = ('--- a/orders/x.py\n+++ b/orders/x.py\n@@ -10,5 +10,%d @@\n \n @app.post("/notes")\n%s def notes(user):\n     return 1\n')

    def test_any_decorator_taken_from_a_route_is_listed(self):
        for line in ('@limited("5/min")', "@signed_in", "@owner_only", '@require_role("admin")', "@zebra"):
            with self.subTest(line=line):
                code, out = self.change(self.ROUTE % (4, "-%s\n" % line))
                self.assertEqual((code, out["status"]), (1, "attention"))
                item, = [i for i in out["routes_that_lost_a_check"]]
                self.assertEqual((item["function"], item["was"], item["now"], item["at"]),
                                 ("notes", line, "no such decorator", "orders/x.py:12"))
                self.assertIn("/notes", item["route"])

    def test_changed_moved_and_multi_line_decorators(self):
        def lost(old, new):
            hunk = "".join("-%s\n" % x for x in old) + "".join("+%s\n" % x for x in new)
            text = '--- a/orders/x.py\n+++ b/orders/x.py\n@@ -10,%d +10,%d @@\n \n%s def notes(user):\n     return 1\n' % (
                3 + len(old), 3 + len(new), hunk)
            return [(i["was"], i["now"]) for i in self.change(text)[1]["routes_that_lost_a_check"]]
        route = '@app.post("/notes")'
        self.assertEqual(lost([route, '@require_role("admin")'], [route, '@require_role("user")']),
                         [('@require_role("admin")', '@require_role("user")')])
        self.assertEqual(lost([route, "@signed_in", "@traced"], [route, "@traced", "@signed_in"]), [])
        self.assertEqual(lost([route, "@limited(", '    "5/min",', ")"], [route]), [('@limited( "5/min", )', "no such decorator")])
        self.assertEqual(lost([route, "@signed_in"], ['@app.post("/memos")']), [("@signed_in", "no such decorator")])

    def test_a_diff_without_context_still_lists_a_lost_decorator(self):
        item, = self.change("--- a/orders/x.py\n+++ b/orders/x.py\n@@ -12 +11,0 @@\n-@owner_only\n")[1]["routes_that_lost_a_check"]
        self.assertEqual((item["was"], item["route"], item["function"]), ("@owner_only", "not shown in the diff", None))

    def test_decorators_away_from_routes_are_not_listed(self):
        text = "--- a/orders/x.py\n+++ b/orders/x.py\n@@ -10,4 +10,3 @@\n x = 1\n-@cached\n def total(rows):\n     return 1\n"
        self.assertEqual(self.change(text)[1]["routes_that_lost_a_check"], [])

    def test_unknown_check_dropped_from_a_route_line(self):
        diff = '--- a/orders/x.js\n+++ b/orders/x.js\n@@ -1 +1 @@\n-app.get("/n", signedIn, list)\n+app.get("/n", %s)\n'
        item, = self.change(diff % "list")[1]["routes_that_lost_a_check"]
        self.assertEqual(item["check_only_on_the_old_line"], ["signedIn"])
        self.assertEqual(self.change(diff % "signedIn, listAll")[1]["routes_that_lost_a_check"], [])

    def test_a_check_the_model_cites_is_reported_when_its_name_is_unknown(self):
        self.edit("orders/app.py", '@app.get("/orders/<int:order_id>")\n', '@app.get("/orders/<int:order_id>")\n@zebra\n')
        lines = (self.repo / "orders/app.py").read_text().splitlines()
        at = lines.index("@zebra") + 1
        self.row("M-1")["sources"] = [{"type": "code", "path": "orders/app.py", "line": at, "text": "@zebra"}]
        out = self.change("--- a/orders/app.py\n+++ b/orders/app.py\n@@ -%d,3 +%d,2 @@\n %s\n-@zebra\n %s\n" % (
            at - 1, at - 1, lines[at - 2], lines[at]))[1]
        self.assertEqual([(c["kind"], c["used_by"]) for c in out["controls_removed"]], [("cited_control", ["M-1"])])
        self.assertEqual([i["was"] for i in out["routes_that_lost_a_check"]], ["@zebra"])

    def test_a_log_line_is_never_a_control(self):
        diff = "--- a/orders/x.py\n+++ b/orders/x.py\n@@ -1 +1,2 @@\n x = 1\n+%s\n"
        for line, work in (('logger.info("reset code %s for user_id=%s", code, user_id == 1)', 1),
                           ('log.debug("authorize user_id == %s", token)', 1), ("print(reset_code, owner_id == 2)", 1),
                           ("console.log('authorize', user_id == 3)", 0), ('logger.info("status code %s, scope_required", n)', 0)):
            with self.subTest(line=line):
                out = self.change(diff % line)[1]
                self.assertEqual([a for a in out["other_signals_added"] if a["kind"] == "control"], [])
                self.assertEqual(len(out["model_work"]), work)
                self.assertEqual(out["status"], "attention")
        kept = self.change(diff % "if owner_id != user_id: logger.info(name)")[1]
        self.assertEqual([a["kind"] for a in kept["other_signals_added"]], ["control"])

    def test_changed_code_never_reads_as_no_impact(self):
        diff = "--- a/orders/app.py\n+++ b/orders/app.py\n@@ -200 +200 @@\n-%s\n+%s\n"
        code, out = self.change(diff % ("total = a + b", "total = a - b"))
        self.assertEqual((code, out["status"], out["modelled_code_changed"]), (1, "attention", ["orders/app.py"]))
        code, out = self.change(diff % ("# old words", "# new words"))  # a hunk alone proves nothing
        self.assertEqual((code, out["modelled_code_changed"]), (1, ["orders/app.py"]))

    def test_open_questions_start_at_the_outside(self):
        self.model["threats"] = [t for t in self.model["threats"] if t["id"] in ("T-1", "T-8")]
        self.model["dismissed"] = []
        kinds = [g["element"][0] for g in self.check()[1]["attention"]["method_gaps"]]
        self.assertEqual(kinds, sorted(kinds, key="EDKP".index))
        self.assertGreater(len(set(kinds)), 2)


class Compare(Base):
    def test_old_and_new_ratings_are_shown(self):
        old = self.save("old.json")
        self.row("T-1")["likelihood"] = "high"
        self.row("T-9")["residual"] = "Reworded."
        out = self.json("compare", "--model", self.save(), "--previous", old)[1]
        first, second = out["threat_ratings"]
        self.assertEqual(first["old"], {"likelihood": "medium", "impact": "high", "rating": "high", "status": "open"})
        self.assertEqual((first["threat"], first["new"]["rating"], first["rating_changed"]), ("T-1", "critical", True))
        self.assertEqual((second["threat"], second["rating_changed"]), ("T-9", False))

    def test_a_dropped_environment_needs_a_revision_line_that_names_it(self):
        old = self.save("old.json")

        def drop(node):
            for child in list(node.values()) if type(node) is dict else node:
                if type(child) in (dict, list):
                    drop(child)
            if type(node) is dict:
                node.pop("staging", None)
                if "claims" in node:
                    node["claims"] = [c for c in node["claims"] if c["environment"] != "staging"]
        drop(self.model)
        self.model["environments"] = [e for e in self.model["environments"] if e["name"] != "staging"]
        compare = lambda: self.json("compare", "--model", self.save(), "--previous", old)[1].get("attention", {})
        self.assertEqual(compare()["environments_removed"], ["staging"])
        self.assertNotIn("condition_claims_removed", compare())
        self.model["revisions"].append({"date": DAY, "commit": "next", "summary": "staging was switched off"})
        self.assertNotIn("environments_removed", compare())

    def test_history_rules(self):
        old = self.save("old.json")
        self.model["threats"] = [t for t in self.model["threats"] if t["id"] != "T-9"]
        code, out = self.json("compare", "--model", self.save(), "--previous", old)
        self.assertEqual(code, 1)
        self.assertEqual(out["attention"], {"removed_without_a_retired_entry": ["T-9"], "no_new_revision_entry": True})
        self.model["retired"] = [{"id": "T-9", "date": DAY, "reason": "Charge now comes first"}]
        self.model["revisions"].append({"date": DAY, "commit": "next", "summary": "Charge order"})
        self.row("K-2")["zone"] = "Z-2"
        code, out = self.json("compare", "--model", self.save(), "--previous", old)
        self.assertEqual(code, 0, out)
        self.assertIn("T-11", out["revisit_threats"])


class Document(Base):
    def test_project_text_cannot_break_the_page(self):
        self.row("T-1")["title"] = "<script>x</script> | [a](http://x) `b`\n# head"
        text = self.call("render", "--model", self.save())[1]
        self.assertNotIn("<script>", text)
        self.assertNotIn("\n# head", text)
        self.assertNotIn("[a](http", text)

    def test_statements_show_where_they_came_from(self):
        text = (PROJECT / "THREAT-MODEL.md").read_text(encoding="utf-8")
        for expected in ("`orders/app.py:27`", "owner's claim, 2026-12-28", "ASSUMPTION:", "Not found in the sources read"):
            self.assertIn(expected, text)


class Package(unittest.TestCase):
    def test_front_matter_links_and_size(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(lines[1], "name: " + SKILL.name)
        self.assertRegex(lines[2], r"^description: .{50,1010}$")
        self.assertLess(len(lines), 200)
        for path in [SKILL / "SKILL.md", *(SKILL / "references").glob("*.md")]:
            for link in re.findall(r"\]\(([^)#]+)[^)]*\)", path.read_text(encoding="utf-8")):
                target = (path.parent / link).resolve()
                self.assertIn(SKILL, target.parents, link)
                self.assertTrue(target.is_file(), link)

    def test_the_folder_holds_nothing_but_the_skill(self):
        allowed = r"LICENSE|SKILL\.md|scripts/check_model\.py|references/(?:[a-z-]+\.md|template\.json)|tests/(?:__init__|test_model)\.py|" \
                  r"tests/fixtures/(?:add-export\.diff|findings\.json|security-review-report\.json)|" \
                  r"tests/fixtures/orders-api/(?:README\.md|THREAT-MODEL\.md|threat-model\.json|deploy/\w+\.toml|orders/\w+\.py|tests/test_routes\.py)"
        found = [p.relative_to(SKILL).as_posix() for p in SKILL.rglob("*") if "__pycache__" not in p.parts]
        self.assertEqual([p for p in found if p.split("/")[-1] == ".git"], [])
        self.assertEqual([p for p in found if (SKILL / p).is_file() and not re.fullmatch(allowed, p)], [])
        self.assertEqual({p for p in found if (SKILL / p).is_dir()}, {"scripts", "references", "tests", "tests/fixtures", "tests/fixtures/orders-api", "tests/fixtures/orders-api/deploy",
                                                                      "tests/fixtures/orders-api/orders", "tests/fixtures/orders-api/tests"})

    def test_licence_travels_with_the_folder(self):
        text = (SKILL / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License\n\nCopyright (c) 2026 AgentTask LLC\n"))
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS"', text)

    def test_documents_do_not_need_another_skill(self):
        for path in [SKILL / "SKILL.md", *(SKILL / "references").glob("*.md")]:
            text = path.read_text(encoding="utf-8").replace("agenttask-security-review/1", "")
            self.assertNotIn("security-review", text, path.name)

    def test_no_stock_scanner_disclaimer(self):
        phrase = " ".join(("vulnerability", "scan"))
        for path in SKILL.rglob("*.md"):
            self.assertNotIn(phrase, path.read_text(encoding="utf-8").lower(), path.name)

    def test_help(self):
        for command in ([], ["inventory"], ["digest"], ["check"], ["render"], ["refresh"], ["change"], ["findings"], ["compare"]):
            proc = subprocess.run([sys.executable, "-IB", str(SCRIPT), *command, "--help"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(proc.returncode, 0)

    def test_format_guide_lists_every_group(self):
        guide = (SKILL / "references/model.md").read_text(encoding="utf-8")
        for name in MODEL:
            self.assertIn("`%s`" % name, guide)


if __name__ == "__main__":
    unittest.main()
