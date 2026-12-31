"""Offline tests. Run from the skill folder: python3 -IB -m unittest"""
import copy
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

    def change(self, text):
        return self.json("change", "--model", self.save(), "--diff", "-", stdin=text.encode("utf-8"))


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

    def test_scope_limits_drift_but_is_reported(self):
        (self.repo / "other").mkdir()
        (self.repo / "other/api.js").write_text("app.get('/x', h)\n")
        self.assertIn("unmodelled_entry_points", self.check()[1]["attention"])
        self.model["scope_paths"] = ["orders", "deploy"]
        code, out = self.check()
        self.assertEqual((code, out["for_information"]["entry_points_outside_scope"]), (0, 1))
        out = self.change("--- a/other/api.js\n+++ b/other/api.js\n@@ -0,0 +1 @@\n+x\n")[1]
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
        for _ in range(2):
            code, out = self.call(*args, "--out", self.page)
            self.assertEqual((code, out), (0, "Saved %s\n" % self.page))
            self.assertEqual(self.page.read_text(encoding="utf-8"), printed)
            self.page.write_text("old", encoding="utf-8")
        self.assertEqual(self.leftovers(), [])

    def test_out_refuses_inputs_links_and_missing_folders(self):
        model = self.save()
        before = model.read_bytes()
        link = self.tmp / "link.md"
        link.symlink_to(model)
        for target in (model, link, self.repo, self.tmp / "nowhere/x.md"):
            self.assertEqual(self.call("refresh", "--project", self.repo, "--model", model, "--out", target)[0], 2, target)
        self.assertEqual(model.read_bytes(), before)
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
        code, out = self.change("--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-# Orders API\n+# Orders\n")
        self.assertEqual((code, out["status"]), (0, "no_model_impact_found"))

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
        self.row("C-2")["claims"].pop()
        self.assertNotIn("likelihood_not_supported", self.check()[1]["attention"])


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
        code, out = self.change(diff % ("# old words", "# new words"))
        self.assertEqual((code, out["status"], out["modelled_code_changed"]), (0, "no_model_impact_found", []))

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
