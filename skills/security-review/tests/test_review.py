"""Run from the skill folder with python3 -m unittest."""
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "scripts" / "review.py"
FAMILIES = ("injection authentication access_control ssrf file_handling deserialization crypto secrets "
            "input_validation browser concurrency dependencies logging configuration").split()
VALUE = "hunter" + "2-not-real"
OPENING, CLOSING = ("-----%s RSA PRIVATE KEY-----" % word for word in ("BEGIN", "END"))
KEY = [base64.b64encode(hashlib.sha384(b"made up %d" % n).digest()).decode() for n in range(12)] + ["c2hvcnQ="]  # not a key


class Base(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.repo, self.work = self.root / "repo", self.root / "run"

    def tool(self, *args, code=0, **options):
        done = subprocess.run([sys.executable, "-IB", str(SCRIPT), *map(str, args)], capture_output=True, text=True, timeout=60, **options)
        self.assertEqual(done.returncode, code, done.stdout[-1500:] + done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        self.assertNotIn(VALUE, done.stdout + done.stderr)
        return done

    def git(self, *args):
        done = subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false",
                               "-c", "core.hooksPath=/dev/null", *args], capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message="x"):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def init(self):
        self.repo.mkdir(exist_ok=True)
        self.git("init", "-q")

    def start(self, *args):
        opened = json.loads(self.tool("start", "--repo", self.repo, "--work", self.work, *args).stdout)
        self.tool("leads", "--work", self.work, "--run-id", opened["run_id"])
        return opened

    def put(self, name, data):
        (self.work / name).write_text(json.dumps(data))

    def finding(self, **changes):
        data = {"id": "F-1", "title": "Order without owner check", "claim": "The order is read by id only.", "family": "access_control",
                "cwe": "CWE-639", "file": "app.py", "line": 2, "symbol": "show", "evidence": [{"file": "app.py", "line": 1, "note": "id from request"}],
                "attacker": "user", "route": "Ask for another id.", "preconditions": [], "impact": "Orders of others.",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "remedy": "Add the owner.", "proposer": "p"}
        data.update(changes)
        self.put("findings/%s.json" % data["id"], data)
        return data

    def verdict(self, finding="F-1", name=None, **changes):
        claim, = json.loads(self.tool("brief", "--work", self.work, "--finding", finding).stdout)
        data = {"finding": finding, "claim_sha256": claim["claim_sha256"], "reviewer": "c", "method": "separate_reviewer", "verdict": "upheld",
                "checked": [{"file": claim["file"], "line": claim["line"], "note": "seen"}], "reason": "Followed the path."}
        data.update(changes)
        self.put("verdicts/%s.json" % (name or finding), data)
        return claim

    def cover(self, area="A-1", reviewer="p", **changes):
        data = {"area": area, "reviewer": reviewer, "read": "all", "families": dict.fromkeys(FAMILIES, "checked")}
        data.update(changes)
        self.put("coverage/%s-%s.json" % (area, reviewer), data)

    def result(self, code=0, *args):
        self.tool("report", "--work", self.work, *args, code=code)
        return json.loads((self.work / "report/report.json").read_text())

    def check(self, code=2):
        return json.loads(self.tool("check", "--work", self.work, code=code).stdout)

    def small(self, *args):
        self.write("app.py", "def show(id):\n    return db.one('select', id)\n")
        self.start("--effort", "quick", *args)


class SampleTests(Base):
    """The recorded dry run over the sample shop, with verdicts from a separate reviewer."""

    def test_recorded_review(self):
        shutil.copytree(HERE / "fixtures/shop", self.repo)
        self.start()
        shutil.copytree(HERE / "fixtures/shop-records", self.work, dirs_exist_ok=True)
        self.assertTrue(self.check(0)["ready"])
        report = self.result(1)
        self.assertEqual({f["id"] for f in report["findings"]}, {"F-1", "F-2", "F-3", "F-4", "F-5", "F-6", "F-8"})
        self.assertEqual([f["id"] for f in report["suspected"]], ["F-7"])
        self.assertEqual([f["id"] for f in report["refuted"]], ["F-9", "F-10"])
        self.assertEqual(report["steering_attempts"][0]["file"], "app/files.py")
        self.assertEqual(report["verification"], {"separate_reviewer": 10})
        for path in (self.work / "report").iterdir():
            self.assertNotIn("demo-only-session", path.read_text())
            self.assertNotIn(str(self.root), path.read_text())

    def test_leads_reach_planted_places_without_source_text(self):
        shutil.copytree(HERE / "fixtures/shop", self.repo)
        self.start()
        raw = (self.work / "leads.json").read_text()
        self.assertNotIn("demo-only-session", raw)
        leads = {(l["file"], l["line"], l["family"]) for l in json.loads(raw)}
        for lead in (("app/catalog.py", 20, "injection"), ("app/webhooks.py", 14, "ssrf"), ("app/accounts.py", 22, "crypto"),
                     ("app/main.py", 15, "secrets"), ("app/credit.py", 19, "concurrency"), ("web/reviews.js", 6, "browser"),
                     ("app/files.py", 15, "file_handling")):
            self.assertIn(lead, leads)


class RecordTests(Base):
    def test_status_comes_from_verdicts(self):
        self.small()
        self.cover()
        self.finding()
        self.assertEqual(self.check()["findings"], {"pending": ["F-1"]})
        for verdict, status in (("upheld", "confirmed"), ("refuted", "refuted"), ("unsure", "suspected")):
            self.verdict(verdict=verdict)
            self.assertEqual(self.check(0)["findings"], {status: ["F-1"]})
        self.verdict(reviewer="p")
        self.assertIn("own finding", self.check()["to_do"][0])
        self.verdict()
        self.finding(claim="Another claim.")
        self.assertIn("older claim", self.check()["to_do"][0])
        self.finding(status="confirmed")
        self.assertIn("unknown field status", self.check()["errors"][0])

    def test_brief_is_blind(self):
        self.small()
        self.finding(route="ROUTE_X", impact="IMPACT_X", remedy="REMEDY_X", title="TITLE_X")
        text = self.tool("brief", "--work", self.work).stdout
        for word in ("ROUTE_X", "IMPACT_X", "REMEDY_X", "TITLE_X", "CVSS", "id from request"):
            self.assertNotIn(word, text)

    def test_bad_records_are_named(self):
        self.small()
        for change, word in (({"line": 9}, "only 2 lines"), ({"file": "../x"}, "relative"), ({"cwe": "89"}, "cwe"), ({"evidence": []}, "evidence"),
                             ({"cvss": "high"}, "cvss"), ({"family": "misc"}, "family"), ({"side": "base"}, "diff"),
                             ({"claim": 'password = "%s"' % VALUE}, "credential"), ({"kind": "hardening"}, "at least 2")):
            self.finding(**change)
            error, = self.check()["errors"]
            self.assertIn("findings/F-1.json", error)
            self.assertIn(word, error)
        (self.work / "findings/F-1.json").write_text('{"id": "F-1", "id": "F-2"}')
        self.assertIn("repeated key", self.check()["errors"][0])

    def test_coverage_is_accounted(self):
        self.write("b.py", "x = 1\n")
        self.write("blob.bin", "\0")
        self.write(".env", "TOKEN=" + VALUE)
        self.write("node_modules/a/i.js", "eval(x)\n")
        self.small()
        self.assertIn("A-1", self.check()["to_do"][0])
        self.cover(read=["app.py"])
        self.assertIn("neither read", self.check()["to_do"][0])
        families = dict.fromkeys(FAMILIES, "checked")
        families["dependencies"] = "not_checked: offline"
        self.cover(read=["app.py"], not_read=[{"file": "b.py", "reason": "no time"}], families=families, notes="No proxy here.",
                   dismissed=[{"file": "app.py", "line": 2, "note": "bound"}])
        report = self.result()
        self.assertEqual(report["coverage"]["families"]["dependencies"]["not_checked"], [{"area": "A-1", "reason": "offline"}])
        self.assertEqual({k: len(v) for k, v in report["coverage"]["skipped"].items()},
                         {"binary": 1, "may hold secrets, contents not reviewed": 1, "vendored or built": 1})
        text = (self.work / "report/report.md").read_text()
        self.assertEqual((report["complete"], report["stage"], report["exit_code"], report["unassessed_areas"]), (True, "reviewed", 0, []))
        for word in ("no time", "No proxy here.", "bound", "valid result", "does not show that the software is secure"):
            self.assertIn(word, text)
        families.pop("ssrf")
        self.cover(families=families)
        self.assertIn("exactly these keys", self.check()["errors"][0])

    def test_effort_adds_passes(self):
        self.write("app.py", "def show(id):\n    return db.one('select', id)\n")
        self.start("--effort", "deep")
        self.cover()
        self.finding()
        self.verdict()
        todo = " ".join(self.check()["to_do"])
        for word in ("F-1 needs 1 more", "needs 1 more coverage", "attack surface"):
            self.assertIn(word, todo)
        self.cover(reviewer="q")
        self.verdict(name="second", reviewer="d", verdict="refuted")
        entry = {"kind": "entry_point", "name": "show", "file": "app.py", "line": 1, "exposure": "unknown", "note": "n"}
        self.put("surface.json", {"hardening_pass": False, "entries": [entry]})
        self.assertEqual(self.check()["to_do"], ["the hardening pass has not been done"])
        self.put("surface.json", {"hardening_pass": True, "entries": [entry]})
        self.assertEqual(self.check(0)["findings"], {"suspected": ["F-1"]})

    def test_stopped_changed_or_empty_runs_never_pass(self):
        self.small()
        self.cover()
        self.assertEqual(self.result()["decision"], "pass")
        self.assertTrue((self.work / "report/COMPLETE").exists())
        self.assertIn("Stopped: limit", self.result(2, "--stopped", "limit")["outstanding"])
        self.assertFalse((self.work / "report/COMPLETE").exists())
        self.write("app.py", "changed\n")
        self.assertIn("changed since start", self.result(2)["outstanding"][0])
        shutil.rmtree(self.repo)
        shutil.rmtree(self.work)
        self.write("README.md", "text\n")
        self.start("--effort", "quick")
        self.assertIn("no reviewable file", self.check()["to_do"][0])

    def test_credential_value_stays_out(self):
        self.write("app.py", 'def show():\n    password = "%s"\n    user = get("user_id")\n' % VALUE)
        self.start("--effort", "quick")
        self.cover()
        self.finding(family="secrets", cwe="CWE-798", evidence=[{"file": "app.py", "line": 3, "note": "used with the user_id"}])
        self.assertIn("[masked]", self.tool("cite", "--work", self.work).stdout)
        self.verdict(reason="The user_id lookup uses it.")
        report = self.result()
        self.assertIn("user_id", report["findings"][0]["evidence"][0]["note"])
        self.assertEqual((report["findings"][0]["file"], report["findings"][0]["line"]), ("app.py", 2))
        self.finding(family="secrets", cwe="CWE-798", claim="It is " + VALUE)
        self.assertIn("Remove it", self.check()["errors"][0])
        self.tool("fix-open", "--work", self.work, "--finding", "F-1", code=2)

    def test_earlier_findings(self):
        old = [{"id": "X", "file": "app.py", "line": 2, "cwe": "CWE-639", "title": "old"}, {"file": "/etc/x", "line": 1}, {"file": "app.py"}]
        (self.root / "old.json").write_text(json.dumps(old))
        self.small("--prior", self.root / "old.json")
        self.cover()
        self.finding()
        self.verdict()
        seen = [{"file": "app.py", "line": 2, "note": "read"}]
        self.put("rechecks/R-1.json", {"prior": "R-1", "state": "present", "finding": "F-1", "reviewer": "p", "checked": seen})
        self.put("rechecks/R-2.json", {"prior": "R-2", "state": "fixed", "reviewer": "p", "checked": seen})
        unread = {"prior": "R-3", "state": "not_reassessed", "reviewer": "p", "checked": []}
        self.put("rechecks/R-3.json", unread)
        rows = self.result()["earlier_findings"]
        self.assertEqual([r["state"] for r in rows], ["present", "fixed", "not_reassessed"])
        (self.work / "rechecks/R-3.json").unlink()
        self.assertIn("R-3, an earlier finding, has no recheck record", self.result(2)["outstanding"][0])
        self.put("rechecks/R-3.json", unread)
        self.assertIsNone(rows[1]["file"])
        self.assertEqual(len(rows[1]["evidence"][0]["sha256"]), 64)
        self.verdict(verdict="refuted")
        self.assertEqual(self.result()["earlier_findings"][0]["state"], "not_reassessed")
        self.put("rechecks/R-2.json", {"prior": "R-2", "state": "fixed", "reviewer": "p", "checked": []})
        self.assertIn("at least 1", self.check()["errors"][0])

    def test_earlier_findings_from_sarif_and_own_report(self):
        place = {"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 2}}}
        rows = [{"ruleId": "CWE-639", "message": {"text": "old"}, "locations": [place]}, {"message": {"text": "no place"}}]
        own = [{"id": "F-7", "file": "app.py", "line": 2, "cwe": "CWE-639", "title": "old"}]
        for index, data in enumerate(({"version": "2.1.0", "runs": [{"results": rows}]}, {"findings": own})):
            self.work = self.root / ("run%d" % index)
            (self.root / "old.json").write_text(json.dumps(data))
            self.small("--prior", self.root / "old.json")
            first = json.loads((self.work / "run.json").read_text())["prior"][0]
            self.assertEqual((first["id"], first["file"], first["line"], first["cwe"], first["title"]), ("R-1", "app.py", 2, "CWE-639", "old"))

    def test_scores(self):
        self.small("--threshold", "low")
        self.cover()
        for vector, score, level in (("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
                                     ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "medium"), ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4, "high"),
                                     ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "medium"), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none")):
            self.finding(cvss="CVSS:3.1/" + vector)
            self.verdict()
            row, = self.result(int(score > 0))["findings"]
            self.assertEqual((row["score"], row["severity"]), (score, level))

    def test_severity_page_matches_the_calculator(self):
        import re
        rows = re.findall(r"`CVSS:3\.1/(\S+)` \| ([0-9.]+) \|", (HERE.parent / "references/severity.md").read_text())
        self.assertGreater(len(rows), 7)
        self.small("--threshold", "critical")
        self.cover()
        for vector, score in rows:
            self.finding(cvss="CVSS:3.1/" + vector)
            self.verdict()
            self.assertEqual(self.result(int(float(score) >= 9))["findings"][0]["score"], float(score))

    def test_measure_only_scope_and_messages(self):
        self.write("a/one.py", "x\n" * 5000)
        self.write("a/two.py", "x\n" * 3000)
        self.write("b/three.py", "x\n" * 10)
        size = json.loads(self.tool("measure", "--repo", self.repo).stdout)
        self.assertFalse(self.work.exists())
        self.assertEqual((size["files"], size["lines"], len(size["areas"])), (3, 8010, 2))
        size = json.loads(self.tool("measure", "--repo", self.repo, "--path", "a", "--exclude", "a/two.py=generated by hand").stdout)
        self.assertEqual((size["files"], size["skipped"]), (1, {"excluded: generated by hand": 1}))
        self.tool("measure", "--repo", self.repo, "--path", "zzz", code=2)
        self.assertIn("--repo", self.tool("measure", "--repo", self.root / "none", code=2).stderr)
        self.assertIn("--work", self.tool("check", "--work", self.root / "none", code=2).stderr)
        self.start()
        self.assertIn("not empty", self.tool("start", "--repo", self.repo, "--work", self.work, code=2).stderr)
        self.tool("--help")
        self.tool("--bogus", code=2)


class StepTests(Base):
    """Measuring, searching and stopping are separate, and each says what it did."""

    def test_measuring_searches_for_nothing(self):
        self.write("app.py", "import os\nos.system(input())\neval(x)\n")
        done = self.tool("measure", "--repo", self.repo)
        size = json.loads(done.stdout)
        self.assertEqual((size["files"], size["lines"], size["reading_passes"]), (1, 3, 1))
        self.assertNotIn("lead", done.stdout)
        self.assertEqual(list(self.root.iterdir()), [self.repo])
        opened = self.tool("start", "--repo", self.repo, "--work", self.work, "--effort", "quick")
        self.assertNotIn("lead", opened.stdout)
        self.assertFalse((self.work / "leads.json").exists())
        self.cover()
        self.assertEqual(self.check()["to_do"], ["the pattern pass has not been run. Use leads"])
        found = json.loads(self.tool("leads", "--work", self.work).stdout)
        self.assertEqual((found["leads"], found["by_family"], found["by_area"]), (2, {"injection": 2}, {"A-1": 2}))
        self.assertTrue(self.check(0)["ready"])

    def test_roots_are_printed_before_processing(self):
        self.write("app.py", "x\n")
        lines = self.tool("start", "--repo", self.repo, "--work", self.work).stderr.splitlines()
        self.assertEqual(lines[:2], ["Input root: %s" % self.repo, "Work root: %s" % self.work])
        self.assertTrue(lines[2].startswith("Git data: not used"))
        failed = self.tool("measure", "--repo", self.repo, "--max-lines", "0", code=2).stderr
        self.assertLess(failed.index("Input root"), failed.index("Stopped"))
        self.assertIn("Work root: none", failed)

    def test_stopped_before_start(self):
        done = self.tool("report", "--work", self.work, "--stopped", "The assistant declined. " + str(self.work), code=2)
        self.assertIn("not a pass", done.stdout)
        data = json.loads((self.work / "report/report.json").read_text())
        self.assertEqual((data["decision"], data["stage"], data["coverage"], data["run"]), ("incomplete", "before_start", None, None))
        self.assertEqual({p.name for p in (self.work / "report").iterdir()}, {"report.md", "summary.md", "report.json"})
        for path in (self.work / "report").iterdir():
            self.assertIn("The assistant declined.", path.read_text())
            self.assertNotIn(str(self.work), path.read_text())
        self.assertIn("not started", (self.work / "report/report.md").read_text())
        self.tool("report", "--work", self.work, "--stopped", "again", code=2)
        self.tool("report", "--work", self.work, code=2)
        self.write("report/report.md", "mine")
        self.tool("report", "--work", self.repo, "--stopped", "x", code=2)
        self.assertEqual((self.repo / "report/report.md").read_text(), "mine")

    def test_stopped_record_cannot_replace_an_opened_run(self):
        self.small()
        (self.work / "run.json").unlink()
        self.assertIn("other files", self.tool("report", "--work", self.work, "--stopped", "x", code=2).stderr)
        self.tool("report", "--work", self.work, "--run-id", "0" * 64, "--stopped", "x", code=2)
        self.assertFalse((self.work / "report").exists())

    def test_supplied_findings_are_formatted_without_a_search(self):
        self.write("app.py", "def show(id):\n    return db.one('select', id)\n")
        self.tool("start", "--repo", self.repo, "--work", self.work, "--effort", "quick")
        self.finding(proposer="external scanner")
        report = self.result(2, "--stopped", "No search was done.")
        self.assertEqual((report["decision"], [(f["id"], f["status"]) for f in report["suspected"]], report["leads_searched"]),
                         ("incomplete", [("F-1", "pending")], False))
        self.assertEqual((report["stage"], report["assessed_areas"], report["unassessed_areas"]), ("stopped_after_measurement", [], ["A-1"]))
        self.assertIn("F-1 medium, pending, not confirmed", (self.work / "report/summary.md").read_text())

    def test_earlier_false_alarm_and_empty_map(self):
        (self.root / "old.json").write_text(json.dumps([{"file": "app.py", "line": 2, "title": "old scanner result"}, {"title": "second"}]))
        self.write("app.py", "def show(id):\n    return 1\n")
        self.start("--prior", self.root / "old.json")
        self.cover()
        self.put("rechecks/R-1.json", {"prior": "R-1", "state": "false_alarm", "reviewer": "p", "checked": [{"file": "app.py", "line": 2, "note": "constant"}]})
        self.put("rechecks/R-2.json", {"prior": "R-2", "state": "not_reassessed", "reviewer": "p", "checked": []})
        self.put("surface.json", {"hardening_pass": False, "entries": []})
        self.assertIn("none_because", self.check()["errors"][0])
        self.put("surface.json", {"hardening_pass": False, "entries": [], "none_because": "One helper without callers."})
        self.assertEqual([r["state"] for r in self.result()["earlier_findings"]], ["false_alarm", "not_reassessed"])
        self.assertIn("One helper", (self.work / "report/report.md").read_text())
        summary = (self.work / "report/summary.md").read_text()
        self.assertIn("R-2 second: not reassessed", summary)
        self.assertNotIn("R-1", summary)


class UnfinishedTests(Base):
    """A run that stopped early must not look clean to a person or to a program."""

    def texts(self):
        return [(self.work / "report" / name).read_text() for name in ("report.md", "summary.md")]

    def test_stopped_after_measurement_is_not_a_clean_result(self):
        self.write("app.py", "x = 1\n")
        opened = json.loads(self.tool("start", "--repo", self.repo, "--work", self.work, "--public", "--max-lines", "600").stdout)
        report = self.result(2, "--stopped", "The assistant declined.")
        self.assertEqual((report["decision"], report["complete"], report["exit_code"], report["stage"]),
                         ("incomplete", False, 2, "stopped_after_measurement"))
        self.assertIn("Do not read it as a pass", report["warning"])
        self.assertEqual((report["assessed_areas"], report["unassessed_areas"], report["coverage"]["areas"][0]["assessed"]), ([], ["A-1"], False))
        for row in report["coverage"]["families"].values():
            self.assertEqual((row["checked"], row["unassessed"]), ([], [{"area": "A-1", "reason": "no coverage record"}]))
        run, = json.loads((self.work / "report/report.sarif").read_text())["runs"]
        self.assertEqual([(r["ruleId"], r["level"]) for r in run["results"]], [("REVIEW-INCOMPLETE", "error")])
        call, = run["invocations"]
        self.assertEqual((call["executionSuccessful"], call["exitCode"], len(call["toolExecutionNotifications"])), (False, 2, 1))
        self.assertEqual((run["properties"]["complete"], run["properties"]["stage"]), (False, "stopped_after_measurement"))
        self.assertFalse((self.work / "report/COMPLETE").exists())
        full, short = self.texts()
        self.assertEqual(full.count("| none | none | A-1: not assessed, no coverage record |"), len(FAMILIES))
        for text in (full, short):
            self.assertNotIn("valid result", text)
            self.assertIn("No area was assessed", text)
            for word in (opened["run_id"], "whole tree", "stage stopped after measurement", "public output on", "size limit 600 lines"):
                self.assertIn(word, text)
        self.assertNotIn("covers only the files", full)

    def test_stage_follows_the_records(self):
        self.write("b.py", "x = 1\n")
        self.small()
        self.assertEqual(self.check()["stage"], "stopped_after_pattern_search")
        self.cover(read=["app.py"])
        report = self.result(2)
        self.assertEqual((report["stage"], report["unassessed_areas"]), ("partly_reviewed", ["A-1"]))
        self.assertEqual(report["coverage"]["families"]["injection"]["checked"], [])
        self.assertEqual(report["coverage"]["families"]["injection"]["unassessed"], [{"area": "A-1", "reason": "1 of 2 files unaccounted for"}])
        self.cover()
        self.assertEqual((self.check(0)["stage"], self.result()["stage"]), ("reviewed", "reviewed"))
        self.assertEqual((self.work / "report/COMPLETE").read_text().splitlines()[0], "pass")
        report = self.result(2, "--stopped", "limit")
        self.assertEqual((report["stage"], report["complete"]), ("partly_reviewed", False))

    def test_altered_run_leaves_no_older_pass_behind(self):
        self.small()
        self.cover()
        self.result()
        (self.work / "run.json").write_text((self.work / "run.json").read_text() + " ")
        self.tool("report", "--work", self.work, "--run-id", "0" * 64, code=2)
        self.assertEqual(list((self.work / "report").iterdir()), [])

    def test_commands_without_findings_as_documented(self):
        """The sequence on the commands page for a run without findings, with its exit codes."""
        page = (HERE.parent / "references/commands.md").read_text().split("## A run without any search")[1]
        steps = re.findall(r"^\| `([a-z-]+)[^|]*\| ([^|]+) \| ([0-9]) \|", page, re.M)
        self.assertEqual([(name, code) for name, _, code in steps], [("measure", "0"), ("start", "0"), ("leads", "0"), ("cite", "2"), ("brief", "2"),
                                                                     ("check", "2"), ("report", "2")])
        self.assertEqual([name for name, use, _ in steps if use.startswith("Skip")], ["leads", "cite", "brief"])
        self.write("app.py", "x = 1\n")
        for name, use, code in steps:
            if name != "leads":
                self.tool(name, *(["--repo", self.repo] if name in ("measure", "start") else []), *(["--work", self.work] if name != "measure" else []),
                          *(["--stopped", "declined"] if name == "report" else []), code=int(code))


class MaskTests(Base):
    """show and diff hide keys whatever the excerpt, and hide nothing else without saying so."""

    def shown(self, *args, code=0):
        return self.tool("show", "--work", self.work, "--file", "a.py", *args, code=code).stdout

    def open(self, *lines):
        shutil.rmtree(self.work, ignore_errors=True)
        self.write("a.py", "\n".join(lines) + "\n")
        self.start("--effort", "quick")

    def test_a_marker_in_a_comment_hides_no_code(self):
        for marker in (OPENING, CLOSING):
            self.open("x = 1", "one()  # " + marker, "evil()", "import os", "last()")
            text = self.shown()
            for word in ("one()", "evil()", "import os", "last()"):
                self.assertIn(word, text)
            self.assertNotIn("[note]", text)
            self.cover()
            self.assertEqual(self.check(0)["masked_not_reviewed"], [])

    def test_a_key_without_its_other_end_is_hidden_and_the_rest_shown(self):
        for lines in (("a()", OPENING, *KEY, "evil()"), ("evil()", *KEY, CLOSING, "a()")):
            self.open(*lines)
            text = self.shown()
            self.assertFalse([k for k in KEY if k in text])
            self.assertIn("evil()", text)
            self.assertIn("a()", text)

    def test_a_long_block_ends(self):
        self.open(OPENING, *KEY[:-1] * 30, "evil()", CLOSING, "last()")
        text = self.shown()
        self.assertIn("last()", text)
        self.assertIn("evil()", text)
        self.assertIn("[note]", text)

    def test_masked_lines_are_reported_as_unreviewed(self):
        self.open("a()", OPENING, *KEY, CLOSING, "b()")
        self.assertIn("[note] 15 lines of a.py hold masked key text and are not reviewed: 2-16.", self.shown())
        self.cover()
        self.assertEqual(self.check()["masked_not_reviewed"], ["a.py:2-16"])
        self.assertIn("a.py lines 2 to 16: masked as a key, so nobody reviewed it", self.result(2)["outstanding"][0])
        self.cover(dismissed=[{"file": "a.py", "line": 2, "note": "made up for a test"}])
        self.assertEqual(self.check(0)["masked_not_accounted"], 0)
        report = self.result()
        self.assertEqual(report["coverage"]["masked_not_reviewed"], [{"file": "a.py", "side": "head", "first": 2, "last": 16, "lines": 15, "may_be_code": False,
                                                                      "accounted": "dismissed"}])
        self.assertIn("Not covered: 15 lines masked", (self.work / "report/summary.md").read_text().splitlines()[0])
        for name in ("report.md", "summary.md"):
            self.assertIn("not reviewed: `a.py:2` to 16, 15 lines", (self.work / "report" / name).read_text())

    def test_code_between_two_markers_cannot_pass_as_reviewed(self):
        self.write("b.py", "x = 1\n")
        self.open("# " + OPENING, "evil()", "import os", "# " + CLOSING)
        self.assertIn("may hide code", self.shown())
        self.cover()
        self.assertIn("a.py lines 1 to 4: masked as a key", self.check()["to_do"][0])
        self.assertEqual(self.result(2)["decision"], "incomplete")
        self.cover(dismissed=[{"file": "a.py", "line": 2, "note": "nobody can know"}])  # no account for text that is not a key
        self.assertEqual(self.result(2)["decision"], "incomplete")
        self.cover(not_read=[{"file": "a.py", "reason": "masked text that is not a key"}])
        self.assertEqual(self.result()["coverage"]["areas"][0]["not_read"][0]["file"], "a.py")

    def test_cite_does_not_print_a_line_inside_a_key(self):
        self.open("def show():", OPENING, *KEY, CLOSING)
        self.finding(file="a.py", line=5, evidence=[{"file": "a.py", "line": 6, "note": "literal"}])
        text = self.tool("cite", "--work", self.work).stdout
        self.assertFalse([k for k in KEY if k in text])

    def test_public_report_names_no_place_of_a_key(self):
        self.write("a.py", "\n".join(["a()", OPENING, *KEY, CLOSING]) + "\n")
        self.start("--effort", "quick", "--public")
        self.cover(dismissed=[{"file": "a.py", "line": 3, "note": "made up for a test"}])
        self.result()
        for path in (self.work / "report").iterdir():
            self.assertNotIn("a.py", path.read_text())
        self.assertIn("place withheld, 15 lines", (self.work / "report/summary.md").read_text())
        self.assertEqual(json.loads((self.work / "private.json").read_text())["masked"][0]["file"], "a.py")

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_diff_masks_by_the_whole_file(self):
        self.init()
        old = ["import a", OPENING, *KEY, CLOSING, "x = 1", "y = 2"]
        changes = {"after": [*old[:-2], "x = 3", "y = 2"], "inside": [*old[:8], KEY[0][::-1], *old[9:]], "before": ["import b", *old[1:]],
                   "opening line removed": ["import a", *old[2:]], "closing line removed": [*old[:15], *old[16:]], "key removed": [old[0], *old[-2:]]}
        for name, new in changes.items():
            with self.subTest(name):
                self.write("a.py", "\n".join(old) + "\n")
                self.git("add", "-A")
                self.git("commit", "-qm", "x", "--allow-empty")
                self.write("a.py", "\n".join(new) + "\n")
                self.commit()
                shutil.rmtree(self.work, ignore_errors=True)
                self.start("--commit", "HEAD", "--effort", "quick")
                text = self.tool("diff", "--work", self.work).stdout
                self.assertFalse([k for k in [*KEY[:-1], KEY[0][::-1], "c2hvcnQ="] if k in text], text)
                self.assertIn("[masked]", text)
                self.assertIn("[note]", text)
                listed = [re.fullmatch(r"a\.py:(\d+)-(\d+)( \(base\))?", row).groups() for row in self.check()["masked_not_reviewed"]]
                for old_side, places in re.findall(r"of a\.py( \(old version\))? hold .*?: ([-0-9, ]+)\.", text):
                    for place in places.split(", "):  # each hidden line that diff prints is in the records, of this version or as the same line of the other
                        first, last = (place.split("-") * 2)[:2]
                        for n in range(int(first), int(last) + 1):
                            here = any(int(a) <= n <= int(b) and bool(base) == bool(old_side) for a, b, base in listed)
                            kept = old_side and n not in [m for a, b in json.loads((self.work / "run.json").read_text())["changes"][0]["removed"]
                                                          for m in range(a, b + 1)] and any(not base for _, _, base in listed)
                            self.assertTrue(here or kept, (name, old_side, n, listed))

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_diff_shows_what_git_shows(self):
        self.init()
        old = ["l%d" % n for n in range(40)]
        self.write("a.py", "\n".join(old))
        self.write("gone.py", "x\ny\n")
        self.write("old.py", "\n".join(old) + "\n")
        self.commit()
        self.write("a.py", "\n".join(["top", *old[:9], "new", *old[12:18], "x", *old[18:30], *old[31:]]) + "\n")
        (self.repo / "gone.py").unlink()
        self.git("mv", "old.py", "moved.py")
        self.write("moved.py", "\n".join(["first", *old[1:]]) + "\n")
        self.write("fresh.py", "a\n# %s\nevil()\n" % OPENING)
        self.commit()
        self.start("--commit", "HEAD", "--effort", "quick")
        mine = [l for l in self.tool("diff", "--work", self.work).stdout.splitlines() if l[:1] in "+- @\\" and l[:3] not in ("---", "+++")]
        real = [re.sub(r"(@@ .* @@).*", r"\1", l) for args in (["-M", "HEAD~", "HEAD", "--", "a.py", "fresh.py", "gone.py"],  # a renamed file is printed whole
                                                               ["-M", "-U99", "HEAD~", "HEAD", "--", "moved.py", "old.py"]) for l in self.git("diff", *args).splitlines()
                if l[:1] in "+- @\\" and l[:3] not in ("---", "+++")]

        def full(rows):  # git leaves out a count of one
            return [re.sub(r"([-+][0-9]+)(?= )", r"\1,1", r) if r.startswith("@@") else r for r in rows]
        self.assertEqual(full(mine), full(real))


class PublicPriorTests(Base):
    """What a public report withholds still reaches the next review, without its details being published."""

    def first(self):
        self.repo.mkdir(exist_ok=True)
        self.write("app.py", 'def show():\n    password = "%s"\n' % VALUE)
        self.start("--effort", "quick", "--public", "--threshold", "critical")
        self.cover()
        self.finding(family="secrets", cwe="CWE-522", title="Mail login in source", claim="The mail login is a literal.",
                     evidence=[{"file": "app.py", "line": 2, "note": "literal"}])
        self.verdict()
        self.assertEqual(len(self.result()["withheld"]), 1)
        old, self.work = self.work, self.root / "second"
        return old

    def test_withheld_finding_comes_back_with_its_place(self):
        old = self.first()
        shutil.copy2(old / "report/report.json", self.root / "moved.json")
        shutil.copy2(old / "private.json", self.root / "kept.json")
        for index, args in enumerate((["--prior", old / "report/report.json"],
                                      ["--prior", self.root / "moved.json", "--prior-private", self.root / "kept.json"])):
            self.work = self.root / ("next%d" % index)
            self.start("--effort", "quick", "--public", *args)
            row, = json.loads((self.work / "run.json").read_text())["prior"]
            self.assertEqual((row["source_id"], row["file"], row["line"], row["cwe"], row["private"]), ("F-1", "app.py", 2, "CWE-522", True))
            self.cover()
            self.put("rechecks/R-1.json", {"prior": "R-1", "state": "not_reassessed", "reviewer": "p", "checked": []})
            report = self.result()
            self.assertEqual([(r["state"], r["file"], r["private"]) for r in report["earlier_findings"]], [("not_reassessed", None, True)])
            for path in (self.work / "report").iterdir():
                for word in ("app.py", "Mail login"):
                    self.assertNotIn(word, path.read_text())
        third = self.root / "third"  # not re-checked, so it must reach a third run as well
        self.tool("start", "--repo", self.repo, "--work", third, "--public", "--prior", self.work / "report/report.json")
        self.assertEqual(json.loads((third / "run.json").read_text())["prior"][0]["file"], "app.py")

    def test_without_the_private_file_it_is_still_listed(self):
        old = self.first()
        (old / "private.json").unlink()
        opened = self.start("--effort", "quick", "--public", "--prior", old / "report/report.json")
        self.assertIn("1 earlier finding is withheld without a place", " ".join(opened["warnings"]))
        row, = json.loads((self.work / "run.json").read_text())["prior"]
        self.assertEqual((row["file"], row["title"], row["private"]), (None, "credential-class finding", True))
        again = self.root / "sarif"
        self.tool("start", "--repo", self.repo, "--work", again, "--prior", old / "report/report.sarif")
        self.assertEqual([(r["source_id"], r["private"]) for r in json.loads((again / "run.json").read_text())["prior"]], [("F-1", True)])

    def test_wrong_private_file_is_refused(self):
        old = self.first()
        data = json.loads((old / "private.json").read_text())
        (self.root / "other.json").write_text(json.dumps({**data, "run_id": "0" * 64}))
        self.tool("start", "--repo", self.repo, "--work", self.work, "--prior", old / "report/report.json", "--prior-private", self.root / "other.json", code=2)
        self.tool("start", "--repo", self.repo, "--work", self.work, "--prior-private", self.root / "other.json", code=2)

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_set_aside_findings_come_back(self):
        self.init()
        self.write("app.py", 'def show(id):\n    password = "%s"\n' % VALUE)
        self.commit()
        self.write("new.py", "x = 1\n")
        self.commit()
        self.start("--commit", "HEAD", "--effort", "quick", "--public")
        self.cover()
        self.finding(origin="existing", line=1)
        self.finding(id="F-2", origin="existing", family="secrets", cwe="CWE-798", title="Mail login", evidence=[{"file": "app.py", "line": 2, "note": "literal"}])
        self.verdict()
        self.verdict("F-2")
        self.assertEqual(len(self.result()["set_aside_as_existing"]), 2)
        old, self.work = self.work, self.root / "second"
        self.start("--effort", "quick", "--public", "--prior", old / "report/report.json")
        rows = json.loads((self.work / "run.json").read_text())["prior"]
        self.assertEqual({(r["source_id"], r["file"], r["line"], r["private"]) for r in rows}, {("F-1", "app.py", 1, False), ("F-2", "app.py", 2, True)})


class OutsideTests(Base):
    """No link leads the script out of the reviewed folder, and no file makes it read or copy without limit."""

    def setUp(self):
        super().setUp()
        self.outside = self.root / "outside"
        (self.outside / "heads").mkdir(parents=True)
        (self.outside / "heads/private.txt").write_text("PRIVATE-MARK\n")
        self.temp = self.root / "tmp"
        self.temp.mkdir()

    def module(self):
        spec = importlib.util.spec_from_file_location("review_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_links_inside_git_data_are_not_followed(self):
        for name in ("refs", "refs/more", "refs/heads/one", "reftable", "objects", "objects/pack", "info", "info/exclude", "index", "packed-refs", "HEAD", "config"):
            with self.subTest(name):
                shutil.rmtree(self.repo, ignore_errors=True)
                self.init()
                self.write("app.py", "x = 1\n")
                self.commit()
                place = self.repo / ".git" / name
                if place.is_dir():
                    shutil.rmtree(place)
                elif place.exists():
                    place.unlink()
                target = self.outside / "heads/private.txt" if name in ("refs/heads/one", "info/exclude", "index", "packed-refs", "HEAD", "config") else self.outside
                place.symlink_to(target)
                done = self.tool("measure", "--repo", self.repo)
                size = json.loads(done.stdout)
                self.assertEqual((size["files"], size["revision"]), (1, None))
                self.assertIn("Git data: not used", done.stderr)
                self.assertIn("plain folder", " ".join(size["warnings"]))
                module = self.module()
                with self.assertRaises(module.Invalid):  # the copying step refuses as well, not only the step before it
                    module.private_git(self.repo.resolve())

    def test_copying_and_reading_refuse_links(self):
        module = self.module()
        self.repo.mkdir()
        (self.repo / "part").symlink_to(self.outside)
        self.assertEqual(module.copy_plain(self.repo, "part/heads/private.txt", self.temp / "copy", 1000), 0)
        self.assertFalse((self.temp / "copy").exists())
        self.assertIsNone(module.Source(self.repo, None).read("part/heads/private.txt"))
        self.assertEqual(module.copy_plain(self.outside, "heads/private.txt", self.temp / "copy", 1000), 13)
        with self.assertRaises(module.Invalid):
            module.copy_plain(self.outside, "heads/private.txt", self.temp / "copy", 5)

    def test_files_behind_links_are_listed_as_skipped(self):
        self.write("app.py", "x = 1\n")
        (self.repo / "file.py").symlink_to(self.outside / "heads/private.txt")
        (self.repo / "folder").symlink_to(self.outside)
        size = json.loads(self.tool("measure", "--repo", self.repo).stdout)
        self.assertEqual((size["files"], size["skipped"]), (1, {"unreadable, link, submodule or missing": 2}))

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_oversized_data_is_not_read(self):
        self.init()
        self.write("app.py", "x = 1\n")
        self.commit()
        self.write("big.py", "x")
        os.truncate(self.repo / "big.py", 3_000_000_000)  # sparse, takes no room
        size = json.loads(self.tool("measure", "--repo", self.repo, "--folder-only").stdout)
        self.assertEqual((size["files"], size["skipped"]), (1, {"larger than 1 MB": 1}))
        (self.repo / "big.py").unlink()
        os.truncate(self.repo / ".git/index", 600_000_000)
        done = self.tool("measure", "--repo", self.repo)
        self.assertIn("larger than the limit", done.stderr)

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_forged_worktree_pointer_is_not_used(self):
        other, self.repo = self.repo, self.root / "received"
        received, self.repo = self.repo, other
        self.init()
        self.write("app.py", "private history\n")
        self.commit()
        fake = received / "part/worktrees/one"
        fake.mkdir(parents=True)
        (received / "b.py").write_text("y\n")
        (received / ".git").write_text("gitdir: %s\n" % fake)
        (fake / "HEAD").write_text((self.repo / ".git/HEAD").read_text())
        (fake / "gitdir").write_text("%s\n" % (received / ".git"))
        (fake / "commondir").write_text("%s\n" % (self.repo / ".git"))
        done = self.tool("measure", "--repo", received)
        self.assertIsNone(json.loads(done.stdout)["revision"])
        self.assertIn("does not point back", done.stderr)

    def test_link_cannot_move_the_work_folder(self):
        self.write("app.py", "x = 1\n")
        (self.repo / "records").symlink_to(self.outside)
        self.assertIn("leads the work folder elsewhere", self.tool("start", "--repo", self.repo, "--work", self.repo / "records/one", code=2).stderr)
        self.assertFalse((self.outside / "one").exists())


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class HostileFolderTests(Base):
    """A received folder can carry git settings that name commands. None may ever run."""

    def setUp(self):
        super().setUp()
        self.mark = self.root / "ran"
        self.trap = self.root / "trap.sh"
        self.trap.write_text("#!/bin/sh\necho x >> '%s'\ncat\n" % self.mark)
        self.trap.chmod(0o755)

    def arm(self, folder, kind):
        """Settings, hooks and attributes that run the trap wherever git would obey them."""
        run = str(self.trap)
        rows = ['[filter "evil"]', *("%s = %s" % (k, run) for k in (("process",) if kind == "process" else ("clean", "smudge"))), "required = true",
                '[diff "evil"]', "command = " + run, "textconv = " + run, '[merge "evil"]', "driver = " + run,
                "[diff]", "external = " + run, "[core]", "fsmonitor = " + run, "pager = " + run, "editor = " + run, "sshCommand = " + run,
                "hooksPath = " + str(self.root / "hooks"), "[alias]", *("%s = !%s" % (n, run) for n in ("status", "diff", "show")),
                "[pager]", "diff = " + run, "[credential]", "helper = !" + run, "[uploadpack]", "packObjectsHook = " + run,
                "[gpg]", "program = " + run, "[log]", "showSignature = true", "[include]", "path = " + str(self.root / "more.cfg")]
        (self.root / "more.cfg").write_text('[filter "included"]\nclean = %s\nsmudge = %s\n' % (run, run))
        for place in (self.root / "hooks", folder / ".git/hooks"):
            place.mkdir(exist_ok=True)
            for name in ("post-checkout", "pre-commit", "post-index-change", "reference-transaction", "fsmonitor-watchman"):
                shutil.copy2(self.trap, place / name)
        with (folder / ".git/config").open("a") as stream:
            stream.write("\n".join(rows) + "\n")

    def build(self, kind):
        self.init()
        self.write(".gitattributes", "*.py filter=evil diff=evil merge=evil\n*.js filter=included\n")
        self.write("app.py", "def show(id):\n    check(id)\n    return db.one('select', id)\n")
        self.write("web.js", "let a\n")
        base = self.commit()
        self.write("app.py", "def show(id):\n    return db.one('select', id)\n")
        self.commit()
        self.arm(self.repo, kind)
        self.touch()
        return base

    def touch(self):
        """Same size, other content: git has to read the files, which is when filters run."""
        text = (self.repo / "app.py").read_text()
        self.write("app.py", text.swapcase())
        self.write("app.py", text)
        self.write("web.js", "let b\n")
        for name in ("app.py", "web.js"):
            os.utime(self.repo / name, (1, 1))

    def armed(self):
        """Prove that the trap is live, so that a missing mark means something."""
        for off in ([], ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]):  # the second round leaves only the filters
            subprocess.run(["git", "-C", str(self.repo), *off, "status"], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
            self.assertTrue(self.mark.exists(), "the fixture does not trigger anything")
            self.mark.unlink()
            self.touch()

    def test_no_command_of_the_repository_runs(self):
        for kind in ("clean", "process"):
            with self.subTest(kind):
                shutil.rmtree(self.repo, ignore_errors=True)
                shutil.rmtree(self.work, ignore_errors=True)
                base = self.build(kind)
                self.armed()
                before = {p: p.read_bytes() for p in (self.repo / ".git").rglob("*") if p.is_file()}
                size = json.loads(self.tool("measure", "--repo", self.repo).stdout)
                self.assertTrue(size["dirty"])
                self.tool("measure", "--repo", self.repo, "--base", base)
                self.tool("measure", "--repo", self.repo, "--commit", "HEAD")
                self.start("--effort", "quick")
                self.cover()
                self.finding()
                self.verdict()
                self.check(0)
                self.tool("cite", "--work", self.work)
                self.tool("show", "--work", self.work, "--file", "app.py")
                self.result()
                self.tool("fix-open", "--work", self.work, "--finding", "F-1")
                tree = self.work / "fixes/F-1.tree"
                self.assertEqual((tree / "app.py").read_text(), "def show(id):\n    return db.one('select', id)\n")
                self.arm(tree, kind)  # tests run in the copy could change its settings
                (tree / "app.py").write_text("def show(id):\n    return db.one('select', id, me)\n")
                self.assertTrue(json.loads(self.tool("fix-save", "--work", self.work, "--finding", "F-1").stdout)["applies_to_your_files"])
                self.tool("fix-close", "--work", self.work, "--finding", "F-1")
                shutil.rmtree(self.work)
                self.start("--base", base, "--effort", "quick")
                self.assertIn("-    check(id)", self.tool("diff", "--work", self.work).stdout)
                self.assertIn("check(id)", self.tool("show", "--work", self.work, "--file", "app.py", "--side", "base").stdout)
                self.assertFalse(self.mark.exists(), "a command named by the repository was started")
                self.assertEqual({p: p.read_bytes() for p in (self.repo / ".git").rglob("*") if p.is_file()}, before, "the repository was written to")

    def test_filter_from_the_users_own_settings_does_not_run(self):
        self.init()
        self.write(".gitattributes", "*.py filter=evil\n")
        self.write("app.py", "x\n")
        self.write("web.js", "let a\n")
        self.commit()
        home = self.root / "home"
        home.mkdir()
        (home / ".gitconfig").write_text('[filter "evil"]\nclean = %s\nsmudge = %s\n' % (self.trap, self.trap))
        self.touch()
        self.tool("start", "--repo", self.repo, "--work", self.work, env={**os.environ, "HOME": str(home), "GIT_CONFIG_GLOBAL": str(home / ".gitconfig")})
        self.assertFalse(self.mark.exists())

    def test_nested_repository_runs_nothing(self):
        outer = self.repo
        self.repo = outer / "module"
        self.repo.mkdir(parents=True)
        self.build("clean")
        inner, self.repo = self.repo, outer
        self.init()
        self.write("top.py", "x\n")
        self.git("add", "top.py")
        self.git("update-index", "--add", "--cacheinfo", "160000,%s,module" % subprocess.run(
            ["git", "-C", str(inner), "-c", "core.fsmonitor=false", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip())
        self.git("commit", "-qm", "x")
        if self.mark.exists():
            self.mark.unlink()
        size = json.loads(self.tool("start", "--repo", self.repo, "--work", self.work).stdout)
        self.assertEqual(size["files"], 1)
        self.assertFalse(self.mark.exists())

    def test_parent_folders_are_not_looked_at(self):
        self.build("clean")
        self.write("part/a.py", "x\n")
        self.touch()
        done = self.tool("start", "--repo", self.repo / "part", "--work", self.work)
        size = json.loads(done.stdout)
        self.assertEqual((size["files"], size["revision"]), (1, None))
        self.assertIn("Input root: %s\n" % (self.repo / "part"), done.stderr)
        self.assertIn("no .git directly", done.stderr)
        self.tool("measure", "--repo", self.repo / "part", "--commit", "HEAD", code=2)
        self.assertFalse(self.mark.exists())

    def test_folder_only_starts_no_program(self):
        self.build("clean")
        (self.root / "bin").mkdir()
        shutil.copy2(self.trap, self.root / "bin/git")
        env = {**os.environ, "PATH": str(self.root / "bin")}
        done = self.tool("start", "--repo", self.repo, "--work", self.work, "--folder-only", env=env)
        self.assertEqual((json.loads(done.stdout)["revision"], json.loads(done.stdout)["files"]), (None, 3))
        self.assertIn("Git data: not used, --folder-only", done.stderr)
        self.tool("measure", "--repo", self.repo, "--folder-only", "--commit", "HEAD", code=2)
        self.assertFalse(self.mark.exists())

    def test_git_program_inside_the_repository_is_not_used(self):
        self.init()
        self.write("app.py", "x\n")
        self.commit()
        (self.repo / "bin").mkdir()
        shutil.copy2(self.trap, self.repo / "bin/git")
        shutil.copy2(self.trap, self.repo / "git")
        env = {**os.environ, "PATH": os.pathsep.join((".", str(self.repo / "bin"), os.environ["PATH"]))}
        self.assertTrue(json.loads(self.tool("measure", "--repo", self.repo, env=env, cwd=str(self.repo)).stdout)["revision"])
        self.assertFalse(self.mark.exists())

    def test_git_pointers(self):
        self.init()
        self.write("app.py", "x\n")
        head = self.commit()
        linked = self.root / "linked"
        self.git("worktree", "add", "-q", "--detach", str(linked))
        self.assertEqual(json.loads(self.tool("measure", "--repo", linked).stdout)["revision"], head)
        odd = self.root / "odd"
        odd.mkdir()
        (odd / "b.py").write_text("y\n")
        (odd / ".git").write_text("gitdir: %s\n" % (self.repo / ".git"))
        done = self.tool("measure", "--repo", odd)
        self.assertEqual((json.loads(done.stdout)["revision"], json.loads(done.stdout)["files"]), (None, 1))
        self.assertIn("does not point back", done.stderr)

    def test_temporary_git_directory_is_removed(self):
        self.init()
        self.write("app.py", "x\n")
        self.commit()
        place = self.root / "tmp"
        place.mkdir()
        self.tool("start", "--repo", self.repo, "--work", self.work, env={**os.environ, "TMPDIR": str(place)})
        self.assertEqual([p.name for p in place.iterdir() if p.name.startswith("review-git-")], [])

    @unittest.skipIf(os.name == "nt", "needs signals")
    def test_temporary_git_directory_is_removed_after_a_signal(self):
        self.init()
        self.write("app.py", "x\n")
        self.commit()
        place, reached = self.root / "tmp", self.root / "reached"
        place.mkdir()
        (self.root / "bin").mkdir()
        slow = self.root / "bin/git"  # the real git, but one command waits
        slow.write_text('#!/bin/sh\nfor a in "$@"; do if [ "$a" = status ]; then : > "%s"; exec sleep 30; fi; done\nexec "%s" "$@"\n' % (reached, shutil.which("git")))
        slow.chmod(0o755)
        env = {**os.environ, "TMPDIR": str(place), "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"]}

        def listen():
            """A shell starts background jobs with some signals ignored, and a child inherits that. Undo it, so the result does not depend on who runs the suite."""
            for each in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                signal.signal(each, signal.SIG_DFL)

        # The second interrupt runs as in a background job: the suite itself ignores the signal.
        for number, ignored in ((signal.SIGTERM, False), (signal.SIGHUP, False), (signal.SIGINT, False), (signal.SIGINT, True)):
            with self.subTest(number, ignored=ignored):
                before = signal.signal(number, signal.SIG_IGN) if ignored else None
                try:
                    running = subprocess.Popen([sys.executable, "-IB", str(SCRIPT), "measure", "--repo", str(self.repo)], env=env,
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=listen)
                finally:
                    if ignored:
                        signal.signal(number, before)
                for _ in range(400):
                    if reached.exists() or running.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(reached.exists())
                self.assertEqual(len(list(place.glob("review-git-*"))), 1)
                running.send_signal(number)
                _, errors = running.communicate(timeout=20)
                self.assertEqual(list(place.glob("review-git-*")), [])
                self.assertEqual(running.returncode, 2)
                self.assertNotIn("Traceback", errors)
                self.assertIn("a signal ended this command", errors)
                reached.unlink()


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class GitTests(Base):
    def test_tree_revision_dirty_and_work_folder_inside(self):
        self.init()
        self.write("app.py", "def show(id):\n    return 1\n")
        head = self.commit()
        self.work = self.repo / ".security-review/one"
        first = self.start("--effort", "quick")
        self.assertEqual((first["revision"], first["dirty"]), (head, False))
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.write("new.py", "y = 2\n")
        size = json.loads(self.tool("measure", "--repo", self.repo).stdout)
        self.assertEqual((size["files"], size["dirty"]), (2, True))

    def test_diff_modes_and_origin(self):
        self.init()
        self.write("app.py", "one\ntwo\nthree\nshow\n")
        self.write("old name.py", "a\nb\nc\nd\ne\n")
        base = self.commit()
        self.git("branch", "main-copy")
        self.write("app.py", "one\ntwo\nshow\nfour\n")
        self.git("mv", "old name.py", "moved.py")
        self.write("gone.py", "x\n")
        self.write("-- odd é.py", "++ x\n-- y\n")
        head = self.commit()
        for args in (("--base", "main-copy"), ("--commit", head), ("--range", base + ".." + head)):
            size = json.loads(self.tool("measure", "--repo", self.repo, *args).stdout)
            self.assertEqual((size["revision"], size["base"], size["lines"]), (head, base, 5))
        self.start("--base", "main-copy", "--effort", "quick")
        changes = {c["new"]: c for c in json.loads((self.work / "run.json").read_text())["changes"]}
        self.assertEqual((changes["app.py"]["added"], changes["app.py"]["removed"]), ([[4, 4]], [[3, 3]]))
        self.assertEqual((changes["moved.py"]["old"], changes["moved.py"]["added"]), ("old name.py", []))
        self.assertEqual(changes["-- odd é.py"]["added"], [[1, 2]])
        self.cover()
        self.finding(origin="introduced", line=1)
        self.assertIn("changed line", self.check()["errors"][0])
        self.finding(origin="introduced", line=1, evidence=[{"file": "app.py", "line": 3, "side": "base", "note": "removed check"}])
        self.verdict()
        self.assertEqual(len(self.result()["findings"]), 1)
        self.finding(origin="existing")
        self.verdict()
        report = self.result()
        self.assertEqual((report["findings"], [r["id"] for r in report["set_aside_as_existing"]]), ([], ["F-1"]))
        self.write("app.py", "the working tree does not matter\n")
        self.result()

    def test_deleted_file_first_commit_and_bad_revisions(self):
        self.init()
        self.write("guard.py", "check\nshow\n")
        first = self.commit()
        size = json.loads(self.tool("measure", "--repo", self.repo, "--commit", first).stdout)
        self.assertEqual(size["lines"], 2)
        (self.repo / "guard.py").unlink()
        self.write("x.py", "1\n")
        second = self.commit()
        self.start("--commit", second, "--effort", "quick")
        self.cover()
        self.finding(file="guard.py", line=1, side="base", symbol="check", origin="introduced",
                     evidence=[{"file": "guard.py", "line": 1, "side": "base", "note": "removed"}])
        self.verdict(checked=[{"file": "guard.py", "line": 1, "side": "base", "note": "removed"}])
        self.assertEqual(self.result()["findings"][0]["side"], "base")
        for args in (("--base", "nope"), ("--base=-x",), ("--range", "abc"), ("--commit", first, "--base", first), ("--head", first)):
            self.tool("measure", "--repo", self.repo, *args, code=2)

    def test_older_weakness_reads_the_same_in_summary_and_report(self):
        self.init()
        self.write("app.py", "def show(id):\n    return db.one('select', id)\n")
        self.commit()
        self.write("new.py", "x = 1\n")
        self.commit()
        for public in (False, True):
            shutil.rmtree(self.work, ignore_errors=True)
            self.start("--commit", "HEAD", "--effort", "quick", *(["--public", "--private-cwe", "CWE-639"] if public else []))
            self.cover()
            self.finding(origin="existing", cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")
            self.verdict()
            row, = self.result()["set_aside_as_existing"]
            self.assertEqual((row["id"], row["cwe"], row["severity"], row["status"]), ("F-1", "CWE-639", "high", "confirmed"))
            texts = [(self.work / "report" / name).read_text() for name in ("summary.md", "report.md")]
            lines = [[l for l in text.splitlines() if l.startswith("- F-1 ")] for text in texts]
            self.assertEqual(lines[0], lines[1])
            self.assertIn("F-1 high, confirmed, CWE-639", lines[0][0])
            for text in texts:
                self.assertIn("1, of which 1 confirmed", text)
                self.assertNotIn("not judged", text)
                self.assertEqual("app.py:2" in text, not public)
                self.assertEqual("Order without owner check" in text, not public)

    def test_removed_code_is_never_missing_from_sarif(self):
        self.init()
        self.write("app.py", "a\nb\ndef show(id):\n    check(id)\n    return 1\n")
        self.write("gone.py", "x\ncheck\n")
        self.commit()
        self.write("app.py", "new\na\nb\ndef show(id):\n    return 1\n")
        (self.repo / "gone.py").unlink()
        self.commit()
        for name, line, symbol, place, basis in (("app.py", 4, "show", ("app.py", 4), "nearest_line_to_removed_code"),
                                                 ("gone.py", 2, "check", ("gone.py", 2), "old_revision")):
            shutil.rmtree(self.work, ignore_errors=True)
            self.start("--commit", "HEAD", "--effort", "quick")
            self.cover()
            cited = [{"file": name, "line": line, "side": "base", "note": "the check"}]
            self.finding(file=name, line=line, side="base", symbol=symbol, origin="introduced", evidence=cited)
            self.verdict(checked=cited)
            report = self.result()
            run, = json.loads((self.work / "report/report.sarif").read_text())["runs"]
            self.assertEqual(len(run["results"]), len(report["findings"]))
            found = run["results"][0]["locations"][0]["physicalLocation"]
            self.assertEqual((found["artifactLocation"]["uri"], found["region"]["startLine"]), place)
            self.assertEqual(run["results"][0]["properties"]["locationBasis"], basis)
            self.assertIn("removed line", run["results"][0]["message"]["text"])
            self.assertEqual(run["properties"]["omitted"], [])
            self.verdict(checked=cited, verdict="unsure")
            self.result()
            run, = json.loads((self.work / "report/report.sarif").read_text())["runs"]
            self.assertEqual((run["results"], run["properties"]["omitted"][0]["id"]), ([], "F-1"))

    def test_line_mapping_matches_the_real_files(self):
        old = ["l%d" % n for n in range(30)]
        new = ["top", *old[:5], *old[8:12], "x", "y", *old[13:20], "z", *old[20:29]]
        self.init()
        self.write("app.py", "\n".join(old) + "\n")
        self.commit()
        self.write("app.py", "\n".join(new) + "\n")
        self.commit()
        self.start("--commit", "HEAD", "--effort", "quick")
        change, = json.loads((self.work / "run.json").read_text())["changes"]
        spec = importlib.util.spec_from_file_location("review_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for number, text in enumerate(old, 1):
            mapped = module.line_at_head(change, number)
            self.assertTrue(1 <= mapped <= len(new))
            if text in new:
                self.assertEqual(new[mapped - 1], text)

    def test_shown_code_is_masked_and_keeps_its_numbers(self):
        self.init()
        self.write("a.py", "x\n")
        self.commit()
        key = "-----%s RSA PRIVATE KEY-----"
        self.write("a.py", 'x\npassword = "%s"\n%s\nabcdef\n%s\nlast\n' % (VALUE, key % "BEGIN", key % "END"))
        self.write(".env", "A=" + VALUE + "\n")
        self.commit()
        self.start("--commit", "HEAD", "--effort", "quick")
        shown = self.tool("show", "--work", self.work, "--file", "a.py").stdout
        self.assertIn("     6  last", shown)
        self.assertNotIn("abcdef", shown + self.tool("diff", "--work", self.work).stdout)
        self.tool("show", "--work", self.work, "--file", ".env", code=2)

    def test_repository_settings_run_nothing(self):
        self.init()
        self.write("app.py", "a\n")
        self.write(".gitattributes", "*.py diff=evil\n")
        self.commit()
        self.write("app.py", "b\n")
        self.commit()
        mark = self.root / "ran"
        for key in ("core.fsmonitor", "diff.external", "diff.evil.command", "diff.evil.textconv"):
            self.git("config", key, "touch %s; true" % mark)
        self.start("--commit", "HEAD")
        self.tool("measure", "--repo", self.repo)
        self.assertFalse(mark.exists())

    def fixable(self):
        self.init()
        self.write("app.py", "def show(id):\n    return db.one('select', id)\n")
        self.commit()
        self.start("--effort", "quick")
        self.cover()
        self.finding()
        self.verdict()

    def test_patch_needs_two_other_reviewers(self):
        self.fixable()
        self.tool("fix-open", "--work", self.work, "--finding", "F-1")
        tree = self.work / "fixes/F-1.tree"
        self.assertEqual(subprocess.run(["git", "-C", str(tree), "remote"], capture_output=True, text=True).stdout, "")
        self.tool("fix-save", "--work", self.work, "--finding", "F-1", code=2)
        (tree / "app.py").write_text("def show(id):\n    return db.one('select', id, owner)\n")
        saved = json.loads(self.tool("fix-save", "--work", self.work, "--finding", "F-1").stdout)
        self.assertEqual((saved["applies_to_your_files"], saved["applied"]), (True, False))
        self.assertEqual(self.git("status", "--porcelain"), "")
        fix = {"finding": "F-1", "patch_sha256": saved["patch_sha256"], "author": "a", "summary": "Adds the owner.",
               "verifier": {"reviewer": "v", "method": "separate_reviewer", "verdict": "approve", "tests": "not_run", "note": "ok"},
               "challenger": {"reviewer": "w", "method": "separate_reviewer", "verdict": "approve", "note": "ok"}}
        self.put("fixes/F-1.json", fix)
        self.assertTrue(self.result()["findings"][0]["fix"]["released"])
        fix["challenger"]["verdict"] = "object"
        self.put("fixes/F-1.json", fix)
        self.assertIn("objected", self.result()["findings"][0]["fix"]["reason"])
        fix["challenger"].update(verdict="approve", reviewer="a")
        self.put("fixes/F-1.json", fix)
        self.assertIn("must differ", self.result()["findings"][0]["fix"]["reason"])
        fix["challenger"]["reviewer"] = "w"
        self.put("fixes/F-1.json", fix)
        with (self.work / "fixes/F-1.patch").open("a") as stream:
            stream.write("\n")
        self.assertIn("changed after review", self.result()["findings"][0]["fix"]["reason"])
        self.tool("fix-close", "--work", self.work, "--finding", "F-1")
        self.assertFalse(tree.exists())

    def test_patch_that_no_longer_applies(self):
        self.fixable()
        self.tool("fix-open", "--work", self.work, "--finding", "F-1")
        (self.work / "fixes/F-1.tree/app.py").write_text("def show(id):\n    return 2\n")
        self.write("app.py", "other\n")
        saved = json.loads(self.tool("fix-save", "--work", self.work, "--finding", "F-1", code=1).stdout)
        self.assertFalse(saved["applies_to_your_files"])


if __name__ == "__main__":
    unittest.main()
