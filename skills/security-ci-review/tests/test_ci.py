"""Run from the skill folder with python3 -m unittest."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "scripts" / "review.py"
FAMILIES = ("injection authentication access_control ssrf file_handling deserialization crypto secrets "
            "input_validation browser concurrency dependencies logging configuration").split()
VALUE = "hunter" + "2-not-real"
OLD = """def show(id, user):
    return db.one("SELECT * FROM orders WHERE id = ? AND user_id = ?", [id, user])


def ping():
    return "ok"
"""
NEW = OLD.replace(" AND user_id = ?", "").replace("[id, user]", "[id]")


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class PullRequestTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.repo, self.work = self.root / "change", self.root / "run"
        self.repo.mkdir()
        self.git("init", "-q")
        self.base = self.commit({"orders.py": OLD})
        self.head = self.commit({"orders.py": NEW})

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false",
                               *args], capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            (self.repo / name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", "x")
        return self.git("rev-parse", "HEAD")

    def tool(self, *args, code=0):
        done = subprocess.run([sys.executable, "-IB", str(SCRIPT), *map(str, args)], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, code, done.stdout[-1500:] + done.stderr)
        self.assertNotIn(VALUE, done.stdout + done.stderr)
        return done

    def start(self, *args):
        run_id = json.loads(self.tool("start", "--repo", self.repo, "--work", self.work, "--base", self.base, "--head", self.head,
                                      "--effort", "quick", "--public", *args).stdout)["run_id"]
        self.tool("leads", "--work", self.work)
        return run_id

    def put(self, name, data):
        (self.work / name).write_text(json.dumps(data))

    def review(self, **changes):
        """The records an assistant leaves for the worked example in SKILL.md."""
        self.put("coverage/A-1.json", {"area": "A-1", "reviewer": "r", "read": "all", "families": dict.fromkeys(FAMILIES, "checked")})
        finding = {"id": "F-1", "title": "Owner check removed", "claim": "The change removes the owner condition from the order query.",
                   "family": "access_control", "cwe": "CWE-639", "file": "orders.py", "line": 2, "symbol": "show", "origin": "introduced",
                   "evidence": [{"file": "orders.py", "line": 2, "side": "base", "note": "the condition was here"}], "attacker": "user",
                   "route": "Ask for another customer's order.", "preconditions": [], "impact": "Orders of others can be read.",
                   "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "remedy": "Restore the owner condition.", "proposer": "r"}
        finding.update(changes)
        self.put("findings/F-1.json", finding)
        claim, = json.loads(self.tool("brief", "--work", self.work).stdout)
        self.put("verdicts/F-1.json", {"finding": "F-1", "claim_sha256": claim["claim_sha256"], "reviewer": "c", "method": "second_pass",
                                       "verdict": "upheld", "checked": [{"file": "orders.py", "line": 2, "note": "seen"}], "reason": "True."})

    def report(self, code, *args):
        self.tool("report", "--work", self.work, *args, code=code)
        return json.loads((self.work / "report/report.json").read_text())

    def test_introduced_finding_and_thresholds(self):
        run_id = self.start()
        self.review()
        report = self.report(0, "--run-id", run_id)
        self.assertEqual((report["decision"], report["findings"][0]["origin"], report["findings"][0]["severity"]), ("pass", "introduced", "medium"))
        self.assertIn("--threshold high", report["run"]["defaults_used"])
        self.assertEqual(report["verification"], {"second_pass": 1})
        shutil.rmtree(self.work)
        self.start("--threshold", "medium")
        self.review(summary="Orders are open to other customers. Restore the owner condition. @team <b>")
        self.assertEqual(self.report(1)["blocking"], ["F-1"])
        text = (self.work / "report/summary.md").read_text()
        self.assertNotIn("@team", text)
        self.assertNotIn("<b>", text)
        self.assertIn("(old version)", (self.work / "report/report.md").read_text())

    def test_existing_finding_and_steering_are_mentioned(self):
        self.start()
        self.review(origin="existing")
        cover = json.loads((self.work / "coverage/A-1.json").read_text())
        self.put("coverage/A-1.json", {**cover, "steering": [{"file": "orders.py", "line": 1, "note": "asks for a pass"}]})
        self.assertEqual(self.report(0)["set_aside_as_existing"][0]["title"], "Owner check removed")
        text = (self.work / "report/summary.md").read_text()
        line = "- F-1 medium, confirmed, CWE-639 `orders.py:2`: Owner check removed."
        self.assertIn(line, text)
        self.assertIn(line, (self.work / "report/report.md").read_text())
        self.assertIn("ignored at `orders.py:1`", text)

    def test_sarif(self):
        self.start()
        self.review()
        self.report(0)
        sarif = json.loads((self.work / "report/report.sarif").read_text())
        run, = sarif["runs"]
        result, = run["results"]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual((result["ruleId"], result["level"]), ("CWE-639", "warning"))
        self.assertEqual(result["locations"][0]["physicalLocation"], {"artifactLocation": {"uri": "orders.py"}, "region": {"startLine": 2}})
        self.assertEqual(run["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "6.5")
        self.assertTrue(result["partialFingerprints"])

    def test_credential_finding_is_withheld_but_counts(self):
        self.head = self.commit({"orders.py": NEW + 'api_token = "%s"\n' % VALUE})
        self.start("--threshold", "medium")
        self.review(family="secrets", cwe="CWE-798", line=7, symbol="api_token", title="Token in source", claim="A live token is a literal.",
                    evidence=[{"file": "orders.py", "line": 7, "note": "literal"}])
        report = self.report(1)
        self.assertEqual((report["findings"], report["withheld"][0]["id"], report["blocking"]), ([], "F-1", ["F-1"]))
        for path in (self.work / "report").iterdir():
            for word in (VALUE, "api_token", "Token in source", "orders.py:7", str(self.root)):
                self.assertNotIn(word, path.read_text())
        private = (self.work / "private.json").read_text()
        self.assertIn("orders.py", private)
        self.assertNotIn(VALUE, private)

    def test_added_private_class(self):
        self.start("--private-cwe", "CWE-639")
        self.review()
        self.assertEqual(len(self.report(0)["withheld"]), 1)

    def test_clean_run_is_two_lines(self):
        run_id = self.start()
        self.review()
        (self.work / "findings/F-1.json").unlink()
        (self.work / "verdicts/F-1.json").unlink()
        self.report(0)
        first, second = (self.work / "report/summary.md").read_text().splitlines()
        self.assertTrue(first.startswith("**Security review: pass.**"))
        for word in (run_id, "change (branch)", "stage reviewed", "effort quick", "threshold high", "public output on", "size limit none"):
            self.assertIn(word, second)

    def test_unfinished_or_altered_run_fails(self):
        run_id = self.start()
        self.assertEqual(self.report(2)["decision"], "incomplete")
        self.assertFalse((self.work / "report/COMPLETE").exists())
        self.review()
        self.report(0, "--run-id", run_id)
        run = json.loads((self.work / "run.json").read_text())
        run["options"]["threshold"] = "critical"
        self.put("run.json", run)
        self.assertIn("changed since start", self.tool("report", "--work", self.work, "--run-id", run_id, code=2).stderr)

    def test_change_with_one_file_and_hidden_lines_can_finish(self):
        """A harmless change must have a way to a pass, also when part of its only file is hidden. Where nothing can be read there is none."""
        cover = {"area": "A-1", "reviewer": "r", "read": "all", "families": dict.fromkeys(FAMILIES, "checked")}
        names = "export {\n%s}\n" % "".join("  validateAndRunPaymentHandler%d,\n" % n for n in (1, 2, 3))
        blob = [base64.b64encode(hashlib.sha384(b"made up %d" % n).digest()).decode() for n in range(6)]
        data = "\n".join('  "%s",' % b for b in blob) + "\n"
        for index, (text, lines) in enumerate(((names, None), ("DATA = [\n" + data + "]\n", "2:7"), (data, "1:6"))):
            self.base, self.head = self.head, self.commit({"index.js": text})
            self.work = self.root / ("one%d" % index)
            run_id = self.start()
            self.put("coverage/A-1.json", cover)
            if lines:
                self.report(2)
                place = json.loads(self.tool("check", "--work", self.work, code=2).stdout)["to_do"][0]
                self.assertIn('file "index.js", lines "%s"' % lines, place)
                self.put("coverage/A-1.json", {**cover, "not_read": [{"file": "index.js", "lines": lines, "reason": "encoded data"}]})
            decision, code = ("nothing_readable", 2) if index == 2 else ("pass", 0)
            report = self.report(code, "--run-id", run_id)
            self.assertEqual((report["decision"], (self.work / "report/COMPLETE").exists()), (decision, code == 0))
            hidden = ["6 lines masked that may be code", "1 file read only in part"] if index == 1 else ["6 lines masked that may be code"]
            if index == 2:  # not one line is visible, so the file does not count as read
                self.assertIn("no line of 1 file could be read", report["gaps"][0])
                self.assertEqual((report["assessed_areas"], report["unreadable_areas"]), ([], ["A-1"]))
                report["gaps"].pop(0)
            self.assertEqual(report["gaps"], hidden if lines else [])
            self.assertEqual("masked" in (self.work / "report/summary.md").read_text().splitlines()[0], bool(lines))
            self.assertEqual(self.tool("verify", "--work", self.work, "--run-id", run_id, "--exit-code", str(code), code=code).stdout, decision + "\n")

    def test_finding_on_an_added_line_called_older_is_a_gap(self):
        self.start()
        self.review(origin="existing", cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
        report = self.report(0)
        self.assertEqual(report["set_aside_as_existing"][0]["severity"], "critical")
        self.assertEqual(report["gaps"], ["recorded as older although this change added the line, so not counted: F-1"])
        first, *rest = (self.work / "report/summary.md").read_text().splitlines()
        self.assertIn("not counted: F-1", first)
        self.assertIn("although the change added this line", "\n".join(rest))
        shutil.rmtree(self.work)
        self.start()
        self.review(origin="existing", line=1)
        self.assertEqual(self.report(0)["gaps"], [])

    def test_limits_and_missing_history(self):
        self.tool("measure", "--repo", self.repo, "--base", self.base, "--max-lines", "1", code=2)
        self.tool("measure", "--repo", self.repo, "--base", "f" * 40, code=2)

    def test_scheduled_run_at_default_effort_needs_only_this_folder(self):
        """Finish a scheduled run with nothing but what the pages of this folder describe."""
        run = json.loads(self.tool("start", "--repo", self.repo, "--work", self.work).stdout)
        self.tool("leads", "--work", self.work)
        self.put("coverage/A-1.json", {"area": "A-1", "reviewer": "r", "read": "all", "families": dict.fromkeys(FAMILIES, "checked")})
        self.assertEqual(json.loads(self.tool("check", "--work", self.work, code=2).stdout)["to_do"], ["surface.json, the attack surface map, is missing"])
        entry = (HERE.parent / "SKILL.md").read_text()
        self.assertIn("surface.json", entry)
        page = HERE.parent / re.search(r"\]\((references/attack-surface\.md)\)", entry)[1]
        example = json.loads(re.search(r"```json\n(.*?)```", page.read_text(), re.S)[1])
        example["entries"][0].update(file="orders.py", line=1)
        self.put("surface.json", example)
        self.assertEqual(self.report(0, "--run-id", run["run_id"])["decision"], "pass")
        self.assertTrue((self.work / "report/COMPLETE").exists())

    def test_run_that_could_not_be_opened(self):
        self.tool("report", "--work", self.work, "--stopped", "The base is missing.", code=2)
        data = json.loads((self.work / "report/report.json").read_text())
        self.assertEqual((data["decision"], data["stage"], data["coverage"]), ("incomplete", "before_start", None))
        self.assertFalse((self.work / "report/COMPLETE").exists())
        self.assertFalse((self.work / "report/report.sarif").exists())

    def test_filter_defined_by_the_checkout_does_not_run(self):
        mark = self.root / "ran"
        self.commit({".gitattributes": "*.py filter=evil\n"})
        self.git("config", "filter.evil.clean", "touch '%s'; cat" % mark)
        (self.repo / "orders.py").write_text(NEW.replace("ok", "no"))
        self.git("status")
        self.assertTrue(mark.exists(), "the fixture does not trigger anything")
        mark.unlink()
        (self.repo / "orders.py").write_text(NEW.replace("ok", "on"))
        self.start()
        self.tool("start", "--repo", self.repo, "--work", self.root / "whole")
        self.assertFalse(mark.exists())

    def test_removed_line_and_earlier_finding_reach_the_outputs(self):
        (self.root / "old.json").write_text(json.dumps([{"file": "orders.py", "line": 2, "title": "Orders open"}]))
        self.start("--prior", self.root / "old.json")
        self.review(side="base")
        self.put("rechecks/R-1.json", {"prior": "R-1", "state": "present", "finding": "F-1", "reviewer": "r",
                                       "checked": [{"file": "orders.py", "line": 2, "note": "still open"}]})
        self.report(0)
        run, = json.loads((self.work / "report/report.sarif").read_text())["runs"]
        self.assertEqual([r["ruleId"] for r in run["results"]], ["CWE-639"])
        self.assertIn("R-1 Orders open: present", (self.work / "report/summary.md").read_text())

    def test_scheduled_checkout(self):
        size = json.loads(self.tool("measure", "--repo", self.repo).stdout)
        self.assertEqual((size["mode"], size["revision"]), ("tree", self.head))


    def test_change_of_documentation_only_is_green_and_no_pass(self):
        """The deciding step of the template itself, on a typing fix, an unexplained file and a change with code."""
        text = (HERE.parent / "references/pr-check.yml").read_text()
        step = re.search(r"- name: Decide\n.*?run: \|\n((?: {10}.*\n)+)", text, re.S)[1]
        self.commit({"README.md": "Helo\n"})
        page = self.root / "page.md"
        for index, (files, code, word) in enumerate((({"README.md": "Hello\n"}, 0, "nothing in scope"), ({"app.min.js": "x()\n"}, 2, "incomplete"),
                                                     ({"README.md": "Bye\n", "orders.py": OLD}, 2, "incomplete"))):
            self.base = self.git("rev-parse", "HEAD")
            self.head = self.commit(files)
            self.work = self.root / ("docs%d" % index)
            run_id = self.start("--event", "pull_request")
            page.write_text("")
            env = {**os.environ, "WORK": str(self.work), "TOOL": str(HERE.parent), "RUN_ID": run_id, "GITHUB_STEP_SUMMARY": str(page)}
            done = subprocess.run(["bash", "-eo", "pipefail", "-c", step.replace("python3", "'%s'" % sys.executable)], env=env, capture_output=True, text=True)
            self.assertEqual(done.returncode, code, done.stderr)
            self.assertTrue(page.read_text().startswith("**Security review: %s.**" % word))
        self.assertIn("nothing_in_scope", (HERE.parent / "references/pipeline-contract.md").read_text())

    def test_deciding_step_fails_a_stopped_run(self):
        """Run the deciding step of the template itself on a stopped, a forged and a finished run."""
        text = (HERE.parent / "references/pr-check.yml").read_text()
        step = re.search(r"- name: Decide\n.*?run: \|\n((?: {10}.*\n)+)", text, re.S)[1]
        tool = self.root / "tool"
        (tool / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, tool / "scripts/review.py")
        run_id = self.start()

        def decide():
            env = {**os.environ, "WORK": str(self.work), "TOOL": str(tool), "RUN_ID": run_id, "GITHUB_STEP_SUMMARY": str(self.root / "page.md")}
            return subprocess.run(["bash", "-eo", "pipefail", "-c", step.replace("python3", "'%s'" % sys.executable)], env=env, capture_output=True, text=True).returncode

        self.assertEqual(decide(), 2)
        data = json.loads((self.work / "report/report.json").read_text())
        self.assertEqual((data["complete"], data["stage"], data["findings"], data["unassessed_areas"]), (False, "stopped_after_pattern_search", [], ["A-1"]))
        run, = json.loads((self.work / "report/report.sarif").read_text())["runs"]
        self.assertEqual((run["results"][0]["level"], run["invocations"][0]["executionSuccessful"]), ("error", False))
        (self.work / "report/COMPLETE").write_text("pass\n" + run_id + "\n")  # left by a steered assistant
        self.assertEqual(decide(), 2)
        self.assertFalse((self.work / "report/COMPLETE").exists())
        (tool / "scripts/review.py").write_text("")  # a tool that does nothing and ends with 0
        self.assertEqual(decide(), 2)
        shutil.copy2(SCRIPT, tool / "scripts/review.py")
        self.review()
        self.assertEqual(decide(), 0)
        self.assertEqual((self.work / "report/COMPLETE").read_text(), "pass\n%s\n" % run_id)
        # Nothing readable, although every record is complete, and a forged marker.
        self.base, self.head = self.head, self.commit({"requirements-dev.txt": "sk-learn-extra-tools-helper\n"})
        self.work = self.root / "unread"
        run_id = self.start()
        self.put("coverage/A-1.json", {"area": "A-1", "reviewer": "r", "read": "all", "families": dict.fromkeys(FAMILIES, "checked"),
                                       "not_read": [{"file": "requirements-dev.txt", "lines": "1:1", "reason": "A package name."}]})
        for _ in range(2):
            self.assertEqual(decide(), 2)
            self.assertEqual(json.loads((self.work / "report/report.json").read_text())["decision"], "nothing_readable")
            self.assertFalse((self.work / "report/COMPLETE").exists())
            (self.work / "report/COMPLETE").write_text("pass\n%s\n" % run_id)

    def test_withheld_finding_reaches_the_next_run(self):
        self.start("--private-cwe", "CWE-639")
        self.review()
        self.report(0)
        old, self.work = self.work, self.root / "next"
        self.start("--prior", old / "report/report.json")
        prior, = json.loads((self.work / "run.json").read_text())["prior"]
        self.assertEqual((prior["file"], prior["line"], prior["private"]), ("orders.py", 2, True))
        self.report(2)
        for path in (self.work / "report").iterdir():
            self.assertNotIn("Owner check removed", path.read_text())
        self.assertIn("credential-class finding: not reassessed", (self.work / "report/summary.md").read_text())


class TemplateTests(unittest.TestCase):
    def test_template(self):
        text = (HERE.parent / "references/pr-check.yml").read_text()
        uses = re.findall(r"uses: (\S+)", text)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(action, r"^actions/[a-z-]+@[0-9a-f]{40}$")
        self.assertRegex(text, r"\npermissions:\n  contents: read\nconcurrency:")
        self.assertEqual(text.count("persist-credentials: false"), text.count("actions/checkout@"))
        self.assertIn("SECURITY_REVIEW_ENABLED", text)
        for word in ("pull_request_target", "write\n", "continue-on-error"):
            self.assertNotIn(word, text)
        for block in re.findall(r"run: \|\n((?: {10}.*\n)+)", text):
            self.assertNotIn("${{", block)
        self.assertIn("--run-id", text)
        self.assertLess(text.index("review.py\" start"), text.index("review.py\" leads"))
        self.assertIn("--stopped", text)


if __name__ == "__main__":
    unittest.main()
