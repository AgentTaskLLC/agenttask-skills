"""Exercise the actual decision step on synthetic workflow artifacts, offline."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

SKILL = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("bash"), "the example workflow needs bash")
class PipelineToolingTests(unittest.TestCase):
    def test_decision_step_requires_success_and_checks_the_files(self):
        text = (SKILL / "references/pr-check.yml").read_text()
        step = re.search(r"- name: Decide\n.*?run: \|\n((?: {10}.*\n)+)", text, re.S)[1]
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        repo, work = root / "checkout", root / "work"
        repo.mkdir()
        (repo / "sample").write_text("sample\n")
        opened = subprocess.run([sys.executable, "-IB", SKILL / "scripts/review.py", "start",
                                 "--event", "schedule", "--folder-only", "--repo", repo, "--work", work,
                                 "--effort", "quick", "--public"], capture_output=True, text=True, check=True)
        run_id = json.loads(opened.stdout)["run_id"]

        def decide(outcome="success", expected=2):
            env = dict(os.environ, WORK=str(work), TOOL=str(SKILL), RUN_ID=run_id, REVIEW_OUTCOME=outcome,
                       GITHUB_STEP_SUMMARY=str(root / "summary"))
            result = subprocess.run(["bash", "-eo", "pipefail", "-c", step.replace("python3", "'%s'" % sys.executable)],
                                    timeout=30, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)
            return json.loads((work / "report/report.json").read_text())

        self.assertEqual(decide()["stage"], "stopped_after_measurement")
        # These fixtures test the report consumer only.
        example = (SKILL / "references/records.md").read_text().split("## coverage/A-1.json")[1]
        families = json.loads(example.split("```json")[1].split("```")[0])["families"]
        record = dict(area="A-1", reviewer="fixture", read="all", families=dict.fromkeys(families, "not_applicable"))
        (work / "coverage/one.json").write_text(json.dumps(record))
        (work / "leads.json").write_text("[]")
        self.assertEqual(decide(expected=0)["decision"], "pass")
        self.assertEqual(decide("failure")["decision"], "incomplete")
        self.assertFalse((work / "report/COMPLETE").exists())
