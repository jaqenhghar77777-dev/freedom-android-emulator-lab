"""Developer checks of the actual GitHub YAML and Bash. Uses PyYAML only on the test host."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github/workflows"
SPEC = importlib.util.spec_from_file_location("publisher", ROOT / "__main__.py")
PUBLISHER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISHER)
PUBLIC = "github.repository == '" + PUBLISHER.REPO + "' && github.event.repository.private == false"

def workflow(name):
    with (WORKFLOWS / name).open() as source:
        return yaml.load(source, Loader=yaml.BaseLoader)

MAIN = workflow("finish.yml")
LANE = workflow("android-lane.yml")
COMPARE = workflow("arm-compare.yml")
JOBS = MAIN["jobs"]

class Workflow(unittest.TestCase):
    def test_only_one_fixed_public_push_starts_qualification(self):
        self.assertEqual(MAIN["on"], {"push": {"branches": ["freedom-revisions-v314"]}})
        self.assertEqual(COMPARE["on"],{"push":{"branches":[PUBLISHER.BRANCH]}})
        diagnostic=COMPARE["jobs"]["arm-boot-comparison"]
        self.assertEqual(set(COMPARE["jobs"]),{"arm-boot-comparison"})
        self.assertEqual(diagnostic["if"],PUBLIC)
        self.assertEqual(diagnostic["runs-on"],"macos-26")
        shell=[step.get("run","") for step in diagnostic["steps"]]
        self.assertIn("python3 -I -S -B ci/arm_compare.py 36",shell)
        self.assertIn("python3 -I -S -B ci/arm_compare.py 37",shell)
        self.assertFalse(any("commission.sh" in cmd or "check-android-lab" in cmd for cmd in shell))
        self.assertIn("!cancelled()",next(step["if"] for step in diagnostic["steps"] if step.get("run","").endswith("arm_compare.py 37")))
        self.assertEqual(JOBS["x86"]["if"], PUBLIC)
        self.assertEqual(JOBS["linux"]["if"], PUBLIC)
        for name in ("legacy-in-place", "android-lab"):
            self.assertIn(PUBLIC, JOBS[name]["if"])
        guard=LANE["jobs"]["collect"]["if"]
        self.assertTrue(guard.startswith(PUBLIC+" && "))
        self.assertIn("inputs.arm_runner == 'macos-26' || inputs.arm_runner == 'macos-15'",guard)

    def test_arm_collects_independent_of_x86_result(self):
        for name, abi, api in (("x86", "x86_64", "35"), ("arm64", "arm64-v8a", "37")):
            self.assertNotIn("needs",JOBS[name])
            self.assertEqual(JOBS[name]["if"],PUBLIC)
            self.assertEqual(JOBS[name]["uses"], "./.github/workflows/android-lane.yml")
            self.assertEqual(JOBS[name]["with"], dict(abi=abi, api=api))
        self.assertEqual(set(JOBS["android-lab"]["needs"]),{"x86","linux","arm64","arm-capacity","arm64-fallback","legacy-in-place"})
        capacity=JOBS["arm-capacity"]
        self.assertEqual(capacity["needs"],"arm64")
        self.assertIn("!cancelled()",capacity["if"])
        self.assertEqual(capacity["permissions"],{"contents":"read","actions":"read"})
        check=next(step for step in capacity["steps"] if step.get("id")=="decision")
        self.assertIn("$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs",check["run"])
        self.assertIn("ci/arm_boot.py retry-decision",check["run"])
        self.assertEqual(LANE["on"]["workflow_call"]["inputs"]["arm_runner"]["default"],"macos-26")
        backup=JOBS["arm64-fallback"]
        self.assertEqual(backup["needs"],"arm-capacity")
        self.assertIn("!cancelled()",backup["if"])
        self.assertIn("needs.arm-capacity.outputs.retry == 'true'",backup["if"])
        self.assertEqual(backup["uses"],JOBS["arm64"]["uses"])
        self.assertEqual(backup["with"],dict(JOBS["arm64"]["with"],arm_runner="macos-15"))

    def test_collectors_preserve_raw_bytes_and_verifier_binds_exact_artifact(self):
        collector, verifier = (LANE["jobs"][key] for key in ("collect", "verify"))
        self.assertEqual(verifier["runs-on"], "ubuntu-latest")
        self.assertEqual(verifier["needs"], "collect")
        by_id = {s["id"]: s for s in collector["steps"] if "id" in s}
        self.assertIn("always()", by_id["upload"]["if"])
        self.assertIn("run_attempt", by_id["upload"]["with"]["name"])
        self.assertEqual(by_id["upload"]["with"]["path"], "revision-android.json")
        self.assertIn("steps.upload.outputs.artifact-id", collector["outputs"]["artifact_id"])
        download = next(s for s in verifier["steps"] if s.get("uses", "").startswith("actions/download-artifact@"))
        self.assertIn("needs.collect.outputs.artifact_id", download["with"]["artifact-ids"])
        check = next(s for s in verifier["steps"] if s.get("id") == "check")
        self.assertEqual(check["env"], dict(FREEDOM_EXPECT_ABI="${{ inputs.abi }}",
                                           FREEDOM_EXPECT_API="${{ inputs.api }}",
                                           FREEDOM_EVIDENCE_SHA256="${{ needs.collect.outputs.sha256 }}"))
        self.assertIn("check-android-lab", check["run"])
        self.assertIn("lab=pass", check["run"])
        self.assertNotIn("revision=pass",check["run"])
        launch=next(step for step in collector["steps"] if step.get("uses","").startswith("reactivecircus/"))
        self.assertEqual(launch["with"]["script"],"bash ci/commission.sh collect-lab")
        self.assertEqual(launch["if"],"inputs.abi == 'x86_64'")
        arm=next(step for step in collector["steps"] if "ci/arm_boot.py" in step.get("run",""))
        self.assertEqual(arm["if"],"inputs.abi == 'arm64-v8a'")
        self.assertIn('system-images;android-$IMAGE_API;$IMAGE_TAG;arm64-v8a',arm["run"])
        diagnostics=next(step for step in collector["steps"] if step.get("with",{}).get("path")=="arm-boot-diagnostics/")
        self.assertIn("always()",diagnostics["if"])
        self.assertEqual(collector["outputs"]["artifact_id"],"${{ steps.upload.outputs.artifact-id }}")

    def test_actions_are_pinned_and_bash_steps_parse(self):
        for config in (MAIN, LANE, COMPARE):
            self.assertEqual(config["permissions"], {"contents": "read"})
            for job in config["jobs"].values():
                self.assertNotIn("continue-on-error", job)
                for step in job.get("steps", []):
                    self.assertNotIn("continue-on-error", step)
                    if "uses" in step:
                        self.assertRegex(step["uses"], r"^[A-Za-z0-9_-]+/[A-Za-z0-9_-]+@[0-9a-f]{40}$")
                        if step["uses"].startswith("actions/checkout@"):
                            self.assertEqual(step["with"], {"ref": "${{ github.sha }}", "persist-credentials": "false"})
                    if "run" in step:
                        subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)

    def verdict(self, changes):
        step = JOBS["android-lab"]["steps"][0]
        env = dict(PATH=os.defpath, GITHUB_SHA="a"*40, LINUX="success", X86="success", ARM="success",
                   X86_VERDICT="pass", ARM_VERDICT="pass", LEGACY="failure", LINUX_SHA="1"*64, X86_SHA="2"*64, ARM_SHA="3"*64,
                   ARM_FALLBACK="skipped",ARM_FALLBACK_VERDICT="",ARM_FALLBACK_SHA="",ARM_RETRY_ELIGIBLE="")
        env.update(changes)
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary"
            proc = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=tmp,
                                  env=dict(env, GITHUB_STEP_SUMMARY=str(summary)), capture_output=True, timeout=5)
            output = summary.read_text()
            self.assertIn("Commit " + env["GITHUB_SHA"], output)
            self.assertIn("| Legacy in-place, x86 | " + env["LEGACY"], output)
            self.assertIn("Physical phone commissioning: HOLD.",output)
            return proc.returncode

    def test_legacy_failure_has_an_independent_verdict(self):
        self.assertEqual(self.verdict({}), 0)
        fallback=dict(ARM="cancelled",ARM_VERDICT="",ARM_SHA="",ARM_FALLBACK="success",
                      ARM_FALLBACK_VERDICT="pass",ARM_FALLBACK_SHA="4"*64,ARM_RETRY_ELIGIBLE="true")
        self.assertEqual(self.verdict(fallback),0)
        for change in (dict(ARM_FALLBACK_SHA=""),dict(ARM_RETRY_ELIGIBLE="false"),dict(X86_VERDICT="fail"),
                       dict(ARM_FALLBACK_VERDICT="fail"),dict(ARM_FALLBACK="failure")):
            self.assertNotEqual(self.verdict(dict(fallback,**change)),0)

    def test_missing_native_result_or_digest_holds_lab(self):
        for change in (dict(LINUX="failure"), dict(X86="failure", ARM="skipped"), dict(ARM="failure"),
                       dict(ARM_VERDICT=""), dict(X86_VERDICT=""), dict(LINUX_SHA=""), dict(X86_SHA="wrong"), dict(ARM_SHA="")):
            with self.subTest(change=change):
                self.assertNotEqual(self.verdict(change), 0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
