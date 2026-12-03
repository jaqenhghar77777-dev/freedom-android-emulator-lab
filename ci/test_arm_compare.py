"""Diagnostic controls for the fresh AVD, exit evidence and comparison scope."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parent))
import arm_boot as arm
import arm_compare as compare


class ArmCompare(unittest.TestCase):
    def avd(self, root, api, target, image=None):
        avd=root/"freedom-arm.avd"
        avd.mkdir()
        image=image or compare.IMAGES[api]
        (avd/"config.ini").write_text(f"image.sysdir.1=system-images/android-{image}/google_apis/arm64-v8a/\n"
                                     "abi.type=arm64-v8a\nhw.ramSize=2048\nhw.cpu.ncore=3\nunrelated=keep\n")
        (root/"freedom-arm.ini").write_text(f"path={avd}\ntarget={target}\n")
        return avd

    def test_avd_normalization_proves_selected_image_and_records_prior_values(self):
        for api,target in ((36,"android-36"),(37,"android-37.0"),(37,"android-0")):
            with self.subTest(api=api,target=target),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);avd=self.avd(root,api,target)
                observed=compare.avd_configuration(root,api)
                self.assertEqual(observed["generated_ram"],"2048")
                self.assertEqual(observed["generated_target"],target)
                self.assertEqual(observed["config"]["hw.ramSize"],"4096")
                self.assertEqual(observed["config"]["hw.cpu.ncore"],"2")
                expected="android-37" if target=="android-0" else target
                self.assertEqual(observed["target"],expected)
                self.assertEqual(compare.properties(avd/"config.ini")["unrelated"],"keep")

    def test_foreign_or_ambiguous_avd_never_launches(self):
        for api,target,image in ((36,"android-0","36"),(37,"android-0","36"),(37,"android-99","37.0")):
            with self.subTest(api=api,target=target,image=image),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);self.avd(root,api,target,image)
                with self.assertRaises(arm.Hold):compare.avd_configuration(root,api)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);avd=self.avd(root,37,"android-37")
            with (avd/"config.ini").open("a") as f:f.write("image.sysdir.1=duplicate\n")
            with self.assertRaisesRegex(arm.Hold,"duplicate_avd_property"):
                compare.avd_configuration(root,37)

    def test_reports_actual_runtime_exit_and_signal(self):
        commands=(("raise SystemExit(17)",{"returncode":17,"exit_code":17}),
                  ("import os, signal; os.kill(os.getpid(), signal.SIGTERM)",
                   {"returncode":-signal.SIGTERM,"signal":signal.SIGTERM,"signal_name":"SIGTERM"}))
        for script,expected in commands:
            with self.subTest(expected=expected):
                proc=subprocess.run([sys.executable,"-I","-S","-c",script],timeout=8)
                self.assertEqual(compare.child_exit(proc.returncode),expected)
        self.assertIsNone(compare.child_exit(None))
        outcome={"status":"BOOTED"}
        compare.record_pre_cleanup(outcome,None,17)
        self.assertEqual(outcome["status"],"BLOCKED")
        self.assertTrue(outcome["framework_was_ready"])
        self.assertEqual(outcome["exit_before_cleanup"]["exit_code"],17)

    def test_launcher_persists_real_child_exit_before_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            sdk=root/"sdk";sdk.mkdir()
            runner=root/"runner";runner.mkdir()
            manager=sdk/"tools/bin/sdkmanager";manager.parent.mkdir(parents=True)
            (manager.parent.parent/"source.properties").write_text("Pkg.Revision=20\n")
            image=sdk/"system-images/android-37.0/google_apis/arm64-v8a";image.mkdir(parents=True)
            (image/"source.properties").write_text("Pkg.Revision=5\n")
            emulator=sdk/"emulator/emulator";emulator.parent.mkdir()
            emulator.write_text("#!/bin/sh\nprintf 'FATAL synthetic startup stop\\n'\nexit 17\n")
            emulator.chmod(0o700)
            def setup(args,env,*_args):
                if "create" in args:self.avd(Path(env["ANDROID_AVD_HOME"]),37,"android-37")
                return subprocess.CompletedProcess(args,0,"","")
            def capture(args,env,timeout=12):
                output="List of devices attached\n\n" if args[-1]=="devices" else ""
                return subprocess.CompletedProcess(args,0,output,"")
            def early_exit(_adb,poll,report,**kw):
                for _ in range(1000):
                    if poll() is not None:raise arm.Hold("emulator_process_exited_before_boot")
                    subprocess.run(["/bin/true"],check=True)
                self.fail("synthetic emulator failed to exit")
            env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":arm.REPO,"RUNNER_ARCH":"ARM64","RUNNER_OS":"macOS",
                 "ANDROID_HOME":str(sdk),"RUNNER_TEMP":str(runner)}
            with (mock.patch.dict(os.environ,env),mock.patch.object(arm,"ROOT",root),
                  mock.patch.object(compare.platform,"machine",return_value="arm64"),
                  mock.patch.object(compare,"find_sdk_tool",return_value=manager),
                  mock.patch.object(compare,"run_install",side_effect=setup),
                  mock.patch.object(arm,"capture",side_effect=capture),
                  mock.patch.object(arm,"await_boot",side_effect=early_exit),
                  mock.patch.object(compare,"host_crashes",return_value=[]),
                  mock.patch.object(compare.time,"sleep"),mock.patch.object(compare.signal,"signal")):
                self.assertEqual(compare.main(37),2)
            folder=root/compare.DIAG/"37"
            verdict=json.loads((folder/"outcome.json").read_bytes())
            self.assertEqual(verdict["scope"],"boot-diagnostic-only")
            self.assertEqual(verdict["exit_before_cleanup"],{"returncode":17,"exit_code":17})
            self.assertEqual(verdict["exit_origin"],"observed_before_cleanup")
            self.assertEqual(verdict["status"],"BLOCKED")
            self.assertIn("FATAL synthetic startup stop",(folder/"emulator-tail.txt").read_text())

    def test_cleanup_reaches_helper_after_emulator_launcher_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            ready=Path(tmp)/"ready"
            stopped=Path(tmp)/"stopped"
            script="""import os, signal, sys
from pathlib import Path
if os.fork():
    sys.exit(17)
def stop(*_):
    Path(sys.argv[2]).write_text("terminated")
    sys.exit(0)
signal.signal(signal.SIGTERM,stop)
Path(sys.argv[1]).write_text("ready")
signal.pause()
"""
            proc=subprocess.Popen([sys.executable,"-I","-S","-c",script,str(ready),str(stopped)],start_new_session=True)
            try:
                self.assertEqual(proc.wait(timeout=4),17)
                end=time.monotonic()+3
                while not ready.exists() and time.monotonic()<end:time.sleep(0.02)
                self.assertTrue(ready.exists())
                compare.cleanup_group(proc)
                self.assertEqual(stopped.read_text(),"terminated")
            finally:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass

    def test_host_crash_excerpt_matches_emulator_process_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/"qemu-system-aarch64-test.ips"
            payload=dict(procName="qemu-system-aarch64",pid=12,parentPid=11,
                         exception={"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","rawCodes":[123]},
                         termination={"namespace":"SIGNAL","code":11},user_path="/private/irrelevant")
            path.write_text("{}\n"+json.dumps(payload))
            matched=compare.host_crashes([root],11,0)
            self.assertEqual(len(matched),1)
            self.assertEqual(matched[0]["exception"],dict(signal="SIGSEGV",type="EXC_BAD_ACCESS"))
            self.assertNotIn("user_path",matched[0])
            self.assertEqual(compare.host_crashes([root],99,0),[])
            path.write_text("{}\n"+json.dumps(dict(payload,procName="unrelated")))
            self.assertEqual(compare.host_crashes([root],11,0),[])

    def test_a_watchdog_restart_and_wrong_abi_do_not_prove_readiness(self):
        proc=mock.Mock();proc.poll.return_value=None
        do=lambda lines:mock.Mock(side_effect=[subprocess.CompletedProcess([],0,value) for value in lines])
        ready=["1","arm64-v8a","37","2000","918","918","1"]
        self.assertEqual(compare.stable_guest(do(ready),proc,37,pause=lambda _:None),"918")
        with self.assertRaisesRegex(arm.Hold,"not_stable"):
            compare.stable_guest(do(["1","arm64-v8a","37","2000","918","919","1"]),proc,37,pause=lambda _:None)
        with self.assertRaisesRegex(arm.Hold,"unexpected_runtime_identity"):
            compare.stable_guest(do(["1","x86_64"]),proc,37,pause=lambda _:None)

    def test_comparison_is_never_qualification_and_exposes_profile_drift(self):
        same=dict(backend="hvf",emulator_options=["-accel","on"],sdk_versions={"emulator":{"stdout":"37.3.10"},"cmdline_tools":"19"},
                  avd={"config":{"hw.ramSize":"4096","hw.cpu.ncore":"2","hw.lcd.width":"480","hw.lcd.height":"800","hw.lcd.density":"200"}})
        comparison=compare.comparison(dict(same,status="BOOTED"),dict(same,status="BLOCKED"))
        self.assertEqual(comparison,dict(scope="boot-diagnostic-only",requested_profiles_matched=True,api36="BOOTED",
                                         api37="BLOCKED",phone_commissioning="HOLD",effective_display_cpu_ram_matched=None))
        self.assertFalse(compare.comparison(same,dict(same,backend="tcg"))["requested_profiles_matched"])
        self.assertFalse(compare.comparison({},same)["requested_profiles_matched"])
        effective=same["avd"]["config"]
        ram_drift=dict(effective,**{"hw.ramSize":"2048"})
        self.assertFalse(compare.comparison(dict(same,effective_avd=effective),
                          dict(same,effective_avd=ram_drift))["effective_display_cpu_ram_matched"])
        self.assertTrue(compare.comparison(dict(same,effective_avd=effective),
                         dict(same,effective_avd=effective))["effective_display_cpu_ram_matched"])


if __name__=="__main__":
    unittest.main(verbosity=2)
