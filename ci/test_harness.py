"""Host checks for device selection, foreground gating and independent phase reporting."""
import json
import contextlib
import io
from unittest import mock
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import android_host as host
import native_phase as app
import reboot_probe

class Harness(unittest.TestCase):
    def test_single_emulator(self):
        self.assertEqual(host.serial_from("List of devices attached\nemulator-5554\tdevice\n"),"emulator-5554")
    def test_no_phone_offline_or_second_device(self):
        for rows in ("","SM1234 device","emulator-5554 offline","emulator-1234 device\nSM1234 device"):
            with self.subTest(rows=rows),self.assertRaises(RuntimeError):host.serial_from("List of devices attached\n"+rows)
    def test_only_focused_termux_terminal(self):
        self.assertTrue(host.focus("mCurrentFocus=Window{de62e u0 com.termux/com.termux.app.TermuxActivity}"))
        self.assertTrue(host.focus("mCurrentFocus=Window{de62e u0 com.termux/.app.TermuxActivity}"))
        self.assertFalse(host.focus("mFocusedApp=ActivityRecord{u0 com.termux/.app.TermuxActivity}"))
        self.assertFalse(host.focus("mCurrentFocus=Window{de62e u0 com.android.settings/.MainActivity}"))
    def test_dismiss_only_recognized_legacy_notice(self):
        raw=b'<?xml version="1.0"?><hierarchy><node text="This app was built for an older version of Android."/><node package="android" resource-id="android:id/button1" text="OK" bounds="[1,2][9,10]"/></hierarchy>'
        self.assertEqual(host.safe_dialog(raw),("5","6"))
        self.assertIsNone(host.safe_dialog(raw.replace(b"older version",b"new version")))
        self.assertIsNone(host.safe_dialog(raw.replace(b'package="android"',b'package="other"')))
    def identity(self):return dict(emulator=True,abi="x86_64",uname="x86_64",api="35",domain="untrusted_app_25")
    def record(self):
        return dict(phase="app-pre",session="a"*32,identity=self.identity(),passed=True,
                    steps={name:{"passed":True} for name in app.STEPS["pre"]})
    def test_complete_actual_domain_record(self):
        r=self.record();self.assertEqual(host.read_phase(json.dumps(r).encode(),"app-pre","a"*32),r)
    def test_wrong_process_domain(self):
        for domain in ("runas_app","shell","untrusted_app_extra","isolated_app"):
            with self.subTest(domain=domain),self.assertRaises(app.fs.Stop):app.check_domain("app",dict(self.identity(),domain=domain))
    def test_non_emulator_and_cross_arch(self):
        for d in (dict(emulator=False),dict(uname="aarch64"),dict(abi="other")):
            with self.assertRaises(app.fs.Stop):app.check_domain("app",dict(self.identity(),**d))
    def test_stale_nonce_or_wrong_phase(self):
        for name,nonce in (("runas-pre","a"*32),("app-pre","b"*32)):
            with self.assertRaises(RuntimeError):host.read_phase(json.dumps(self.record()).encode(),name,nonce)
    def test_incomplete_or_false_green(self):
        for mutate in (lambda r:r["steps"].pop("trace"),lambda r:r["steps"]["trace"].update(passed=False)):
            r=self.record();mutate(r)
            with self.assertRaises(RuntimeError):host.read_phase(json.dumps(r).encode(),"app-pre","a"*32)
    def test_blocked_check_does_not_hide_later_work(self):
        done=[]
        def run(step):
            done.append(step)
            if step=="suite":raise app.fs.Stop("required hard-link fixture unavailable")
            return {"passed":True}
        r=app.evaluate("pre",run)
        self.assertEqual(done,list(app.STEPS["pre"]));self.assertFalse(r["suite"]["passed"])
        self.assertTrue(r["demo"]["passed"] and r["trace"]["passed"] and r["prepare"]["passed"])
    def test_only_attributable_enforced_denial(self):
        probe=dict(ino=123,source="freedom-fixture",alias="freedom-fixture-other",file_label="u:object_r:app_data_file:s0")
        line='avc: denied { link } name="freedom-fixture" ino=123 scontext=u:r:runas_app:s0 tcontext=u:object_r:app_data_file:s0 tclass=file permissive=0'
        self.assertIsNotNone(host.matching_denial([line],probe,"runas_app"))
        for altered in ("ino=123","name=\"freedom-fixture\"","tclass=file","{ link }","permissive=0","scontext=u:r:runas_app:s0","tcontext=u:object_r:app_data_file:s0"):
            self.assertIsNone(host.matching_denial([line.replace(altered,"ignored")],probe,"runas_app"))
    def test_runas_failure_still_runs_app_and_reboots(self):
        device=mock.Mock()
        def sample(name,nonce):
            lane,stage=name.split("-")
            if name=="runas-pre":raise RuntimeError("denied synthetic fixture")
            values={key:{"passed":True} for key in app.STEPS[stage]}
            if stage=="post":values["commission"]["attestation"]={"domain":lane}
            return dict(phase=name,session=nonce,identity=self.identity(),passed=True,steps=values)
        device.run.side_effect=sample;device.adb.return_value.stdout=b""
        log=io.StringIO()
        with mock.patch.object(host,"Emulator",return_value=device),mock.patch.object(sys,"argv",["ci/android_host.py","stage-b-record"]),mock.patch.object(Path,"read_bytes",return_value=b""),contextlib.redirect_stdout(log):
            self.assertEqual(host.main(),1)
        self.assertEqual([c.args[0] for c in device.run.call_args_list],list(host.PHASES))
        device.reboot.assert_called_once();self.assertNotIn("FREEDOM_COMMISSION_APP ",log.getvalue())
    def test_generated_terminal_files_have_fixed_entries_and_valid_shell(self):
        device=mock.Mock()
        host.Emulator.stage(device,"a"*32,b"fixture")
        scripts=[c.kwargs["data"] for c in device.adb.call_args_list if b"#!/data/data/com.termux/files/usr/bin/sh" in c.kwargs["data"]]
        wrappers=[s for s in scripts if b"/ci/native_phase.py " in s and s.startswith(b"#!")]
        self.assertEqual(len(wrappers),len(host.PHASES))
        for code,name in zip(wrappers,host.PHASES):
            self.assertIn(b"/ci/native_phase.py "+name.encode()+b" >",code)
            self.assertEqual(subprocess.run(["sh","-n"],input=code).returncode,0)
    def test_recovery_evidence_survives_kernel_id_denial(self):
        class Crash(BaseException):pass
        def interrupted(where):
            if where=="edit":raise Crash()
        with tempfile.TemporaryDirectory() as t,contextlib.redirect_stdout(io.StringIO()):
            root=Path(t);w=reboot_probe.w;fs=reboot_probe.fs
            pre=dict(build=w.build(),boot=None,boot_error="kernel_boot_id_errno_13")
            with fs.root(root) as base:
                for tid in (reboot_probe.DONE,reboot_probe.PART):
                    w.seed(base,tid,fs.wire(w.envelope(tid)))
                    with fs.locked(base,tid) as j:
                        reboot_probe.lab.fixture_approval(j,tid);reboot_probe.lab.answer(j,tid)
                        if tid==reboot_probe.DONE:pre["seal"]=fs.sha(w.run(j,tid))
                        else:
                            with self.assertRaises(Crash):w.run(j,tid,interrupted)
                        pre[tid]=reboot_probe.objects(j)
                fs.atomic_new(base,"pre.json",fs.wire(pre))
            with mock.patch.object(reboot_probe,"recovery_root",return_value=root),mock.patch.object(reboot_probe,"boot",return_value=(None,"kernel_boot_id_errno_13")),mock.patch.object(w,"verify",side_effect=AssertionError("re-execution")):
                obs=reboot_probe.verify(strict=False)
                self.assertTrue(obs["same_seal"] and obs["same_inodes_and_hashes"])
                self.assertFalse(obs["distinct_kernel_boot_ids"]);self.assertEqual(obs["partial_outcome"],"OUTCOME_UNKNOWN")
                with self.assertRaisesRegex(fs.Stop,"distinct_android_kernel"):reboot_probe.verify()
if __name__=="__main__":unittest.main(verbosity=2)
