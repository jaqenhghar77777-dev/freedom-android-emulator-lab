"""Host checks for device selection, foreground gating and independent phase reporting."""
import json
import contextlib
import io
import os
from unittest import mock
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import android_host as host
import arm_boot
import native_phase as app
import reboot_probe

class Harness(unittest.TestCase):
    def test_arm_acceleration_requires_successful_hvf_probe(self):
        good="accel:\n0\nHypervisor.Framework OS X Version 26.0\naccel\n"
        self.assertTrue(arm_boot.hypervisor(subprocess.CompletedProcess([],0,good)))
        for code,output in ((1,good),(0,good.replace("\n0\n","\n35\n")),
                            (0,good.replace("Hypervisor.Framework","KVM")), (0,""),(0,good+"noise")):
            self.assertFalse(arm_boot.hypervisor(subprocess.CompletedProcess([],code,output)))
        options=arm_boot.boot_options("on")
        self.assertEqual(options[:6],["-port","5554","-avd","freedom-arm","-accel","on"])
        self.assertIn("-no-snapshot",options)
        self.assertIn("-show-kernel",options)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"config.ini"
            path.write_text("image.sysdir.1=official\nhw.lcd.width = 1080\nskin.path=old\n")
            arm_boot.configure_display(path)
            value=path.read_text()
            self.assertIn("image.sysdir.1=official\n",value)
            self.assertNotIn("1080",value)
            self.assertIn("hw.lcd.width=480\nhw.lcd.height=800\nhw.lcd.density=200\n",value)

    def test_arm_adbd_is_not_framework_boot(self):
        clock=[0]
        evidence=[]
        def adb(*args,timeout):
            self.assertGreater(timeout,0)
            if args==("get-state",):
                return subprocess.CompletedProcess([],0,"device\n")
            values={"sys.boot_completed":"1\n","package":"Service package: not found\n","window":"Service window: found\n"}
            return subprocess.CompletedProcess([],0,values[args[-1]])
        with self.assertRaisesRegex(arm_boot.Hold,"boot_deadline_exceeded"):
            arm_boot.await_boot(adb,lambda:None,evidence.append,seconds=9,now=lambda:clock[0],
                                pause=lambda n:clock.__setitem__(0,clock[0]+n))
        self.assertEqual(clock[0],9)
        self.assertEqual(evidence,[dict(transport="device",boot_completed="1",package="Service package: not found",
                                        window="Service window: found",elapsed_seconds=0)])

    def test_arm_command_time_consumes_boot_budget(self):
        clock=[0]
        calls=[]
        def adb(*args,timeout):
            calls.append(timeout)
            clock[0]+=timeout
            raise subprocess.TimeoutExpired(args,timeout)
        with self.assertRaisesRegex(arm_boot.Hold,"boot_deadline_exceeded"):
            arm_boot.await_boot(adb,lambda:None,lambda _row:None,seconds=10,now=lambda:clock[0],
                                pause=lambda n:clock.__setitem__(0,clock[0]+n))
        self.assertEqual(calls,[6,1])
        self.assertEqual(clock[0],10)

    def test_arm_process_exit_stops_before_adb(self):
        adb=mock.Mock()
        with self.assertRaisesRegex(arm_boot.Hold,"emulator_process_exited"):
            arm_boot.await_boot(adb,lambda:1,mock.Mock(),seconds=9)
        adb.assert_not_called()

    def test_arm_boot_requires_both_framework_services_and_reports_transition(self):
        clock=[0]
        data=[]
        def adb(*args,timeout):
            if args==("get-state",):
                return subprocess.CompletedProcess([],0,"offline" if clock[0]==0 else "device")
            values={"sys.boot_completed":"1","package":"Service package: found","window":"Service window: found"}
            return subprocess.CompletedProcess([],0,values[args[-1]])
        arm_boot.await_boot(adb,lambda:None,data.append,seconds=9,now=lambda:clock[0],
                            pause=lambda n:clock.__setitem__(0,clock[0]+n))
        self.assertEqual([x["transport"] for x in data],["offline","device"])
        self.assertEqual(clock[0],3)

    def test_arm_target_checks_refuse_physical_x86_old_api_and_permissive_guests(self):
        values=["1","arm64-v8a","37","2000","Enforcing"]
        def process(values):
            return mock.Mock(side_effect=[subprocess.CompletedProcess([],0,value) for value in values])
        arm_boot.confirm_target(process(values))
        for index,bad in enumerate(("0","x86_64","35","0","Permissive")):
            results=values[:];results[index]=bad
            with self.subTest(bad=bad),self.assertRaisesRegex(arm_boot.Hold,"unverified_android_target"):
                arm_boot.confirm_target(process(results))

    def test_arm_diagnostic_output_filters_unneeded_and_key_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"boot.log"
            path.write_text("x"*40000+"\nignored detail\ninit: stage2\nzygote: adb pubkey test-data\nTCG started\n")
            self.assertEqual(arm_boot.safe_tail(path),"init: stage2\nTCG started")
        adb=mock.Mock(side_effect=[subprocess.CompletedProcess([],0,"1"),
                                  subprocess.CompletedProcess([],0,"boot_progress_start\ncredential discarded\n")])
        self.assertEqual(arm_boot.guest_excerpt(adb),"boot_progress_start")
        unrelated=mock.Mock(return_value=subprocess.CompletedProcess([],0,"0"))
        self.assertEqual(arm_boot.guest_excerpt(unrelated),"")
        unrelated.assert_called_once()

    def test_sdk_catalog_selects_native_stable_api37(self):
        catalog="platforms;android-37 | stable platform\nsystem-images;android-37.0;google_apis_ps16k;arm64-v8a | stable image\n"
        record=host.arm_packages(catalog)
        self.assertEqual(record,dict(platform="37",image_api="37.0",tag="google_apis_ps16k"))
        current=catalog.replace("37.0","37.2").replace("platforms;android-37 ","platforms;android-37.2 ")
        self.assertEqual(host.arm_packages(current),dict(platform="37.2",image_api="37.2",tag="google_apis_ps16k"))
    def test_sdk_catalog_rejects_wrong_api_abi_and_prefix_matches(self):
        for image in ("system-images;android-36;google_apis;arm64-v8a","system-images;android-37;google_apis;x86_64",
                      "system-images;android-37;google_apis;arm64-v8a-suffix","system-images;android-37;unregistered;arm64-v8a"):
            with self.subTest(image=image),self.assertRaises(RuntimeError):
                host.arm_packages("platforms;android-37 | platform\n"+image+" | image")
    def test_sdk_catalog_requires_one_of_the_api37_platforms(self):
        with self.assertRaises(RuntimeError):
            host.arm_packages("platforms;android-36 | p\nsystem-images;android-37;google_apis;arm64-v8a | v")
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
        duplicate="mCurrentFocus=Window{de62e u0 com.termux/.app.TermuxActivity}"
        self.assertFalse(host.focus(duplicate+"\n"+duplicate))
    notice=b'''<?xml version="1.0"?><hierarchy><node package="android">
        <node package="android" resource-id="android:id/alertTitle" text="Termux"/>
        <node package="android" resource-id="android:id/message" text="NOTICE_TEXT"/>
        <node package="android" resource-id="android:id/button1" text="OK" bounds="[1,2][9,10]" enabled="true" clickable="true"/>
        </node></hierarchy>'''.replace(b"NOTICE_TEXT",getattr(host,"SDK_NOTICE","fixture").encode())
    def test_dismiss_only_recognized_legacy_notice(self):
        raw=self.notice
        self.assertEqual(host.safe_dialog(raw),("5","6"))
        self.assertIsNone(host.safe_dialog(raw.replace(b"older version",b"new version")))
        self.assertIsNone(host.safe_dialog(raw.replace(b'package="android"',b'package="other"')))
        self.assertIsNone(host.safe_dialog(raw.replace(b'Termux',b'Settings')))
        self.assertIsNone(host.safe_dialog(raw.replace(b'clickable="true"',b'clickable="false"')))
        self.assertIsNone(host.safe_dialog(raw.replace(b'</node>',b'')))
        self.assertIsNone(host.safe_dialog(raw.replace(b'Android.',b'AndroidExperimental.')))
        self.assertIsNone(host.safe_dialog(raw.replace(b'</hierarchy>',b'<node package="android"/></hierarchy>')))
        self.assertIsNone(host.safe_dialog(raw.replace(b'</node>',b'<node package="android" resource-id="android:id/alertTitle" text="Other"/></node>')))

    def test_focus_wakes_and_relaunches_termux_without_entering_text(self):
        terminal=b"mCurrentFocus=Window{de62e u0 com.termux/.app.TermuxActivity}"
        launches=0
        awake=False
        def shell(*args,**kwargs):
            nonlocal launches,awake
            if args==("input","keyevent","KEYCODE_WAKEUP"):awake=True
            if args==("am","start","-W","-n",host.ACT):launches+=1
            current=terminal if awake and launches>=2 else b"mCurrentFocus=Window{ab12 u0 NotificationShade}"
            return subprocess.CompletedProcess([],0,current)
        device=object.__new__(host.Emulator)
        device.shell=mock.Mock(side_effect=shell)
        with mock.patch.object(host.time,"sleep"):
            self.assertEqual(device.foreground(),("de62e","com.termux/.app.TermuxActivity"))
        calls=[c.args for c in device.shell.call_args_list]
        self.assertEqual(calls.count(("am","start","-W","-n",host.ACT)),2)
        self.assertEqual(calls.count(("wm","dismiss-keyguard")),2)
        self.assertFalse(any(c[:2] in (("input","tap"),("input","text")) for c in calls))

    def test_focus_taps_only_a_verified_unchanged_system_notice(self):
        reply=mock.Mock(stdout=self.notice,returncode=0)
        target="mCurrentFocus=Window{de62e u0 com.termux/.app.TermuxActivity}"
        blocked="mCurrentFocus=Window{123 u0 DeprecatedTargetSdkVersionDialog}"
        for after, tap in ((blocked,True),(target,False)):
            device=mock.Mock()
            device.window_dump.side_effect=[blocked,after,target]
            device.shell.return_value=reply
            with self.subTest(tap=tap),mock.patch.object(host.time,"sleep"):
                self.assertEqual(host.Emulator.foreground(device),("de62e","com.termux/.app.TermuxActivity"))
                calls=[c.args for c in device.shell.call_args_list]
                self.assertEqual(("input","tap","5","6") in calls,tap)

    def test_app_phase_rechecks_same_focused_window_before_both_input_events(self):
        terminal="mCurrentFocus=Window{de62e u0 com.termux/.app.TermuxActivity}"
        different=terminal.replace("de62e","fe62e")
        for before,after,text_sent,enter_sent in ((terminal,terminal,True,True),
                                                  (different,terminal,False,False),
                                                  (terminal,different,True,False)):
            device=mock.Mock()
            device.foreground.return_value=("de62e","com.termux/.app.TermuxActivity")
            device.window_dump.side_effect=[before,after]
            with self.subTest(before=before,after=after):
                if enter_sent:host.Emulator.send_phase_input(device,"app-pre")
                else:
                    with self.assertRaisesRegex(RuntimeError,"focus_changed_before"):
                        host.Emulator.send_phase_input(device,"app-pre")
                calls=[c.args for c in device.shell.call_args_list]
                self.assertEqual(("input","text","sh%s"+host.D+"/start-app-pre") in calls,text_sent)
                self.assertEqual(("input","keyevent","66") in calls,enter_sent)
        device=mock.Mock()
        with self.assertRaisesRegex(RuntimeError,"unregistered_app_phase"):
            host.Emulator.send_phase_input(device,"runas-pre")
        device.foreground.assert_not_called()

    def test_arm_alternate_requires_same_attempt_primary_cancelled_before_assignment(self):
        archived=host.KIT/"evidence/v313-ci/arm-queue.json"
        original=json.loads(archived.read_bytes())
        primary=original["jobs"][0]
        run=47084743423
        head="73d39db7811282cae688214458c11e1c5cc3dd51"
        self.assertTrue(arm_boot.unassigned_primary(original,run,1,head))
        for change in ({"steps":[{"name":"Set up job"}]},{"runner_id":1},{"runner_name":"assigned"},
                       {"head_sha":"b"*40},{"run_id":24},{"labels":["macos-15"]},{"conclusion":"failure"},
                       {"status":"queued"},{"runner_id":False},{"steps":None},{"run_attempt":99}):
            with self.subTest(change=change):
                self.assertFalse(arm_boot.unassigned_primary({"jobs":[dict(primary,**change)]},run,1,head))
        self.assertFalse(arm_boot.unassigned_primary({"jobs":[primary,primary]},run,1,head))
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
    def check_lost_reboot(self, failure, filename):
        import revision_release as release
        device=mock.Mock()
        def sample(name,nonce):
            record=self.record()
            record.update(phase=name,session=nonce)
            record["identity"]["domain"]="runas_app" if name=="runas-pre" else "untrusted_app_27"
            return record
        device.run.side_effect=sample
        device.adb.return_value.stdout=b""
        device.reboot.side_effect=failure
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            previous=Path.cwd()
            os.chdir(tmp)
            stack.callback(os.chdir,previous)
            Path("stage-b-record").write_bytes(b"")
            stack.enter_context(mock.patch.object(host,"Emulator",return_value=device))
            stack.enter_context(mock.patch.object(sys,"argv",["ci/android_host.py","stage-b-record"]))
            stack.enter_context(mock.patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_SHA":"b"*40}))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            if isinstance(failure,SystemExit):
                with self.assertRaises(SystemExit):host.main(save_raw=True)
            else:
                self.assertEqual(host.main(save_raw=True),1)
            dossier=json.loads(Path(filename).read_bytes())
            self.assertEqual(set(dossier["phases"]),{"runas-pre","app-pre"})
            self.assertEqual(dossier["host_boot"],{})
            self.assertIn("reboot",dossier["phase_errors"])
            if isinstance(failure,RuntimeError):
                self.assertIn("reconnect timeout",dossier["phase_errors"]["reboot"])
            with self.assertRaisesRegex(app.fs.Stop,"missing_physical_boot_or_phase"):
                release.check_android(dossier)
        device.reboot.assert_called_once()
        self.assertEqual([c.args[0] for c in device.run.call_args_list],["runas-pre","app-pre"])
    def test_failed_reboot_retains_observations_and_stops(self):
        self.check_lost_reboot(RuntimeError("fixture reconnect timeout"),"revision-android.json")
    def test_abrupt_exit_during_reboot_preserves_preboot_checkpoint(self):
        self.check_lost_reboot(SystemExit(73),"revision-android.preboot.json")
    def test_failed_final_write_never_publishes_partial_dossier(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"revision-android.json"
            checkpoint=target.with_name("revision-android.preboot.json")
            checkpoint.write_bytes(b"retained")
            with mock.patch.object(os,"fsync",side_effect=OSError("fixture sync failure")),self.assertRaises(OSError):
                host.write_dossier_once(target,b"final")
            self.assertFalse(target.exists())
            self.assertEqual(checkpoint.read_bytes(),b"retained")
            target.write_bytes(b"first")
            with self.assertRaises((FileExistsError,RuntimeError)):host.write_dossier_once(target,b"second")
            self.assertEqual(target.read_bytes(),b"first")
    def test_reboot_requires_an_observed_counter_increase(self):
        device=mock.Mock()
        device.guard.return_value="Enforcing"
        device.prop.side_effect=lambda key:"x86_64" if key=="ro.product.cpu.abi" else "1"
        device.shell.return_value.stdout=b"1"
        now=[0.0]
        with mock.patch.object(host.time,"monotonic",side_effect=lambda:now[0]),mock.patch.object(
                host.time,"sleep",side_effect=lambda n:now.__setitem__(0,now[0]+n)):
            with self.assertRaisesRegex(RuntimeError,"boot_timeout"):host.Emulator.reboot(device)
        self.assertEqual(sum(c.args==("reboot",) for c in device.adb.call_args_list),1)
    def test_arm_reboot_allows_bounded_software_boot_and_sends_one_request(self):
        device=mock.Mock()
        device.guard.return_value="Enforcing"
        device.prop.side_effect=lambda key:"arm64-v8a" if key=="ro.product.cpu.abi" else "1"
        counts=iter((b"4",b"5",b"5"))
        def output(*args,**kw):
            return mock.Mock(stdout=next(counts) if args[:2]==("settings","get") else b"1")
        device.shell.side_effect=output
        with contextlib.redirect_stdout(io.StringIO()):
            result=host.Emulator.reboot(device)
        self.assertEqual((result["before"],result["after"]),(4,5))
        waits=[c.kwargs["timeout"] for c in device.adb.call_args_list if c.args==("wait-for-device",)]
        self.assertEqual(len(waits),1)
        self.assertTrue(1000<waits[0]<=1200)
        self.assertEqual(sum(c.args==("reboot",) for c in device.adb.call_args_list),1)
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
