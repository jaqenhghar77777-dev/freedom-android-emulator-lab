"""Synthetic attestation controls. The sample post-boot traces are test inputs, never device evidence."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(KIT),str(KIT/"ci")]
import custody as fs, install, observe, revision as rev, revision_lab as demo, revision_release as release
import suite_run as sr, test_finish, worker as w
HISTORY=json.loads((KIT/"evidence/run-46234762243.json").read_bytes())
COMMIT="b"*40

def inventory(key,denied=False):
    outcomes=dict.fromkeys(sr.ids(sr.suite(key)),"pass");errors={}
    if denied:
        for name in sr.ALIAS:
            outcomes[name]="fixture_denied"
            errors[name]=("ln: /work/adjust.py" if name.endswith("_source") else "ln: /work/tests.json")+": Permission denied"
    return dict(expected=len(outcomes),ok=len(outcomes)-len(errors),passed=not errors,outcomes=outcomes,failures=errors)
def traces(lane,post=False):
    old=HISTORY["android_phases"][lane+"-pre"]["steps"]["trace"]["observation"]
    cmd=[str(release.phone.PREFIX/"bin/python"),"-I","-S","-B",str(release.phone.HOME/"freedom-finish-lab/checker.py")]
    rows={}
    for k,r in old.items():
        records=list(r["trace"])
        if post:
            oldpid=records[0].split()[0]
            records=[line.replace(oldpid,str(int(oldpid)+20_000),1) for line in records]
        rows[k]=observe.parse_trace(("\n".join(records)+"\n").encode(),cmd+(["diagnose"] if k=="diagnose" else []))
    return dict(passed=True,observation=rows)

def android(summary,terminal,arm=False):
    # Historical alias/identity/boot fields plus deliberately constructed v3 fixture claims.
    phases=copy.deepcopy(HISTORY["android_phases"]);build=rev.build()
    for lane in ("runas","app"):
        pre,post=phases[lane+"-pre"],phases[lane+"-post"]
        a,b=pre["steps"],post["steps"]
        a.update(suite=inventory("worker",True),regressions=inventory("regressions"),revision_suite=inventory("revision"),
                 revision_demo=dict(build=build,passed=True,observation=summary),
                 review_tty=dict(build=build,passed=True,observation=terminal),trace=traces(lane))
        old=b["reboot"]["observation"]
        a["revision_prepare"]=dict(build=build,passed=True,observation=dict(killed_after_fsync=True,prior_boot=old["prior_boot"]))
        b["trace"]=traces(lane,post=True)
        b["revision_reboot"]=dict(build=build,passed=True,observation=dict(old,build=build,done_sha256="d"*64))
        b["commission"]=dict(passed=False,rejection=dict(status="BLOCKED",reason="failed_test_finish.py" if arm else "positive_stage_b_record_required"))
        for row in (pre,post):
            row["identity"].update(sdk_minor="0",page_bytes=4096,selinux="Enforcing")
            if arm:row["identity"].update(abi="arm64-v8a",uname="aarch64",api="37",sdk_minor="2",page_bytes=16384)
            row["passed"]=all(s["passed"] for s in row["steps"].values())
    raw=next(x.split("Z ",1)[1] for x in HISTORY["other_android_lines"] if "FREEDOM_ALIAS_DIAGNOSTIC " in x)+"\n"
    return release.android_dossier(phases["app-pre"]["session"],phases,dict(before=1,after=2,selinux_before="Enforcing",selinux_after="Enforcing"),COMMIT,"" if arm else raw)
def linux():
    # Fabricated paths and rows for a dossier-format control. Live captures use observe.observe().
    cmd=["/usr/bin/python3","-I","-S","-B","/fixture/checker.py"];rows={}
    for mode in ("verify","diagnose"):
        argv=cmd+(["diagnose"] if mode=="diagnose" else [])
        raw=("712  execve("+json.dumps(cmd[0])+", "+json.dumps(argv)+", 0xfa /* 1 var */) = 0\n712  exit_group(0) = ?\n").encode()
        rows[mode]=observe.parse_trace(raw,argv)
    return dict(release.header("linux",COMMIT),suites={k:inventory(k) for k in release.EXPECTED},python=cmd[0],checker=cmd[-1],traces=rows)

def observed_lab(source,*,guest_readable=False):
    # Use the actual permission-denied diagnostic from v3.1.1. Test step
    # inventories and ADB samples are constructed controls, never lab credentials.
    archived=fs.decode((KIT/"evidence/v311-ci/revision-android.json").read_bytes())
    d=copy.deepcopy(source)
    d.update(kind="android-observed-lab",shell_brackets={})
    for name,row in d["phases"].items():
        lane,stage=name.split("-")
        identity=row["identity"]
        row["lab_only"]=True
        if not guest_readable:
            del identity["selinux"]
            reason=release.rejection_detail(archived["phase_errors"][name],name,archived["session"])
            reason={key:reason[key] for key in ("stage","observed","failures")}
            reason["observed"].update({key:value for key,value in identity.items() if key!="emulator"})
            if int(identity["api"])>=36:
                reason["observed"].update(sdk_minor_property="",sdk_full_property=identity["api"]+"."+identity["sdk_minor"])
            row["guest_enforcement_denial"]=reason
        boot=d["phases"][lane+"-post"]["steps"]["revision_reboot"]["observation"]
        sample=dict(serial="emulator-5554",uid="2000",domain="u:r:shell:s0",enforcement="Enforcing",
                    boot_id=boot["prior_boot" if stage=="pre" else "current_boot"],boot_count="1" if stage=="pre" else "2")
        d["shell_brackets"][name]=dict(before=sample,after=dict(sample),phase_sha256=fs.sha(fs.wire(row)))
    return d

class Dossier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp,contextlib.redirect_stdout(io.StringIO()):
            data=demo.offline_flow(Path(tmp))
        with tempfile.TemporaryDirectory() as tmp:terminal=demo.pty_review(Path(tmp))
        cls.x=android(data,terminal);cls.a=android(data,terminal,True);cls.l=linux()
    def setUp(self):
        self.device=copy.deepcopy(self.x)
        self.pre=self.device["phases"]["app-pre"]["steps"];self.post=self.device["phases"]["app-post"]["steps"]
    def blocked(self):
        with self.assertRaises((fs.Stop,ValueError,KeyError)): release.check_android(self.device)
    def test_lab_accepts_verified_shell_brackets_for_both_targets(self):
        for source in (self.x,self.a):
            d=observed_lab(source)
            result=release.check_android_lab(d)
            self.assertEqual((result["scope"],result["phone_commissioning"]),("disposable-lab","HOLD"))
            self.assertNotIn("selinux",result["identity"])

    def test_lab_evidence_cannot_authorize_physical_install(self):
        target=dict(self.a["phases"]["app-pre"]["identity"],emulator=False)
        args=(self.l,observed_lab(self.x),observed_lab(self.a),target)
        with self.assertRaisesRegex(fs.Stop,"wrong_dossier_release"):release.compatibility(*args)
        relabelled=dict(args[1],kind="android")
        with self.assertRaisesRegex(fs.Stop,"guest_enforcement_unverified"):release.check_android(relabelled)
        readable=observed_lab(self.x,guest_readable=True)
        self.assertEqual(release.check_android_lab(readable)["identity"]["selinux"],"Enforcing")
        with self.assertRaisesRegex(fs.Stop,"foreign_or_incomplete_phase"):
            release.check_android(dict(readable,kind="android"))

    def test_missing_or_untrusted_shell_sample_never_qualifies(self):
        for field,value in (("enforcement","Permissive"),("enforcement",""),("uid","0"),
                            ("domain","u:r:untrusted_app_27:s0"),("boot_count","01"),("boot_id","invalid")):
            d=observed_lab(self.x)
            d["shell_brackets"]["runas-pre"]["after"][field]=value
            with self.subTest(field=field,value=value),self.assertRaisesRegex(fs.Stop,"unverified_shell_enforcement_sample"):
                release.check_android_lab(d)
        d=observed_lab(self.x);del d["shell_brackets"]["runas-pre"]["after"]
        with self.assertRaisesRegex(fs.Stop,"incomplete_shell_bracket"):release.check_android_lab(d)

    def test_shell_receipts_bind_record_emulator_and_both_kernel_boot_ids(self):
        for field,value,reason in (("serial","emulator-5556","mixed_shell_devices"),
                                   ("boot_count","2","shell_reboot_evidence_mismatch"),
                                   ("boot_id","c3a7bb13-d08b-4253-950a-e2573a9d88d7","shell_reboot_evidence_mismatch")):
            d=observed_lab(self.x)
            for sample in ("before","after"):d["shell_brackets"]["app-pre"][sample][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(fs.Stop,reason):release.check_android_lab(d)
        d=observed_lab(self.x)
        d["shell_brackets"]["app-pre"]["phase_sha256"]=d["shell_brackets"]["runas-pre"]["phase_sha256"]
        with self.assertRaisesRegex(fs.Stop,"shell_phase_or_boot_mismatch"):release.check_android_lab(d)

    def test_shell_samples_do_not_excuse_other_guest_failures(self):
        d=observed_lab(self.x)
        r=d["phases"]["app-pre"]
        r["guest_enforcement_denial"]["failures"]["page_bytes"]={"kind":"unavailable"}
        d["shell_brackets"]["app-pre"]["phase_sha256"]=fs.sha(fs.wire(r))
        with self.assertRaisesRegex(fs.Stop,"unexpected_guest_identity_failure"):release.check_android_lab(d)
        for field,value,reason in (("selinux","Permissive","unexpected_guest_observations"),("boot_qemu","0","native_emulator_required"),
                                   ("sdk_minor","1","unbound_guest_sdk_minor")):
            d=observed_lab(self.x)
            r=d["phases"]["app-pre"]
            r["guest_enforcement_denial"]["observed"][field]=value
            d["shell_brackets"]["app-pre"]["phase_sha256"]=fs.sha(fs.wire(r))
            with self.subTest(field=field),self.assertRaisesRegex(fs.Stop,reason):release.check_android_lab(d)
        d=observed_lab(self.x)
        r=d["phases"]["app-pre"]
        r["guest_enforcement_denial"]["failures"]["selinux"]["rc"]=True
        d["shell_brackets"]["app-pre"]["phase_sha256"]=fs.sha(fs.wire(r))
        with self.assertRaisesRegex(fs.Stop,"unexpected_guest_identity_failure"):release.check_android_lab(d)
        d=observed_lab(self.x)
        r=d["phases"]["app-pre"];r["steps"]["trace"]["passed"]=False
        d["shell_brackets"]["app-pre"]["phase_sha256"]=fs.sha(fs.wire(r))
        with self.assertRaisesRegex(fs.Stop,"missing_trace_pair"):release.check_android_lab(d)

    def test_lab_cli_checks_pin_and_target_and_cannot_be_reused_as_commissioning(self):
        data=observed_lab(self.x)
        good=self.publish_check(data,lab_observed=True)
        self.assertEqual(good.returncode,0,good.stderr)
        self.assertEqual(fs.decode(good.stdout)["phone_commissioning"],"HOLD")
        for proc in (self.publish_check(data),
                     self.publish_check(data,lab_observed=True,changed={"FREEDOM_EVIDENCE_SHA256":"0"*64}),
                     self.publish_check(data,lab_observed=True,changed={"FREEDOM_EXPECT_API":"37","FREEDOM_EXPECT_ABI":"arm64-v8a"})):
            self.assertNotEqual(proc.returncode,0)
    def run_installed(self, target, *, changes=None, old_marker=False):
        # Exercise the real installer, public worker entry and on-disk marker. Only the
        # Android OS readings and Bridge transport are replaced for this fixture.
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack,fs.root(Path(tmp)) as base:
            target=dict(target,emulator=False)
            release.install_tree(base,target,["1"*64,"2"*64,"3"*64])
            installed=Path(tmp)/rev.DIRECTORY.name
            if old_marker:
                (installed/"commissioned.json").write_bytes(fs.wire(dict(
                    policy=rev.POLICY,build=rev.build(),domain=target["domain"],uname=target["uname"],api=target["api"])))
            observed=dict(target,**(changes or {}))
            stack.enter_context(mock.patch.object(rev,"DIRECTORY",installed))
            stack.enter_context(mock.patch.object(rev,"KIT",installed/"app"))
            stack.enter_context(mock.patch.object(rev.phone,"PREFIX",Path(sys.executable).parent.parent))
            stack.enter_context(mock.patch.object(rev.phone,"HOME",Path(tmp)))
            stack.enter_context(mock.patch.dict(os.environ,dict(HOME=str(rev.phone.HOME),PREFIX=str(rev.phone.PREFIX),
                                                    PATH=str(rev.phone.PREFIX)+"/bin:/system/bin")))
            read_bytes=Path.read_bytes
            def read(path):
                if str(path)=="/proc/self/attr/current":return ("u:r:"+observed["domain"]+":s0").encode()
                return read_bytes(path)
            stack.enter_context(mock.patch.object(Path,"read_bytes",read))
            stack.enter_context(mock.patch.object(os,"uname",return_value=mock.Mock(machine=observed["uname"])))
            stack.enter_context(mock.patch.object(os,"sysconf",return_value=observed["page_bytes"]))
            def operating_system(argv,**kw):
                self.assertEqual(kw["env"],{});self.assertEqual(kw["cwd"],"/")
                if argv==["/system/bin/getenforce"]:return observed["selinux"]+"\n"
                self.assertEqual(argv[0],"/system/bin/getprop")
                return {"ro.product.cpu.abi":observed["abi"],"ro.build.version.sdk":observed["api"],
                        "ro.build.version.sdk_minor":observed["sdk_minor"],"ro.build.version.sdk_full":"",
                        "ro.boot.qemu":"","ro.kernel.qemu":str(int(observed["emulator"]))}[argv[1]]+"\n"
            stack.enter_context(mock.patch.object(subprocess,"check_output",side_effect=operating_system))
            bridge=stack.enter_context(mock.patch.object(rev.phone,"pinned_bridge"))
            token=stack.enter_context(mock.patch.object(rev.phone,"token",return_value="fixture"))
            run=stack.enter_context(mock.patch.object(rev,"dispatch"))
            if changes or old_marker:
                with self.assertRaises(fs.Stop):rev.main(["once"])
                bridge.assert_not_called();token.assert_not_called();run.assert_not_called()
            else:
                rev.main(["once"]);bridge.assert_called_once();token.assert_called_once();run.assert_called_once()
    def test_scheduled_worker_accepts_exact_installed_platform(self):
        self.run_installed(self.a["phases"]["app-pre"]["identity"])
    def test_scheduled_worker_rechecks_platform_before_bridge_access(self):
        for change in ({"sdk_minor":"1"},{"selinux":"Permissive"},{"page_bytes":4096},{"abi":"x86_64"},
                       {"domain":"runas_app"},{"api":"36"},{"uname":"x86_64"},{"emulator":True}):
            with self.subTest(change=change):
                self.run_installed(self.a["phases"]["app-pre"]["identity"],changes=change)
    def test_old_commissioning_marker_cannot_silently_authorize_new_install(self):
        self.run_installed(self.a["phases"]["app-pre"]["identity"],old_marker=True)
    def test_install_requires_reviewed_arm_api_37(self):
        arm=copy.deepcopy(self.a)
        for r in arm["phases"].values():r["identity"]["api"]="36"
        with self.assertRaises(fs.Stop):
            release.compatibility(self.l,self.x,arm,dict(arm["phases"]["app-pre"]["identity"],emulator=False))
    def test_export_relative_to_the_callers_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd=Path(tmp)/"launch";cwd.mkdir()
            proc=subprocess.run([sys.executable,"-I","-S","-B",str(KIT/"ci/revision_lab.py"),"export","../result"],
                                cwd=cwd,env={"LC_ALL":"C"},capture_output=True,timeout=45)
            self.assertEqual(proc.returncode,0,proc.stderr)
            record=json.loads((cwd.parent/"result/summary.json").read_bytes())
            self.assertEqual((record["approval"],record["confirmations"],record["status"]),("real-pty",1,"PASS"))
    def publish_check(self, dossier, *, changed=None, absent=(),lab_observed=False):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"revision-android.json"
            raw=fs.wire(dossier);path.write_bytes(raw)
            env=dict(LC_ALL="C",GITHUB_SHA=COMMIT,FREEDOM_EXPECT_API="35",
                     FREEDOM_EXPECT_ABI="x86_64",FREEDOM_EVIDENCE_SHA256=fs.sha(raw))
            env.update(changed or {})
            for key in absent:env.pop(key)
            command="check-android-lab" if lab_observed else "check-android"
            return subprocess.run([sys.executable,"-I","-S","-B",str(KIT/"revision_release.py"),command],
                                  cwd=tmp,env=env,capture_output=True,timeout=20)
    def test_ci_accepts_both_exact_targets(self):
        for d,abi,api in ((self.x,"x86_64","35"),(self.a,"arm64-v8a","37")):
            with self.subTest(abi=abi):
                p=self.publish_check(d,changed=dict(FREEDOM_EXPECT_API=api,FREEDOM_EXPECT_ABI=abi))
                self.assertEqual(p.returncode,0,p.stderr)
                self.assertEqual(fs.decode(p.stdout)["identity"]["abi"],abi)
    def test_ci_refuses_x86_data_on_arm_job(self):
        p=self.publish_check(self.x,changed=dict(FREEDOM_EXPECT_API="37",FREEDOM_EXPECT_ABI="arm64-v8a"))
        self.assertNotEqual(p.returncode,0)
    def test_ci_refuses_wrong_api_even_with_matching_abi(self):
        p=self.publish_check(self.a,changed=dict(FREEDOM_EXPECT_API="36",FREEDOM_EXPECT_ABI="arm64-v8a"))
        self.assertNotEqual(p.returncode,0)
    def test_ci_refuses_another_commit(self):
        self.assertNotEqual(self.publish_check(self.x,changed=dict(GITHUB_SHA="c"*40)).returncode,0)
    def test_ci_refuses_replaced_artifact(self):
        self.assertNotEqual(self.publish_check(self.x,changed=dict(FREEDOM_EVIDENCE_SHA256="1"*64)).returncode,0)
    def test_ci_requires_explicit_context(self):
        for key in ("GITHUB_SHA","FREEDOM_EXPECT_ABI","FREEDOM_EXPECT_API","FREEDOM_EVIDENCE_SHA256"):
            with self.subTest(key=key):self.assertNotEqual(self.publish_check(self.x,absent=[key]).returncode,0)
    def test_denial_is_a_distinct_capability_and_original_suite_is_red(self):
        result=release.check_android(self.device);self.assertEqual(set(result["aliases"].values()),{"fixture_denied"})
        self.assertFalse(self.pre["suite"]["passed"]);self.assertEqual(self.pre["suite"]["ok"],89)
    def test_independent_verifier_rejects_guest_error_in_an_otherwise_complete_phase(self):
        for key in ("error","diagnostic"):
            d=copy.deepcopy(self.x)
            d["phases"]["app-pre"][key]="fixture"
            with self.subTest(key=key),self.assertRaises(fs.Stop):release.check_android(d)
    def test_two_labels_are_not_two_passes(self):
        self.pre["suite"].update(ok=91,passed=True);self.blocked()
    def test_other_legacy_failure_blocks(self):
        self.pre["suite"]["outcomes"]["Mission.test_fifo"]="failure";self.blocked()
    def test_missing_distinct_positive_linux_alias_control(self):
        dossier=copy.deepcopy(self.l);dossier["suites"]["positive-alias"]=inventory("regressions")
        with self.assertRaises(fs.Stop):release.check_linux(dossier)
    def test_missing_new_test_blocks(self):
        self.pre["revision_suite"]["outcomes"].pop(next(iter(self.pre["revision_suite"]["outcomes"])));self.blocked()
    def test_post_trace_with_extra_row_blocks(self):
        self.post["trace"]["observation"]["verify"]["trace"].insert(1,"111  unexpected");self.blocked()
    def test_post_trace_failure_in_legacy_commission_keeps_gate_closed(self):
        self.post["commission"]["rejection"]["reason"]="unrecognized_record";self.blocked()
    def test_report_must_agree_with_raw_bytes(self):
        self.post["trace"]["observation"]["verify"]["trace_sha256"]="a"*64;self.blocked()
    def test_provider_status_cannot_be_invented_by_a_fixture(self):
        self.pre["revision_demo"]["observation"]["proposer"]="live-provider";self.blocked()
    def test_post_cannot_reuse_the_preboot_capture(self):
        self.post["trace"]=self.pre["trace"];self.blocked()
    def test_mock_approval_cannot_stand_in_for_the_pty(self):
        self.pre["review_tty"]=self.pre["revision_demo"];self.blocked()
    def test_pair_must_prove_physical_reboot(self):
        self.device["host_boot"]["after"]=1;self.blocked()
    def test_recorded_boot_ids_must_match_both_domains(self):
        self.post["revision_reboot"]["observation"]["current_boot"]=self.post["revision_reboot"]["observation"]["prior_boot"];self.blocked()
    def test_aliased_target_or_wrong_context_cannot_replace_denial(self):
        self.pre["alias"]["parent_device"]+=1;self.blocked()
    def test_permissive_or_absent_selinux_observation_is_a_hold(self):
        for field in ("selinux_before","selinux_after"):
            for label in ("Permissive",None):
                d=copy.deepcopy(self.x);d["host_boot"][field]=label
                with self.subTest(field=field,label=label),self.assertRaises(fs.Stop):release.check_android(d)
    def test_original_stage_b_missing_is_a_hold(self):
        self.device["stage_b"]="";self.blocked()
    def test_original_stage_b_unrelated_error_is_a_hold(self):
        self.device["stage_b"]=self.device["stage_b"].replace("EACCES","EPERM");self.blocked()
    def test_authenticated_same_release_and_distinct_target_required(self):
        target=dict(self.a["phases"]["app-pre"]["identity"],emulator=False)
        release.compatibility(self.l,self.x,self.a,target)
        for linux_d,x,arm,t in [(self.l,self.x,self.x,target),(self.l,self.x,self.a,dict(target,api="35")),
                                (dict(self.l,commit="f"*40),self.x,self.a,target),(dict(self.l,proof="a"*64),self.x,self.a,target)]:
            with self.subTest(t=t),self.assertRaises(fs.Stop):release.compatibility(linux_d,x,arm,t)
    def test_install_target_with_emulator_or_unobserved_indicator_is_refused(self):
        target=dict(self.a["phases"]["app-pre"]["identity"])
        for value in (True,None,0,"0"):
            with self.subTest(value=value),self.assertRaises(fs.Stop):
                release.compatibility(self.l,self.x,self.a,dict(target,emulator=value))
        del target["emulator"]
        with self.assertRaises(fs.Stop):release.compatibility(self.l,self.x,self.a,target)
    def test_installer_rejects_different_arm_minor_or_page_size(self):
        arm=dict(self.a["phases"]["app-pre"]["identity"],emulator=False)
        for change in (dict(sdk_minor="0"),dict(page_bytes=4096)):
            with self.subTest(change=change),self.assertRaisesRegex(fs.Stop,"matching_disposable_evidence_required"):
                release.compatibility(self.l,self.x,self.a,dict(arm,**change))
    def test_installer_rejects_permissive_and_unobserved_target(self):
        arm=dict(self.a["phases"]["app-pre"]["identity"],emulator=False)
        for value in ("Permissive","Disabled",None):
            with self.subTest(value=value),self.assertRaisesRegex(fs.Stop,"matching_disposable_evidence_required"):
                release.compatibility(self.l,self.x,self.a,dict(arm,selinux=value))
    def test_linux_trace_cannot_be_skipped(self):
        d=copy.deepcopy(self.l);d["traces"]["verify"]["network_syscalls"]=1
        with self.assertRaises(fs.Stop):release.check_linux(d)
    def test_legacy_installer_rejects_v3_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"d.json";raw=fs.wire(self.device);p.write_bytes(raw)
            with self.assertRaises((fs.Stop,KeyError)):install.read_attestation(p,fs.sha(raw))
    def test_install_interruption_leaves_the_live_name_unused(self):
        target=dict(self.a["phases"]["app-pre"]["identity"],emulator=False);pins=["1"*64,"2"*64,"3"*64]
        with tempfile.TemporaryDirectory() as tmp,fs.root(Path(tmp)) as parent:
            with mock.patch.object(os,"rename",side_effect=OSError("injected publication error")),self.assertRaises(OSError):
                release.install_tree(parent,target,pins)
            self.assertFalse(fs.exists(parent,rev.DIRECTORY.name))
            release.install_tree(parent,target,pins)
            with fs.private_dir(parent,rev.DIRECTORY.name) as base:held=fs.identity(os.fstat(base))
            release.install_tree(parent,target,pins)
            with fs.private_dir(parent,rev.DIRECTORY.name) as base:self.assertEqual(held,fs.identity(os.fstat(base)))
            with self.assertRaises(fs.Stop):release.install_tree(parent,target,list(reversed(pins)))
    def test_unix98_fallback_uses_a_real_terminal_for_the_entire_review(self):
        import pty
        with tempfile.TemporaryDirectory() as tmp,mock.patch.object(pty,"openpty",side_effect=OSError("fixture missing openpty")):
            record=demo.pty_review(Path(tmp))
        self.assertEqual((record["approval"],record["confirmations"],record["status"]),("real-pty",1,"PASS"))
    def test_denial_classification_at_original_fixture_only(self):
        original=subprocess.run
        def simulate(args,*a,**kw):
            if args[0]=="/system/bin/ln":
                return subprocess.CompletedProcess(args,1,b"",("ln: "+args[1]+" to "+args[2]+": Permission denied\n").encode())
            return original(args,*a,**kw)
        original_exists=Path.exists
        def exists(p):return str(p)=="/system/bin/ln" or original_exists(p)
        with mock.patch.object(Path,"exists",exists),mock.patch.object(subprocess,"run",side_effect=simulate):
            for method in ("test_hardlink_source","test_hardlink_protected"):
                result=sr.Outcome();test_finish.Mission(method).run(result)
                self.assertFalse(result.wasSuccessful());self.assertEqual(list(result.outcomes.values()),["fixture_denied"])
if __name__=="__main__":
    os.umask(0o077);unittest.main(verbosity=2)
