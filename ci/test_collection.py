"""Exercise the native producer and the real collector with controlled OS/device readings."""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "ci")]
import android_host as host
import custody as fs
import native_phase as guest
import revision as rev
import revision_release as release

NONCE = "7" * 32
SHA = "b" * 40

@contextlib.contextmanager
def platform(*, lane="app", api="35", abi="x86_64", minor="", full="", qemu="1", boot_qemu="",
             page=4096, enforcement="Enforcing", errors=None):
    values = {"ro.build.version.sdk": api, "ro.build.version.sdk_minor": minor,
              "ro.build.version.sdk_full": full, "ro.product.cpu.abi": abi, "ro.kernel.qemu": qemu, "ro.boot.qemu":boot_qemu}
    errors = errors or {}
    def read(argv, **kw):
        assert kw["cwd"] == "/" and kw["env"] == {} and kw["close_fds"] is True
        key = argv[1] if argv[0] == "/system/bin/getprop" else argv[0]
        if key in errors:
            raise errors[key]
        if argv == ["/system/bin/getenforce"]:
            return enforcement + "\n"
        assert argv[0] == "/system/bin/getprop" and len(argv) == 2
        return values[key] + "\n"
    original = Path.read_bytes
    def contents(path):
        if str(path) == "/proc/self/attr/current":
            domain = "runas_app" if lane == "runas" else "untrusted_app_27"
            return ("u:r:" + domain + ":s0:c209,c256,c512,c768\x00").encode()
        return original(path)
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(Path, "read_bytes", contents))
        stack.enter_context(mock.patch.object(subprocess, "check_output", side_effect=read))
        stack.enter_context(mock.patch.object(os, "sysconf", return_value=page))
        stack.enter_context(mock.patch.object(os, "uname", return_value=mock.Mock(machine="aarch64" if abi=="arm64-v8a" else "x86_64")))
        yield

def denied():
    return subprocess.CalledProcessError(1, ["/system/bin/getenforce"], output="",
                                          stderr="getenforce: Couldn't get enforcing status: Permission denied\n")

def run_guest(root, phase, *, lab_observed=False, **opts):
    kit = root / "freedom-finish-lab"
    if not kit.exists():
        kit.mkdir(mode=0o700)
        with fs.root(kit) as fd: fs.create_file(fd, "session", NONCE.encode())
    lane, stage = phase.split("-")
    simulated = {k: {"passed": True} for k in guest.STEPS[stage]}
    if stage=="post":simulated["commission"]["attestation"]={"fixture":True}
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(guest, "KIT", kit))
        stack.enter_context(mock.patch.object(guest.phone, "HOME", root))
        stack.enter_context(mock.patch.object(guest.phone, "PREFIX", Path(sys.executable).parent.parent))
        stack.enter_context(mock.patch.object(guest.lab, "disposable", return_value=str(root)))
        stack.enter_context(platform(lane=lane, **opts))
        action = stack.enter_context(mock.patch.object(guest, "evaluate", return_value=simulated))
        rc = guest.main([phase,"lab-observed"] if lab_observed else [phase])
    raw = (kit / (phase + ".json")).read_bytes()
    return rc, raw, action.call_count

class Collection(unittest.TestCase):
    def test_lab_transport_preserves_guest_denial_without_inventing_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc,raw,actions=run_guest(Path(tmp),"app-pre",lab_observed=True,errors={"/system/bin/getenforce":denied()})
        self.assertEqual((rc,actions),(0,1))
        row=host.read_phase(raw,"app-pre",NONCE,lab_observed=True)
        self.assertNotIn("selinux",row["identity"])
        self.assertTrue(guest.denied_enforcement(row["guest_enforcement_denial"]))
        with self.assertRaises(host.RejectedPhase):host.read_phase(raw,"app-pre",NONCE)

    def test_lab_guest_stops_on_permissive_or_a_second_failed_measurement(self):
        for opts in ({"enforcement":"Permissive"},{"page":-1,"errors":{"/system/bin/getenforce":denied()}},
                     {"errors":{"/system/bin/getenforce":PermissionError(13,"denied")}},
                     {"qemu":"0","boot_qemu":"0","errors":{"/system/bin/getenforce":denied()}}):
            with self.subTest(opts=opts),tempfile.TemporaryDirectory() as tmp:
                rc,raw,actions=run_guest(Path(tmp),"app-pre",lab_observed=True,**opts)
                self.assertEqual((rc,actions),(1,0))
                self.assertNotIn("identity",fs.decode(raw))

    def test_observer_brackets_execution_and_retains_a_failed_final_read(self):
        archived=fs.decode((ROOT/"evidence/v311-ci/revision-android.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            root=Path(tmp);stack.callback(os.chdir,Path.cwd());os.chdir(root)
            Path("stage-b-record").write_text(archived["stage_b"])
            device=mock.Mock()
            good=dict(serial="emulator-5554",uid="2000",domain="u:r:shell:s0",
                      boot_id="f0b77590-6ae4-4e21-a64b-7585a61dfa83",boot_count="1",enforcement="Enforcing")
            denied_sample=dict(good,enforcement="Permissive")
            # Reject runas-pre before launch. App-pre runs, but its closing
            # sample is rejected. Postboot gets two bounded, successful pairs.
            post=dict(good,boot_id="c3a7bb13-d08b-4253-950a-e2573a9d88d7",boot_count="2")
            device.observe_enforcement.side_effect=[denied_sample,good,denied_sample,post,post,post,post]
            def read(name,session,*,lab_observed):
                self.assertTrue(lab_observed)
                _,raw,_=run_guest(root,name,lab_observed=True,errors={"/system/bin/getenforce":denied()})
                return host.read_phase(raw,name,session,lab_observed=True)
            device.run.side_effect=read
            device.reboot.return_value=archived["host_boot"]
            device.adb.return_value.stdout=b""
            stack.enter_context(mock.patch.object(host,"Emulator",return_value=device))
            stack.enter_context(mock.patch.object(host.secrets,"token_hex",return_value=NONCE))
            stack.enter_context(mock.patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_SHA":SHA}))
            stack.enter_context(mock.patch.object(sys,"argv",["android_host.py","stage-b-record","lab-observed"]))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(host.main(save_raw=True),1)
            data=fs.decode(Path("revision-android.json").read_bytes())
            self.assertEqual(data["kind"],"android-observed-lab")
            self.assertNotIn("runas-pre",data["phases"])
            self.assertIn("app-pre",data["phases"])
            self.assertEqual(data["shell_brackets"]["app-pre"]["after"],denied_sample)
            self.assertIn("unverified_shell_enforcement_sample",data["phase_errors"]["app-pre"])
            checkpoint=fs.decode(Path("revision-android.preboot.json").read_bytes())
            self.assertEqual(checkpoint["shell_brackets"]["app-pre"],data["shell_brackets"]["app-pre"])
            calls=[(call[0],call[1][0] if call[0]=="run" else None) for call in device.mock_calls
                   if call[0] in ("run","reboot","observe_enforcement")]
            self.assertEqual(calls[:5],[("observe_enforcement",None),("observe_enforcement",None),("run","app-pre"),
                                       ("observe_enforcement",None),("reboot",None)])
            with self.assertRaisesRegex(fs.Stop,"incomplete_android_phases") as failure:release.check_android_lab(data)
            self.assertIn("unverified_shell_enforcement_sample",str(failure.exception))

    def test_denied_guest_never_emits_legacy_commission_even_with_green_legacy_steps(self):
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            root=Path(tmp);stack.callback(os.chdir,Path.cwd());os.chdir(root)
            Path("stage-b-record").write_text("STAGE_B_PASS: disposable Android native Python preflight")
            device=mock.Mock()
            good=dict(serial="emulator-5554",uid="2000",domain="u:r:shell:s0",enforcement="Enforcing",
                      boot_id="f0b77590-6ae4-4e21-a64b-7585a61dfa83",boot_count="1")
            post=dict(good,boot_id="c3a7bb13-d08b-4253-950a-e2573a9d88d7",boot_count="2")
            device.observe_enforcement.side_effect=[good]*4+[post]*4
            def read(name,session,*,lab_observed):
                _,raw,_=run_guest(root,name,lab_observed=lab_observed,errors={"/system/bin/getenforce":denied()})
                return host.read_phase(raw,name,session,lab_observed=lab_observed)
            device.run.side_effect=read
            device.reboot.return_value=dict(before=1,after=2,selinux_before="Enforcing",selinux_after="Enforcing")
            device.adb.return_value.stdout=b""
            stack.enter_context(mock.patch.object(host,"Emulator",return_value=device))
            stack.enter_context(mock.patch.object(host.secrets,"token_hex",return_value=NONCE))
            stack.enter_context(mock.patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_SHA":SHA}))
            stack.enter_context(mock.patch.object(sys,"argv",["android_host.py","stage-b-record","lab-observed"]))
            log=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(host.main(save_raw=True),1)
            data=fs.decode(Path("revision-android.json").read_bytes())
            self.assertTrue(all(row["steps"]["commission"]["passed"] for name,row in data["phases"].items() if name.endswith("-post")))
            self.assertEqual(len(data["phases"]),4)
            self.assertEqual(data["phase_errors"],{})
            self.assertNotIn("FREEDOM_COMMISSION_",log.getvalue())

    def test_guest_denial_survives_all_four_phases_and_external_reboot(self):
        archived = json.loads((ROOT/"evidence/v31-ci/revision-android.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = Path(tmp)
            stack.callback(os.chdir, Path.cwd());os.chdir(root)
            Path("stage-b-record").write_text(archived["stage_b"])
            device = mock.Mock()
            originals = {}
            def read(name, session):
                self.assertEqual(session, NONCE)
                rc, raw, actions = run_guest(root, name, errors={"/system/bin/getenforce": denied()})
                self.assertEqual((rc, actions), (1, 0))
                originals[name] = raw
                return host.read_phase(raw, name, session)
            device.run.side_effect = read
            device.adb.return_value.stdout = b""
            device.reboot.return_value = archived["host_boot"]
            stack.enter_context(mock.patch.object(host, "Emulator", return_value=device))
            stack.enter_context(mock.patch.object(host.secrets, "token_hex", return_value=NONCE))
            stack.enter_context(mock.patch.dict(os.environ, {"GITHUB_ACTIONS":"true", "GITHUB_SHA":SHA}))
            stack.enter_context(mock.patch.object(sys, "argv", ["android_host.py","stage-b-record"]))
            log = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(host.main(save_raw=True),1)
            record = json.loads(Path("revision-android.json").read_bytes())
            checkpoint=json.loads(Path("revision-android.preboot.json").read_bytes())
            self.assertEqual(checkpoint["host_boot"],{})
            self.assertEqual(checkpoint["phase_errors"]["reboot"],"postboot_not_observed")
            for name in ("app-pre","runas-pre"):
                self.assertEqual(checkpoint["phase_errors"][name],record["phase_errors"][name])
            self.assertEqual(record["phases"], {})
            self.assertEqual(record["host_boot"]["after"], 2)
            self.assertEqual(set(record["phase_errors"]), set(host.PHASES))
            for name, raw in originals.items():
                item = record["phase_errors"][name]
                self.assertIsInstance(item, dict)
                self.assertTrue(item["raw_complete"])
                self.assertEqual(base64.b64decode(item["raw_b64"],validate=True),raw)
                self.assertEqual(item["raw_sha256"],hashlib.sha256(raw).hexdigest())
                info = json.loads(raw)["diagnostic"]
                self.assertEqual(info["stage"],"identity")
                failure = info["failures"]["selinux"]
                self.assertEqual((failure["kind"],failure["rc"]),("command_failed",1))
                self.assertIn("Permission denied",failure["stderr"])
                self.assertEqual(info["observed"]["api"],"35")
                self.assertIn(info["observed"]["domain"],("runas_app","untrusted_app_27"))
            self.assertIn("Permission denied",log.getvalue())
            self.assertNotIn("raw_b64",log.getvalue())
            with self.assertRaisesRegex(fs.Stop,"incomplete_android_phases") as refusal:
                release.check_android(record)
            self.assertIn("Permission denied",str(refusal.exception))
            self.assertIn('"host_boot":[1,2]',str(refusal.exception))

    def test_complete_guest_phase_still_reaches_existing_reader(self):
        for lane in ("runas","app"):
            with self.subTest(lane=lane), tempfile.TemporaryDirectory() as tmp:
                rc,raw,actions=run_guest(Path(tmp),lane+"-pre")
                self.assertEqual((rc,actions),(0,1))
                proof=host.read_phase(raw,lane+"-pre",NONCE)
                self.assertEqual(proof["identity"]["selinux"],"Enforcing")
                self.assertEqual(proof["identity"]["page_bytes"],4096)

    def test_explicit_error_overrules_green_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,raw,_=run_guest(Path(tmp),"app-pre")
        record=json.loads(raw)
        for change in ({"error":"fixture"},{"diagnostic":{"stage":"identity"}}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                host.read_phase(fs.wire(dict(record,**change)),"app-pre",NONCE)

    def test_foreign_and_stale_failures_are_never_attributed(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,raw,_=run_guest(Path(tmp),"app-pre",errors={"/system/bin/getenforce":denied()})
        for name,nonce in (("runas-pre",NONCE),("app-pre","0"*32)):
            with self.subTest(name=name,nonce=nonce),self.assertRaisesRegex(RuntimeError,"foreign_or_stale_phase") as problem:
                host.read_phase(raw,name,nonce)
            self.assertFalse(hasattr(problem.exception,"evidence"))
        with self.assertRaisesRegex(RuntimeError,"oversized_result"):
            host.read_phase(b"x"*131073,"app-pre",NONCE)

    def test_failing_command_cannot_attest_enforcing_in_stdout(self):
        failed=subprocess.CalledProcessError(7,["/system/bin/getenforce"],output="Enforcing",stderr="fixture")
        with tempfile.TemporaryDirectory() as tmp:
            rc,raw,actions=run_guest(Path(tmp),"app-pre",errors={"/system/bin/getenforce":failed})
        self.assertEqual((rc,actions),(1,0))
        self.assertEqual(json.loads(raw)["diagnostic"]["failures"]["selinux"]["rc"],7)

    def test_measurements_fail_independently_while_coding_stays_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc,raw,actions=run_guest(Path(tmp),"runas-post",page=-1,
                errors={"/system/bin/getenforce":PermissionError(13,"denied")})
        self.assertEqual((rc,actions),(1,0))
        report=json.loads(raw);self.assertNotIn("identity",report)
        detail=report["diagnostic"]
        self.assertEqual(set(detail["failures"]),{"page_bytes","selinux"})
        self.assertEqual(detail["failures"]["selinux"]["errno"],13)
        self.assertEqual(detail["observed"]["page_bytes"],-1)

    def test_permissive_and_missing_guest_state_stay_blocked(self):
        for value in ("Permissive","Disabled","","unknown"):
            with self.subTest(value=value),tempfile.TemporaryDirectory() as tmp:
                rc,raw,actions=run_guest(Path(tmp),"app-pre",enforcement=value)
                self.assertEqual((rc,actions),(1,0))
                report=json.loads(raw)
                self.assertEqual(report["diagnostic"]["observed"]["selinux"],value)
                self.assertNotIn("identity",report)
                with self.assertRaises(host.RejectedPhase) as problem:host.read_phase(raw,"app-pre",NONCE)
                summary=release.rejection_detail(problem.exception.evidence,"app-pre",NONCE)
                self.assertEqual(summary["observed"]["selinux"],value)

    def test_post_35_sdk_identity_uses_both_android_property_schemas(self):
        for minor,full,expected in (("2","","2"),("","37.2","2"),("","37","0"),("2","37.2","2")):
            with self.subTest(minor=minor,full=full),platform(api="37",abi="arm64-v8a",minor=minor,full=full):
                self.assertEqual(rev.native_platform()["sdk_minor"],expected)

    def test_post_35_missing_ambiguous_or_conflicting_sdk_is_a_hold(self):
        for minor,full in (("",""),("2","37.1"),("","36.2"),("01",""),("","37."),("","37.01")):
            with self.subTest(minor=minor,full=full),platform(api="37",minor=minor,full=full):
                with self.assertRaises(fs.Stop):rev.native_platform()

    def test_pre_minor_android_uses_its_measured_major(self):
        with platform(api="35",errors={"ro.build.version.sdk_minor":PermissionError(13,"unavailable"),
                                       "ro.build.version.sdk_full":PermissionError(13,"unavailable")}):
            self.assertEqual(rev.native_platform()["sdk_minor"],"0")

    def test_unrecognized_emulator_flag_cannot_qualify_as_a_phone(self):
        for val in ("2","unknown"):
            with self.subTest(value=val),platform(qemu=val):
                with self.assertRaises(fs.Stop):rev.native_platform()

    def test_boot_and_kernel_emulator_indications_must_agree(self):
        for first,boot,expected in (("","1",True),("1","",True),("1","1",True),("0","0",False),("","",False)):
            with self.subTest(kernel=first,boot=boot),platform(qemu=first,boot_qemu=boot):
                self.assertIs(rev.native_platform()["emulator"],expected)
        for first,boot in (("1","0"),("0","1"),("","maybe")):
            with self.subTest(kernel=first,boot=boot),platform(qemu=first,boot_qemu=boot),self.assertRaises(fs.Stop):
                rev.native_platform()

    def test_partial_capture_is_bounded_and_hashes_the_whole_guest_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,raw,_=run_guest(Path(tmp),"app-pre",errors={"/system/bin/getenforce":denied()})
        record=json.loads(raw)
        record["padding"]="x"*6000
        raw=fs.wire(record)
        with self.assertRaises(host.RejectedPhase) as rejected:
            host.read_phase(raw,"app-pre",NONCE)
        item=rejected.exception.evidence
        self.assertFalse(item["raw_complete"])
        self.assertEqual(item["raw_sha256"],hashlib.sha256(raw).hexdigest())
        self.assertEqual(base64.b64decode(item["raw_b64"]),raw[:4096])

    def test_verifier_does_not_quote_unbound_or_truncated_guest_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,raw,_=run_guest(Path(tmp),"app-pre",errors={"/system/bin/getenforce":denied()})
        with self.assertRaises(host.RejectedPhase) as stopped:host.read_phase(raw,"app-pre",NONCE)
        info=stopped.exception.evidence
        archived=json.loads((ROOT/"evidence/v31-ci/revision-android.json").read_bytes())
        for replacement in ({"raw_sha256":"0"*64},{"raw_complete":False},{"raw_b64":"invalid"},
                            {"raw_bytes":False},{"raw_b64":base64.b64encode(raw[:-1]).decode()}):
            d=release.android_dossier(NONCE,{},archived["host_boot"],SHA,archived["stage_b"],
                                      {"app-pre":dict(info,**replacement)})
            with self.subTest(change=next(iter(replacement))),self.assertRaisesRegex(fs.Stop,"incomplete_android_phases") as exc:
                release.check_android(d)
            self.assertNotIn("Permission denied",str(exc.exception))
        for name,session in (("app-post",NONCE),("app-pre","0"*32)):
            d=release.android_dossier(session,{},archived["host_boot"],SHA,archived["stage_b"],{name:info})
            with self.assertRaisesRegex(fs.Stop,"incomplete_android_phases") as exc:release.check_android(d)
            self.assertNotIn("Permission denied",str(exc.exception))

    def test_original_github_dossiers_remain_an_authenticated_failure_baseline(self):
        folder=ROOT/"evidence/v31-ci"
        pins={"linux":"13b18036a62c3246b4ce194fb1828d6ff663048622ba49796c07e6c1e63baf90",
              "android":"d33e29fa342af420674a21e4ad50b5d42f5877f60ebf779c84eda5c448b54bda"}
        for kind,pin in pins.items():
            raw=(folder/("revision-"+kind+".json")).read_bytes()
            self.assertEqual(fs.sha(raw),pin)
            old=fs.decode(raw)
            self.assertEqual(old["commit"],"9b1f3dec742576d7a01f756100a0291829de42f2")
            if kind=="android":
                self.assertEqual(old["phases"],{})
                self.assertEqual(set(old["phase_errors"].values()),{"'identity'"})
            else:
                self.assertEqual(sum(s["ok"] for s in old["suites"].values()),252)
                self.assertTrue(all(t["startup_through_exit"] for t in old["traces"].values()))

    def test_mismatching_machine_and_abi_are_not_a_complete_identity(self):
        with platform(abi="arm64-v8a"),mock.patch.object(os,"uname",return_value=mock.Mock(machine="x86_64")):
            with self.assertRaises(fs.Stop):rev.native_platform()

if __name__=="__main__":unittest.main(verbosity=2)
