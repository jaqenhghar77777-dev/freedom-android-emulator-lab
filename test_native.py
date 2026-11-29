"""Non-root regressions for Android path selection, observable investigation and grant recovery."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest import mock

KIT=Path(__file__).resolve().parent
sys.path.insert(0,str(KIT))
import checker
import custody as fs
import lab
import phone
import prove_proposal as proof
import worker as w

class Anchor(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        self.temp=Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir=lab.disposable())))
        self.home=self.temp/"home";self.home.mkdir(mode=0o700)
        self.state=self.home/"state";self.state.mkdir(mode=0o700)
        self.stack.enter_context(mock.patch.object(fs,"TERMUX_HOME",self.home))
        self.stack.enter_context(mock.patch.object(fs,"on_android",return_value=True))

    def test_denied_root_listing_and_search_only_ancestor(self):
        original=os.open
        def android_open(name,flags,*a,**kw):
            if str(name)=="/":raise PermissionError(13,"root listing denied")
            return original(name,flags,*a,**kw)
        with mock.patch.object(os,"open",side_effect=android_open):
            # The OS-controlled parent permits traversal only.
            self.temp.chmod(0o100)
            try:
                with fs.root(self.state) as fd:
                    fs.create_file(fd,"one",b"ok")
                    self.assertEqual(fs.read_file(fd,"one"),b"ok")
            finally:self.temp.chmod(0o700)
    def test_no_outside_or_prefix_confusion(self):
        for p in (self.temp, self.temp/"home-fake",self.home/".."/"home"/"state",Path("state"),Path("//data/x")):
            with self.subTest(p=p),self.assertRaises(fs.Stop),fs.root(p):pass
    def test_ignores_home_environment(self):
        with mock.patch.dict(os.environ,{"HOME":str(self.temp)}),self.assertRaises(fs.Stop),fs.root(self.temp):pass
    def test_symlink_anchor(self):
        self.home.rename(self.temp/"replaced");self.home.symlink_to(self.temp/"replaced",target_is_directory=True)
        with self.assertRaises(OSError),fs.root(self.state):pass
    def test_symlink_intermediate(self):
        (self.home/"link").symlink_to(self.state,target_is_directory=True)
        (self.state/"deeper").mkdir(mode=0o700)
        with self.assertRaises(OSError),fs.root(self.home/"link/deeper"):pass
    def test_refuses_writable_ancestor(self):
        self.home.chmod(0o777)
        with self.assertRaises(fs.Stop),fs.root(self.state):pass
    def test_private_target_mandatory(self):
        self.state.chmod(0o755)
        with self.assertRaises(fs.Stop),fs.root(self.state):pass
    def test_named_anchor_replaced(self):
        with self.assertRaisesRegex(fs.Stop,"rebound_directory"),fs.root(self.state):
            self.home.rename(self.temp/"old")
            self.home.mkdir(mode=0o700)

class Mission(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        self.tmp=Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir=lab.disposable())))
        self.fd=self.stack.enter_context(fs.root(self.tmp));self.raw=fs.wire(w.envelope(lab.TID))
        phone.prepare_review(self.fd,lab.TID,self.raw)
        self.job=self.stack.enter_context(fs.locked(self.fd,lab.TID))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    def grant(self):
        lab.fixture_approval(self.job,lab.TID)
    def test_actual_diagnosis_matches_prompt(self):
        self.grant()
        raw,g=w.load_grant(self.job,lab.TID)
        self.assertEqual(len(g["investigation"]["failures"]),3)
        self.assertEqual(w.repair_prompt(g["investigation"]["failures"]),fs.decode(self.raw)["prompt"])
        self.assertEqual(w.checker_result(checker.render(lab.GOOD),diagnose=True)["failures"],[])
    def test_counterexample_drift_refused_before_confirmation(self):
        bad=dict(w.BASELINE,failures=list(reversed(w.EXPECTED_FAILURES)))
        with mock.patch.object(w,"checker_result",return_value=bad),self.assertRaises(fs.Stop):
            w.approve(self.job,lab.TID,"offline-fixture",lambda _:self.fail("asked to approve changed investigation"))
        self.assertFalse(fs.exists(self.job,"grant"))
    def test_grant_carries_observation_to_report(self):
        self.grant();lab.answer(self.job,lab.TID)
        r=fs.decode(w.run(self.job,lab.TID))["report"]
        _,g=w.load_grant(self.job,lab.TID)
        self.assertEqual(r["investigation_sha256"],fs.sha(fs.wire(g["investigation"])))
    def test_altered_investigation_fails_closed(self):
        self.grant();p=self.tmp/lab.TID/"grant";g=fs.decode(p.read_bytes())
        g["investigation"]["failures"]=[];p.write_bytes(fs.wire(g))
        with self.assertRaises(fs.Stop):w.run(self.job,lab.TID)
    def test_decline_then_review_without_reseeding(self):
        with self.assertRaises(fs.Stop):w.approve(self.job,lab.TID,"offline-fixture",lambda _:"NO")
        s=self.tmp/lab.TID/"work/adjust.py";ino=s.stat().st_ino
        phone.prepare_review(self.fd,lab.TID,self.raw);self.grant()
        self.assertEqual(s.stat().st_ino,ino);self.assertFalse(fs.exists(self.job,"claim"))
    def test_used_id_never_again_reviewable(self):
        self.grant();self.assertFalse(phone.reviewable(self.fd,lab.TID))
        with self.assertRaises(fs.Stop):phone.prepare_review(self.fd,lab.TID,self.raw)
    def test_reinitiated_review_different_task_rejected(self):
        with self.assertRaises(fs.Stop):phone.prepare_review(self.fd,lab.TID,fs.wire(w.envelope(lab.TID,"changed")))
    def test_incomplete_seed_stays_unusable(self):
        (self.tmp/lab.TID/"task.json").unlink()
        self.assertFalse(phone.reviewable(self.fd,lab.TID))
        with self.assertRaises(fs.Stop):phone.prepare_review(self.fd,lab.TID,self.raw)
    def test_corrupt_unapproved_mission_leaves_review_queue(self):
        (self.tmp/lab.TID/"work/adjust.py").write_bytes(b"drift")
        self.assertFalse(phone.reviewable(self.fd,lab.TID))
    def export(self,program):
        self.grant();lab.answer(self.job,lab.TID,program)
        return fs.read_file(self.job,"answer.json")
    def test_receipt_verifier_no_edit_or_claim(self):
        raw=self.export(lab.GOOD);s=self.tmp/lab.TID/"work/adjust.py";identity=s.stat().st_ino
        r=proof.evaluate(self.raw,raw)
        self.assertEqual(r["status"],"PASS");self.assertFalse(r["provider_attestation"])
        self.assertFalse(r["committed"]);self.assertEqual(s.stat().st_ino,identity)
        self.assertEqual(s.read_bytes(),checker.BASE);self.assertFalse(fs.exists(self.job,"claim"))
    def test_receipt_verifier_rejects_bad_pins_and_alias(self):
        p=self.tmp/"export";p.write_bytes(self.raw)
        self.assertEqual(proof.pinned(p,fs.sha(self.raw),4096),self.raw)
        with self.assertRaises(fs.Stop):proof.pinned(p,"0"*64,4096)
        alias=self.tmp/"alias";alias.symlink_to(p)
        with self.assertRaises(OSError):proof.pinned(alias,fs.sha(self.raw),4096)
    def test_receipt_verifier_wrong_task(self):
        raw=self.export(lab.GOOD)
        with self.assertRaises(fs.Stop):proof.evaluate(fs.wire(w.envelope(lab.TID,"other")),raw)
    def test_receipt_verifier_fail_and_abstain(self):
        raw=self.export('["x"]')
        self.assertEqual(proof.evaluate(self.raw,raw)["status"],"FAIL")
        receipt=fs.decode(raw);receipt["answer"]='["unregistered"]'
        self.assertEqual(proof.evaluate(self.raw,fs.wire(receipt))["status"],"ABSTAIN")

class Synthesis(unittest.TestCase):
    def test_composes_without_installed_fixture_answer(self):
        with mock.patch.object(lab,"GOOD","unusable canned answer"):
            search=lab.synthesize(lab.TRAINING)
        self.assertEqual(w.verify(checker.render(search["answer"])),w.WIN)
        self.assertGreater(search["evaluated"],50)
    def test_same_search_solves_different_goal(self):
        training=[[x,d,c,d-x] for x,d,c,_ in lab.TRAINING]
        proposed=lab.synthesize(training)
        self.assertEqual(json.loads(proposed["answer"]),["d","x","sub"])
    def test_search_budget_and_inputs_are_bounded(self):
        with self.assertRaisesRegex(fs.Stop,"budget_exhausted"):lab.synthesize(lab.TRAINING,budget=4)
        with self.assertRaises(fs.Stop):lab.synthesize([[True,0,0,0]])

class Schedule(unittest.TestCase):
    def test_registers_fixed_battery_network_job_once(self):
        script=str(phone.KIT/"scheduled.sh")
        with mock.patch.object(phone.subprocess,"check_output",side_effect=["No jobs found\n","response 1\nPending Job 31741: "+script]) as call:
            phone.schedule()
        args=call.call_args_list[1].args[0]
        self.assertEqual(args[1:],["--script",script,"--job-id","31741","--period-ms","1800000",
                                   "--network","any","--battery-not-low","true","--persisted","true"])
    def test_same_job_never_reregistered(self):
        with mock.patch.object(phone.subprocess,"check_output",return_value="Pending Job 31741: "+str(phone.KIT/"scheduled.sh")+"    periodic") as call:
            phone.schedule();self.assertEqual(call.call_count,1)
    def test_collision_or_unknown_listing_preserves_existing_jobs(self):
        for text in ("Pending Job 31741: /another/job    periodic","unknown response"):
            with mock.patch.object(phone.subprocess,"check_output",return_value=text) as call,self.assertRaises(fs.Stop):
                phone.schedule()
            self.assertEqual(call.call_count,1)

if __name__=="__main__":
    os.umask(0o077);lab.disposable();unittest.main(verbosity=2)
