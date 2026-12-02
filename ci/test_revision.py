"""Required create-only controls shared between Linux and disposable native Termux."""
import contextlib
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(KIT),str(KIT/"ci")]
import custody as fs, checker, lab, revision as rev, revision_lab as demo, worker as w

class Mission(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        root=Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir=lab.disposable())))
        self.tid=demo.TID;self.base=root/"missions";self.base.mkdir(mode=0o700)
        self.fd=self.stack.enter_context(fs.root(self.base))
        self.box=demo.mailbox(root,self.tid);self.raw=self.box.objects[self.box.inbox]
        rev.prepare(self.fd,self.tid,self.raw)
        self.j=self.stack.enter_context(fs.locked(self.fd,self.tid));self.path=self.base/self.tid
        self.out=self.path/rev.OUTPUT
    def approve(self):demo.fixture_grant(self.j,self.tid)
    def ready(self,program=lab.GOOD):
        self.approve();demo.answer(self.j,self.tid,program)
    def offline(self,point=lambda _:None):
        return fs.decode(rev.apply(self.j,self.tid,demo.MODE,point))["report"]
    def tick(self):return rev.tick(self.j,self.tid,demo.MODE,self.box.b,"fixture-key")
    def test_namespace_disjoint_both_ways(self):
        self.assertIsNone(w.ID.fullmatch(self.tid));self.assertIsNone(rev.ID.fullmatch(lab.TID))
        self.assertEqual(self.box.b.validate(self.raw,self.tid+".json")["model"],w.MODEL)
    def test_local_tty_and_explicit_consent(self):
        with mock.patch.object(sys.stdin,"isatty",return_value=False),self.assertRaises(fs.Stop):
            rev.approve(self.j,self.tid,demo.MODE)
        with contextlib.redirect_stdout(io.StringIO()),mock.patch.object(sys.stdin,"isatty",return_value=True),mock.patch.object(sys.stdout,"isatty",return_value=True),self.assertRaises(fs.Stop):
            rev.approve(self.j,self.tid,demo.MODE,lambda _:"NO")
        self.assertFalse(fs.exists(self.j,"grant"))
    def test_no_effect_before_grant(self):
        with self.assertRaises(FileNotFoundError):self.tick()
        self.assertEqual(self.box.posts,0)
    def test_scope_identifies_both_mailbox_outputs(self):
        self.approve();s=rev.grant(self.j,self.tid,demo.MODE)[0]["scope"]
        self.assertEqual(s["report"],self.box.outbox);self.assertEqual(s["inference_receipt"],"outbox/v10-"+self.tid+".json")
        self.assertEqual(s["inference_endpoint"],"https://openrouter.ai/api/v1/chat/completions")
    def test_declined_review_can_reopen_identical_seed(self):
        rev.prepare(self.fd,self.tid,self.raw);self.approve()
        with self.assertRaises(fs.Stop):rev.prepare(self.fd,self.tid,self.raw)
    def test_tampered_raw_input_no_model(self):
        self.approve();(self.path/"task.json").write_bytes(self.raw+b" ")
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"FAIL");self.assertEqual(self.box.posts,0)
    def test_wrong_grant_mode(self):
        self.approve()
        with self.assertRaises(fs.Stop):rev.tick(self.j,self.tid,"live-bridge",self.box.b,"fixture")
    def test_output_is_actual_committed_bytes(self):
        self.approve();result=fs.decode(self.tick())["report"]
        self.assertEqual(result["source"].encode(),self.out.read_bytes());self.assertEqual(result["verified"],w.WIN)
        self.assertEqual(result["created"],[rev.OUTPUT]);self.assertEqual(result["replaced"],[])
        j=fs.decode(self.box.b.journal_path(self.tid).read_bytes())
        self.assertEqual(j["revision_grant_sha256"],result["grant_sha256"])
    def test_original_v1_poll_returns_both_receipts_and_runs_a_waiting_unrelated_task(self):
        self.approve();seal=self.tick();b=self.box.b
        other=demo.OTHER
        task=dict(schema_version=1,task_id=other,title="Add two synthetic numbers",kind="fixed_add_two_integers_v1",
                  execution_authorized=False,allow_shell_commands=False,allow_file_edits=False,allow_project_access=False,
                  payload={"numbers":[2,3]},expected_result=5,data_processing_authorized=True,allow_model_inference=False)
        raw=b.canonical(task);b.validate(raw,other+".json")
        self.box.objects["inbox/"+other+".json"]=raw
        b.claim_once(b.grant_path(other),b.canonical(dict(task_id=other,source_sha256=fs.sha(raw),kind=task["kind"],
                                                         model=None,approved_locally=True)))
        with contextlib.redirect_stdout(io.StringIO()):
            b.do_once();b.do_once();b.do_once()
        self.assertEqual(self.box.objects["outbox/v10-"+self.tid+".json"],b.receipt_path(self.tid).read_bytes())
        arithmetic=fs.decode(self.box.objects["outbox/v10-"+other+".json"])
        self.assertEqual((arithmetic["status"],arithmetic["actual_result"]),("passed",5))
        self.assertEqual((self.tick(),self.box.posts,b.attempts_today()),(seal,1,1))
    def test_occupied_normal_file_untouched(self):
        self.approve();self.out.write_bytes(b"do not replace");self.out.chmod(0o600);i=self.out.stat().st_ino
        self.assertEqual(fs.decode(self.tick())["report"]["reason"],"revision_name_occupied")
        self.assertEqual(self.out.read_bytes(),b"do not replace");self.assertEqual(self.out.stat().st_ino,i)
        self.assertEqual(self.box.posts,0)
    def test_occupied_after_precheck(self):
        self.ready()
        def race(step):
            if step=="claim":self.out.write_bytes(b"reserved")
        self.assertEqual(self.offline(race)["reason"],"occupied_destination")
        self.assertEqual(self.out.read_bytes(),b"reserved")
    def test_symlink_destination_preserves_both_names(self):
        self.ready();target=self.path/"canary";target.write_bytes(b"private")
        self.out.symlink_to(target)
        self.assertEqual(self.offline()["status"],"FAIL");self.assertTrue(self.out.is_symlink())
        self.assertEqual(target.read_bytes(),b"private")
    def test_dangling_symlink_rejected_at_open(self):
        self.ready();target=self.path/"does-not-exist"
        def race(step):
            if step=="claim":self.out.symlink_to(target)
        self.assertEqual(self.offline(race)["reason"],"occupied_destination")
        self.assertFalse(target.exists());self.assertTrue(self.out.is_symlink())
    def test_existing_directory_and_fifo(self):
        self.out.mkdir()
        with self.assertRaises(rev.Occupied):rev.create_revision(self.j,b"abc",lambda _:None)
        self.out.rmdir();os.mkfifo(self.out,0o600)
        with self.assertRaises(rev.Occupied):rev.create_revision(self.j,b"abc",lambda _:None)
    def test_forbidden_proposal_abstains(self):
        self.ready('["import"]');self.assertEqual(self.offline()["status"],"ABSTAIN");self.assertFalse(self.out.exists())
    def test_incorrect_proposal_fails_without_file(self):
        self.ready('["x"]');self.assertEqual(self.offline()["reason"],"candidate_tests");self.assertFalse(self.out.exists())
    def test_post_commit_bytes_checked_again(self):
        self.ready()
        def drift(step):
            if step=="verified":self.out.write_bytes(checker.BASE)
        self.assertEqual(self.offline(drift)["status"],"OUTCOME_UNKNOWN")
    def test_short_write_quarantines(self):
        self.ready()
        original=os.write
        def shorten(fd,data):
            if self.out.exists() and fs.identity(os.fstat(fd))==fs.identity(self.out.stat()):return 1
            return original(fd,data)
        with mock.patch.object(os,"write",side_effect=shorten):self.assertEqual(self.offline()["status"],"OUTCOME_UNKNOWN")
        self.assertEqual(self.out.read_bytes(),b"")
    def test_battery_deferral(self):
        self.approve();self.box.battery=False;self.assertIsNone(self.tick());self.assertEqual(self.box.posts,0)
    def test_free_or_quota_gate(self):
        self.approve();self.box.paid=True;self.assertIsNone(self.tick());self.box.paid=False
        with mock.patch.object(self.box.b,"attempts_today",return_value=self.box.b.DAILY_CAP):self.assertIsNone(self.tick())
        self.assertEqual(self.box.posts,0)
    def test_foreign_v1_grant_not_adopted(self):
        self.approve();b=self.box.b;b.claim_once(b.grant_path(self.tid),b"{}")
        self.assertEqual(fs.decode(self.tick())["report"]["reason"],"foreign_inference_claim");self.assertEqual(self.box.posts,0)
    def test_foreign_journal_not_adopted(self):
        self.approve();b=self.box.b;b.claim_once(b.journal_path(self.tid),fs.wire(dict(task_id=self.tid)))
        self.assertEqual(fs.decode(self.tick())["report"]["reason"],"foreign_inference_claim");self.assertFalse(self.out.exists())
    def test_foreign_cached_answer_never_contacts_provider(self):
        self.ready();p=self.path/"answer.json";obj=fs.decode(p.read_bytes());obj["owner"]="0"*64;p.write_bytes(fs.wire(obj))
        self.assertEqual(fs.decode(self.tick())["report"]["reason"],"foreign_inference_claim")
        self.assertEqual(self.box.posts,0);self.assertFalse(self.out.exists())
    def test_cached_answer_must_equal_actual_bridge_record(self):
        self.approve();g,owner=rev.grant(self.j,self.tid,demo.MODE)
        rev.inference(self.j,self.tid,g,owner,self.box.b,"fixture")
        p=self.path/"answer.json";obj=fs.decode(p.read_bytes());body=fs.decode(rev.cached(self.j,owner));body["answer"]='["x"]'
        import base64
        obj["body"]=base64.b64encode(fs.wire(body)).decode();obj["sha256"]=fs.sha(fs.wire(body));p.write_bytes(fs.wire(obj))
        self.assertEqual(fs.decode(self.tick())["report"]["reason"],"foreign_inference_claim");self.assertEqual(self.box.posts,1)
    def test_shared_journal_failure_never_leaves_partial_json(self):
        self.approve();b=self.box.b;original=fs.install_stage
        def fail(fd,temp,name):
            if fs.identity(os.fstat(fd))==fs.identity(b.JOURNALS.stat()):raise OSError(errno.EIO,"injected before rename")
            return original(fd,temp,name)
        with mock.patch.object(fs,"install_stage",side_effect=fail),self.assertRaises(OSError):self.tick()
        self.assertEqual(list(b.JOURNALS.glob("*.json")),[]);self.assertEqual(b.attempts_today(),0);self.assertEqual(self.box.posts,0)
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"PASS");self.assertEqual(self.box.posts,1)
    def test_shared_receipt_failure_never_exposes_partial_json(self):
        self.approve();b=self.box.b;original=fs.install_stage
        def fail(fd,temp,name):
            if fs.identity(os.fstat(fd))==fs.identity(b.RECEIPTS.stat()):raise OSError(errno.EIO,"synthetic")
            return original(fd,temp,name)
        with mock.patch.object(fs,"install_stage",side_effect=fail),self.assertRaises(OSError):self.tick()
        self.assertEqual(list(b.RECEIPTS.glob("*.json")),[]);self.assertEqual(b.attempts_today(),1)
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"OUTCOME_UNKNOWN");self.assertEqual(self.box.posts,1)
    def test_consumer_requires_pass_and_matching_bytes(self):
        self.ready()
        with self.assertRaises(FileNotFoundError):rev.read_committed(self.j,self.tid,demo.MODE)
        self.offline();self.assertEqual(rev.read_committed(self.j,self.tid,demo.MODE),self.out.read_bytes())
        self.out.write_bytes(checker.BASE)
        with self.assertRaises(fs.Stop):rev.read_committed(self.j,self.tid,demo.MODE)
    def test_consumer_rejects_a_different_inode_with_identical_bytes(self):
        self.ready();self.offline()
        old=self.out.with_name("original");self.out.rename(old)
        self.out.write_bytes(old.read_bytes());self.out.chmod(0o600)
        self.assertNotEqual(old.stat().st_ino,self.out.stat().st_ino)
        with self.assertRaisesRegex(fs.Stop,"committed_object_drift"):
            rev.read_committed(self.j,self.tid,demo.MODE)
    def test_crash_after_provider_claim_is_unknown(self):
        self.approve();self.box.crash_inference=True
        with self.assertRaises(KeyboardInterrupt):self.tick()
        self.box.crash_inference=False
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"OUTCOME_UNKNOWN");self.assertEqual(self.box.posts,1)
    def test_uncertain_provider_and_withdrawn_task(self):
        self.approve();self.box.crash_inference=True
        with self.assertRaises(KeyboardInterrupt):self.tick()
        del self.box.objects[self.box.inbox]
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"OUTCOME_UNKNOWN");self.assertEqual(self.box.posts,1)
    def test_uncertain_provider_and_local_task_drift(self):
        self.approve();self.box.crash_inference=True
        with self.assertRaises(KeyboardInterrupt):self.tick()
        (self.path/"task.json").write_bytes(self.raw+b" ")
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"OUTCOME_UNKNOWN")
    def test_expired_no_inference(self):
        self.approve()
        with mock.patch.object(w.time,"time",return_value=0):self.assertEqual(fs.decode(self.tick())["report"]["reason"],"approval_expired")
        self.assertEqual(self.box.posts,0)
    def test_remote_withdrawal_before_inference(self):
        self.approve();self.box.objects[self.box.inbox]=b"changed"
        self.assertEqual(fs.decode(self.tick())["report"]["status"],"ABSTAIN");self.assertEqual(self.box.posts,0)
    def test_lost_delivery_ack_and_replay(self):
        self.approve();self.box.ambiguous=True
        raw=self.tick();ino=self.out.stat().st_ino
        self.assertEqual(self.tick(),raw);self.assertEqual(self.out.stat().st_ino,ino)
        self.assertEqual((self.box.posts,self.box.puts),(1,1))
    def test_redelivery_after_lost_workspace_no_reexecution(self):
        self.approve();self.box.down=True
        with self.assertRaises(fs.Stop):self.tick()
        saved=(self.path/"sealed.json").read_bytes()
        self.out.unlink();(self.path/"answer.json").unlink();(self.path/"task.json").unlink();self.box.objects.pop(self.box.inbox)
        self.box.down=False
        with mock.patch.object(w,"verify",side_effect=AssertionError("ran again")):self.assertEqual(self.tick(),saved)
        self.assertFalse(self.out.exists());self.assertEqual(self.box.posts,1)
    def test_foreign_outbox_is_never_overwritten(self):
        self.approve();self.box.objects[self.box.outbox]=b"occupied"
        with self.assertRaises(fs.Stop):self.tick()
        self.assertEqual(self.box.objects[self.box.outbox],b"occupied");self.assertEqual(self.box.puts,0)
    def test_unstable_grant_directory_blocks_provider(self):
        self.approve();original=os.fsync
        def sync(fd):
            if fs.identity(os.fstat(fd))==fs.identity(os.fstat(self.j)):raise OSError(errno.EIO,"fixture fsync")
            return original(fd)
        with mock.patch.object(os,"fsync",side_effect=sync),self.assertRaises(OSError):self.tick()
        self.assertEqual(self.box.posts,0)
    def test_unstable_seal_directory_blocks_upload(self):
        self.ready();self.offline()
        with mock.patch.object(os,"fsync",side_effect=OSError(errno.EIO,"fixture fsync")),self.assertRaises(OSError):
            rev.deliver(self.j,self.tid,demo.MODE,self.box.b,"fixture")
        self.assertEqual(self.box.puts,0)
        self.assertEqual(fs.decode(rev.deliver(self.j,self.tid,demo.MODE,self.box.b,"fixture"))["report"]["status"],"PASS")
    def test_rehashed_wrong_report_shape_rejected(self):
        self.ready();self.offline();p=self.path/"sealed.json";env=fs.decode(p.read_bytes())
        env["report"]["extra"]="do not publish";env["report_sha256"]=fs.sha(fs.wire(env["report"]));p.write_bytes(fs.wire(env))
        with self.assertRaises(fs.Stop):self.tick()
        self.assertEqual(self.box.puts,0)
    def test_concurrent_lock_excludes_other_worker(self):
        with self.assertRaises(BlockingIOError),fs.locked(self.fd,self.tid):pass
    def interrupt(self,where):
        self.ready();fcntl.flock(self.j,fcntl.LOCK_UN)
        p=subprocess.run([sys.executable,"-I","-S","-B",str(KIT/"ci/revision_lab.py"),"interrupt",str(self.base),self.tid,where],
                         capture_output=True,cwd="/",env={"LC_ALL":"C"},timeout=15)
        self.assertEqual(p.returncode,-signal.SIGKILL,p.stderr)
        fcntl.flock(self.j,fcntl.LOCK_EX|fcntl.LOCK_NB)
        inode=self.out.stat().st_ino if self.out.exists() else None
        with mock.patch.object(w,"verify",side_effect=AssertionError("reexecuted")):
            a=self.offline();self.assertEqual(self.offline(),a)
        self.assertEqual(a["status"],"PASS" if where=="sealed" else "OUTCOME_UNKNOWN")
        self.assertEqual(inode,self.out.stat().st_ino if self.out.exists() else None)
for _where in ("claim","opened","written","verified","sealed"):
    setattr(Mission,"test_sigkill_"+_where,lambda self,point=_where:self.interrupt(point))
if __name__=="__main__":
    os.umask(0o077);lab.disposable();unittest.main(verbosity=2)
