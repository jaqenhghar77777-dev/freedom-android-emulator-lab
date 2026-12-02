"""Native disposable lab for the create-only worker. The permanent runtime never imports this module."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
from unittest import mock
KIT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(KIT));sys.path.insert(0,str(KIT/"ci"))
import custody as fs,lab,revision as rev,worker as w
import reboot_probe

TID="freedom-v10-r3-demo0001"
PART="freedom-v10-r3-part0001"
MODE="bridge-fixture"

def fixture_grant(job,tid):
    with contextlib.redirect_stdout(io.StringIO()),mock.patch.object(sys.stdin,"isatty",return_value=True),mock.patch.object(sys.stdout,"isatty",return_value=True):
        rev.approve(job,tid,MODE,lambda _:"APPROVE "+tid)
def answer(job,tid,program=lab.GOOD):
    raw=fs.read_file(job,"task.json",4096)
    reply=dict(schema_version=1,task_id=tid,kind="bounded_ai_answer_v1",worker="freedom-v10-termux-tool-free",
               source_sha256=fs.sha(raw),remote_shell=False,project_access=False,ai_attempted=True,
               status="answered_unverified",answer=program,diagnostics={"finish_reason":"stop"})
    _,owner=rev.grant(job,tid,MODE)
    rev.cache(job,owner,fs.wire(reply))

OTHER="freedom-v10-add-r3probe"

class RevisionMailbox(lab.Mailbox):
    def transport(self,url,key,method="GET",payload=None,**kwargs):
        path=url.removeprefix(self.b.API_REPO)
        allowed={"outbox/v10-"+self.tid+".json","inbox/"+OTHER+".json","outbox/v10-"+OTHER+".json"}
        if not url.startswith(self.b.API_REPO) or path not in allowed:
            return super().transport(url,key,method,payload,**kwargs)
        if method=="PUT":
            fs.need(path.startswith("outbox/") and path not in self.objects,"fixture_mailbox_conflict")
            self.objects[path]=base64.b64decode(payload["content"],validate=True)
            return {}
        fs.need(method=="GET","fixture_get_only")
        if path not in self.objects:return None
        return dict(encoding="base64",content=base64.b64encode(self.objects[path]).decode())

def mailbox(root,tid):
    box=RevisionMailbox(root,tid,answer=lambda:lab.synthesize(lab.TRAINING)["answer"],make_task=rev.envelope)
    b=box.b;b.BASE=root/"v1";b.CODE_DIR=b.BASE/"app";b.STATE=b.BASE/"state"
    b.GH_KEY=b.BASE/"mailbox-fixture"
    with fs.root(b.BASE) as d:fs.create_file(d,b.GH_KEY.name,b"github_pat_synthetic_local_fixture")
    return box

def inspect(job):
    saved,ident=fs.read_object(job,rev.OUTPUT,480)
    return {"source_sha256":fs.sha(saved),"inode":ident}
def offline_flow(root,*,real_tty=False):
    box=mailbox(root,TID);box.objects.clear()
    missions=root/"missions";missions.mkdir(mode=0o700)
    def command(cmd):
        with fs.root(missions) as base:rev.dispatch(cmd,base,box.b,"fixture-mailbox",MODE)
    command(["submit",TID,"Create a new synthetic bounded adjustment revision"])
    if real_tty:command(["review-next"])
    else:
        with fs.root(missions) as base:
            rev.prepare(base,TID,box.objects[box.inbox])
            with fs.locked(base,TID) as job:fixture_grant(job,TID)
    box.down=True;command(["once"])
    with fs.root(missions) as base,fs.locked(base,TID) as job:
        seal=rev.record(job,TID,MODE);original=inspect(job)
        fs.need(not fs.exists(job,"delivered") and fs.exists(job,"claim"),"outage_not_exercised")
    box.down=False;command(["once"]);command(["once"])
    # Exercise the pinned, original v1 scheduler through its ordinary poll. The
    # fixture supplies local paths and a simulated transport only.
    box.b.do_once();box.b.do_once()
    v1raw=box.objects["outbox/v10-"+TID+".json"]
    fs.need(v1raw==box.b.receipt_path(TID).read_bytes() and box.posts==1,"original_bridge_receipt_delivery")
    (root/"bridge-returned.json").write_bytes(v1raw)
    with fs.root(missions) as base,fs.locked(base,TID) as job:
        final=rev.record(job,TID,MODE);g,_=rev.grant(job,TID,MODE);r=fs.decode(final)["report"]
        fs.need(fs.read_file(job,"delivered")==fs.sha(seal).encode() and seal==final==box.objects[box.outbox]
                and original==inspect(job) and r["status"]=="PASS" and r["verified"]==w.WIN and r["replaced"]==[]
                and box.posts==1 and box.puts==2 and box.b.attempts_today()==1,"fixture_end_to_end_failed")
        (root/"returned.json").write_bytes(box.objects[box.outbox])
        return dict(status="PASS",approval="fixture",transport="fixture",proposer="bounded-local-search",actual_source=r["source"],
                    source_sha256=original["source_sha256"],seal_sha256=fs.sha(seal),report_sha256=fs.decode(seal)["report_sha256"],
                    verified=r["verified"],baseline=g["investigation"],attempted_model_calls=box.posts,attempted_uploads=box.puts,
                    bridge_receipt_returned=True,seal_returned_identical=True,same_inode_on_replay=True,one_new_file=rev.OUTPUT,replaced=[])

def unix98_pty():
    """Use the system PTY in the lab when Python omits openpty on Android."""
    import ctypes
    import re
    libc=ctypes.CDLL(None,use_errno=True)
    def fn(name,signature):
        f=getattr(libc,name);f.argtypes=signature;f.restype=ctypes.c_int
        return f
    cint=ctypes.c_int
    master=fn("posix_openpt",[cint])(os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC)
    if master<0:raise OSError(ctypes.get_errno(),"posix_openpt")
    try:
        for name in ("grantpt","unlockpt"):
            if fn(name,[cint])(master)!=0:raise OSError(ctypes.get_errno(),name)
        path=ctypes.create_string_buffer(128)
        rc=fn("ptsname_r",[cint,ctypes.POINTER(ctypes.c_char),ctypes.c_size_t])(master,path,len(path))
        if rc!=0:raise OSError(rc,"ptsname_r")
        fs.need(re.fullmatch(rb"/dev/pts/[0-9]+",path.value),"unrecognized_pty_device")
        slave=os.open(path.value,os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC|os.O_NOFOLLOW)
        if not os.isatty(master) or not os.isatty(slave):
            os.close(slave);raise fs.Stop("real_pty_required")
        return master,slave
    except BaseException:
        os.close(master);raise

def pty_review(root):
    try:
        import pty
        master,slave=pty.openpty()
    except (ImportError,AttributeError,OSError):
        master,slave=unix98_pty()
    proc=None
    marker=("Type APPROVE "+TID+": ").encode();seen=bytearray()
    try:
        proc=subprocess.Popen([sys.executable,"-I","-S","-B",__file__,"tty-child",str(root)],stdin=slave,stdout=slave,
                              stderr=slave,cwd="/",env={"LC_ALL":"C"},close_fds=True)
        end=time.monotonic()+30
        while marker not in seen and time.monotonic()<end:
            if proc.poll() is not None:break
            if select.select([master],[],[],0.2)[0]:seen.extend(os.read(master,4096))
        fs.need(seen.count(marker)==1 and b'"existing_file_edits":0' in seen and b'"model_requests":1' in seen
                and b'"investigation":' in seen and b'"adjust.r1.py"' in seen,"complete_scope_not_displayed")
        os.write(master,("APPROVE "+TID+"\n").encode())
        fs.need(proc.wait(timeout=30)==0,"interactive_flow_failed")
        while select.select([master],[],[],0.05)[0]:seen.extend(os.read(master,4096))
        fs.need(seen.count(marker)==1,"repeated_confirmation")
        raw=bytes(seen)
        (root/"terminal-transcript.txt").write_bytes(raw)
        summary=json.loads((root/"terminal-result.json").read_bytes())
        return dict(summary,approval="real-pty",confirmations=1,review_sha256=fs.sha(raw))
    finally:
        if proc and proc.poll() is None:proc.kill();proc.wait()
        os.close(master);os.close(slave)

def base_path():
    return reboot_probe.recovery_root().with_name(reboot_probe.recovery_root().name+"-revision3")
def prepare_reboot():
    basepath=base_path()
    with fs.root(basepath.parent) as h:fs.mkdir(h,basepath.name)
    with fs.root(basepath) as base:
        for tid in (TID,PART):
            rev.prepare(base,tid,fs.wire(rev.envelope(tid)))
            with fs.locked(base,tid) as job:
                fixture_grant(job,tid);answer(job,tid)
                if tid==TID:saved=rev.apply(job,tid,MODE)
        p=subprocess.run([sys.executable,"-I","-S","-B",__file__,"interrupt",str(basepath),PART,"written"],
                         cwd="/",env={"LC_ALL":"C"},capture_output=True,timeout=25)
        fs.need(p.returncode==-signal.SIGKILL,"missing_real_interruption")
        boot,error=reboot_probe.boot()
        pre=dict(boot=boot,boot_error=error,build=rev.build(),sealed=fs.sha(saved),objects={})
        for tid in (TID,PART):
            with fs.locked(base,tid) as j:pre["objects"][tid]=inspect(j)
        fs.atomic_new(base,"before-reboot.json",fs.wire(pre))
        return dict(prepared=True,killed_after_fsync=True,prior_boot=boot)
def after_reboot():
    with fs.root(base_path()) as base:
        pre=fs.decode(fs.read_file(base,"before-reboot.json"));now,error=reboot_probe.boot()
        fs.need(pre["build"]==rev.build() and reboot_probe.commission.boot_uuid(now) and
                reboot_probe.commission.boot_uuid(pre["boot"]) and pre["boot"]!=now,"physical_reboot_unproved")
        for tid in (TID,PART):
            with fs.locked(base,tid) as job:
                fs.need(fs.exists(job,"claim") and inspect(job)==pre["objects"][tid],"pre_recovery_drift")
                if tid==TID:fs.need(fs.sha(rev.record(job,tid,MODE))==pre["sealed"],"missing_prior_seal")
                raw=rev.apply(job,tid,MODE);r=fs.decode(raw)["report"]
                fs.need((tid!=TID or fs.sha(raw)==pre["sealed"]) and r["status"]==("PASS" if tid==TID else "OUTCOME_UNKNOWN")
                        and rev.apply(job,tid,MODE)==raw and inspect(job)==pre["objects"][tid],"replay_after_reboot")
        return dict(build=rev.build(),prior_boot=pre["boot"],current_boot=now,same_seal=True,same_inodes_and_hashes=True,
                    partial_outcome="OUTCOME_UNKNOWN",done_sha256=pre["sealed"])
def main(args):
    parent=lab.disposable();os.umask(0o077)
    if args in (["demo"],["tty"]):
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                r=pty_review(Path(tmp)) if args==["tty"] else offline_flow(Path(tmp))
            print(fs.wire(r).decode().strip());return
    if len(args)==2 and args[0]=="tty-child":
        root=Path(args[1]);(root/"terminal-result.json").write_bytes(fs.wire(offline_flow(root,real_tty=True)));return
    if len(args)==4 and args[0]=="interrupt":
        _,path,tid,where=args
        fs.need(tid in (TID,PART) and where in ("claim","opened","written","verified","sealed"),"test_checkpoint")
        with fs.root(Path(path)) as base,fs.locked(base,tid) as j:
            rev.apply(j,tid,MODE,lambda step:os.kill(os.getpid(),signal.SIGKILL) if step==where else None)
        raise RuntimeError("interruption did not fire")
    if len(args)==2 and args[0]=="export":
        dest=Path(args[1])
        fs.need(dest.name not in ("",".",".."),"new_export_directory_required")
        root=dest.parent.resolve(strict=True)/dest.name
        root.mkdir(mode=0o700,exist_ok=False)
        with contextlib.redirect_stdout(io.StringIO()):r=pty_review(root)
        (root/"summary.json").write_bytes(fs.wire(r));print(fs.wire(r).decode().strip());return
    fs.need(parent is not None and args in (["prepare"],["after"]),"disposable_android_phase_required")
    print(fs.wire(prepare_reboot() if args==["prepare"] else after_reboot()).decode().strip())
if __name__=="__main__":main(sys.argv[1:])
