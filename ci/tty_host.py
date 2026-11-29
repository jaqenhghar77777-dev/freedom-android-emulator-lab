"""Full fixture workflow through the same commands the phone reviews and schedules."""
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time

kit=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(kit))
import lab, custody as fs, phone, worker as w

def mission(temp):
    box=lab.Mailbox(temp,lab.TID,answer=lambda:lab.synthesize(lab.TRAINING)["answer"]);box.objects.clear()
    root=temp/"missions";root.mkdir(mode=0o700)
    def command(args):
        with fs.root(root) as base:phone.dispatch(args,base,box.b,"fixture-mailbox",mode="bridge-fixture")
    command(["submit-adjust",lab.TID,"Repair the synthetic bounded adjustment"])
    command(["review-next"])  # The parent supplies exactly one response through the PTY.
    job=root/lab.TID
    assert (job/"grant").is_file() and not (job/"claim").exists()
    box.down=True;command(["once"])
    first=(job/"sealed.json").read_bytes();inode=(job/"work/adjust.py").stat().st_ino
    assert not (job/"delivered").exists() and box.posts==1
    box.down=False;command(["once"]);command(["once"])
    assert (job/"work/adjust.py").stat().st_ino==inode
    assert first==box.objects[box.outbox]==(job/"sealed.json").read_bytes()
    assert (job/"delivered").read_bytes()==fs.sha(first).encode()
    assert box.posts==1 and box.puts==2 and box.b.attempts_today()==1
    assert fs.decode(first)["report"]["mode"]=="bridge-fixture"
    result={"status":"PASS","transport":"fixture","proposer":"bounded_local_search",
            "inference_calls":box.posts,"uploads_attempted":box.puts,
            "unique_outbox_entries":1,"supplied":fs.decode(first)["report"]["after"]["supplied"],
            "exhaustive":fs.decode(first)["report"]["after"]["exhaustive"],"returned_sha256":fs.sha(first)}
    (temp/"workflow.json").write_bytes(fs.wire(result))

def test():
    assert lab.disposable() is None
    with tempfile.TemporaryDirectory() as name:
        master,slave=pty.openpty()
        proc=None
        try:
            proc=subprocess.Popen([sys.executable,"-I","-S","-B",__file__,name],stdin=slave,stdout=slave,stderr=slave,
                                  env={"LC_ALL":"C"},close_fds=True,cwd="/")
            buf=bytearray();limit=time.monotonic()+12;marker=("Type APPROVE "+lab.TID+": ").encode()
            while marker not in buf and time.monotonic()<limit:
                if select.select([master],[],[],0.2)[0]:buf.extend(os.read(master,4096))
            assert buf.count(marker)==1 and b'"maximum_edits":1' in buf and b'"one_free_inference":true' in buf
            assert b'"investigation":' in buf and b'"report_path":' in buf and b'"protected_examples":' in buf
            os.write(master,("APPROVE "+lab.TID+"\n").encode())
            assert proc.wait(timeout=15)==0
            while select.select([master],[],[],0.05)[0]:buf.extend(os.read(master,4096))
            assert buf.count(marker)==1
            print("PASS real Linux PTY, registered goal submission, review-next, one confirmation, scheduled once, failed upload, recovery and duplicate tick")
            print((Path(name)/"workflow.json").read_text().strip())
        finally:
            os.close(master);os.close(slave)
            if proc and proc.poll() is None:proc.kill();proc.wait()
if __name__=="__main__":
    if sys.argv[1:]:mission(Path(sys.argv[1]))
    else:test()
