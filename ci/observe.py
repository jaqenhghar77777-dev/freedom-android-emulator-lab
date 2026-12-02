"""Independent checker trace. Keep the exact reason and bytes for an unrecognized record."""
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

kit=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(kit))
import checker as ck, custody as fs, lab, worker as w

CAP=8192
class TraceRejected(fs.Stop):
    def __init__(self,reason,data,number=0):
        super().__init__(reason)
        self.details={"status":"BLOCKED","reason":reason,"row":number,"trace_sha256":fs.sha(data),
                      "raw_bytes":len(data),"raw_b64":base64.b64encode(data[:CAP]).decode(),
                      "raw_complete":len(data)<=CAP}

def parse_trace(data,argv):
    def reject(reason,row=0):
        raise TraceRejected(reason,data,row)
    if not data or len(data)>CAP or not data.endswith(b"\n"):reject("trace_framing")
    try:rows=data.decode("ascii").splitlines()
    except UnicodeDecodeError:reject("non_ascii_trace")
    if len(rows)>24:reject("trace_record_count")
    # Escape/quote the exact trusted executable and argv in strace's normal formatting.
    expected=re.escape("execve("+json.dumps(argv[0])+", "+json.dumps(argv)+", ")
    exec_record=re.compile(expected+r"0x[0-9a-f]+ /\* 1 vars? \*/\)\s+= 0",re.ASCII)
    terminal_signal=re.compile(r"--- SIGWINCH \{si_signo=SIGWINCH, si_code=SI_KERNEL\} ---",re.ASCII)
    pid=None;started=False;ended=False;signals=0
    for n,row in enumerate(rows,1):
        prefix=re.fullmatch(r"\s*([1-9][0-9]{0,8})\s+(.+)",row,re.ASCII)
        if not prefix:reject("unrecognized_record",n)
        if pid is None:pid=prefix[1]
        if prefix[1]!=pid:reject("unexpected_tracee",n)
        record=prefix[2]
        if n==1 and exec_record.fullmatch(record):started=True
        elif started and not ended and re.fullmatch(r"exit(?:_group)?\(0\)\s+= \?",record):ended=True
        elif started and not ended and terminal_signal.fullmatch(record):signals+=1
        elif ended and n==len(rows) and record=="+++ exited with 0 +++":pass
        else:reject("unrecognized_or_forbidden_record",n)
    if not started or not ended:reject("incomplete_trace")
    return {"observer":"unprivileged-strace","mode":"diagnose" if argv[-1]=="diagnose" else "verify",
            "startup_through_exit":True,"execve":1,"network_syscalls":0,"unexpected_children":0,
            "terminal_signals":signals,"trace_sha256":fs.sha(data),"trace":rows}

def read_capture(path):
    try:stream=path.open("rb")
    except FileNotFoundError:return b""
    with stream:
        first=stream.read(CAP+1)
        if len(first)<=CAP:return first
        digest=hashlib.sha256(first);size=len(first)
        for block in iter(lambda:stream.read(65536),b""):
            digest.update(block);size+=len(block)
    rejected=TraceRejected("trace_framing",first)
    rejected.details.update(raw_bytes=size,trace_sha256=digest.hexdigest())
    raise rejected

def observe(*,diagnose=False):
    parent=lab.disposable()
    tracer="/data/data/com.termux/files/usr/bin/strace" if parent else shutil.which("strace")
    fs.need(tracer and Path(tracer).is_file(),"strace_unavailable")
    with tempfile.TemporaryDirectory(dir=parent) as td:
        path=Path(td)/"process-network.log"
        argv=[sys.executable,"-I","-S","-B",str(kit/"checker.py")]
        if diagnose:argv.append("diagnose")
        cmd=[tracer,"-f","-qq","-s","1024","-e","trace=process,network","-o",str(path),*argv]
        p=subprocess.run(cmd,input=ck.BASE if diagnose else ck.render(lab.GOOD),cwd="/",env={"LC_ALL":"C"},
                         capture_output=True,close_fds=True,timeout=15)
        data=read_capture(path)
        if p.returncode:
            raise TraceRejected("observer_exit_"+str(p.returncode)+": "+p.stderr.decode(errors="replace")[:240],data)
        expected=dict(w.BASELINE,failures=w.EXPECTED_FAILURES) if diagnose else w.WIN
        if dict(fs.decode(p.stdout),checker_exit_code=p.returncode)!=expected:raise TraceRejected("checker_result",data)
        return parse_trace(data,argv)
if __name__=="__main__":
    try:
        fs.need(sys.argv[1:] in ([],["diagnose"]),"unknown_observer_mode")
        print(json.dumps(observe(diagnose=sys.argv[1:]==["diagnose"])))
    except TraceRejected as exc:
        print(json.dumps(exc.details));sys.exit(2)
    except (fs.Stop,OSError,ValueError,subprocess.SubprocessError) as exc:
        print(json.dumps({"status":"BLOCKED","reason":str(exc)}));sys.exit(2)
