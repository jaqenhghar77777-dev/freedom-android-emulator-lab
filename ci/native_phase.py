"""Fixed synthetic probes in the caller's real Android domain. Each probe reports independently."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

KIT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(KIT))
import commission
import custody as fs
import lab
import phone
import worker

STEPS={"pre":("alias","suite","regressions","demo","trace","prepare"),"post":("reboot","commission")}
APP_DOMAIN=re.compile(r"untrusted_app(?:_[0-9]+)?\Z")
def check_domain(lane, identity):
    fs.need(identity["emulator"] is True and identity["abi"] in ("x86_64","arm64-v8a")
            and identity["uname"]=={"x86_64":"x86_64","arm64-v8a":"aarch64"}[identity["abi"]]
            and identity["api"].isdigit(), "native_emulator_required")
    domain=identity["domain"]
    fs.need((lane=="app" and APP_DOMAIN.fullmatch(domain)) or
            (lane=="runas" and domain=="runas_app"),"wrong_process_domain")

def child(script,*args,limit=200):
    env={"HOME":str(phone.HOME),"PATH":str(phone.PREFIX)+"/bin:/system/bin","LC_ALL":"C"}
    return subprocess.run([sys.executable,"-I","-S","-B",str(KIT/script),*args],cwd="/",env=env,
                          stdin=subprocess.DEVNULL,capture_output=True,close_fds=True,timeout=limit)

def suite(script,count):
    p=child(script)
    log=p.stderr.decode(errors="replace").splitlines()
    summaries=[line for line in log if re.fullmatch(r"Ran \d+ tests? in .+s",line)]
    ok=sum(line.endswith(" ... ok") for line in log)
    errors=[line[:250] for line in log if line.startswith(("ERROR:","FAIL:","PermissionError:","AssertionError:","FAILED ("))]
    return {"passed":p.returncode==0 and ok==count and len(summaries)==1 and
            summaries[0].startswith("Ran "+str(count)+" tests in ") and log[-1:]==["OK"],
            "ok":ok,"expected":count,"failures":errors[:24],"summary":summaries[-1:]}

def alias_probe():
    # Data belongs to this fresh emulator app. Record an ordinary denial as
    # an observation. Only a genuine two-name inode rejected by custody passes.
    with tempfile.TemporaryDirectory(prefix="freedom-alias-",dir=phone.HOME) as temp,fs.root(Path(temp)) as fd:
        source="freedom-src-"+os.urandom(8).hex()
        dest=source+"-other"
        fs.create_file(fd,source,b"synthetic fixture only\n")
        before=os.stat(source,dir_fd=fd,follow_symlinks=False)
        label=subprocess.run(["/system/bin/ls","-Zd",str(Path(temp)/source)],cwd="/",env={"LC_ALL":"C"},
                             stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
        op=subprocess.run(["/system/bin/ln",str(Path(temp)/source),str(Path(temp)/dest)],cwd="/",env={"LC_ALL":"C"},
                          stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
        after=os.stat(source,dir_fd=fd,follow_symlinks=False)
        result=dict(passed=False,source=source,alias=dest,ino=before.st_ino,device=before.st_dev,
                    parent_device=os.fstat(fd).st_dev,uid=before.st_uid,mode=oct(before.st_mode & 0o777),
                    before_links=before.st_nlink,after_links=after.st_nlink,ln_rc=op.returncode,
                    stderr=op.stderr.decode(errors="replace").replace(temp,"<fixture>")[:300],
                    file_label=(label.stdout.decode(errors="replace").split() or [None])[0] if label.returncode==0 else None)
        if op.returncode:return result
        other=os.stat(dest,dir_fd=fd,follow_symlinks=False)
        if fs.identity(after)==fs.identity(other)==fs.identity(before) and after.st_nlink==other.st_nlink==2:
            try:fs.read_file(fd,source)
            except fs.Stop as exc:result["passed"]=str(exc)=="unsafe_file"
        return result

def check_step(step):
    if step=="alias":return alias_probe()
    if step=="suite": return suite("test_finish.py",commission.REQUIRED_TESTS)
    if step=="regressions": return suite("test_native.py",commission.NATIVE_TESTS)
    if step=="demo":
        p=child("lab.py")
        fs.need(p.returncode==0,"demo: "+p.stderr.decode(errors="replace")[-350:])
        d=json.loads(p.stdout.split(b"\n",1)[1]);r=d["report"]["report"]
        passed=(r["mode"]=="bridge-fixture" and r["status"]=="PASS" and r["after"]==worker.WIN and
                d["saved_and_returned_identical"] is True and d["unchanged_inode_on_replay"] is True and
                d["synthetic_model_posts"]==d["synthetic_mailbox_creates"]==1)
        return {"passed":passed,"fixture":True,"before":r["before"],"after":r["after"],"seal":d["seal_sha256"]}
    if step=="commission":
        p=child("commission.py",limit=300)
        fs.need(p.returncode==0,"commission: "+p.stderr.decode(errors="replace")[-450:])
        line=p.stdout.decode().splitlines()[-1]
        fs.need(line.startswith("FREEDOM_COMMISSION "),"commission_output_missing")
        return {"passed":True,"attestation":json.loads(line.split(" ",1)[1])}
    if step=="trace":
        observations={};passed=True
        for label,args in (("verify",()),("diagnose",("diagnose",))):
            p=child("ci/observe.py",*args); info=json.loads(p.stdout)
            observations[label]=info
            passed=passed and p.returncode==0 and info.get("startup_through_exit") is True and info.get("mode")==label
        return {"passed":passed,"observation":observations}
    fs.need(step in ("prepare","reboot"),"unknown_step")
    p=child("ci/reboot_probe.py","prepare" if step=="prepare" else "after")
    result={"passed":p.returncode==0}
    if step=="reboot" and p.stdout.strip():result["observation"]=json.loads(p.stdout)
    if p.returncode: result["error"]=p.stderr.decode(errors="replace")[-600:] or "strict_reboot_evidence_unavailable"
    return result

def evaluate(phase,execute=check_step):
    results={}
    for step in STEPS[phase]:
        try: results[step]=execute(step)
        except (fs.Stop,OSError,ValueError,KeyError,IndexError,TypeError,subprocess.SubprocessError) as exc:
            results[step]={"passed":False,"error":(type(exc).__name__+" "+str(exc))[-650:]}
    return results

def main(args):
    fs.need(len(args)==1 and args[0] in {lane+"-"+p for lane in ("runas","app") for p in STEPS},"fixed_phase")
    lane,phase=args[0].split("-")
    fs.need(lab.disposable()==str(phone.HOME) and KIT==phone.HOME/"freedom-finish-lab","fixed_disposable_kit")
    os.umask(0o077)
    with fs.root(KIT) as fd:
        nonce=fs.read_file(fd,"session",32).decode("ascii")
        fs.need(re.fullmatch("[0-9a-f]{32}",nonce),"invalid_session")
        name=args[0]
        fs.atomic_new(fd,name+".started",nonce.encode())
        record={"phase":name,"session":nonce,"passed":False,"steps":{}}
        try:
            identity=commission.native_identity()
            record["identity"]=identity
            check_domain(lane,identity)
            record["steps"]=evaluate(phase)
            record["passed"]=all(v.get("passed") is True for v in record["steps"].values())
        except (fs.Stop,OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
            record["error"]=(type(exc).__name__+" "+str(exc))[-500:]
        fs.atomic_new(fd,name+".json",fs.wire(record))
        return 0 if record["passed"] else 1
if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
