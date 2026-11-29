"""Real boot-id and replay check on a disposable emulator. Fixed synthetic mission IDs."""
import contextlib,os,signal,subprocess,sys
from pathlib import Path
kit=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(kit))
import commission,custody as fs,lab,phone,worker as w
DONE="freedom-v10-c-reboot001"
PART="freedom-v10-c-partial01"
def recovery_root():
    context=Path("/proc/self/attr/current").read_bytes().rstrip(b"\0\n").decode().split(":")
    fs.need(len(context)>=3,"missing_selinux_context")
    import re
    domain=context[2]
    fs.need(domain=="runas_app" or re.fullmatch(r"untrusted_app(?:_[0-9]+)?",domain),"unexpected_test_domain")
    return phone.HOME/("freedom-finish-reboot-"+domain)
def boot():
    try:
        value=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return (value,None) if commission.boot_uuid(value) else (None,"invalid_kernel_boot_id")
    except OSError as exc:
        return None,"kernel_boot_id_errno_"+str(exc.errno)
def objects(job):
    with fs.private_dir(job,"work") as work:
        src,ids=w.snapshot(job,work)
        return {"sha":fs.sha(src),"ids":ids}
def prepare():
    ROOT=recovery_root()
    with fs.root(phone.HOME) as h: fs.mkdir(h,ROOT.name)
    with fs.root(ROOT) as base:
        for tid in (DONE,PART):
            w.seed(base,tid,fs.wire(w.envelope(tid)))
            with fs.locked(base,tid) as job:
                lab.fixture_approval(job,tid)
                lab.answer(job,tid)
                if tid==DONE: saved=w.run(job,tid)
        p=subprocess.run([sys.executable,"-I","-S","-B",str(Path(__file__).absolute()),"interrupt"],cwd="/",
                         env={"LC_ALL":"C"},capture_output=True,timeout=15)
        fs.need(p.returncode==-signal.SIGKILL,"expected_interruption")
        prior,reason=boot()
        pre={"boot":prior,"boot_error":reason,"build":w.build(),"seal":fs.sha(saved)}
        for tid in (DONE,PART):
            with fs.locked(base,tid) as job:pre[tid]=objects(job)
        fs.atomic_new(base,"pre.json",fs.wire(pre))
def verify(*,strict=True):
    ROOT=recovery_root()
    with fs.root(ROOT) as base:
        pre=fs.decode(fs.read_file(base,"pre.json"));now,error=boot()
        pair=commission.boot_uuid(now) and commission.boot_uuid(pre["boot"]) and pre["boot"]!=now
        fs.need(pre["build"]==w.build(),"changed_reboot_build")
        for tid in (DONE,PART):
            with fs.locked(base,tid) as job:
                fs.need(objects(job)==pre[tid] and fs.exists(job,"claim"),"reboot_object_or_claim_drift")
                if tid==DONE:fs.need(fs.exists(job,"sealed.json"),"missing_original_seal")
                raw=w.run(job,tid);r=fs.decode(raw)["report"]
                if tid==DONE:fs.need(fs.sha(raw)==pre["seal"] and r["status"]=="PASS","sealed_replay")
                else:fs.need(r["status"]=="OUTCOME_UNKNOWN","uncertain_replayed")
                fs.need(w.run(job,tid)==raw and objects(job)==pre[tid],"mutation_on_recovery")
        obj={"build":pre["build"],"prior_boot":pre["boot"],"current_boot":now,"same_seal":True,
             "partial_outcome":"OUTCOME_UNKNOWN","same_inodes_and_hashes":True,"distinct_kernel_boot_ids":pair,
             "prior_boot_error":pre["boot_error"],"current_boot_error":error}
        if not fs.exists(base,"observed.json"):fs.atomic_new(base,"observed.json",fs.wire(obj))
        fs.need(fs.read_file(base,"observed.json")==fs.wire(obj),"reboot_evidence_changed")
        if strict:fs.need(pair,"distinct_android_kernel_boot_ids_required")
        return obj
def main():
    fs.need(lab.disposable() is not None,"disposable_android_only");os.umask(0o077)
    if sys.argv[1:]==["prepare"]:prepare()
    elif sys.argv[1:]==["after"]:
        obs=verify(strict=False);print(fs.wire(obs).decode())
        if not obs["distinct_kernel_boot_ids"]:sys.exit(2)
    elif sys.argv[1:]==["interrupt"]:
        with fs.root(recovery_root()) as b,fs.locked(b,PART) as j:
            w.run(j,PART,lambda p:os.kill(os.getpid(),signal.SIGKILL) if p=="edit" else None)
    else:raise fs.Stop("mode")
if __name__=="__main__":main()
