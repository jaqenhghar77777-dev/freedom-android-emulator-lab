"""Verify an exported v1 proposal without issuing a grant, calling a provider or editing a project."""
import os
from pathlib import Path
import re
import stat
import sys

KIT=Path(__file__).resolve().parent
sys.path.insert(0,str(KIT))
import checker
import custody as fs
import worker as w

def pinned(path,pin,limit):
    fs.need(re.fullmatch("[0-9a-f]{64}",pin),"invalid_artifact_pin")
    fd=os.open(path,fs.READ)
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(fd)
        fs.need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=limit,"unsafe_export")
        data=f.read(limit+1)
        fs.need(len(data)==info.st_size and fs.sha(data)==pin,"export_hash_mismatch")
        return data

def evaluate(task_raw,receipt_raw):
    request=fs.decode(task_raw)
    tid=request["task_id"]
    import revision
    validate=revision.registered if isinstance(tid,str) and revision.ID.fullmatch(tid) else w.registered
    task=validate(tid,task_raw)
    receipt=w.check_receipt(receipt_raw,tid,fs.sha(task_raw))
    fs.need(receipt["status"]=="answered_unverified","no_completed_answer")
    diagnosis=w.checker_result(checker.BASE,diagnose=True)
    fs.need(diagnosis==dict(w.BASELINE,failures=w.EXPECTED_FAILURES) and
            w.repair_prompt(diagnosis["failures"])==task["prompt"],"baseline_drift")
    report=dict(task_id=tid,task_sha256=fs.sha(task_raw),receipt_sha256=fs.sha(receipt_raw),
                mode="offline-receipt-verification",provider_attestation=False,model_requested=task["model"],
                committed=False,grants_created=0,investigation=diagnosis)
    try: candidate=checker.render(receipt["answer"])
    except (TypeError,ValueError,KeyError,RecursionError):
        return dict(report,status="ABSTAIN",reason="proposal_outside_grammar")
    results=w.verify(candidate)
    return dict(report,status="PASS" if results==w.WIN else "FAIL",verified=results,
                candidate_sha256=fs.sha(candidate),protected_sha256=fs.sha(checker.VECTORS))

def main(args):
    import lab
    lab.disposable()
    fs.need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and len(args)==4,
            "expected_task_path_hash_receipt_path_hash")
    result=evaluate(pinned(args[0],args[1],4096),pinned(args[2],args[3],8192))
    sys.stdout.buffer.write(fs.wire(result))
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":
    try: sys.exit(main(sys.argv[1:]))
    except (fs.Stop,OSError,KeyError,TypeError,ValueError) as exc:
        sys.exit("Rejected export: "+str(exc))
