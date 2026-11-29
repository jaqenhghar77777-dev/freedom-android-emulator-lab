"""Independently reopen the shipped records and execute the shipped before/after bytes."""
import sys
from pathlib import Path
kit=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(kit))
import checker, custody as fs, worker
import prove_proposal, lab

def check(e=None):
    e=kit/"evidence" if e is None else e
    raw=(e/"sealed.json").read_bytes();obj=fs.decode(raw);r=obj["report"]
    assert raw==fs.wire(obj)==(e/"returned.json").read_bytes()
    assert fs.sha(fs.wire(r))==obj["report_sha256"]
    before=(e/"before/adjust.py").read_bytes();after=(e/"after/adjust.py").read_bytes()
    pairs=[("task.json","task_sha256"),("grant.json","grant_sha256"),("protected-tests.json","protected_sha256"),
           ("model-receipt-fixture.json","answer_receipt_sha256")]
    for name,key in pairs: assert fs.sha((e/name).read_bytes())==r[key]
    assert (e/"protected-tests.json").read_bytes()==checker.VECTORS
    assert r["mode"]=="bridge-fixture" and r["status"]=="PASS" and r["changed"]==["work/adjust.py"]
    assert before==checker.BASE and fs.sha(before)==r["before_sha256"]
    assert after==checker.render(r["proposal"]) and fs.sha(after)==r["after_sha256"]
    assert r["before"]==worker.verify(before)==worker.BASELINE
    assert r["after"]==worker.verify(after)==worker.WIN
    assert r["diff"]==worker.diff(before,after)==(e/"repair.diff").read_text()
    grant=fs.decode((e/"grant.json").read_bytes())
    assert grant["scope"]["build_sha256"]==worker.build()
    assert grant["scope"]["mode"]==r["mode"] and grant["scope"]["task_sha256"]==r["task_sha256"]
    assert grant["investigation"]==worker.checker_result(before,diagnose=True)
    assert fs.sha(fs.wire(grant["investigation"]))==r["investigation_sha256"]
    assert fs.decode((e/"edit-claim.json").read_bytes())=={"grant_sha256":r["grant_sha256"]}
    pr=prove_proposal.evaluate((e/"task.json").read_bytes(),(e/"model-receipt-fixture.json").read_bytes())
    assert pr["candidate_sha256"]==r["after_sha256"] and pr["verified"]==r["after"] and pr["provider_attestation"] is False
    summary=fs.decode((e/"summary.json").read_bytes());assert summary["report"]==obj
    assert summary["synthesis"]==lab.synthesize(lab.TRAINING)
    assert summary["synthesis"]["answer"]==r["proposal"] and summary["candidate_origin"]=="bounded local expression search"
    print("PASS actual Python bytes, measured diagnosis, task, grant, claim, proposal, tests, seal, returned bytes and diff")
    print("Before",r["before"],"after",r["after"])
    print("SHA-256 of exact returned envelope",fs.sha(raw))
if __name__=="__main__":check()
