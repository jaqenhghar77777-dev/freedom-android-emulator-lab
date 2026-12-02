"""Recompute each link from the exported synthetic task to the actual code and delivered report."""
import base64
from pathlib import Path
import sys
KIT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(KIT),str(KIT/"ci")]
import checker, custody as fs, lab, prove_proposal, revision as rev, revision_release as release, worker as w

def check():
    lab.disposable()
    e=KIT/"evidence/revision"
    def read(name):return (e/name).read_bytes()
    def data(name):return fs.decode(read(name))
    raw=read("task.json");tid=data("task.json")["task_id"];task=rev.registered(tid,raw)
    g=data("grant");s=g["scope"];owner=fs.sha(read("grant"));summary=data("summary.json")
    journal=data("inference-journal.json");answer=data("answer.json");receipt=read("inference-receipt.json")
    obj=data("sealed.json");r=obj["report"];source=read(rev.OUTPUT)
    fs.need(g==fs.decode(fs.wire(g)) and read("grant")==fs.wire(g) and s["mode"]=="bridge-fixture" and
            s["id"]==tid and s["policy"]==rev.POLICY and s["title"]==task["title"] and
            s["task_sha256"]==fs.sha(raw) and s["build"]==rev.build() and s["existing_file_edits"]==0 and
            s["create"]==[rev.OUTPUT] and s["model_requests"]==1 and s["model"]==w.MODEL and
            s["baseline_sha256"]==fs.sha(checker.BASE) and s["tests_sha256"]==fs.sha(checker.VECTORS) and
            g["investigation"]==w.checker_result(checker.BASE,diagnose=True),"wrong_grant_or_baseline")
    fs.need(read("claim")==owner.encode() and journal["revision_grant_sha256"]==answer["owner"]==owner and
            journal["source_sha256"]==s["task_sha256"] and journal["model"]==w.MODEL and journal["task_id"]==tid and
            read("bridge-returned.json")==base64.b64decode(answer["body"],validate=True)==receipt and answer["sha256"]==fs.sha(receipt),"unbound_answer")
    accepted=w.check_receipt(receipt,tid,s["task_sha256"]);origin=lab.synthesize(lab.TRAINING)["answer"]
    independent=prove_proposal.evaluate(raw,receipt)
    fs.need(accepted["answer"]==origin==r["proposal"] and independent["status"]=="PASS" and
            independent["provider_attestation"] is False and independent["grants_created"]==0 and
            independent["candidate_sha256"]==fs.sha(source),"candidate_proof")
    fs.need(source==checker.render(origin)==r["source"].encode("ascii") and
            fs.sha(source)==r["source_sha256"]==summary["source_sha256"] and
            r["source_identity_sha256"]==fs.sha(read("original-identity.json")) and
            r["created"]==[rev.OUTPUT] and r["replaced"]==[] and r["grant_sha256"]==owner and
            r["task_sha256"]==fs.sha(raw) and r["policy"]==rev.POLICY and r["mode"]==s["mode"] and r["build"]==rev.build() and
            r["receipt_sha256"]==fs.sha(receipt) and r["investigation_sha256"]==fs.sha(fs.wire(g["investigation"])) and
            r["tests_sha256"]==s["tests_sha256"] and r["baseline_sha256"]==s["baseline_sha256"] and
            r["verified"]==w.verify(source)==w.WIN and r["status"]=="PASS","actual_source_failed")
    fs.need(obj["report_sha256"]==fs.sha(fs.wire(r))==summary["report_sha256"] and
            read("sealed.json")==fs.wire(obj)==read("returned.json") and
            fs.sha(read("returned.json")).encode()==read("delivered")==summary["seal_sha256"].encode(),"delivery_proof")
    fs.need(summary["actual_source"].encode("ascii")==source,"summary_source_drift")
    transcript=read("terminal-transcript.txt")
    fs.need(transcript.count(("Type APPROVE "+tid+": ").encode())==1 and
            ("APPROVE "+tid+"\r\n").encode() in transcript and fs.sha(transcript)==summary["review_sha256"],"terminal_proof")
    release.proof_result(summary,"real-pty")
    print("Verified task, single grant, journal, receipt, proposal, created source, original identity, independent tests and byte-identical delivery.")
    print("Actual source SHA-256",fs.sha(source))
    print("Returned seal SHA-256",fs.sha(read("returned.json")))
if __name__=="__main__":check()
