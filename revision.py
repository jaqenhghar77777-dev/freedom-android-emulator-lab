"""Create one new, separately named synthetic code revision under one local grant."""
import base64
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

KIT=Path(__file__).resolve().parent
sys.path.insert(0,str(KIT))
import checker
import custody as fs
import phone
import worker as w

POLICY="synthetic-adjust-create-revision-v3"
ID=re.compile(r"freedom-v10-r3-[a-z0-9]{8,20}",re.ASCII)
MODES=("bridge-fixture","live-bridge")
RUNTIME=("checker.py","custody.py","worker.py","phone.py","revision.py","revision-job.sh")
DIRECTORY=phone.HOME/".freedom-revisions"
OUTPUT="adjust.r1.py"
HEX=re.compile("[0-9a-f]{64}",re.ASCII)
EXPECTED_DIAG=dict(w.BASELINE,failures=w.EXPECTED_FAILURES)
class Occupied(fs.Stop):
    pass
class ForeignClaim(fs.Stop):
    pass

def build():
    hashes={}
    for name in RUNTIME:
        fd=os.open(KIT/name,fs.READ)
        with os.fdopen(fd,"rb") as f:
            info=os.fstat(fd)
            fs.need(stat.S_ISREG(info.st_mode) and info.st_uid in (0,os.getuid()) and
                    not info.st_mode & 0o022 and info.st_nlink==1 and info.st_size<=100000,"unsafe_runtime")
            raw=f.read(100001)
            fs.need(len(raw)==info.st_size and os.fstat(fd).st_ctime_ns==info.st_ctime_ns,"runtime_changed")
            hashes[name]=fs.sha(raw)
    return fs.sha(fs.wire(hashes))

def mission_id(tid):
    fs.need(type(tid) is str and ID.fullmatch(tid),"revision_id_required")
    return tid

def envelope(tid,title=w.DEFAULT_GOAL):
    mission_id(tid)
    fs.need(type(title) is str and 1<=len(title)<=96 and title==title.strip() and
            all(32<=ord(ch)<127 for ch in title),"invalid_goal_label")
    return dict(schema_version=1,task_id=tid,title=title,kind="bounded_ai_answer_v1",execution_authorized=False,
                allow_shell_commands=False,allow_file_edits=False,allow_project_access=False,
                model=w.MODEL,prompt=w.PROMPT,model_inference_authorized=True)

def registered(tid,raw):
    fs.need(type(raw) is bytes and len(raw)<=4096,"invalid_task_size")
    task=fs.decode(raw)
    fs.need(type(task) is dict and fs.wire(task)==fs.wire(envelope(tid,task.get("title"))),"unregistered_task")
    return task

def scope(job,tid,mode,title,digest):
    envelope(tid,title)
    fs.need(mode in MODES and type(digest) is str and HEX.fullmatch(digest),"invalid_scope")
    return dict(version=3,policy=POLICY,id=tid,mode=mode,title=title,build=build(),
                job=fs.identity(os.fstat(job)),task_sha256=digest,baseline_sha256=fs.sha(checker.BASE),
                tests_sha256=fs.sha(checker.VECTORS),model=w.MODEL,model_requests=1,existing_file_edits=0,
                create=[OUTPUT],report="outbox/"+tid+".json",inference_receipt="outbox/v10-"+tid+".json",
                inference_endpoint="https://openrouter.ai/api/v1/chat/completions",expiry_seconds=w.LIFE)

def prepare(base,tid,raw):
    registered(tid,raw)
    if not fs.exists(base,tid):
        fs.mkdir(base,tid)
        with fs.private_dir(base,tid) as job:fs.create_file(job,"task.json",raw)
    with fs.private_dir(base,tid) as job:
        fs.need(set(fs.names(job))=={"task.json"} and fs.read_file(job,"task.json",4096)==raw,"used_or_incomplete_id")

def approve(job,tid,mode,ask=input):
    fs.need(sys.stdin.isatty() and sys.stdout.isatty(),"local_tty_required")
    fs.need(set(fs.names(job))=={"task.json"},"used_or_incomplete_id")
    raw=fs.read_file(job,"task.json",4096);task=registered(tid,raw)
    shown=scope(job,tid,mode,task["title"],fs.sha(raw))
    actual=w.checker_result(checker.BASE,diagnose=True)
    fs.need(actual==EXPECTED_DIAG and w.repair_prompt(actual["failures"])==task["prompt"],"baseline_changed")
    print(fs.wire(dict(scope=shown,baseline=checker.BASE.decode(),protected_examples=checker.EXAMPLES,
                       investigation=actual,model_prompt=task["prompt"],proposal_tokens=31,
                       on_uncertain_commit="quarantine; no second creation")).decode().strip(),flush=True)
    fs.need(ask("Type APPROVE "+tid+": ")=="APPROVE "+tid,"declined")
    fs.need(set(fs.names(job))=={"task.json"} and fs.read_file(job,"task.json",4096)==raw and
            scope(job,tid,mode,task["title"],fs.sha(raw))==shown,"changed_during_approval")
    fs.atomic_new(job,"grant",fs.wire(dict(scope=shown,issued=int(time.time()),investigation=actual)))

def grant(job,tid,mode):
    raw=fs.read_file(job,"grant")
    g=fs.decode(raw);s=g["scope"]
    fs.need(raw==fs.wire(g) and set(g)=={"scope","issued","investigation"} and type(g["issued"]) is int
            and fs.wire(g["investigation"])==fs.wire(EXPECTED_DIAG) and
            fs.wire(s)==fs.wire(scope(job,tid,mode,s["title"],s["task_sha256"])),"bad_revision_grant")
    os.fsync(job)  # A visible name after an earlier failed rename/fsync is insufficient.
    return g,fs.sha(raw)

def stable(job,tid,s):
    raw=fs.read_file(job,"task.json",4096)
    fs.need(fs.sha(raw)==s["task_sha256"] and registered(tid,raw)["title"]==s["title"],"task_changed")
    return raw

def create_revision(job,code,checkpoint):
    # Fixed literal filename, one exclusive create. No rename, unlink, truncation or update path.
    try:fd=os.open(OUTPUT,fs.CREATE,0o600,dir_fd=job)
    except FileExistsError:raise Occupied("revision_name_occupied") from None
    try:
        info=os.fstat(fd);ident=fs.identity(info)
        fs.need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and
                info.st_uid==os.getuid() and info.st_size==0 and info.st_nlink==1,"unexpected_created_inode")
        checkpoint("opened")
        fs.need(os.write(fd,code)==len(code),"short_revision_write")
        os.fsync(fd)
        fs.need(os.fstat(fd).st_nlink==1,"revision_alias")
    finally:os.close(fd)
    os.fsync(job);checkpoint("written")
    saved,found=fs.read_object(job,OUTPUT,480)
    fs.need(saved==code and found==ident,"wrong_committed_revision")
    return saved,ident

def record(job,tid,mode):
    raw=fs.read_file(job,"sealed.json",8192);outer=fs.decode(raw);r=outer["report"]
    g,digest=grant(job,tid,mode);s=g["scope"]
    fs.need(raw==fs.wire(outer) and set(outer)=={"report","report_sha256"} and outer["report_sha256"]==fs.sha(fs.wire(r))
            and r["id"]==tid and r["policy"]==POLICY and r["mode"]==mode and
            r["grant_sha256"]==digest and r["task_sha256"]==s["task_sha256"] and
            r["tests_sha256"]==s["tests_sha256"] and r["baseline_sha256"]==s["baseline_sha256"] and
            r["investigation_sha256"]==fs.sha(fs.wire(g["investigation"])) and r["build"]==s["build"] and
            r["status"] in ("PASS","FAIL","ABSTAIN","OUTCOME_UNKNOWN"),"invalid_revision_seal")
    fields={"id","policy","mode","build","status","reason","grant_sha256","task_sha256","baseline_sha256",
            "tests_sha256","investigation_sha256"}
    reasons={"PASS":{"new_revision_committed_and_verified"},
             "FAIL":{"local_task_conflict","revision_name_occupied","candidate_tests","occupied_destination","precreation_failure"},
             "ABSTAIN":{"foreign_inference_claim","mailbox_task_changed","invalid_bound_receipt","approval_expired","inference_incomplete",
                        "proposal_outside_grammar","approval_expired_before_creation"},
             "OUTCOME_UNKNOWN":{"unsealed_creation_claim","inference_uncertain","uncertain_creation"}}
    fs.need(r["reason"] in reasons[r["status"]],"invalid_report_reason")
    if r["status"]=="PASS":
        fields.update(("created","replaced","source","source_sha256","source_identity_sha256","verified","proposal","receipt_sha256"))
        candidate=checker.render(r["proposal"])
        fs.need(fs.read_file(job,"claim")==digest.encode() and r["created"]==[OUTPUT] and
                r["replaced"]==[] and r["source"]==candidate.decode() and r["source_sha256"]==fs.sha(candidate)
                and HEX.fullmatch(r["source_identity_sha256"]) and fs.wire(r["verified"])==fs.wire(w.WIN) and HEX.fullmatch(r["receipt_sha256"]),"invalid_revision_pass")
    elif r["reason"]=="candidate_tests":
        fields.add("candidate")
        result=r["candidate"]
        fs.need(isinstance(result,dict) and set(result)==set(w.WIN) and all(type(v) is int for v in result.values())
                and result["supplied_total"]==5 and result["exhaustive_total"]==405 and result["checker_exit_code"]==0
                and 0<=result["supplied"]<=5 and 0<=result["exhaustive"]<=405 and result!=w.WIN,"invalid_failed_tests")
    fs.need(set(r)==fields,"unexpected_report_fields")
    os.fsync(job)
    return raw

def read_committed(job,tid,mode):
    r=fs.decode(record(job,tid,mode))["report"]
    fs.need(r["status"]=="PASS","no_committed_revision")
    raw,ident=fs.read_object(job,OUTPUT,480)
    fs.need(raw==r["source"].encode("ascii") and fs.sha(raw)==r["source_sha256"] and
            fs.sha(fs.wire(ident))==r["source_identity_sha256"],"committed_object_drift")
    return raw

def cache(job,owner,receipt):
    data=dict(owner=owner,sha256=fs.sha(receipt),body=base64.b64encode(receipt).decode("ascii"))
    fs.atomic_new(job,"answer.json",fs.wire(data))

def cached(job,owner):
    raw=fs.read_file(job,"answer.json",16384)
    obj=fs.decode(raw)
    fs.need(isinstance(obj,dict) and set(obj)=={"owner","sha256","body"} and raw==fs.wire(obj)
            and obj["owner"]==owner and isinstance(obj["body"],str),"wrong_cached_approval")
    body=base64.b64decode(obj["body"],validate=True)
    fs.need(len(body)<=8192 and fs.sha(body)==obj["sha256"],"wrong_cached_receipt")
    return body

def finish(job,g,digest,status,reason,**fields):
    s=g["scope"]
    report=dict(id=s["id"],policy=POLICY,mode=s["mode"],build=s["build"],status=status,reason=reason,
                grant_sha256=digest,task_sha256=s["task_sha256"],baseline_sha256=s["baseline_sha256"],
                tests_sha256=s["tests_sha256"],investigation_sha256=fs.sha(fs.wire(g["investigation"])),**fields)
    fs.atomic_new(job,"sealed.json",fs.wire(dict(report=report,report_sha256=fs.sha(fs.wire(report)))))
    return record(job,s["id"],s["mode"])

def apply(job,tid,mode,checkpoint=lambda point:None):
    if fs.exists(job,"sealed.json"):return record(job,tid,mode)
    g,digest=grant(job,tid,mode);s=g["scope"]
    def done(status,reason,**details):return finish(job,g,digest,status,reason,**details)
    if fs.exists(job,"claim"):
        fs.need(fs.read_file(job,"claim")==digest.encode(),"damaged_creation_claim")
        return done("OUTCOME_UNKNOWN","unsealed_creation_claim")
    r=None
    if fs.exists(job,"answer.json"):
        try:
            answer=cached(job,digest);r=w.check_receipt(answer,tid,s["task_sha256"])
        except (fs.Stop,OSError,ValueError,KeyError,TypeError,AttributeError):return done("ABSTAIN","invalid_bound_receipt")
    if r is not None and r.get("status")=="outcome_unknown":return done("OUTCOME_UNKNOWN","inference_uncertain")
    try:stable(job,tid,s)
    except (fs.Stop,OSError):return done("FAIL","local_task_conflict")
    if fs.exists(job,"withdrawn"):return done("ABSTAIN","mailbox_task_changed")
    if not w.current(g):return done("ABSTAIN","approval_expired")
    if fs.exists(job,OUTPUT):return done("FAIL","revision_name_occupied")
    if r is None:return None
    if r.get("status")!="answered_unverified":return done("ABSTAIN","inference_incomplete")
    try: candidate=checker.render(r["answer"])
    except (KeyError,ValueError,TypeError,RecursionError):return done("ABSTAIN","proposal_outside_grammar")
    fs.atomic_new(job,"claim",digest.encode());checkpoint("claim")
    created=False
    try:
        result=w.verify(candidate)
        if result!=w.WIN:return done("FAIL","candidate_tests",candidate=result)
        stable(job,tid,s)
        if not w.current(g):return done("ABSTAIN","approval_expired_before_creation")
        created=True
        actual,ident=create_revision(job,candidate,checkpoint)
        result=w.verify(actual);checkpoint("verified")
        fs.need(result==w.WIN and fs.read_object(job,OUTPUT,480)==(actual,ident),"postverification_drift")
        raw=done("PASS","new_revision_committed_and_verified",created=[OUTPUT],replaced=[],
                 source=actual.decode("ascii"),source_sha256=fs.sha(actual),source_identity_sha256=fs.sha(fs.wire(ident)),
                 verified=result,proposal=r["answer"],
                 receipt_sha256=fs.sha(answer))
    except Occupied:return done("FAIL","occupied_destination")
    except (fs.Stop,OSError,ValueError,subprocess.SubprocessError):
        if fs.exists(job,"sealed.json"):return record(job,tid,mode)
        return done("OUTCOME_UNKNOWN" if created else "FAIL","uncertain_creation" if created else "precreation_failure")
    checkpoint("sealed")
    return raw

def deliver(job,tid,mode,b,key):
    saved=record(job,tid,mode);pin=fs.sha(saved).encode()
    if fs.exists(job,"delivered"):
        fs.need(fs.read_file(job,"delivered")==pin,"invalid_delivery_ack")
        return saved
    path="outbox/"+tid+".json";remote=b.get_remote(path,key)
    if remote is None:
        try:b.request_json(b.API_REPO+path,key,method="PUT",payload=dict(message="Return verified synthetic revision",
                                content=base64.b64encode(saved).decode("ascii")))
        except b.Stop:pass
        remote=b.get_remote(path,key)
    fs.need(remote==saved,"revision_upload_unconfirmed_or_conflict")
    fs.atomic_new(job,"delivered",pin)
    return saved

def bridge_record(path,raw=None):
    # All Bridge writers of these two record kinds hold the existing shared flock.
    # Only the complete, fsynced bytes acquire a *.json name seen by v1's scanner.
    with fs.root(path.parent) as parent:
        if raw is not None and not fs.exists(parent,path.name):fs.atomic_new(parent,path.name,raw)
        found=fs.read_file(parent,path.name,10000)
        fs.need(raw is None or found==raw,"shared_record_conflict")
        os.fsync(parent)
        return found

def inference(job,tid,g,owner,b,key,*,recover_only=False):
    """The pinned Bridge owns pricing, quota and transport. The extra claim field binds this approval."""
    have_cache=fs.exists(job,"answer.json")
    digest=g["scope"]["task_sha256"]
    claim=dict(task_id=tid,source_sha256=digest,kind="bounded_ai_answer_v1",model=w.MODEL,revision_grant_sha256=owner)
    with phone.bridge_lock(b):
        jr,rp=b.journal_path(tid),b.receipt_path(tid)
        if os.path.lexists(jr):
            entry=fs.decode(bridge_record(jr))
            if not isinstance(entry,dict) or any(entry.get(k)!=v for k,v in claim.items()):
                raise ForeignClaim("foreign_inference_claim")
            if os.path.lexists(rp):raw=bridge_record(rp)
            else:raw=b.canonical(b.make_receipt(tid,envelope(tid),digest,"outcome_unknown",ai_attempted=True))
        else:
            if have_cache or os.path.lexists(b.grant_path(tid)) or os.path.lexists(rp):raise ForeignClaim("foreign_inference_claim")
            if recover_only or not w.current(g) or not b.battery_ok()[0] or b.attempts_today()>=b.DAILY_CAP:return
            token=phone.token(b.OR_KEY,"sk-or-")
            if not b.free_eligible(b.request_json(b.OR_API+"/key",token,maxbytes=60000),
                                   b.request_json(b.OR_API+"/models",token,maxbytes=8000000)):return
            raw_task,task=b.task_by_id(tid,key)
            fs.need(fs.sha(raw_task)==digest and task==registered(tid,raw_task) and w.current(g),"stale_inference_task")
            bridge_record(jr,b.canonical(dict(claim,utc_day=b.utc_day())))
            raw=bridge_record(rp,b.canonical(b.process_task(tid,task,digest,token)))
        if have_cache:
            try:local=cached(job,owner)
            except (fs.Stop,OSError,ValueError,KeyError,TypeError):raise ForeignClaim("invalid_cached_receipt") from None
            if local!=raw:raise ForeignClaim("foreign_cached_receipt")
        else:cache(job,owner,raw)

def tick(job,tid,mode,b,key,checkpoint=lambda point:None):
    g,owner=grant(job,tid,mode);s=g["scope"]
    if not fs.exists(job,"claim") and not fs.exists(job,"sealed.json"):
        journal=b.journal_path(tid)
        if os.path.lexists(journal) or fs.exists(job,"answer.json"):
            try:inference(job,tid,g,owner,b,key,recover_only=True)
            except ForeignClaim:finish(job,g,owner,"ABSTAIN","foreign_inference_claim")
        try:raw=stable(job,tid,s)
        except (OSError,fs.Stop):raw=None
        if raw is not None and w.current(g) and not any(fs.exists(job,n) for n in ("sealed.json","withdrawn",OUTPUT)):
            if not b.battery_ok()[0]:return None
            path="inbox/"+tid+".json";current=b.get_remote(path,key)
            if current==raw:
                try:inference(job,tid,g,owner,b,key)
                except ForeignClaim:finish(job,g,owner,"ABSTAIN","foreign_inference_claim")
                if fs.exists(job,"answer.json"):current=b.get_remote(path,key)
            if current!=raw:fs.atomic_new(job,"withdrawn",s["task_sha256"].encode())
    saved=apply(job,tid,mode,checkpoint)
    if saved is not None and b.battery_ok()[0]:return deliver(job,tid,mode,b,key)
    return saved

def schedule():
    cmd=str(phone.PREFIX/"bin/termux-job-scheduler")
    script=str(KIT/"revision-job.sh")
    rows=subprocess.check_output([cmd,"--pending"],text=True,timeout=12).strip().splitlines()
    if rows!=["No jobs found"]:
        fs.need(0<len(rows)<=200,"unrecognized_scheduler_response")
        for line in rows:
            match=re.fullmatch(r"Pending Job ([0-9]+): (.+?)\s{4}.*",line)
            fs.need(match is not None,"unrecognized_scheduler_response")
            if int(match[1])==31742:
                fs.need(match[2]==script,"scheduler_id_conflict");return
    response=subprocess.check_output([cmd,"--script",script,"--job-id","31742","--period-ms","1800000",
                "--network","any","--battery-not-low","true","--persisted","true"],text=True,timeout=20)
    fs.need("response 1" in response and "Pending Job 31742: "+script in response,"scheduler_unconfirmed")

def dispatch(args,base,b,key,mode):
    fs.need(mode in MODES,"invalid_mode")
    if len(args)==3 and args[0]=="submit":
        tid=mission_id(args[1]);raw=fs.wire(envelope(tid,args[2]));path="inbox/"+tid+".json"
        current=b.get_remote(path,key)
        if current is None:
            try:b.request_json(b.API_REPO+path,key,method="PUT",payload=dict(message="Request a bounded synthetic revision",
                                    content=base64.b64encode(raw).decode("ascii")))
            except b.Stop:pass
            current=b.get_remote(path,key)
        fs.need(current==raw,"task_conflict_or_unconfirmed");print(fs.sha(raw));return
    if args==["review-next"]:
        for tid in b.list_task_ids(key):
            if not ID.fullmatch(tid):continue
            try:
                raw,_=b.task_by_id(tid,key);registered(tid,raw)
                if fs.exists(base,tid):
                    with fs.private_dir(base,tid) as j:
                        if set(fs.names(j))!={"task.json"} or fs.read_file(j,"task.json",4096)!=raw:continue
            except (OSError,fs.Stop,b.Stop,KeyError,ValueError,TypeError):continue
            args=["approve",tid];break
        else:print("No registered revision missions waiting");return
    if len(args)==2 and args[0]=="approve":
        tid=mission_id(args[1]);raw,_=b.task_by_id(tid,key)
        fcntl.flock(base,fcntl.LOCK_EX|fcntl.LOCK_NB)
        prepare(base,tid,raw)
        with fs.locked(base,tid) as j:approve(j,tid,mode)
        return
    if args==["schedule"]:
        fs.need(mode=="live-bridge","live_scheduler_only")
        fcntl.flock(base,fcntl.LOCK_EX|fcntl.LOCK_NB);schedule();return
    fs.need(args==["once"],"unknown_revision_command")
    for tid in sorted(fs.names(base)):
        if not ID.fullmatch(tid):continue
        try:
            with fs.locked(base,tid) as j:
                if fs.exists(j,"grant") and not fs.exists(j,"delivered"):tick(j,tid,mode,b,key)
        except (fs.Stop,b.Stop,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            print(tid,"paused")

class PlatformRefusal(fs.Stop):
    def __init__(self, observed, failures):
        self.diagnostic={"stage":"identity","observed":observed,"failures":failures}
        super().__init__("native_platform_unverified: "+", ".join(sorted(failures)))

def sdk_minor_from_properties(api, minor, full):
    # API 36 introduced minor SDKs. Released Android branches use either a
    # separate minor field or a full version such as "37.2" (or "37" for .0).
    checked=[]
    if minor:
        fs.need(re.fullmatch(r"0|[1-9][0-9]{0,2}",minor),"invalid_sdk_minor_property")
        checked.append(minor)
    if full:
        match=re.fullmatch(r"([1-9][0-9]{0,2})(?:\.(0|[1-9][0-9]{0,2}))?",full)
        fs.need(match and match[1]==api,"invalid_sdk_full_property")
        checked.append(match[2] or "0")
    fs.need(checked and len(set(checked))==1,"missing_or_conflicting_sdk_minor")
    return checked[0]

def native_platform():
    observed={};failures={}
    def diagnostic_text(value):
        if isinstance(value,bytes):value=value.decode("utf-8","replace")
        return " ".join((value or "").split())[:180]

    def measure(field, reader, *args):
        try:
            value=reader(*args)
            if isinstance(value,str):
                fs.need(value.isascii(),"non_ascii_platform_value")
                fs.need(len(value)<=128 and all(32<=ord(c)<127 for c in value),"invalid_platform_value")
            observed[field]=value
            return value
        except subprocess.CalledProcessError as exc:
            failures[field]=dict(kind="command_failed",rc=exc.returncode,
                                 stderr=diagnostic_text(exc.stderr),stdout=diagnostic_text(exc.output))
        except subprocess.TimeoutExpired:
            failures[field]=dict(kind="timeout")
        except OSError as exc:
            failures[field]=dict(kind="os_error",errno=exc.errno)
        except AttributeError:
            failures[field]=dict(kind="unavailable")
        except (ValueError,fs.Stop) as exc:
            failures[field]=dict(kind="invalid",reason=diagnostic_text(str(exc)))
        return None

    def read(*args):
        return subprocess.check_output(list(args),cwd="/",env={},stdin=subprocess.DEVNULL,stderr=subprocess.PIPE,
                                       close_fds=True,text=True,timeout=5).strip()
    def domain():
        parts=Path("/proc/self/attr/current").read_bytes().rstrip(b"\0\n").decode("ascii").split(":")
        fs.need(len(parts)>=4 and parts[:2]==["u","r"] and
                re.fullmatch(r"runas_app|untrusted_app(?:_[0-9]+)?",parts[2]),"native_application_domain_required")
        return parts[2]
    def prop(field,name):return measure(field,read,"/system/bin/getprop",name)
    process_domain=measure("domain",domain)
    abi=prop("abi","ro.product.cpu.abi")
    api=prop("api","ro.build.version.sdk")
    uname=measure("uname",lambda:os.uname().machine)
    flag=prop("qemu","ro.kernel.qemu")
    boot_flag=prop("boot_qemu","ro.boot.qemu")
    pages=measure("page_bytes",lambda:os.sysconf("SC_PAGESIZE"))
    enforcement=measure("selinux",read,"/system/bin/getenforce")
    if abi not in ("arm64-v8a","x86_64"):failures.setdefault("abi",dict(kind="unrecognized"))
    if uname not in ("aarch64","x86_64"):failures.setdefault("uname",dict(kind="unrecognized"))
    if abi in ("arm64-v8a","x86_64") and uname!={"arm64-v8a":"aarch64","x86_64":"x86_64"}[abi]:
        failures.setdefault("uname",dict(kind="abi_mismatch"))
    if flag not in ("","0","1"):failures.setdefault("qemu",dict(kind="unrecognized"))
    if boot_flag not in ("","0","1"):failures.setdefault("boot_qemu",dict(kind="unrecognized"))
    if {flag,boot_flag}=={"0","1"}:failures["qemu"]=dict(kind="conflicting_indicators")
    if type(pages) is not int or pages not in (4096,16384,65536):
        failures.setdefault("page_bytes",dict(kind="unrecognized"))
    if enforcement!="Enforcing":failures.setdefault("selinux",dict(kind="enforcement_unverified"))
    minor=None
    if not re.fullmatch(r"[1-9][0-9]{0,2}",api or ""):
        failures.setdefault("api",dict(kind="unrecognized"))
    elif int(api)<36:
        minor="0"
    else:
        minor_prop=prop("sdk_minor_property","ro.build.version.sdk_minor")
        full=prop("sdk_full_property","ro.build.version.sdk_full")
        if minor_prop is not None and full is not None:
            minor=measure("sdk_minor",sdk_minor_from_properties,api,minor_prop,full)
    if minor is not None:observed["sdk_minor"]=minor
    if failures:raise PlatformRefusal(observed,failures)
    # Android's emulator indicator is asserted by "1". Absent flags on an
    # operator-identified phone are conventional; this is not hardware attestation.
    return dict(abi=abi,api=api,uname=uname,domain=process_domain,emulator="1" in (flag,boot_flag),
                sdk_minor=minor,page_bytes=pages,selinux=enforcement)

def commissioning_marker(identity):
    fs.need(identity.get("emulator") is False,"physical_install_target_required")
    fields=("abi","api","uname","domain","emulator","sdk_minor","page_bytes","selinux")
    return fs.wire(dict(version=2,policy=POLICY,build=build(),platform={k:identity[k] for k in fields}))

def main(args):
    fs.need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"isolated_start_required")
    os.umask(0o077)
    if len(args) in (2,3) and args[0]=="emit":
        sys.stdout.buffer.write(fs.wire(envelope(args[1],*args[2:])));return
    fs.need(os.getuid()!=0 and sys.executable.startswith(str(phone.PREFIX)+"/") and KIT==DIRECTORY/"app" and
            os.environ.get("HOME")==str(phone.HOME) and os.environ.get("PREFIX")==str(phone.PREFIX) and
            os.environ.get("PATH")==str(phone.PREFIX)+"/bin:/system/bin","native_revision_install_required")
    with fs.root(DIRECTORY) as base:
        expected=commissioning_marker(native_platform())
        fs.need(fs.read_file(base,"commissioned.json")==expected,"revision_commission_required")
        if len(args)==2 and args[0]=="show":
            tid=mission_id(args[1])
            with fs.locked(base,tid) as j:sys.stdout.buffer.write(read_committed(j,tid,"live-bridge"))
            return
        bridge=phone.pinned_bridge()
        return dispatch(args,base,bridge,phone.token(bridge.GH_KEY,"github_pat_"),"live-bridge")
if __name__=="__main__":
    try:main(sys.argv[1:])
    except (fs.Stop,OSError,ValueError,KeyError,EOFError,subprocess.SubprocessError):sys.exit("Revision worker paused")
