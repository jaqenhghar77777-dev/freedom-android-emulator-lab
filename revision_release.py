"""Independently verify create-only capability dossiers before any phone installation."""
import base64
import binascii
import fcntl
import os
from pathlib import Path
import re
import secrets
import stat
import sys
KIT=Path(__file__).resolve().parent
sys.path[:0]=[str(KIT),str(KIT/"ci")]
import commission
import custody as fs
import observe
import phone
import prove_proposal
import revision as rev
import suite_run as sr
import worker as w

SCHEMA="freedom-create-only-evidence-3"
EXPECTED={"worker":91,"regressions":27,"revision":45,"positive-alias":2,
          "harness":33,"publisher":10,"legacy-commission":13,"trace-parser":6,"dossier":44,"collection":20}
PROOFS=("revision_release.py","commission.py","ci/android_host.py","ci/stage_a.sh","ci/stage_b.sh","ci/commission.sh",
        "ci/native_phase.py","ci/observe.py","ci/suite_run.py","ci/test_revision_alias_host.py","ci/test_revision.py",
        "ci/revision_lab.py","ci/reboot_probe.py","test_finish.py","test_native.py","ci/bridge_v10_reference.py",
        "ci/test_harness.py","ci/test_publish.py","ci/release_checks.py","ci/tty_host.py","ci/verify_evidence.py",
        "evidence/run-46234762243.json","__main__.py","install.py","scheduled.sh","lab.py","ci/check_linux.py","ci/verify_revision_evidence.py","prove_proposal.py","ci/test_trace.py","ci/test_revision_release.py",".github/workflows/finish.yml",
        ".github/workflows/android-lane.yml","ci/pack.py","ci/test_workflows.py","ci/test_collection.py",
        "evidence/v31-historical-linux-traces.json","evidence/v31-ci/revision-linux.json","evidence/v31-ci/revision-android.json",
        "evidence/v311-ci/revision-android.json","evidence/v311-ci/revision-linux.json","ci/arm_boot.py",
        "evidence/v313-ci/arm-queue.json")
def proof_hash():
    return fs.sha(fs.wire({name:fs.sha((KIT/name).read_bytes()) for name in PROOFS}))
def header(kind,commit):
    fs.need(isinstance(commit,str) and re.fullmatch("[a-f0-9]{40}",commit),"ci_commit_required")
    return dict(schema=SCHEMA,capability=rev.POLICY,kind=kind,commit=commit,build=rev.build(),proof=proof_hash())

def check_header(d,kind):
    fs.need(isinstance(d,dict) and all(d.get(k)==v for k,v in header(kind,d.get("commit")).items()),"wrong_dossier_release")

def inventory(data,key,denial=False):
    names=sr.ids(sr.suite(key));items=data["outcomes"]
    fs.need(len(names)==EXPECTED[key] and data["expected"]==len(names) and sorted(items)==names and
            type(data["ok"]) is int and type(data["passed"]) is bool,"incomplete_required_cases")
    failed={k for k,v in items.items() if v!="pass"}
    fs.need(isinstance(data["failures"],dict) and set(data["failures"])==failed,"inconsistent_failure_diagnostics")
    if denial and key=="worker":
        fs.need(failed==sr.ALIAS and all(items[n]=="fixture_denied" for n in failed) and
                all(data["failures"][n].rstrip().endswith("Permission denied") and
                    ("/work/adjust.py" if n.endswith("_source") else "/work/tests.json") in data["failures"][n] for n in failed) and
                data["passed"] is False and data["ok"]==len(names)-2,"unrelated_or_missing_legacy_failure")
    else:
        fs.need(not failed and data["ok"]==len(names) and data["passed"] is True,"failed_required_case")

def trace_pair(step,argvs):
    fs.need(step["passed"] is True and set(step["observation"])=={"verify","diagnose"},"missing_trace_pair")
    for mode,argv in argvs.items():
        r=step["observation"][mode]
        data=("\n".join(r["trace"])+"\n").encode("ascii")
        expected=observe.parse_trace(data,argv)
        fs.need(fs.wire(expected)==fs.wire(r) and expected["mode"]==mode,"raw_trace_mismatch")

def alias(a):
    fs.need(type(a["uid"]) is int and a["uid"]>=10000 and a["device"]==a["parent_device"]
            and a["before_links"]==1 and a["mode"]=="0o600" and type(a["ino"]) is int and a["ino"]>0
            and re.fullmatch("freedom-src-[0-9a-f]{16}",a["source"]) and a["alias"]==a["source"]+"-other",
            "invalid_alias_observation")
    if a["passed"] is True:
        fs.need(a["ln_rc"]==0 and a["after_links"]==2,"missing_genuine_alias")
        return "genuine_alias"
    fs.need(a["passed"] is False and a["ln_rc"]==1 and a["after_links"]==1 and
            a["stderr"].rstrip().endswith("Permission denied") and a["source"] in a["stderr"],"unclassified_fixture_failure")
    return "fixture_denied"

def proof_result(demo,approval):
    fs.need(demo["approval"]==approval and (approval=="fixture" or
            (approval=="real-pty" and demo["confirmations"]==1 and rev.HEX.fullmatch(demo["review_sha256"]))),"approval_evidence_missing")
    fs.need(demo["status"]=="PASS" and demo["transport"]=="fixture" and demo["proposer"]=="bounded-local-search" and
            demo["one_new_file"]==rev.OUTPUT and demo["replaced"]==[] and demo["attempted_model_calls"]==1 and
            demo["attempted_uploads"]==2 and demo["bridge_receipt_returned"] is True and demo["same_inode_on_replay"] is True and demo["seal_returned_identical"] is True
            and fs.wire(demo["verified"])==fs.wire(w.WIN) and fs.wire(demo["baseline"])==fs.wire(rev.EXPECTED_DIAG)
            and rev.HEX.fullmatch(demo["seal_sha256"]) and rev.HEX.fullmatch(demo["report_sha256"])
            and fs.sha(demo["actual_source"].encode("ascii"))==demo["source_sha256"],"unverified_revision_demo")
    fs.need(w.verify(demo["actual_source"].encode("ascii"))==w.WIN,"exported_demo_source_failed")

def stage_b_status(text,abi):
    if abi=="arm64-v8a":
        fs.need(text=="","unexpected_arm_stage_b");return "separate_x86_record"
    try:
        commission.legacy_stage_b(text.encode("ascii"));return "genuine_alias"
    except fs.Stop:pass
    rows=text.splitlines();tag="FREEDOM_ALIAS_DIAGNOSTIC "
    fs.need(len(rows)==1 and rows[0].startswith(tag),"missing_original_stage_b")
    a=fs.decode(rows[0][len(tag):].encode("ascii"))
    fs.need(a["abi"]=="x86_64" and a["context"].startswith("u:r:runas_app:") and
            a["uid"]==a["source_owner"] and type(a["uid"]) is int and a["uid"]>=10000 and
            a["source_device"]==a["parent_device"] and a["source_inode"]>0 and a["source_mode"]=="0o600" and
            a["rc"]==1 and a["nlink"]==1 and a["libc_rc"]==-1 and a["libc_errno"]==13 and a["libc_reason"]=="EACCES" and
            "<fixture>/file" in a["stderr"] and a["stderr"].rstrip().endswith("Permission denied"),"unclassified_original_stage_b")
    return "fixture_denied"

def android_dossier(session,phases,host_boot,commit,stage_b,errors=None):
    return dict(header("android",commit),session=session,phases=phases,host_boot=host_boot,stage_b=stage_b,phase_errors={} if errors is None else errors)

def rejection_detail(item,name,session):
    # Only quote a complete, hash-checked record from this phase and session.
    # Even a valid negative record can never enter the successful verification path.
    unavailable={"detail":"guest_record_unavailable"}
    if not isinstance(item,dict) or item.get("raw_complete") is not True:
        return unavailable
    length=item.get("raw_bytes")
    encoded=item.get("raw_b64")
    if type(length) is not int or not 0<length<=4096 or not isinstance(encoded,str) or len(encoded)!=4*((length+2)//3):
        return unavailable
    try:
        raw=base64.b64decode(encoded,validate=True)
        if len(raw)!=length or fs.sha(raw)!=item.get("raw_sha256"):return unavailable
        record=fs.decode(raw)
    except (ValueError,binascii.Error,fs.Stop):
        return unavailable
    if not isinstance(record,dict) or record.get("phase")!=name or record.get("session")!=session:
        return unavailable
    result={"guest_sha256":fs.sha(raw)}
    error=record.get("error")
    if isinstance(error,str):result["error"]=error[:300]
    diagnostic=record.get("diagnostic")
    if not isinstance(diagnostic,dict):return result
    if diagnostic.get("stage") in ("identity","domain","steps"):result["stage"]=diagnostic["stage"]
    fields=("abi","api","domain","page_bytes","qemu","boot_qemu","selinux","uname","sdk_minor","sdk_minor_property","sdk_full_property")
    observed=diagnostic.get("observed")
    if isinstance(observed,dict):
        result["observed"]={field:observed[field] for field in fields if field in observed
                            and (type(observed[field]) is int or (type(observed[field]) is str and len(observed[field])<=128))}
    issues=diagnostic.get("failures")
    if isinstance(issues,dict):
        checks={}
        for field in fields:
            details=issues.get(field)
            if isinstance(details,dict):
                checks[field]={k:v[:180] if isinstance(v,str) else v for k,v in details.items()
                               if k in ("kind","rc","errno","stderr","stdout","reason") and type(v) in (int,str)}
        result["failures"]=checks
    return result

def check_shell_sample(sample):
    fs.need(isinstance(sample,dict) and set(sample)=={"serial","uid","domain","boot_id","boot_count","enforcement"} and
            sample["uid"]=="2000" and sample["domain"]=="u:r:shell:s0" and sample["enforcement"]=="Enforcing" and
            re.fullmatch(r"emulator-[0-9]{1,6}",sample["serial"]) and commission.boot_uuid(sample["boot_id"]) and
            re.fullmatch(r"0|[1-9][0-9]{0,8}",sample["boot_count"]),"unverified_shell_enforcement_sample")

def check_shell_bracket(bracket,row):
    fs.need(isinstance(bracket,dict) and set(bracket)=={"before","after","phase_sha256"},"incomplete_shell_bracket")
    before,after=bracket["before"],bracket["after"]
    check_shell_sample(before)
    check_shell_sample(after)
    fs.need(before==after and bracket["phase_sha256"]==fs.sha(fs.wire(row)),"shell_phase_or_boot_mismatch")
    return before

def check_android(d):
    check_header(d,"android")
    return check_android_steps(d)

def check_android_lab(d):
    check_header(d,"android-observed-lab")
    result=check_android_steps(d,lab_observed=True)
    return dict(result,scope="disposable-lab",phone_commissioning="HOLD")

def check_android_steps(d,*,lab_observed=False):
    import native_phase
    session=d["session"];phases=d["phases"];boot=d["host_boot"]
    fs.need(isinstance(session,str) and re.fullmatch("[0-9a-f]{32}",session)
            and isinstance(boot,dict) and type(boot.get("before")) is int and type(boot.get("after")) is int and boot["after"]>boot["before"]>=0,
            "missing_physical_boot_or_phase")
    fs.need(boot.get("selinux_before")==boot.get("selinux_after")=="Enforcing","selinux_enforcement_unproved")
    required={"app-pre","app-post","runas-pre","runas-post"}
    errors=d["phase_errors"]
    fs.need(isinstance(phases,dict) and isinstance(errors,dict),"invalid_phase_collection")
    if set(phases)!=required or errors:
        summary=dict(host_boot=[boot["before"],boot["after"]],missing=sorted(required-set(phases)),
                     rejections={name:rejection_detail(errors[name],name,session) for name in sorted(required & errors.keys())})
        if lab_observed:
            summary["collector_errors"]={name:errors[name][:180] for name in sorted(required & errors.keys())
                                         if isinstance(errors[name],str)}
        raise fs.Stop("incomplete_android_phases "+fs.wire(summary).decode("ascii").strip())
    samples={}
    if lab_observed:
        brackets=d.get("shell_brackets")
        fs.need(isinstance(brackets,dict) and set(brackets)==required,"missing_shell_brackets")
        samples={name:check_shell_bracket(brackets[name],phases[name]) for name in sorted(required)}
        fs.need(len({sample["serial"] for sample in samples.values()})==1,"mixed_shell_devices")
    exe=str(phone.PREFIX/"bin/python");checker=str(phone.HOME/"freedom-finish-lab/checker.py")
    argv=[exe,"-I","-S","-B",checker];pair={"verify":argv,"diagnose":argv+["diagnose"]}
    seen_boot=None;device=None;outcomes={};observations=set()
    stage_b=stage_b_status(d["stage_b"],phases["runas-pre"]["identity"]["abi"])
    for lane in ("runas","app"):
        pre,post=phases[lane+"-pre"],phases[lane+"-post"];identity=pre["identity"]
        native_phase.check_domain(lane,identity)
        fs.need(
                re.fullmatch(r"0|[1-9][0-9]{0,2}",identity.get("sdk_minor","")) and
                type(identity.get("page_bytes")) is int and identity["page_bytes"] in (4096,16384,65536),
                "incomplete_native_platform_measurement")
        fs.need(identity==post["identity"],"domain_or_abi_drift")
        loc=(identity["abi"],identity["api"],identity["uname"],identity["sdk_minor"],identity["page_bytes"])
        fs.need(device is None or device==loc,"mixed_emulator_records");device=loc
        for stage,row in (("pre",pre),("post",post)):
            fields={"phase","session","identity","steps","passed"}
            if lab_observed:
                fields.add("lab_only")
                fs.need(row.get("lab_only") is True,"missing_lab_phase_scope")
            if lab_observed and "guest_enforcement_denial" in row:
                fields.add("guest_enforcement_denial")
                fs.need(native_phase.lab_guest_identity(row["guest_enforcement_denial"])==row["identity"],"unbound_guest_identity")
            else:
                fs.need(row["identity"].get("selinux")=="Enforcing","guest_enforcement_unverified")
            fs.need(set(row)==fields and
                    row["phase"]==lane+"-"+stage and row["session"]==session and
                    set(row["steps"])==set(native_phase.STEPS[stage]),"foreign_or_incomplete_phase")
            vals=row["steps"].values()
            fs.need(all(type(v.get("passed")) is bool for v in vals) and
                    row["passed"] is all(v["passed"] for v in vals),"phase_summary_inconsistent")
            captures=row["steps"]["trace"]
            trace_pair(captures,pair)
            for r in captures["observation"].values():
                fs.need(r["trace_sha256"] not in observations,"reused_trace_observation")
                observations.add(r["trace_sha256"])
        before,after=pre["steps"],post["steps"]
        observed=alias(before["alias"]);denied=observed=="fixture_denied"
        inventory(before["suite"],"worker",denied);inventory(before["regressions"],"regressions")
        inventory(before["revision_suite"],"revision")
        for step in ("revision_demo","review_tty"):
            r=before[step];fs.need(r["passed"] is True and r["build"]==rev.build(),"missing_native_local_flow")
            proof_result(r["observation"],"real-pty" if step=="review_tty" else "fixture")
        fs.need(before["demo"]["passed"] is True and before["demo"]["after"]==w.WIN and
                before["prepare"]["passed"] is True,"legacy_non_alias_regression")
        prep=before["revision_prepare"];rec=after["revision_reboot"];old=after["reboot"];c=after["commission"]
        fs.need(prep["passed"] is True and rec["passed"] is True and old["passed"] is True and
                prep["build"]==rec["build"]==rev.build() and prep["observation"]["killed_after_fsync"] is True,"missing_reboot_probe")
        r=rec["observation"];legacy=old["observation"];uuids=(r["prior_boot"],r["current_boot"])
        fs.need(all(commission.boot_uuid(i) for i in uuids) and uuids[0]!=uuids[1] and
                r["build"]==rev.build() and prep["observation"]["prior_boot"]==uuids[0] and
                r["same_seal"] is True and r["same_inodes_and_hashes"] is True and r["partial_outcome"]=="OUTCOME_UNKNOWN"
                and rev.HEX.fullmatch(r["done_sha256"]) and uuids==(legacy["prior_boot"],legacy["current_boot"])
                and legacy["build"]==w.build() and legacy["same_seal"] is True and legacy["same_inodes_and_hashes"] is True and
                legacy["partial_outcome"]=="OUTCOME_UNKNOWN" and legacy["distinct_kernel_boot_ids"] is True,
                "inconsistent_recovery_evidence")
        if lab_observed:
            for stage,boot_key,boot_id in zip(("pre","post"),("before","after"),uuids):
                sample=samples[lane+"-"+stage]
                fs.need(sample["boot_id"]==boot_id and sample["boot_count"]==str(boot[boot_key]),"shell_reboot_evidence_mismatch")
        fs.need(seen_boot is None or seen_boot==uuids,"mixed_boot_pair");seen_boot=uuids
        if c["passed"] is not True:
            expected="positive_stage_b_record_required" if stage_b=="fixture_denied" else "failed_test_finish.py"
            fs.need((denied or stage_b=="fixture_denied") and c.get("rejection",{}).get("status")=="BLOCKED" and c["rejection"].get("reason")==expected,"unexplained_legacy_commission_failure")
        else:
            fs.need(not denied and stage_b!="fixture_denied" and c["attestation"]["hardlink_source_and_tests"] is True and
                    c["attestation"]["tests_passed"]==91,"bad_positive_legacy_claim")
        outcomes[lane]=observed
    return dict(identity=phases["app-pre"]["identity"],aliases=outcomes,boot_pair=seen_boot)

def check_ci_android(directory, environ, *, lab_observed=False):
    """Only a dossier matching the collector digest, checkout and requested guest can pass this CI job."""
    commit = environ.get("GITHUB_SHA", "")
    abi = environ.get("FREEDOM_EXPECT_ABI", "")
    api = environ.get("FREEDOM_EXPECT_API", "")
    pin = environ.get("FREEDOM_EVIDENCE_SHA256", "")
    fs.need(re.fullmatch(r"[0-9a-f]{40}", commit), "expected_ci_commit_required")
    fs.need((abi, api) in {("x86_64", "35"), ("arm64-v8a", "37")}, "expected_ci_target_required")
    fs.need(rev.HEX.fullmatch(pin), "collector_dossier_hash_required")
    raw = prove_proposal.pinned(directory / "revision-android.json", pin, 524288)
    dossier = fs.decode(raw)
    fs.need(isinstance(dossier,dict) and dossier.get("commit")==commit, "different_ci_commit")
    result = check_android_lab(dossier) if lab_observed else check_android(dossier)
    identity = result["identity"]
    fs.need((identity["abi"], identity["api"])==(abi, api), "different_ci_target")
    return dict(result, commit=commit, dossier_sha256=pin)

def linux_dossier(commit):
    fs.need(sys.platform=="linux" and not fs.on_android() and os.getuid()!=0,"unprivileged_linux_required")
    os.umask(0o077)
    traces={name:observe.observe(diagnose=(name=="diagnose")) for name in ("verify","diagnose")}
    return dict(header("linux",commit),suites={k:sr.run(k) for k in EXPECTED},python=sys.executable,
                checker=str(KIT/"checker.py"),traces=traces)
def check_linux(d):
    check_header(d,"linux")
    fs.need(set(d["suites"])==set(EXPECTED),"incomplete_linux_dossier")
    for k,suite in d["suites"].items():inventory(suite,k)
    exe,checker=d["python"],d["checker"]
    fs.need(Path(exe).is_absolute() and Path(checker).is_absolute() and Path(checker).name=="checker.py","wrong_traced_command")
    argv=[exe,"-I","-S","-B",checker]
    trace_pair(dict(passed=True,observation=d["traces"]),{"verify":argv,"diagnose":argv+["diagnose"]})
def compatibility(linux,x86,arm,target):
    check_linux(linux);x=check_android(x86)["identity"];a=check_android(arm)["identity"]
    fs.need(linux["commit"]==x86["commit"]==arm["commit"] and x["abi"]==x["uname"]=="x86_64" and x["api"]=="35"
            and a["abi"]==target["abi"]=="arm64-v8a" and a["uname"]==target["uname"]=="aarch64"
            and a["api"]==target["api"]=="37" and a["domain"]==target["domain"] and
            a["sdk_minor"]==target.get("sdk_minor") and a["page_bytes"]==target.get("page_bytes") and
            target.get("selinux")=="Enforcing" and target.get("emulator") is False and
            re.fullmatch(r"untrusted_app(?:_[0-9]+)?",a["domain"]),"matching_disposable_evidence_required")
def install_tree(home,target,pins):
    name=rev.DIRECTORY.name
    marker=rev.commissioning_marker(target)
    fcntl.flock(home,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if fs.exists(home,name):
        with fs.private_dir(home,name) as base,fs.private_dir(base,"app") as app:
            fs.need(fs.read_file(base,"commissioned.json")==marker and fs.read_file(base,"reviewed-dossiers.json")==fs.wire(pins)
                    and set(fs.names(app))==set(rev.RUNTIME),"existing_install_differs")
            for item in rev.RUNTIME:
                with os.fdopen(os.open(item,fs.READ,dir_fd=app),"rb") as f:
                    st=os.fstat(f.fileno())
                    fs.need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and
                            stat.S_IMODE(st.st_mode)==(0o700 if item.endswith(".sh") else 0o600) and
                            f.read(100001)==(KIT/item).read_bytes(),"existing_runtime_differs")
        os.fsync(home)
        return
    # A crash during copying can leave an inert staging directory. The runnable
    # name becomes visible in one rename, after its receipt and files are durable.
    stage=".freedom-install-revision-"+secrets.token_hex(12)
    fs.mkdir(home,stage)
    with fs.private_dir(home,stage) as base:
        fs.mkdir(base,"app")
        with fs.private_dir(base,"app") as app:
            for item in rev.RUNTIME:fs.create_file(app,item,(KIT/item).read_bytes())
            fd=os.open("revision-job.sh",fs.READ,dir_fd=app)
            try:os.fchmod(fd,0o700);os.fsync(fd)
            finally:os.close(fd)
            os.fsync(app)
        fs.atomic_new(base,"reviewed-dossiers.json",fs.wire(pins))
        fs.atomic_new(base,"commissioned.json",marker)
        os.fsync(base)
    fs.need(not fs.exists(home,name),"conflicting_install")
    os.rename(stage,name,src_dir_fd=home,dst_dir_fd=home);os.fsync(home)

def install(args):
    fs.need(len(args)==6 and sys.stdin.isatty() and sys.stdout.isatty() and sys.flags.isolated and
            sys.flags.no_site and sys.dont_write_bytecode,"local_install_review_required")
    records=[fs.decode(prove_proposal.pinned(args[i],args[i+1],524288)) for i in (0,2,4)]
    target=commission.revision_identity();compatibility(*records,target)
    print("Create-only synthetic worker",rev.build(),"Target",target,"Reviewed dossier hashes",args[1::2])
    fs.need(input("Type INSTALL CREATE ONLY to approve: ")=="INSTALL CREATE ONLY","declined_install")
    os.umask(0o077)
    with fs.root(phone.HOME) as home:install_tree(home,target,args[1::2])
if __name__=="__main__":
    args=sys.argv[1:]
    if args==["linux-proof"]:
        d=linux_dossier(os.environ["GITHUB_SHA"]);check_linux(d);print(fs.wire(d).decode().strip())
    elif args in (["check-android"],["check-android-lab"]):
        try:
            print(fs.wire(check_ci_android(Path.cwd(),os.environ,lab_observed=args==["check-android-lab"])).decode().strip())
        except (fs.Stop,OSError,ValueError,TypeError,KeyError) as exc:
            print("Android commissioning held:",str(exc),file=sys.stderr);sys.exit(2)
    elif len(args)==7 and args[0]=="install":install(args[1:])
    else:sys.exit("Expected linux-proof, check-android, check-android-lab or install with three reviewed file/hash pairs")
