"""Separate run-as and real Termux terminal samples on a single disposable CI emulator."""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

KIT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(KIT/"ci"))
import native_phase as phase
H="/data/data/com.termux/files/home"
P="/data/data/com.termux/files/usr"
D=H+"/freedom-finish-lab"
PKG="com.termux"
ACT=PKG+"/.app.TermuxActivity"
FILES=("custody.py","checker.py","worker.py","phone.py","scheduled.sh","lab.py","prove_proposal.py","test_finish.py","test_native.py",
       "revision.py","revision-job.sh","ci/revision_lab.py","ci/test_revision.py","ci/suite_run.py",
       "commission.py","ci/bridge_v10_reference.py","ci/reboot_probe.py","ci/observe.py","ci/native_phase.py")
PHASES=tuple(lane+"-"+stage for stage in phase.STEPS for lane in ("runas","app"))

def require(ok,reason):
    if not ok:raise RuntimeError(reason)

def command(args, *, data=None,timeout=30,check=True):
    p=subprocess.run(args,input=data,capture_output=True,timeout=timeout,close_fds=True)
    if check and p.returncode:
        raise RuntimeError("command failed ("+str(p.returncode)+") "+p.stderr.decode(errors="replace")[-300:])
    return p

def serial_from(raw):
    rows=[line.split() for line in raw.splitlines()[1:] if line.strip()]
    require(len(rows)==1 and len(rows[0])==2 and re.fullmatch(r"emulator-[0-9]+",rows[0][0]) and rows[0][1]=="device",
            "exactly_one_local_emulator_required")
    return rows[0][0]

def focus(raw):
    return any(re.search(r"mCurrentFocus=Window\{[^}]*\bu0 com\.termux/(?:com\.termux)?\.app\.TermuxActivity\}",l)
               for l in raw.splitlines())

def safe_dialog(raw):
    # On a fresh image an old-target-SDK notice may precede the first terminal.
    start=raw.find(b"<?xml");end=raw.find(b"</hierarchy>")
    if start<0 or end<start:return None
    nodes=[n.attrib for n in ET.fromstring(raw[start:end+12]).iter("node")]
    if not any("older version of Android" in n.get("text","") for n in nodes):return None
    for n in nodes:
        if n.get("package")=="android" and n.get("resource-id")=="android:id/button1" and n.get("text","").upper()=="OK":
            match=re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]",n.get("bounds",""))
            if match:
                x,y,x2,y2=map(int,match.groups())
                if 0<=x<x2<=5000 and 0<=y<y2<=5000:return (str((x+x2)//2),str((y+y2)//2))
    return None

class RejectedPhase(RuntimeError):
    """A same-session guest record is diagnostic evidence even when it cannot qualify."""
    def __init__(self,raw,record,reason):
        limit=4096
        digest=phase.fs.sha(raw)
        self.evidence=dict(reason=reason,raw_bytes=len(raw),raw_sha256=digest,raw_complete=len(raw)<=limit,
                           raw_b64=base64.b64encode(raw[:limit]).decode("ascii"))
        diagnostic=record.get("diagnostic")
        failures=diagnostic.get("failures") if isinstance(diagnostic,dict) else None
        if isinstance(failures,dict):
            reason+=" "+json.dumps(failures,sort_keys=True,ensure_ascii=True)[:600]
            observed=diagnostic.get("observed")
            if isinstance(observed,dict):
                failed_values={key:observed[key] for key in failures if key in observed}
                if failed_values:reason+=" observed="+json.dumps(failed_values,sort_keys=True,ensure_ascii=True)[:300]
        super().__init__(reason)

def read_phase(raw,name,nonce,*,lab_observed=False):
    require(len(raw)<=131072,"oversized_result")
    record=phase.fs.decode(raw)
    require(isinstance(record,dict) and record.get("phase")==name and record.get("session")==nonce,
            "foreign_or_stale_phase")
    if "error" in record or "diagnostic" in record:
        reason=record.get("error","guest_reported_failure")
        raise RejectedPhase(raw,record,str(reason)[:300])
    lane,stage=name.split("-")
    try:
        keys={"phase","session","identity","steps","passed"}
        if lab_observed:
            keys.add("lab_only")
            require(record.get("lab_only") is True,"missing_lab_phase_scope")
        if lab_observed and "guest_enforcement_denial" in record:
            keys.add("guest_enforcement_denial")
            require(phase.lab_guest_identity(record["guest_enforcement_denial"])==record["identity"],"guest_identity_mismatch")
        require(not lab_observed or phase.fs.wire(record)==raw,"noncanonical_lab_record")
        require(set(record)==keys and
                isinstance(record["identity"],dict) and isinstance(record["steps"],dict),"incomplete_phase")
        phase.check_domain(lane,record["identity"])
        require(set(record["steps"])==set(phase.STEPS[stage]) and
                all(isinstance(v,dict) and type(v.get("passed")) is bool for v in record["steps"].values())
                and record["passed"] is all(v["passed"] for v in record["steps"].values()),"incomplete_phase")
    except (RuntimeError,phase.fs.Stop,KeyError,TypeError,ValueError,AttributeError) as exc:
        raise RejectedPhase(raw,record,str(exc)[:300]) from exc
    return record

def matching_denial(lines,probe,domain):
    if not (isinstance(probe.get("ino"),int) and isinstance(probe.get("source"),str)):return None
    for line in lines:
        if not re.search(r"avc:\s*denied\s*\{[^}]*\blink\b[^}]*\}",line):continue
        fields=dict(re.findall(r'\b(ino|name|scontext|tcontext|tclass|permissive)=("[^"]+"|[^\s]+)',line))
        if (fields.get("ino")==str(probe["ino"]) and fields.get("name","").strip('"') in (probe["source"],probe["alias"])
            and fields.get("tclass")=="file" and fields.get("permissive")=="0"
            and fields.get("scontext","").startswith("u:r:"+domain+":")
            and fields.get("tcontext")==probe.get("file_label") and fields.get("tcontext")):
            return fields
    return None

def arm_packages(catalog):
    """Select complete build-tool identifiers from the official stable sdkmanager output."""
    packages = {line.split("|", 1)[0].strip() for line in catalog.splitlines() if "|" in line}
    versions = ("37", "37.0", "37.1", "37.2")
    platform = next((v for v in versions if "platforms;android-" + v in packages), None)
    require(platform is not None, "stable_api37_platform_unavailable")
    for version in versions:
        for tag in ("google_apis", "google_apis_ps16k"):
            package = f"system-images;android-{version};{tag};arm64-v8a"
            if package in packages:
                return dict(platform=platform, image_api=version, tag=tag)
    raise RuntimeError("stable_api37_arm64_google_apis_image_unavailable")

class Emulator:
    def __init__(self):
        require(os.environ.get("GITHUB_ACTIONS")=="true" and
                os.environ.get("GITHUB_REPOSITORY")=="jaqenhghar77777-dev/freedom-android-emulator-lab","public_lab_only")
        self.serial=serial_from(command(["adb","devices"]).stdout.decode())
        self.guard()
    def adb(self,*args,**kw):return command(["adb","-s",self.serial,*args],**kw)
    def shell(self,*args,**kw):return self.adb("shell",*args,**kw)
    def prop(self,name):return self.shell("getprop",name).stdout.decode().strip()
    def guard(self):
        abi=self.prop("ro.product.cpu.abi")
        fp=self.prop("ro.build.fingerprint")
        require(self.prop("ro.kernel.qemu")=="1" and abi in ("x86_64","arm64-v8a")
                and (abi!="x86_64" or self.prop("ro.build.version.sdk")=="35")
                and any(x in fp for x in ("generic","sdk_gphone","emulator"))
                and self.shell("id","-u").stdout.strip()==b"2000" and
                int(self.shell("run-as",PKG,"id","-u").stdout.strip())>=10000,"disposable_identity_failed")
        enforcement=self.shell("/system/bin/getenforce").stdout.decode("ascii").strip()
        require(enforcement=="Enforcing","disposable_selinux_not_enforcing")
        return enforcement
    def observe_enforcement(self):
        """Sample the original non-root ADB shell on this fixed disposable guest."""
        def read(*args):return self.shell(*args,timeout=15).stdout.decode("ascii").strip()
        return dict(serial=self.serial,uid=read("/system/bin/id","-u"),
                    domain=read("/system/bin/id","-Z"),
                    boot_id=read("/system/bin/cat","/proc/sys/kernel/random/boot_id"),
                    boot_count=read("settings","get","global","boot_count"),
                    enforcement=read("/system/bin/getenforce"))
    def stage(self,nonce,alias,*,lab_observed=False):
        self.shell("run-as "+PKG+" sh -c 'umask 077 && mkdir "+D+" && mkdir "+D+"/ci'")
        def put(path,raw,executable=False):
            expr="umask 077 && cat > "+D+"/"+path
            if executable:expr+=" && chmod 700 "+D+"/"+path
            self.adb("shell","-T","run-as "+PKG+" sh -c '"+expr+"'",data=raw)
        for f in FILES:put(f,(KIT/f).read_bytes())
        put("session",nonce.encode())
        put("stage-b-evidence.txt",alias)
        mode=" lab-observed" if lab_observed else ""
        for name in PHASES:
            body=("#!"+P+"/bin/sh\numask 077\n"+P+"/bin/env -i HOME="+H+" PATH="+P+
                  "/bin:/system/bin LC_ALL=C "+P+"/bin/python -I -S -B "+D+"/ci/native_phase.py "+name+mode+
                  " >"+D+"/"+name+".console 2>&1\nrc=$?\necho \"$rc\" >"+D+"/"+name+
                  ".exit-tmp\nmv "+D+"/"+name+".exit-tmp "+D+"/"+name+".exit\nexit \"$rc\"\n")
            put("start-"+name,body.encode("ascii"),True)
    def foreground(self):
        self.shell("am","start","-W","-n",ACT)
        for attempt in range(12):
            if focus(self.shell("dumpsys","window").stdout.decode(errors="replace")): return
            if attempt in (2,7):
                ui=self.shell("uiautomator","dump","/dev/tty",check=False,timeout=12)
                xy=safe_dialog(ui.stdout)
                if xy:self.shell("input","tap",*xy)
            time.sleep(1)
        raise RuntimeError("Termux terminal did not obtain focus; no input sent")
    def run(self,name,nonce,*,lab_observed=False):
        require(name in PHASES,"unregistered_phase")
        path=D+"/start-"+name
        software_arm=os.environ.get("FREEDOM_EXPECT_ABI")=="arm64-v8a"
        if name.startswith("runas-"):
            proc=self.shell("run-as",PKG,P+"/bin/sh",path,check=False,timeout=1000 if software_arm else 480)
            if proc.returncode:print("RUNAS EXIT",proc.returncode,proc.stderr.decode(errors="replace")[-400:],flush=True)
        else:
            self.foreground()
            # The only terminal input is one of two literal, staged paths. Bash reads
            # the file, so the harness does not require executable app-data support.
            self.shell("input","text","sh%s"+path)
            require(focus(self.shell("dumpsys","window").stdout.decode(errors="replace")),"focus_changed")
            self.shell("input","keyevent","66")
        terminal_budget=1000 if software_arm else 440
        deadline=time.monotonic()+(terminal_budget if name.startswith("app-") else 8)
        while True:
            p=self.adb("exec-out","run-as",PKG,"cat",D+"/"+name+".json",check=False)
            if p.returncode==0 and p.stdout.startswith(b"{"):
                record=read_phase(p.stdout,name,nonce,lab_observed=lab_observed)
                return record
            done=self.adb("exec-out","run-as",PKG,"cat",D+"/"+name+".exit",check=False)
            if re.fullmatch(rb"[0-9]+\s*",done.stdout):
                log=self.adb("exec-out","run-as",PKG,"tail","-c","700",D+"/"+name+".console",check=False)
                # A publication and exit can land between the first read and this check.
                final=self.adb("exec-out","run-as",PKG,"cat",D+"/"+name+".json",check=False)
                if final.returncode==0 and final.stdout.startswith(b"{"):
                    return read_phase(final.stdout,name,nonce,lab_observed=lab_observed)
                raise RuntimeError("phase exited "+done.stdout.decode().strip()+" without a record: "+
                                   log.stdout.decode(errors="replace")[-650:])
            require(time.monotonic()<deadline,"phase_result_unavailable_"+name)
            time.sleep(2)
    def reboot(self):
        before_enforcement=self.guard()
        deadline=time.monotonic()+(1200 if self.prop("ro.product.cpu.abi")=="arm64-v8a" else 260)
        def remaining():
            left=deadline-time.monotonic()
            require(left>0,"boot_timeout")
            return left
        def boot_count():
            raw=self.shell("settings","get","global","boot_count",check=False,timeout=min(15,remaining())).stdout.strip()
            return int(raw) if re.fullmatch(rb"[0-9]{1,9}",raw) else None
        before=boot_count()
        self.adb("reboot",timeout=min(30,remaining()))
        self.adb("wait-for-device",timeout=remaining())
        while True:
            try:
                ready=self.shell("getprop","sys.boot_completed",check=False,timeout=min(15,remaining())).stdout.strip()==b"1"
                after=boot_count() if ready else None
                if ready and (before is None or (after is not None and after>before)):break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(min(2,remaining()))
        after_enforcement=self.guard()
        print("FREEDOM_HOST_BOOT "+json.dumps({"before":before,"after":after,
              "increase_observed":before is not None and after is not None and after>before}),flush=True)
        self.shell("wm","dismiss-keyguard",check=False)
        return dict(before=before,after=after,selinux_before=before_enforcement,selinux_after=after_enforcement)

def write_dossier_once(path,data):
    # Each public CI job has one collector. Consumers only recognize the final name.
    pending=path.with_name(path.name+".pending")
    with pending.open("xb") as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())
    require(not os.path.lexists(path),"occupied_dossier")
    os.rename(pending,path)
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)

def main(*,save_raw=False):
    lab_observed=sys.argv[1:]==["stage-b-record","lab-observed"]
    require(sys.argv[1:]==["stage-b-record"] or lab_observed,"fixed_input_required")
    import revision_release as release
    emu=Emulator();nonce=secrets.token_hex(16)
    alias=Path("stage-b-record").read_bytes()
    require(len(alias)<=16000,"oversized_stage_b")
    emu.stage(nonce,alias,lab_observed=lab_observed)
    complete=True; attestations={}; probes=[]; records={};boot={};errors={}
    brackets={}
    write_evidence=save_raw and os.environ.get("GITHUB_ACTIONS")=="true" and bool(os.environ.get("GITHUB_SHA"))
    def save(filename,phase_errors):
        dossier=release.android_dossier(nonce,records,boot,os.environ["GITHUB_SHA"],alias.decode("ascii"),phase_errors)
        if lab_observed:
            dossier.update(kind="android-observed-lab",shell_brackets=brackets)
        write_dossier_once(Path(filename),phase.fs.wire(dossier))
    for stage in ("pre","post"):
        if stage=="post":
            if write_evidence:save("revision-android.preboot.json",dict(errors,reboot="postboot_not_observed"))
            try:boot=emu.reboot()
            except (RuntimeError,ValueError,OSError,subprocess.SubprocessError) as exc:
                complete=False
                errors["reboot"]=(type(exc).__name__+" "+str(exc))[-650:]
                print("FREEDOM_PHASE_BLOCKED "+json.dumps(dict(phase="reboot",error=errors["reboot"])),flush=True)
                break
        for lane in ("runas","app"):
            name=lane+"-"+stage
            try:
                if lab_observed:
                    observation=brackets[name]={"before":emu.observe_enforcement()}
                    release.check_shell_sample(observation["before"])
                    result=emu.run(name,nonce,lab_observed=True)
                    observation["phase_sha256"]=phase.fs.sha(phase.fs.wire(result))
                    records[name]=result
                    observation["after"]=emu.observe_enforcement()
                    release.check_shell_bracket(observation,result)
                else:
                    result=emu.run(name,nonce)
                records[name]=result
                print("FREEDOM_PHASE "+json.dumps(result,sort_keys=True),flush=True)
                required=("alias","suite","regressions","demo","trace","prepare") if stage=="pre" else ("reboot","commission")
                legacy_ok=("guest_enforcement_denial" not in result and
                           all(result["steps"][key]["passed"] is True for key in required))
                complete=complete and legacy_ok
                if stage=="pre":probes.append((lane,result["identity"]["domain"],result["steps"]["alias"]))
                if stage=="post" and legacy_ok:
                    attestations[lane]=result["steps"]["commission"]["attestation"]
            except RejectedPhase as exc:
                complete=False
                errors[name]=exc.evidence
                print("FREEDOM_PHASE_BLOCKED "+json.dumps(dict(phase=name,error=str(exc),
                      guest_sha256=exc.evidence["raw_sha256"])),flush=True)
            except (RuntimeError,ValueError,KeyError,TypeError,phase.fs.Stop,OSError,subprocess.SubprocessError) as exc:
                complete=False
                errors[name]=str(exc)[-650:]
                print("FREEDOM_PHASE_BLOCKED "+json.dumps({"phase":name,"error":errors[name]}),flush=True)
        if stage=="pre":
            try:
                logs=emu.adb("logcat","-b","all","-d","-t","2500",check=False,timeout=15)
                lines=logs.stdout.decode(errors="replace").splitlines()
                for lane,domain,probe in probes:
                    denial=matching_denial(lines,probe,domain)
                    print("FREEDOM_ALIAS_AUDIT "+json.dumps(dict(lane=lane,matching_visible_denial=denial)),flush=True)
            except (OSError,subprocess.SubprocessError) as exc:
                print("FREEDOM_ALIAS_AUDIT unavailable",type(exc).__name__,flush=True)
    if complete:
        for lane,record in attestations.items():
            print("FREEDOM_COMMISSION_"+lane.upper()+" "+phase.fs.wire(record).decode().strip(),flush=True)
    # Save the raw observations for separate, strict release decisions. The old
    # in-place gate still uses its own return code and the unmodified Stage B.
    if write_evidence:save("revision-android.json",errors)
    return 0 if complete else 1
if __name__=="__main__":
    if sys.argv[1:]==["select-arm-sdk"]:
        catalog=sys.stdin.buffer.read(4_000_001)
        require(len(catalog)<=4_000_000,"oversized_catalog")
        for key,value in arm_packages(catalog.decode("utf-8")).items(): print(f"{key}={value}")
    else:
        sys.exit(main(save_raw=True))
