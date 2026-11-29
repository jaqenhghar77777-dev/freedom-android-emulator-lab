"""Separate run-as and real Termux terminal samples on a single disposable CI emulator."""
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

def read_phase(raw,name,nonce):
    require(len(raw)<=32000,"oversized_result")
    record=json.loads(raw)
    require(record["phase"]==name and record["session"]==nonce,"foreign_or_stale_phase")
    lane,stage=name.split("-")
    phase.check_domain(lane,record["identity"])
    require(set(record["steps"])==set(phase.STEPS[stage]) and
            all(type(v.get("passed")) is bool for v in record["steps"].values())
            and record["passed"] is all(v["passed"] for v in record["steps"].values()),"incomplete_phase")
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
    def stage(self,nonce,alias):
        self.shell("run-as "+PKG+" sh -c 'umask 077 && mkdir "+D+" && mkdir "+D+"/ci'")
        def put(path,raw,executable=False):
            expr="umask 077 && cat > "+D+"/"+path
            if executable:expr+=" && chmod 700 "+D+"/"+path
            self.adb("shell","-T","run-as "+PKG+" sh -c '"+expr+"'",data=raw)
        for f in FILES:put(f,(KIT/f).read_bytes())
        put("session",nonce.encode())
        put("stage-b-evidence.txt",alias)
        for name in PHASES:
            body=("#!"+P+"/bin/sh\numask 077\n"+P+"/bin/env -i HOME="+H+" PATH="+P+
                  "/bin:/system/bin LC_ALL=C "+P+"/bin/python -I -S -B "+D+"/ci/native_phase.py "+name+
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
    def run(self,name,nonce):
        require(name in PHASES,"unregistered_phase")
        path=D+"/start-"+name
        if name.startswith("runas-"):
            proc=self.shell("run-as",PKG,P+"/bin/sh",path,check=False,timeout=480)
            if proc.returncode:print("RUNAS EXIT",proc.returncode,proc.stderr.decode(errors="replace")[-400:],flush=True)
        else:
            self.foreground()
            # The only terminal input is one of two literal, staged paths. Bash reads
            # the file, so the harness does not require executable app-data support.
            self.shell("input","text","sh%s"+path)
            require(focus(self.shell("dumpsys","window").stdout.decode(errors="replace")),"focus_changed")
            self.shell("input","keyevent","66")
        deadline=time.monotonic()+(440 if name.startswith("app-") else 8)
        while True:
            p=self.adb("exec-out","run-as",PKG,"cat",D+"/"+name+".json",check=False)
            if p.returncode==0 and p.stdout.startswith(b"{"):
                record=read_phase(p.stdout,name,nonce)
                return record
            done=self.adb("exec-out","run-as",PKG,"cat",D+"/"+name+".exit",check=False)
            if re.fullmatch(rb"[0-9]+\s*",done.stdout):
                log=self.adb("exec-out","run-as",PKG,"tail","-c","700",D+"/"+name+".console",check=False)
                # A publication and exit can land between the first read and this check.
                final=self.adb("exec-out","run-as",PKG,"cat",D+"/"+name+".json",check=False)
                if final.stdout.startswith(b"{"):return read_phase(final.stdout,name,nonce)
                raise RuntimeError("phase exited "+done.stdout.decode().strip()+" without a record: "+
                                   log.stdout.decode(errors="replace")[-650:])
            require(time.monotonic()<deadline,"phase_result_unavailable_"+name)
            time.sleep(2)
    def reboot(self):
        self.guard()
        def boot_count():
            raw=self.shell("settings","get","global","boot_count",check=False).stdout.strip()
            return int(raw) if re.fullmatch(rb"[0-9]{1,9}",raw) else None
        before=boot_count()
        self.adb("reboot");self.adb("wait-for-device",timeout=100)
        for _ in range(80):
            if self.prop("sys.boot_completed")=="1" and (before is None or (boot_count() or 0)>before):break
            time.sleep(2)
        require(self.prop("sys.boot_completed")=="1","boot_timeout")
        self.guard()
        after=boot_count()
        print("FREEDOM_HOST_BOOT "+json.dumps({"before":before,"after":after,
              "increase_observed":before is not None and after is not None and after>before}),flush=True)
        self.shell("wm","dismiss-keyguard",check=False)

def main():
    require(sys.argv[1:]==["stage-b-record"],"fixed_input_required")
    emu=Emulator();nonce=secrets.token_hex(16)
    alias=Path("stage-b-record").read_bytes()
    require(len(alias)<=16000,"oversized_stage_b")
    emu.stage(nonce,alias)
    complete=True; attestations={}; probes=[]
    for stage in ("pre","post"):
        if stage=="post":emu.reboot()
        for lane in ("runas","app"):
            name=lane+"-"+stage
            try:
                result=emu.run(name,nonce)
                print("FREEDOM_PHASE "+json.dumps(result,sort_keys=True),flush=True)
                complete=complete and result["passed"]
                if stage=="pre":probes.append((lane,result["identity"]["domain"],result["steps"]["alias"]))
                if stage=="post" and result["passed"]:
                    attestations[lane]=result["steps"]["commission"]["attestation"]
            except (RuntimeError,ValueError,KeyError,TypeError,phase.fs.Stop,OSError,subprocess.SubprocessError) as exc:
                complete=False
                print("FREEDOM_PHASE_BLOCKED "+json.dumps({"phase":name,"error":str(exc)[-650:]}),flush=True)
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
    return 0 if complete else 1
if __name__=="__main__":
    sys.exit(main())
