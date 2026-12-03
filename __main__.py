"""One-action publisher for this exact public disposable lab. Runs without importing the worker."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zipfile

REPO="jaqenhghar77777-dev/freedom-android-emulator-lab"
BASE="9355574a80eba03b06ca466607208c306b186e9c"
SOURCE="freedom-revisions-v314"
BRANCH="freedom-arm-compare-v315"
WORKFLOW=".github/workflows/arm-compare.yml"
TITLE="FREEDOM 3.1.5 ARM64 API 36 and 37 boot diagnostics"
ROOT="repos/"+REPO
RUNS="https://github.com/"+REPO+"/actions"
class Halt(Exception):pass

def need(ok,reason):
    if not ok:raise Halt(reason)
def oid(value):
    need(isinstance(value,str) and re.fullmatch(r"[a-f0-9]{40}",value),"invalid Git object id")
    return value
def digest(data):return hashlib.sha256(data).hexdigest()
def blob_id(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def payload(archive):
    files={}
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        need(1<len(entries)<=172 and sum(i.file_size for i in entries)<=1200000,"unexpected archive size")
        for item in entries:
            name=item.filename
            need(all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in (".","..") for p in name.split("/"))
                 and name not in files and not item.is_dir() and item.file_size<=150000,"unsafe archive entry")
            mode=(item.external_attr>>16)&0o170000
            need(mode in (0,0o100000),"regular release files required")
            files[name]=z.read(item)
            files[name].decode("utf-8")
    need({"SHA256SUMS","__main__.py",".github/workflows/finish.yml",WORKFLOW,"ci/android_host.py","phone.py"}<=files.keys(),
         "incomplete release")
    checked=set()
    for line in files["SHA256SUMS"].decode("ascii").splitlines():
        pin,sep,name=line.partition("  ")
        need(sep and name in files and name not in checked and digest(files[name])==pin,"manifest mismatch")
        checked.add(name)
    need(checked==files.keys()-{"SHA256SUMS"},"incomplete manifest")
    return files

def decode_http(output):
    head,sep,body=output.replace(b"\r\n",b"\n").partition(b"\n\n")
    status=re.match(rb"^HTTP/\S+ (\d{3})(?:\s|$)",head)
    need(sep and status,"GitHub HTTP status unavailable")
    return int(status[1]),body

def gh(method,path,data=None,missing=False):
    executable=next((p for p in ("/data/data/com.termux/files/usr/bin/gh","/usr/bin/gh","/usr/local/bin/gh")
                     if Path(p).is_file() and os.access(p,os.X_OK)),None)
    need(executable,"existing GitHub CLI unavailable")
    env={"HOME":str(Path.home()),"PATH":str(Path(executable).parent)+":/usr/bin:/bin:/system/bin",
         "GH_PROMPT_DISABLED":"1","GH_PAGER":"cat","GH_NO_UPDATE_NOTIFIER":"1","LC_ALL":"C"}
    # Use the existing CLI login. No token is accepted by this program or exposed in argv.
    argv=[executable,"api","--hostname","github.com","--include","--method",method]
    if data is not None:argv+=["--input","-"]
    argv.append(ROOT+path)
    p=subprocess.run(argv,cwd="/",env=env,input=json.dumps(data).encode() if data is not None else b"",
                     close_fds=True,capture_output=True,timeout=60)
    need(len(p.stdout)<=2_000_000,"oversized GitHub reply")
    if not p.stdout.startswith(b"HTTP/"):
        raise Halt("GitHub CLI unavailable or unauthenticated; check its existing github.com login")
    code,body=decode_http(p.stdout)
    if code==404 and missing:return None
    need(200<=code<300 and p.returncode==0,"GitHub rejected "+method+" (HTTP "+str(code)+")")
    return json.loads(body)

def inventory(api,tree):
    obj=api("GET","/git/trees/"+oid(tree)+"?recursive=1")
    need(obj.get("truncated") is False and oid(obj["sha"])==tree and len(obj["tree"])<=400,"incomplete Git tree")
    records={}
    for item in obj["tree"]:
        if item["type"]=="tree":continue
        name=item["path"]
        need(item["type"]=="blob" and name not in records,"unsupported base tree")
        records[name]=(item["mode"],oid(item["sha"]))
    return records

def ref(api,branch,missing=False):
    obj=api("GET","/git/ref/heads/"+branch,missing=missing)
    if obj is None:return None
    need(obj["ref"]=="refs/heads/"+branch and obj["object"]["type"]=="commit","wrong branch reference")
    return oid(obj["object"]["sha"])

def submit(files,api=gh):
    repo=api("GET","")
    need(repo.get("full_name")==REPO and repo.get("private") is False and repo.get("default_branch")=="main",
         "expected public disposable lab")
    base_commit=api("GET","/git/commits/"+BASE)
    need(base_commit.get("sha")==BASE,"incorrect base commit")
    base_tree=oid(base_commit["tree"]["sha"])
    expected=inventory(api,base_tree)
    for path,data in files.items():expected[path]=("100755" if path.endswith(".sh") else "100644",blob_id(data))
    def verify_head(head):
        c=api("GET","/git/commits/"+oid(head))
        need(c["sha"]==head and [p["sha"] for p in c["parents"]]==[BASE] and inventory(api,c["tree"]["sha"])==expected,
             "existing branch differs from this release; no update performed")
        return head
    existing=ref(api,BRANCH,True)
    if existing:return verify_head(existing),False
    need(ref(api,SOURCE)==BASE,"source lab branch moved; review required")
    entries=[dict(path=n,type="blob",mode=expected[n][0],content=raw.decode("utf-8")) for n,raw in sorted(files.items())]
    tree=oid(api("POST","/git/trees",{"base_tree":base_tree,"tree":entries})["sha"])
    need(inventory(api,tree)==expected,"uploaded bytes or unrelated files changed")
    commit=oid(api("POST","/git/commits",{"message":TITLE,"parents":[BASE],"tree":tree})["sha"])
    verify_head(commit)
    try:
        api("POST","/git/refs",{"ref":"refs/heads/"+BRANCH,"sha":commit})
    except (Halt,OSError,ValueError,subprocess.SubprocessError):
        pass   # A timeout or racing publisher may have created the sole authorized ref.
    confirmed=ref(api,BRANCH,True)
    need(confirmed,"publication unconfirmed; this same command can safely check again")
    return verify_head(confirmed),confirmed==commit

def run_url(api,head):
    reply=api("GET","/actions/runs?branch="+BRANCH+"&head_sha="+oid(head)+"&event=push&per_page=30")
    for run in reply["workflow_runs"]:
        if (run.get("head_sha")==head and run.get("head_branch")==BRANCH and
            run.get("path")==WORKFLOW and run.get("event")=="push" and type(run.get("id")) is int
            and run["id"]>0):
            return RUNS+"/runs/"+str(run["id"])
    return None

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"use python -I -S -B")
    need(sys.argv[1:] in (["publish"],["verify"]),"choose verify or publish")
    z=Path(sys.argv[0]);files=payload(z)
    print("Verified",len(files),"release files. Archive SHA-256",digest(z.read_bytes()),flush=True)
    if sys.argv[1:]==["verify"]:return
    print("Publishing to the public disposable Android lab on branch",BRANCH,flush=True)
    head,created=submit(files)
    print("Verified remote release",head,"published" if created else "already present",flush=True)
    for attempt in range(10):
        url=run_url(gh,head)
        if url:
            print("Disposable run:",url,flush=True);return
        if attempt<9:time.sleep(3)
    print("Release verified. Run has not appeared yet. Run the same command to check again.",RUNS)
if __name__=="__main__":
    try:main()
    except (Halt,KeyError,TypeError,OSError,ValueError,zipfile.BadZipFile,subprocess.SubprocessError) as exc:
        print("Stopped:",str(exc),file=sys.stderr);sys.exit(1)
