"""One-command offline release verification with explicit live-observer and test results."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

KIT = Path(__file__).resolve().parent.parent
SUITES = {
    "test_finish.py": 91,
    "test_native.py": 27,
    "ci/test_harness.py": 22,
    "ci/test_publish.py": 10,
    "ci/release_checks.py": 13,
    "ci/test_revision.py": 45,
    "ci/test_revision_alias_host.py": 2,
    "ci/test_trace.py": 6,
    "ci/test_revision_release.py": 38,
    "ci/test_collection.py": 16,
}
CHECKS = (
    ("ci/verify_evidence.py",),
    ("ci/verify_revision_evidence.py",),
    ("ci/tty_host.py",),
    ("lab.py",),
    ("ci/revision_lab.py","demo"),
    ("ci/revision_lab.py","tty"),
    ("ci/observe.py",),
    ("ci/observe.py","diagnose"),
)

def main():
    sys.path.insert(0,str(KIT))
    import custody as fs
    fs.need(sys.platform=="linux" and not fs.on_android() and os.getuid()!=0 and sys.flags.isolated and
            sys.flags.no_site and sys.dont_write_bytecode and not sys.argv[1:],"unprivileged_disposable_linux_only")
    os.umask(0o077)
    total=0;failed=[]
    for argv in (*((script,) for script in SUITES),*CHECKS):
        cmd=[sys.executable,"-I","-S","-B",str(KIT/argv[0]),*argv[1:]]
        p=subprocess.run(cmd,cwd=KIT,capture_output=True,close_fds=True,timeout=300)
        log=(p.stdout+p.stderr).decode(errors="replace")
        ok=p.returncode==0;label=" ".join(argv);observer=argv[0]=="ci/observe.py"
        if argv[0] in SUITES:
            expected=SUITES[argv[0]]
            count=re.findall(r"^Ran ([0-9]+) tests? in .+$",log,re.M)
            ok=ok and count==[str(expected)] and len(re.findall(r" \.\.\. ok$",log,re.M))==expected and log.rstrip().endswith("OK")
            if ok:total+=expected
            print(("PASS" if ok else "FAIL"),label,"required",expected)
        else:
            if observer and ok:
                data=json.loads(p.stdout)
                ok=data.get("startup_through_exit") is True and data["mode"]==("diagnose" if len(argv)>1 else "verify")
            print(("PASS" if ok else "BLOCKED" if observer else "FAIL"),label,"exit",p.returncode)
        if not ok:
            failed.append(label)
            print(log[-1600:].strip())
    result=dict(unit_tests_passed=total,unit_tests_required=sum(SUITES.values()),pending_or_failed=failed,
                complete_linux_gate=not failed)
    print(json.dumps(result,sort_keys=True))
    return 2 if failed else 0

if __name__=="__main__":sys.exit(main())
