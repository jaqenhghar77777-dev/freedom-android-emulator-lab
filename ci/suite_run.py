"""Execute the original tests and record every test ID, including an unconstructible alias fixture."""
import contextlib
import importlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import unittest

KIT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(KIT),str(KIT/"ci")]
import custody as fs,lab

MODULES={"worker":"test_finish","regressions":"test_native","revision":"test_revision","positive-alias":"test_revision_alias_host",
         "harness":"test_harness","publisher":"test_publish","legacy-commission":"release_checks",
         "trace-parser":"test_trace","dossier":"test_revision_release","collection":"test_collection"}
ALIAS={"Mission.test_hardlink_source","Mission.test_hardlink_protected"}

def suite(key):
    return unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(MODULES[key]))
def name(test):
    return str(test.id()).split(".",1)[-1]
def ids(tests):
    result=[]
    for test in tests:
        if isinstance(test,unittest.TestSuite):result.extend(ids(test))
        else:result.append(name(test))
    return sorted(result)
def alias_denied(test,error):
    if name(test) not in ALIAS or not isinstance(error[1],AssertionError):return False
    tb=error[2]
    while tb:
        frame=tb.tb_frame
        if frame.f_code.co_name=="hardlink" and frame.f_code.co_filename==str(KIT/"test_finish.py"):
            p=frame.f_locals.get("r");source=frame.f_locals.get("p");dest=frame.f_locals.get("dst")
            # Require the original failing fixture assertion and the *actual* ln process result.
            if not isinstance(p,subprocess.CompletedProcess) or not isinstance(source,Path) or not isinstance(dest,Path):return False
            expected_source=test.src if name(test)=="Mission.test_hardlink_source" else test.tests
            if source!=expected_source or dest!=test.base/"alias":return False
            info=source.lstat()
            return (stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o600 and
                    p.args==["/system/bin/ln",str(source),str(dest)] and p.returncode==1 and
                    p.stderr.rstrip().endswith(b"Permission denied") and os.fsencode(source) in p.stderr and
                    not os.path.lexists(dest) and source.lstat().st_nlink==1)
        tb=tb.tb_next
    return False
class Outcome(unittest.TestResult):
    def __init__(self):
        super().__init__();self.outcomes={};self.diagnostics={}
    def put(self,test,outcome):
        key=name(test)
        fs.need(key not in self.outcomes,"duplicate_test_result");self.outcomes[key]=outcome
    def addSuccess(self,test):super().addSuccess(test);self.put(test,"pass")
    def addFailure(self,test,err):
        self.put(test,"fixture_denied" if alias_denied(test,err) else "failure")
        self.diagnostics[name(test)]=str(err[1])[-260:];super().addFailure(test,err)
    def addError(self,test,err):
        self.put(test,"error");self.diagnostics[name(test)]=(type(err[1]).__name__+": "+str(err[1]))[-260:]
        super().addError(test,err)
    def addSkip(self,test,why):self.put(test,"skipped");super().addSkip(test,why)
    def addExpectedFailure(self,test,err):self.put(test,"expected_failure");super().addExpectedFailure(test,err)
    def addUnexpectedSuccess(self,test):self.put(test,"unexpected_success");super().addUnexpectedSuccess(test)
def run(key):
    tests=suite(key);expected=ids(tests);result=Outcome()
    with contextlib.redirect_stdout(io.StringIO()):tests.run(result)
    fs.need(sorted(result.outcomes)==expected and result.testsRun==len(expected) and len(set(expected))==len(expected),
            "incomplete_test_inventory")
    return dict(passed=result.wasSuccessful() and all(v=="pass" for v in result.outcomes.values()),
                ok=sum(v=="pass" for v in result.outcomes.values()),expected=len(expected),
                outcomes=result.outcomes,failures=result.diagnostics)
if __name__=="__main__":
    os.umask(0o077);lab.disposable()
    fs.need(len(sys.argv)==2 and sys.argv[1] in MODULES,"unknown_suite")
    data=run(sys.argv[1]);print(fs.wire(data).decode().strip());sys.exit(0 if data["passed"] else 1)
