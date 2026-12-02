"""Parser controls use saved successful Android rows and explicit synthetic bad rows."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"ci"))
import observe
OLD=json.loads((ROOT/"evidence/run-46234762243.json").read_bytes())
ARGV=["/data/data/com.termux/files/usr/bin/python","-I","-S","-B",
      "/data/data/com.termux/files/home/freedom-finish-lab/checker.py"]
ROWS=OLD["android_phases"]["app-pre"]["steps"]["trace"]["observation"]["verify"]["trace"]
PID=ROWS[0].split()[0]
def wire(rows):return ("\n".join(rows)+"\n").encode()

class Trace(unittest.TestCase):
    def test_two_authentic_historical_linux_captures(self):
        evidence=json.loads((ROOT/"evidence/v31-historical-linux-traces.json").read_bytes())
        self.assertEqual((evidence["run_id"],evidence["job_id"]),(46234762243,141258228567))
        self.assertEqual({r["mode"] for r in evidence["captures"]},{"verify","diagnose"})
        argv=["/usr/bin/python3","-I","-S","-B","/home/runner/work/freedom-android-emulator-lab/freedom-android-emulator-lab/checker.py"]
        for r in evidence["captures"]:
            observed=observe.parse_trace(wire(r["trace"]),argv+(["diagnose"] if r["mode"]=="diagnose" else []))
            self.assertEqual(observed["trace_sha256"],r["trace_sha256"]);self.assertTrue(observed["startup_through_exit"])
    def test_saved_successful_android_capture(self):
        rec=observe.parse_trace(wire(ROWS),ARGV)
        self.assertEqual(rec["trace_sha256"],hashlib.sha256(wire(ROWS)).hexdigest())
        self.assertTrue(rec["startup_through_exit"])
    def test_offending_row_and_original_bytes_survive(self):
        # v2 discarded its failing row; this sentinel exercises the same rejection path.
        lines=[ROWS[0],PID+" unknown-observer-record",ROWS[1]]
        with self.assertRaises(observe.TraceRejected) as failed:observe.parse_trace(wire(lines),ARGV)
        data=failed.exception.details
        self.assertEqual(base64.b64decode(data["raw_b64"]),wire(lines))
        self.assertEqual(data["row"],2);self.assertEqual(data["trace_sha256"],hashlib.sha256(wire(lines)).hexdigest())
    def test_same_pid_terminal_signal_keeps_evidence(self):
        info=observe.parse_trace(wire([ROWS[0],PID+" --- SIGWINCH {si_signo=SIGWINCH, si_code=SI_KERNEL} ---",ROWS[1]]),ARGV)
        self.assertEqual(info["terminal_signals"],1)
    def test_invalid_frames_never_grant(self):
        variants=[[ROWS[0]],[ROWS[1]], [ROWS[0],ROWS[1].replace(PID,"89999",1)],
                  [ROWS[0],ROWS[0],ROWS[1]],[ROWS[0],ROWS[1].replace("(0)","(1)")],
                  [ROWS[0].replace("checker.py","other-checker.py"),ROWS[1]]]
        for op in ("socket(AF_INET, SOCK_STREAM, 0) = -1 EACCES","clone() = 5","--- SIGCHLD {si_signo=SIGCHLD} ---",
                   "<... socket resumed>) = 3","+++ killed by SIGKILL +++","exit_group(0) = ? extra"):
            variants.append([ROWS[0],PID+" "+op,ROWS[1]])
        for rows in variants:
            with self.subTest(rows=rows),self.assertRaises(observe.TraceRejected):observe.parse_trace(wire(rows),ARGV)
    def test_wrong_requested_mode_and_truncated_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"long";large=b"x"*123456;path.write_bytes(large)
            with self.assertRaises(observe.TraceRejected) as failed:observe.read_capture(path)
            info=failed.exception.details
            self.assertFalse(info["raw_complete"]);self.assertEqual(info["raw_bytes"],len(large))
            self.assertEqual(info["trace_sha256"],hashlib.sha256(large).hexdigest())
            self.assertEqual(base64.b64decode(info["raw_b64"]),large[:observe.CAP])
        for data,args in [(wire(ROWS),ARGV+["diagnose"]),(wire(ROWS)[:-1],ARGV),(b"x"*18000,ARGV)]:
            with self.assertRaises(observe.TraceRejected):observe.parse_trace(data,args)
if __name__=="__main__":unittest.main(verbosity=2)
