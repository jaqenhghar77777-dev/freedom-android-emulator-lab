"""Two real names on one regular inode. Run on the hard-link-capable host only."""
import contextlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
KIT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(KIT),str(KIT/"ci")]
import custody as fs,lab,revision as rev,revision_lab as demo,worker as w
class Positive(unittest.TestCase):
    def setUp(self):
        self.assertIsNone(lab.disposable())
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.base=self.stack.enter_context(fs.root(self.root));self.tid=demo.TID
        rev.prepare(self.base,self.tid,fs.wire(rev.envelope(self.tid)))
        self.j=self.stack.enter_context(fs.locked(self.base,self.tid));demo.fixture_grant(self.j,self.tid);demo.answer(self.j,self.tid)
        self.out=self.root/self.tid/rev.OUTPUT;self.other=self.root/"other"
    def same_two_links(self):
        a,b=self.out.stat(),self.other.stat()
        self.assertEqual((a.st_dev,a.st_ino,a.st_nlink),(b.st_dev,b.st_ino,2))
        self.assertEqual(b.st_nlink,2)
    def test_real_multilink_destination_race(self):
        self.other.write_bytes(b"sentinel");self.other.chmod(0o600)
        def race(point):
            if point=="claim":os.link(self.other,self.out);self.same_two_links()
        r=fs.decode(rev.apply(self.j,self.tid,demo.MODE,race))["report"]
        self.assertEqual(r["reason"],"occupied_destination");self.assertEqual(self.other.read_bytes(),b"sentinel");self.same_two_links()
    def test_real_multilink_read_refused_after_seal(self):
        saved=rev.apply(self.j,self.tid,demo.MODE);os.link(self.out,self.other);self.same_two_links()
        with self.assertRaisesRegex(fs.Stop,"unsafe_file"):rev.read_committed(self.j,self.tid,demo.MODE)
        self.assertEqual(rev.record(self.j,self.tid,demo.MODE),saved)
if __name__=="__main__":unittest.main(verbosity=2)
