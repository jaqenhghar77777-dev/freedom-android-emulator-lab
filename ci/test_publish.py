"""Exercise the release publisher against real trees, commits and refs in a disposable Git repository."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

KIT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location("release_publisher",KIT/"__main__.py")
pub=importlib.util.module_from_spec(spec);spec.loader.exec_module(pub)

class GitApi:
    def __init__(self,d):
        self.dir=d;self.posts=[];self.lost_ack=False;self.corrupt=False;self.drop_ref=False
        self.public=True;self.gets=[]
        self.git("init","-q")
        (d/"parent.txt").write_text("preserve from base\n")
        self.git("add","parent.txt");self.git("commit","-qm","base")
        self.base=self.git("rev-parse","HEAD")
        self.git("update-ref","refs/heads/"+pub.SOURCE,self.base)
    def git(self,*args,data=None,check=True):
        env=dict(PATH="/usr/bin:/bin",HOME=str(self.dir),LC_ALL="C",GIT_CONFIG_NOSYSTEM="1",
                 GIT_AUTHOR_NAME="Fixture",GIT_COMMITTER_NAME="Fixture",
                 GIT_AUTHOR_EMAIL="fixture@example.invalid",GIT_COMMITTER_EMAIL="fixture@example.invalid")
        return subprocess.run(["git",*args],input=data,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              cwd=self.dir,check=check).stdout.decode().strip()
    def __call__(self,method,path,data=None,missing=False):
        if method=="GET":
            self.gets.append(path)
            if path=="":return dict(full_name=pub.REPO,private=not self.public,default_branch="main")
            if "/git/ref/heads/" in path:
                ref=path.removeprefix("/git/ref/heads/")
                s=self.git("show-ref","--hash","refs/heads/"+ref,check=False)
                return {"ref":"refs/heads/"+ref,"object":{"type":"commit","sha":s}} if s else None
            if path.startswith("/git/commits/"):
                sha=path.split("/")[-1]
                tree=self.git("show","-s","--format=%T",sha);parents=self.git("show","-s","--format=%P",sha).split()
                return dict(sha=sha,tree={"sha":tree},parents=[{"sha":p} for p in parents])
            if path.startswith("/git/trees/"):
                sha=path.split("/")[-1].split("?")[0]
                entries=[]
                for line in self.git("ls-tree","-r",sha).splitlines():
                    prefix,name=line.split("\t");mode,type_,oid=prefix.split()
                    entries.append(dict(path=name,mode=mode,type=type_,sha=oid))
                return dict(sha=sha,tree=entries,truncated=False)
            raise AssertionError(path)
        self.posts.append(path)
        if path=="/git/trees":
            self.git("read-tree",data["base_tree"])
            for item in data["tree"]:
                b=self.git("hash-object","-w","--stdin",data=item["content"].encode())
                self.git("update-index","--add","--cacheinfo",item["mode"]+","+b+","+item["path"])
            if self.corrupt:self.git("update-index","--force-remove","parent.txt")
            return {"sha":self.git("write-tree")}
        if path=="/git/commits":
            return {"sha":self.git("commit-tree",data["tree"],"-p",data["parents"][0],"-m",data["message"])}
        if path=="/git/refs":
            if not self.drop_ref:self.git("update-ref",data["ref"],data["sha"],"0"*40)
            if self.lost_ack or self.drop_ref:raise pub.Halt("fixture dropped reply")
            return {}
        raise AssertionError(path)

class Publisher(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.d=Path(self.tmp.name)
        self.api=GitApi(self.d)
        patch=mock.patch.object(pub,"BASE",self.api.base);patch.start();self.addCleanup(patch.stop)
        self.files={"n/worker.py":b"abc\n","ci/demo.sh":b"ok\n"}
    def test_full_publication_and_repeated_readonly(self):
        head,created=pub.submit(self.files,self.api)
        self.assertTrue(created);self.assertEqual(self.api.git("show",head+":parent.txt"),"preserve from base")
        refs=self.api.git("show-ref");old=self.api.posts.copy()
        self.assertEqual(pub.submit(self.files,self.api),(head,False))
        self.assertEqual(old,self.api.posts);self.assertEqual(refs,self.api.git("show-ref"))
        self.assertEqual(self.api.git("rev-parse","HEAD"),self.api.base)
    def test_lost_ack_reconciled_without_second_post(self):
        self.api.lost_ack=True
        head,created=pub.submit(self.files,self.api);self.assertTrue(created)
        self.assertEqual(self.api.posts.count("/git/refs"),1)
        self.assertEqual(pub.submit(self.files,self.api),(head,False))
    def test_unconfirmed_ref_never_claims_success(self):
        self.api.drop_ref=True
        with self.assertRaisesRegex(pub.Halt,"unconfirmed"):pub.submit(self.files,self.api)
        self.assertEqual(self.api.posts.count("/git/refs"),1)
    def test_conflicting_existing_branch_untouched(self):
        self.api.git("update-ref","refs/heads/"+pub.BRANCH,self.api.base)
        with self.assertRaisesRegex(pub.Halt,"existing branch"):pub.submit(self.files,self.api)
        self.assertEqual(self.api.posts,[])
    def test_missing_base_files_caught_before_ref(self):
        self.api.corrupt=True
        with self.assertRaisesRegex(pub.Halt,"unrelated files"):pub.submit(self.files,self.api)
        self.assertEqual(self.api.posts,["/git/trees"])
    def test_private_repo_never_modified(self):
        self.api.public=False
        with self.assertRaises(pub.Halt):pub.submit(self.files,self.api)
        self.assertEqual(self.api.posts,[])
    def test_moved_source_branch_never_modified(self):
        moved=self.api.git("commit-tree",self.api.git("show","-s","--format=%T",self.api.base),"-p",self.api.base,"-m","other")
        self.api.git("update-ref","refs/heads/"+pub.SOURCE,moved)
        with self.assertRaisesRegex(pub.Halt,"source lab branch moved"):pub.submit(self.files,self.api)
        self.assertEqual(self.api.posts,[])
    def test_filtered_run_url(self):
        r=dict(head_branch=pub.BRANCH,head_sha=self.api.base,path=".github/workflows/finish.yml",id=17,event="push")
        for obj in (dict(r,event="workflow_dispatch"),dict(r,path="other"),dict(r,head_sha="f"*40),dict(r,head_branch="main")):
            self.assertIsNone(pub.run_url(lambda *a:dict(workflow_runs=[obj]),self.api.base))
        self.assertEqual(pub.run_url(lambda *a:dict(workflow_runs=[r]),self.api.base),pub.RUNS+"/runs/17")
    def test_http_status_not_error_text(self):
        self.assertEqual(pub.decode_http(b'HTTP/2.0 404 Not Found\r\nX: 1\r\n\r\n{}'),(404,b'{}'))
        with self.assertRaises(pub.Halt):pub.decode_http(b'error vaguely resembles a 404')
    def test_archive_path_and_manifest_attacks(self):
        entries={"__main__.py":b"","phone.py":b"",".github/workflows/finish.yml":b"","ci/android_host.py":b""}
        entries["SHA256SUMS"]="".join(pub.digest(v)+"  "+n+"\n" for n,v in entries.items()).encode()
        def packed(files):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                for n,v in files.items():z.writestr(n,v)
            buf.seek(0);return buf
        self.assertEqual(pub.payload(packed(entries)),entries)
        for bad in (dict(entries,extra=b"a"),dict(entries,**{"../f":b"p"}),dict(entries,**{"phone.py":b"changed"})):
            with self.assertRaises(pub.Halt):pub.payload(packed(bad))
if __name__=="__main__":unittest.main(verbosity=2)
