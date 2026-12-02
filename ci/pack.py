"""Rebuild the reviewable release ZIP byte for byte from the release manifest."""
import hashlib
from pathlib import Path
import re
import stat
import sys
import zipfile
KIT=Path(__file__).resolve().parent.parent

def release_files():
    manifest=(KIT/"SHA256SUMS").read_bytes()
    files={"SHA256SUMS":manifest}
    for row in manifest.decode("ascii").splitlines():
        pin,separator,name=row.partition("  ")
        if (not separator or not all(re.fullmatch(r"[a-zA-Z0-9_.-]+",p) and p not in (".","..")
                                    for p in name.split("/")) or name in files):
            raise ValueError("invalid manifest")
        path=KIT/name
        if path.resolve()!=path or not stat.S_ISREG(path.lstat().st_mode):raise ValueError("nonregular release input")
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=pin:raise ValueError("changed file "+name)
        files[name]=data
    return files

def build(output):
    if output.exists():raise ValueError("output already exists")
    files=release_files()
    with zipfile.ZipFile(output,"x",compression=zipfile.ZIP_STORED) as archive:
        for name,data in sorted(files.items()):
            item=zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            item.create_system=3;item.external_attr=(0o100755 if name.endswith(".sh") else 0o100644)<<16
            archive.writestr(item,data)
    print(hashlib.sha256(output.read_bytes()).hexdigest(),output.name)
if __name__=="__main__":
    if len(sys.argv)!=2:sys.exit("Supply a new output ZIP path")
    if sys.argv[1]=="verify":print("Verified release files",len(release_files()))
    else:build(Path(sys.argv[1]))
