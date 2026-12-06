"""러스트 색인기(pvindex)를 빌드해 pcap_index.py 옆에 pvindex.exe로 둔다.

러스트(cargo)만 있으면 된다. C 컴파일러는 필요 없다(SQLite는 파이썬에 들어 있는 sqlite3.dll을 실행할 때 불러 쓴다).
pvindex.exe가 없어도 뷰어는 파이썬 색인기로 그대로 동작한다. 있으면 색인 만들기가 빨라질 뿐이다.

사용: python native/build.py
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
env = dict(os.environ)
env["PATH"] = str(Path.home() / ".cargo" / "bin") + os.pathsep + env.get("PATH", "")
cargo = shutil.which("cargo", path=env["PATH"])
if not cargo:
    sys.exit("러스트가 설치돼 있지 않습니다(https://rustup.rs).")

subprocess.run([cargo, "build", "--release"], cwd=here / "pvindex", env=env, check=True)
name = "pvindex.exe" if os.name == "nt" else "pvindex"
shutil.copy2(here / "pvindex" / "target" / "release" / name, here.parent / name)
print("만들었습니다:", here.parent / name)
