"""Compare fresh SS exports without promoting them; exercise retain in a sandbox."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from ss_development import compile_one, digest, need, retain, verify


def sections(path):
    data = path.read_bytes()
    report = subprocess.check_output(["readelf", "-SW", str(path)], text=True,
                                     env={**os.environ, "LC_ALL": "C"})
    result = {}
    for line in report.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+\w+\s+(\w+)\s+(\w+)", line)
        if m and m[2] != "NOBITS":
            offset, size = int(m[3], 16), int(m[4], 16)
            result[m[1]] = data[offset:offset + size]
    need(".text" in result, "missing lpdump text")
    return result


def changed(a, b):
    return ",".join(sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))) or "none"


def current(base, name):
    home = base / name
    run = (home / "current").resolve(strict=True)
    need(run.parent == home / "runs", "unexpected provider path")
    verify(run, "host", name)
    return run


def check(root, ss, tmp):
    live = root / "out/ss-development/host"
    names = ["lpdump", "lpmake"]
    saved = {n: current(live, n) for n in names}
    scratch = tmp / "sandbox"

    def copy_provider(root, ss, kind, name, run):
        shutil.copytree(saved[name], run, dirs_exist_ok=True, symlinks=True)
        meta = run / "provider.json"
        record = json.loads(meta.read_bytes())
        record["run"] = run.name
        meta.write_text(json.dumps(record))

    def broken(root, ss, kind, name, run):
        copy_provider(root, ss, kind, name, run)
        if name == names[-1]:
            with (run / "payload/host/linux-x86/bin" / name).open("ab") as out:
                out.write(b"fixture")

    retain(root, ss, "host", names, scratch, copy_provider)
    original = {n: current(scratch, n) for n in names}
    try:
        retain(root, ss, "host", names, scratch, broken)
    except ValueError as exc:
        need(str(exc) == "SS provider drift: lpmake", "unexpected rejection: " + str(exc))
    else:
        raise ValueError("corrupted provider accepted")
    need(all(current(scratch, n) == original[n] for n in names), "failed batch promoted")
    retain(root, ss, "host", names, scratch, copy_provider)
    need(all(current(scratch, n) != original[n] for n in names), "replacement failed")
    print("SS_SANDBOX=PASS DRIFT_REJECTED=YES FAILED_BATCH_UNCHANGED=YES REPLACEMENT=PASS")

    old = saved["lpdump"]
    for i in range(2):
        new = tmp / ("fresh-" + str(i))
        new.mkdir()
        compile_one(root, ss, "host", "lpdump", new)
        left, right = [verify(run, "host", "lpdump") for run in (old, new)]
        a, b = [json.loads((run / "provider.json").read_bytes()) for run in (old, new)]
        print("SS_COMPARE=" + ("retained-vs-fresh" if not i else "fresh-vs-repeat"),
              "LEFT=" + digest(left), "RIGHT=" + digest(right),
              "SAME_LAUNCHER=" + str(a["launcher_sha256"] == b["launcher_sha256"]),
              "SAME_TOOLCHAIN_COMMIT=" + str(a["source_commit"] == b["source_commit"]),
              "FILES=" + changed(a["files"], b["files"]),
              "SECTIONS=" + changed(sections(left), sections(right)))
        old = new
    need(all(current(live, n) == saved[n] for n in names), "live providers changed")
    print("SS_LIVE_PROVIDERS=UNCHANGED")


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve(strict=True)
    ss = Path(os.environ.get("TREEFORGE_SS_ROOT") or root.parent / "soong_silencer_v2").resolve(strict=True)
    fd = os.open(ss / "sources", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(prefix="tf-ss-check-") as tmp:
            check(root, ss, Path(tmp).resolve())
    finally:
        os.close(fd)
