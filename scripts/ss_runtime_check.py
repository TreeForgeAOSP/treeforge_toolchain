"""Isolated SS Recovery closure qualification. Never replace retained executables."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

from ss_development import PROFILE, digest, need
from ss_probe import inspect, snapshot, stage

TARGETS = {
    "adbd.treeforge_bootstrap": "adb",
    "adbd.treeforge_recovery": "adb",
    "fastbootd": "native",
    "treeforge-vabc-coordinator": "vabc",
}


def verify(folder, name, selection):
    manifest = folder / "manifest.json"
    need(manifest.resolve(strict=True) == manifest and manifest.stat().st_size <= 1048576, "manifest path")
    doc = json.loads(manifest.read_bytes())
    need(doc["Version"] == 2 and doc["API"] == 35 and doc["Arch"] == "arm64"
         and doc["Target"] == name and doc["Selection"] == selection
         and doc["Image"] == "recovery" and doc["InterpreterModule"] == "linker.recovery"
         and isinstance(doc["InterpreterProfile"], str) and doc["InterpreterProfile"], "Recovery identity")
    graph, paths, records = {}, {"manifest.json"}, {}
    need(3 <= len(doc["Artifacts"]) <= 512, "artifact count")
    for item in doc["Artifacts"]:
        key, rel = item["SONAME"], item["Path"]
        need(key not in graph and rel not in paths, "duplicate artifact")
        loader = key == "ld-android.so"
        if not key:
            need(key == "" and rel == "bin/" + name and item["Module"] == name
                 and item["Interpreter"] == "/system/bin/linker64", "wrong executable")
        elif loader:
            need(rel == "bin/linker64" and item["Module"] == "linker"
                 and item["Producer"] == "linker.recovery", "wrong loader")
        else:
            # HIDL libraries include a version separator, e.g. android.hardware.boot@1.0.so.
            need(re.fullmatch(r"[A-Za-z0-9_.+@-]+\.so", key) and rel == "lib64/" + key,
                 f"library path: SONAME={key!r} path={rel!r}")
        if item["Image"] == "toolchain":
            need(key == "libc++.so" and item["Producer"] == "link-bound Android C++ runtime",
                 "unexpected toolchain input")
        else:
            need(item["Image"] == "recovery" and (loader or item["Producer"] == item["Module"]),
                 "wrong variant: " + rel)
        path = folder / rel
        need(path.resolve(strict=True) == path and inspect(path, 183) == item["SHA256"], "ELF drift: " + rel)
        if not key or loader:
            need(os.access(path, os.X_OK), "not executable: " + rel)
        info = subprocess.check_output(["readelf", "-W", "-l", "-d", str(path)],
                                       env={**os.environ, "LC_ALL": "C"}, text=True)
        deps = sorted(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", info))
        need(deps == sorted(item["Needed"] or []), "dependency drift: " + rel)
        interp = re.findall(r"Requesting program interpreter: ([^\]]+)", info)
        need(interp == ([] if key else ["/system/bin/linker64"]), "interpreter drift: " + rel)
        # Bionic's interpreter is also the ELF provider for ld-android.so.
        # Verify its actual SONAME rather than trusting just the SS manifest.
        if key:
            need(re.findall(r"\(SONAME\).*?\[([^\]]+)\]", info) == [key], "SONAME drift: " + rel)
        graph[key], records[key] = deps, item
        paths.add(rel)
    need(graph.get("") and "ld-android.so" in graph, "missing executable or loader")
    need({str(p) for p in snapshot(folder)} == paths, "unexpected exported files")
    for key, deps in graph.items():
        pending, seen = list(deps), set()
        while pending:
            dep = pending.pop()
            if dep == key or dep in seen:
                continue
            need(dep in graph, "unresolved: " + dep)
            seen.add(dep)
            pending.extend(graph[dep])
        need(sorted(seen) == (records[key]["Transitive"] or []), "transitive mismatch: " + key)
        if not key:
            need(set(graph) == seen | {"", "ld-android.so"}, "unused library")
    return dict(module=name, selection=selection, profile=doc["InterpreterProfile"],
                libraries=len(graph)-2, manifest_sha256=digest(manifest))


def main(root, targets):
    need(len(targets) == len(set(targets)) and set(targets) <= TARGETS.keys(), "invalid target list")
    ss = Path(os.environ.get("TREEFORGE_SS_ROOT") or root.parent / "soong_silencer_v2").resolve(strict=True)
    sources = ss / "sources"
    base = root / "out/ss-runtime-checks"
    need(base.resolve() == base, "linked output")
    base.mkdir(parents=True, exist_ok=True)
    fd = os.open(sources, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        failed = []
        for name in targets:
            family = TARGETS[name]
            selection = "native" if family == "native" else "staged"
            print("SS_CLOSURE_START=" + name, flush=True)
            try:
                with tempfile.TemporaryDirectory(dir=base) as tmp:
                    out = Path(tmp)
                    flags = ["--standalone", "--arch", "arm64", "--api", "35", "--export-runtime", str(out)]
                    with tempfile.TemporaryDirectory(prefix="tf_ss_provider_", dir=sources) as work:
                        work = Path(work)
                        if selection == "native":
                            flags += ["--native-product", PROFILE]
                        else:
                            flags += ["--runtime-product", PROFILE]
                            stage(root, sources, work, family, {name})
                        before = snapshot(work)
                        subprocess.run(["sh", "ss.sh", "build", *flags, name], cwd=ss, check=True)
                        need(snapshot(work) == before, "staged source drift")
                    row = verify(out / "runtime", name, selection)
                    row.update(backend="ss", release_eligible=False, launcher_sha256=digest(ss / "ss.sh"),
                               inputs={str(k): v for k, v in before.items()})
                    (out / "check.json").write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
                    dest = base / (name + "-" + uuid.uuid4().hex)
                    out.rename(dest)
                    print(f"SS_CLOSURE_PASS={name} LIBRARIES={row['libraries']} OUTPUT={dest}", flush=True)
            except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
                failed.append(name)
                print(f"SS_CLOSURE_BLOCKED={name} REASON={exc}", flush=True)
        print(f"SS_CLOSURE_VERIFIED={len(targets)-len(failed)}/{len(targets)} PROMOTED=NO")
        return int(bool(failed))
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve(strict=True), sys.argv[2:] or list(TARGETS)))
