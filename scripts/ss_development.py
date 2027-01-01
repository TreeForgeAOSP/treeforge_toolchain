"""Retained SS development artifacts. Never publish or install a probe."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

from ss_probe import ADB_FILES, HOST_ADB, check_host_adb, stage_host_adb
from ss_probe import ADB, VABC, NATIVE, BUILD_ONLY, DIAG, check_static_cow, inspect, inventory, snapshot, stage

PROFILE = "aosp_tangorpro-bp1a-userdebug"
PYTHON = {"avbtool", "mkbootimg", "unpack_bootimg"}
COW = "inspect_cow.treeforge"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def binary(kind, name):
    return Path("host/linux-x86/bin") / name if kind == "host" else Path(name)


def check_binary(path, kind, name):
    need(path.is_file() and not path.is_symlink() and os.access(path, os.X_OK), "invalid executable: " + name)
    if kind == "host" and name in PYTHON:
        need(path.read_bytes().startswith(b"#!/usr/bin/python3"), "invalid host Python launcher")
        return digest(path)
    sha = inspect(path, 62 if kind == "host" else 183)
    if name == "adb":
        check_host_adb(path)
    if name == COW:
        check_static_cow(path)
    return sha


def recovery_closure(payload, name):
    from ss_runtime_check import TARGETS, verify as verify_closure
    if name == "adbd.recovery":
        # Stock native reference, not a staged TreeForge development variant.
        selection = "native"
    elif name in TARGETS:
        selection = "native" if TARGETS[name] == "native" else "staged"
    else:
        return None
    row = verify_closure(payload / "runtime", name, selection)
    need(digest(payload / name) == digest(payload / "runtime/bin" / name),
         "runtime executable mismatch: " + name)
    return row


def verify(run, kind, name):
    need(run.is_dir() and not run.is_symlink(), "invalid run")
    meta = run / "provider.json"
    need(meta.is_file() and not meta.is_symlink(), "missing provider manifest")
    record = json.loads(meta.read_bytes())
    payload = run / "payload"
    need(payload.is_dir() and not payload.is_symlink(), "invalid payload")
    files = {str(k): v for k, v in snapshot(payload).items()}
    entry = binary(kind, name)
    if name == "adb":
        pins = record["staged_inputs"]
        need(kind == "host" and record["ss_target"] == HOST_ADB
             and set(pins) == {*ADB_FILES, "variant.json"}
             and all(len(value) == 64 for value in pins.values()), "invalid ADB overlay binding")
    if name == COW:
        source = record["staged_inputs"].get("libsnapshot_cow/inspect_cow.cpp")
        need(kind == "host" and isinstance(source, str) and len(source) == 64
             and record["host_source_sha256"] == source, "missing custom inspector source binding")
    need(record["schema"] == "treeforge.ss.development.v1" and record["backend"] == "ss"
         and record["kind"] == kind and record["module"] == name and record["run"] == run.name
         and record["release_eligible"] is False and record["files"] == files
         and record["executable"] == str(entry)
         and record["sha256"] == check_binary(payload / entry, kind, name), "SS provider drift: " + name)
    if kind == "runtime":
        need(record.get("recovery_closure") == recovery_closure(payload, name),
             "runtime closure changed: " + name)
    return payload / entry


def compile_one(root, ss, kind, name, run):
    payload = run / "payload"
    payload.mkdir(mode=0o700)
    sources = ss / "sources"
    from ss_runtime_check import TARGETS
    closure = kind == "runtime" and name in TARGETS
    flags = ["--host", "--export-host", str(payload)] if kind == "host" else [
        "--standalone", "--arch", "arm64", "--api", "35",
        "--export-runtime" if closure else "--export-bin", str(payload), "--export-strip", "production"]
    if closure:
        flags.append("--runtime-evidence")
    with tempfile.TemporaryDirectory(prefix="tf_ss_provider_", dir=sources) as tmp:
        work = Path(tmp)
        if kind == "host" and name == "adb":
            flags += ["--host-source", str(stage_host_adb(root, sources, work))]
        elif kind == "host" and name == COW:
            stage(root, sources, work, "vabc", {name})
            cpp = work / "libsnapshot_cow/inspect_cow.cpp"
            need(cpp.is_file() and not cpp.is_symlink(), "missing staged inspector")
            flags += ["--host-source", str(cpp)]
        elif kind == "runtime":
            if name in NATIVE:
                flags += ["--native-product", PROFILE]
            else:
                need(name in ADB | VABC, "unknown staged runtime")
                if closure:
                    flags += ["--runtime-product", PROFILE]
                stage(root, sources, work, "adb" if name in ADB else "vabc", {name})
        before = snapshot(work)
        target = HOST_ADB if kind == "host" and name == "adb" else name
        subprocess.run(["sh", "ss.sh", "build", *flags, target], cwd=ss, check=True)
        if target == HOST_ADB:
            variant = payload / binary(kind, target)
            dest = payload / binary(kind, name)
            need(not dest.exists() and not dest.is_symlink(), "unexpected stock ADB export")
            check_binary(variant, kind, name)
            variant.rename(dest)
        need(before == snapshot(work), "staged SS inputs changed")
    entry = binary(kind, name)
    if closure:
        # Preserve the flat development entry point for existing consumers.
        src = payload / "runtime/bin" / name
        need(set(payload.iterdir()) == {payload / "runtime"} and src.resolve(strict=True) == src
             and src.is_file() and os.access(src, os.X_OK), "unexpected runtime layout")
        shutil.copy2(src, payload / entry)
    if kind == "runtime" and (payload / entry).is_file() and not (payload / entry).is_symlink():
        (payload / entry).chmod(0o755)
    sha = check_binary(payload / entry, kind, name)
    if kind == "runtime":
        expected = {payload / entry}
        if closure:
            expected.add(payload / "runtime")
        need(set(payload.iterdir()) == expected, "unexpected runtime export")
    record = dict(schema="treeforge.ss.development.v1", backend="ss", kind=kind, module=name,
                  run=run.name, executable=str(entry), sha256=sha, release_eligible=False,
                  files={str(k): v for k, v in snapshot(payload).items()},
                  staged_inputs={str(k): v for k, v in before.items()},
                  source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
                  launcher_sha256=digest(ss / "ss.sh"))
    record["ss_target"] = target
    if closure:
        record["recovery_closure"] = recovery_closure(payload, name)
        print("SS_RETAIN_CLOSURE=" + name + " LIBRARIES=" + str(record["recovery_closure"]["libraries"]))
    if name == COW:
        record["host_source_sha256"] = record["staged_inputs"]["libsnapshot_cow/inspect_cow.cpp"]
    (run / "provider.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    verify(run, kind, name)


def retain(root, ss, kind, modules, base, build=compile_one):
    ready = {}
    for name in modules:
        home = base / name
        runs = home / "runs"
        runs.mkdir(parents=True, exist_ok=True)
        need(runs.resolve() == runs, "linked provider directory")
        run = runs / uuid.uuid4().hex
        run.mkdir(mode=0o700)
        try:
            build(root, ss, kind, name, run)
        except BaseException:
            shutil.rmtree(run)
            raise
        ready[name] = run
    for name, run in ready.items():
        verify(run, kind, name)
    for name, run in ready.items():
        link = run.parent.parent / (".current-" + run.name)
        link.symlink_to(Path("runs") / run.name)
        link.replace(link.parent / "current")
        print(f"SS_DEVELOPMENT_PROVIDER={run} MODULE={name} DEVICE_WRITES=NO")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    p.add_argument("kind", choices=["host", "runtime"])
    p.add_argument("modules", nargs="+")
    p.add_argument("--verify", action="store_true")
    a = p.parse_args()
    root = a.root.resolve(strict=True)
    modules = list(dict.fromkeys(a.modules))
    need(set(modules) <= inventory(root)[a.kind], "unknown SS tool")
    probes = [n for n in modules if n in BUILD_ONLY or n == DIAG]
    if probes:
        need(not a.verify, "build-only and diagnostic targets have no retained provider")
        subprocess.run([os.sys.executable, "-B", str(Path(__file__).with_name("ss_probe.py")),
                        str(root), a.kind, *probes], check=True)
        modules = [n for n in modules if n not in probes]
        if not modules:
            return
    base = root / "out/ss-development" / a.kind
    if a.verify:
        for name in modules:
            home = base / name
            run = (home / "current").resolve(strict=True)
            need(run.parent == home / "runs", "provider escaped run directory")
            path = verify(run, a.kind, name)
            print("SS_PROVIDER_VERIFY=PASS MODULE=" + name + " SHA256=" + digest(path))
        return
    ss = Path(os.environ.get("TREEFORGE_SS_ROOT") or root.parent / "soong_silencer_v2").resolve(strict=True)
    fd = os.open(ss / "sources", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        retain(root, ss, a.kind, modules, base)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit("SS_PROVIDER_BLOCKED: " + str(error))
