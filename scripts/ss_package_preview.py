"""Isolated SS package inputs. No dist writes, tracked metadata edits or publication."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

from ss_development import binary, verify, digest, need, COW, PYTHON
from ss_probe import ADB, VABC, BUILD_ONLY, DIAG, inspect, inventory, snapshot, stage, stage_host_adb
from ss_source_guard import verify_project
from ss_development import recovery_closure
from ss_runtime_check import TARGETS


def files(folder):
    return {str(p): h for p, h in snapshot(folder).items()}


def dependencies(path):
    result = subprocess.check_output(
        ["readelf", "-W", "-l", "-d", str(path)], text=True, env={**os.environ, "LC_ALL": "C"})
    loaders = re.findall(r"Requesting program interpreter: ([^\]]+)", result)
    needed = sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", result)))
    need(len(loaders) <= 1, "ambiguous ELF interpreter")
    return dict(interpreter=loaders[0] if loaders else None, needed=needed)


def verify_inputs(root, sources, kind, name, record):
    commit = record["source_commit"]
    need(re.fullmatch("[0-9a-f]{40}", commit), "invalid build commit")
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"], cwd=root, check=True)
    with tempfile.TemporaryDirectory(prefix="tf-preview-inputs-") as tmp:
        work = Path(tmp)
        if kind == "host" and name == "adb":
            stage_host_adb(root, sources, work)
        elif name == COW or name in VABC or name in ADB:
            stage(root, sources, work, "adb" if name in ADB else "vabc", {name})
        need(files(work) == record["staged_inputs"], "staged source mismatch: " + name)


def collect(root, ss, dest, kind, name, line, pins):
    home = root / "out" / ("ss-" + line) / kind / name
    link = home / "current"
    need(link.is_symlink(), "missing current link")
    run = link.resolve(strict=True)
    need(run.parent == home / "runs" and re.fullmatch("[a-f0-9]{32}", run.name),
         "invalid retained run")
    meta = run / "provider.json"
    need(meta.is_file() and not meta.is_symlink(), "missing or linked manifest")
    raw = meta.read_bytes()
    record = json.loads(raw)
    payload = run / "payload"
    apex = (line, kind, name) == ("reference", "runtime", "com.android.adbd")
    entry = Path(name + ".apex") if apex else binary(kind, name)
    need(payload.is_dir() and not payload.is_symlink(), "linked or absent payload")
    need(record["launcher_sha256"] == digest(ss / "ss.sh"), "SS launcher changed; rebuild " + name)
    if line == "development":
        verify(run, kind, name)
        verify_inputs(root, ss / "sources", kind, name, record)
    else:
        need(record["schema"] == "treeforge.ss.reference.v1" and record["backend"] == "ss"
             and record["kind"] == kind and record["module"] == name
             and record["release_eligible"] is False and record["run"] == run.name
             and record["artifact" if apex else "executable"] == str(entry), "reference identity mismatch")
        project = record["source"]
        owners = {("host", "adb"): "packages/modules/adb", ("host", "lpmake"): "system/extras",
                  ("host", "fec"): "system/extras", ("host", "fastboot"): "system/core",
                  ("runtime", "fastbootd"): "system/core",
                  ("runtime", "com.android.adbd"): "packages/modules/adb",
                  ("runtime", "adbd.recovery"): "packages/modules/adb",
                  ("host", "debugfs"): "external/e2fsprogs",
                  ("host", "resize2fs"): "external/e2fsprogs"}
        need(owners.get((kind, name)) == project, "incorrect stock source owner: " + name)
        pin = pins[project]
        need(pin["revision"] == record["revision"], "reference revision mismatch")
        private = None
        if project == "external/e2fsprogs":
            private = dest / "pristine" / name
            private.mkdir(parents=True)
        actual = verify_project(root, ss / "sources", project, pin["revision"], pin["name"],
                                os.environ.get("TREEFORGE_AOSP_SOURCE") or str(root.parent / "treeforge/aosp"),
                                "no", pristine=private)
        if private is not None:
            need(not actual[2] and digest(private / "e2fsprogs.tar") == record.get("pristine_archive_sha256"),
                 "missing or changed pristine e2fsprogs archive; rebuild --filesystem-set")
        need(actual == (record["source_tree"], record["source_files"], record["reviewed_stages"]),
             "reference source changed")
    need(files(payload) == record["files"] and str(entry) in record["files"], "payload drift")
    need(all(p.is_dir() or p.is_file() for p in payload.rglob("*")), "special payload file")
    target = dest / line / kind / name
    target.mkdir(parents=True)
    copy = target / "payload"
    shutil.copytree(payload, copy, symlinks=True)
    exe = copy / entry
    need(files(copy) == record["files"] and (apex or os.access(exe, os.X_OK)), "staged payload drift")
    if apex:
        from ss_apex_candidate import verify as check_apex
        need(set(copy.iterdir()) == {exe, copy / "manifest.json"}, "unexpected APEX export")
        evidence = check_apex(exe, copy / "manifest.json", ss / "sources/aosp")
        need(evidence == record["apex_evidence"], "retained APEX evidence changed")
        deps = dict(interpreter=None, needed=[], apex_evidence=evidence)
    elif kind == "host" and name in PYTHON:
        need(exe.read_bytes().startswith(b"#!/usr/bin/python3"), "invalid Python launcher")
        deps = dict(interpreter="/usr/bin/python3", needed=[])
    else:
        need(inspect(exe, 62 if kind == "host" else 183) == record["files"][str(entry)], "ELF mismatch")
        deps = dependencies(exe)
    if kind == "runtime" and not apex:
        if name in TARGETS or (line == "reference" and name == "adbd.recovery"):
            row = recovery_closure(copy, name)
            need(row == record.get("recovery_closure"), "copied closure mismatch: " + name)
            deps["recovery_closure"] = row
        else:
            need(name == "snapuserd_ramdisk" and not deps["needed"] and not deps["interpreter"],
                 "unqualified runtime: " + name)
    if line == "reference" and name == "adb":
        need(b"treeforge_host_identity" not in exe.read_bytes(), "stock ADB contains TreeForge identity")
    need(link.resolve(strict=True) == run and meta.read_bytes() == raw and files(payload) == record["files"],
         "provider changed during staging")
    (target / "provider.json").write_bytes(raw)
    return dict(line=line, kind=kind, module=name, run=run.name,
                **({"artifact": str(entry)} if apex else {"executable": str(entry)}),
                sha256=digest(exe), manifest_sha256=digest(target / "provider.json"), **deps)


def preview(root, *, assemble=None):
    need(os.environ.get("TREEFORGE_PACKAGE_BACKEND", "ss") == "ss"
         and not os.environ.get("TREEFORGE_PACKAGE_PROVIDER"), "conflicting package selection")
    ss = Path(os.environ.get("TREEFORGE_SS_ROOT") or root.parent / "soong_silencer_v2").resolve(strict=True)
    manifest = root / "manifests/android-15.0.0_r36/revisions.json"
    pins = {p["path"]: p for p in json.loads(manifest.read_bytes())["projects"]}
    base = root / "out/ss-package-preview"
    need(base.resolve() == base, "linked preview root")
    base.mkdir(parents=True, exist_ok=True)
    fd = os.open(ss / "sources", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        rows, missing, failed = [], [], []
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            work = Path(tmp)
            targets = [("development", k, n) for k, names in inventory(root).items()
                       for n in sorted(names - BUILD_ONLY - {DIAG})]
            targets += [("reference", "host", n) for n in ("adb", "lpmake")]
            for kind, module in (("host", "fastboot"), ("host", "fec"), ("runtime", "fastbootd")):
                current = root / "out/ss-reference" / kind / module / "current"
                if assemble is not None or current.is_symlink() or current.exists():
                    targets.append(("reference", kind, module))
            # Never substitute modified development tools for pristine references.
            pair = [root / "out/ss-reference/host" / n / "current" for n in ("debugfs", "resize2fs")]
            if assemble is not None and any(p.exists() or p.is_symlink() for p in pair):
                need(all(p.is_symlink() for p in pair), "incomplete e2fsprogs pair; rebuild --filesystem-set")
            for kind, module in (("runtime", "com.android.adbd"), ("runtime", "adbd.recovery"), ("host", "debugfs"), ("host", "resize2fs")):
                current = root / "out/ss-reference" / kind / module / "current"
                if current.is_symlink() or current.exists():
                    targets.append(("reference", kind, module))
            for line, kind, name in targets:
                key = "/".join((line, kind, name))
                link = root / "out" / ("ss-" + line) / kind / name / "current"
                if not link.is_symlink() and not link.exists():
                    missing.append(key)
                    print("SS_INPUT_MISSING=" + key)
                    continue
                try:
                    row = collect(root, ss, work, kind, name, line, pins)
                    rows.append(row)
                    print("SS_INPUT_VERIFIED=" + key + " NEEDED=" + ",".join(row["needed"])
                          + " INTERPRETER=" + str(row["interpreter"]))
                except (ValueError, KeyError, TypeError, OSError, RuntimeError,
                        subprocess.CalledProcessError, SystemExit) as exc:
                    print("SS_INPUT_BLOCKED=" + key + " REASON=" + str(exc))
                    failed.append(key)
            if failed or missing:
                raise SystemExit(f"SS_PREVIEW_BLOCKED VERIFIED={len(rows)} MISSING={len(missing)} FAILED={len(failed)}")
            for row in rows:
                home = root / "out" / ("ss-" + row["line"]) / row["kind"] / row["module"]
                need((home / "current").resolve(strict=True) == home / "runs" / row["run"],
                     "provider selection changed; rerun preview")
            checked = {r["module"] for r in rows if "recovery_closure" in r and r["line"] == "development"}
            need(checked == set(TARGETS), "incomplete Recovery runtime set")
            print(f"SS_PREVIEW_RECOVERY_CLOSURES=PASS COUNT={len(checked)}")
            index = dict(schema="treeforge.ss.package-inputs.v2", backend="ss", inputs=rows,
                         release_eligible=False, recovery_closures=sorted(checked),
                         runtime_closure_verified=True, installation_authorized=False)
            (work / "index.json").write_text(json.dumps(index, sort_keys=True, indent=2) + "\n")
            if assemble is not None:
                assemble(work, ss, rows)
                for row in rows:
                    home = root / "out" / ("ss-" + row["line"]) / row["kind"] / row["module"]
                    need((home / "current").resolve(strict=True) == home / "runs" / row["run"],
                         "provider changed during archive assembly")
            result = base / uuid.uuid4().hex
            work.rename(result)
            print(f"SS_PACKAGE_INPUTS=PASS COUNT={len(rows)} OUTPUT={result} RELEASE_ELIGIBLE=NO")
    finally:
        os.close(fd)
