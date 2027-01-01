"""One offline qualification pass for a reviewed index. No signing, publishing or installation."""
from contextlib import redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import uuid

from ss_migration_review import audit, check, digest, read


def collect(base, report, expected, dest):
    """Copy only named hash-bound regular files. Never extract archive paths."""
    path = base / "assets" / report["archive"]
    pending = dict(expected)
    with tarfile.open(path, "r|xz") as stream:
        for item in stream:
            _, sep, rel = item.name.partition("/")
            if not sep or rel not in expected:
                continue
            check(rel in pending and item.isfile() and 0 <= item.size <= 128 << 20
                  and not Path(rel).is_absolute() and ".." not in Path(rel).parts,
                  "unsafe or duplicate candidate member: " + rel)
            dst = dest / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            with stream.extractfile(item) as src, dst.open("xb") as out:
                shutil.copyfileobj(src, out)
            check(digest(dst) == pending.pop(rel), "candidate member changed: " + rel)
            if rel.startswith("payload/bin/"):
                check(item.mode & 0o111, "not executable: " + rel)
                dst.chmod(0o500)
    check(not pending, "missing candidate evidence: " + str(sorted(pending)[:3]))
    check(digest(path) == report["archive_sha256"], "changed archive: " + path.name)


def smoke(base, reports, tmp):
    sandbox = shutil.which("bwrap")
    check(sandbox, "Bubblewrap required for isolated debugfs test")
    work = tmp / "work"
    work.mkdir()
    # Never import host e2fsprogs defaults: newer hosts enable features
    # unsupported by the pinned Android formatter (e.g. orphan_file).
    config = tmp / "fixture-mke2fs.conf"
    config.write_text("[defaults]\n"
                      "    base_features = sparse_super,large_file,filetype,dir_index,ext_attr\n"
                      "    blocksize = 4096\n    inode_size = 256\n    inode_ratio = 16384\n"
                      "[fs_types]\n    ext4 = {\n        features = has_journal,extent\n    }\n")
    marker = "TF" + uuid.uuid4().hex[:12]
    image = work / "fixture.img"
    with image.open("xb") as f:
        f.truncate(32 << 20)
    for name, exe in (("ext4-tools", "mke2fs"), ("debugfs", "debugfs")):
        row = reports[name]
        pins = {"payload/" + x["path"]: x["sha256"] for x in row["executables"] + row["runtime_files"]
                if x["path"] == "bin/" + exe or x["path"].startswith("lib64/")}
        collect(base, row, pins, tmp / name)
    def run(provider, args, writable=False):
        cmd = [sandbox, "--unshare-all", "--die-with-parent", "--new-session",
               "--clearenv", "--setenv", "LC_ALL", "C", "--setenv", "PATH", "/tools/bin",
               "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
        if provider == "ext4-tools":
            cmd += ["--setenv", "LD_LIBRARY_PATH", "/tools/lib64",
                    "--ro-bind", str(config), "/etc/mke2fs.conf",
                    "--setenv", "MKE2FS_CONFIG", "/etc/mke2fs.conf"]
        for folder in ("/usr", "/lib", "/lib64"):
            if Path(folder).exists():
                cmd += ["--ro-bind", folder, folder]
        cmd += ["--ro-bind", str(tmp / provider / "payload"), "/tools",
                "--bind" if writable else "--ro-bind", str(work), "/work",
                "--chdir", "/work", "--", *args]
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=60, env={"PATH": os.defpath})
        check(result.returncode == 0, provider + " test failed: " + (result.stderr + result.stdout)[-800:])
        return result.stdout, result.stderr

    output, _ = run("debugfs", ["/lib64/ld-linux-x86-64.so.2", "--list", "/tools/bin/debugfs"])
    loaded = {}
    for lib, path in re.findall(r"^\s*(\S+) => (\S+)", output, re.M):
        check(lib not in loaded, "duplicate loader mapping: " + lib)
        loaded[lib] = os.path.normpath(path)
    libs = sorted(x["path"] for x in reports["debugfs"]["runtime_files"])
    for rel in libs:
        check(loaded.get(Path(rel).name) == "/tools/" + rel, "host library substitution: " + rel)
    run("ext4-tools", ["/tools/bin/mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096",
                       "-L", marker, "/work/fixture.img"], True)
    with image.open("rb") as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    check(sb[56:58] == bytes.fromhex("53ef") and sb[120:136].rstrip(bytes(1)) == marker.encode()
          and int.from_bytes(sb[96:100], "little") & 0x40, "invalid ext4 fixture or missing extents")
    before = digest(image)
    output, err = run("debugfs", ["/tools/bin/debugfs", "-R", "stats", "/work/fixture.img"])
    check(re.search(r"(?m)^Filesystem volume name:\s*" + marker + r"\s*$", output)
          and "Filesystem magic number:" in output and "0xef53" in output.lower()
          and digest(image) == before, "debugfs readback failed: " + err[-500:])
    print("DEBUGFS_RUNTIME=PASS LOCAL_LIBS=" + str(len(libs)) + " EXT4_READBACK=PASS IMAGE_UNCHANGED=YES")
    return libs


def package_evidence(base, name, row, dest):
    record = row["policy_inventory"]
    doc = read(base / "policy-review" / name / "policy-inventory.json", record["sha256"])
    kit = doc["distribution"]["component_kit"]
    expected = {"ss/policy-inventory.json": record["sha256"],
                "ss/NOTICE.candidate.txt": record["notice_sha256"],
                "ss/runtime-contract.json": row["runtime_contract_sha256"]}
    for rel, src in kit["source_files"].items():
        expected["ss/component-review/source/" + rel] = src["sha256"]
    for ref in kit["nspr_reference_texts"].values():
        expected[ref["path"]] = ref["sha256"]
    for iface, group in kit["generated"].items():
        for rel, file in group["files"].items():
            expected["ss/component-review/generated/" + iface + "/" + rel] = file["sha256"]
    if row.get("fec_source"):
        fec = row["fec_source"]
        data = read(base / "fec-review" / name / "kit.json", fec["sha256"])
        check(data["relink_verified"] and data["library_sha256"] == fec["library_sha256"],
              "unverified FEC relink: " + name)
        expected.update({"ss/fec-source/kit.json": fec["sha256"],
                         "ss/fec-source/fec_rebuild.py": data["helper_sha256"],
                         "ss/fec-source/FEC-REBUILD.md": data["instructions_sha256"]})
        for rel, src in data["source_files"].items():
            expected["ss/fec-source/source/" + rel] = src["sha256"]
    collect(base, row, expected, dest / name)
    return dict(files=expected, obligations=doc["potential_obligations"],
                nspr_alternatives=sorted(kit["nspr_reference_texts"]),
                aidl_interfaces=sorted(kit["generated"]), fec_relinked=bool(row.get("fec_source")),
                checkshare=doc["checkshare"], clearance=False)


def release_plan(root, dest, reports, evidence, libs):
    """Create review inputs, not installable locks. Final hashes must come from published bytes."""
    from ss_migration_review import specs
    pp = root.parent / "pixel_partitioner/src/pixel_partitioner"
    locks = read(pp / "data/provider-releases.json")["providers"]
    explicit = specs(pp / "providers/treeforge_toolchain.py")
    bootstrap = read(root.parent / "treeforge_bootstrap/provider-contract.json")["providers"]
    plan = {}
    for name, report in sorted(reports.items()):
        proposed = dict(archive=report["archive"], candidate_sha256=report["archive_sha256"],
                        source_commit=report["source_commit"], backend=report["backend"],
                        release_tag=None, final_archive_sha256=None, approved=False,
                        blockers=report["blockers"], consumers={})
        binaries = {x["path"]: x["sha256"] for x in report["executables"]}
        runtime = {x["path"]: x.get("sha256") for x in report["runtime_files"]}
        if name in locks:
            prev = locks[name]
            check(set(prev["required_files"]) <= binaries.keys(), "PP executable mismatch: " + name)
            paths = sorted(runtime)
            if name == "debugfs":
                check(paths == libs, "debugfs runtime draft mismatch")
            proposed["consumers"]["PP_JSON"] = dict(current=prev, required_files=sorted(binaries),
                required_runtime_files=paths, candidate_executables=binaries, apply=False)
        if name in explicit:
            prev = explicit[name]
            proposed["consumers"]["PP_PYTHON"] = dict(current=prev,
                candidate_executable_sha256=binaries["bin/" + prev["executable"]],
                required_runtime_files=sorted(runtime), apply=False)
        if name == "treeforge-bootstrap-adbd":
            proposed["consumers"]["BOOTSTRAP"] = dict(current=bootstrap[name],
                candidate_runtime_sha256=binaries["rootfs/system/bin/" + name],
                materialized_tree_sha256=None, rebuild_required=True, apply=False)
        if name == "ext4-tools":
            proposed["route"] = "retain existing pinned Google input; no new redistribution assumed"
        elif name in evidence:
            proposed["route"] = "runtime source and notice review; verify consumer composition"
        elif report.get("static_evidence"):
            proposed["route"] = "separate static source and rebuild review"
        elif name == "aosp-adbd":
            proposed["route"] = "separate APEX trust, activation and source review"
        else:
            proposed["route"] = "verify source coverage and host redistribution terms"
        plan[name] = proposed

    groups = {}
    for name, row in evidence.items():
        for entry in row["obligations"]:
            key = (entry["project"], entry["revision"], entry["module"], tuple(entry["conditions"]))
            groups.setdefault(key, []).append(name)
    obligations = [dict(project=k[0], revision=k[1], module=k[2], conditions=k[3],
                        providers=sorted(set(v))) for k, v in groups.items()]
    routes = {
        "nspr": "Proposed MPL 1.1 compliance for prtime files, retaining alternative notices. "
                "Confirm covered source, changes, notices and access alongside binaries.",
        "zstd": "Use BSD only where upstream offers that alternative. Retain license, "
                "disclaimers and separate divsufsort notice; review exceptions.",
        "selinux": "Preserve libselinux public-domain statement and disclaimer. "
                   "Check file-specific exceptions for both shared and static inputs.",
        "chrome": "Retain Chromium and third-party notices including ICU and annotations. "
                  "Handle NSPR separately.",
        "fec": "Preserve LGPL notices and corresponding source. Confirm modifications, "
               "rebuild instructions and a usable replacement or relinking path for recipients.",
        "aidl": "Keep interface and generator notices with generated outputs. "
                "Confirm applicable output terms; do not assign SPDX by inheritance."
    }
    result = dict(schema="treeforge.ss.release-plan.v1", providers=plan,
                  source_conditions=obligations, proposed_routes=routes,
                  license_elections=[], publish=False, apply=False,
                  order=["confirm distribution rights and source completeness",
                         "build release archives from approved commit and verify again",
                         "reserve unused tags, publish and verify remote bytes",
                         "update PP and rebuild Bootstrap from final pins; test before rollout"])
    (dest / "release-plan.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("RELEASE_DRAFT=READY PROVIDERS=" + str(len(plan)),
          "CONSUMERS=" + str(sum(len(p["consumers"]) for p in plan.values())),
          "PUBLISH=NO PINS_CHANGED=NO")


def finish(root, run, pin):
    check(re.fullmatch("[0-9a-f]{32}", run) and re.fullmatch("[0-9a-f]{64}", pin),
          "expected preview ID and independently recorded index digest")
    base = root / "out/ss-package-preview" / run
    index = read(base / "candidate-index.json", pin)
    check(not index["excluded"] and len(index["providers"]) == 23, "incomplete candidate set")
    result = root / "out" / ("qualification-" + uuid.uuid4().hex)
    with tempfile.TemporaryDirectory(dir=root / "out", prefix="tf-qualification-") as tmp:
        stage = Path(tmp)
        dest = stage / "review"
        dest.mkdir()
        with (dest / "migration.txt").open("x") as log, redirect_stdout(log):
            audit(root, run)
        reports = {}
        for item in index["providers"]:
            name = item["provider"]
            check(re.fullmatch("[A-Za-z0-9_-]+", name) and name not in reports, "invalid review identity")
            row = read(base / "consumer-review" / (name + ".json"), item["review_sha256"])
            check(row["archive_sha256"] == item["sha256"] and row["archive"] == item["archive"]
                  and Path(row["archive"]).name == row["archive"] and row["provider"] == name,
                  "candidate identity drift")
            reports[name] = row
        print("CANDIDATE_INPUTS=PASS COUNT=23", flush=True)
        evidence = {name: package_evidence(base, name, row, dest)
                    for name, row in reports.items() if row.get("policy_inventory")}
        check(len(evidence) == 6, "incomplete runtime evidence")
        print("RUNTIME_KITS=PASS COUNT=6 CLEARANCE=NO", flush=True)
        libs = smoke(base, reports, stage)
        release_plan(root, dest, reports, evidence, libs)
        shutil.copyfile(stage / "fixture-mke2fs.conf", dest / "fixture-mke2fs.conf")
        debug = reports["debugfs"]
        draft = dict(required_files=["bin/debugfs"], required_runtime_files=libs,
                     candidate_archive_sha256=debug["archive_sha256"],
                     candidate_commit=debug["source_commit"], apply=False)
        check(digest(base / "candidate-index.json") == pin, "index changed during qualification")
        summary = dict(schema="treeforge.ss.qualification.v1", run=run, index_sha256=pin,
                       debugfs_draft=draft, distribution=evidence,
                       candidates={k: dict(sha256=v["archive_sha256"], blockers=v["blockers"],
                                           delta=v["delta"]) for k,v in reports.items()},
                       release_eligible=False, installation_authorized=False)
        (dest / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
        (dest / "REVIEW.md").write_text(
            "# Local candidate qualification — not for publication\n\n"
            "release-plan.json lists proposed distribution routes and unapplied consumer changes.\n"
            "summary.json binds the candidate index, debugfs draft and six runtime evidence kits. "
            "migration.txt records grouped decisions and consumer gaps. No active lock was updated.\n\n"
            "* NSPR: retain all alternatives and original notices. Review MPL 1.1 for the covered "
            "files, including source availability and modification notices, before selecting a route.\n"
            "* Generated AIDL: review interface and generator terms together. Missing output SPDX "
            "tags do not establish permission or a prohibition.\n"
            "* libfec: review the bundled sources, LGPL terms, instructions and relink evidence. "
            "Relinking does not establish complete source coverage.\n"
            "* Check actual source subsets against libselinux, zstd and libchrome notices. "
            "Project-wide flags are not proof of linked code or legal clearance.\n"
            "* Keep production pins until separate release, Bootstrap rebuild and consumer tests.\n")
        (dest / "SHA256SUMS").write_text("".join(
            digest(p) + "  " + p.relative_to(dest).as_posix() + "\n"
            for p in sorted(dest.rglob("*")) if p.is_file()))
        dest.rename(result)
    print("SS_QUALIFICATION=PASS REVIEW=" + str(result) + " PUBLISH=NO PINS_CHANGED=NO")
