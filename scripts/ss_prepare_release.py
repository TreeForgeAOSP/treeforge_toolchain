"""Local release preparation from a pinned qualification; no remote or active pin changes."""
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

from ss_migration_review import check, digest, read, regular, specs


ROUTES = {
    "nspr": "MPL-1.1 for eligible prtime files; preserve alternative notices and supply covered source.",
    "zstd": "BSD where offered; preserve separate third-party terms including divsufsort.",
    "selinux": "Retain libselinux public-domain statement, disclaimer and file-specific exceptions.",
    "chrome": "Retain Chromium, ICU and annotation notices; scope NSPR separately.",
    "fec": "LGPL source, notices, modification record and relinking materials; verify recipient usability.",
    "aidl": "Preserve interface and generator notices. Do not infer generated output licenses.",
    "google": "Retain existing pinned ext4-tools input; no new redistribution or lock change.",
}


def write(path, doc):
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def qualified(folder, pin):
    sums = folder / "SHA256SUMS"
    check(digest(sums) == pin, "qualification checksum list changed")
    entries = {}
    for line in sums.read_text().splitlines():
        value, sep, rel = line.partition("  ")
        check(sep and re.fullmatch("[0-9a-f]{64}", value) and rel not in entries
              and not Path(rel).is_absolute() and ".." not in Path(rel).parts
              and digest(folder / rel) == value, "changed qualification member: " + rel)
        entries[rel] = value
    check(digest(sums) == pin, "qualification checksums changed while reading")
    return read(folder / "summary.json", entries["summary.json"]), read(
        folder / "release-plan.json", entries["release-plan.json"])


def companion(path, dest, name, kit, row):
    # Preserve original source and notice paths. No provider binaries in these sidecars.
    expected = kit.get("files", {})
    files = {}
    target = dest / (name + "-source-notices.tar.gz")
    with tarfile.open(path, "r|xz") as archive, tarfile.open(target, "w:gz", compresslevel=4) as out:
        for member in archive:
            _, sep, rel = member.name.partition("/")
            if not sep or member.isdir():
                continue
            if not (rel in expected or rel.startswith(("legal/", "source/", "provenance/", "PATCHES/",
                    "ss/staging-patches/", "ss/busybox/", "ss/scripts/")) or
                    rel in {"SOURCE-REBUILD.json", "ss/e2fsprogs.tar", "ss/patch-review.json",
                            "ss/static-evidence.json"}):
                continue
            check(member.isfile() and rel not in files and not Path(rel).is_absolute()
                  and ".." not in Path(rel).parts and Path(rel).as_posix() == rel,
                  "invalid source member: " + rel)
            info = tarfile.TarInfo(rel)
            info.size = member.size
            with archive.extractfile(member) as body:
                out.addfile(info, body)
            files[rel] = None
    with tarfile.open(target, "r|gz") as stream:
        for member in stream:
            h = hashlib.sha256()
            with stream.extractfile(member) as body:
                for block in iter(lambda: body.read(1 << 20), b""):
                    h.update(block)
            files[member.name] = h.hexdigest()
    check(all(files.values()) and all(files.get(p) == h for p, h in expected.items())
          and "SOURCE-REBUILD.json" in files and "legal/LEGAL-SOURCES.json" in files,
          "incomplete release materials for " + name)
    if row.get("pristine_archive_sha256"):
        check(files.get("ss/e2fsprogs.tar") == row["pristine_archive_sha256"], "e2fsprogs source drift")
    if row.get("static_evidence"):
        check(any(k.startswith("source/") for k in files), "missing static source: " + name)
    check(digest(path) == row["archive_sha256"], "provider changed during staging")
    return dict(file=target.name, sha256=digest(target), members=files, complete_source_claim=False)


def rehearse(root, assets, stage, plan, *, expected_count=11):
    inputs = stage / "inputs"
    files = {}
    for repo, package, leaves in (
        ("pixel_partitioner", "pixel_partitioner/providers",
         ("toolchain.py", "treeforge_toolchain.py", "development.py", "local_validation.py")),
        ("treeforge_bootstrap", "treeforge_bootstrap", ("external_providers.py", "paths.py"))):
        for leaf in leaves:
            src = root.parent / repo / "src" / package / leaf
            dst = inputs / package / leaf
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(regular(src), dst)
            files[package + "/" + leaf] = digest(dst)
            check(digest(src) == files[package + "/" + leaf], "consumer changed while staging")
    shutil.copyfile(regular(root / "scripts/ss_consumer_rehearsal.py"), inputs / "test.py")
    write(inputs / "plan.json", plan)
    sandbox = shutil.which("bwrap")
    check(sandbox and assets.resolve() == assets, "need Bubblewrap and unlinked assets")
    cmd = [sandbox, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
           "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin", "--dev", "/dev",
           "--proc", "/proc", "--tmpfs", "/tmp"]
    for folder in ("/usr", "/lib", "/lib64"):
        if Path(folder).exists():
            cmd.extend(["--ro-bind", folder, folder])
    cmd.extend(["--ro-bind", str(inputs), "/inputs", "--ro-bind", str(assets), "/assets",
                "--chdir", "/tmp", "--", "/usr/bin/python3", "-I", "-B", "/inputs/test.py"])
    run = subprocess.run(cmd, env={"PATH": os.defpath}, stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=300)
    print(run.stdout, end="", flush=True)
    check(run.returncode == 0, "consumer rehearsal failed: " + run.stderr[-1200:])
    expected = ["CONSUMER_REHEARSAL=PASS " + k + " " + name for name, row in plan.items()
                for k in row["consumers"]]
    check(len(expected) == expected_count and sorted(expected) == sorted(
        line for line in run.stdout.splitlines() if line.startswith("CONSUMER_REHEARSAL=")),
        "incomplete consumer rehearsal")
    proof = dict(sources=files, checks=sorted(expected), bootstrap_rebuild_required=True,
                 device_tested=False, live_pins_changed=False)
    if expected_count == 10:
        trees = [s.split("=", 1)[1] for s in run.stdout.splitlines()
                 if s.startswith("BOOTSTRAP_TREE_SHA256=")]
        check(len(trees) == 1, "expected one Bootstrap tree measurement")
        proof["bootstrap_tree_sha256"] = trees[0]
    return proof


def prepare(root, key, pin):
    check(re.fullmatch("[a-f0-9]{32}", key) and re.fullmatch("[a-f0-9]{64}", pin),
          "expected a qualification ID and checksum-list SHA256")
    folder = root / "out" / ("qualification-" + key)
    summary, draft = qualified(folder, pin)
    check(summary["schema"] == "treeforge.ss.qualification.v1" and
          re.fullmatch("[a-f0-9]{32}", summary["run"]) and not summary["release_eligible"]
          and not draft["apply"] and not draft["publish"], "expected isolated qualification")
    base = root / "out/ss-package-preview" / summary["run"]
    index = read(base / "candidate-index.json", summary["index_sha256"])
    plan = draft["providers"]
    check(len(index["providers"]) == len(plan) == 23 and not index["excluded"] and
          {p["provider"] for p in index["providers"]} == plan.keys() == summary["candidates"].keys(),
          "candidate set mismatch")
    pp = root.parent / "pixel_partitioner/src/pixel_partitioner"
    live = {"PP_JSON": read(pp / "data/provider-releases.json")["providers"],
            "PP_PYTHON": specs(pp / "providers/treeforge_toolchain.py"),
            "BOOTSTRAP": read(root.parent / "treeforge_bootstrap/provider-contract.json")["providers"]}
    result = root / "out" / ("ss-release-prep-" + uuid.uuid4().hex)
    with tempfile.TemporaryDirectory(dir=root / "out", prefix="ss-prep-") as temp:
        stage = Path(temp)
        dest = stage / "prepared"
        dest.mkdir()
        materials, changes = {}, {}
        for item in index["providers"]:
            name = item["provider"]
            check(re.fullmatch("[a-zA-Z0-9_-]+", name), "unexpected provider")
            proposal = plan[name]
            row = read(base / "consumer-review" / (name + ".json"), item["review_sha256"])
            asset = item["archive"]
            check(re.fullmatch("[a-zA-Z0-9_.-]+[.]tar[.]xz", asset)
                  and asset == proposal["archive"] == row["archive"]
                  and item["sha256"] == row["archive_sha256"] == proposal["candidate_sha256"]
                  == summary["candidates"][name]["sha256"] == digest(base / "assets" / asset)
                  and row["source_commit"] == proposal["source_commit"] == index["git_commit"]
                  and row["blockers"] == proposal["blockers"] and not proposal["approved"]
                  and not item["release_eligible"] and not item["installation_authorized"],
                  "stale candidate: " + name)
            check(re.fullmatch("[a-zA-Z0-9_.-]+", row["release"]) and row["release"] not in (".", "..")
                  and digest(root / "providers" / name / row["release"] / "manifest.json")
                  == row["old_manifest_sha256"], "provider baseline changed: " + name)
            for kind, record in proposal["consumers"].items():
                check(record["current"] == live[kind][name], "live pins changed: " + name)
                if name != "ext4-tools":
                    changes[name] = dict(contract=kind, draft=record, candidate_sha256=item["sha256"],
                                         final_archive_sha256=None, final_tag=None, apply=False)
            if name == "ext4-tools":
                check(row["backend"] == "google-prebuilt" and not any(row["delta"].values()),
                      "changed Google input")
                continue
            materials[name] = companion(base / "assets" / asset, dest, name,
                                        summary["distribution"].get(name, {}), row)
        check(len(materials) == 22 and len(changes) == 10, "unexpected release scope")
        print("SOURCE_NOTICE_SIDECARS=22 GOOGLE=RETAIN_CURRENT", flush=True)
        tests = rehearse(root, base / "assets", stage, plan)
        write(dest / "consumer-migration.json", dict(rehearsal=tests, changes=changes,
              retained=["ext4-tools"], installation_authorized=False))
        write(dest / "release-materials.json", dict(schema="treeforge.ss.preparation.v1",
              qualification=key, qualification_sha256=pin, candidate_commit=index["git_commit"],
              routes=ROUTES, source_conditions=draft["source_conditions"], materials=materials,
              providers=plan, clearance=False, publish=False))
        (dest / "SHA256SUMS").write_text("".join(digest(f) + "  " + f.name + "\n"
                                                 for f in sorted(dest.iterdir())))
        dest.rename(result)
    print("SS_RELEASE_PREP=PASS CONSUMERS=11 MIGRATION_DRAFTS=10 PUBLISH=NO LIVE_WRITES=NO")
    print("PREPARED=" + str(result))
