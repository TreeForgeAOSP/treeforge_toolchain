"""Candidate-only verification of Google's prebuilt ext4 host provider."""
import json
from pathlib import Path
import stat
import subprocess

from ss_development import digest, need

BACKEND = "google-prebuilt"
BINS = {"e2fsck", "e2fsdroid", "mke2fs", "mkuserimg_mke2fs", "tune2fs"}


def stage_google(root, package, contract, legal, put, commit, release):
    resolver = root / "scripts/ext4-tools-provider"
    pin = root / "manifests" / release / "ext4-tools-google.json"
    base = root / "out/ss-google"
    home = base / "ext4-tools" / (release + "-linux-x86_64")
    need(home.is_dir() and home.resolve(strict=True) == home,
         "run ./scripts/ext4-tools-provider --provider-root out/ss-google prepare")
    for path in (resolver, pin, root / "scripts/kernel-provider-cache",
                 root / "providers/ext4-tools" / home.name / "manifest.json"):
        raw = subprocess.check_output(["git", "--no-replace-objects", "show",
                                       commit + ":" + path.relative_to(root).as_posix()], cwd=root)
        need(path.resolve(strict=True) == path and path.read_bytes() == raw,
             "uncommitted Google input: " + path.name)
        if path.name == "manifest.json":
            need(json.loads(raw) == contract, "Google provider contract drift")
    spec = json.loads(pin.read_bytes())
    source = spec["source"]
    projects = spec["source_manifest_revisions"]
    need(spec["provider"] == contract["name"] == "ext4-tools" and spec["schema"] == 1
         and contract["schema"] == 2 and contract["build_performed"] is False
         and spec["distribution"] == contract["distribution"] == "GOOGLE_GIT_PINNED"
         and spec["platform_release"] == release and spec["platform"] == "linux-x86_64"
         and contract["release"] == home.name and contract["architecture"] == "x86_64"
         and source["provider"] == "kernel-build-tools"
         and {k:v for k,v in source.items() if k != "provider"} == contract["source_provider"]
         and projects == contract["source_manifest_revisions"], "Google source contract mismatch")
    expected = {}
    for section, folder, count in (("executables", "bin", 5), ("runtime_files", "lib64", 11)):
        need(len(contract[section]) == count, "Google " + section + " count")
        for item in contract[section]:
            rel = item["path"]
            path = Path(rel)
            need(path.parent == Path(folder) and path.as_posix() == rel and path.name != ".."
                 and rel not in expected, "unsafe or duplicate Google payload path")
            expected[rel] = item["sha256"]
    need({x["path"] for x in contract["executables"]} == {"bin/" + n for n in BINS}
         and len(spec["files"]) == len(expected)
         and {x["destination"]: x["sha256"] for x in spec["files"]} == expected,
         "Google file pins differ from consumer")
    # Preparation is explicit. Candidate packaging never fetches or rematerializes.
    subprocess.run([str(resolver), "--provider-root", str(base), "verify"], cwd=root, check=True)
    for row in spec["files"]:
        rel = row["destination"]
        src, dst = home / rel, package / "payload" / rel
        mode = 0o755 if rel.startswith("bin/") else 0o644
        need(src.resolve(strict=True) == src and src.is_file() and int(row["mode"], 8) == mode
             and stat.S_IMODE(src.stat().st_mode) == mode and digest(src) == expected[rel],
             "Google materialization drift: " + rel)
        put(src, dst)
        dst.chmod(mode)
        need(digest(dst) == expected[rel] and stat.S_IMODE(dst.stat().st_mode) == mode,
             "Google staged file drift: " + rel)
    provenance = "provenance/GOOGLE-MANIFEST.xml"
    xml = home / provenance
    need(xml.resolve(strict=True) == xml and digest(xml) == digest(package / provenance)
         and contract["provenance_files"] == [dict(path=provenance, sha256=digest(xml))],
         "Google embedded manifest drift")
    index = "legal/GOOGLE-LEGAL-SOURCES.json"
    pins = {x["path"]: x["sha256"] for x in contract["legal_files"]}
    docs = json.loads((package / index).read_bytes())
    rows = docs["records"]
    need(docs["provider"] == "ext4-tools" and docs["distribution"] == spec["distribution"]
         and len(pins) == len(contract["legal_files"]) == len(rows) + 2
         and set(pins) == {index, "legal/NOTICE.txt"} | {x["package_path"] for x in rows}
         and {x["project"] for x in rows} == {"platform/" + k for k in projects},
         "Google legal inventory mismatch")
    for rel, sha in pins.items():
        path = package / rel
        need(Path(rel).parts[0] == "legal" and ".." not in Path(rel).parts
             and path.resolve(strict=True) == path and digest(path) == sha,
             "Google legal file drift: " + rel)
    for row in rows:
        project = row["project"]
        rev = projects[project.removeprefix("platform/")]
        rel = row["package_path"]
        need(row["revision"] == rev and rel == f"legal/upstream/{project}/{rev}/" + row["source_path"]
             and pins[rel] == row["sha256"] and (package / rel).stat().st_size == row["bytes"],
             "Google source notice binding: " + rel)
        legal["records"].append(dict(row, source_project=project))
    legal["upstream_legal_files"] = len(rows)
    legal["source_projects"] = sorted(projects)
    put(pin, package / "ss/ext4-tools-google.json")
    print(f"GOOGLE_EXT4=VERIFIED EXECUTABLES=5 LIBRARIES=11 NOTICES={len(rows)} BUILD=NO")
    return dict(backend=BACKEND, provider="ext4-tools", build_performed=False,
                source=source, source_manifest_revisions=projects, files=expected,
                contract_sha256=digest(pin), manifest_sha256=digest(xml), legal_sha256=pins,
                policy_clearance=False, release_eligible=False)
