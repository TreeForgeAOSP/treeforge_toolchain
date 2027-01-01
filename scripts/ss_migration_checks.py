"""Read-only migration evidence. No consumer imports or candidate execution."""
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from ss_migration_review import check, digest, read
from ss_probe import inspect


HOST = {"ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0",
        "librt.so.1", "libgcc_s.so.1", "libstdc++.so.6", "libresolv.so.2", "libutil.so.1"}


def debugfs(base, report, lock):
    # Inspect the actual archive, not another build or the host's resolved libraries.
    target = "bin/debugfs"
    files = report["executables"] + report["runtime_files"]
    pins = {f["path"]: f["sha256"] for f in files}
    check(len(files) == len(pins) and lock["required_files"] == [target] and target in pins
          and report["archive"] == lock["asset"] and report["release"] == lock["release"],
          "debugfs identity drift")
    archive = base / "assets" / report["archive"]
    graph, search = {}, {}
    with tempfile.TemporaryDirectory(prefix="tf-elf-review-") as tmp:
        local = Path(tmp) / "member"
        with tarfile.open(archive, "r|xz") as stream:
            for item in stream:
                parts = item.name.split("/", 2)
                if len(parts) != 3 or parts[1] != "payload" or item.isdir():
                    continue
                rel = parts[2]
                check(rel in pins and rel not in graph and item.isfile() and 64 <= item.size <= 128 << 20
                      and (rel == target or re.fullmatch(r"lib64/[A-Za-z0-9_+.-]+\.so(?:\.\d+)*", rel)),
                      "unexpected debugfs member: " + rel)
                if rel == target:
                    check(item.mode & 0o111, "debugfs not executable")
                with stream.extractfile(item) as src:
                    local.write_bytes(src.read())
                check(inspect(local, 62) == pins[rel], "debugfs member drift: " + rel)
                proc = subprocess.run(["readelf", "-W", "-l", "-d", str(local)],
                                      capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
                check(proc.returncode == 0, "readelf failed: " + rel)
                interp = re.findall(r"Requesting program interpreter: ([^\]]+)", proc.stdout)
                soname = re.findall(r"\(SONAME\).*?\[([^\]]+)\]", proc.stdout)
                check(interp == (["/lib64/ld-linux-x86-64.so.2"] if rel == target else [])
                      and (rel == target or soname == [Path(rel).name]), "ELF identity drift: " + rel)
                graph[rel] = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", proc.stdout)
                search[rel] = re.findall(r"\((?:RUNPATH|RPATH)\).*?\[([^\]]*)\]", proc.stdout)
    check(graph.keys() == pins.keys() and digest(archive) == report["archive_sha256"],
          "incomplete or changed debugfs archive")
    pending, seen, system = [target], set(), set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        for dep in graph[path]:
            if dep in HOST:
                system.add(dep)
            else:
                check("lib64/" + dep in graph, "unresolved debugfs dependency: " + path + " -> " + dep)
                pending.append("lib64/" + dep)
    check(seen == graph.keys(), "unreachable debugfs archive files")
    libs = seen - {target}
    old = set(lock.get("required_runtime_files", []))
    print("DEBUGFS_ELF_CLOSURE=PASS PACKAGED=" + str(len(libs)), "HOST=" + ",".join(sorted(system)),
          "EXECUTED=NO LOADER_TEST=NOT_RUN")
    print("DEBUGFS_SEARCH_PATHS=" + json.dumps(search, sort_keys=True))
    print("DEBUGFS_DRAFT=" + json.dumps(dict(provider="debugfs", release=report["release"],
          asset=report["archive"], candidate_archive_sha256=report["archive_sha256"],
          candidate_source_commit=report["source_commit"], required_files=[target],
          required_runtime_files=sorted(libs), removed=sorted(old-libs), added=sorted(libs-old),
          payload_sha256=pins, publication_required=True, apply=False), sort_keys=True))


def decisions(base, reports):
    # Only consolidate identical evidence; do not infer terms from a module name.
    groups = defaultdict(set)
    for name, report in reports.items():
        if not report.get("policy_inventory"):
            continue
        doc = read(base / "policy-review" / name / "policy-inventory.json",
                   report["policy_inventory"]["sha256"])
        for row in doc["potential_obligations"]:
            groups[("SOURCE", row["module"], row["project"], row["revision"],
                    ",".join(row["conditions"]))].add(name)
        kit = doc["distribution"]["component_kit"]
        if kit["nspr_notice_blocks"]:
            refs = kit["nspr_reference_texts"]
            groups[("NSPR", ",".join(sorted(refs)), "ELECTION=OPEN",
                    fingerprint([refs, kit["nspr_notice_blocks"]]))].add(name)
        for iface, entry in kit["generated"].items():
            files = list(entry["files"].values())
            groups[("AIDL", iface, "FILES=" + str(len(files)),
                    "APACHE_INPUTS=" + str(sum(f["direct_origin"]["input_apache_header"] for f in files)),
                    "OUTPUT_SPDX=" + str(sum(bool(f["spdx_lines"]) for f in files)),
                    fingerprint([entry["files"], doc["aidl_generator"]]))].add(name)
        if report.get("fec_source"):
            fec = report["fec_source"]
            kit = read(base / "fec-review" / name / "kit.json", fec["sha256"])
            check(kit["library_sha256"] == fec["library_sha256"] and
                  kit["relink_verified"] == fec["relink_verified"], "FEC evidence mismatch")
            groups[("FEC", kit["library_sha256"], "RELINK=" + str(kit["relink_verified"]),
                    fingerprint([kit["source_files"], kit["relink_review"]]))].add(name)
    for label, members in sorted(groups.items(), key=lambda pair: str(pair[0])):
        print("DECISION_OPEN=" + " ".join(map(str, label)), "PROVIDERS=" + ",".join(sorted(members)))
    print("DISTRIBUTION_DECISIONS=" + str(len(groups)), "SCOPE=RUNTIME_POLICY LICENSE_SELECTED=NO")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


# Look only at tracked source, build files and contracts in the sibling consumers.
# A literal is a review lead, not proof of an active provider pin or deployment.
CONSUMERS = ("pixel_partitioner", "treeforge_bootstrap", "treeforge_recovery",
             "treeforge_recovery_installer", "treeforge_kernel", "treeforge_device_toolchain",
             "treeforge_reconstruct", "treeforge_reconstructd", "treeforge_manager",
             "treeforge_manager_ubuntu")


def references(root, base, names, reports, compliance):
    profiles = read(base / "recovery-composition.json", compliance["recovery_composition_sha256"])
    check(profiles["installation_authorized"] is False, "unexpected Recovery authorization")
    for family, profile in profiles["profiles"].items():
        for provider, pin in profile["archives"].items():
            check(reports[provider]["archive_sha256"] == pin, "Recovery composition drift: " + provider)
        print("COMPOSITION_ONLY=" + family, "PROVIDERS=" + ",".join(sorted(profile["archives"])),
              "DEVICE_USE_NOT_VERIFIED")
    if not names:
        return
    hits, skipped = defaultdict(list), []
    pattern = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, sorted(names, key=len, reverse=True)))
                         + r")(?=$|[^\w-]|-android-)")
    for repo in CONSUMERS:
        folder = root.parent / repo
        if folder.resolve() != folder or not (folder / ".git").exists():
            skipped.append(repo)
            continue
        git = subprocess.run(["git", "-C", str(folder), "ls-files", "-z"], capture_output=True)
        if git.returncode:
            skipped.append(repo)
            continue
        for raw in git.stdout.split(b"\0"):
            if not raw:
                continue
            rel = Path(os.fsdecode(raw))
            if (rel.is_absolute() or ".." in rel.parts or
                    (len(rel.parts) > 1 and rel.parts[0] not in {
                        "src", "scripts", "contracts", "profiles", "manifests", "app", "tools", "runtime"}) or
                    (rel.name not in {"build", "release", "Makefile"} and rel.suffix not in {
                        ".py", ".sh", ".kt", ".java", ".c", ".cpp", ".h", ".json", ".toml", ".bp", ".mk"})):
                continue
            path = folder / rel
            if not path.is_file() or path.resolve() != path or path.stat().st_size > 2 << 20:
                skipped.append(repo + "/" + str(rel))
                continue
            for num, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                for name in set(pattern.findall(line)):
                    hits[name].append(f"{repo}/{rel}:{num}")
    for name in sorted(names):
        print("SOURCE_REFERENCE=" + name, "HITS=" + str(len(hits[name])),
              "LOCATIONS=" + (",".join(hits[name][:5]) or "none_in_scope"))
    print("REFERENCE_SCOPE=SELECTED_TRACKED_SOURCES SKIPPED=" + str(len(skipped)),
          "FIRST_SKIPS=" + ",".join(skipped[:5]), "ACTIVE_USE_NOT_INFERRED")
