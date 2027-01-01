"""Offline comparison only. Never import consumer code or write release pins."""
import ast
from collections import defaultdict
import hashlib
import json
import re
import tarfile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def regular(path):
    check(path.is_file() and path.resolve(strict=True) == path, "missing or linked " + str(path))
    return path


def digest(path):
    with regular(path).open("rb") as stream:
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
        return h.hexdigest()


def unique(items):
    obj = dict(items)
    check(len(obj) == len(items), "duplicate review key")
    return obj


def read(path, expected=None):
    data = regular(path).read_bytes()
    if expected is not None:
        check(hashlib.sha256(data).hexdigest() == expected, "changed review: " + str(path))
    return json.loads(data, object_pairs_hook=unique)


def specs(path):
    # Parse only the literal ProviderSpec table; consumer imports have side effects.
    tree = ast.parse(regular(path).read_bytes())
    tables = [n.value for n in tree.body if isinstance(n, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == "_PROVIDER_SPECS" for t in n.targets)]
    check(len(tables) == 1 and isinstance(tables[0], ast.Dict), "PP ProviderSpec format changed")
    rows = {}
    for key, call in zip(tables[0].keys, tables[0].values):
        name = ast.literal_eval(key)
        check(isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
              and call.func.id == "ProviderSpec" and not call.args, "nonliteral PP spec")
        row = unique([(k.arg, ast.literal_eval(k.value)) for k in call.keywords])
        check(row["name"] == name and name not in rows and None not in row, "ambiguous PP spec")
        rows[name] = row
    check(rows, "empty PP ProviderSpec table")
    return rows


def distribution(base, name, report, grouped):
    if not report.get("policy_inventory"):
        return
    record = report["policy_inventory"]
    doc = read(base / "policy-review" / name / "policy-inventory.json", record["sha256"])
    check(doc["provider"] == name and doc["policy_clearance"] is False
          and doc["release_eligible"] is False, "invalid policy scope: " + name)
    kit = doc["distribution"]["component_kit"]
    if record["nspr_review"]:
        refs = kit["nspr_reference_texts"]
        check(not kit["nspr_license_selected"] and len(kit["nspr_notice_blocks"]) == 3
              and set(refs) == {"MPL-1.1", "GPL-2", "LGPL-2.1"}, "incomplete NSPR review: " + name)
        key = json.dumps([kit["nspr_notice_blocks"], refs], sort_keys=True)
        grouped["NSPR", hashlib.sha256(key.encode()).hexdigest()].append(name)
    for iface, entry in kit["generated"].items():
        check(entry["status"] == "bytes_verified" and entry["files"], "missing generated AIDL: " + iface)
        key = json.dumps([entry["files"], doc["aidl_generator"]], sort_keys=True)
        grouped[iface, hashlib.sha256(key.encode()).hexdigest()].append(name)
    if report.get("fec_source"):
        grouped["libfec", report["fec_source"]["library_sha256"]].append(name)
    print("DISTRIBUTION_SCOPE=" + name, "MANUAL=" + str(len(doc["manual_review"])),
          "POTENTIAL=" + str(len(doc["potential_obligations"])), "CHECKSHARE=" + doc["checkshare"])


def compare(base, name, row, report, consumer):
    check(row["asset"] == report["archive"], "asset identity changed: " + name)
    required = set(row.get("required_files", []))
    runtime = set(row.get("required_runtime_files", []))
    if consumer == "PP_PYTHON":
        required.add("bin/" + row["executable"])
    if consumer == "BOOTSTRAP":
        required.add("rootfs/system/bin/treeforge-bootstrap-adbd")
    else:
        check(row["release"] == report["release"], "release identity changed: " + name)
    check(required, "empty executable contract: " + name)
    paths, regular_files = {}, set()
    with tarfile.open(base / "assets" / report["archive"], "r|xz") as archive:
        for member in archive:
            parts = member.name.split("/", 2)
            if len(parts) != 3 or parts[1] != "payload" or member.isdir():
                continue
            path = parts[2]
            check(path not in paths and ".." not in path.split("/") and not path.startswith("/"),
                  "ambiguous candidate payload: " + path)
            if member.isfile():
                regular_files.add(path)
            paths[path] = member.isfile() and bool(member.mode & 0o111)
    missing = sorted((required | runtime) - regular_files)
    modes = sorted(p for p in required if p in paths and not paths[p])
    extra = sorted(p for p in paths.keys() - required - runtime if p.startswith(("lib64/", "bin/")))
    changed = row["archive_sha256"] != report["archive_sha256"]
    print("CONSUMER=" + consumer, "PROVIDER=" + name, "ARCHIVE_PIN=" + ("DIFF" if changed else "MATCH"),
          "MISSING=" + (",".join(missing) or "none"), "NOT_EXECUTABLE=" + (",".join(modes) or "none"),
          "UNLISTED_HOST_FILES=" + str(len(extra)))
    if consumer == "PP_PYTHON":
        pins = {e["path"]: e["sha256"] for e in report["executables"]}
        print("PP_EXECUTABLE_PIN=" + name, "MATCH=" + str(pins.get("bin/" + row["executable"])
                                                            == row["executable_sha256"]))
    if consumer == "BOOTSTRAP":
        print("BOOTSTRAP_MATERIALIZED_TREE=REBUILD_REQUIRED RUNTIME_PIN=RECHECK_REQUIRED")
    return bool(missing or modes)


def audit(root, run):
    check(re.fullmatch("[0-9a-f]{32}", run), "expected an explicit SS preview run ID")
    base = root / "out/ss-package-preview" / run
    index = read(base / "candidate-index.json")
    compliance = read(base / "compliance-review.json")
    check(index["schema"] == "treeforge.ss.candidates.v1" and not index["excluded"]
          and index["release_eligible"] is False and compliance["release_eligible"] is False
          and compliance["source_commit"] == index["git_commit"], "incomplete or mixed review")
    reports, grouped, blockers = {}, defaultdict(list), defaultdict(list)
    for item in index["providers"]:
        name = item["provider"]
        check(re.fullmatch("[A-Za-z0-9_.-]+", name) and name not in reports and name not in (".", ".."),
              "invalid provider identity")
        report = read(base / "consumer-review" / (name + ".json"), item["review_sha256"])
        archive = item["archive"]
        check(re.fullmatch("[A-Za-z0-9_.-]+[.]tar[.]xz", archive) and archive == report["archive"]
              and item["publish_state"] == "CANDIDATE_ONLY" and report["provider"] == name
              and report["source_commit"] == index["git_commit"] == item["git_commit"]
              and report["installation_authorized"] is False and report["release_eligible"] is False
              and digest(base / "assets" / archive) == item["sha256"] == report["archive_sha256"]
              == compliance["providers"][name]["archive_sha256"], "unbound archive: " + name)
        check(re.fullmatch("[A-Za-z0-9_.-]+", report["release"]) and report["release"] not in (".", "..")
              and digest(root / "providers" / name / report["release"] / "manifest.json")
              == report["old_manifest_sha256"], "tracked manifest changed: " + name)
        for reason in report["blockers"]:
            blockers[reason].append(name)
        distribution(base, name, report, grouped)
        reports[name] = report
    check(reports.keys() == compliance["providers"].keys(), "provider set mismatch")
    apex = reports["aosp-adbd"]["apex_evidence"]
    check(all(apex[k] is True for k in ("independent_signature_verification", "apk_v2",
                                        "avb_signature", "hashtree")), "preview predates signature checks")
    for (topic, fingerprint), members in sorted(grouped.items()):
        print("SHARED_EVIDENCE=" + topic, "SHA256=" + fingerprint, "PROVIDERS=" + ",".join(members))
    for reason, names in sorted(blockers.items()):
        print("OPEN_REVIEW=" + reason, "PROVIDERS=" + ("all" if len(names) == len(reports) else ",".join(names)))
    pp = root.parent / "pixel_partitioner/src/pixel_partitioner"
    lock = read(pp / "data/provider-releases.json")
    bootstrap = read(root.parent / "treeforge_bootstrap/provider-contract.json")
    key = "treeforge-bootstrap-adbd"
    check(lock["public_repository"] == bootstrap["providers"][key]["repository"]
          == "TreeForgeAOSP/treeforge_toolchain", "consumer repository identity changed")
    seen, gaps = set(), set()
    for consumer, table in (("PP_JSON", lock["providers"]),
                            ("PP_PYTHON", specs(pp / "providers/treeforge_toolchain.py")),
                            ("BOOTSTRAP", {key: bootstrap["providers"][key]})):
        for name, row in sorted(table.items()):
            check(name in reports, "no candidate for consumer pin: " + name)
            seen.add(name)
            if compare(base, name, row, reports[name], consumer):
                gaps.add(name)
    from ss_migration_checks import debugfs, decisions, references
    debugfs(base, reports["debugfs"], lock["providers"]["debugfs"])
    decisions(base, reports)
    references(root, base, reports.keys() - seen, reports, compliance)
    print("OUTSIDE_SCANNED_CONTRACTS=" + ",".join(sorted(reports.keys() - seen)))
    print("MIGRATION_REVIEW=COMPLETE ARCHIVES=" + str(len(reports)), "MAPPED=" + str(len(seen)),
          "PATH_OR_MODE_GAPS=" + str(len(gaps)), "PINS_CHANGED=NO RELEASE_ELIGIBLE=NO")
