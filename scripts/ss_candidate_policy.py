"""Conservative SS candidate evidence. Not an Android checkshare substitute."""
from collections import defaultdict
import json
import re

from ss_development import need
from ss_license_review import sha, write


def deployment(name, roots, actual, legacy, owners):
    # The verified ELF SONAME is a dependency key, not another path to install.
    by_soname = {r["soname"]: r for r in roots}
    loader = "rootfs/system/bin/linker64"
    old = "rootfs/system/lib64/ld-android.so"
    need(len(by_soname) == len(roots) and "" in by_soname and
         by_soname["ld-android.so"]["path"] == loader and old not in actual,
         "ambiguous Recovery loader: " + name)
    checked, todo = set(), ["", "ld-android.so"]
    while todo:
        key = todo.pop()
        if key in checked:
            continue
        need(key in by_soname, "external dependency: " + key)
        item = by_soname[key]
        need(actual.get(item["path"]) == item["sha256"], "installed dependency drift")
        checked.add(key)
        todo.extend(item["needed"])
    need(checked == set(by_soname), "orphaned Recovery dependency")
    shared = {}
    for key, item in by_soname.items():
        if not key:
            continue
        path = item["path"].removeprefix("rootfs")
        groups = owners.get(path, {})
        need(name in groups.get(item["sha256"], []), "missing shared path owner: " + path)
        if len(groups) == 1 and len(groups[item["sha256"]]) > 1:
            shared[path] = dict(sha256=item["sha256"], providers=sorted(groups[item["sha256"]]))
    prior = {}
    if legacy:
        peer = legacy["provider"].split("/")[0]
        need(peer != name and legacy["reused_identical_android_paths"], "invalid historical peer")
        for rel in legacy["reused_identical_android_paths"]:
            path = "/system/bin/linker64" if rel == "/system/lib64/ld-android.so" else rel
            prior[rel] = dict(candidate_path=path, peer=peer,
                              identical=peer in shared.get(path, {}).get("providers", []))
    return dict(schema="treeforge.ss.runtime-contract.v1", provider=name,
                executable=by_soname[""]["path"], interpreter=loader,
                sonames={k: v["path"] for k, v in by_soname.items() if k},
                required_external_providers=[], shared_identical=shared,
                previous_paths=prior, roots=roots, installation_authorized=False)


def assess(work, package, name, digest, contract, patch_digest):
    raw = (work / "license-review" / (name + ".json")).read_bytes()
    need(sha(raw) == digest, "candidate license input drift")
    doc = json.loads(raw)
    need(doc["provider"] == name and doc["policy_clearance"] is False and
         sha((package / "ss/runtime.json").read_bytes()) == doc["manifest_sha256"],
         "candidate policy identity mismatch")
    files = dict(doc["files"])
    conditions = defaultdict(set)
    for m in doc["modules"]:
        for lic in m["licenses"]:
            for kind, values in lic["kinds"].items():
                if values:
                    conditions[kind].add(tuple(sorted(values)))
        extra = m["supplemental_owner"]
        if extra:
            for f in extra["declarations"] + extra["notices"]:
                if f["path"] in files:
                    need(files[f["path"]].get("sha256") == f.get("sha256"),
                         "supplemental input disagreement")
                files[f["path"]] = f
    projects, notices = {}, defaultdict(list)
    for rel, f in sorted(files.items()):
        if f.get("sha256") in doc["notice_objects"]:
            notices[f["sha256"]].append(rel)
        if f.get("project") and f.get("revision"):
            row = projects.setdefault(f["project"], dict(upstream=f["upstream"],
                                      revision=f["revision"], files={}))
            need(row["revision"] == f["revision"] and row["upstream"] == f["upstream"],
                 "conflicting project identity")
            row["files"][rel] = dict(status=f["status"], sha256=f.get("sha256"))
    need(set(notices) == set(doc["notice_objects"]) and notices, "orphaned or absent notices")
    chunks = [b"SS candidate notice inventory - review only; not cleared for distribution.\n"]
    for key, sources in sorted(notices.items()):
        need(re.fullmatch("[a-f0-9]{64}", key), "invalid notice key")
        path = work / "license-review/notices" / key
        need(path.resolve(strict=True) == path, "linked notice")
        body = path.read_bytes()
        need(sha(body) == key and body.strip(), "notice missing or changed")
        chunks.extend([b"\n" + b"=" * 72 + b"\n", ("\n".join(sources) + "\n\n").encode(), body, b"\n"])
    notice = package / "ss/NOTICE.candidate.txt"
    notice.write_bytes(b"".join(chunks))
    share, unknown = [], []
    for m in doc["modules"]:
        row = dict(module=m["module"], role=m["role"], kind=m["kind"], blueprint=m["blueprint"])
        effective = set()
        for lic in m["licenses"]:
            for values in lic["kinds"].values():
                effective.update(values or [])
        extra = m["supplemental_owner"]
        if extra:
            row["upstream_package"] = extra["upstream_package"]
            for kind in extra["declared_kinds"]:
                if len(conditions[kind]) == 1:
                    effective.update(next(iter(conditions[kind])))
                else:
                    unknown.append(dict(row, reason="missing or ambiguous condition", license_kind=kind))
            if not extra["verified_upstream"] or extra["kind"] in ("project_license_only", "treeforge_stage"):
                unknown.append(dict(row, reason=extra["kind"]))
        elif not m["licenses"] or not effective:
            unknown.append(dict(row, reason="no usable declaration"))
        if effective - {"notice", "unencumbered"}:
            share.append(dict(row, conditions=sorted(effective)))
    if patch_digest:
        need(sha((package / "ss/patch-review.json").read_bytes()) == patch_digest,
             "candidate patch review drift")
    evidence = dict(schema="treeforge.ss.policy-inventory.v1", provider=name,
        scope="Recovery runtime only; possible static inputs, not proof of linked object inclusion",
        license_inputs_sha256=digest, manifest_sha256=doc["manifest_sha256"],
        contract_sha256=contract, patch_review_sha256=patch_digest,
        notice_sha256=sha(notice.read_bytes()), notices=dict(notices), projects=projects,
        potential_obligations=share, manual_review=unknown, gaps=doc["gap_counts"],
        unresolved_inputs=doc["unresolved_inputs"], checkshare="not_run",
        policy_clearance=False, release_eligible=False)
    result = write(package / "ss/policy-inventory.json", evidence)
    print(f"SS_POLICY_INVENTORY={name} PROJECTS={len(projects)} NOTICES={len(notices)} "
          f"REVIEW_CONDITIONS={len(share)} MANUAL={len(unknown)} CLEARANCE=NO")
    return dict(sha256=result, notice_sha256=evidence["notice_sha256"],
                project_count=len(projects), possible_obligations=len(share), manual=len(unknown))
