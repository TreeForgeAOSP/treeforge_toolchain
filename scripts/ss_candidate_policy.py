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


def patch_terms(package, items):
    legal = package / "legal/treeforge"
    license_bytes = (legal / "Apache-2.0.txt").read_bytes()
    scope = (legal / "TreeForge-patches.txt").read_bytes()
    need(sha(license_bytes) == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
         "Apache-2.0 text changed")
    lines = scope.decode("utf-8").splitlines()
    need("SPDX-License-Identifier: Apache-2.0" in lines and items, "missing contribution scope")
    for item in items:
        rel = item["source"]
        need(lines.count(item["sha256"] + "  " + rel) == 1,
             "patch revision needs explicit license review: " + rel)
        patch = package / "ss/staging-patches" / rel.split("/")[-1]
        need(sha(patch.read_bytes()) == item["sha256"], "staged patch license mismatch")
    return dict(spdx="Apache-2.0", scope="TreeForge original contributions only",
                license_sha256=sha(license_bytes), scope_sha256=sha(scope))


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
    generator = doc["aidl_generator"]
    if generator and generator["status"] == "generator_documents_verified":
        key = generator["documents"]["NOTICE"]
        notices[key].append(generator["project"] + "@" + generator["revision"] + "/NOTICE")
    need(set(notices) == set(doc["notice_objects"]) and notices, "orphaned or absent notices")
    chunks = [b"SS candidate notice inventory - review only; not cleared for distribution.\n"]
    terms = None
    if patch_digest:
        patch_raw = (package / "ss/patch-review.json").read_bytes()
        need(sha(patch_raw) == patch_digest, "candidate patch review drift")
        patch = json.loads(patch_raw)
        terms = patch_terms(package, patch["recipe_order"])
        need(terms == patch["original_contributions"], "patch contribution terms drift")
        chunks.extend([b"\n", (package / "legal/treeforge/TreeForge-patches.txt").read_bytes(), b"\n"])
    for key, sources in sorted(notices.items()):
        need(re.fullmatch("[a-f0-9]{64}", key), "invalid notice key")
        path = work / "license-review/notices" / key
        need(path.resolve(strict=True) == path, "linked notice")
        body = path.read_bytes()
        need(sha(body) == key and body.strip(), "notice missing or changed")
        chunks.extend([b"\n" + b"=" * 72 + b"\n", ("\n".join(sources) + "\n\n").encode(), body, b"\n"])
    from ss_component_sources import package_sources
    components = package_sources(work, package, name, doc, chunks)
    notice = package / "ss/NOTICE.candidate.txt"
    notice.write_bytes(b"".join(chunks))
    share, unknown, permitted, llvm = [], [], [], []
    # Report declared relationships, not presumed extraction from static archives.
    incoming = defaultdict(list)
    for parent in doc["modules"]:
        for edge in ("static", "whole_static", "shared", "runtime"):
            for dep in parent[edge] or []:
                incoming[parent["role"], dep].append(dict(module=parent["module"], edge=edge))
    for m in doc["modules"]:
        row = dict(module=m["module"], role=m["role"], kind=m["kind"], blueprint=m["blueprint"])
        effective = set()
        if any("Generated AIDL backend" in gap for gap in m["gaps"]):
            if not generator or generator["status"] != "generator_documents_verified":
                unknown.append(dict(row, reason="AIDL generator terms not verified"))
            else:
                row["generator_spdx"] = generator["spdx"]
                row["generator_revision"] = generator["revision"]
                row["output_rights_inferred"] = False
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
            if extra["kind"] == "treeforge_stage":
                owner = extra["staged_owner"]
                need(terms and owner and owner["source_commit"] == patch["source_commit"]
                     and owner["blueprint_sha256"] == patch["staged_blueprint"],
                     "unbound staged contribution terms")
            if extra["kind"] == "project_license_only":
                evidence = doc["llvm_sources"].get(m["role"], {})
                if (m["module"] == "llvmlibc" and extra["verified_upstream"] and
                        evidence.get("complete") and any(
                            f.get("sha256") == "ebcd9bbf783a73d05c53ba4d586b8d5813dcdf3bbec50265860ccc885e606f47"
                            for f in extra["notices"])):
                    llvm.append(dict(row, spdx=evidence["spdx"], sources=evidence["verified"]))
                else:
                    unknown.append(dict(row, reason="project license lacks matching source evidence"))
            elif not extra["verified_upstream"]:
                unknown.append(dict(row, reason=extra["kind"]))
        elif not m["licenses"] or not effective:
            unknown.append(dict(row, reason="no usable declaration"))
        if effective - {"notice", "unencumbered", "permissive"}:
            declaration = files.get(m["blueprint"], {})
            project = declaration.get("project")
            share.append(dict(row, conditions=sorted(effective), project=project,
                              revision=declaration.get("revision"),
                              declared_users=incoming[m["role"], m["module"]],
                              linked_objects_verified=False))
        elif "permissive" in effective:
            permitted.append(dict(row, conditions=sorted(effective)))
    if patch_digest:
        need(sha((package / "ss/patch-review.json").read_bytes()) == patch_digest,
             "candidate patch review drift")
    from ss_distribution import review
    distribution = review(package, name, doc["distribution"], contract)
    aidl_outputs = {}
    for role, lane in distribution["lanes"].items():
        for project, group in lane["component_terms"].items():
            for record in group["notices"].values():
                included = record.get("sha256") in notices and record["status"] == "pinned_blob"
                record["included_in_candidate_notice"] = included
                if not included:
                    unknown.append(dict(reason="component notice not bound", path=record["path"]))
        for iface, entry in lane["aidl"].items():
            aidl_outputs[role + ":" + iface] = dict(
                generator_revision=generator.get("revision") if generator else None,
                generation_key=entry["generation_key"], outputs=entry["output_count"],
                directly_compiled=len(entry["compiled"]), output_license_inferred=False,
                status="review_generated_output_terms")
    if aidl_outputs:
        emitters = (generator or {}).get("ndk_emitters", {})
        if not emitters or not all(x.get("apache_header") and x["status"] == "pinned_blob"
                                   for x in emitters.values()):
            unknown.append(dict(reason="NDK generator source review incomplete"))
    distribution["aidl_output_review"] = aidl_outputs
    distribution["component_kit"] = components
    for iface, group in components["generated"].items():
        if group["status"] != "bytes_verified":
            unknown.append(dict(reason="AIDL output bytes not supplied", interface=iface))
    for path in distribution["outstanding"]:
        unknown.append(dict(reason="distribution input needs review", path=path))
    evidence = dict(schema="treeforge.ss.policy-inventory.v1", provider=name, distribution=distribution,
        scope="Recovery runtime only; possible static inputs, not proof of linked object inclusion",
        license_inputs_sha256=digest, manifest_sha256=doc["manifest_sha256"],
        contract_sha256=contract, patch_review_sha256=patch_digest, original_contributions=terms,
        notice_sha256=sha(notice.read_bytes()), notices=dict(notices), projects=projects,
        potential_obligations=share, manual_review=unknown, gaps=doc["gap_counts"],
        llvm_source_terms=llvm, aidl_generator=generator, permissive_conditions=permitted,
        generated_output_review_required=bool(generator or aidl_outputs),
        unresolved_inputs=doc["unresolved_inputs"], checkshare="not_run",
        policy_clearance=False, release_eligible=False)
    result = write(package / "ss/policy-inventory.json", evidence)
    print("SS_SHARE_REVIEW=" + name, "MODULES=" + ",".join(sorted({x["module"] for x in share})),
          "PERMISSIVE_ONLY=" + str(len(permitted)))
    print(f"SS_POLICY_INVENTORY={name} PROJECTS={len(projects)} NOTICES={len(notices)} "
          f"REVIEW_CONDITIONS={len(share)} MANUAL={len(unknown)} CLEARANCE=NO")
    return dict(sha256=result, notice_sha256=evidence["notice_sha256"],
                project_count=len(projects), possible_obligations=len(share), manual=len(unknown),
                component_files=len(components["source_files"]),
                nspr_review=any(p.endswith("/nspr/prtime.cc") for p in components["source_files"]),
                generated_files=sum(len(g["files"]) for g in components["generated"].values()),
                generated_output_review_required=bool(generator or aidl_outputs))
