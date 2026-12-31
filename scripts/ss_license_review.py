"""Review SS runtime inputs without granting release or installation authority."""
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from ss_development import need
from ss_source_guard import reviewed_boringssl_visibility


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(data)
    need(path.read_bytes() == data, "review output changed")
    return sha(data)


def audit(root, ss, work, pins, diagnostics, runtime_inputs):
    platform = ss / "sources/aosp"
    need(platform.resolve(strict=True) == platform, "linked platform sources")
    out = work / "license-review"
    out.mkdir()
    cached, results, selections = {}, {}, defaultdict(lambda: defaultdict(list))
    git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git_env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")

    def document(rel, key, inputs, notice=False):
        # SS records AOSP-relative terms but uses a per-plan alias in InputSHA256.
        need(isinstance(rel, str) and rel and not Path(rel).is_absolute() and
             all(part not in ("", ".", "..", ".git") for part in rel.split("/")),
             "unsafe license input")
        digest = inputs.get(key)
        if not digest:
            return dict(path=rel, status="not_captured")
        need(re.fullmatch("[a-f0-9]{64}", digest), "invalid SS input digest")
        if rel in cached:
            record, data = cached[rel]
            need(digest == record["sha256"], "conflicting SS input: " + rel)
        else:
            path = platform / rel
            if not path.exists():
                return dict(path=rel, captured_sha256=digest, status="source_unavailable")
            need(path.resolve(strict=True) == path and path.is_file() and
                 path.stat().st_size <= 32 * 1024 * 1024, "unsafe or oversized SS input: " + rel)
            data = path.read_bytes()
            need(sha(data) == digest, "SS input changed since build: " + rel)
            project = next((p.as_posix() for p in Path(rel).parents if p.as_posix() in pins), None)
            record = dict(path=rel, sha256=digest, project=project, status="no_project")
            if project:
                pin = pins[project]
                revision = pin["revision"]
                need(re.fullmatch("[a-f0-9]{40}", revision), "bad project pin")
                record.update(revision=revision, upstream=pin["name"], status="no_local_reference")
                repo = root / "out/reference-git" / (project + ".git")
                if repo.is_dir():
                    need(repo.resolve() == repo, "linked reference repository")
                    spec = revision + ":" + Path(rel).relative_to(project).as_posix()
                    result = subprocess.run(["git", "--git-dir", str(repo), "rev-parse", "--verify", spec],
                                            capture_output=True, env=git_env)
                    if result.returncode == 0:
                        blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
                        record["status"] = ("pinned_blob" if result.stdout.strip() == blob.encode()
                                            else "modified_from_pin")
                        if (record["status"] == "modified_from_pin" and
                                rel == "external/boringssl/Android.bp" and
                                path.stat().st_mode & 0o111 == 0):
                            pinned = result.stdout.strip()
                            overlay = reviewed_boringssl_visibility(data, pinned)
                            if overlay:
                                record.update(status="reviewed_visibility_overlay",
                                              upstream_blob=pinned.decode("ascii"), overlay=overlay)
                    else:
                        record["status"] = "reference_path_unavailable"
            cached[rel] = record, data
        if notice:
            target = out / "notices" / digest
            target.parent.mkdir(exist_ok=True)
            if not target.exists():
                target.write_bytes(data)
            need(sha(target.read_bytes()) == digest, "notice copy drift")
        return record

    for provider, (summary, path) in sorted(diagnostics.items()):
        raw = path.read_bytes()
        need(sha(raw) == summary["sha256"], "diagnostic changed: " + provider)
        report = json.loads(raw)
        del raw
        need(report["ReleaseReady"] is False and report["Version"] == 1 and
             report["ManifestSHA256"] == sha((path.parent / "manifest.json").read_bytes()),
             "unbound runtime evidence: " + provider)
        inventory, references, notices, unresolved, missing_outputs = [], {}, set(), {}, []
        reasons, states = Counter(), Counter()
        choices = {}
        for plan in report["Plans"]:
            role = plan["Role"]
            inputs = plan.get("InputSHA256") or {}
            unresolved[role] = plan.get("UnresolvedInputs") or []
            choices[role] = plan.get("ReleaseSelections") or {}
            prefixes = {m["Blueprint"][:-len(m["Terms"]["Blueprint"])] for m in plan["Modules"]
                        if m["Terms"].get("Blueprint") and
                        m["Blueprint"].endswith("/" + m["Terms"]["Blueprint"])}
            need(len(prefixes) <= 1, "mixed platform aliases")
            for flag, choice in choices[role].items():
                need(isinstance(choice["Value"], str) and isinstance(choice["Source"], str),
                     "malformed release selection")
                source = choice["Source"]
                if source and prefixes:
                    record = document(source, next(iter(prefixes)) + source, inputs)
                    references[source] = record
                    choice["source_status"] = record["status"]
                else:
                    choice["source_status"] = "unbound"
                selections[(role, flag)][choice["Value"]].append(provider)
            for m in plan["Modules"]:
                terms = m["Terms"]
                gaps = list(terms.get("Gaps") or [])
                bp = terms.get("Blueprint")
                full = m.get("Blueprint") or ""
                licenses = []
                if not bp or not full.endswith("/" + bp):
                    gaps.append("no platform declaration binding")
                else:
                    prefix = full[:-len(bp)]

                    def keep(rel, notice=False):
                        record = document(rel, prefix + rel, inputs, notice)
                        references[rel] = record
                        if notice and record.get("sha256"):
                            notices.add(record["sha256"])
                        if record["status"] not in ("pinned_blob", "reviewed_visibility_overlay"):
                            gaps.append("input: " + record["status"])
                        return record

                    owner = keep(bp)
                    if terms.get("Revision") and owner.get("revision") != terms["Revision"]:
                        gaps.append("revision differs from lock")
                    for lic in terms.get("Licenses") or []:
                        keep(lic["Blueprint"])
                        kinds = lic.get("Kinds") or {}
                        texts = lic.get("NoticeInputs") or []
                        if not kinds or any(not v for v in kinds.values()):
                            gaps.append("missing license conditions")
                        if not texts:
                            gaps.append("missing notice text")
                        for text in texts:
                            keep(text, True)
                        licenses.append(dict(name=lic["Name"], blueprint=lic["Blueprint"],
                                             kinds=kinds, notice_inputs=texts))
                if not licenses:
                    gaps.append("no resolved licenses")
                reasons.update(set(gaps))
                inventory.append(dict(role=role, module=m["Name"], kind=m["Kind"], blueprint=bp,
                                      static=m.get("Static"), whole_static=m.get("WholeStatic"),
                                      shared=m.get("Shared"), runtime=m.get("Runtime"), licenses=licenses, gaps=sorted(set(gaps))))
        for item in runtime_inputs[provider]["Artifacts"]:
            if item["Image"] == "toolchain":
                missing_outputs.append(item["Path"])
                continue
            lane = report["Plans"][0 if item["Path"] == "bin/linker64" else 1]
            matched = (lane.get("OutputSHA256") or {}).get(item["BuildOutput"])
            if matched is None:
                missing_outputs.append(item["Path"])
            else:
                need(matched == item["SHA256"], "output drift: " + item["Path"])
        states.update(x["status"] for x in references.values())
        proof = dict(schema="treeforge.ss.license-inputs.v1", provider=provider,
                     evidence_sha256=summary["sha256"], manifest_sha256=report["ManifestSHA256"],
                     limitations=report["Limitations"], release_selections=choices, modules=inventory,
                     files=references, notice_objects=sorted(notices), unresolved_inputs=unresolved,
                     outputs_without_action_digest=missing_outputs, gap_counts=dict(reasons),
                     release_eligible=False, policy_clearance=False)
        digest = write(out / (provider + ".json"), proof)
        results[provider] = dict(sha256=digest, modules=len(inventory), notices=len(notices),
                                 gap_counts=dict(reasons), files_by_status=dict(states), missing_outputs=missing_outputs,
                                 selection_count=sum(map(len, choices.values())))
        print("SS_LICENSE_INPUTS=" + provider, "MODULES=" + str(len(inventory)),
              "NOTICES=" + str(len(notices)), "FILES=" + json.dumps(dict(states), sort_keys=True),
              "SELECTIONS=" + str(results[provider]["selection_count"]),
              "UNBOUND_OUTPUTS=" + ",".join(missing_outputs))
        print("SS_LICENSE_GAPS=" + provider, json.dumps(reasons.most_common(6)))
        del report
    conflicts = [{"role": role, "flag": key, "values": dict(groups)}
                 for (role, key), groups in sorted(selections.items()) if len(groups) > 1]
    print(f"SS_RELEASE_SELECTIONS={len(selections)} CONFLICTS={len(conflicts)}")
    write(out / "index.json", dict(providers=results, selection_conflicts=conflicts,
          release_eligible=False, policy_clearance=False))
    return results, conflicts
