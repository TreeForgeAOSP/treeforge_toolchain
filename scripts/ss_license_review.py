"""Review SS runtime inputs without granting release or installation authority."""
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from ss_development import need
import ss_special_terms
from ss_module_owners import AIDL, STAGES, supplement
from ss_source_guard import reviewed_boringssl_visibility


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(data)
    need(path.read_bytes() == data, "review output changed")
    return sha(data)


def fetch_tree(target, upstream, revision, env):
    """Fetch commit and trees only, separate from full source-guard repositories."""
    import tempfile
    url = "https://android.googlesource.com/" + upstream
    # Git otherwise silently downloads all blobs on a server without filtering.
    probe = subprocess.run(["git", "-c", "protocol.version=2", "ls-remote", url, "HEAD"],
                           env=dict(env, GIT_TRACE_PACKET="1"), capture_output=True,
                           timeout=60, check=True)
    if not any(b"fetch=" in line and b"filter" in line.split(b"fetch=", 1)[1].split() for line in probe.stderr.splitlines()):
        raise RuntimeError("remote did not advertise filtered fetch")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        repo = Path(tmp) / "tree.git"
        subprocess.run(["git", "init", "--quiet", "--bare", str(repo)], env=env, check=True)
        git = ["git", "--git-dir", str(repo)]
        subprocess.run([*git, "-c", "protocol.version=2", "-c", "fetch.fsckObjects=true",
                        "-c", "remote.origin.url=" + url, "fetch", "--quiet", "--no-tags", "--depth=1", "--filter=blob:none",
                        "--no-recurse-submodules", "origin", revision + ":refs/treeforge/pin"],
                       env=env, check=True, timeout=300)
        def read(*args):
            return subprocess.check_output([*git, *args], env=env).strip()
        need(read("rev-parse", "--verify", "refs/treeforge/pin") == revision.encode()
             and read("cat-file", "-t", revision) == b"commit"
             and read("cat-file", "-t", revision + "^{tree}") == b"tree",
             "fetched tree does not match locked commit")
        repo.rename(target)


def audit(root, ss, work, pins, diagnostics, runtime_inputs, *, fetch_reference=False):
    platform = ss / "sources/aosp"
    need(platform.resolve(strict=True) == platform, "linked platform sources")
    out = work / "license-review"
    out.mkdir()
    cached, results, selections = {}, {}, defaultdict(lambda: defaultdict(list))
    git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git_env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")

    workspace = Path(os.environ.get("TREEFORGE_ROOT") or root.parent / "treeforge")
    checkout = Path(os.environ.get("TREEFORGE_AOSP_SOURCE") or workspace / "aosp").expanduser().resolve()
    repositories, missing_projects = {}, {}

    def local_reference(project, upstream, revision):
        key = (project, revision)
        if key in repositories:
            return repositories[key]
        for name in (project, upstream):
            need(re.fullmatch(r"[A-Za-z0-9_+./-]+", name) and
                 all(p not in ("", ".", "..") for p in name.split("/")), "unsafe project pin")
        cache = root / "out/reference-git" / (project + ".git")
        need(cache.resolve() == cache, "linked reference cache")
        tree_cache = root / "out/ss-license-trees" / project / (revision + ".git")
        need(tree_cache.resolve() == tree_cache, "linked license cache")
        candidates = [cache, tree_cache]
        for tree in (platform, checkout):
            candidates.extend((tree / project / ".git",
                               tree / ".repo/projects" / (project + ".git"),
                               tree / ".repo/project-objects" / (upstream + ".git")))
        # Use only the locked commit, never the enclosing SS HEAD or worktree.
        for candidate in candidates:
            if not candidate.exists():
                continue
            test = subprocess.run(["git", "--git-dir", str(candidate), "cat-file", "-t", revision],
                                  capture_output=True, env=git_env)
            if test.returncode == 0 and test.stdout.strip() == b"commit":
                repositories[key] = candidate
                return candidate
        if fetch_reference:
            need(not tree_cache.exists(), "invalid cached license tree: " + project)
            print("SS_REFERENCE_FETCH=" + project, "REVISION=" + revision, flush=True)
            try:
                fetch_tree(tree_cache, upstream, revision, git_env)
            except (subprocess.SubprocessError, RuntimeError) as exc:
                print("SS_REFERENCE_FETCH_FAILED=" + project, str(exc), flush=True)
            else:
                repositories[key] = tree_cache
                return tree_cache
        repositories[key] = None
        missing_projects[project] = dict(upstream=upstream, revision=revision)
        return None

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
                repo = local_reference(project, pin["name"], revision)
                if repo is not None:
                    # Compare blob IDs from the pinned tree, without downloading blobs.
                    leaf = Path(rel).relative_to(project).as_posix()
                    result = subprocess.run(["git", "--git-dir", str(repo), "--literal-pathspecs",
                                             "ls-tree", "-z", "--full-tree", revision, "--", leaf],
                                            capture_output=True, env=git_env, check=True)
                    meta, _, found = result.stdout.partition(b"\t")
                    fields = meta.split()
                    if (found == os.fsencode(leaf) + b"\0" and len(fields) == 3 and
                            fields[0] in (b"100644", b"100755") and fields[1] == b"blob"):
                        pinned = fields[2]
                        blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
                        record["status"] = ("pinned_blob" if pinned == blob.encode()
                                            else "modified_from_pin")
                        if (record["status"] == "modified_from_pin" and
                                rel == "external/boringssl/Android.bp" and
                                path.stat().st_mode & 0o111 == 0):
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

    def upstream(rel, notice):
        # Supplemental files are not captured SS inputs. Require the reviewed
        # Blueprint digest and the upstream tree entry independently.
        src = platform / rel
        if not src.exists():
            return dict(path=rel, status="source_unavailable")
        need(src.resolve(strict=True) == src and src.is_file() and
             src.stat().st_size <= 32 * 1024 * 1024, "unsafe supplemental source")
        return document(rel, rel, {rel: sha(src.read_bytes())}, notice)

    def chartables():
        # Compare the link itself to Git without traversing it.
        rel = "external/pcre/src/pcre2_chartables.c"
        link = platform / rel
        if link.parent.resolve() != link.parent or not link.is_symlink():
            return dict(status="not_expected_link")
        dest = os.readlink(link)
        if dest != link.name + ".dist":
            return dict(status="unexpected_link_target")
        source = upstream(rel + ".dist", False)
        if source["status"] != "pinned_blob" or source["project"] != "external/pcre":
            return dict(status="unverified_target", source=source)
        leaf = "src/" + link.name
        tree = subprocess.check_output(["git", "--git-dir", str(repositories[("external/pcre", source["revision"])]),
                                        "ls-tree", "-z", source["revision"], "--", leaf], env=git_env)
        data = os.fsencode(dest)
        oid = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        need(tree == f"120000 blob {oid}\t{leaf}\0".encode(), "unexpected PCRE link in pinned tree")
        return dict(status="pinned_link_and_target", link_blob=oid, source=source)

    for provider, (summary, path) in sorted(diagnostics.items()):
        raw = path.read_bytes()
        need(sha(raw) == summary["sha256"], "diagnostic changed: " + provider)
        report = json.loads(raw)
        del raw
        need(report["ReleaseReady"] is False and report["Version"] == 2 and
             report["ManifestSHA256"] == sha((path.parent / "manifest.json").read_bytes()),
             "unbound runtime evidence: " + provider)
        inventory, references, notices, unresolved, missing_outputs = [], {}, set(), {}, []
        reasons, states = Counter(), Counter()
        choices = {}
        target = runtime_inputs[provider]["Target"]
        staged = None
        if target in STAGES:
            # Preview has already reproduced and compared the entire stage.
            raw_provider = (path.parents[2] / "provider.json").read_bytes()
            meta = json.loads(raw_provider)
            need(meta["module"] == target and
                 meta["recovery_closure"]["manifest_sha256"] == report["ManifestSHA256"] and
                 meta["recovery_closure"]["evidence"]["sha256"] == summary["sha256"],
                 "staged owner manifest mismatch")
            staged = dict(source_commit=meta["source_commit"], provider_sha256=sha(raw_provider),
                          blueprint_sha256=meta["staged_inputs"]["Android.bp"],
                          target=target, requires_packaged_patch_terms=True)
        input_review = []
        captured_aidl = set()
        captured_pcre = False
        llvm_sources = {}
        distribution = {}
        fec_source = None
        ownership = Counter()
        uncovered = set()
        for plan in report["Plans"]:
            role = plan["Role"]
            inputs = plan.get("InputSHA256") or {}
            unresolved[role] = plan.get("UnresolvedInputs") or []
            choices[role] = plan.get("ReleaseSelections") or {}
            prefixes = {m["Blueprint"][:-len(m["Terms"]["Blueprint"])] for m in plan["Modules"]
                        if m["Terms"].get("Blueprint") and
                        m["Blueprint"].endswith("/" + m["Terms"]["Blueprint"])}
            need(len(prefixes) <= 1, "mixed platform aliases")
            from ss_distribution import trace
            need(len(prefixes) == 1, "missing platform alias for distribution review")
            distribution[role] = trace(plan, next(iter(prefixes)), runtime_inputs[provider]["Artifacts"],
                                       document, upstream, platform)
            if role == "executable":
                from ss_fec_source import collect
                fec_source = collect(provider, work, ss, plan, next(iter(prefixes)),
                                     runtime_inputs[provider], pins, local_reference, git_env, upstream)
            if prefixes and any(m["Name"] == "llvmlibc" for m in plan["Modules"]):
                llvm_sources[role] = ss_special_terms.llvm(
                    plan, next(iter(prefixes)), document, references, platform)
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
            generated = plan.get("GeneratedAIDL") or {}
            consumed = set()
            for key, receipt in (plan.get("SourceSymlinks") or {}).items():
                rel = "external/pcre/src/pcre2_chartables.c"
                need(prefixes and key == next(iter(prefixes)) + rel and key not in unresolved[role],
                     "unexpected SS source link: " + key)
                detail = chartables()
                need(detail["status"] == "pinned_link_and_target", "unverified PCRE tree entry")
                target_hash = detail["source"]["sha256"]
                link_text = os.readlink(platform / rel)
                need(receipt["LinkText"] == link_text == "pcre2_chartables.c.dist" and
                     receipt["LinkSHA256"] == sha(os.fsencode(link_text)) and
                     receipt["Target"] == key + ".dist" and
                     receipt["TargetSHA256"] == inputs.get(key) == inputs.get(key + ".dist") == target_hash,
                     "PCRE build receipt differs from pinned link or target")
                references[rel + ".dist"] = detail["source"]
                input_review.append(dict(role=role, path=key, status="captured_pcre",
                                         captured=True, receipt=receipt, link_blob=detail["link_blob"]))
                captured_pcre = True
            for m in plan["Modules"]:
                terms = m["Terms"]
                gaps = list(terms.get("Gaps") or [])
                bp = terms.get("Blueprint")
                full = m.get("Blueprint") or ""
                aidl = generated.get(full)
                if aidl is not None:
                    module = m["Name"]
                    need(target == "fastbootd" and role == "executable" and module in AIDL and
                         module not in captured_aidl and full not in unresolved[role] and full not in inputs,
                         "unexpected generated AIDL receipt: " + module)
                    archive = module + "-archive"
                    alias = ("ssaidl_android_hardware_boot_V1_ndk_archive" if AIDL[module] == "boot"
                             else "ssaidl_auto_" + sha(archive.encode()))
                    need(full == alias + "/Android.bp" and aidl["Archive"] == archive and
                         aidl["Interface"] == "android.hardware." + AIDL[module] and
                         bp == "hardware/interfaces/" + AIDL[module] + "/aidl/Android.bp" and
                         prefixes and aidl["Owner"] == next(iter(prefixes)) + bp and
                         inputs.get(aidl["Owner"]) == aidl["OwnerSHA256"],
                         "generated AIDL owner mismatch: " + module)
                    hashes = [aidl[k] for k in ("OwnerSHA256", "ToolSHA256", "Key", "ArgumentsSHA256")]
                    for field in ("Inputs", "Outputs"):
                        need(isinstance(aidl[field], dict) and aidl[field], "empty AIDL " + field)
                        hashes.extend(aidl[field].values())
                    need(all(re.fullmatch("[a-f0-9]{64}", x) for x in hashes) and
                         any(k.startswith("src/") and k.endswith(".cpp") for k in aidl["Outputs"]),
                         "incomplete AIDL generation evidence")
                    consumed.add(full)
                    captured_aidl.add(module)
                    input_review.append(dict(role=role, path=full, module=module,
                                             status="captured_aidl", captured=True, receipt=aidl))
                    # Resolve license inputs relative to the actual interface, not its virtual mount.
                    full = aidl["Owner"]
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
                    if aidl is not None:
                        need(owner["status"] == "pinned_blob", "unverified AIDL interface: " + bp)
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
                supplemental = None
                if not licenses:
                    gaps.append("no resolved licenses")
                    supplemental = supplement(m, target, staged, upstream)
                    if supplemental and supplemental["verified_upstream"]:
                        ownership[supplemental["kind"]] += 1
                        notices.update(x["sha256"] for x in supplemental["notices"])
                    else:
                        uncovered.add(m["Name"])
                if (target == "fastbootd" and m["Name"] in AIDL and full in unresolved[role]
                        and supplemental and supplemental["verified_upstream"]):
                    alias = ("ssaidl_android_hardware_boot_V1_ndk_archive" if AIDL[m["Name"]] == "boot"
                             else "ssaidl_auto_" + sha((m["Name"] + "-archive").encode()))
                    if full == alias + "/Android.bp":
                        input_review.append(dict(role=role, path=full, module=m["Name"],
                            status="synthetic_aidl_owner", captured=False))
                reasons.update(set(gaps))
                inventory.append(dict(role=role, module=m["Name"], kind=m["Kind"], blueprint=bp,
                                      supplemental_owner=supplemental,
                                      static=m.get("Static"), whole_static=m.get("WholeStatic"),
                                      shared=m.get("Shared"), runtime=m.get("Runtime"), licenses=licenses, gaps=sorted(set(gaps))))
            need(consumed == set(generated), "unmatched generated AIDL receipts")
            for entry in unresolved[role]:
                if any(x["role"] == role and x["path"] == entry for x in input_review):
                    continue
                detail = dict(status="unknown")
                if prefixes and entry == next(iter(prefixes)) + "external/pcre/src/pcre2_chartables.c":
                    detail = chartables()
                input_review.append(dict(role=role, path=entry, captured=False, **detail))
        need(captured_pcre and (target != "fastbootd" or captured_aidl == set(AIDL)),
             "missing SS input receipts for " + provider + "; run ./scripts/build --ss-runtime-evidence")
        input_counts = Counter(x["status"] for x in input_review)
        print("SS_INPUT_REVIEW=" + provider, json.dumps(dict(input_counts), sort_keys=True))
        generator = None
        if captured_aidl:
            generator = ss_special_terms.aidl(input_review, upstream, local_reference, platform,
                                              git_env, references, notices, out)
            print("SS_AIDL_TERMS=" + provider, "STATUS=" + generator["status"])
        for lane, evidence in llvm_sources.items():
            print("SS_LLVM_TERMS=" + provider, "ROLE=" + lane, "SOURCES=" + str(len(evidence["observed"])),
                  "VERIFIED=" + str(len(evidence["verified"])), "COMPLETE=" + str(evidence["complete"]))
        special = {}
        artifacts = runtime_inputs[provider]["Artifacts"]
        need(report.get("Distribution") == [a["Distribution"] for a in artifacts],
             "strip receipt drift: " + provider)
        for item in artifacts:
            receipt = item["Distribution"]
            original_pin = receipt["PreStripSHA256"]
            need(receipt["Path"] == item["Path"] and receipt["BuildOutput"] == item["BuildOutput"]
                 and receipt["PostStripSHA256"] == item["SHA256"]
                 and re.fullmatch("[a-f0-9]{64}", original_pin), "invalid distribution chain")
            if item["Image"] == "toolchain":
                rel = item["BuildOutput"]
                need(item["Path"] == "lib64/libc++.so" and item["SONAME"] == "libc++.so" and
                     item["Producer"] == "link-bound Android C++ runtime" and
                     re.fullmatch(r"prebuilts/clang/host/linux-x86/clang-r[0-9]+[a-z]?"
                                  r"/android_libc\+\+/platform/aarch64/lib/libc\+\+\.so", rel),
                     "unexpected SS prebuilt runtime")
                # A link-bound prebuilt is not a compiler action output. Compare
                # its source bytes with the manifest and separately check Git.
                source = document(rel, rel, {rel: original_pin})
                references[rel] = source
                special[item["Path"]] = dict(kind="link_bound_prebuilt", source=source,
                                             manifest_sha256=item["SHA256"])
                print("SS_CXX_SOURCE=" + provider, "BYTES=" +
                      ("MATCH" if source.get("sha256") else "UNAVAILABLE"), "PIN=" + source["status"])
                if source["status"] != "pinned_blob":
                    reasons["prebuilt: " + source["status"]] += 1
                    missing_outputs.append(item["Path"])
                continue
            lane = report["Plans"][0 if item["Path"] == "bin/linker64" else 1]
            matched = (lane.get("OutputSHA256") or {}).get(item["BuildOutput"])
            if item["Path"] == "bin/linker64":
                # Verify the full logical LLD -> objcopy -> export chain.
                before = item["BuildOutput"] + ".unprefixed"
                original = (lane.get("OutputSHA256") or {}).get(before)
                dst = item["BuildOutput"]
                producers = [a for a in lane["Actions"] if before in (a["Outputs"] or [])]
                final = [a for a in lane["Actions"] if dst in (a["Outputs"] or [])]
                need(dst == "linker.arm64" and lane["Role"] == "interpreter" and
                     len(producers) == 1 and producers[0]["Tool"] == "lld" and
                     re.fullmatch("[a-f0-9]{64}", original or "") and len(final) == 1,
                     "missing linker prefix evidence; refresh with ./scripts/build --ss-runtime-evidence")
                action = final[0]
                args = ["--prefix-symbols=__dl_", before, dst]
                tool, bundle = action["ToolIdentity"], action.get("BundleSHA256", "")
                env = ["LC_ALL=C", "LD_LIBRARY_PATH=bionic-tools/" + bundle + "/lib"]
                def vector(values):
                    return sha(json.dumps(values, separators=(",", ":")).encode())
                need(action["Tool"] == "llvm-objcopy" and action["Inputs"] == [before] and
                     action["Outputs"] == [dst] and action.get("Arguments") == args and
                     all(re.fullmatch("[a-f0-9]{64}", x) for x in (tool, bundle)) and
                     action["ArgumentsSHA256"] == vector(args) and action["EnvironmentSHA256"] == vector(env) and
                     action["FlagSHA256"] == [sha(x.encode()) for x in args] and matched == original_pin,
                     "invalid linker prefix evidence: " + provider)
                special[item["Path"]] = dict(kind="interpreter", producer=item["Producer"],
                    prefix_action=action,
                    intermediate=before, intermediate_sha256=original, final_action_sha256=matched,
                    manifest_sha256=item["SHA256"])
                print("SS_LINKER_SOURCE=" + provider, "INTERMEDIATE=" + ("YES" if original else "NO"),
                      "FINAL_ACTION=" + ("YES" if matched else "NO"))
            if matched is None:
                missing_outputs.append(item["Path"])
            else:
                need(matched == original_pin, "pre-strip output drift: " + item["Path"])
        states.update(x["status"] for x in references.values())
        from ss_component_sources import collect as component_sources
        components = component_sources(distribution, upstream, platform, work, provider)
        proof = dict(schema="treeforge.ss.license-inputs.v1", provider=provider,
                     component_sources=components,
                     evidence_sha256=summary["sha256"], manifest_sha256=report["ManifestSHA256"],
                     limitations=report["Limitations"], release_selections=choices, modules=inventory,
                     supplemental_counts=dict(ownership), missing_upstream_owners=sorted(uncovered),
                     input_review=input_review, llvm_sources=llvm_sources, aidl_generator=generator,
                     distribution=distribution, fec_source=fec_source,
                     strip_receipts=report["Distribution"], special_outputs=special, files=references, notice_objects=sorted(notices), unresolved_inputs=unresolved,
                     outputs_without_action_digest=sorted(set(missing_outputs) | {
                         k for k, v in special.items() if v["kind"] == "link_bound_prebuilt"}),
                     unbound_outputs=missing_outputs, gap_counts=dict(reasons),
                     release_eligible=False, policy_clearance=False)
        digest = write(out / (provider + ".json"), proof)
        results[provider] = dict(sha256=digest, modules=len(inventory), notices=len(notices),
                                 gap_counts=dict(reasons), files_by_status=dict(states), missing_outputs=missing_outputs,
                                 input_review=dict(input_counts), unresolved_count=sum(map(len, unresolved.values())),
                                 selection_count=sum(map(len, choices.values())))
        print("SS_LICENSE_INPUTS=" + provider, "MODULES=" + str(len(inventory)),
              "NOTICES=" + str(len(notices)), "FILES=" + json.dumps(dict(states), sort_keys=True),
              "SELECTIONS=" + str(results[provider]["selection_count"]),
              "UNBOUND_OUTPUTS=" + ",".join(missing_outputs))
        print("SS_UPSTREAM_OWNERS=" + provider, json.dumps(dict(ownership), sort_keys=True),
              "UNRESOLVED=" + (",".join(sorted(uncovered)) or "none"), "POLICY_CLEARANCE=NO")
        print("SS_LICENSE_GAPS=" + provider, json.dumps(reasons.most_common(6)))
        del report
    conflicts = [{"role": role, "flag": key, "values": dict(groups)}
                 for (role, key), groups in sorted(selections.items()) if len(groups) > 1]
    print(f"SS_RELEASE_SELECTIONS={len(selections)} CONFLICTS={len(conflicts)}")
    print("SS_MISSING_REFERENCES=" + str(len(missing_projects)),
          "PROJECTS=" + ",".join(sorted(missing_projects)))
    write(out / "index.json", dict(providers=results, selection_conflicts=conflicts,
          missing_projects=missing_projects,
          release_eligible=False, policy_clearance=False))
    need(not fetch_reference or not missing_projects,
         "pinned references still missing; successful tree fetches cached, retry --fetch-reference")
    return results, conflicts
