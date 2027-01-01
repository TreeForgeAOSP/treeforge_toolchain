"""Build a non-publishable libfec source kit from the exact Recovery evidence."""
from pathlib import Path
import re
import subprocess

from ss_development import need, digest, PROFILE


TARGETS = {"aosp-fastbootd", "treeforge-fastbootd", "treeforge-vabc-coordinator"}
LIB = "lib64/libfec.so"
CODEC = {"external/fec/" + name + "_rs_char.c" for name in ("encode", "decode", "init")}
WRAPPER = {"system/extras/libfec/" + name + ".cpp" for name in
           ("fec_open", "fec_read", "fec_process", "fec_verity", "avb_utils")}
PREFIXES = ("external/fec/", "system/extras/libfec/", "external/avb/libavb/")


def selected_files(pins, local_reference, env):
    # Select tracked paths only. No directories supplied by SS, Git submodules,
    # symlinks, local stages, unrelated codec implementations or test fixtures.
    for project, paths in (
        ("external/fec", ("Android.bp", "NOTICE", "lesser.txt", "METADATA", "MODULE_LICENSE_LGPL",
                          "encode_rs_char.c", "decode_rs_char.c", "init_rs_char.c",
                          "encode_rs.h", "decode_rs.h", "init_rs.h", "rs-common.h", "char.h", "fec.h")),
        ("system/extras", ("libfec",)),
        ("external/avb", ("Android.bp", "LICENSE", "METADATA", "libavb")),
    ):
        pin = pins[project]
        repo = local_reference(project, pin["name"], pin["revision"])
        need(repo is not None, "missing FEC reference: " + project + "; use --fetch-reference")
        listing = subprocess.check_output(["git", "--git-dir", str(repo), "--literal-pathspecs",
            "ls-tree", "-rz", "--full-tree", pin["revision"], "--", *paths], env=env)
        for line in listing.split(b"\0"):
            if not line:
                continue
            meta, name = line.split(b"\t", 1)
            leaf = name.decode()
            if leaf.startswith("libfec/test/"):
                continue
            need(re.fullmatch(r"[A-Za-z0-9_./+-]+", leaf) and
                 all(p not in ("", ".", "..", ".git") for p in leaf.split("/")) and
                 meta.split()[:2] in ([b"100644", b"blob"], [b"100755", b"blob"]),
                 "unsafe FEC tree member: " + leaf)
            yield project + "/" + leaf


def collect(provider, work, ss, plan, prefix, manifest, pins, local_reference, env, upstream):
    artifacts = [x for x in manifest["Artifacts"] if x["Path"] == LIB]
    need(len(artifacts) == int(provider in TARGETS), "unexpected libfec provider: " + provider)
    if not artifacts:
        return None
    item = artifacts[0]
    outputs = plan["OutputSHA256"]
    need(item["SONAME"] == "libfec.so" and item["Module"] == "libfec" and
         outputs.get(item["BuildOutput"]) == item["Distribution"]["PreStripSHA256"] and
         item["Distribution"]["PostStripSHA256"] == item["SHA256"], "libfec output not bound")
    folder = work / "fec-review" / provider
    files = {}
    for rel in selected_files(pins, local_reference, env):
        row = upstream(rel, False)
        need(row["status"] == "pinned_blob", "FEC source mismatch: " + rel)
        src = ss / "sources/aosp" / rel
        dst = folder / "source" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        need(digest(dst) == row["sha256"], "FEC source copy drift: " + rel)
        files[rel] = row
    required = CODEC | WRAPPER | {"external/fec/Android.bp", "external/fec/NOTICE", "external/fec/lesser.txt",
        *("external/fec/" + h for h in ("encode_rs.h", "decode_rs.h", "init_rs.h", "rs-common.h", "char.h", "fec.h")),
        "system/extras/libfec/Android.bp", "system/extras/libfec/NOTICE",
        "external/avb/Android.bp", "external/avb/LICENSE", "system/extras/libfec/include/fec/io.h"}
    need(required <= files.keys(), "incomplete FEC source tree: " + str(sorted(required - files.keys())))
    for rel in CODEC:
        need(b"GNU Lesser General Public License" in (folder / "source" / rel).read_bytes(),
             "codec license changed: " + rel)
    # Record build-time inputs separately from supplemental pinned headers.
    captured = {}
    for key, value in plan["InputSHA256"].items():
        if key.startswith(prefix) and key[len(prefix):] in files:
            rel = key[len(prefix):]
            need(files[rel]["sha256"] == value, "FEC captured input mismatch: " + rel)
            captured[rel] = value
    producers = {key: action for action in plan["Actions"] for key in action["Outputs"] or []}
    todo, seen, units, static = [item["BuildOutput"]], set(), set(), {}
    while todo:
        key = todo.pop()
        if key in seen or (key.endswith(".so") and key != item["BuildOutput"]):
            continue
        seen.add(key)
        action = producers.get(key)
        if not action:
            continue
        src = action.get("CompileSource") or ""
        if src.startswith(prefix) and src[len(prefix):].startswith(PREFIXES):
            rel = src[len(prefix):]
            need(rel in captured, "missing FEC compile input: " + rel)
            units.add(rel)
        if key.endswith(".a"):
            static[key] = outputs.get(key)
        todo.extend(action["Inputs"] or [])
    need(CODEC | WRAPPER <= units, "incomplete libfec compile route: " +
         ",".join(sorted((CODEC | WRAPPER) - units)))
    need(any(x.startswith("external/avb/libavb/") for x in units), "libavb route missing")
    return dict(schema="treeforge.ss.fec-source.v1", provider=provider, library=LIB,
                library_sha256=item["SHA256"], needed=item["Needed"], source_files=files,
                captured_inputs=captured, compile_routes=sorted(units), archive_digests=static,
                link_action=producers[item["BuildOutput"]], profile=PROFILE,
                interpreter_profile=manifest["InterpreterProfile"],
                launcher_sha256=digest(ss / "ss.sh"), relink_verified=False,
                policy_clearance=False, release_eligible=False)


def relink_review(dest, kit):
    import hashlib
    import os
    from fec_rebuild import verify_export
    from ss_runtime_check import verify

    # Require an explicit pair. Never select the newest local build.
    pair = [os.environ.get("TREEFORGE_FEC_" + key) for key in ("BASELINE", "MODIFIED")]
    if pair == [None, None]:
        return None
    need(all(pair), "supply both FEC export directories")
    root = Path(__file__).resolve().parent.parent / "out"
    decoder = "external/fec/decode_rs_char.c"
    body = (dest / "source" / decoder).read_bytes()
    token = b"return retval;"
    marker = b"TREEFORGE_FEC_RELINK_TEST"
    need(body.count(token) == 1 and marker not in body, "unexpected FEC decoder")
    replacement = b'asm volatile("" : : "r"("' + marker + b'"));\n  return retval;'
    modified = hashlib.sha256(body.replace(token, replacement)).hexdigest()
    results = {}
    for label, raw in zip(("baseline", "modified"), pair):
        path = Path(raw)
        need(path.is_absolute() and path.resolve(strict=True) == path and root in path.parents,
             "FEC export must be an absolute unlinked directory under Toolchain out")
        rt = path / "runtime"
        need(rt.resolve(strict=True) == rt, "linked FEC runtime")
        changed = {decoder: modified} if label == "modified" else {}
        closure = verify(rt, "fastbootd", "native")
        evidence = rt / "evidence.json"
        manifest = rt / "manifest.json"
        actual = verify_export(rt, kit, changed)
        data = (rt / LIB).read_bytes()
        need((marker in data) == bool(changed) and hashlib.sha256(data).hexdigest() == actual
             and digest(evidence) == closure["evidence"]["sha256"]
             and digest(manifest) == closure["manifest_sha256"], "FEC marker or evidence mismatch")
        results[label] = dict(library_sha256=actual, manifest_sha256=closure["manifest_sha256"],
                              evidence_sha256=closure["evidence"]["sha256"], marker_present=bool(changed),
                              decoder_sha256=changed.get(decoder, kit["captured_inputs"][decoder]))
    return dict(schema="treeforge.ss.fec-relink.v1", target="native Recovery fastbootd",
                scope="shared library and recorded compile routes only", exports=results,
                marker=marker.decode(), modification=replacement.decode(), policy_clearance=False)


def package_kit(work, package, name, doc, distribution, put, write):
    kit = doc.get("fec_source")
    hits = distribution["fec_symbol_hits"]
    if not kit:
        need(name not in TARGETS and not hits, "uncovered FEC symbols: " + name)
        return None
    path = "rootfs/system/" + LIB
    need(name in TARGETS and kit["provider"] == name and set(hits) == {path} and
         digest(package / "payload" / path) == kit["library_sha256"], "FEC payload mismatch")
    dest = package / "ss/fec-source"
    for rel, record in kit["source_files"].items():
        need(not Path(rel).is_absolute() and ".." not in Path(rel).parts, "unsafe FEC copy")
        put(work / "fec-review" / name / "source" / rel, dest / "source" / rel)
        need(digest(dest / "source" / rel) == record["sha256"], "archived FEC source drift")
    for leaf in ("fec_rebuild.py", "FEC-REBUILD.md"):
        put(Path(__file__).resolve().parent / leaf, dest / leaf)
    kit.update(defined_symbols=hits[path], runtime_manifest_sha256=doc["manifest_sha256"],
               evidence_sha256=doc["evidence_sha256"], instructions_sha256=digest(dest / "FEC-REBUILD.md"),
               helper_sha256=digest(dest / "fec_rebuild.py"))
    proof = relink_review(dest, kit)
    kit.update(relink_review=proof, relink_verified=bool(proof))
    result = write(dest / "kit.json", kit)
    print(f"SS_FEC_SOURCE={name} FILES={len(kit['source_files'])} UNITS={len(kit['compile_routes'])} "
          f"PAYLOAD_MATCH=YES RELINK={'VERIFIED' if proof else 'NOT_TESTED'}")
    return dict(sha256=result, library_sha256=kit["library_sha256"], relink_verified=bool(proof),
                relink_review=proof)
