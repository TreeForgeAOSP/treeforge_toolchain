"""Rebuild libfec via native Recovery fastbootd in a user-supplied SS workspace."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(ok, reason):
    if not ok:
        raise SystemExit(reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ss", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--modified", action="store_true", help="allow edits to codec C sources in the SS workspace")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    kit = json.loads((here / "kit.json").read_bytes())
    ss = args.ss.resolve(strict=True)
    platform = ss / "sources/aosp"
    check(sha(ss / "ss.sh") == kit["launcher_sha256"], "SS launcher differs")
    check(kit["profile"] == "aosp_tangorpro-bp1a-userdebug", "unexpected product")
    changed = {}
    allowed = {"external/fec/" + n + "_rs_char.c" for n in ("decode", "encode", "init")}
    for rel, row in kit["source_files"].items():
        check(not Path(rel).is_absolute() and ".." not in Path(rel).parts, "unsafe source path")
        local, src = here / "source" / rel, platform / rel
        check(local.resolve(strict=True) == local and sha(local) == row["sha256"], "kit changed: " + rel)
        check(src.resolve(strict=True) == src and src.is_file(), "invalid workspace file: " + rel)
        actual = sha(src)
        if actual != row["sha256"]:
            check(args.modified and rel in allowed, "unexpected source change: " + rel)
            changed[rel] = actual
    check(bool(changed) == args.modified, "modified test needs a changed codec source")
    out = args.output.resolve()
    check(not out.exists() and out.parent.is_dir() and not out.is_relative_to(ss),
          "choose a fresh output outside the SS checkout")
    out.mkdir(mode=0o700)
    subprocess.run(["sh", "ss.sh", "build", "--standalone", "--arch", "arm64", "--api", "35",
                    "--native-product", kit["profile"], "--export-runtime", str(out),
                    "--export-strip", "production", "--runtime-evidence", "fastbootd"], cwd=ss, check=True)
    verify_export(out / "runtime", kit, changed)


def verify_export(rt, kit, changed):
    manifest = rt / "manifest.json"
    doc = json.loads(manifest.read_bytes())
    proof = json.loads((rt / "evidence.json").read_bytes())
    check(doc["Target"] == "fastbootd" and doc["Arch"] == "arm64" and doc["API"] == 35 and
          doc["Image"] == "recovery" and doc["Selection"] == "native" and
          doc["InterpreterProfile"] == kit["interpreter_profile"] and proof["ManifestSHA256"] == sha(manifest), "wrong build evidence")
    items = [x for x in doc["Artifacts"] if x["Path"] == "lib64/libfec.so"]
    check(len(items) == 1 and items[0]["SONAME"] == "libfec.so", "missing libfec")
    item = items[0]
    actual = sha(rt / item["Path"])
    plans = [x for x in proof["Plans"] if x["Role"] == "executable"]
    receipt = item["Distribution"]
    check(doc["Version"] == 3 and proof["Version"] == 2 and len(plans) == 1
          and [r for r in proof["Distribution"] if r["Path"] == item["Path"]] == [receipt]
          and receipt["BuildOutput"] == item["BuildOutput"]
          and actual == item["SHA256"] == receipt["PostStripSHA256"]
          and receipt["PreStripSHA256"] == plans[0]["OutputSHA256"][item["BuildOutput"]],
          "unbound libfec output")
    plan = plans[0]
    producers = {}
    for action in plan["Actions"]:
        for key in action["Outputs"] or []:
            check(key not in producers, "ambiguous action output: " + key)
            producers[key] = action
    todo, seen, compiled = [item["BuildOutput"]], set(), set()
    while todo:
        key = todo.pop()
        if key in seen or (key != item["BuildOutput"] and key.endswith(".so")):
            continue
        seen.add(key)
        action = producers.get(key)
        if action:
            compiled.add(action.get("CompileSource"))
            todo.extend(action["Inputs"] or [])
    for rel in kit["compile_routes"]:
        keys = [k for k in compiled if k and (k == rel or k.endswith("/" + rel))]
        check(len(keys) == 1 and plan["InputSHA256"][keys[0]] ==
              changed.get(rel, kit["captured_inputs"][rel]), "compile evidence drift: " + rel)
    print("LIBFEC_SHA256=" + actual)
    if changed:
        check(actual != kit["library_sha256"], "changed source did not change the linked library")
        print("MODIFIED_LIBFEC=DIFFERENT COMPILE_INPUTS=VERIFIED")
    else:
        check(actual == kit["library_sha256"], "baseline bytes differ from candidate")
        print("BASELINE_LIBFEC=MATCH COMPILE_INPUTS=VERIFIED")
    return actual


if __name__ == "__main__":
    main()
