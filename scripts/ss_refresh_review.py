"""Refresh review inputs for a pinned SS preview and qualify the new local index."""
import fcntl
import os
from pathlib import Path
import re
import subprocess
import tempfile

from ss_migration_review import check, digest, read, regular
from ss_finish_candidates import finish


def refresh(root, key, pin):
    check(re.fullmatch("[0-9a-f]{32}", key) and re.fullmatch("[0-9a-f]{64}", pin),
          "expected candidate ID and index SHA256")
    base = root / "out/ss-package-preview" / key
    index = read(base / "candidate-index.json", pin)
    rows = {x["provider"]: x for x in index["providers"]}
    check(len(rows) == len(index["providers"]) == 23 and not index["excluded"], "incomplete preview")
    name = "aosp-fastbootd"
    report = read(base / "consumer-review" / (name + ".json"), rows[name]["review_sha256"])
    kit = read(base / "fec-review" / name / "kit.json", report["fec_source"]["sha256"])
    baseline = base / "reference/runtime/fastbootd/payload"
    doc = read(baseline / "runtime/manifest.json", kit["runtime_manifest_sha256"])
    check(doc["Version"] == 3 and digest(baseline / "runtime/evidence.json") == kit["evidence_sha256"],
          "expected retained production fastbootd evidence")
    ss = Path(os.environ.get("TREEFORGE_SS_ROOT") or root.parent / "soong_silencer_v2").resolve(strict=True)
    sources = ss / "sources"
    check(sources.resolve(strict=True) == sources and digest(ss / "ss.sh") == kit["launcher_sha256"],
          "SS workspace or launcher drift")
    decoder = "external/fec/decode_rs_char.c"
    original = regular(sources / "aosp" / decoder)
    check(digest(original) == kit["captured_inputs"][decoder], "FEC baseline input drift")
    data = original.read_bytes()
    token = b"return retval;"
    check(data.count(token) == 1 and b"TREEFORGE_FEC_RELINK_TEST" not in data, "unexpected decoder")
    replacement = b'asm volatile("" : : "r"("TREEFORGE_FEC_RELINK_TEST"));\n  return retval;'
    scratch = Path(tempfile.mkdtemp(dir=root / "out", prefix="ss-review-inputs-"))
    modified = scratch / "modified"
    cache = scratch / "cache"
    modified.mkdir(mode=0o700)
    cache.mkdir()
    overlay = scratch / "decode_rs_char.c"
    overlay.write_bytes(data.replace(token, replacement))
    smoke = ss.parent / "soong_silencer_toolchain/.smoke"
    check(smoke.is_dir() and smoke.resolve() == smoke, "missing pinned toolchain smoke directory")
    print("SS_REVIEW_INPUTS=" + str(scratch), flush=True)
    # The original SS tree is read-only. Only the child sees the modified decoder.
    fd = os.open(sources, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        subprocess.run(["bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev",
                        "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", smoke,
                        "--bind", cache, cache, "--bind", modified, modified,
                        "--setenv", "XDG_CACHE_HOME", cache, "--setenv", "GOCACHE", cache / "go",
                        "--ro-bind", overlay, original, "--chdir", ss, "sh", "ss.sh", "build",
                        "--standalone", "--arch", "arm64", "--api", "35", "--native-product", kit["profile"],
                        "--export-runtime", modified, "--export-strip", "production",
                        "--runtime-evidence", "fastbootd"], check=True)
        check(original.read_bytes() == data, "FEC source drift")
    finally:
        os.close(fd)
    receipts = list(cache.rglob("ssaidl_android_hardware_boot_V1_ndk_archive.json"))
    check(len(receipts) == 1, "expected one fresh boot AIDL receipt in " + str(cache))
    env = dict(os.environ, TREEFORGE_FEC_BASELINE=str(baseline), TREEFORGE_FEC_MODIFIED=str(modified),
               TREEFORGE_SS_AIDL_CACHE=str(regular(receipts[0]).parent))
    command = [root / "scripts/release", "--ss-candidates", "--review-evidence"]
    runs = []
    with subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE, text=True) as child:
        for line in child.stdout:
            print(line, end="", flush=True)
            if line.startswith("SS_PACKAGE_INPUTS=PASS ") and " OUTPUT=" in line:
                runs.append(Path(line.split(" OUTPUT=", 1)[1].split(" RELEASE_ELIGIBLE=", 1)[0].strip()))
        check(child.wait() == 0, "reviewed candidate packaging failed")
    check(len(runs) == 1 and runs[0].parent == base.parent and runs[0] != base and
          re.fullmatch("[0-9a-f]{32}", runs[0].name), "unexpected reviewed preview")
    updated = runs[0] / "candidate-index.json"
    new_pin = digest(updated)
    fresh = read(updated, new_pin)
    check(len(fresh["providers"]) == 23 and {x["provider"] for x in fresh["providers"]} == set(rows),
          "reviewed provider set changed")
    # Evidence and commit metadata can change, not runtime payloads.
    for item in fresh["providers"]:
        provider = item["provider"]
        leaf = Path("consumer-review") / (provider + ".json")
        old = read(base / leaf, rows[provider]["review_sha256"])
        new = read(runs[0] / leaf, item["review_sha256"])
        for field in ("executables", "runtime_files"):
            check(old[field] == new[field], "payload changed: " + provider + "/" + field)
    print("SS_REVIEWED_RUN=" + runs[0].name + " INDEX_SHA256=" + new_pin, flush=True)
    finish(root, runs[0].name, new_pin)
