"""Read-only comparison of live Android files to retained local builds."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

WORK = Path(__file__).resolve().parents[2]
BINS = {
    "rootd": "treeforge-rootd su treeforge-root-exec treeforge-update-authorizer treeforge-dlkm-mapping-probe",
    "managerd": "treeforge-managerd treeforge-stage-mount",
    "transactiond": "treeforge-transactiond treeforge-update-v1",
    "updated": "treeforge-updated",
    "reconstructd": "treeforge-reconstructd debugfs e2fsck resize2fs zstd",
}
TOOLS = ("vkb", "debugfs", "e2fsck", "resize2fs", "treeforge_avb_hashtree_arm64", "treeforge_fec_arm64", "lplayout")


def digest(path):
    d = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(1048576), b""):
            d.update(part)
    return d.hexdigest()


def current(component):
    layout = {"updated": "android-runtime-development-provider", "reconstructd": "ss-development-provider",
              "manager": "development-artifact"}.get(component, "development-provider")
    base = WORK / ("treeforge_" + component) / "out" / layout
    run = (base / "current").resolve(strict=True)
    if run.parent != base / "runs":
        raise ValueError("unexpected current provider")
    print(f"LOCAL={component} RUN={run.name}")
    return run


def expected(run, name):
    data = (run / "SHA256SUMS").read_text().splitlines()
    matches = [row.split()[0] for row in data if row.split()[1:] == [name]]
    if len(matches) != 1 or (run / name).is_symlink() or digest(run / name) != matches[0]:
        raise ValueError("invalid local checksum: " + name)
    return matches[0]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--serial", required=True)
    p.add_argument("--adb", default="adb")
    args = p.parse_args()
    adb = [args.adb, "-s", args.serial]
    def call(*cmd):
        return subprocess.run([*adb, *cmd], capture_output=True, text=True, timeout=90, check=True).stdout.strip()
    if call("get-state") != "device" or call("shell", "getprop", "sys.boot_completed") != "1":
        raise SystemExit("Android is not ready")
    boot = call("shell", "cat", "/proc/sys/kernel/random/boot_id")
    if not boot:
        raise SystemExit("No boot identity")
    print("READ_ONLY=YES SLOT=" + call("shell", "getprop", "ro.boot.slot_suffix"))
    issues = []
    def compare(label, wanted, actual):
        status = "MATCH" if actual == wanted else "DIFFERS"
        if status != "MATCH":
            issues.append(label)
        print(f"{label}={status} LOCAL={wanted} LIVE={actual}")
    def unavailable(label, error):
        issues.append(label)
        detail = str(getattr(error, "stderr", "") or error).lower()
        reason = ("DENIED" if "permission denied" in detail else
                  "MISSING" if "no such file" in detail else type(error).__name__)
        print(f"{label}=UNVERIFIED REASON={reason}")
    errors = (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile)
    for component, files in BINS.items():
        try:
            run = current(component)
            if component == "reconstructd":
                if json.loads((run / "development-provider.json").read_bytes())["source_authority"] != "soong_silencer":
                    raise ValueError("wrong Reconstructd backend")
            if component == "updated" and json.loads((run / "candidate.json").read_bytes())["backend"] != "ss":
                raise ValueError("wrong Updated backend")
        except errors as error:
            unavailable(component, error)
            continue
        for name in files.split():
            try:
                wanted = expected(run, name)
                path = "/system_ext/bin/" + name
                row = call("shell", "sha256sum", path).split()
                if len(row) != 2 or row[1] != path or not re.fullmatch("[0-9a-f]{64}", row[0]):
                    raise ValueError("invalid device readback")
                compare(name, wanted, row[0])
            except errors as error:
                if (name == "treeforge-update-authorizer" and isinstance(error, subprocess.CalledProcessError)
                        and "no such file" in (error.stderr or "").lower()):
                    try:
                        expected(run, "provider.json")
                        meta = json.loads((run / "provider.json").read_bytes())
                        declarations = [row for row in meta.get("development_only_components", [])
                                        if row.get("binary") == name]
                        if (len(declarations) == 1 and declarations[0].get("active") is False
                                and declarations[0].get("install_path") == path):
                            print(f"{name}=ABSENT_INACTIVE DEVELOPMENT_ONLY=YES")
                            continue
                    except errors as exc:
                        unavailable(name, exc)
                        continue
                unavailable(name, error)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "base.apk"
            paths = call("shell", "pm", "path", "com.treeforge.manager").splitlines()
            base, = [x[8:] for x in paths if x.startswith("package:") and x.endswith("/base.apk")]
            if not base.startswith("/data/app/"):
                raise ValueError("unexpected APK path")
            call("pull", base, str(apk))
            compare("Manager", expected(current("manager"), "TreeForgeManager.apk"), digest(apk))
            with zipfile.ZipFile(apk) as archive:
                for tool in TOOLS:
                    try:
                        home = WORK / "treeforge_device_toolchain/out/development" / tool / "android-arm64"
                        run = (home / "current").resolve(strict=True)
                        meta = json.loads((run / "provider.json").read_bytes())
                        pin = digest(run / "artifacts" / tool)
                        if (run.parent != home / "runs" or meta["component"] != tool or meta["build_backend"] != "ss"
                                or meta["artifact"]["sha256"] != pin):
                            raise ValueError("provider drift")
                        member = ("assets/treeforge-local-lplayout/development/lplayout" if tool == "lplayout"
                                  else "lib/arm64-v8a/libtreeforge_" + tool + ".so")
                        if archive.namelist().count(member) != 1 or archive.getinfo(member).file_size > 64*1024*1024:
                            raise ValueError("invalid APK entry")
                        compare("APK_" + tool, pin, hashlib.sha256(archive.read(member)).hexdigest())
                    except errors as error:
                        unavailable("APK_" + tool, error)
            if paths != call("shell", "pm", "path", "com.treeforge.manager").splitlines():
                raise SystemExit("Manager changed during audit; discard results")
    except errors as error:
        unavailable("Manager", error)
    if boot != call("shell", "cat", "/proc/sys/kernel/random/boot_id"):
        raise SystemExit("Boot changed during audit; discard results")
    print("SS_COMPARISON_ONLY=YES DEVICE_WRITES=NO DIFFERENT_OR_UNVERIFIED=" + (",".join(issues) or "none"))
    return int(bool(issues))


if __name__ == "__main__":
    raise SystemExit(main())
