"""SS capability audit. Never install, package, or alter the shared source tree."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def inventory(root):
    matrix = root / "manifests/android-15.0.0_r36/tool-build-matrix.json"
    groups = {"host": set(), "runtime": {"adbd.treeforge_bootstrap", "linker.recovery",
                                         "adbd.treeforge_recovery_diagnostics"}}
    for row in json.loads(matrix.read_bytes())["tools"].values():
        names = row.get("treeforge_modules") or [row["treeforge_module"]]
        groups[row["class"]].update(names)
    if not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", n)
               for names in groups.values() for n in names):
        raise SystemExit("Unsafe tool matrix entry")
    return groups


def inspect(path, machine):
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or linked export")
    with path.open("rb") as src:
        header = src.read(64)
        if (len(header) != 64 or header[:6] != b"\x7fELF\x02\x01"
                or int.from_bytes(header[16:18], "little") not in (2, 3)
                or int.from_bytes(header[18:20], "little") != machine):
            raise ValueError("not an expected executable ELF")
        digest = hashlib.sha256(header)
        for chunk in iter(lambda: src.read(1048576), b""):
            digest.update(chunk)
        return digest.hexdigest()


DIAG = "adbd.treeforge_recovery_diagnostics"
ALIAS = "adbd.treeforge_toolchain_diagnostics"
ADB = {DIAG, "adbd.treeforge_bootstrap", "adbd.treeforge_recovery"}
VABC = {"treeforge-vabc-coordinator"}
NATIVE = {"fastbootd", "snapuserd_ramdisk", "linker.recovery", "adbd_system_api_recovery"}
BUILD_ONLY = {"linker.recovery", "adbd_system_api_recovery"}


def project_bp(source, required, variables):
    # Retain whole declarations, including target-specific flags and defaults.
    selected = []
    for var in variables:
        matches = re.findall(r"^" + var + r" = \[.*?^\]$", source, re.M | re.S)
        if len(matches) != 1:
            raise ValueError("ambiguous Blueprint variable: " + var)
        selected.extend(matches)
    pending = set(required)
    for block in re.findall(r"^\w+ \{.*?^\}$", source, re.M | re.S):
        if block.startswith("soong_config_module_type_import ") and "library_linking_strategy_cc_defaults" in block:
            selected.append(block)
        match = re.search(r'^    name: "([^"]+)",', block, re.M)
        if match and match[1] in required:
            if match[1] not in pending:
                raise ValueError("duplicate module: " + match[1])
            pending.remove(match[1])
            selected.append(block)
    if pending:
        raise ValueError("missing declarations: " + ",".join(sorted(pending)))
    return "\n\n".join(selected) + "\n"


STAGE_PATCHES = {
    "adb": ("treeforge-host-adb-identity", "treeforge-recovery-standalone-adbd",
            "treeforge-bootstrap-early-userspace-adbd"),
    "vabc": ("treeforge-vabc-recovery",),
}


def stage(root, sources, work, family, names):
    adb = family == "adb"
    src = sources / "aosp" / ("packages/modules/adb" if adb else "system/core/fs_mgr/libsnapshot")
    if src.resolve(strict=True) != src:
        raise ValueError("linked platform package")
    def ignore(folder, entries):
        return [n for n in entries if n.startswith(".") or (Path(folder) / n).is_symlink()
                or (n == "Android.bp" and Path(folder) != src)]
    shutil.copytree(src, work, dirs_exist_ok=True, ignore=ignore)
    for name in STAGE_PATCHES[family]:
        delta = (root / "tools" / family / "patches" / (name + ".patch")).read_bytes()
        for path in re.findall(rb"^(?:---|\+\+\+) (\S+)", delta, re.M):
            if path != b"/dev/null" and not re.fullmatch(rb"[ab]/(?:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*", path):
                raise ValueError("unexpected delta path: " + name)
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch",
                        "-p1" if adb else "-p3"], input=delta, cwd=work, check=True)
        print("SS_PATCH=PASS NAME=" + name + " SHA256=" + hashlib.sha256(delta).hexdigest(), flush=True)
    bp = work / "Android.bp"
    source = bp.read_text()
    if names == {"inspect_cow.treeforge"}:
        block = project_bp(source, names, [])
        if ('"libsnapshot_cow/inspect_cow.cpp"' not in block or
                'static_executable: true' not in block):
            raise ValueError("unexpected custom inspect_cow recipe")
        bp.unlink()  # --host-source consumes only the translation unit.
        return
    if adb:
        modules = {"adb_defaults", "adbd_defaults", "libadbd_binary_dependencies"}
        variables = ["tidy_errors"]
        if names - {DIAG}:
            modules.update({"adbd_binary_defaults", "host_adbd_supported"})
            modules.update(names - {DIAG})
        if "adbd.treeforge_bootstrap" in names:
            modules.update({"libadbd_core.treeforge_bootstrap", "libadbd_services.treeforge_bootstrap"})
            variables.extend(["libadb_srcs", "libadb_linux_srcs", "libadb_posix_srcs"])
        selected = project_bp(source, modules, variables)
        if DIAG in names:
            # Device Toolchain already uses the original name for a different source.
            recipe = (root / "scripts/build").read_text()
            block = recipe.split("// BEGIN TREEFORGE RECOVERY DIAGNOSTICS BUILD-ONLY MODULE\n", 1)[1]
            block = block.split("// END TREEFORGE RECOVERY DIAGNOSTICS BUILD-ONLY MODULE", 1)[0]
            selected += project_bp(block, {DIAG}, []).replace('name: "' + DIAG + '"', 'name: "' + ALIAS + '"')
            shutil.copyfile(root / "tools/adb/recovery-diagnostics.cpp", work / "treeforge_recovery_adb_diagnostics.cpp")
            print("SS_PROBE_ALIAS=" + DIAG + " AS=" + ALIAS, flush=True)
    else:
        selected = project_bp(source, {"libsnapshot_defaults", "libsnapshot_cow_defaults",
                                       "libsnapshot_sources", "libsnapshot_headers",
                                       "libsnapshot_treeforge_recovery", "treeforge-vabc-coordinator"}, [])
    bp.write_text(selected)


def snapshot(folder):
    pins = {}
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise ValueError("linked staged input")
        if path.is_file():
            pins[path.relative_to(folder)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return pins


def custom(root, ss, family, names, results):
    if not names:
        return
    sources = ss / "sources"
    with tempfile.TemporaryDirectory(prefix="tf_ss_" + family + "_", dir=sources) as tmp:
        work = Path(tmp)
        try:
            stage(root, sources, work, family, names)
            pins = snapshot(work)
        except (OSError, ValueError, IndexError, subprocess.CalledProcessError) as error:
            print(f"SS_STAGE_BLOCKED={family} REASON={error}", flush=True)
            for name in names:
                results["runtime:" + name] = "STAGE_BLOCKED"
            return
        print(f"SS_STAGE=PASS FAMILY={family} FILES={len(pins)}", flush=True)
        retry = probe(ss, "runtime", sorted(names), results, restage_on_failure=True)
        if snapshot(work) != pins:
            raise SystemExit("SS staged source drift: " + family)
    # Remove the shared Blueprint before indexing any single-target retry.
    if retry:
        for name in sorted(names):
            custom(root, ss, family, {name}, results)


def check_static_cow(path):
    report = subprocess.run(["readelf", "-W", "-l", "-d", str(path)],
                            env={**os.environ, "LC_ALL": "C"},
                            capture_output=True, text=True)
    if report.returncode or "Program Headers:" not in report.stdout:
        raise ValueError("cannot inspect host program headers")
    dynamic = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", report.stdout)
    interp = bool(re.search(r"(?m)^\s*INTERP\s", report.stdout))
    print(f"SS_HOST_COW_ELF=PASS INTERP={interp} NEEDED={','.join(dynamic) or 'none'}", flush=True)
    if interp or dynamic:
        raise ValueError("custom inspect_cow requires a static executable")
    print("SS_HOST_COW_STATIC=PASS", flush=True)


HOST_ADB = "adb.treeforge"
ADB_FILES = ("packages/modules/adb/adb.cpp", "packages/modules/adb/client/commandline.cpp")


def stage_host_adb(root, sources, work):
    files = []
    for rel in ADB_FILES:
        src = sources / "aosp" / rel
        if src.resolve(strict=True) != src or not src.is_file():
            raise ValueError("invalid host ADB source: " + rel)
        dst = work / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        files.append(dict(Path=rel, OriginalSHA256=hashlib.sha256(dst.read_bytes()).hexdigest()))
    delta = (root / "tools/adb/patches/treeforge-host-adb-identity.patch").read_bytes()
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch", "-p1"],
                   input=delta, cwd=work / "packages/modules/adb", check=True)
    for item in files:
        item["SHA256"] = hashlib.sha256((work / item["Path"]).read_bytes()).hexdigest()
        if item["SHA256"] == item["OriginalSHA256"]:
            raise ValueError("unchanged TreeForge ADB input")
    spec = work / "variant.json"
    spec.write_text(json.dumps(dict(Name=HOST_ADB, Base="adb", Files=files), sort_keys=True))
    return spec


def check_host_adb(path):
    data = path.read_bytes()
    if not os.access(path, os.X_OK) or any(token not in data for token in
            (b"treeforge_host_identity", b"treeforge-info", b"Variant: treeforge")):
        raise ValueError("missing TreeForge host ADB client/server identity")
    print("SS_HOST_ADB_IDENTITY=PASS CLIENT=YES SERVER=YES", flush=True)


def host_probe(root, ss, name, results):
    if name not in {"adb", "inspect_cow.treeforge"}:
        return probe(ss, "host", [name], results)
    with tempfile.TemporaryDirectory(prefix="tf_host_", dir=ss / "sources") as tmp:
        work = Path(tmp)
        try:
            if name == "adb":
                spec = stage_host_adb(root, ss / "sources", work)
                pins = snapshot(work)
                probe(ss, "host", [name], results, spec)
                if snapshot(work) != pins:
                    raise ValueError("host ADB stage drift")
                return
            # The saved variant names the original inspect_cow translation unit.
            # Apply the owned delta privately and check that contract before export.
            stage(root, ss / "sources", work, "vabc", {name})
            cpp = work / "libsnapshot_cow/inspect_cow.cpp"
            pins = snapshot(work)
            print("SS_HOST_COW=SOURCE_PROBE STATIC_LINK_REQUIRED=YES", flush=True)
            probe(ss, "host", [name], results, cpp)
            if snapshot(work) != pins:
                raise ValueError("host stage drift")
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            results["host:" + name] = "STAGE_BLOCKED"
            print(f"SS_HOST_STAGE_BLOCKED={name} REASON={error}", flush=True)


def probe(ss, kind, names, results, host_source=None, *, restage_on_failure=False):
    host = kind == "host"
    print("SS_BATCH=" + kind + " TARGETS=" + ",".join(names), flush=True)
    with tempfile.TemporaryDirectory(prefix="tf-ss-tools-") as tmp:
        out = Path(tmp).resolve()
        targets = [ALIAS if n == DIAG else HOST_ADB if host and n == "adb" else n for n in names]
        if HOST_ADB in targets and host_source is None:
            raise ValueError("host ADB requires the TreeForge overlay")
        build_only = names[0] in BUILD_ONLY
        if host:
            flags = ["--host", "--export-host", str(out)]
            if host_source is not None:
                flags += ["--host-source", str(host_source)]
        else:
            flags = ["--standalone", "--arch", "arm64", "--api", "35"]
            if names[0] in NATIVE:
                flags.extend(["--native-product", "aosp_tangorpro-bp1a-userdebug"])
            if not build_only:
                flags.extend(["--export-bin", str(out), "--export-strip", "production"])
        rc = subprocess.run(["sh", "ss.sh", "build", *flags, *targets], cwd=ss).returncode
        if rc < 0 or rc in (130, 143):
            raise SystemExit("SS audit interrupted")
        if rc and len(names) > 1:
            if restage_on_failure:
                return True
            mid = len(names) // 2
            probe(ss, kind, names[:mid], results)
            probe(ss, kind, names[mid:], results)
            return
        if not rc and build_only:
            results[kind + ":" + names[0]] = "BUILD_ONLY"
            print("SS_BUILD_ONLY=PASS TARGET=" + names[0] + " EXPORT=NO", flush=True)
            return
        if not host and not rc and {f.name for f in out.iterdir()} != set(targets):
            raise SystemExit("Unexpected SS runtime export set")
        for name in names:
            key = kind + ":" + name
            if rc:
                results[key] = "BLOCKED"
                print(f"SS_TARGET={key} BLOCKED RC={rc}", flush=True)
                continue
            try:
                path = out / "host/linux-x86/bin" / (HOST_ADB if name == "adb" else name) if host else out / (ALIAS if name == DIAG else name)
                if host and name in {"avbtool", "mkbootimg", "unpack_bootimg"}:
                    if path.is_symlink() or not os.access(path, os.X_OK) or not path.read_bytes().startswith(b"#!/usr/bin/python3"):
                        raise ValueError("invalid Python launcher")
                    results[key] = "PYTHON"
                    print(f"SS_TARGET={key} PYTHON=PASS SHA256={hashlib.sha256(path.read_bytes()).hexdigest()}", flush=True)
                    continue
                digest = inspect(path, 62 if host else 183)
                if host and name == "adb":
                    check_host_adb(path)
                if host and name == "inspect_cow.treeforge":
                    check_static_cow(path)
            except (OSError, ValueError) as exc:
                results[key] = "INVALID_EXPORT"
                print(f"SS_TARGET={key} INVALID_EXPORT {exc}", flush=True)
            else:
                results[key] = "ELF"
                print(f"SS_TARGET={key} ELF=PASS SHA256={digest}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("group", nargs="?", default="all", choices=("host", "runtime", "all"))
    parser.add_argument("modules", nargs="*")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    groups = inventory(root)
    if args.group != "all":
        groups = {args.group: groups[args.group]}
    wanted = set(args.modules)
    unknown = wanted - set.union(*groups.values())
    if unknown:
        parser.error("unknown modules: " + ", ".join(sorted(unknown)))
    ss = Path(os.environ.get("TREEFORGE_SS_ROOT") or root.parent / "soong_silencer_v2").resolve(strict=True)
    sources = ss / "sources"
    if not (ss / "ss.sh").is_file() or not (sources / "aosp").is_dir():
        parser.error("invalid SS checkout")
    print("SS_SCOPE=PROBE HOST=TREEFORGE_VARIANTS RUNTIME=ISOLATED PROVIDER_UPDATE=NO DEVICE_WRITES=NO", flush=True)
    results = {}
    fd = os.open(sources, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        for kind, modules in groups.items():
            names = sorted(modules & wanted if wanted else modules)
            if kind == "host":
                # SS --host currently accepts exactly one root per invocation.
                for name in names:
                    host_probe(root, ss, name, results)
            elif names:
                requested = set(names)
                if requested - ADB - VABC - NATIVE:
                    parser.error("unclassified runtime module")
                for name in sorted(requested & NATIVE):
                    probe(ss, kind, [name], results)
                custom(root, ss, "adb", requested & ADB, results)
                custom(root, ss, "vabc", requested & VABC, results)
    finally:
        os.close(fd)
    blocked = [key for key, status in results.items() if status not in {"ELF", "PYTHON", "BUILD_ONLY"}]
    counts = list(results.values())
    print(f"SS_TOOLCHAIN_ELF={counts.count('ELF')}/{len(results)} PYTHON={counts.count('PYTHON')} BUILD_ONLY={counts.count('BUILD_ONLY')} PROVIDERS_QUALIFIED=NO")
    if blocked:
        print("SS_BLOCKED=" + ",".join(blocked))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
