"""SS capability audit. Never install, package, or alter the shared source tree."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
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


def probe(ss, kind, names, results):
    host = kind == "host"
    print("SS_BATCH=" + kind + " TARGETS=" + ",".join(names), flush=True)
    with tempfile.TemporaryDirectory(prefix="tf-ss-tools-") as tmp:
        out = Path(tmp).resolve()
        flags = (["--host", "--export-host"] if host else
                 ["--standalone", "--arch", "arm64", "--api", "35", "--export-bin"])
        rc = subprocess.run(["sh", "ss.sh", "build", *flags, str(out), *names], cwd=ss).returncode
        if rc < 0 or rc in (130, 143):
            raise SystemExit("SS audit interrupted")
        if rc and len(names) > 1:
            mid = len(names) // 2
            probe(ss, kind, names[:mid], results)
            probe(ss, kind, names[mid:], results)
            return
        if not host and not rc and {f.name for f in out.iterdir()} != set(names):
            raise SystemExit("Unexpected SS runtime export set")
        for name in names:
            key = kind + ":" + name
            if rc:
                results[key] = "BLOCKED"
                print(f"SS_TARGET={key} BLOCKED RC={rc}", flush=True)
                continue
            try:
                path = out / "host/linux-x86/bin" / name if host else out / name
                digest = inspect(path, 62 if host else 183)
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
    print("SS_SCOPE=CATALOG_PROBE TREEFORGE_PATCHES=NOT_APPLIED PROVIDER_UPDATE=NO DEVICE_WRITES=NO", flush=True)
    results = {}
    fd = os.open(sources, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        for kind, modules in groups.items():
            names = sorted(modules & wanted if wanted else modules)
            if kind == "host":
                # SS --host currently accepts exactly one root per invocation.
                for name in names:
                    probe(ss, kind, [name], results)
            elif names:
                probe(ss, kind, names, results)
    finally:
        os.close(fd)
    blocked = [key for key, status in results.items() if status != "ELF"]
    print(f"SS_TOOLCHAIN_ELF={len(results)-len(blocked)}/{len(results)} PROVIDERS_QUALIFIED=NO")
    if blocked:
        print("SS_BLOCKED=" + ",".join(blocked))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
