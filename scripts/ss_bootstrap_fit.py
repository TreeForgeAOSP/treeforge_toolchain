"""Measure one pinned candidate using a disposable Bootstrap checkout. No promotion."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

from ss_migration_review import check, digest, read, regular

NAME = "treeforge-bootstrap-adbd"
PARTITION = 8388608


def busybox_trial(root, tmp, tree, *, short_help, lto):
    """Build only in scratch; retain all applet and feature selections."""
    import os
    import tarfile
    from ss_probe import inspect
    from ss_static_candidates import PROVIDERS

    source = root / "out/build/treeforge/busybox/arm64"
    _, config, tarname, _, pin = PROVIDERS["treeforge-busybox"]
    archive = source / "source" / tarname
    check(digest(archive) == pin, "BusyBox source pin mismatch")
    binary = regular(tree / "system/bin/busybox")
    check(digest(binary) == digest(source / "payload/bin/busybox"), "BusyBox baseline drift")
    baseline = regular(source / config).read_text()
    setting = "CONFIG_FEATURE_VERBOSE_USAGE=y"
    check(baseline.splitlines().count(setting) == 1 and "CONFIG_SHOW_USAGE=y" in baseline.splitlines(),
          "expected verbose BusyBox usage")
    with tarfile.open(archive, "r:bz2") as tf:
        tf.extractall(tmp / "busybox-source", filter="data")
    work = tmp / "busybox-source/busybox-1.36.1"
    cfg = work / ".config"
    requested = baseline
    if short_help:
        requested = requested.replace(setting, "# CONFIG_FEATURE_VERBOSE_USAGE is not set")
    if lto:
        # Keep ordinary object code for BusyBox's archive and intermediate link steps.
        for field, flags in (("CONFIG_EXTRA_CFLAGS", "-Os -flto=4 -ffat-lto-objects"),
                             ("CONFIG_EXTRA_LDFLAGS", "-Os -flto=4")):
            old = field + '=""'
            check(requested.splitlines().count(old) == 1, "unexpected setting: " + field)
            requested = requested.replace(old, field + '="' + flags + '"')
    cfg.write_text(requested)
    cross = root / "out/toolchains/aarch64-linux-musl/bin/aarch64-linux-musl-"
    env = dict(os.environ, KCONFIG_NOTIMESTAMP="1", TZ="UTC", LC_ALL="C", LANG="C",
               SOURCE_DATE_EPOCH=regular(source / "source-date-epoch").read_text().strip())

    def make(*args):
        subprocess.run(["make", "-s", "ARCH=arm64", "CROSS_COMPILE=" + str(cross), *args],
                       cwd=work, env=env, stdin=subprocess.DEVNULL, check=True)

    def settings(text):
        return {line for line in text.splitlines() if line.startswith("CONFIG_")}

    make("oldconfig")
    make("-j" + str(min(12, os.cpu_count() or 1)))
    check(settings(cfg.read_text()) == settings(requested),
          "BusyBox trial changed settings outside the requested variant")
    result = regular(work / "busybox")
    sha = inspect(result, 183)
    info = subprocess.check_output(["readelf", "-W", "-l", "-d", result], text=True, env=env)
    check("INTERP" not in info and "(NEEDED)" not in info, "expected static BusyBox")
    print(f"BUSYBOX_LTO={lto} SHORT_HELP={short_help} OLD={binary.stat().st_size} NEW={result.stat().st_size} SHA256={sha}")
    shutil.copyfile(result, binary)
    check(digest(binary) == sha, "trial BusyBox copy drift")


def measure(root, key, pin, trial=None):
    variants = ("baseline", "dispatcher", "busybox", "both", "both-short")
    if trial == "--size-matrix":
        # Fresh interpreters keep imported Bootstrap paths private to each run.
        failed = []
        for name in variants:
            print(f"SS_SIZE_START={name}", flush=True)
            result = subprocess.run([sys.executable, "-B", __file__, str(root), key, pin, name])
            if result.returncode < 0 or result.returncode in (130, 143):
                raise SystemExit("size trial interrupted")
            if result.returncode:
                failed.append(name)
        check(not failed, "incomplete size trials: " + ", ".join(failed))
        print("SS_SIZE_MATRIX=MEASURED ONLY; NO PROMOTION OR DEVICE WRITES")
        return
    check(trial in (None, "--short-help", "--compare-dec12", *variants), "unknown fit variant")
    check(re.fullmatch("[0-9a-f]{32}", key) and re.fullmatch("[0-9a-f]{64}", pin),
          "expected candidate ID and candidate-index SHA256")
    base = root / "out/ss-package-preview" / key
    index = read(base / "candidate-index.json", pin)
    rows = [r for r in index["providers"] if r["provider"] == NAME]
    check(len(rows) == 1 and rows[0]["backend"] == "ss", "expected one SS Bootstrap provider")
    row = rows[0]
    report = read(base / "consumer-review" / (NAME + ".json"), row["review_sha256"])
    check(row["archive"] == report["archive"] == NAME + "-android-15.0.0_r36-arm64.tar.xz"
          and report["archive_sha256"] == row["sha256"], "candidate metadata drift")
    pins = [i["sha256"] for i in report["executables"] if i["path"] == "rootfs/system/bin/" + NAME]
    check(len(pins) == 1, "missing daemon identity")
    workspace = root.parent
    bootstrap = workspace / "treeforge_bootstrap"

    def current(repo):
        return (workspace / repo / "out/development-provider/current").resolve(strict=True)

    with tempfile.TemporaryDirectory(dir=root / "out", prefix="ss-fit-") as folder:
        tmp = Path(folder)
        scratch = tmp / "treeforge_bootstrap"
        for leaf in ("src", "runtime", "contracts", "profiles"):
            shutil.copytree(bootstrap / leaf, scratch / leaf, symlinks=True)
        for leaf in ("VERSION", "provider-contract.json", "providers/google/tangorpro/android-15/init_boot.ramdisk.cpio"):
            dst = scratch / leaf
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(regular(bootstrap / leaf), dst)
        if trial in ("dispatcher", "both", "both-short"):
            # Edit the disposable source only, before importing it. Do not
            # change the build flags of helpers with independently pinned hashes.
            dispatcher = regular(scratch / "src/treeforge_bootstrap/dispatcher.py")
            code = dispatcher.read_text()
            anchor = '            "-Wl,--gc-sections",'
            check(code.count(anchor) == 1, "dispatcher link command changed")
            dispatcher.write_text(code.replace(anchor, anchor + '\n            "-flto=full", "-Wl,--icf=safe",'))
        sys.path[:0] = [str(scratch / "src"), str(workspace / "pixel_partitioner/src")]
        from treeforge_bootstrap import build, runtime, external_providers as providers
        from pixel_partitioner.providers import toolchain, treeforge_toolchain as direct
        check(runtime.REPOSITORY_ROOT == scratch and runtime.RUNTIME_OUT.is_relative_to(scratch)
              and runtime.WORK.is_relative_to(scratch), "runtime must be isolated")
        check(direct.development_provider("toolchain") is None, "unexpected PP development override")
        archive = tmp / row["archive"]
        shutil.copyfile(regular(base / "assets" / archive.name), archive)
        check(digest(archive) == row["sha256"], "candidate archive changed")
        tree = providers._extract_payload(NAME, archive, {"asset": archive.name}, tmp / "extract")
        if trial in ("--short-help", "busybox", "both", "both-short"):
            busybox_trial(root, tmp, tree, short_help=trial in ("--short-help", "both-short"),
                          lto=trial != "--short-help")
        tree_pin = providers.provider_tree_sha256(tree)
        check(providers._verify_runtime(NAME, tree, pins[0]), "wrong candidate daemon")
        build.configure_menu_provider_override(current("treeforge_bootstrap_menu"))
        build.configure_bootstrap_verifier(build.load_development_verifier(current("treeforge_rootd")))
        build.configure_installer_provider(build.load_installer_development(current("treeforge_recovery_installer")))

        def resolve(name):
            check(name == NAME, "unexpected runtime provider")
            return tree

        # Select only the measured candidate, not the published release. Check
        # every staged provider file after composition to detect any second strip.
        with patch.object(runtime, "ensure_external_provider", resolve), \
             patch.object(runtime, "EXPECTED_ADBD_SHA256", pins[0]), \
             patch.object(runtime, "_compact_adbd_stage", lambda stage, clang: None, create=True):
            runtime.build_runtime()
            runtime.verify_runtime()
        stage = runtime.WORK / "runtime/root"
        for src in tree.rglob("*"):
            if src.is_file() and not src.is_symlink():
                check(digest(src) == digest(stage / src.relative_to(tree)), "staged drift: " + src.name)
        check(providers.provider_tree_sha256(tree) == tree_pin, "input tree drift")
        ramdisk = runtime.COMPRESSED_INITRAMFS
        mkbootimg = toolchain.materialize_provider("android-image-tools") / "bin/mkbootimg"
        avb = direct.treeforge_avbtool_executable()
        unsigned = tmp / "init_boot.img"
        subprocess.run([mkbootimg, "--header_version", "4", "--ramdisk", ramdisk,
                        "--output", unsigned], check=True)
        maximum = int(subprocess.check_output([avb, "add_hash_footer", "--partition_name", "init_boot",
                      "--partition_size", str(PARTITION), "--calc_max_image_size"]))
        packed = unsigned.stat().st_size
        check(0 < maximum < PARTITION and packed > ramdisk.stat().st_size > 0, "invalid image dimensions")
        print(f"SS_BOOTSTRAP_TREE={tree_pin} SECOND_STRIP=NO RAMDISK={ramdisk.stat().st_size}")
        print(f"PACKED={packed} AVB_MAX={maximum} HEADROOM={maximum-packed}")
        if trial == "--compare-dec12":
            from ss_bootstrap_compare import compare
            compare(bootstrap, runtime)
            return
        if trial in variants:
            margin = maximum - packed
            print(f"SS_SIZE_RESULT={trial} PACKED={packed} HEADROOM={margin} "
                  f"FIT={'YES' if margin >= 0 else 'NO'} TARGET_256K={'YES' if margin >= 262144 else 'NO'} "
                  "SIGNED=NO PROMOTED=NO DEVICE_WRITES=NO", flush=True)
            return
        check(packed <= maximum, "candidate exceeds AVB size budget")
        label = "SS_SHORT_HELP_TRIAL" if trial else "SS_BOOTSTRAP_FIT"
        print(label + "=PASS SIGNED=NO PROMOTED=NO DEVICE_WRITES=NO")


if __name__ == "__main__":
    measure(Path(sys.argv[1]).resolve(strict=True), *sys.argv[2:])
