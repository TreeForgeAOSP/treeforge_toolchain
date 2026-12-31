"""Review separately built static musl providers in the SS candidate set."""
import json
import os
import subprocess

from ss_development import digest, need
from ss_probe import inspect
from ss_package_preview import dependencies


BACKEND = "musl-cross-make"
REV = "227df8b99103f9c59f6570babf892978e293082f"
PROVIDERS = {
    "treeforge-busybox": ("busybox", "busybox.config", "busybox-1.36.1.tar.bz2",
                          "legal/busybox/GPL-2.0",
                          "b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314"),
    "kexec-tools": ("kexec", "kexec-config.h", "kexec-tools-2.0.32.tar.xz",
                    "legal/kexec-tools/COPYING",
                    "8f81422a5fd2362cf6cb001b511e535565ed0f32c2f4451fb5eb68fed6710a5d"),
}


def stage_static(root, provider, package, contract, put, commit):
    name = provider.provider_id
    module, config, archive, license_path, source_hash = PROVIDERS[name]
    entry = "bin/" + module
    need(provider.kind == contract["kind"] == "static-runtime"
         and provider.platform == contract["platform"] == "linux-arm64"
         and name == contract["name"] and contract["canonical_payload"] == entry
         and contract["linkage"] == "static" and contract["runtime_dt_needed"] == 0
         and contract["runtime_interpreter"] is None, "static provider contract: " + name)
    source = root / provider.artifact_path
    build = source.parents[2]
    need(source == build / "payload" / entry and source.is_file()
         and source.resolve(strict=True) == source and os.access(source, os.X_OK),
         "missing static executable; run bash ./" + provider.build_script)
    binary = package / "payload" / entry
    put(source, binary)
    actual = inspect(binary, 183)
    need(actual == contract["canonical_payload_sha256"],
         f"{name} binary differs from tracked pin: {actual}")
    need(dependencies(binary) == dict(interpreter=None, needed=[]) and
         "INTERP" not in subprocess.check_output(["readelf", "-Wl", str(binary)],
             text=True, env={**os.environ, "LC_ALL": "C"}), name + " is not static")
    archive_rel = "source/" + archive
    need(contract["source"]["package_path"] == archive_rel and
         contract["source"]["sha256"] == source_hash and
         contract["configuration"]["path"] == "provenance/" + config and
         contract["toolchain"]["revision"] == REV and
         contract["toolchain"]["target"] == "aarch64-linux-musl", "static input pins")
    expected = {archive_rel: source_hash, "provenance/" + config: contract["configuration"]["sha256"]}
    notices = json.loads((package / "legal/UPSTREAM-LICENSES.json").read_bytes())
    required = {license_path, "legal/musl/COPYRIGHT", "legal/musl-cross-make/COPYRIGHT",
                "legal/musl-cross-make/LICENSE"}
    need(notices["provider"] == name and len(notices["records"]) == len(required)
         and {r["path"] for r in notices["records"]} == required, "static notice inventory")
    expected.update({r["path"]: r["sha256"] for r in notices["records"]})
    for leaf in ("musl-cross-make.config", "musl-cross-make.revision", "source-date-epoch"):
        expected["provenance/" + leaf] = digest(package / "provenance" / leaf)
    if module == "kexec":
        expected["provenance/kexec-configure.txt"] = digest(package / "provenance/kexec-configure.txt")
    for rel, pin in sorted(expected.items()):
        path = build / rel.removeprefix("provenance/")
        need(path.is_file() and path.resolve(strict=True) == path and
             digest(path) == digest(package / rel) == pin, name + " build evidence drift: " + rel)
    epoch = int((package / "provenance/source-date-epoch").read_text())
    need(epoch == contract["reproducibility"]["source_date_epoch"] and
         (package / "provenance/musl-cross-make.revision").read_text().strip() == REV,
         "static build revision or epoch drift")
    recipe = root / provider.build_script
    raw = subprocess.check_output(["git", "--no-replace-objects", "show",
                                   commit + ":" + provider.build_script], cwd=root)
    need(recipe.read_bytes() == raw, "uncommitted static builder: " + name)
    put(recipe, package / "ss" / provider.build_script)
    print(f"STATIC_CANDIDATE={name} BACKEND={BACKEND} AARCH64=YES STATIC=YES "
          f"PAYLOAD_PIN=MATCH SOURCE=MATCH NOTICES={len(required)}")
    return dict(backend=BACKEND, provider=name, executable=entry, sha256=actual,
                source_date_epoch=epoch, build_script_sha256=digest(package / "ss" / provider.build_script),
                inputs=expected, toolchain_revision=REV, release_eligible=False,
                policy_clearance=False, fresh_rebuild_claimed=False)
