"""Run inside the offline qualification sandbox, using copied consumer helpers only."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile

sys.path.insert(0, "/inputs")
from pixel_partitioner.providers import toolchain as pp, treeforge_toolchain as direct
from treeforge_bootstrap import external_providers as bootstrap


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rehearse(name, kind, row, entry):
    archive = Path("/assets") / row["archive"]
    require(pp._sha256(archive) == row["candidate_sha256"], name + " archive drift")
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        dest = Path(tmp) / "extracted"
        if kind == "BOOTSTRAP":
            src = bootstrap._extract_payload(name, archive, entry["current"], dest)
            root = Path(tmp) / "rootfs"
            shutil.copytree(src, root, symlinks=True)
            require(bootstrap._verify_runtime(name, root, entry["candidate_runtime_sha256"]),
                    "Bootstrap daemon identity drift")
            for path in root.rglob("*"):
                if path.is_symlink():
                    require(path.resolve(strict=True).is_relative_to(root), "escaped Bootstrap link")
            require((root / "system/bin/linker64").is_file(), "missing Bootstrap interpreter")
            if entry.get("measure_tree"):
                pin = bootstrap.provider_tree_sha256(root)
                bootstrap._verify_tree(root, {"materialized_tree_sha256": pin})
                print("BOOTSTRAP_TREE_SHA256=" + pin, flush=True)
        elif kind == "PP_JSON":
            pp._safe_extract(archive=archive, destination=dest)
            root = pp._normalized_payload_root(dest, required_files=tuple(entry["required_files"]),
                required_runtime_files=tuple(entry["required_runtime_files"]))
            for path, pin in entry["candidate_executables"].items():
                require(pp._sha256(root / path) == pin, name + " binary drift")
            record = dict(entry["current"], release_tag="LOCAL-REHEARSAL",
                          archive_sha256=row["candidate_sha256"], required_files=entry["required_files"],
                          required_runtime_files=entry["required_runtime_files"])
            if entry.get("check_cache"):
                require(pp._provider_root(name=name, record=record).name.endswith(row["candidate_sha256"]),
                        "install revision-aware PP cache support first")
            marker = root / ".treeforge-release.json"
            marker.write_text(json.dumps(dict(record, provider=name,
                                               public_repository="TreeForgeAOSP/treeforge_toolchain")))
            require(pp._validate_cached_provider(name=name, root=root, record=record), name + " lock mismatch")
            marker.unlink()
            require(not pp._validate_cached_provider(name=name, root=root, record=record), "missing marker accepted")
        elif kind == "PP_PYTHON":
            spec = direct.ProviderSpec(**dict(entry["current"], tag="LOCAL-REHEARSAL",
                archive_sha256=row["candidate_sha256"], executable_sha256=entry["candidate_executable_sha256"]))
            with tarfile.open(archive, "r:xz") as stream:
                stream.extractall(dest, filter="data")
            matches = list(dest.rglob("payload/bin/" + spec.executable))
            require(len(matches) == 1, name + " ambiguous executable")
            direct._validate_executable(matches[0], spec)
            root = matches[0].parents[1]
            require(all((root / path).is_file() for path in entry["required_runtime_files"]),
                    name + " missing runtime")
        else:
            raise ValueError("unknown consumer")
        print("CONSUMER_REHEARSAL=PASS", kind, name, flush=True)


if __name__ == "__main__":
    plan = json.loads(Path("/inputs/plan.json").read_bytes())
    for name, row in sorted(plan.items()):
        for kind, entry in row["consumers"].items():
            rehearse(name, kind, row, entry)
