"""Stage release-format assets from an exact, qualified SS preparation. Never write dist."""
import copy
import hashlib
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import uuid

from ss_migration_review import check, digest, read, regular, specs
from ss_prepare_release import qualified, rehearse, write, ROUTES


SS_RELEASE = "android-15.0.0_r36-4"


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root, text=True).strip()


def preparation(root, key, pin):
    check(re.fullmatch("[a-f0-9]{32}", key) and re.fullmatch("[a-f0-9]{64}", pin), "invalid preparation ID or pin")
    prep = root / "out" / ("ss-release-prep-" + key)
    sums = prep / "SHA256SUMS"
    check(digest(sums) == pin, "wrong preparation checksums")
    pins = {}
    for line in sums.read_text().splitlines():
        h, sep, leaf = line.partition("  ")
        check(sep and re.fullmatch("[A-Za-z0-9_.-]+", leaf) and leaf not in pins
              and digest(prep / leaf) == h, "preparation drift: " + leaf)
        pins[leaf] = h
    check(digest(sums) == pin, "changed checksum list")
    record = read(prep / "release-materials.json", pins["release-materials.json"])
    migration = read(prep / "consumer-migration.json", pins["consumer-migration.json"])
    check(record["schema"] == "treeforge.ss.preparation.v1" and record["routes"] == ROUTES
          and not record["publish"] and not migration["installation_authorized"]
          and re.fullmatch("[a-f0-9]{32}", record["qualification"]), "unexpected preparation")
    summary, plan = qualified(root / "out" / ("qualification-" + record["qualification"]),
                              record["qualification_sha256"])
    check(plan["providers"] == record["providers"] and re.fullmatch("[a-f0-9]{32}", summary["run"]),
          "qualification changed")
    base = root / "out/ss-package-preview" / summary["run"]
    index = read(base / "candidate-index.json", summary["index_sha256"])
    check(not index["excluded"] and not index["release_eligible"] and
          index["git_commit"] == record["candidate_commit"] and
          len(index["providers"]) == len(record["providers"]) == 23 and
          set(record["materials"]) == set(record["providers"]) - {"ext4-tools"},
          "provider selection drift")
    return prep, record, migration, base, index


def payload(source, package, row):
    expected = {x["path"]: x for x in row["executables"] + row["runtime_files"]}
    check(expected and len(expected) == len(row["executables"]) + len(row["runtime_files"]),
          "duplicate or absent payload declarations")
    with tarfile.open(source, "r|xz") as stream:
        for member in stream:
            if member.isdir():
                continue
            prefix, sep, rel = member.name.partition("/payload/")
            if not sep:
                continue
            check(prefix == package.name and rel in expected and Path(rel).as_posix() == rel
                  and not rel.startswith("/") and ".." not in Path(rel).parts, "unexpected payload: " + rel)
            item = expected.pop(rel)
            dest = package / "payload" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            if member.issym():
                check(row["provider"] == "treeforge-bootstrap-adbd" and
                      Path(rel).parent.as_posix() == "rootfs/system/bin" and
                      item["kind"] == "symlink" and member.linkname == item["target"] == "busybox",
                      "unexpected payload link")
                dest.symlink_to("busybox")
                continue
            check(member.isfile() and member.mode & 0o7000 == 0, "unexpected payload type or permissions")
            with stream.extractfile(member) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out)
            check(digest(dest) == item["sha256"], "payload digest mismatch: " + rel)
            dest.chmod(0o755 if member.mode & 0o111 else 0o644)
    check(not expected and digest(source) == row["archive_sha256"], "incomplete or changed provider")


def readback(package, archive):
    remaining = {p.relative_to(package.parent).as_posix(): p for p in package.rglob("*")}
    remaining[package.name] = package
    with tarfile.open(archive, "r|xz") as stream:
        for member in stream:
            path = remaining.pop(member.name, None)
            check(path is not None and member.mode == (path.lstat().st_mode & 0o777), "archive layout drift")
            if path.is_symlink():
                check(member.issym() and member.linkname == os.readlink(path) == "busybox"
                      and path.resolve(strict=True).is_relative_to(package), "invalid link")
            elif path.is_dir():
                check(member.isdir(), "directory drift")
            else:
                check(member.isfile() and member.size == path.stat().st_size, "file drift")
                h = hashlib.sha256()
                with stream.extractfile(member) as f:
                    for block in iter(lambda: f.read(1 << 20), b""):
                        h.update(block)
                check(h.hexdigest() == digest(path), "release archive digest mismatch")
    check(not remaining, "incomplete release archive")


def assemble(api, provider, base, prep, package, assets, row, material, head, epoch, tag):
    name = provider.provider_id
    package.mkdir()
    payload(base / "assets" / row["archive"], package, row)
    companion = name + "-source-notices.tar.gz"
    check(material["file"] == companion, "unexpected source companion")
    shutil.copyfile(regular(prep / companion), assets / companion)
    check(digest(assets / companion) == material["sha256"], "changed source companion")
    # Keep original legal files in the main asset as well as in the companion.
    expected = {p: h for p, h in material["members"].items()
                if p.startswith("legal/") or p == "ss/NOTICE.candidate.txt"}
    check("legal/LEGAL-SOURCES.json" in expected, "missing upstream legal inventory")
    with tarfile.open(assets / companion, "r|gz") as stream:
        for member in stream:
            rel = member.name
            if rel not in expected:
                continue
            check(member.isfile() and ".." not in Path(rel).parts and Path(rel).as_posix() == rel,
                  "unsafe legal record")
            dest = package / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with stream.extractfile(member) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out)
            check(digest(dest) == expected.pop(rel), "changed notice")
            dest.chmod(0o644)
    check(not expected, "missing packaged notices")
    meta = dict(provider=name, release=row["release"], release_tag=tag, backend=row["backend"],
                source_commit=row["source_commit"], packaging_commit=head,
                source_asset=companion, source_sha256=material["sha256"],
                qualified_input_sha256=row["archive_sha256"])
    files = api["payload_records"](package / "payload")
    write(package / "manifest.json", dict(meta, schema="treeforge.provider.payload.v1", payload_files=files))
    write(package / "RELEASE.json", dict(meta, schema="treeforge.provider.release.v1"))
    write(package / "SOURCE-REBUILD.json", dict(meta, upstream_record=companion + ":SOURCE-REBUILD.json"))
    for p in [package, *package.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o755)
    api["write_sha256s"](package)
    api["verify_sha256s"](package)
    archive, pin = api["make_archive"](package, provider, epoch, assets=assets, stage=package.parent)
    readback(package, archive)
    (assets / (companion + ".sha256")).write_text(material["sha256"] + "  " + companion + "\n")
    check(digest(archive) == pin, "changed release bytes")
    return dict(meta, archive=archive.name, archive_sha256=pin, blockers=row["blockers"])


def migration_draft(root, proposals, releases, previous):
    pp = root.parent / "pixel_partitioner/src/pixel_partitioner"
    live = {"PP_JSON": read(pp / "data/provider-releases.json")["providers"],
            "PP_PYTHON": specs(pp / "providers/treeforge_toolchain.py"),
            "BOOTSTRAP": read(root.parent / "treeforge_bootstrap/provider-contract.json")["providers"]}
    result = {}
    for name, plan in proposals.items():
        for kind, record in plan["consumers"].items():
            old = live[kind][name]
            check(old == record["current"], "consumer pin changed: " + name)
            if name == "ext4-tools":
                continue
            check(record == previous["changes"][name]["draft"], "consumer draft changed")
            release = releases[name]
            new = dict(old, archive_sha256=release["archive_sha256"])
            tag = release["release_tag"]
            if kind == "PP_JSON":
                new.update(release_tag=tag, source_commit=release["source_commit"],
                           required_files=record["required_files"],
                           required_runtime_files=record["required_runtime_files"])
            elif kind == "PP_PYTHON":
                new.update(tag=tag, executable_sha256=record["candidate_executable_sha256"])
            else:
                new.update(release=tag, runtime_sha256=record["candidate_runtime_sha256"],
                           materialized_tree_sha256=None)
            result[name] = dict(contract=kind, before=old, proposed=new, apply=False,
                                rebuild_required=kind == "BOOTSTRAP")
    check(len(result) == 10, "consumer migration set drift")
    return result


def remote(repository, batch):
    # Read-only. A missing login, unavailable remote or partial query is not
    # evidence of an unused tag. Publication must repeat the check.
    observed = set()
    for endpoint, field in (("tags", "name"), ("releases", "tag_name")):
        try:
            p = subprocess.run(["gh", "api", "--hostname", "github.com", "--paginate",
                "repos/" + repository + "/" + endpoint + "?per_page=100", "--jq", ".[] | ." + field],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        except (OSError, subprocess.TimeoutExpired):
            return "UNAVAILABLE", []
        if p.returncode:
            return "UNAVAILABLE", []
        observed.update(p.stdout.splitlines())
    collisions = sorted({r["release_tag"] for r in batch.values()} & observed)
    return ("CONFLICT" if collisions else "NO_COLLISIONS_OBSERVED"), collisions


def stage(root, key, pin):
    prep, record, previous, base, index = preparation(root, key, pin)
    api = runpy.run_path(str(root / "scripts/package"))
    providers = {p.provider_id: p for p in api["PROVIDERS"]}
    candidates = {r["provider"]: r for r in index["providers"]}
    check(providers.keys() == candidates.keys() == record["providers"].keys(), "changed provider list")
    head = git(root, "rev-parse", "HEAD")
    source = record["candidate_commit"]
    check(re.fullmatch("[a-f0-9]{40}", source) and not git(root, "status", "--porcelain",
          "--untracked-files=no"), "commit tracked edits before staging")
    git(root, "merge-base", "--is-ancestor", source, head)
    # Packaging may advance after qualification. Never silently reuse a different
    # provider contract, build script, source patch, matrix or build input.
    changed = git(root, "diff", "--name-only", source, head, "--", "providers", "manifests",
                  "tools", "scripts/build*", "scripts/ss_probe.py", "scripts/ss_development.py",
                  "scripts/ss_source_guard.py")
    check(not changed, "build inputs changed since qualification: " + changed[:400])
    epoch = int(git(root, "show", "-s", "--format=%ct", head))
    result = root / "out" / ("ss-release-batch-" + uuid.uuid4().hex)
    with tempfile.TemporaryDirectory(dir=root / "out", prefix="batch-") as tmp:
        work = Path(tmp)
        dest = work / "batch"
        assets = dest / "assets"
        assets.mkdir(parents=True)
        plans = copy.deepcopy(record["providers"])
        batch = {}
        for name, provider in sorted(providers.items()):
            item = candidates[name]
            review = read(base / "consumer-review" / (name + ".json"), item["review_sha256"])
            proposal = plans[name]
            stem = api["asset_stem"](provider)
            asset = stem + ".tar.xz"
            check(item["archive"] == review["archive"] == proposal["archive"] == asset and
                  review["provider"] == name and review["release"] == api["ANDROID_RELEASE"] + "-" + provider.platform
                  and review["source_commit"] == proposal["source_commit"] == source and
                  review["archive_sha256"] == proposal["candidate_sha256"] == item["sha256"]
                  == digest(base / "assets" / asset) and
                  digest(root / "providers" / name / review["release"] / "manifest.json")
                  == review["old_manifest_sha256"], "stale candidate: " + name)
            if name == "ext4-tools":
                check(not any(review["delta"].values()), "Google input drift")
                continue
            if name == "aosp-adbd":
                proof = review["apex_evidence"]
                check(all(proof[k] is True for k in ("independent_signature_verification",
                      "apk_v2", "avb_signature", "hashtree")), "missing APEX verification")
            # Keep existing releases immutable. This is a proposed tag, not a reservation.
            check(SS_RELEASE.rsplit("-", 1)[0] == api["ANDROID_RELEASE"], "SS release platform mismatch")
            tag = name + "/" + SS_RELEASE
            check(not git(root, "tag", "--list", tag), "local tag already exists: " + tag)
            with tempfile.TemporaryDirectory(dir=work) as folder:
                release = assemble(api, provider, base, prep, Path(folder) / stem, assets,
                                   review, record["materials"][name], head, epoch, tag)
            batch[name] = release
            proposal["candidate_sha256"] = release["archive_sha256"]
            print("SS_PACKAGED=" + name + " TAG_PROPOSAL=" + tag, flush=True)
        check(len(batch) == 22, "incomplete release-format batch")
        changes = migration_draft(root, plans, batch, previous)
        # The unchanged Google input participates in the offline consumer run only.
        with tempfile.TemporaryDirectory(dir=work) as testdir:
            test = Path(testdir)
            test_assets = test / "assets"
            test_assets.mkdir()
            for name, plan in plans.items():
                if not plan["consumers"]:
                    continue
                src = (base / "assets" if name == "ext4-tools" else assets) / plan["archive"]
                shutil.copyfile(regular(src), test_assets / src.name)
            proof = rehearse(root, test_assets, test, plans)
        write(dest / "migration.json", dict(changes=changes, rehearsal=proof, apply=False,
              requires_remote_readback=True, retained=["ext4-tools"]))
        status, collisions = remote(api["REPOSITORY"], batch)
        print("GITHUB_TAGS=" + status, "CONFLICTS=" + ",".join(collisions))
        write(dest / "batch.json", dict(schema="treeforge.ss.release-batch.v1",
              repository=api["REPOSITORY"], packaging_commit=head, source_commit=source,
              preparation_sha256=pin, routes=record["routes"], providers=batch,
              tag_check=status, conflicts=collisions, distribution_clearance=False, publish=False))
        check(git(root, "rev-parse", "HEAD") == head and not git(root, "status", "--porcelain",
              "--untracked-files=no"), "source changed during packaging")
        sums = dest / "SHA256SUMS"
        sums.write_text("".join(digest(p) + "  " + p.relative_to(dest).as_posix() + "\n"
                                for p in sorted(dest.rglob("*")) if p.is_file()))
        final_pin = digest(sums)
        dest.rename(result)
    print("SS_BATCH=STAGED PROVIDERS=22 REHEARSALS=11 DRAFTS=10 GOOGLE=UNCHANGED")
    print("BATCH=" + str(result) + " SUMS_SHA256=" + final_pin)
    print("CLEARANCE=PENDING PUBLISH=NO LIVE_PINS_CHANGED=NO")
