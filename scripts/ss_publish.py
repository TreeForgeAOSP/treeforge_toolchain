"""Owner-gated publication of one immutable SS batch, with remote byte verification."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

from ss_migration_review import check, digest, read, regular, specs
from ss_prepare_release import rehearse, write, ROUTES
from ss_release_batch import SS_RELEASE, git

REPO = "TreeForgeAOSP/treeforge_toolchain"
API = "repos/" + REPO


def gh(*args, output=None):
    env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1")
    result = subprocess.run(["gh", *args], stdin=subprocess.DEVNULL, env=env,
                            stdout=output if output is not None else subprocess.PIPE,
                            timeout=600, check=True)
    return result.stdout


def api(path, *args):
    return json.loads(gh("api", "--hostname", "github.com", API + path, *args))


def pages(path):
    page = 1
    while True:
        data = api(path + "?per_page=100&page=" + str(page))
        check(isinstance(data, list), "invalid GitHub page")
        yield from data
        if len(data) < 100:
            return
        page += 1


def load_batch(root, folder, pin, *, verify_only=False):
    sums = folder / "SHA256SUMS"
    check(digest(sums) == pin, "unexpected batch checksum list")
    files = {}
    for line in sums.read_text().splitlines():
        h, sep, rel = line.partition("  ")
        check(sep and re.fullmatch(r"(?:assets/)?[A-Za-z0-9_.-]+", rel) and rel not in files
              and digest(folder / rel) == h, "batch asset drift: " + rel)
        files[rel] = h
    check(digest(sums) == pin, "batch changed during validation")
    batch = read(folder / "batch.json", files.pop("batch.json"))
    migration = read(folder / "migration.json", files.pop("migration.json"))
    check(batch["schema"] == "treeforge.ss.release-batch.v1" and batch["repository"] == REPO
          and batch["routes"] == ROUTES and not batch["conflicts"] and not batch["publish"]
          and not batch["distribution_clearance"] and len(batch["providers"]) == 22
          and "ext4-tools" not in batch["providers"] and migration["retained"] == ["ext4-tools"]
          and len(migration["changes"]) == 10 and not migration["apply"], "unexpected batch scope")
    for key in ("source_commit", "packaging_commit"):
        check(re.fullmatch("[a-f0-9]{40}", batch[key]), "bad commit")
    git(root, "merge-base", "--is-ancestor", batch["source_commit"], batch["packaging_commit"])
    git(root, "merge-base", "--is-ancestor", batch["packaging_commit"], "HEAD")
    release = SS_RELEASE
    if verify_only and all(row["release_tag"] == name + "/android-15.0.0_r36-3"
                           for name, row in batch["providers"].items()):
        release = "android-15.0.0_r36-3"
    for name, row in batch["providers"].items():
        check(re.fullmatch("[a-z0-9_-]+", name) and row["provider"] == name
              and row["source_commit"] == batch["source_commit"]
              and row["packaging_commit"] == batch["packaging_commit"]
              and row["release_tag"] == name + "/" + release
              and row["archive"] == name + "-" + row["release"] + ".tar.xz"
              and row["source_asset"] == name + "-source-notices.tar.gz", "wrong provider: " + name)
        hashes = {}
        for leaf, expected in ((row["archive"], row["archive_sha256"]),
                               (row["source_asset"], row["source_sha256"])):
            check(files.pop("assets/" + leaf) == expected, "asset pin drift")
            hashes[leaf] = expected
            side = leaf + ".sha256"
            hashes[side] = files.pop("assets/" + side)
            check((folder / "assets" / side).read_text() == expected + "  " + leaf + "\n",
                  "invalid checksum companion: " + leaf)
        row["assets"] = hashes
    check(not files, "unexpected batch files")
    return batch, migration


def consumer_preflight(root, assets, batch, migration):
    pp = root.parent / "pixel_partitioner/src/pixel_partitioner"
    live = {"PP_JSON": read(pp / "data/provider-releases.json")["providers"],
            "PP_PYTHON": specs(pp / "providers/treeforge_toolchain.py"),
            "BOOTSTRAP": read(root.parent / "treeforge_bootstrap/provider-contract.json")["providers"]}
    plan = {}
    for name, change in migration["changes"].items():
        kind, old, new = change["contract"], change["before"], change["proposed"]
        row = batch["providers"][name]
        check(old == live[kind][name] and not change["apply"] and new["asset"] == row["archive"]
              and new["archive_sha256"] == row["archive_sha256"] and
              new[{"PP_JSON":"release_tag", "PP_PYTHON":"tag", "BOOTSTRAP":"release"}[kind]]
              == row["release_tag"], "migration baseline or target changed: " + name)
        entry = dict(current=old, check_cache=True, required_runtime_files=new.get("required_runtime_files", []))
        if kind == "BOOTSTRAP":
            entry.update(candidate_runtime_sha256=new["runtime_sha256"], measure_tree=True)
        elif kind == "PP_PYTHON":
            entry.update(candidate_executable_sha256=new["executable_sha256"])
        else:
            entry.update(required_files=new["required_files"], candidate_executables={})
        plan[name] = dict(archive=row["archive"], candidate_sha256=row["archive_sha256"],
                          consumers={kind:entry})
    with tempfile.TemporaryDirectory(dir=root / "out") as tmp:
        proof = rehearse(root, assets, Path(tmp), plan, expected_count=10)
    tree = proof["bootstrap_tree_sha256"]
    check(re.fullmatch("[a-f0-9]{64}", tree), "missing Bootstrap rootfs measurement")
    migration["changes"]["treeforge-bootstrap-adbd"]["proposed"]["materialized_tree_sha256"] = tree
    return proof


def snapshot(batch, marker):
    wanted = {row["release_tag"] for row in batch["providers"].values()}
    tags = {t["name"]: t["commit"]["sha"] for t in pages("/tags") if t["name"] in wanted}
    releases = {}
    for release in pages("/releases"):
        tag = release["tag_name"]
        if tag not in wanted:
            continue
        check(tag not in releases and marker in (release.get("body") or "").splitlines()
              and not release["prerelease"], "foreign or ambiguous release: " + tag)
        if release["draft"]:
            check(release["target_commitish"] == batch["packaging_commit"] and tag not in tags,
                  "unexpected draft target or existing tag: " + tag)
        else:
            check(tags.get(tag) == batch["packaging_commit"], "tag commit mismatch: " + tag)
        releases[tag] = release
    check(not tags.keys() - releases.keys(), "unowned tag collision; no overwrite")
    return releases


def verify_remote(row, release, *, allow_missing=False):
    assets = list(pages("/releases/" + str(release["id"]) + "/assets"))
    names = {a["name"] for a in assets}
    check(len(names) == len(assets) and names <= row["assets"].keys(), "unexpected remote assets")
    missing = row["assets"].keys() - names
    check(not missing or allow_missing, "missing remote assets: " + str(sorted(missing)))
    for asset in assets:
        name = asset["name"]
        check(asset["state"] == "uploaded" and asset["size"] > 0, "incomplete asset: " + name)
        with tempfile.TemporaryFile() as out:
            gh("api", "--hostname", "github.com", "-H", "Accept: application/octet-stream",
               API + "/releases/assets/" + str(asset["id"]), output=out)
            check(out.tell() == asset["size"], "short asset read: " + name)
            out.seek(0)
            h = hashlib.sha256()
            for block in iter(lambda: out.read(1 << 20), b""):
                h.update(block)
            check(h.hexdigest() == row["assets"][name], "remote bytes differ: " + name)
    return sorted(missing)


def confirm(batch, pin):
    print("DESTINATION=" + REPO + " BATCH_SHA256=" + pin)
    print("All 22 providers, including source companions. Existing matching releases are verified, not replaced.")
    for name, row in sorted(batch["providers"].items()):
        print(row["release_tag"], "REVIEW:", ", ".join(row["blockers"]))
    for key, value in batch["routes"].items():
        print(key + ":", value)
    print("This batch is NOT automatically cleared. Stop for any unresolved distribution requirement.")
    print("Clear only after reviewing the exact archives, source completeness and availability, notices,")
    print("generated output rights, license options, relinking and any private build metadata.")
    check(sys.stdin.isatty(), "interactive owner review required")
    phrase = "CLEAR " + pin[:12]
    check(input("Authorized distribution review complete? Type " + phrase + " or Enter to stop: ").strip()
          == phrase, "no distribution clearance")
    check(input("Create and publish the verified releases on GitHub? No automatic rollback. Type PUBLISH: ")
          .strip() == "PUBLISH", "publication cancelled")


def publish(root, key, pin, verify_only=False):
    check(re.fullmatch("[a-f0-9]{32}", key) and re.fullmatch("[a-f0-9]{64}", pin),
          "expected batch ID and SHA256SUMS digest")
    folder = root / "out" / ("ss-release-batch-" + key)
    with regular(folder / "SHA256SUMS").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        batch, migration = load_batch(root, folder, pin, verify_only=verify_only)
        assets = folder / "assets"
        print("SS_BATCH_LOCAL_HASHES=PASS STARTING_CONSUMER_REHEARSAL", flush=True)
        proof = consumer_preflight(root, assets, batch, migration)
        target = batch["packaging_commit"]
        marker = "TreeForge batch SHA256: " + pin
        repo = api("")
        check(repo["full_name"].lower() == REPO.lower() and not repo["archived"],
              "release repository mismatch")
        print("Checking GitHub for reviewed packaging commit " + target, flush=True)
        check(api("/commits/" + target)["sha"] == target, "packaging commit not available remotely")
        check(api("/commits/" + batch["source_commit"])["sha"] == batch["source_commit"],
              "source commit not available remotely")
        current = snapshot(batch, marker)
        rows = sorted(batch["providers"].values(), key=lambda row: row["release_tag"])
        incomplete = {}
        for row in rows:
            tag = row["release_tag"]
            found = current.get(tag)
            if found:
                incomplete[tag] = verify_remote(row, found, allow_missing=found["draft"])
        pending = [row for row in rows if current.get(row["release_tag"], {}).get("draft", True)]
        if pending:
            check(not verify_only, "batch not fully published")
            check(repo.get("permissions", {}).get("push"), "repository write permission required")
            check(not git(root, "status", "--porcelain"), "clean Toolchain worktree required")
            branch = git(root, "branch", "--show-current")
            check(branch and git(root, "ls-remote", "origin", "refs/heads/" + branch).split()[:1]
                  == [git(root, "rev-parse", "HEAD")], "push the reviewed Toolchain branch first")
            print("NEW_OR_DRAFT=" + str(len(pending)) + " REMOTE_VERIFIED=" + str(len(rows)-len(pending)))
            confirm(batch, pin)
            # Keep every new release private as a draft until all uploaded files pass readback.
            for row in pending:
                tag = row["release_tag"]
                names = incomplete.get(tag, sorted(row["assets"]))
                paths = [assets / n for n in names]
                for path in paths:
                    check(digest(path) == row["assets"][path.name], "local asset changed: " + path.name)
                if tag not in current:
                    notes = "\n".join([marker, "Provider: " + row["provider"],
                        "Build source commit: " + batch["source_commit"], "Packaging commit: " + target,
                        "Archive SHA256: " + row["archive_sha256"],
                        "Source and notices: " + row["source_asset"],
                        "Source and notices SHA256: " + row["source_sha256"]])
                    gh("release", "create", tag, *map(str, paths), "--draft", "--repo", REPO,
                       "--target", target, "--title", tag, "--notes", notes)
                elif paths:
                    check(current[tag]["draft"], "refusing to modify a published release")
                    gh("release", "upload", tag, *map(str, paths), "--repo", REPO)
                print("DRAFT_STAGED=" + tag, flush=True)
            drafts = snapshot(batch, marker)
            for row in pending:
                tag = row["release_tag"]
                check(tag in drafts and drafts[tag]["draft"], "draft missing or changed: " + tag)
                verify_remote(row, drafts[tag])
                print("DRAFT_READBACK=PASS " + tag, flush=True)
            for row in pending:
                tag = row["release_tag"]
                draft = drafts[tag]
                fresh = api("/releases/" + str(draft["id"]))
                check(fresh["draft"] and fresh["tag_name"] == tag and fresh["target_commitish"] == target
                      and marker in fresh["body"].splitlines()
                      and fresh["updated_at"] == draft["updated_at"], "draft changed: " + tag)
                result = api("/releases/" + str(draft["id"]), "--method", "PATCH",
                             "-F", "draft=false", "-f", "make_latest=false")
                check(not result["draft"] and result["tag_name"] == tag, "publication failed: " + tag)
                print("PUBLISHED=" + tag, flush=True)
            current = snapshot(batch, marker)
        receipt = {}
        for row in rows:
            tag = row["release_tag"]
            release = current.get(tag)
            check(release and not release["draft"], "release not visible: " + tag)
            if pending:
                verify_remote(row, release)
            receipt[tag] = dict(id=release["id"], assets=row["assets"], commit=target)
            print("REMOTE_VERIFIED=" + tag, flush=True)
        check(len(receipt) == 22, "incomplete verification")
        result = root / "out" / ("ss-published-" + uuid.uuid4().hex)
        with tempfile.TemporaryDirectory(dir=root / "out") as tmp:
            stage = Path(tmp)
            write(stage / "verified.json", dict(repository=REPO, batch_sha256=pin, releases=receipt,
                                                rehearsal=proof, pins_applied=False))
            write(stage / "migration.json", migration)
            stage.rename(result)
        print("SS_REMOTE_READBACK=PASS RELEASES=22 ASSETS=88 LIVE_PINS_CHANGED=NO")
        print("REVIEW_MIGRATION=" + str(result) + " SHA256=" + digest(result / "migration.json"))
