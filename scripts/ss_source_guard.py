"""Compare flattened SS source projects with pinned Git trees under the caller's source lock."""
import hashlib
import os
from pathlib import Path
import subprocess


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def reviewed_boringssl_visibility(data, pinned_blob):
    # Imported development trees can retain this exact libcrypto_static
    # visibility extension. Never edit SS or relax the upstream blob pin.
    anchor = b'        "//system/core/fs_mgr/libsnapshot",\n'
    extension = (
        b'        "//system/extras/partition_tools/treeforge_device_raw_update_verify",\n'
        b'        "//system/extras/verity/fec/treeforge_device_tools",\n'
        b'        "//external/avb/treeforge_device_tools",\n'
        b'        "//external/treeforge_rootd",\n'
        b'        "//system/extras/partition_tools/treeforge_device_lplayout",\n'
    )
    if data.count(anchor + extension) == 1:
        original = data.replace(anchor + extension, anchor, 1)
        original_id = hashlib.sha1(b"blob %d\0" % len(original) + original).hexdigest().encode()
        if original_id == pinned_blob:
            return {
                "libcrypto_static_visibility_sha256": hashlib.sha256(extension).hexdigest(),
                "actual_sha256": hashlib.sha256(data).hexdigest(),
            }
    return None


def verify_project(root, sources, project, revision, upstream, reference, fetch, *, filesystem_recipe=None, pristine=None):
    if not project or Path(project).is_absolute() or any(
            part in ("", ".", "..") for part in project.split("/")):
        raise ValueError("invalid project path")
    owner = sources / "aosp" / project
    # A flattened SS import has no per-project HEAD. Compare its files to
    # the locked Git tree, never to the enclosing SS repository's status.
    import re, stat
    need(re.fullmatch(r"[0-9a-f]{40}", revision) and
         re.fullmatch(r"[A-Za-z0-9_+./-]+", upstream) and ".." not in upstream.split("/"),
         "invalid pinned AOSP identity")
    need(owner.resolve(strict=True) == owner and owner.is_dir(), "linked or missing SS source project")
    env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    def git(repo, *args, **kw):
        return subprocess.run(["git", "--git-dir", str(repo), *args], env=env, **kw)

    def reference_tree():
        cached = root / "out/reference-git" / (project + ".git")
        candidates = [owner / ".git", cached]
        for checkout in (sources / "aosp", Path(reference).expanduser().resolve()):
            candidates.extend([checkout / project / ".git",
                               checkout / ".repo/projects" / (project + ".git"),
                               checkout / ".repo/project-objects" / (upstream + ".git")])
        repo = None
        for candidate in candidates:
            if not candidate.exists():
                continue
            if git(candidate, "cat-file", "-e", revision + "^{commit}", capture_output=True).returncode == 0:
                repo = candidate
                break
        if repo is None:
            if fetch != "yes":
                raise SystemExit("REFERENCE_PIN_MISSING: " + project + " " + revision +
                                 "; use --fetch-reference once or set TREEFORGE_AOSP_SOURCE to a pinned checkout")
            need(cached.resolve() == cached, "linked reference cache")
            cached.parent.mkdir(parents=True, exist_ok=True)
            if not cached.exists():
                subprocess.run(["git", "init", "--bare", "--quiet", str(cached)], env=env, check=True)
            need(git(cached, "rev-parse", "--is-bare-repository", check=True,
                     capture_output=True).stdout.strip() == b"true", "invalid bare reference cache")
            git(cached, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags", "--depth=1",
                "https://android.googlesource.com/" + upstream, revision, check=True)
            repo = cached
        def read(*args):
            return git(repo, *args, check=True, stdout=subprocess.PIPE).stdout
        need(read("cat-file", "-t", revision).strip() == b"commit", "reference is not a commit")
        tree = read("rev-parse", revision + "^{tree}").decode().strip()
        expected = {}
        for row in read("ls-tree", "-rz", "--full-tree", revision).split(b"\0"):
            if not row:
                continue
            meta, rel = row.split(b"\t", 1)
            mode, typ, oid = meta.split()
            need(typ == b"blob" and mode in (b"100644", b"100755", b"120000"),
                 "unsupported reference entry: " + os.fsdecode(rel))
            expected[os.fsdecode(rel)] = (mode, oid)
        need(expected, "empty AOSP reference tree")
        return tree, expected, read

    # Legacy Device Toolchain left sibling Blueprint packages inside these
    # projects. They are not part of the pinned Git tree. Permit only the
    # reviewed file sets and bytes; a marker alone never establishes ownership.
    reviewed_stages = {
        "packages/modules/adb/treeforge_device_recovery_adbd": {
            "adb_diagnostics.cpp": "815ec396cd2d361845ff99a7a7a0cf7d473b42404a3a37bc61899d7c0a1e3ece",
            "Android.bp": "65efec061fc8b20c072024b5206b4912c1b1e6344defe262bf18a7e59d5429c7"
        },
        "system/extras/partition_tools/treeforge_device_lplayout": {
            "Android.bp": "ef4a1edc72381ea9a1ce3bdaa5f0c57f474f45a4cd422fad4cb798de3fce6be3",
            "lplayout.cpp": "6b5b4cf09bbbb1861283bb79c9594af177ad4fb24b2215314d82813c47f3a98e"
        },
        "system/extras/partition_tools/treeforge_device_raw_update_verify": {
            "Android.bp": "fb0920f4ff1c15c268cb01d64a39289591c5f12e4df8c3268398aedf603480e3",
            "avb_pair_verify.cpp": "7354acfa3f41eb7f607da44fbb3a5e747860fb23c4c33ff6c7dd1e5a0579105b",
            "owner_signature.cpp": "cfa0e8b7c7e62dcd041f75d2ade548ae954080430137f14b51c1d7c21ec715e5",
            "owner_signature.hpp": "0a7feddd7926a1315c9849a45a541053858e74bb1d6fc6ec434b52c698edd0eb",
            "raw_manifest_verify.cpp": "3cb21f3ac2784e895628105e0e609312b50e32586c4babb68df03fb06048f6d1"
        },
        "system/extras/partition_tools/treeforge_device_vkb": {
            "Android.bp": "610e9b905e5fb4a7f5cd9d4a373487fe803ae6b26cd92f3d99a58566d801095f",
            "vkb.cpp": "7f557253f809a4f75c65f24a861628bcf159516647c4b3d5c34b2a5a5daf7a49"
        },
        "system/extras/partition_tools/treeforge_device_zstd": {
            "Android.bp": "71236ff0c72e9dac250e947c5232c06bd6c1bb211c3d694182f035dbf54e5c22",
            "zstd_decompress.c": "3a275565b061a0ab99b41ff1ecd33bb967f1700d26dd19073ce9ee38fb4ba0b8"
        },
        "system/extras/verity/fec/treeforge_device_tools": {
            "Android.bp": "4ddc9cd5024f89c4614c58efd5e66e7c552541fb4cac9cacfdc2768496810c77",
            "image.cpp": "e40e5b18e76d88a86eee6d11a9bab54aa13733c96596e7bcd9b8a0d54986ba8f",
            "image.h": "094e085a80e4b2aa78aa8a8bbec36386b8337e499093f1ad94c1a60b0f055bbd",
            "main.cpp": "989e131dc6e7100e21aba39c544a85d12429dd31386d56ae3e8d3804d6caee26"
        }
    }

    def check_stage(folder, key, expected):
        prefix = folder.relative_to(owner).as_posix() + "/"
        need(not any(rel.startswith(prefix) for rel in expected), "stage overlaps pinned AOSP: " + key)
        files = dict(reviewed_stages[key])
        def marker(value):
            return hashlib.sha256(value).hexdigest()
        files[".treeforge-device-toolchain-stage"] = marker(b"treeforge-device-toolchain-v1\n")
        legacy = ".treeforge-zstd-stage"
        if key.endswith("/treeforge_device_zstd") and (folder / legacy).is_file():
            files[legacy] = marker(b"TreeForge device toolchain zstd stage v1\n")
        actual = {p.name for p in folder.iterdir()}
        if actual != set(files):
            raise SystemExit("REFERENCE_STAGE_FILESET: " + key + " differences=" +
                             ",".join(sorted(actual ^ set(files))))
        for leaf, digest in files.items():
            path = folder / leaf
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    hashlib.sha256(path.read_bytes()).hexdigest() != digest):
                raise SystemExit("REFERENCE_STAGE_DRIFT: " + key + "/" + leaf)
        return files

    def source_guard(expected):
        stages = {}
        need(owner.resolve(strict=True) == owner, "linked SS source project")
        differences = []
        seen = set()
        def paths(folder):
            for child in sorted(folder.iterdir()):
                if child == owner / ".git":
                    continue
                if stat.S_ISDIR(child.lstat().st_mode):
                    key = child.relative_to(sources / "aosp").as_posix()
                    if key in reviewed_stages:
                        stages[key] = check_stage(child, key, expected)
                    else:
                        yield from paths(child)
                else:
                    yield child
        for path in paths(owner):
            rel = path.relative_to(owner).as_posix()
            info = path.lstat()
            if rel not in expected:
                raise SystemExit("REFERENCE_EXTRA: " + project + "/" + rel)
            if stat.S_ISLNK(info.st_mode):
                mode, data = b"120000", os.fsencode(os.readlink(path))
            elif stat.S_ISREG(info.st_mode):
                mode = b"100755" if info.st_mode & stat.S_IXUSR else b"100644"
                data = path.read_bytes()
            else:
                raise SystemExit("REFERENCE_SPECIAL: " + rel)
            # Git's blob ID includes the object header, not just the file bytes.
            blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest().encode()
            if (project == "external/boringssl" and rel == "Android.bp"
                    and mode == expected[rel][0] == b"100644" and blob != expected[rel][1]):
                overlay = reviewed_boringssl_visibility(data, expected[rel][1])
                if overlay:
                    stages["external/boringssl/Android.bp"] = overlay
                    print("REFERENCE_REVIEWED_OVERLAY=libcrypto_static_visibility PROJECT=" + project)
                    seen.add(rel)
                    continue
            if (filesystem_recipe is not None and project == "external/e2fsprogs"
                    and rel in ("debugfs/xattrs.c", "e2fsck/pass1.c")
                    and mode == expected[rel][0] == b"100644" and blob != expected[rel][1]):
                upstream_bytes = read_blob("cat-file", "blob", expected[rel][1].decode("ascii"))
                rendered = filesystem_recipe(rel, upstream_bytes)
                if rendered != upstream_bytes and rendered == data:
                    stages[project + "/" + rel] = {
                        "upstream_blob": expected[rel][1].decode("ascii"),
                        "actual_sha256": hashlib.sha256(data).hexdigest(),
                    }
                    print("REFERENCE_REVIEWED_OVERLAY=filesystem_recipe FILE=" + rel)
                    seen.add(rel)
                    continue
            # Windows project files can be checked out with CRLF instead of LF.
            # Accept only an exact, whole-file EOL conversion in either direction.
            if (project in ("external/lz4", "external/zstd")
                    and (re.fullmatch(r"build/VS[0-9]{4}/.+", rel)
                         or rel.lower().endswith((".cmd", ".bat", ".sln", ".vcproj",
                                                  ".vcxproj", ".vcxproj.filters", ".rc")))
                    and mode == expected[rel][0] and mode in (b"100644", b"100755")
                    and blob != expected[rel][1]):
                pinned = read_blob("cat-file", "blob", expected[rel][1].decode("ascii"))
                def crlf_pair(lf, crlf):
                    return (b"\n" in lf and b"\r" not in lf and b"\0" not in lf
                            and lf.replace(b"\n", b"\r\n") == crlf)
                if crlf_pair(pinned, data) or crlf_pair(data, pinned):
                    stages[project + "/" + rel] = {
                        "upstream_blob": expected[rel][1].decode("ascii"),
                        "actual_sha256": hashlib.sha256(data).hexdigest(),
                        "checkout_eol": "CRLF" if b"\r" in data else "LF",
                    }
                    print("REFERENCE_EOL_ONLY=" + project + "/" + rel)
                    seen.add(rel)
                    continue
            if (mode, blob) != expected[rel]:
                reason = "MODE" if mode != expected[rel][0] else "CONTENT"
                differences.append("REFERENCE_" + reason + "_DIFFERS: " + project + "/" + rel)
            seen.add(rel)
        missing = expected.keys() - seen
        differences.extend("REFERENCE_MISSING: " + project + "/" + rel for rel in sorted(missing))
        if differences:
            for detail in differences[:32]:
                print(detail, flush=True)
            raise SystemExit("REFERENCE_TREE_MISMATCH: " + project + " COUNT=" + str(len(differences)))
        print("REFERENCE_TREE=PASS PROJECT=" + project + " FILES=" + str(len(seen)) + " TREE=" + tree)
        print("REFERENCE_REVIEWED_STAGES=" + str(len(stages)))
        return stages

    tree, expected, read_blob = reference_tree()
    if pristine is not None:
        # Materialize only the Git owner, never the imported device-tool edits.
        import tarfile
        need(project == "external/e2fsprogs" and filesystem_recipe is None and
             pristine.resolve(strict=True) == pristine and root / "out" in pristine.parents,
             "invalid filesystem reference destination")
        sources = pristine
        owner = sources / "aosp" / project
        archive = pristine / "e2fsprogs.tar"
        if not archive.exists():
            need(not owner.exists() and not archive.is_symlink(), "unexpected reference staging files")
            owner.mkdir(parents=True)
            raw = read_blob("archive", "--format=tar", revision)
            with archive.open("xb") as stream:
                stream.write(raw)
            with tarfile.open(archive, "r:") as bundle:
                members = bundle.getmembers()
                need(all(m.isdir() or m.isfile() or m.issym() for m in members),
                     "special entry in e2fsprogs archive")
                bundle.extractall(owner, members=members, filter="data")
        need(archive.is_file() and not archive.is_symlink(), "invalid filesystem reference archive")
        need(owner.resolve(strict=True) == owner, "linked private owner")
        for path in owner.rglob("*"):
            if path.is_symlink():
                need(path.resolve().is_relative_to(owner) and not os.path.isabs(os.readlink(path)),
                     "external filesystem reference link: " + str(path))
    return tree, len(expected), source_guard(expected)
