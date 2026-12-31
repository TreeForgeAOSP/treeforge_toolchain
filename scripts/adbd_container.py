"""Offline stock adbd identity checks. Not signature or completeness verification."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import zipfile

MODULE = "com.android.adbd"
RELEASE = "android-15.0.0_r36"
PROVIDER = "aosp-adbd-" + RELEASE + "-arm64"
CAPEX = MODULE + ".capex"
APEX = MODULE + ".apex"
LIMIT = 128 << 20


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pins(root):
    home = root / "providers/aosp-adbd" / (RELEASE + "-arm64")
    doc = json.loads((home / "manifest.json").read_bytes())
    policy = (home / "PAYLOAD-NOT-IN-GIT.md").read_text()
    match = re.findall(r"Accepted SHA-256:\s+([a-f0-9]{64})\b", policy)
    row, = doc["files"]
    require(doc["name"] == "aosp-adbd" and doc["architecture"] == "arm64"
            and row["module"] == MODULE and row["path"] == "apex/" + APEX
            and row["android_path"] == "/system/apex/" + CAPEX
            and "rootfs" + row["android_path"] in policy and len(match) == 1
            and re.fullmatch("[0-9a-f]{64}", row["sha256"]), "review stock adbd contract")
    return match[0], row["sha256"]


def varint(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        require(pos < len(data), "truncated manifest")
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("invalid manifest varint")


def identity(data):
    # ApexManifest protobuf: name=1, version=2. Don't assume wire order.
    fields, pos = {}, 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        key, wire = tag >> 3, tag & 7
        require(key > 0 and wire in (0, 1, 2, 5), "invalid manifest tag")
        if wire == 0:
            value, pos = varint(data, pos)
        else:
            if wire == 2:
                size, pos = varint(data, pos)
            else:
                size = 8 if wire == 1 else 4
            require(size <= len(data) - pos, "invalid manifest length")
            value = data[pos:pos + size]
            pos += size
        if key in (1, 2):
            require(key not in fields and wire == (2 if key == 1 else 0), "ambiguous manifest")
            fields[key] = value
    require(fields.get(1) == MODULE.encode() and fields.get(2, 0) > 0, "wrong adbd identity")
    return fields[2]


def parse(raw, outer):
    require(0 < len(raw) <= LIMIT, "container size")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = set(z.namelist())
        require(len(names) == len(z.infolist()), "duplicate ZIP members")
        def read(name, limit):
            require(name in names, "missing member: " + name)
            item = z.getinfo(name)
            require(not item.is_dir() and 0 < item.file_size <= limit, "member size: " + name)
            with z.open(item) as f:
                body = f.read(limit + 1)
            require(len(body) == item.file_size, "short member: " + name)
            return body
        version = identity(read("apex_manifest.pb", 1 << 20))
        pubkey = sha(read("apex_pubkey", 1 << 20))
        read("AndroidManifest.xml", 2 << 20)
        if not outer:
            require("original_apex" not in names, "nested CAPEX")
            read("apex_payload.img", LIMIT)
            return dict(version=version, pubkey=pubkey, apex=sha(raw))
        require("apex_payload.img" not in names, "mixed APEX/CAPEX")
        inner = parse(read("original_apex", LIMIT), False)
        require((version, pubkey) == (inner["version"], inner["pubkey"]),
                "outer and inner version or public key differ")
        return dict(inner, capex=sha(raw))


def compare(raw, outer, expected):
    row = parse(raw, outer)
    row["manifest_match"] = row["apex"] == expected[1]
    row["policy_match"] = row.get("capex") == expected[0]
    row["paired"] = row["manifest_match"] and row["policy_match"]
    row["standalone_match"] = not outer and row["manifest_match"]
    return row


def installed(base):
    for product in ("module_arm64", "generic_arm64"):
        for name in (CAPEX, APEX):
            yield base / "target/product" / product / "system/apex" / name


def select(root, base):
    # Revision 2 ships the standalone APEX. Never reinterpret the install
    # path as the archive path, or silently extract a different container.
    expected = pins(root)
    for path in installed(base):
        if path.name != APEX or not path.exists():
            continue
        require(path.resolve(strict=True) == path and path.is_file()
                and path.stat().st_size <= LIMIT, "unsafe installed APEX")
        if compare(path.read_bytes(), False, expected)["standalone_match"]:
            return path
    raise ValueError("no installed APEX matches revision 2; run ./scripts/release --audit-adbd")


def self_test():
    def container(inner=None, key=b"key", version=1, name=MODULE):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("apex_manifest.pb", bytes([10, len(name)]) + name.encode() + bytes([16, version]))
            z.writestr("apex_pubkey", key)
            z.writestr("AndroidManifest.xml", b"fixture")
            z.writestr("apex_payload.img" if inner is None else "original_apex",
                       b"fixture" if inner is None else inner)
        return buf.getvalue()
    inner = container()
    outer = container(inner)
    matched = (sha(outer), sha(inner))
    require(compare(outer, True, matched)["paired"], "fixture pair rejected")
    require(not compare(inner, False, matched)["paired"], "raw APEX accepted as CAPEX")
    require(compare(inner, False, matched)["standalone_match"], "standalone APEX rejected")
    require(not compare(outer, True, matched)["standalone_match"], "CAPEX accepted as standalone")
    require(not compare(inner, False, (sha(inner), sha(outer)))["standalone_match"],
            "wrong standalone pin accepted")
    for pair in ((sha(inner), sha(inner)), (sha(outer), sha(outer))):
        require(not compare(outer, True, pair)["paired"], "fixture pin mismatch accepted")
    for raw in (inner, container(inner, key=b"other"), container(inner, version=2),
                container(container(name="wrong")), container(outer)):
        try:
            parse(raw, True)
        except ValueError:
            continue
        raise ValueError("invalid fixture accepted")
    print("ADBD_IDENTITY_FIXTURES=PASS")


def audit(root, extra):
    self_test()
    expected = pins(root)
    matrix = json.loads((root / "manifests" / RELEASE / "tool-build-matrix.json").read_bytes())
    print("ADBD_MATRIX_PRODUCT=" + matrix["build_products"]["runtime"])
    print("ADBD_POLICY_CAPEX=" + expected[0] + " MANIFEST_APEX=" + expected[1])
    workspace = Path(os.environ.get("TREEFORGE_ROOT") or root.parent / "treeforge")
    checkout = Path(os.environ.get("TREEFORGE_AOSP_SOURCE") or workspace / "aosp")
    bases = [root / "out/build/aosp/arm64", checkout / "out-treeforge-adb-fastboot-baseline",
             checkout / "out", workspace / "out-treeforge-adb-fastboot-baseline"]
    paths = [p for base in bases for p in installed(base)]
    paths.append(root / "dist/assets" / (PROVIDER + ".tar.xz"))
    for home in (root / "dist/stage" / PROVIDER,
                 root / ".providers/aosp-adbd" / (RELEASE + "-arm64")):
        for folder in (home, home / "payload"):
            for rel in ("apex", "rootfs/system/apex"):
                paths.extend(folder / rel / name for name in (APEX, CAPEX))
    if extra:
        paths = []  # Audit only the supplied artifacts, not unrelated product builds.
    for arg in extra:
        path = Path(arg).expanduser().resolve(strict=True)
        paths.extend(installed(path) if path.is_dir() else [path])
    rows = []
    def report(label, raw, outer, member=None):
        try:
            result = compare(raw, outer, expected)
        except (ValueError, zipfile.BadZipFile, RuntimeError, EOFError) as exc:
            print("ADBD_REJECTED=" + label, "SHA256=" + sha(raw), str(exc))
            rows.append(dict(paired=False))
            return
        if member is not None:
            wanted = "rootfs/system/apex/" + CAPEX if outer else "apex/" + APEX
            require(member == PROVIDER + "/payload/" + wanted, "unexpected provider path: " + member)
        rows.append(result)
        print("ADBD_ARTIFACT=" + label, json.dumps(result, sort_keys=True))
    for path in dict.fromkeys(paths):
        if not path.exists():
            continue
        require(path.is_file() and not path.is_symlink(), "linked or non-file input: " + str(path))
        if path.name.endswith(".tar.xz"):
            require(path.stat().st_size <= LIMIT * 2, "oversized release archive")
            seen = set()
            with tarfile.open(path, "r|xz") as stream:
                for item in stream:
                    leaf = Path(item.name).name
                    if leaf not in (APEX, CAPEX):
                        continue
                    require(item.isfile() and item.name not in seen and 0 < item.size <= LIMIT,
                            "invalid archive member")
                    seen.add(item.name)
                    report(str(path) + ":" + item.name, stream.extractfile(item).read(), leaf == CAPEX,
                           item.name)
            require(len(seen) == 1, "expected exactly one adbd container in archive")
        else:
            require(path.suffix in (".capex", ".apex") and path.stat().st_size <= LIMIT,
                    "expected an APEX, CAPEX or provider tar.xz")
            report(str(path), path.read_bytes(), path.suffix == ".capex")
    standalone = sum(bool(r.get("standalone_match")) for r in rows)
    print(f"ADBD_AUDIT FILES={len(rows)} STANDALONE_MATCHES={standalone} PAIRED={sum(r['paired'] for r in rows)} "
          "SIGNATURES=NOT_CHECKED RELEASE_ELIGIBLE=NO")
    if not rows:
        print("No retained artifacts found. Supply --adbd-input FILE or an Android OUT_DIR.")
    return bool(rows) and all(r["paired"] or r.get("standalone_match", False) for r in rows)
