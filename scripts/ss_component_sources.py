"""Candidate-only component sources and AIDL evidence. No license selection."""
import base64
import json
import os
from pathlib import Path
import re

from ss_development import need, digest
from ss_license_review import sha


CHROME = "external/libchrome/base/third_party/"
ZSTD = "external/zstd/lib/dictBuilder/"
SPECIAL = {
    ZSTD + "divsufsort.c": (b"Permission is hereby granted", b"*/"),
    CHROME + "dynamic_annotations/dynamic_annotations.c": (b"Google Inc.", b"*/"),
    CHROME + "icu/icu_utf.cc": (b"Unicode, Inc.", b"*/"),
    CHROME + "nspr/prtime.cc": (b"MPL 1.1/GPL 2.0/LGPL 2.1", b"END LICENSE BLOCK ***** */"),
}


def collect(lanes, upstream, platform, work, provider):
    files = {}
    dest = work / "component-review" / provider

    def add(rel, expected=None):
        if rel not in files:
            row = upstream(rel, False)
            need(row["status"] == "pinned_blob", "component source not pinned: " + rel)
            data = (platform / rel).read_bytes()
            need(sha(data) == row["sha256"], "component input changed: " + rel)
            path = dest / "source" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files[rel] = row
        if expected is not None:
            need(files[rel]["sha256"] == expected, "component receipt mismatch: " + rel)

    for lane in lanes.values():
        for project, group in lane["component_terms"].items():
            add(project + "/Android.bp")
            for row in group["notices"].values():
                add(row["path"], row["sha256"])
            for rel in group["files"]:
                add(rel, lane["compile_inputs"][rel]["sha256"])
        for iface, entry in lane["aidl"].items():
            family = iface.rsplit(".", 1)[-1]
            add("hardware/interfaces/" + family + "/aidl/Android.bp")
            for origin in entry["origins"].values():
                row = origin["source"]
                add(row["path"], row["sha256"])
    if "external/zstd/Android.bp" in files:
        need(ZSTD + "divsufsort.c" in files, "review zstd source selection")
        add(ZSTD + "divsufsort.h")
    if "external/libchrome/Android.bp" in files:
        for folder, stem in (("nspr", "prtime"), ("icu", "icu_utf"),
                             ("dynamic_annotations", "dynamic_annotations")):
            prefix = CHROME + folder + "/"
            need(any(p.startswith(prefix) for p in SPECIAL if p in files), "missing " + folder)
            for leaf in ("LICENSE", "README.chromium", stem + ".h"):
                add(prefix + leaf)
    return files


def aidl_origins(receipt, doc):
    # Map each direct NDK unit and its three headers. Previous API dumps
    # are still part of the digest-bound group, not direct producers.
    iface = receipt["Interface"]
    lane = doc["distribution"]["executable"]["aidl"][iface]
    need(lane["generation_key"] == receipt["Key"] and
         lane["output_sha256"] == receipt["Outputs"], "AIDL lane changed")
    mapping = {}
    for key, value in receipt["Inputs"].items():
        origin = lane["origins"][key]
        src = origin["source"]
        need(src["status"] == "pinned_blob" and src["sha256"] == value
             and doc["component_sources"][src["path"]]["sha256"] == value, "AIDL source drift")
        if not key.startswith("input/"):
            continue
        rel = key.removeprefix("input/").removesuffix(".aidl")
        folder, name = rel.rsplit("/", 1)
        stem = name[1:] if re.match(r"I[A-Z]", name) else name
        unit = "src/" + rel + ".cpp"
        need(lane["compiled"].get(unit) == receipt["Outputs"][unit], "missing compiled AIDL unit")
        paths = [unit] + ["include/aidl/" + folder + "/" + h + ".h"
                          for h in (name, "Bn" + stem, "Bp" + stem)]
        for path in paths:
            need(path not in mapping, "ambiguous AIDL output: " + path)
            mapping[path] = dict(input_path=src["path"], input_sha256=value,
                                 input_apache_header=origin["apache_header"])
    need(set(mapping) == set(receipt["Outputs"]), "unmapped NDK outputs: " + iface)
    return mapping


def generated(package, doc):
    directory = os.environ.get("TREEFORGE_SS_AIDL_CACHE")
    result = {}
    for row in doc["input_review"]:
        if row.get("status") != "captured_aidl":
            continue
        receipt = row["receipt"]
        iface = receipt["Interface"]
        need(iface not in result and re.fullmatch(r"android\.hardware\.(boot|health|fastboot)", iface),
             "unexpected AIDL group")
        entry = result[iface] = dict(key=receipt["Key"], output_rights_inferred=False,
                                     status="hashes_only", files={})
        if not directory:
            continue
        alias, leaf = row["path"].split("/")
        need(leaf == "Android.bp" and re.fullmatch(r"ssaidl_[a-zA-Z0-9_]+", alias), "AIDL alias")
        path = Path(directory) / (alias + ".json")
        need(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
             and 65 < path.stat().st_size <= 64 * 1024 * 1024, "unsafe AIDL cache: " + alias)
        raw = path.read_bytes()
        need(raw[:65] == (sha(raw[65:]) + "\n").encode(), "AIDL cache checksum: " + alias)
        bundle = json.loads(raw[65:])
        need(bundle["Key"] == receipt["Key"] and set(bundle["Outputs"]) == set(receipt["Outputs"]),
             "AIDL cache key or output set mismatch: " + alias)
        origins = aidl_origins(receipt, doc)
        for rel, value in bundle["Outputs"].items():
            need(re.fullmatch(r"(?:src/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.cpp|"
                              r"include/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.h)", rel), "AIDL output path")
            data = base64.b64decode(value, validate=True)
            expected = receipt["Outputs"][rel]
            need(data and sha(data) == expected, "generated AIDL changed: " + rel)
            dst = package / "ss/component-review/generated" / iface / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            need(digest(dst) == expected, "generated copy mismatch")
            entry["files"][rel] = dict(sha256=expected, direct_origin=origins[rel],
                spdx_lines=[line.strip()[:256] for line in data.decode("utf-8").splitlines()
                            if "SPDX-License-Identifier:" in line],
                apache_header=b"Licensed under the Apache License, Version 2.0" in data[:2048])
        entry.update(status="bytes_verified", cache_sha256=sha(raw))
    expected = {iface for lane in doc["distribution"].values() for iface in lane["aidl"]}
    need(set(result) == expected, "missing AIDL interface receipt")
    return result


# Reference copies only. The upstream notice preserves the alternatives,
# including the later-version options; this is not a license election.
NSPR_TEXTS = {
    "MPL-1.1": (25755, "f849fc26a7a99981611a3a370e83078deb617d12a45776d6c4cada4d338be469"),
    "GPL-2": (17984, "edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6"),
    "LGPL-2.1": (26419, "20e50fe7aae3e56378ebf0417d9de904f55a0e61e4df315333e632a4d3555d95"),
}


def nspr_references(package, chunks):
    directory = os.environ.get("TREEFORGE_NSPR_TEXT_DIR")
    if not directory:
        return {}
    root = Path(directory)
    need(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
         "invalid NSPR reference directory")
    dest = package / "ss/component-review/nspr-licenses"
    dest.mkdir(parents=True, exist_ok=False)
    refs = {}
    for leaf, (size, expected) in NSPR_TEXTS.items():
        src = root / leaf
        need(src.is_file() and src.resolve(strict=True) == src and src.stat().st_size == size,
             "missing or unexpected NSPR reference: " + leaf)
        data = src.read_bytes()
        need(sha(data) == expected, "NSPR reference digest mismatch: " + leaf)
        dst = dest / (leaf + ".txt")
        dst.write_bytes(data)
        need(digest(dst) == expected, "archived NSPR reference drift: " + leaf)
        refs[leaf] = dict(path=dst.relative_to(package).as_posix(), sha256=expected, size=size)
    chunks.append(b"\nNSPR prtime.cc and prtime.h: see ss/component-review/nspr-licenses/ "
                  b"for reference texts of the alternatives in the upstream notices. "
                  b"No license selected by this review.\n")
    return refs


def package_sources(work, package, name, doc, chunks):
    records = doc["component_sources"]
    additions = {}
    for rel, row in sorted(records.items()):
        need(row["status"] == "pinned_blob" and rel == row["path"] and not Path(rel).is_absolute()
             and ".." not in Path(rel).parts, "invalid component record")
        src = work / "component-review" / name / "source" / rel
        need(src.resolve(strict=True) == src, "linked component input")
        data = src.read_bytes()
        need(sha(data) == row["sha256"], "component evidence drift: " + rel)
        dst = package / "ss/component-review/source" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        need(digest(dst) == row["sha256"], "component package drift")
        if rel in SPECIAL:
            marker, end = SPECIAL[rel]
            body = data[:data.index(end) + len(end)]
            need(marker in body and len(body) <= 16384, "review changed banner: " + rel)
        elif rel.startswith(CHROME) and rel.endswith("/LICENSE"):
            body = data
        else:
            continue
        additions[rel] = sha(body)
        chunks.extend([b"\n" + b"=" * 72 + b"\n", rel.encode() + b"\n\n", body, b"\n"])
    nspr = {}
    references = {}
    if CHROME + "nspr/prtime.cc" in records:
        for leaf in ("prtime.cc", "prtime.h", "LICENSE"):
            rel = CHROME + "nspr/" + leaf
            body = (package / "ss/component-review/source" / rel).read_bytes()
            need(sha(body) == records[rel]["sha256"] and
                 b"MPL 1.1/GPL 2.0/LGPL 2.1" in body and
                 b"END LICENSE BLOCK" in body, "NSPR alternative notice drift: " + leaf)
            nspr[leaf] = records[rel]["sha256"]
        references = nspr_references(package, chunks)
        print(f"SS_NSPR={name} NOTICE_BLOCKS={len(nspr)} REFERENCE_TEXTS={len(references)} LICENSE_SELECTED=NO")
    outputs = generated(package, doc)
    if outputs:
        mapped = [f for group in outputs.values() for f in group["files"].values()]
        print(f"SS_AIDL_ORIGINS={name} MAPPED={len(mapped)} "
              f"INPUT_APACHE={sum(f['direct_origin']['input_apache_header'] for f in mapped)} "
              f"OUTPUT_SPDX={sum(bool(f['spdx_lines']) for f in mapped)} RIGHTS_INFERRED=NO")
    count = sum(len(entry["files"]) for entry in outputs.values())
    headers = sum(f["apache_header"] for entry in outputs.values() for f in entry["files"].values())
    print(f"SS_COMPONENT_KIT={name} FILES={len(records)} EXTRA_NOTICES={len(additions)} "
          f"AIDL_GROUPS={len(outputs)} GENERATED={count} APACHE_HEADERS={headers}")
    return dict(source_files=records, extra_notice_sha256=additions, generated=outputs,
                scope="selected compile units, supporting materials and interface inputs; not a full build tree",
                nspr_reference_texts=references,
                nspr_notice_blocks=nspr, nspr_license_selected=False,
                policy_clearance=False, release_eligible=False)
