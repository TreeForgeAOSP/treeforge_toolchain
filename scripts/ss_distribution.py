"""SS candidate distribution checks. No release or installation authority."""
from collections import defaultdict
import hashlib
import json
import os
import re
import subprocess

from ss_development import need


def trace(plan, prefix, artifacts, document, upstream, platform):
    projects = ("external/fec", "external/zstd", "external/libchrome", "external/selinux/libselinux")
    producers, sources, files = {}, {}, {}
    inputs = plan["InputSHA256"]
    for action in plan["Actions"]:
        for output in action["Outputs"] or []:
            need(output not in producers, "ambiguous action producer: " + output)
            producers[output] = action
        src = action.get("CompileSource") or ""
        if not src.startswith(prefix) or src in sources:
            continue
        rel = src[len(prefix):]
        project = next((p for p in projects if rel.startswith(p + "/")), None)
        if project:
            sources[src] = project
            files[rel] = document(rel, src, inputs)

    # Declared reachability cannot prove archive extraction or dead stripping.
    routes = {}
    for item in artifacts:
        if item["Image"] == "toolchain" or (item["Path"] == "bin/linker64") != (plan["Role"] == "interpreter"):
            continue
        root = item["BuildOutput"]
        todo, seen, hits = [root], set(), defaultdict(set)
        while todo:
            key = todo.pop()
            if key in seen or (key != root and key.endswith(".so")):
                continue
            seen.add(key)
            action = producers.get(key)
            if action:
                src = action.get("CompileSource")
                if src in sources:
                    hits[sources[src]].add(src[len(prefix):])
                todo.extend(action["Inputs"] or [])
        routes[item["Path"]] = {p: sorted(names) for p, names in hits.items()}
    headers = {}
    if "external/fec" in sources.values():
        for leaf in ("char.h", "rs-common.h", "init_rs.h", "encode_rs.h", "decode_rs.h"):
            rel = "external/fec/" + leaf
            headers[rel] = upstream(rel, False)

    aidl = {}
    for mount, receipt in (plan.get("GeneratedAIDL") or {}).items():
        iface = receipt["Interface"]
        family = iface.rsplit(".", 1)[-1]
        need(family in ("boot", "fastboot", "health") and iface == "android.hardware." + family,
             "unexpected AIDL interface")
        base = "hardware/interfaces/" + family + "/aidl/"
        origins, compiled = {}, {}
        for key, digest in receipt["Inputs"].items():
            group, _, rel = key.partition("/")
            need(re.fullmatch("android/hardware/" + family + r"/[A-Za-z0-9_]+\.aidl", rel),
                 "unrecognized AIDL input: " + key)
            if group == "input" and family == "health":
                owner = base + rel
            elif (group == "previous" and family == "health") or (group == "input" and family != "health"):
                owner = base + "aidl_api/" + iface + ("/3/" if family == "health" else "/1/") + rel
            else:
                raise ValueError("unreviewed AIDL import: " + key)
            record = document(owner, key, receipt["Inputs"])
            header = False
            if record["status"] == "pinned_blob":
                body = (platform / owner).read_bytes()
                need(hashlib.sha256(body).hexdigest() == digest, "changed AIDL input")
                header = b"Licensed under the Apache License, Version 2.0" in body[:2048]
            origins[key] = dict(source=record, apache_header=header)
        alias = mount.removesuffix("Android.bp")
        for action in plan["Actions"]:
            src = action.get("CompileSource") or ""
            if src.startswith(alias):
                rel = src[len(alias):]
                need(rel in receipt["Outputs"] and receipt["Outputs"][rel] == inputs.get(src),
                     "generated AIDL compilation differs from receipt: " + rel)
                compiled[rel] = inputs[src]
        aidl[iface] = dict(origins=origins, compiled=compiled, generation_key=receipt["Key"],
                           output_count=len(receipt["Outputs"]), output_license_inferred=False)
    return dict(compile_inputs=files, supplemental_headers=headers, possible_routes=routes,
                aidl=aidl, archive_extraction_proven=False)


def review(package, name, lanes, contract):
    symbols, pending = {}, []
    raw = (package / "ss/runtime-contract.json").read_bytes()
    need(hashlib.sha256(raw).hexdigest() == contract, "contract changed during review")
    for role, lane in lanes.items():
        for record in list(lane["compile_inputs"].values()) + list(lane["supplemental_headers"].values()):
            if record["status"] != "pinned_blob":
                pending.append(record["path"])
        for iface, entry in lane["aidl"].items():
            matched = sum(x["apache_header"] for x in entry["origins"].values())
            print(f"SS_AIDL_INPUTS={name} INTERFACE={iface} PINNED_APACHE_HEADERS={matched}/"
                  f"{len(entry['origins'])} COMPILED={len(entry['compiled'])}")
            if matched != len(entry["origins"]) or not entry["compiled"]:
                pending.append(iface)
        print(f"SS_COMPILE_INPUTS={name} ROLE={role} COUNT={len(lane['compile_inputs'])}")
    for root in json.loads(raw)["roots"]:
        path = package / "payload" / root["path"]
        need(path.resolve(strict=True) == path and hashlib.sha256(path.read_bytes()).hexdigest()
             == root["sha256"], "changed runtime during symbol review")
        dump = subprocess.check_output(["readelf", "-Ws", str(path)], text=True,
                                       env={**os.environ, "LC_ALL":"C"})
        hits = set()
        for line in dump.splitlines():
            fields = line.split()
            if len(fields) >= 8 and fields[6] != "UND" and fields[3] == "FUNC":
                symbol = fields[7].split("@")[0]
                if re.fullmatch(r"(init|free|encode|decode)_rs_char", symbol):
                    hits.add(symbol)
        if hits:
            symbols[root["path"]] = sorted(hits)
    fec = sorted(path for lane in lanes.values() for path, projects in lane["possible_routes"].items()
                 if "external/fec" in projects)
    print(f"SS_FEC_REVIEW={name} POSSIBLE_ROUTES={','.join(fec) or 'none'} "
          f"DEFINED_SYMBOLS={','.join(symbols) or 'not_observed'} UNVERIFIED={len(pending)}")
    return dict(lanes=lanes, fec_symbol_hits=symbols, outstanding=pending,
                negative_symbol_result_proves_absence=False, policy_clearance=False)


def compositions(work, reports):
    results = {}
    for family, adb, fastboot in (("reference", "aosp-adbd-recovery", "aosp-fastbootd"),
                                  ("treeforge", "treeforge-adbd", "treeforge-fastbootd")):
        paths, names, archives = {}, {}, {}
        for provider in (adb, fastboot, "treeforge-vabc-coordinator"):
            report = reports[provider]
            data = (work / "policy-review" / provider / "runtime-contract.json").read_bytes()
            need(hashlib.sha256(data).hexdigest() == report["runtime_contract_sha256"], "layout drift")
            layout = json.loads(data)
            need(layout["provider"] == provider and not layout["required_external_providers"],
                 "invalid candidate composition")
            archives[provider] = report["archive_sha256"]
            for item in layout["roots"]:
                path, digest, key = item["path"], item["sha256"], item["soname"]
                row = paths.setdefault(path, dict(sha256=digest, providers=[]))
                need(row["sha256"] == digest, "Recovery path collision: " + path)
                row["providers"].append(provider)
                if key:
                    need(names.setdefault(key, path) == path, "conflicting SONAME: " + key)
        need(names.get("ld-android.so") == "rootfs/system/bin/linker64", "loader mapping drift")
        results[family] = dict(archives=archives, paths=paths, sonames=names)
        print(f"SS_RECOVERY_COMPOSITION={family} PATHS={len(paths)} CONFLICTS=0 INSTALLED=NO")
    return dict(schema="treeforge.ss.recovery-composition.v1", profiles=results,
                scope="SS runtime roots only; not a device or consumer test", installation_authorized=False)
