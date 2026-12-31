"""Additional source evidence for the ARM64 Recovery candidates only."""
import hashlib
import re
import subprocess
import xml.etree.ElementTree as ET

from ss_development import need


def llvm(plan, prefix, document, references, platform):
    base = "external/llvm-libc/"
    expected = {base + "src/" + x for x in ("stdlib/bsearch.cpp", "string/strlcat.cpp",
                                           "string/strlcpy.cpp")}
    inputs = plan["InputSHA256"]
    observed = {a["CompileSource"][len(prefix):] for a in plan["Actions"]
                if (a.get("CompileSource") or "").startswith(prefix + base)}
    verified = set()
    for rel in sorted(observed & expected):
        record = document(rel, prefix + rel, inputs)
        references[rel] = record
        if record["status"] != "pinned_blob":
            continue
        data = (platform / rel).read_bytes()
        if (hashlib.sha256(data).hexdigest() == record["sha256"] and
                b"// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception" in data[:1024].splitlines()):
            verified.add(rel)
    return dict(role=plan["Role"], expected=sorted(expected), observed=sorted(observed),
                verified=sorted(verified), complete=observed == expected == verified,
                spdx="Apache-2.0 WITH LLVM-exception")


def aidl(receipts, upstream, local_reference, platform, env, files, notices, out):
    # The source revision of the compiler need not be the platform revision.
    tools = {x["receipt"]["ToolSHA256"] for x in receipts if x["status"] == "captured_aidl"}
    need(len(tools) == 1, "inconsistent AIDL generator identities")
    tool = tools.pop()
    base = "prebuilts/build-tools/"
    binary = base + "linux-x86/bin/aidl"
    manifest = base + "manifest.xml"
    for rel in (binary, manifest):
        files[rel] = upstream(rel, False)
    result = dict(tool_sha256=tool, status="prebuilt_not_verified", policy_clearance=False)
    if not all(files[x]["status"] == "pinned_blob" for x in (binary, manifest)):
        return result
    if files[binary]["sha256"] != tool:
        return dict(result, status="different_tool_binary")
    data = (platform / manifest).read_bytes()
    need(hashlib.sha256(data).hexdigest() == files[manifest]["sha256"], "tool manifest changed")
    project = "system/tools/aidl"
    name = "platform/system/tools/aidl"
    entries = [e for e in ET.fromstring(data).findall("project") if e.get("path") == project]
    need(len(entries) == 1 and entries[0].get("name") == name, "unexpected generator owner")
    rev = entries[0].get("revision", "")
    need(re.fullmatch("[0-9a-f]{40}", rev), "unlocked generator source")
    result.update(project=project, revision=rev, upstream=name, manifest=files[manifest]["sha256"])
    repo = local_reference(project, name, rev)
    if repo is None:
        return dict(result, status="missing_generator_tree")
    # Compare the local copies with the generator revision, not the platform
    # tag. Do not trust an unrelated local checkout's Apache declaration.
    checks = {}
    for leaf in ("Android.bp", "NOTICE"):
        path = platform / project / leaf
        if not path.is_file() or path.resolve() != path or path.stat().st_size > 4 * 1024 * 1024:
            return dict(result, status="missing_generator_document")
        body = path.read_bytes()
        oid = hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()
        tree = subprocess.check_output(["git", "--git-dir", str(repo), "ls-tree", "-z",
                                        rev, "--", leaf], env=env)
        if tree != f"100644 blob {oid}\t{leaf}\0".encode():
            return dict(result, status="generator_document_differs", document=leaf)
        checks[leaf] = hashlib.sha256(body).hexdigest()
        if leaf == "NOTICE":
            notice = body
    if checks != {"Android.bp": "822f933c4f2e37adc05768f69769b04f9823f6205ee624a908ad6a9a93dadb40",
                  "NOTICE": "38751245389e1e23f73e6f5384b5cbe7fa972cc4410c5adc9c04b082a0b9561a"}:
        return dict(result, status="unreviewed_generator_terms")
    key = checks["NOTICE"]
    dest = out / "notices" / key
    if not dest.exists():
        dest.write_bytes(notice)
    need(dest.read_bytes() == notice, "generator notice copy drift")
    notices.add(key)
    # The installed generator may come from a different revision than the
    # platform. Compare selected NDK emitters with that exact tree, offline.
    emitters = {}
    for leaf in ("generate_ndk.cpp", "aidl_to_ndk.cpp", "aidl_to_cpp_common.cpp"):
        tree = subprocess.check_output(["git", "--git-dir", str(repo), "ls-tree", "-z",
                                        rev, "--", leaf], env=env)
        match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\t" + re.escape(leaf.encode()) + rb"\x00", tree)
        if not match:
            emitters[leaf] = dict(status="not_in_generator_tree")
            continue
        blob = match[1].decode()
        row = emitters[leaf] = dict(blob=blob, status="generator_bytes_unavailable")
        path = platform / project / leaf
        body = None
        if path.is_file() and path.resolve() == path and path.stat().st_size <= 4194304:
            data = path.read_bytes()
            if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == blob:
                body = data
        if body is None:
            cached = subprocess.run(["git", "--git-dir", str(repo), "cat-file", "blob", blob],
                                    env=env, capture_output=True)
            if cached.returncode or len(cached.stdout) > 4194304:
                continue
            body = cached.stdout
        need(hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() == blob,
             "generator emitter drift: " + leaf)
        row.update(status="pinned_blob", sha256=hashlib.sha256(body).hexdigest(),
                   apache_header=b"Licensed under the Apache License, Version 2.0" in body[:2048])
    result["ndk_emitters"] = emitters
    for leaf, row in emitters.items():
        print(f"SS_AIDL_EMITTER={leaf} STATUS={row['status']} APACHE_HEADER={row.get('apache_header')}")
    return dict(result, status="generator_documents_verified", documents=checks,
                spdx="Apache-2.0", scope="generator only; interface and generated output separate")
