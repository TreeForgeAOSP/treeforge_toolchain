"""Offline candidate checks for SS's standalone adbd APEX (not signature verification)."""
import io
import json
from pathlib import Path
import re
import ssl
import zipfile

from adbd_container import APEX, LIMIT, MODULE, parse, require, sha

PRODUCT = "module_arm64-trunk_staging-eng"
SOURCE = "packages/modules/adb/apex/"
FLAGS = {"etc/" + n for n in ("aconfig_flags.pb", "package.map", "flag.map", "flag.val", "flag.info")}


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate SS receipt key")
    return obj


def verify(artifact, receipt, checkout):
    for path in (artifact, receipt):
        require(path.resolve(strict=True) == path and path.is_file()
                and not path.stat().st_mode & 0o111, "unsafe APEX input: " + path.name)
    require(artifact.name == APEX and artifact.stat().st_size <= LIMIT, "wrong APEX artifact")
    data = receipt.read_bytes()
    doc = json.loads(data, object_pairs_hook=unique)
    require(doc["Version"] == 1 and doc["Product"] == PRODUCT and doc["Name"] == MODULE
            and doc["Artifact"] == APEX and doc["Owner"] == "//:" + MODULE
            and doc["KeyModule"] == "//:" + MODULE + ".key"
            and doc["CertificateModule"] == "//:" + MODULE + ".certificate",
            "unexpected SS adbd product, owner or signing declaration")
    raw = artifact.read_bytes()
    require(len(raw) == doc["Bytes"] and sha(raw) == doc["SHA256"], "APEX artifact drift")
    try:
        identity = parse(raw, False)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            require(z.getinfo("apex_payload.img").compress_type == zipfile.ZIP_STORED
                    and sha(z.read("apex_payload.img")) == doc["PayloadSHA256"]
                    and sha(z.read("apex_manifest.pb")) == doc["ManifestSHA256"],
                    "APEX payload or manifest drift")
    except zipfile.BadZipFile as exc:
        raise ValueError("invalid SS APEX ZIP") from exc

    def source(rel):
        path = checkout / rel
        require(not Path(rel).is_absolute() and ".." not in Path(rel).parts
                and str(Path(rel)) == rel and path.resolve(strict=True) == path
                and path.is_file() and (not rel.endswith((".pk8", ".pem"))
                or rel == SOURCE + MODULE + ".x509.pem"), "invalid public APEX source: " + rel)
        return path.read_bytes()

    cert = ssl.PEM_cert_to_DER_cert(source(SOURCE + MODULE + ".x509.pem").decode("ascii"))
    require(sha(cert) == doc["CertificateSHA256"], "unexpected APEX certificate receipt")
    require(identity["pubkey"] == doc["PayloadKeySHA256"] == sha(source(SOURCE + MODULE + ".avbpubkey"))
            and identity["version"] == doc["ModuleVersion"], "APEX version or public key drift")
    for field in ("UnsignedImageSHA256", "ContextsSHA256", "ConfigSHA256"):
        require(re.fullmatch("[a-f0-9]{64}", doc[field]), "invalid " + field)
    inputs, files = doc["Inputs"], doc["Files"]
    for rel, expected in inputs.items():
        require(sha(source(rel)) == expected, "changed SS APEX input: " + rel)
    require(SOURCE + "apex_manifest.json" in inputs and SOURCE + "Android.bp" in inputs
            and files["etc/init.rc"] == inputs[SOURCE + "adbd.rc"], "missing adbd source binding")
    for path, value in files.items():
        require(re.fullmatch("[a-f0-9]{64}", value), "invalid APEX member hash: " + path)
    seen, modules, arches = set(), set(), set()
    for item in doc["Native"]:
        path, arch, module = item["Path"], item["Arch"], item["Module"]
        folder = "lib64/" if arch == "arm64" else "lib/"
        require(arch in ("arm", "arm64") and path not in seen and (arch, module) not in modules
                and files[path] == item["SHA256"] and
                ((path == "bin/adbd" and arch == "arm64" and module == "//:adbd")
                 or re.fullmatch(folder + r"[A-Za-z0-9_.+-]+\.so", path)), "invalid native member: " + path)
        seen.add(path)
        arches.add(arch)
        modules.add((arch, module))
        producer = item["Producer"]
        if producer.startswith("toolchain:"):
            require(module == "//:libc++" and path == folder + "libc++.so"
                    and not item["PreStripSHA256"] and inputs[producer[10:]] == files[path],
                    "unbound APEX C++ runtime")
        else:
            digest = item["PreStripSHA256"] or files[path]
            require(producer and re.fullmatch("[a-f0-9]{64}", digest) and any(
                plan["Role"] == "apex-native:" + arch and plan["OutputSHA256"].get(producer) == digest
                for plan in doc["Plans"]), "missing native build evidence: " + path)
    require("bin/adbd" in seen and files.keys() - seen == {"etc/init.rc"} | (FLAGS if FLAGS & files.keys() else set()),
            "incomplete or unexpected adbd APEX inventory")
    for arch in arches:
        folder = "lib64/" if arch == "arm64" else "lib/"
        for lib in ("libadb_pairing_auth", "libadb_pairing_connection", "libadb_pairing_server",
                    "libadbconnection_client"):
            require((arch, "//:" + lib) in modules and folder + lib + ".so" in seen,
                    "missing adbd library: " + arch + " " + lib)
    for item in doc["Native"]:
        arch = item["Arch"]
        folder = "lib64/" if arch == "arm64" else "lib/"
        for dep in item["Needed"] or []:
            require((folder + dep in seen) != (dep in (item["External"] or [])),
                    "ambiguous or missing APEX import: " + dep)
        for dep in item["Runtime"] or []:
            require((arch, "//:" + dep) in modules, "missing APEX runtime dependency: " + dep)
    return dict(identity, product=PRODUCT, receipt_sha256=sha(data), payload_sha256=doc["PayloadSHA256"],
                arches=sorted(arches), native_count=len(seen), certificate_sha256=doc["CertificateSHA256"],
                independent_signature_verification=False, installation_authorized=False)
