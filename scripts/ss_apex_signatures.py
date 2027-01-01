"""Independent, offline signature checks for the packaged SS adbd candidate."""
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from adbd_container import APEX, LIMIT, require, sha
from materialize_apksigner import DEFAULT_PROVIDER_JSON, load_provider


# Run only the byte-pinned avbtool in a separate isolated Python process.
# It performs the signature and tree checks. Bind its embedded key and
# descriptor scope to the public identity and files verified by TreeForge.
AVB_CHECK = """
from pathlib import Path
import hashlib, runpy, sys

def check(valid, reason):
    if not valid:
        raise SystemExit(reason)

api = runpy.run_path('avbtool.py')
avb = api['Avb']()
image = api['ImageHandler']('payload.img', read_only=True)
footer, h, descriptors, _ = avb._parse_image(image)
check(footer and h.algorithm_type and not h.flags, 'unsigned or disabled AVB')
original = footer.original_image_size
data = Path('payload.img').read_bytes()
check(0 < original <= footer.vbmeta_offset and
      footer.vbmeta_offset + footer.vbmeta_size <= len(data) - 64 and
      h.SIZE + h.authentication_data_block_size + h.auxiliary_data_block_size == footer.vbmeta_size,
      'inconsistent AVB bounds')
check(hashlib.sha256(data[:original]).hexdigest() == sys.argv[1], 'unsigned image mismatch')
start = footer.vbmeta_offset + h.SIZE + h.authentication_data_block_size + h.public_key_offset
check(h.public_key_offset + h.public_key_size <= h.auxiliary_data_block_size and
      data[start:start+h.public_key_size] == Path('apex_pubkey').read_bytes(),
      'AVB signing key differs from pinned APEX key')
trees = [d for d in descriptors if isinstance(d, api['AvbHashtreeDescriptor'])]
props = [d for d in descriptors if isinstance(d, api['AvbPropertyDescriptor'])]
check(len(descriptors) == 2 and len(trees) == len(props) == 1 and
      props[0].key == 'apex.key' and props[0].value == b'com.android.adbd',
      'unexpected APEX descriptors')
t = trees[0]
check(not t.partition_name and t.image_size == original and t.tree_offset == original and
      0 < t.tree_size <= footer.vbmeta_offset - original and
      t.data_block_size == t.hash_block_size == 4096 and t.hash_algorithm == 'sha256' and
      len(t.root_digest) == 32 and t.salt.hex() == sys.argv[2], 'unexpected APEX hashtree')
avb.verify_image('payload.img', None, None, False, False)
print('TREEFORGE_AVB_VERIFIED')
"""


def verify_signatures(root, checkout, container, receipt, evidence):
    provider = load_provider(DEFAULT_PROVIDER_JSON)
    jar = root / "output/providers/apksigner/android-sdk-build-tools-35.0.0-linux-x86_64/lib/apksigner.jar"
    jar_hash = provider["upstream"]["apksigner_jar_sha256"]
    avb = checkout / "external/avb/avbtool.py"
    manifest = root / "providers/avbtool/android-15.0.0_r36-linux-x86_64/manifest.json"
    pins = [e["sha256"] for e in json.loads(manifest.read_bytes())["executables"]
            if e["path"] == "bin/avbtool"]
    require(len(pins) == 1, "ambiguous avbtool verifier pin")
    java = shutil.which("java")
    require(java, "Java required for independent APK verification")
    raw, record = container.read_bytes(), receipt.read_bytes()
    require(len(raw) <= LIMIT and sha(raw) == evidence["apex"] and
            sha(record) == evidence["receipt_sha256"], "APEX inputs changed before signature check")
    doc = json.loads(record)
    with tempfile.TemporaryDirectory(prefix="tf-apex-check-") as tmp:
        work = Path(tmp)
        for path, expected in ((jar, jar_hash), (avb, pins[0])):
            require(path.is_file() and path.resolve() == path, "missing or linked verifier: " + path.name)
            body = path.read_bytes()
            require(sha(body) == expected, "verifier pin mismatch: " + path.name)
            (work / path.name).write_bytes(body)
        (work / APEX).write_bytes(raw)

        def run(label, command):
            try:
                result = subprocess.run(command, cwd=work, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        text=True, timeout=120, env={"PATH": os.defpath,
                                        "HOME": tmp, "LC_ALL": "C"})
            except subprocess.TimeoutExpired as exc:
                raise ValueError(label + " timed out") from exc
            require(result.returncode == 0, label + " failed: " + result.stdout[-600:])
            return result.stdout.splitlines()

        lines = run("APK verification", [java, "-Xmx512m", "-cp", jar.name,
                    "com.android.apksigner.ApkSignerTool", "verify", "--verbose", "--print-certs",
                    "--min-sdk-version", "29", "--max-sdk-version", "35", APEX])
        certs = [line for line in lines if re.match(r"Signer #\d+ certificate SHA-256 digest:", line)]
        require("Verified using v2 scheme (APK Signature Scheme v2): true" in lines and
                "Number of signers: 1" in lines and
                certs == ["Signer #1 certificate SHA-256 digest: " + evidence["certificate_sha256"]],
                "APEX requires APK v2 and exactly the pinned certificate")
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            payload, pub = z.read("apex_payload.img"), z.read("apex_pubkey")
        require(sha(payload) == evidence["payload_sha256"] and sha(pub) == evidence["pubkey"],
                "APEX payload or public key drift")
        (work / "payload.img").write_bytes(payload)
        (work / "apex_pubkey").write_bytes(pub)
        report = run("AVB verification", [sys.executable, "-I", "-B", "-c", AVB_CHECK,
                                         doc["UnsignedImageSHA256"], doc["ManifestSHA256"]])
        require(report and report[-1] == "TREEFORGE_AVB_VERIFIED", "AVB verification incomplete")
    require(container.read_bytes() == raw and receipt.read_bytes() == record,
            "APEX inputs changed during signature checks")
    return dict(evidence, independent_signature_verification=True, apk_v2=True,
                avb_signature=True, hashtree=True, apksigner_jar_sha256=jar_hash,
                avbtool_sha256=pins[0], production_trust=False)
