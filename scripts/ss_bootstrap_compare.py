"""Scratch-only comparison of retained Bootstrap CPIO and embedded FD99 files."""
from dataclasses import replace
import hashlib
import struct
import subprocess
import tarfile

from ss_migration_review import check, digest, read, regular

BASELINE = "20261212-014945-960041-0500"
BASE_PIN = "fe68ebb0a83ac703c583589fab37ed844831cb9c78decf368bb1476da2c224ad"


def retained(bootstrap):
    run = bootstrap / "out/development-provider/runs" / BASELINE
    doc = read(run / "development-provider.json", BASE_PIN)
    asset = "treeforge-bootstrap-tangorpro-android15-runtime.tar.xz"
    path = regular(run / asset)
    check(digest(path) == doc["artifacts"][asset]["sha256"], "retained archive drift")
    payload = {}
    with tarfile.open(path, "r:xz") as archive:
        for member in archive:
            for leaf in ("initramfs.cpio", "initramfs.lz4"):
                if not member.name.endswith("/payload/" + leaf):
                    continue
                pin = doc["runtime_files"][leaf]
                check(leaf not in payload and member.isfile() and member.size == pin["bytes"],
                      "ambiguous or invalid baseline member")
                data = archive.extractfile(member).read()
                check(hashlib.sha256(data).hexdigest() == pin["sha256"], "baseline member drift")
                payload[leaf] = data
    return payload["initramfs.cpio"], len(payload["initramfs.lz4"])


def split(archive):
    entries = [e for e in archive.entries if e.name.lstrip("/") == "init"]
    check(len(entries) == 1, "expected one dispatcher")
    blob = entries[0].data
    end = len(blob) - 16
    start = end - int.from_bytes(blob[-8:], "little")
    check(0 < start <= end - 16 and blob[end:end+8] == b"TFRTEND1"
          and blob[start:start+8] == b"TFRTB001", "invalid FD99 trailer")
    count, reserved = struct.unpack_from("<II", blob, start + 8)
    check(0 < count <= 256 and not reserved, "invalid FD99 header")
    pos = start + 16
    files = {}
    for _ in range(count):
        check(pos + 16 <= end, "short FD99 header")
        n, mode, size = struct.unpack_from("<IIQ", blob, pos)
        pos += 16
        check(0 < n < 512 and pos + n + size <= end, "invalid FD99 lengths")
        name = blob[pos:pos+n].decode("ascii")
        check(name.startswith("/dev/treeforge-bootstrap-runtime/") and name.isprintable()
              and name not in files, "invalid FD99 destination")
        pos += n
        files[name] = (mode, blob[pos:pos+size])
        pos += size
    check(pos == end, "unparsed FD99 bytes")
    return entries[0], blob[:start], files


def assemble(archive, init, dispatcher, files):
    from treeforge_bootstrap.newc import serialize_newc
    body = bytearray(b"TFRTB001" + struct.pack("<II", len(files), 0))
    for name, (mode, data) in files.items():
        body.extend(struct.pack("<IIQ", len(name), mode, len(data)))
        body.extend(name.encode("ascii"))
        body.extend(data)
    blob = dispatcher + body + b"TFRTEND1" + struct.pack("<Q", len(body))
    return serialize_newc([replace(e, data=blob) if e is init else e
                           for e in archive.entries]) + archive.trailing_data


def sections(data):
    if not data.startswith(b"\x7fELF\x02\x01") or len(data) < 64:
        return {}
    off = int.from_bytes(data[40:48], "little")
    width, count, index = struct.unpack_from("<HHH", data, 58)
    if width != 64 or not 0 < index < count or off + width * count > len(data):
        return {}
    rows = [struct.unpack_from("<IIQQQQ", data, off + width*i) for i in range(count)]
    names = rows[index]
    table = data[names[4]:names[4]+names[5]]
    sizes = {}
    for name, kind, flags, _, _, size in rows:
        if kind == 8 or not size:
            continue
        key = table[name:].split(b"\0", 1)[0]
        group = ("code" if flags & 4 else "mapped" if flags & 2 else
                 "symbols" if key in (b".symtab", b".strtab") else
                 "debug" if key.startswith((b".debug", b".zdebug")) else "other")
        sizes[group] = sizes.get(group, 0) + size
    return sizes


def compare(bootstrap, runtime):
    from treeforge_bootstrap.newc import parse_newc_archive
    old, stored = retained(bootstrap)
    new = runtime.RAW_INITRAMFS.read_bytes()
    a, b = map(parse_newc_archive, (old, new))
    ai, ad, af = split(a)
    bi, bd, bf = split(b)
    check(assemble(a, ai, ad, af) == old and assemble(b, bi, bd, bf) == new,
          "comparison could not reproduce exact CPIO inputs")
    lz4 = runtime._lz4()

    def packed(raw):
        # Measure only. Intermediate combinations are never signed, saved or booted.
        return len(subprocess.check_output([lz4, "-q", "-l", "-12", "-c"], input=raw))

    first, last = packed(old), packed(new)
    current = runtime.COMPRESSED_INITRAMFS.stat().st_size
    print(f"COMPARE_BASE={BASELINE} STORED={stored} REPACKED={first} CURRENT={current} REPACKED_NEW={last}")
    changed = sorted(k for k in af.keys() | bf.keys() if af.get(k) != bf.get(k))
    print(f"FD99_OLD={len(af)} NEW={len(bf)} UNCHANGED={len((af.keys() & bf.keys()) - set(changed))}")
    other_a = {e.name: e for e in a.entries if e is not ai}
    other_b = {e.name: e for e in b.entries if e is not bi}
    for name in sorted(other_a.keys() | other_b.keys()):
        if other_a.get(name) != other_b.get(name):
            print(f"OUTER_CHANGE={name!r} OLD={len(getattr(other_a.get(name), 'data', b''))} "
                  f"NEW={len(getattr(other_b.get(name), 'data', b''))}")
    # Use current file order, with deleted files appended until removed.
    order = list(bf) + sorted(af.keys() - bf.keys())
    changes = ["dispatcher", *changed]

    def walk(keys):
        files, dispatcher = dict(af), ad
        def size():
            return packed(assemble(b, bi, dispatcher, {k: files[k] for k in order if k in files}))
        start = previous = size()
        result = {}
        for key in keys:
            if key == "dispatcher":
                dispatcher = bd
            elif key in bf:
                files[key] = bf[key]
            else:
                del files[key]
            value = size()
            result[key] = value - previous
            previous = value
        check(previous == last, "compression replay mismatch")
        return start - first, result

    outer, forward = walk(changes)
    _, reverse = walk(reversed(changes))
    print("LZ4_BYTES=order-dependent marginal estimates; ranges use forward and reverse substitution")
    for key in sorted(changes, key=lambda k: forward[k]+reverse[k], reverse=True):
        x, y = (ad, bd) if key == "dispatcher" else (af.get(key, (0,b""))[1], bf.get(key, (0,b""))[1])
        left, right = sections(x), sections(y)
        detail = " ".join(f"{k}={right.get(k,0)-left.get(k,0):+d}" for k in sorted(left.keys() | right.keys())
                          if left.get(k) != right.get(k))
        label = key.removeprefix("/dev/treeforge-bootstrap-runtime/")
        status = ("changed" if key == "dispatcher" or (key in af and key in bf) else
                  "added" if key in bf else "removed")
        print(f"FILE={label} STATUS={status} OLD={len(x)} NEW={len(y)} RAW={len(y)-len(x):+d} "
              f"LZ4_FWD={forward[key]:+d} LZ4_REV={reverse[key]:+d} {detail}")
    residual = first-stored + current-last
    check(all(sum(row.values()) + outer + residual == current-stored for row in (forward, reverse)),
          "comparison delta mismatch")
    print(f"CPIO_AND_ORDER={outer:+d} COMPRESSION_RESIDUAL={residual:+d} TOTAL_DELTA={current-stored:+d}")
    print("SS_BOOTSTRAP_COMPARE=PASS SIZE_ANALYSIS_ONLY=YES PROMOTED=NO DEVICE_WRITES=NO")
