# Recovery libfec source review

This candidate includes an ARM64 libfec.so built from the AOSP libfec
wrapper, libavb and Phil Karn's Reed–Solomon codec. The codec sources
carry LGPL notices. Retain the original headers and consult
source/external/fec/NOTICE, source/external/fec/lesser.txt, source/system/extras/libfec/NOTICE and
source/external/avb/LICENSE. TreeForge patch terms do not replace them.

kit.json lists upstream projects and revisions, input and output hashes,
the observed static routes and the shared dependencies. Its source tree
is a subset for rebuilding the library, not a complete Android checkout.
It does not include a compiler, an SS distribution or prelinked objects.
The build also needs the matching SS workspace, toolchain and Android 15
r36 inputs. Use a separate trusted working copy with the matching launcher.
Verify the candidate archive before running any helper.

From this directory, with Python 3.9+ and fresh absolute output paths:

    python3 fec_rebuild.py --ss /path/to/isolated-ss --output /tmp/fec-baseline

The native fastbootd Recovery build produces the same shared library
used by the three candidate archives. A baseline mismatch stops the check.
The helper checks the existing workspace against the bundled source;
it does not install, copy or edit source in that workspace. To restore a
source file, copy it from source/ to the corresponding path below
sources/aosp/ in your isolated workspace.

For a relink exercise, after a matching baseline, change a used codec
implementation such as decode_rs_char.c in that isolated copy, then run:

    python3 fec_rebuild.py --modified --ss /path/to/isolated-ss --output /tmp/fec-modified

This check permits edits to the three codec C files and requires changed
library bytes and matching compile inputs. It does not test ABI compatibility
or bootability. The resulting file is runtime/lib64/libfec.so in the output.
Neither check installs anything or grants release or legal clearance.
