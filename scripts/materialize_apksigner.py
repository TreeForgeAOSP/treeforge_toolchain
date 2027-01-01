#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import urllib.request
import zipfile


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_PROVIDER_JSON = (
    REPOSITORY_ROOT
    / "providers"
    / "apksigner"
    / "provider.json"
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as stream:
        for block in iter(
            lambda: stream.read(1024 * 1024),
            b"",
        ):
            digest.update(block)

    return digest.hexdigest()


def fail(message: str) -> None:
    raise SystemExit(message)


def load_provider(
    provider_json: Path,
) -> dict[str, object]:
    try:
        record = json.loads(
            provider_json.read_text(
                encoding="utf-8"
            )
        )
    except (
        OSError,
        json.JSONDecodeError,
    ) as error:
        fail(
            "unable to read provider metadata: "
            f"{error}"
        )

    if record.get("schema") != 1:
        fail("unsupported provider schema")

    if record.get("provider") != "apksigner":
        fail("provider identity mismatch")

    if record.get("kind") != "upstream-prebuilt":
        fail("provider kind mismatch")

    return record


def download(
    url: str,
    destination: Path,
) -> None:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent":
                "TreeForge-Toolchain",
        },
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=120,
        ) as response:
            with destination.open("wb") as output:
                shutil.copyfileobj(
                    response,
                    output,
                )
    except Exception as error:
        fail(
            "unable to download upstream "
            f"Build Tools archive: {error}"
        )


def write_wrapper(path: Path) -> None:
    path.write_text(
        """#!/bin/sh
set -eu

SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SELF_DIR/.." && pwd)"

exec java \\
    -cp "$ROOT/lib/apksigner.jar" \\
    com.android.apksigner.ApkSignerTool \\
    "$@"
""",
        encoding="utf-8",
    )

    mode = path.stat().st_mode

    path.chmod(
        mode
        | stat.S_IXUSR
        | stat.S_IXGRP
        | stat.S_IXOTH
    )


def main() -> int:
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--provider-json",
        type=Path,
        default=DEFAULT_PROVIDER_JSON,
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=(
            REPOSITORY_ROOT
            / "output"
            / "providers"
            / "apksigner"
            / "android-sdk-build-tools-35.0.0-linux-x86_64"
        ),
    )

    parser.add_argument("--ensure", action="store_true",
                        help="Reuse a pinned JAR; refuse to replace an existing installation")
    args = parser.parse_args()

    java = shutil.which("java")

    if java is None:
        fail(
            "java is required to run apksigner"
        )

    provider_json = (
        args.provider_json
        .expanduser()
        .resolve()
    )

    record = load_provider(
        provider_json
    )

    upstream = record.get("upstream")

    if not isinstance(
        upstream,
        dict,
    ):
        fail("upstream metadata missing")

    url = upstream.get("url")
    archive_sha = upstream.get(
        "archive_sha256"
    )
    jar_entry = upstream.get(
        "apksigner_jar_entry"
    )
    jar_sha = upstream.get(
        "apksigner_jar_sha256"
    )

    for name, value in {
        "url": url,
        "archive_sha256": archive_sha,
        "apksigner_jar_entry": jar_entry,
        "apksigner_jar_sha256": jar_sha,
    }.items():
        if not isinstance(
            value,
            str,
        ) or not value:
            fail(
                "invalid upstream field: "
                f"{name}"
            )

    output = (
        args.output
        .expanduser()
        .resolve()
    )

    if args.ensure and args.output.expanduser().absolute() != output:
        fail("refusing redirected apksigner output")
    if args.ensure and output.exists():
        existing = output / "lib/apksigner.jar"
        if not existing.is_file() or existing.resolve() != existing or sha256(existing) != jar_sha:
            fail("existing apksigner JAR missing, linked or changed; not replacing it")
        print("APKSIGNER_JAR=PIN_VERIFIED")
        return 0

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with tempfile.TemporaryDirectory(
        prefix=".apksigner-provider-",
        dir=output.parent,
    ) as temporary:
        temporary_root = Path(temporary)

        archive = (
            temporary_root
            / "build-tools.zip"
        )

        download(
            url,
            archive,
        )

        actual_archive_sha = sha256(
            archive
        )

        if (
            actual_archive_sha
            != archive_sha
        ):
            fail(
                "upstream Build Tools SHA-256 "
                "mismatch: "
                f"{actual_archive_sha} != "
                f"{archive_sha}"
            )

        realized = (
            temporary_root
            / "realized"
        )

        bin_dir = realized / "bin"
        lib_dir = realized / "lib"

        bin_dir.mkdir(
            parents=True
        )
        lib_dir.mkdir(
            parents=True
        )

        jar = (
            lib_dir
            / "apksigner.jar"
        )

        try:
            with zipfile.ZipFile(
                archive,
                "r",
            ) as zip_file:
                with zip_file.open(
                    jar_entry,
                    "r",
                ) as source:
                    with jar.open(
                        "wb"
                    ) as destination:
                        shutil.copyfileobj(
                            source,
                            destination,
                        )
        except (
            KeyError,
            OSError,
            zipfile.BadZipFile,
        ) as error:
            fail(
                "unable to extract "
                f"{jar_entry}: {error}"
            )

        actual_jar_sha = sha256(jar)

        if actual_jar_sha != jar_sha:
            fail(
                "apksigner.jar SHA-256 "
                "mismatch: "
                f"{actual_jar_sha} != "
                f"{jar_sha}"
            )

        executable = (
            bin_dir / "apksigner"
        )

        write_wrapper(executable)

        provider_copy = (
            realized
            / "provider.json"
        )

        shutil.copy2(
            provider_json,
            provider_copy,
        )

        sums = (
            realized
            / "SHA256SUMS"
        )

        sums.write_text(
            "\n".join(
                [
                    (
                        f"{sha256(executable)}"
                        "  bin/apksigner"
                    ),
                    (
                        f"{actual_jar_sha}"
                        "  lib/apksigner.jar"
                    ),
                    (
                        f"{sha256(provider_copy)}"
                        "  provider.json"
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        completed = subprocess.run(
            [
                str(executable),
                "--version",
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=30,
        )

        if completed.returncode != 0:
            print(
                completed.stdout,
                end="",
            )
            fail(
                "materialized apksigner "
                "failed --version"
            )

        if output.exists():
            if args.ensure:
                fail("apksigner output appeared during materialization")
            shutil.rmtree(output)

        realized.rename(output)

    print(
        f"PROVIDER_ROOT={output}"
    )
    print(
        "APKSIGNER="
        f"{output / 'bin' / 'apksigner'}"
    )
    print(
        "APKSIGNER_JAR_SHA256="
        f"{sha256(output / 'lib' / 'apksigner.jar')}"
    )
    print(
        "APKSIGNER_PROVIDER=PASS"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
