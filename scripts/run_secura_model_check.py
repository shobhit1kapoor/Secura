"""Run a pinned, bounded TLA+ model for a Secura protected-effect path."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
MODELS = {
    "payment-commit": ("secura_payment", "SecuraPayment"),
    "document-disclosure": ("secura_disclosure", "SecuraDisclosure"),
}
EXPECTED_SHA1 = "bee4a54f3ee3d4afc347c3240ec2d9e93b075104"
EXPECTED_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=MODELS, default="payment-commit")
    args = parser.parse_args()
    model_folder, module_name = MODELS[args.model]
    model_dir = ROOT / "spec" / model_folder

    jar_value = os.environ.get("TLA2TOOLS_JAR")
    if not jar_value:
        print("Set TLA2TOOLS_JAR to the official TLA+ Tools v1.7.4 tla2tools.jar.", file=sys.stderr)
        return 2

    jar = Path(jar_value).expanduser().resolve()
    if not jar.is_file():
        print(f"TLA+ tools jar not found: {jar}", file=sys.stderr)
        return 2

    jar_bytes = jar.read_bytes()
    sha1 = hashlib.sha1(jar_bytes).hexdigest()
    sha256 = hashlib.sha256(jar_bytes).hexdigest()
    if sha1 != EXPECTED_SHA1 or sha256 != EXPECTED_SHA256:
        print(
            "Unexpected tla2tools.jar digest; expected the official v1.7.4 release "
            f"SHA-1 {EXPECTED_SHA1} and SHA-256 {EXPECTED_SHA256}, "
            f"got SHA-1 {sha1} and SHA-256 {sha256}.",
            file=sys.stderr,
        )
        return 2

    java = shutil.which("java")
    if java is None:
        print("Java 11 or later is required to run TLC.", file=sys.stderr)
        return 2

    metadir = ROOT / ".runtime" / "tlc" / args.model
    metadir.mkdir(parents=True, exist_ok=True)
    command = [
        java,
        "-XX:+UseParallelGC",
        "-jar",
        str(jar),
        "-workers",
        "4",
        "-metadir",
        str(metadir),
        "-config",
        f"{module_name}.cfg",
        f"{module_name}.tla",
    ]
    print(f"TLA+ Tools v1.7.4 checksum verified; checking the bounded {args.model} model.")
    return subprocess.run(command, cwd=model_dir, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
