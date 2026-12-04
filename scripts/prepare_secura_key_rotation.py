"""Prepare a non-destructive local Ed25519 key rotation.

The command creates a new private key and records its public half. It does not
change the key used by already-running Secura processes; activation is an
explicit configuration change followed by a coordinated service restart.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secura.signing import (
    active_key_id, create_signing_key, verification_key_record,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "new_private_key_path", type=Path,
        help="new private-key destination; it must not already exist",
    )
    args = parser.parse_args()
    current_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key")).expanduser().resolve()
    new_path = args.new_private_key_path.expanduser().resolve()
    if new_path == current_path:
        parser.error("new key path must differ from the currently configured key path")

    previous_key_id = active_key_id()
    previous_path_value = os.environ.get("SECURA_SIGNING_KEY_PATH")
    os.environ["SECURA_SIGNING_KEY_PATH"] = str(new_path)
    try:
        create_signing_key()
        new_key_id = active_key_id()
        new_public_key = verification_key_record(new_key_id)
    except BaseException:
        # Restore this process even on failure. A partially written new file is
        # deliberately left for operator inspection; it is never activated.
        if previous_path_value is None:
            os.environ.pop("SECURA_SIGNING_KEY_PATH", None)
        else:
            os.environ["SECURA_SIGNING_KEY_PATH"] = previous_path_value
        raise
    if previous_path_value is None:
        os.environ.pop("SECURA_SIGNING_KEY_PATH", None)
    else:
        os.environ["SECURA_SIGNING_KEY_PATH"] = previous_path_value

    print(json.dumps({
        "status": "rotation_prepared_not_activated",
        "previous_key_id": previous_key_id,
        "new_key_id": new_key_id,
        "new_private_key_path": str(new_path),
        "new_verification_key": new_public_key,
        "activation": "Set SECURA_SIGNING_KEY_PATH to the new path for every Secura API/worker process, then restart them together.",
        "historical_verification": "Keep the public verification-key registry and distribute the new public key to independent verifiers.",
        "retirement": "This command does not destroy or revoke the old private key. Apply the deployment backup and retirement policy separately.",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
