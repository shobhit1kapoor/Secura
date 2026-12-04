from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secura.audit import ZERO_DIGEST, canonical_json
from secura.audit_anchor import (
    advance_trust_anchor, checkpoint_digest, create_trust_anchor,
    verify_audit_bundle_against_anchor,
)


def signing_pair() -> tuple[Ed25519PrivateKey, dict[str, str]]:
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(public_raw).hexdigest()[:32]
    return private, {
        "algorithm": "Ed25519", "key_id": key_id,
        "public_key": base64.urlsafe_b64encode(public_raw).decode().rstrip("="),
    }


def make_bundle(
    tenant_id: str, event_count: int,
    signers: list[tuple[Ed25519PrivateKey, dict[str, str]]],
    *, event_prefix: str = "event",
) -> dict[str, object]:
    events: list[dict[str, object]] = []
    checkpoints: list[dict[str, object]] = []
    previous_event_digest = ZERO_DIGEST
    previous_checkpoint_digest = None
    for sequence in range(1, event_count + 1):
        occurred_at = f"2026-12-{sequence:02d}T00:00:00+00:00"
        event = {
            "schema": "secura.audit_event.v1", "id": f"{event_prefix}-{sequence}",
            "tenant_id": tenant_id, "sequence": sequence, "actor_id": "admin",
            "event_type": "test.event", "object_ref": f"object-{sequence}",
            "payload": {"sequence": sequence}, "occurred_at": occurred_at,
            "previous_digest": previous_event_digest,
        }
        event_digest = hashlib.sha256(canonical_json(event).encode()).hexdigest()
        events.append({key: value for key, value in event.items() if key != "schema"} | {
            "event_digest": event_digest,
        })
        previous_event_digest = event_digest

        private, key = signers[min(sequence - 1, len(signers) - 1)]
        checkpoint_id = f"checkpoint-{sequence}"
        claims = {
            "schema": "secura.audit_checkpoint.v1", "checkpoint_id": checkpoint_id,
            "tenant_id": tenant_id, "sequence": sequence,
            "event_digest": event_digest,
            "previous_checkpoint_digest": previous_checkpoint_digest,
            "created_by": "admin", "created_at": occurred_at, "key_id": key["key_id"],
        }
        claims_text = canonical_json(claims)
        checkpoint = {
            "id": checkpoint_id, "tenant_id": tenant_id, "sequence": sequence,
            "event_digest": event_digest,
            "previous_checkpoint_digest": previous_checkpoint_digest,
            "key_id": key["key_id"], "claims": claims_text,
            "signature": base64.urlsafe_b64encode(private.sign(claims_text.encode())).decode().rstrip("="),
        }
        checkpoints.append(checkpoint)
        previous_checkpoint_digest = checkpoint_digest(checkpoint)
    latest = checkpoints[-1]
    key_catalog = {key["key_id"]: key for _, key in signers}
    return {
        "events": events, "checkpoint": latest,
        "verification_key": key_catalog[latest["key_id"]],
        "checkpoints": checkpoints, "verification_keys": list(key_catalog.values()),
    }


class AuditAnchorTests(unittest.TestCase):
    def setUp(self):
        self.old_signer = signing_pair()
        self.new_signer = signing_pair()
        self.original = make_bundle("tenant-a", 2, [self.old_signer])
        self.anchor = create_trust_anchor(self.original, self.old_signer[1])

    def test_accepts_exact_checkpoint_and_valid_extension(self):
        valid, message = verify_audit_bundle_against_anchor(self.original, self.anchor)
        self.assertTrue(valid, message)
        later = make_bundle("tenant-a", 4, [self.old_signer])
        valid, message = verify_audit_bundle_against_anchor(later, self.anchor)
        self.assertTrue(valid, message)
        advanced = advance_trust_anchor(later, self.old_signer[1], self.anchor)
        self.assertEqual(advanced["checkpoint"]["sequence"], 4)

    def test_rejects_valid_but_older_database_history(self):
        older = make_bundle("tenant-a", 1, [self.old_signer])
        valid, message = verify_audit_bundle_against_anchor(older, self.anchor)
        self.assertFalse(valid)
        self.assertIn("rollback", message.lower())
        with self.assertRaisesRegex(ValueError, "rollback"):
            advance_trust_anchor(older, self.old_signer[1], self.anchor)

    def test_rejects_fork_at_or_after_anchor(self):
        forked = make_bundle("tenant-a", 3, [self.old_signer], event_prefix="fork")
        valid, message = verify_audit_bundle_against_anchor(forked, self.anchor)
        self.assertFalse(valid)
        self.assertRegex(message.lower(), "fork|descend")

    def test_key_rotation_requires_separate_trust_of_new_signer(self):
        rotated = make_bundle("tenant-a", 3, [self.old_signer, self.old_signer, self.new_signer])
        valid, message = verify_audit_bundle_against_anchor(rotated, self.anchor)
        self.assertFalse(valid)
        self.assertIn("not independently trusted", message)
        valid, message = verify_audit_bundle_against_anchor(
            rotated, self.anchor, trusted_keys=[self.new_signer[1]],
        )
        self.assertTrue(valid, message)
        advanced = advance_trust_anchor(rotated, self.new_signer[1], self.anchor)
        self.assertEqual(advanced["checkpoint"]["key_id"], self.new_signer[1]["key_id"])

    def test_rejects_forged_trust_anchor_and_wrong_initial_key(self):
        forged = json.loads(json.dumps(self.anchor))
        forged["checkpoint"]["event_digest"] = "0" * 64
        valid, message = verify_audit_bundle_against_anchor(self.original, forged)
        self.assertFalse(valid)
        self.assertIn("invalid", message.lower())
        with self.assertRaisesRegex(ValueError, "does not match"):
            create_trust_anchor(self.original, self.new_signer[1])

    def test_cli_anchors_verified_checkpoint_and_refuses_rollback(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            bundle_path = directory / "audit.json"
            older_path = directory / "older-audit.json"
            trusted_key_path = directory / f"{self.old_signer[1]['key_id']}.pub"
            anchor_path = directory / "trusted-head.json"
            bundle_path.write_text(json.dumps(self.original), encoding="utf-8")
            older_path.write_text(
                json.dumps(make_bundle("tenant-a", 1, [self.old_signer])), encoding="utf-8",
            )
            public_raw = base64.urlsafe_b64decode(
                self.old_signer[1]["public_key"] + "=" * (-len(self.old_signer[1]["public_key"]) % 4),
            )
            trusted_key_path.write_bytes(public_raw)
            root = Path(__file__).resolve().parents[1]
            child_env = os.environ.copy()
            source_path = str(root / "src")
            child_env["PYTHONPATH"] = source_path + os.pathsep + child_env.get("PYTHONPATH", "")
            anchored = subprocess.run(
                [sys.executable, str(root / "scripts/anchor_audit_bundle.py"),
                 str(bundle_path), "--trusted-key", str(trusted_key_path),
                 "--output", str(anchor_path)],
                cwd=root, env=child_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(anchored.returncode, 0, anchored.stdout + anchored.stderr)
            saved_anchor = anchor_path.read_bytes()
            verified = subprocess.run(
                [sys.executable, str(root / "scripts/verify_audit_bundle.py"),
                 str(bundle_path), "--trusted-anchor", str(anchor_path)],
                cwd=root, env=child_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            refused = subprocess.run(
                [sys.executable, str(root / "scripts/anchor_audit_bundle.py"),
                 str(older_path), "--trusted-key", str(trusted_key_path),
                 "--output", str(anchor_path)],
                cwd=root, env=child_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
            self.assertEqual(anchor_path.read_bytes(), saved_anchor)
            rejected = subprocess.run(
                [sys.executable, str(root / "scripts/verify_audit_bundle.py"),
                 str(older_path), "--trusted-anchor", str(anchor_path)],
                cwd=root, env=child_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(rejected.returncode, 1, rejected.stdout + rejected.stderr)


if __name__ == "__main__":
    unittest.main()
