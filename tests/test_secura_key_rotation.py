from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secura.signing import active_key_id, create_signing_key, verification_key_catalog


class SecuraKeyRotationCommandTests(unittest.TestCase):
    def test_rotation_preparation_preserves_active_key_and_retains_both_public_keys(self):
        repository = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            old_path = temp / "old.key"
            new_path = temp / "new.key"
            registry = temp / "verification-keys"
            previous_key_path = os.environ.get("SECURA_SIGNING_KEY_PATH")
            previous_registry = os.environ.get("SECURA_VERIFICATION_KEYS_DIR")
            os.environ["SECURA_SIGNING_KEY_PATH"] = str(old_path)
            os.environ["SECURA_VERIFICATION_KEYS_DIR"] = str(registry)
            try:
                create_signing_key()
                old_key_id = active_key_id()
                old_key_bytes = old_path.read_bytes()
                environment = os.environ.copy()
                environment["PYTHONPATH"] = str(repository / "src")
                result = subprocess.run(
                    [sys.executable, str(repository / "scripts" / "prepare_secura_key_rotation.py"), str(new_path)],
                    cwd=repository, env=environment, capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual(payload["status"], "rotation_prepared_not_activated")
                self.assertEqual(payload["previous_key_id"], old_key_id)
                new_key_id = payload["new_key_id"]
                self.assertNotEqual(new_key_id, old_key_id)
                self.assertEqual(active_key_id(), old_key_id)
                self.assertEqual(old_path.read_bytes(), old_key_bytes)
                self.assertEqual(len(new_path.read_bytes()), 32)
                self.assertEqual(
                    {record["key_id"] for record in verification_key_catalog()},
                    {old_key_id, new_key_id},
                )

                collision = subprocess.run(
                    [sys.executable, str(repository / "scripts" / "prepare_secura_key_rotation.py"), str(new_path)],
                    cwd=repository, env=environment, capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(collision.returncode, 0)
                self.assertEqual(old_path.read_bytes(), old_key_bytes)
            finally:
                if previous_key_path is None:
                    os.environ.pop("SECURA_SIGNING_KEY_PATH", None)
                else:
                    os.environ["SECURA_SIGNING_KEY_PATH"] = previous_key_path
                if previous_registry is None:
                    os.environ.pop("SECURA_VERIFICATION_KEYS_DIR", None)
                else:
                    os.environ["SECURA_VERIFICATION_KEYS_DIR"] = previous_registry


if __name__ == "__main__":
    unittest.main()
