from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class DatabaseConfigurationTests(unittest.TestCase):
    def test_database_url_can_be_loaded_from_a_secret_file(self) -> None:
        secret_url = "postgresql+psycopg://secura:test-password@db:5432/secura"
        with tempfile.TemporaryDirectory() as temp_dir:
            secret_file = Path(temp_dir) / "database_url"
            secret_file.write_text(secret_url + "\n", encoding="utf-8")
            environment = os.environ.copy()
            environment.pop("SECURA_DATABASE_URL", None)
            environment["SECURA_DATABASE_URL_FILE"] = str(secret_file)
            source_root = str(Path(__file__).resolve().parents[1] / "src")
            environment["PYTHONPATH"] = source_root
            result = subprocess.run(
                [sys.executable, "-c", "from secura.db import DATABASE_URL; print(DATABASE_URL)"],
                check=True, capture_output=True, text=True, env=environment,
            )
        self.assertEqual(result.stdout.strip(), secret_url)
