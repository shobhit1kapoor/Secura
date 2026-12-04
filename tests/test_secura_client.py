from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import requests

from secura.client import SecuraClient


class FakeResponse:
    def __init__(self, status_code: int, body: object) -> None:
        self.status_code = status_code
        self.body = body

    def json(self) -> object:
        return self.body


class SecuraClientTests(unittest.TestCase):
    def test_origin_rejects_path_query_fragment_and_credentials(self) -> None:
        for base_url in (
            "https://secura.example/prefix",
            "https://secura.example/?tenant=other",
            "https://secura.example/#fragment",
            "https://agent:secret@secura.example",
        ):
            with self.subTest(base_url=base_url), self.assertRaises(ValueError):
                SecuraClient(base_url, "agent-token")

    def test_api_paths_and_methods_are_validated_before_network_access(self) -> None:
        client = SecuraClient("http://127.0.0.1:8000", "agent-token")
        with patch("secura.client.requests.request") as request:
            self.assertEqual(client.request("GET", "/api/v1/invoices?tenant=other")["code"],
                             "CLIENT_PATH_INVALID")
            self.assertEqual(client.request("GET", "//evil.example/api/v1/invoices")["code"],
                             "CLIENT_PATH_INVALID")
            self.assertEqual(client.request("PUT", "/api/v1/invoices")["code"],
                             "CLIENT_METHOD_INVALID")
        request.assert_not_called()

    def test_redirects_are_rejected_even_if_the_response_body_is_valid_json(self) -> None:
        client = SecuraClient("http://127.0.0.1:8000", "agent-token")
        with patch("secura.client.requests.request", return_value=FakeResponse(302, {"ok": True})) as request:
            result = client.list_invoices()
        self.assertEqual(result["code"], "SECURA_REDIRECT_REJECTED")
        self.assertFalse(result["ok"])
        self.assertFalse(request.call_args.kwargs["allow_redirects"])

    def test_timeouts_and_http_denials_have_stable_errors(self) -> None:
        client = SecuraClient("http://127.0.0.1:8000", "agent-token")
        with patch("secura.client.requests.request", side_effect=requests.Timeout):
            self.assertEqual(client.list_invoices()["code"], "SECURA_TIMEOUT")
        with patch("secura.client.requests.request", return_value=FakeResponse(403, {
            "detail": {"code": "AUTHORITY_REVOKED", "message": "Grant revoked."},
        })):
            denied = client.read_invoice("invoice-1")
        self.assertEqual((denied["code"], denied["message"]),
                         ("AUTHORITY_REVOKED", "Grant revoked."))

    def test_custom_ca_bundle_is_validated_and_passed_to_requests(self) -> None:
        with TemporaryDirectory() as directory:
            bundle = Path(directory) / "local-root.pem"
            bundle.write_text("test CA bundle", encoding="ascii")
            client = SecuraClient("https://secura.local", "agent-token", ca_bundle=str(bundle))
            with patch("secura.client.requests.request", return_value=FakeResponse(200, {"ok": True})) as request:
                self.assertTrue(client.request("GET", "/api/v1/invoices")["ok"])
            self.assertEqual(request.call_args.kwargs["verify"], str(bundle))

        with self.assertRaisesRegex(ValueError, "SECURA_CA_BUNDLE"):
            SecuraClient("https://secura.local", "agent-token", ca_bundle="missing-secura-root.pem")


if __name__ == "__main__":
    unittest.main()
