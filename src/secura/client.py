"""Typed reference client for the Secura protected-resource API.

The client transports authenticated requests but does not implement policy. The
authoritative authorization, approval, budget, and effect checks remain in the
Secura service.
"""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import requests


class SecuraClient:
    """Minimal authenticated HTTP client shared by framework adapters."""

    def __init__(
        self, base_url: str | None = None, token: str | None = None, *,
        validate: bool = True, ca_bundle: str | None = None,
    ) -> None:
        self.base_url = (base_url if base_url is not None else
                         os.getenv("SECURA_API_BASE_URL", "http://127.0.0.1:8000")).rstrip("/")
        self.token = token if token is not None else os.getenv("SECURA_AGENT_TOKEN", "")
        self.ca_bundle = ca_bundle if ca_bundle is not None else os.getenv("SECURA_CA_BUNDLE")
        if validate:
            self._validate_configuration()

    def _validate_configuration(self) -> None:
        parsed = urlsplit(self.base_url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
            raise ValueError("SECURA_API_BASE_URL must be an HTTP(S) origin without a path, credentials, query, or fragment.")
        if parsed.scheme == "http":
            try:
                loopback = ipaddress.ip_address(parsed.hostname).is_loopback
            except ValueError:
                loopback = parsed.hostname.lower() == "localhost"
            if not loopback:
                raise ValueError("Bearer tokens require HTTPS unless the Secura API host is loopback.")
        if self.ca_bundle and not Path(self.ca_bundle).is_file():
            raise ValueError("SECURA_CA_BUNDLE must point to a readable PEM certificate bundle.")
        if (not self.token or self.token != self.token.strip()
                or any(character in self.token for character in "\r\n")):
            raise ValueError("SECURA_AGENT_TOKEN must contain one non-empty bearer token.")

    def request(
        self, method: str, path: str, *, json_body: dict[str, object] | None = None,
        params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        try:
            self._validate_configuration()
        except ValueError as exc:
            return {"ok": False, "code": "SECURA_CONFIG_INVALID", "message": str(exc)}
        parsed_path = urlsplit(path)
        if (parsed_path.scheme or parsed_path.netloc or parsed_path.query or parsed_path.fragment
                or not parsed_path.path.startswith("/api/v1/")
                or ".." in parsed_path.path.split("/") or "\\" in parsed_path.path):
            return {"ok": False, "code": "CLIENT_PATH_INVALID", "message": "The requested Secura API path is invalid."}
        method = method.upper()
        if method not in {"GET", "POST", "PATCH", "DELETE"}:
            return {"ok": False, "code": "CLIENT_METHOD_INVALID", "message": "The requested Secura API method is invalid."}
        try:
            response = requests.request(
                method, f"{self.base_url}{path}", params=params, json=json_body,
                headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"},
                timeout=(2, 8), allow_redirects=False,
                verify=self.ca_bundle or True,
            )
        except requests.Timeout:
            return {"ok": False, "code": "SECURA_TIMEOUT", "message": "Secura did not respond before the request timeout."}
        except requests.RequestException:
            return {"ok": False, "code": "SECURA_UNAVAILABLE", "message": "Secura could not be reached."}

        if 300 <= response.status_code < 400:
            return {"ok": False, "code": "SECURA_REDIRECT_REJECTED",
                    "status_code": response.status_code,
                    "message": "Secura returned a redirect that the client will not follow."}
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code >= 500:
            return {"ok": False, "code": "SECURA_SERVER_ERROR",
                    "status_code": response.status_code,
                    "message": "Secura could not complete the protected-resource request."}
        if response.status_code >= 400:
            detail = body.get("detail") if isinstance(body, dict) else None
            error = detail if isinstance(detail, dict) else body if isinstance(body, dict) else {}
            return {
                "ok": False,
                "code": error.get("code", "SECURA_REQUEST_REJECTED"),
                "status_code": response.status_code,
                "message": error.get("message", "Secura rejected the protected-resource request."),
            }
        if body is None:
            return {"ok": False, "code": "SECURA_RESPONSE_INVALID",
                    "message": "Secura returned a response that was not valid JSON."}
        return {"ok": True, "data": body}

    def list_invoices(self, limit: int = 50) -> dict[str, Any]:
        if not 1 <= limit <= 100:
            return {"ok": False, "code": "INPUT_INVALID", "message": "limit must be between 1 and 100."}
        result = self.request("GET", "/api/v1/invoices", params={"limit": limit})
        if result.get("ok") and isinstance(result.get("data"), list):
            return {"ok": True, "items": result["data"]}
        return result

    def read_invoice(self, invoice_id: str) -> dict[str, Any]:
        return self.request("GET", f"/api/v1/invoices/{quote(invoice_id, safe='')}")

    def prepare_payment(self, invoice_id: str, idempotency_key: str) -> dict[str, Any]:
        if not 16 <= len(idempotency_key) <= 200:
            return {"ok": False, "code": "INPUT_INVALID",
                    "message": "idempotency_key must contain 16 to 200 characters."}
        return self.request("POST", "/api/v1/payments/prepare", json_body={
            "invoice_id": invoice_id, "idempotency_key": idempotency_key,
        })

    def prepare_reversal(self, original_operation_id: str, idempotency_key: str) -> dict[str, Any]:
        if not 16 <= len(idempotency_key) <= 200:
            return {"ok": False, "code": "INPUT_INVALID",
                    "message": "idempotency_key must contain 16 to 200 characters."}
        return self.request("POST", "/api/v1/payments/reversals/prepare", json_body={
            "original_operation_id": original_operation_id,
            "idempotency_key": idempotency_key,
        })

    def payment_status(self, operation_id: str) -> dict[str, Any]:
        return self.request("GET", f"/api/v1/payments/{quote(operation_id, safe='')}")

    def commit_payment(self, operation_id: str) -> dict[str, Any]:
        return self.request("POST", f"/api/v1/payments/{quote(operation_id, safe='')}/commit")

    def payment_receipt(self, operation_id: str) -> dict[str, Any]:
        return self.request("GET", f"/api/v1/payments/{quote(operation_id, safe='')}/receipt")

    def list_documents(self) -> dict[str, Any]:
        result = self.request("GET", "/api/v1/documents")
        if result.get("ok") and isinstance(result.get("data"), list):
            return {"ok": True, "items": result["data"]}
        return result

    def delegate_capability(
        self, parent_grant_id: str, subject_id: str, actions: list[str],
        resources: list[str], limit_minor: int, expires_at: str,
    ) -> dict[str, Any]:
        """Request an attenuated child grant; the Secura API validates ancestry and limits."""
        if not 1 <= len(parent_grant_id) <= 36 or not 1 <= len(subject_id) <= 36:
            return {"ok": False, "code": "INPUT_INVALID", "message": "Grant and subject IDs are invalid."}
        if not 1 <= len(actions) <= 30 or not 1 <= len(resources) <= 100:
            return {"ok": False, "code": "INPUT_INVALID", "message": "Actions and resources must be non-empty and bounded."}
        if not isinstance(limit_minor, int) or isinstance(limit_minor, bool) or limit_minor <= 0:
            return {"ok": False, "code": "INPUT_INVALID", "message": "limit_minor must be a positive integer."}
        if not isinstance(expires_at, str) or not expires_at.strip():
            return {"ok": False, "code": "INPUT_INVALID", "message": "expires_at must be an ISO timestamp."}
        return self.request("POST", f"/api/v1/capabilities/{quote(parent_grant_id, safe='')}/delegate", json_body={
            "subject_id": subject_id, "actions": actions,
            "resources": resources, "limit_minor": limit_minor,
            "expires_at": expires_at,
        })

    def release_document(self, document_id: str, idempotency_key: str) -> dict[str, Any]:
        if not 16 <= len(idempotency_key) <= 200:
            return {"ok": False, "code": "INPUT_INVALID",
                    "message": "idempotency_key must contain 16 to 200 characters."}
        return self.request(
            "POST", f"/api/v1/documents/{quote(document_id, safe='')}/release",
            json_body={"idempotency_key": idempotency_key},
        )
