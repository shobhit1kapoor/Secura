from __future__ import annotations

import hashlib
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from secura.api import app
from secura.db import Base, get_session
from secura.models import DemoSession, Principal


class DemoSessionApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(self.engine, expire_on_commit=False)
        with self.Session.begin() as session:
            self.agent = Principal(
                id="agent-1", tenant_id="secura-demo", name="Procurement Agent",
                role="agent", token_digest=hashlib.sha256(b"agent-token").hexdigest(),
            )
            self.approver = Principal(
                id="approver-1", tenant_id="secura-demo", name="Demo Approver",
                role="approver", token_digest=hashlib.sha256(b"approver-token").hexdigest(),
            )
            self.admin = Principal(
                id="admin-1", tenant_id="secura-demo", name="Workspace Owner",
                role="admin", token_digest=hashlib.sha256(b"admin-token").hexdigest(),
            )
            session.add_all([self.agent, self.approver, self.admin])

        def override_session():
            with self.Session() as session:
                yield session

        self._session_override = override_session
        app.dependency_overrides[get_session] = override_session
        self.client = TestClient(app)
        self.env = patch.dict(os.environ, {
            "SECURA_DEMO_MODE": "1",
            "SECURA_DEMO_TENANT_ID": "secura-demo",
            "SECURA_DEMO_SESSION_TTL_SECONDS": "14400",
        })
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        app.dependency_overrides.pop(get_session, None)
        self.engine.dispose()

    def create_session(self) -> tuple[dict[str, str], dict[str, object]]:
        response = self.client.post("/api/v1/demo/session")
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        return {item["principal"]["role"]: item["token"] for item in body["sessions"]}, body

    def test_one_click_session_is_random_scoped_non_cached_and_usable(self) -> None:
        tokens, body = self.create_session()
        self.assertTrue(body["demo"])
        self.assertEqual(body["data_mode"], "synthetic")
        self.assertEqual(set(tokens), {"agent", "approver"})
        self.assertEqual({item["principal"]["role"] for item in body["sessions"]}, {"agent", "approver"})
        self.assertTrue(all(item["principal"]["tenant_id"] == "secura-demo" for item in body["sessions"]))
        response = self.client.post("/api/v1/demo/session")
        self.assertEqual(response.status_code, 201)
        new_tokens = {item["principal"]["role"]: item["token"] for item in response.json()["sessions"]}
        self.assertTrue(all(tokens[role] != new_tokens[role] for role in tokens))
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["pragma"], "no-cache")

        identity = self.client.get("/api/v1/identity", headers={"Authorization": f"Bearer {tokens['approver']}"})
        self.assertEqual((identity.status_code, identity.json()["role"]), (200, "approver"))
        agent_identity = self.client.get("/api/v1/identity", headers={"Authorization": f"Bearer {tokens['agent']}"})
        self.assertEqual((agent_identity.status_code, agent_identity.json()["role"]), (200, "agent"))
        approvals = self.client.get("/api/v1/approvals/pending", headers={"Authorization": f"Bearer {tokens['approver']}"})
        self.assertEqual(approvals.status_code, 200, approvals.text)
        admin_only = self.client.get("/api/v1/audit/status", headers={"Authorization": f"Bearer {tokens['approver']}"})
        self.assertEqual(admin_only.status_code, 403)

        digest = hashlib.sha256(tokens["approver"].encode()).hexdigest()
        with self.Session() as session:
            stored = session.scalar(select(DemoSession).where(DemoSession.token_digest == digest))
            self.assertIsNotNone(stored)
            self.assertNotIn(tokens["approver"], repr(stored))
            self.assertEqual(stored.principal_id, "approver-1")
            stored_expiry = stored.expires_at
            if stored_expiry.tzinfo is None:
                stored_expiry = stored_expiry.replace(tzinfo=timezone.utc)
            self.assertGreater(stored_expiry, datetime.now(timezone.utc))

    def test_demo_route_is_hidden_when_demo_mode_is_disabled(self) -> None:
        with patch.dict(os.environ, {"SECURA_DEMO_MODE": "0"}):
            response = self.client.post("/api/v1/demo/session")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"]["code"], "DEMO_DISABLED")

    def test_missing_configured_tenant_or_demo_approver_fails_closed(self) -> None:
        with patch.dict(os.environ, {"SECURA_DEMO_TENANT_ID": "other-tenant"}):
            missing_principal = self.client.post("/api/v1/demo/session")
        self.assertEqual(missing_principal.status_code, 503)
        with patch.dict(os.environ, {"SECURA_DEMO_TENANT_ID": ""}):
            missing_tenant = self.client.post("/api/v1/demo/session")
        self.assertEqual(missing_tenant.status_code, 503)

    def test_session_expiry_revocation_and_principal_changes_deny_access(self) -> None:
        session_tokens, _ = self.create_session()
        expired_token = session_tokens["approver"]
        with self.Session.begin() as session:
            expired = session.scalar(select(DemoSession).where(
                DemoSession.token_digest == hashlib.sha256(expired_token.encode()).hexdigest(),
            ))
            expired.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        expired_response = self.client.get("/api/v1/identity", headers={"Authorization": f"Bearer {expired_token}"})
        self.assertEqual(expired_response.status_code, 401)

        session_tokens, _ = self.create_session()
        revoked_token = session_tokens["approver"]
        revoke = self.client.delete("/api/v1/demo/session", headers={"Authorization": f"Bearer {revoked_token}"})
        self.assertEqual(revoke.status_code, 204)
        revoked_response = self.client.get("/api/v1/identity", headers={"Authorization": f"Bearer {revoked_token}"})
        self.assertEqual(revoked_response.status_code, 401)

        session_tokens, _ = self.create_session()
        changed_token = session_tokens["approver"]
        with self.Session.begin() as session:
            principal = session.get(Principal, "approver-1")
            principal.role = "admin"
        changed_response = self.client.get("/api/v1/identity", headers={"Authorization": f"Bearer {changed_token}"})
        self.assertEqual(changed_response.status_code, 401)

    def test_normal_token_sign_in_remains_unchanged(self) -> None:
        response = self.client.get("/api/v1/identity", headers={"Authorization": "Bearer admin-token"})
        self.assertEqual((response.status_code, response.json()["role"]), (200, "admin"))

    def test_invalid_session_lifetime_fails_closed(self) -> None:
        with patch.dict(os.environ, {"SECURA_DEMO_SESSION_TTL_SECONDS": "999999"}):
            response = self.client.post("/api/v1/demo/session")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"]["code"], "DEMO_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
