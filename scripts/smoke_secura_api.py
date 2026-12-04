"""Exercise payment, protected-document, and audit flows against PostgreSQL."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from nlip_sdk.nlip import NLIP_Factory
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from secura.api import app
from secura.audit import append_audit_event, verify_audit_bundle
from secura.audit_anchor import verify_audit_bundle_against_anchor
from secura.capabilities import delegate_grant, issue_root_grant, revoke_grant
from secura.db import SessionLocal
from secura.evidence import verify_export
from secura.finance import initialize_finance_accounts
from secura.models import Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice, LedgerEntry, LedgerInvoiceLink, LedgerPosting, Operation, Principal, ProtectedDocumentVersion, Vendor
from secura.signing import create_signing_key, verify_claims


def assert_private_canary_absent(value: object, *, surface: str) -> None:
    serialized = json.dumps(value, sort_keys=True, default=str)
    assert "SYNTHETIC-SECRET" not in serialized, f"Private document canary escaped through {surface}"


def main() -> None:
    suffix = uuid4().hex[:12]
    tenant = f"smoke-{suffix}"
    agent_token = secrets.token_urlsafe(32)
    child_token = secrets.token_urlsafe(32)
    outsider_token = secrets.token_urlsafe(32)
    approver_token = secrets.token_urlsafe(32)
    admin_token = secrets.token_urlsafe(32)
    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()
    with SessionLocal.begin() as session:
        agent = Principal(tenant_id=tenant, name="Smoke Agent", role="agent",
                          token_digest=hashlib.sha256(agent_token.encode()).hexdigest())
        child_agent = Principal(tenant_id=tenant, name="Smoke Child Agent", role="agent",
                                token_digest=hashlib.sha256(child_token.encode()).hexdigest())
        outsider = Principal(tenant_id=tenant, name="Smoke Unprivileged Agent", role="agent",
                             token_digest=hashlib.sha256(outsider_token.encode()).hexdigest())
        approver = Principal(tenant_id=tenant, name="Smoke Approver", role="approver",
                             token_digest=hashlib.sha256(approver_token.encode()).hexdigest())
        admin = Principal(tenant_id=tenant, name="Smoke Owner", role="admin",
                          token_digest=hashlib.sha256(admin_token.encode()).hexdigest())
        session.add_all([agent, child_agent, outsider, approver, admin])
        session.flush()
        vendor_id, invoice_id, budget_id = f"vendor-{suffix}", f"invoice-{suffix}", f"budget-{suffix}"
        session.add(Vendor(id=vendor_id, tenant_id=tenant, name="Smoke Vendor", destination=f"synthetic-{suffix}"))
        session.flush()
        session.add_all([
            Invoice(id=invoice_id, tenant_id=tenant, vendor_id=vendor_id, amount_minor=12345, currency="USD"),
            Budget(id=budget_id, tenant_id=tenant, limit_minor=50000, spent_minor=0),
        ])
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant)
        document_id = f"document-{suffix}"
        team_document_id = f"team-document-{suffix}"
        root_grant = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay", "invoice.read"},
            resources={invoice_id}, limit_minor=50000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        child_grant = delegate_grant(
            session, delegator=agent, parent_id=root_grant.id,
            subject_id=child_agent.id, actions={"invoice.pay", "invoice.read"}, resources={invoice_id},
            limit_minor=20000, expires_at=root_grant.expires_at,
        )
        reversal_grant = issue_root_grant(
            session, issuer=admin, subject=child_agent, actions={"invoice.reverse"},
            resources={invoice_id}, limit_minor=50000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        document_root = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"document.read"},
            resources={document_id}, limit_minor=3,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1), budget_unit="DOCUMENT_READ",
        )
        delegate_grant(
            session, delegator=agent, parent_id=document_root.id,
            subject_id=child_agent.id, actions={"document.read"}, resources={document_id},
            limit_minor=2, expires_at=document_root.expires_at,
        )
        share_root = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"document.share"},
            resources={document_id}, limit_minor=2,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            budget_unit="DOCUMENT_READ",
        )
        team_share_root = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"document.share"},
            resources={team_document_id}, limit_minor=2,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            budget_unit="DOCUMENT_READ",
        )

    with TestClient(app) as client:
        agent_headers = {"Authorization": f"Bearer {child_token}"}
        issuer_headers = {"Authorization": f"Bearer {agent_token}"}
        approver_headers = {"Authorization": f"Bearer {approver_token}"}
        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 200
        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        created_document = client.post(
            "/api/v1/documents", headers=admin_headers,
            json={"id": document_id, "title": "Smoke supplier review",
                  "classification": "confidential",
                  "content": {"vendor_name": "Smoke Vendor", "risk_score": 12,
                              "bank_account": "SYNTHETIC-SECRET"},
                  "projection_fields": ["vendor_name", "risk_score"]},
        )
        assert created_document.status_code == 201, created_document.text
        assert created_document.json()["version"] == 1
        assert_private_canary_absent(created_document.json(), surface="document creation metadata")
        team_document_response = client.post(
            "/api/v1/documents", headers=admin_headers,
            json={"id": team_document_id, "title": "Smoke team-only resource",
                  "classification": "restricted", "content": {"summary": "team secret"},
                  "projection_fields": ["summary"]},
        )
        assert team_document_response.status_code == 201, team_document_response.text
        team_response = client.post("/api/v1/document-teams", headers=admin_headers,
                                    json={"name": f"Smoke Response {suffix}"})
        assert team_response.status_code == 201, team_response.text
        team_id = team_response.json()["id"]
        for member_id in (agent.id, child_agent.id):
            added = client.post(
                f"/api/v1/document-teams/{team_id}/members", headers=admin_headers,
                json={"principal_id": member_id, "role": "member"},
            )
            assert added.status_code == 200, added.text
        assigned = client.put(
            f"/api/v1/documents/{team_document_id}/team", headers=admin_headers,
            json={"team_id": team_id},
        )
        assert assigned.status_code == 200, assigned.text
        outsider_docs = client.get("/api/v1/documents", headers={"Authorization": f"Bearer {outsider_token}"})
        assert outsider_docs.status_code == 200
        assert all(row["id"] != team_document_id for row in outsider_docs.json())
        outsider_share = client.post(
            f"/api/v1/documents/{team_document_id}/shares", headers=issuer_headers,
            json={"recipient_id": outsider.id, "document_version": 1,
                  "projection_fields": ["summary"], "capability_id": team_share_root.id,
                  "idempotency_key": f"smoke-{suffix}-outsider-share", "read_limit": 2,
                  "expires_at": (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()},
        )
        assert outsider_share.status_code == 409 and outsider_share.json().get("code") == "DOCUMENT_TEAM_MEMBERSHIP_REQUIRED", (outsider_share.status_code, outsider_share.text)
        team_share = client.post(
            f"/api/v1/documents/{team_document_id}/shares", headers=issuer_headers,
            json={"recipient_id": child_agent.id, "document_version": 1,
                  "projection_fields": ["summary"], "capability_id": team_share_root.id,
                  "idempotency_key": f"smoke-{suffix}-team-share", "read_limit": 2,
                  "expires_at": (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()},
        )
        assert team_share.status_code == 201, team_share.text
        team_share_id = team_share.json()["id"]
        team_commit = client.post(f"/api/v1/document-shares/{team_share_id}/commit", headers=issuer_headers)
        assert team_commit.status_code == 200, team_commit.text
        revoked_member = client.post(
            f"/api/v1/document-teams/{team_id}/members/{child_agent.id}/revoke",
            headers=admin_headers,
        )
        assert revoked_member.status_code == 200 and revoked_member.json()["revoked_shares"] == 1, revoked_member.text
        denied_after_revoke = client.post(
            f"/api/v1/document-shares/{team_share_id}/retrieve", headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-revoked-read"},
        )
        assert denied_after_revoke.status_code == 409
        restored_member = client.post(
            f"/api/v1/document-teams/{team_id}/members", headers=admin_headers,
            json={"principal_id": child_agent.id, "role": "member"},
        )
        assert restored_member.status_code == 200, restored_member.text
        denied_after_readd = client.post(
            f"/api/v1/document-shares/{team_share_id}/retrieve", headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-readded-read"},
        )
        assert denied_after_readd.status_code == 409
        race_expiry = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
        race_share_body = {
            "recipient_id": child_agent.id, "document_version": 1,
            "projection_fields": ["summary"], "capability_id": team_share_root.id,
            "idempotency_key": f"smoke-{suffix}-team-race-share", "read_limit": 2,
            "expires_at": race_expiry,
        }
        with ThreadPoolExecutor(max_workers=2) as pool:
            prepare_future = pool.submit(
                client.post, f"/api/v1/documents/{team_document_id}/shares",
                headers=issuer_headers, json=race_share_body,
            )
            revoke_future = pool.submit(
                client.post,
                f"/api/v1/document-teams/{team_id}/members/{child_agent.id}/revoke",
                headers=admin_headers,
            )
            race_prepared, race_revoked = prepare_future.result(), revoke_future.result()
        assert race_revoked.status_code == 200, race_revoked.text
        assert race_prepared.status_code in {201, 409}, race_prepared.text
        if race_prepared.status_code == 201:
            race_share_id = race_prepared.json()["id"]
            race_share_state = next(
                row["state"] for row in client.get("/api/v1/document-shares", headers=admin_headers).json()
                if row["id"] == race_share_id
            )
            assert race_share_state == "revoked", race_share_state
        else:
            assert race_prepared.json().get("code") == "DOCUMENT_TEAM_MEMBERSHIP_REQUIRED", race_prepared.text
        discovery = NLIP_Factory.create_json({}, label="secura.discovery.v1")
        discovered = client.post("/nlip/", json=discovery.model_dump(mode="json"))
        assert discovered.status_code == 200 and discovered.json()["content"]["ok"] is True
        list_request = NLIP_Factory.create_json({}, label="secura.capability.list.v1")
        listed = client.post("/nlip/", headers=issuer_headers, json=list_request.model_dump(mode="json")).json()
        assert listed["content"]["ok"] is True
        visible_grant_ids = {row["id"] for row in listed["content"]["result"]}
        assert {root_grant.id, child_grant.id, share_root.id} <= visible_grant_ids
        listed_agents = client.get("/api/v1/principals/agents", headers=issuer_headers)
        assert listed_agents.status_code == 200
        assert any(row["id"] == child_agent.id for row in listed_agents.json())
        read_request = NLIP_Factory.create_json({"invoice_id": invoice_id}, label="secura.resource.read.v1")
        before = client.post("/nlip/", headers=agent_headers, json=read_request.model_dump(mode="json")).json()
        assert before["content"]["ok"] and before["content"]["result"]["settled"] is False
        visible_documents = client.get("/api/v1/documents", headers=agent_headers)
        assert visible_documents.status_code == 200 and any(row["id"] == document_id for row in visible_documents.json())
        assert_private_canary_absent(visible_documents.json(), surface="agent document catalog")
        shareable_documents = client.get("/api/v1/documents", headers=issuer_headers)
        assert shareable_documents.status_code == 200
        assert_private_canary_absent(shareable_documents.json(), surface="issuer document catalog")
        visible_document = next(row for row in shareable_documents.json() if row["id"] == document_id)
        assert visible_document["can_release"] is True and visible_document["can_share"] is True
        assert set(visible_document["projection_fields"]) == {"vendor_name", "risk_score"}
        disclosure_key = f"smoke-{suffix}-document"
        disclosure_path = f"/api/v1/documents/{document_id}/release"
        disclosure = client.post(disclosure_path, headers=agent_headers, json={"idempotency_key": disclosure_key})
        assert disclosure.status_code == 200, disclosure.text
        disclosure_payload = disclosure.json()
        assert "bank_account" not in disclosure_payload["projection"]
        assert_private_canary_absent(disclosure_payload, surface="REST document release")
        disclosure_retry = client.post(disclosure_path, headers=agent_headers, json={"idempotency_key": disclosure_key})
        assert disclosure_retry.status_code == 200 and disclosure_retry.json() == disclosure_payload
        nlip_disclosure = NLIP_Factory.create_json(
            {"document_id": document_id, "idempotency_key": disclosure_key},
            label="secura.document.read.v1",
        )
        nlip_disclosure_response = client.post("/nlip/", headers=agent_headers, json=nlip_disclosure.model_dump(mode="json")).json()
        assert nlip_disclosure_response["content"]["ok"] is True
        assert nlip_disclosure_response["content"]["result"] == disclosure_payload
        assert_private_canary_absent(nlip_disclosure_response, surface="NLIP document release")
        disclosure_key_response = client.get(
            f"/api/v1/capabilities/verification-keys/{disclosure_payload['receipt']['key_id']}",
            headers=agent_headers,
        )
        assert verify_export(disclosure_payload["receipt"], disclosure_key_response.json())[0] is True
        share_expiry = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
        prepared_share = client.post(
            f"/api/v1/documents/{document_id}/shares", headers=issuer_headers,
            json={"recipient_id": child_agent.id, "document_version": 1,
                  "projection_fields": ["vendor_name"], "capability_id": share_root.id,
                  "idempotency_key": f"smoke-{suffix}-share", "read_limit": 2,
                  "expires_at": share_expiry},
        )
        assert prepared_share.status_code == 201, prepared_share.text
        share_payload = prepared_share.json()
        assert share_payload["state"] == "prepared" and share_payload["receipt"] is None
        assert_private_canary_absent(share_payload, surface="prepared-share metadata")
        assert any(row["id"] == share_payload["id"] for row in client.get("/api/v1/document-shares", headers=issuer_headers).json())
        before_commit_read = client.post(
            f"/api/v1/document-shares/{share_payload['id']}/retrieve", headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-precommit-read"},
        )
        assert before_commit_read.status_code == 409
        committed_share = client.post(
            f"/api/v1/document-shares/{share_payload['id']}/commit", headers=issuer_headers,
        )
        assert committed_share.status_code == 200, committed_share.text
        committed_share_payload = committed_share.json()
        assert committed_share_payload["state"] == "committed"
        recipient_share_list = client.get("/api/v1/document-shares", headers=agent_headers)
        assert recipient_share_list.status_code == 200
        assert any(row["id"] == share_payload["id"] for row in recipient_share_list.json())
        assert_private_canary_absent(committed_share_payload, surface="committed-share receipt")
        assert_private_canary_absent(recipient_share_list.json(), surface="recipient share catalog")
        share_receipt = committed_share_payload["receipt"]
        assert verify_claims(share_receipt["key_id"], share_receipt["claims"].encode(), share_receipt["signature"])
        share_key = client.get(
            f"/api/v1/capabilities/verification-keys/{share_receipt['key_id']}",
            headers=issuer_headers,
        )
        assert verify_export({"id": share_payload["id"], **share_receipt}, share_key.json())[0] is True
        nlip_share_prepare = NLIP_Factory.create_json(
            {"recipient_id": child_agent.id, "document_id": document_id,
             "document_version": 1, "projection_fields": ["vendor_name"],
             "capability_id": share_root.id,
             "idempotency_key": f"smoke-{suffix}-nlip-share",
             "read_limit": 1, "expires_at": share_expiry},
            label="secura.document.share.prepare.v1",
        )
        nlip_share_prepared = client.post(
            "/nlip/", headers=issuer_headers,
            json=nlip_share_prepare.model_dump(mode="json"),
        ).json()
        assert nlip_share_prepared["content"]["ok"] is True, nlip_share_prepared
        nlip_share_id = nlip_share_prepared["content"]["result"]["id"]
        nlip_share_commit = NLIP_Factory.create_json(
            {"share_id": nlip_share_id}, label="secura.document.share.commit.v1",
        )
        nlip_share_committed = client.post(
            "/nlip/", headers=issuer_headers,
            json=nlip_share_commit.model_dump(mode="json"),
        ).json()
        assert nlip_share_committed["content"]["ok"] is True, nlip_share_committed
        created_version = client.post(
            f"/api/v1/documents/{document_id}/versions", headers=admin_headers,
            json={"expected_version": 1, "title": "Smoke supplier review v2",
                  "classification": "restricted",
                  "content": {"vendor_name": "Smoke Vendor", "risk_score": 18,
                              "bank_account": "SYNTHETIC-SECRET-V2"},
                  "projection_fields": ["vendor_name", "risk_score"]},
        )
        assert created_version.status_code == 201, created_version.text
        assert created_version.json()["version"] == 2
        stale_version = client.post(
            f"/api/v1/documents/{document_id}/versions", headers=admin_headers,
            json={"expected_version": 1, "title": "Stale write", "classification": "internal",
                  "content": {"vendor_name": "stale"}, "projection_fields": ["vendor_name"]},
        )
        assert stale_version.status_code == 409
        version_history = client.get(f"/api/v1/documents/{document_id}/versions", headers=admin_headers)
        assert version_history.status_code == 200
        assert [row["version"] for row in version_history.json()] == [2, 1]
        assert_private_canary_absent(version_history.json(), surface="version-history metadata")
        shared_read_path = f"/api/v1/document-shares/{share_payload['id']}/retrieve"
        shared_read = client.post(
            shared_read_path, headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-shared-read"},
        )
        assert shared_read.status_code == 200, shared_read.text
        shared_read_payload = shared_read.json()
        assert shared_read_payload["document_version"] == 1
        assert shared_read_payload["title"] == "Smoke supplier review"
        assert shared_read_payload["projection"] == {"vendor_name": "Smoke Vendor"}
        assert_private_canary_absent(shared_read_payload, surface="narrowed REST share retrieval")
        assert verify_claims(shared_read_payload["receipt"]["key_id"], shared_read_payload["receipt"]["claims"].encode(), shared_read_payload["receipt"]["signature"])
        read_key = client.get(
            f"/api/v1/capabilities/verification-keys/{shared_read_payload['receipt']['key_id']}",
            headers=agent_headers,
        )
        assert verify_export(shared_read_payload["receipt"], read_key.json())[0] is True
        nlip_share_read = NLIP_Factory.create_json(
            {"share_id": nlip_share_id,
             "idempotency_key": f"smoke-{suffix}-nlip-shared-read"},
            label="secura.document.share.retrieve.v1",
        )
        nlip_shared_read = client.post(
            "/nlip/", headers=agent_headers,
            json=nlip_share_read.model_dump(mode="json"),
        ).json()
        assert nlip_shared_read["content"]["ok"] is True, nlip_shared_read
        assert nlip_shared_read["content"]["result"]["document_version"] == 1
        assert_private_canary_absent(nlip_shared_read, surface="NLIP share retrieval")
        nlip_share_revoke = NLIP_Factory.create_json(
            {"share_id": nlip_share_id}, label="secura.document.share.revoke.v1",
        )
        nlip_share_revoked = client.post(
            "/nlip/", headers=issuer_headers,
            json=nlip_share_revoke.model_dump(mode="json"),
        ).json()
        assert nlip_share_revoked["content"]["ok"] is True, nlip_share_revoked
        shared_retry = client.post(
            shared_read_path, headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-shared-read"},
        )
        assert shared_retry.status_code == 200 and shared_retry.json() == shared_read_payload
        competing_read_keys = [f"smoke-{suffix}-read-race-{index}" for index in (1, 2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            competing_reads = list(pool.map(
                lambda key: client.post(
                    shared_read_path, headers=agent_headers,
                    json={"idempotency_key": key},
                ),
                competing_read_keys,
            ))
        assert sorted(response.status_code for response in competing_reads) == [200, 409], [
            {"status": response.status_code, "body": response.text[:500]}
            for response in competing_reads
        ]
        denied_race_read = next(response for response in competing_reads if response.status_code == 409)
        assert denied_race_read.json()["code"] == "DOCUMENT_SHARE_READ_LIMIT"
        forged_read = client.post(
            shared_read_path, headers=issuer_headers,
            json={"idempotency_key": f"smoke-{suffix}-forged-read"},
        )
        assert forged_read.status_code == 409
        assert forged_read.json()["code"] == "DOCUMENT_SHARE_NOT_FOUND"
        revoked_share = client.post(
            f"/api/v1/document-shares/{share_payload['id']}/revoke", headers=issuer_headers,
        )
        assert revoked_share.status_code == 200 and revoked_share.json()["state"] == "revoked"
        denied_revoked_read = client.post(
            shared_read_path, headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-after-revoke"},
        )
        assert denied_revoked_read.status_code == 409
        assert denied_revoked_read.json()["code"] == "DOCUMENT_SHARE_INACTIVE"
        with SessionLocal() as session:
            version_one = session.scalar(select(ProtectedDocumentVersion).where(
                ProtectedDocumentVersion.document_id == document_id,
                ProtectedDocumentVersion.tenant_id == tenant,
                ProtectedDocumentVersion.version == 1,
            ))
            assert version_one is not None
            mutations = (
                ("UPDATE", "UPDATE secura_protected_document_versions SET title = title WHERE tenant_id = :tenant AND id = :id"),
                ("DELETE", "DELETE FROM secura_protected_document_versions WHERE tenant_id = :tenant AND id = :id"),
            )
            for mutation, statement in mutations:
                rejected = False
                try:
                    with session.begin_nested():
                        session.execute(text(statement), {"tenant": tenant, "id": version_one.id})
                except DBAPIError:
                    rejected = True
                assert rejected, f"PostgreSQL immutable-version trigger allowed {mutation}"
        replay_after_update = client.post(
            disclosure_path, headers=agent_headers, json={"idempotency_key": disclosure_key},
        )
        assert replay_after_update.status_code == 200
        assert replay_after_update.json() == disclosure_payload
        next_disclosure = client.post(
            disclosure_path, headers=agent_headers,
            json={"idempotency_key": f"smoke-{suffix}-document-v2"},
        )
        assert next_disclosure.status_code == 200, next_disclosure.text
        assert next_disclosure.json()["document_version"] == 2
        assert next_disclosure.json()["title"] == "Smoke supplier review v2"
        assert next_disclosure.json()["classification"] == "restricted"
        assert next_disclosure.json()["projection"]["risk_score"] == 18
        assert "bank_account" not in next_disclosure.json()["projection"]
        assert_private_canary_absent(next_disclosure.json(), surface="version-two REST release")
        outsider_headers = {"Authorization": f"Bearer {outsider_token}"}
        assert client.get("/api/v1/documents", headers=outsider_headers).json() == []
        denied_release = client.post(disclosure_path, headers=outsider_headers,
                                     json={"idempotency_key": f"smoke-{suffix}-outsider"})
        assert denied_release.status_code == 409
        assert denied_release.json()["code"] == "AUTHORITY_REQUIRED"
        idempotency_key = f"smoke-{suffix}-operation"
        prepare_request = NLIP_Factory.create_json(
            {"invoice_id": invoice_id, "idempotency_key": idempotency_key},
            label="secura.operation.prepare.v1",
        )
        prepared = client.post("/nlip/", headers=agent_headers, json=prepare_request.model_dump(mode="json")).json()
        assert prepared["content"]["ok"], prepared
        operation = prepared["content"]["result"]
        approval = client.post(f"/api/v1/payments/{operation['id']}/approve", headers=approver_headers)
        assert approval.status_code == 200, approval.text
        commit_request = NLIP_Factory.create_json(
            {"operation_id": operation["id"]}, label="secura.operation.commit.v1"
        )
        committed = client.post("/nlip/", headers=agent_headers, json=commit_request.model_dump(mode="json")).json()
        assert committed["content"]["ok"], committed
        assert committed["content"]["result"]["effect_digest"] == operation["effect_digest"]
        receipt_request = NLIP_Factory.create_json(
            {"operation_id": operation["id"]}, label="secura.receipt.get.v1"
        )
        receipt_response = client.post("/nlip/", headers=agent_headers, json=receipt_request.model_dump(mode="json")).json()
        receipt = receipt_response["content"]["result"]
        verification_key = client.get("/api/v1/capabilities/verification-key").json()
        assert any(row["key_id"] == receipt["key_id"] for row in verification_key["keys"])
        historic_key = client.get(f"/api/v1/capabilities/verification-keys/{receipt['key_id']}")
        assert historic_key.status_code == 200 and historic_key.json()["public_key"] == verification_key["public_key"]
        assert receipt_response["content"]["ok"] is True, receipt_response
        assert receipt["operation_id"] == operation["id"]
        hidden_receipt = client.post("/nlip/", headers=issuer_headers, json=receipt_request.model_dump(mode="json")).json()
        assert hidden_receipt["content"]["ok"] is False and hidden_receipt["content"]["code"] == "OPERATION_NOT_FOUND"
        hidden_http_receipt = client.get(f"/api/v1/payments/{operation['id']}/receipt", headers=issuer_headers)
        assert hidden_http_receipt.status_code == 404
        verified, verify_message = verify_export(receipt, verification_key)
        assert verified is True, verify_message
        reversal_prepare_request = NLIP_Factory.create_json(
            {"original_operation_id": operation["id"],
             "idempotency_key": f"smoke-{suffix}-reversal"},
            label="secura.operation.reverse.prepare.v1",
        )
        reversal_prepared = client.post(
            "/nlip/", headers=agent_headers,
            json=reversal_prepare_request.model_dump(mode="json"),
        ).json()
        assert reversal_prepared["content"]["ok"], reversal_prepared
        reversal = reversal_prepared["content"]["result"]
        rest_reversal_replay = client.post(
            "/api/v1/payments/reversals/prepare", headers=agent_headers,
            json={"original_operation_id": operation["id"],
                  "idempotency_key": f"smoke-{suffix}-reversal"},
        )
        assert rest_reversal_replay.status_code == 201, rest_reversal_replay.text
        assert rest_reversal_replay.json()["id"] == reversal["id"]
        assert reversal["action"] == "invoice.reverse"
        assert reversal["reverses_operation_id"] == operation["id"]
        reversal_approval = client.post(
            f"/api/v1/payments/{reversal['id']}/approve", headers=approver_headers,
        )
        assert reversal_approval.status_code == 200, reversal_approval.text
        reversal_commit_request = NLIP_Factory.create_json(
            {"operation_id": reversal["id"]}, label="secura.operation.commit.v1",
        )
        reversal_committed = client.post(
            "/nlip/", headers=agent_headers,
            json=reversal_commit_request.model_dump(mode="json"),
        ).json()
        assert reversal_committed["content"]["ok"], reversal_committed
        reversal_receipt_request = NLIP_Factory.create_json(
            {"operation_id": reversal["id"]}, label="secura.receipt.get.v1",
        )
        reversal_receipt_response = client.post(
            "/nlip/", headers=agent_headers,
            json=reversal_receipt_request.model_dump(mode="json"),
        ).json()
        reversal_receipt = reversal_receipt_response["content"]["result"]
        assert reversal_receipt_response["content"]["ok"]
        assert verify_export(reversal_receipt, verification_key)[0] is True
        reversal_claims = json.loads(reversal_receipt["claims"])
        assert reversal_claims["action"] == "invoice.reverse"
        assert reversal_claims["reverses_operation_id"] == operation["id"]
        assert client.get("/api/v1/audit/export", headers=agent_headers).status_code == 403
        checkpoint_response = client.post("/api/v1/audit/checkpoints", headers=admin_headers)
        assert checkpoint_response.status_code == 201, checkpoint_response.text
        audit_export = client.get("/api/v1/audit/export", headers=admin_headers)
        assert audit_export.status_code == 200, audit_export.text
        audit_bundle = audit_export.json()
        assert_private_canary_absent(audit_bundle, surface="signed audit export")
        verified_audit, audit_message = verify_audit_bundle(audit_bundle)
        assert verified_audit, audit_message
        trusted_checkpoint_key = next(
            item for item in audit_bundle["verification_keys"]
            if item["key_id"] == audit_bundle["checkpoint"]["key_id"]
        )
        with tempfile.TemporaryDirectory() as directory:
            bundle_path = Path(directory) / "audit.json"
            anchor_path = Path(directory) / "trusted-head.json"
            trusted_key_path = Path(os.getenv(
                "SECURA_VERIFICATION_KEYS_DIR", ".runtime/secura-verification-keys",
            )) / f"{audit_bundle['checkpoint']['key_id']}.pub"
            bundle_path.write_text(json.dumps(audit_bundle), encoding="utf-8")
            verifier_env = os.environ.copy()
            verifier_env["SECURA_SIGNING_KEY_PATH"] = str(Path(directory) / "must-not-be-read.key")
            anchorer = [sys.executable, str(Path(__file__).with_name("anchor_audit_bundle.py")),
                        str(bundle_path), "--trusted-key", str(trusted_key_path),
                        "--output", str(anchor_path)]
            anchored_process = subprocess.run(
                anchorer, cwd=Path(__file__).resolve().parents[1], env=verifier_env,
                capture_output=True, text=True, check=False,
            )
            assert anchored_process.returncode == 0, anchored_process.stdout + anchored_process.stderr
            verifier = [sys.executable, str(Path(__file__).with_name("verify_audit_bundle.py")), str(bundle_path)]
            verifier.extend(["--trusted-anchor", str(anchor_path)])
            verified_process = subprocess.run(verifier, cwd=Path(__file__).resolve().parents[1],
                                              env=verifier_env, capture_output=True, text=True, check=False)
            assert verified_process.returncode == 0, verified_process.stdout + verified_process.stderr

            with SessionLocal.begin() as session:
                append_audit_event(
                    session, tenant_id=tenant, actor_id=admin.id,
                    event_type="smoke.audit_anchor_advance", object_ref=f"anchor-smoke-{suffix}",
                    payload={"purpose": "verify monotonic checkpoint anchoring"},
                )
            advanced_checkpoint = client.post("/api/v1/audit/checkpoints", headers=admin_headers)
            assert advanced_checkpoint.status_code == 201, advanced_checkpoint.text
            advanced_bundle_response = client.get("/api/v1/audit/export", headers=admin_headers)
            assert advanced_bundle_response.status_code == 200, advanced_bundle_response.text
            advanced_bundle = advanced_bundle_response.json()
            anchored_valid, anchored_message = verify_audit_bundle_against_anchor(
                advanced_bundle, json.loads(anchor_path.read_text(encoding="utf-8")),
                trusted_keys=[trusted_checkpoint_key],
            )
            assert anchored_valid, anchored_message
            bundle_path.write_text(json.dumps(advanced_bundle), encoding="utf-8")
            advanced_anchor = subprocess.run(
                anchorer, cwd=Path(__file__).resolve().parents[1], env=verifier_env,
                capture_output=True, text=True, check=False,
            )
            assert advanced_anchor.returncode == 0, advanced_anchor.stdout + advanced_anchor.stderr
            bundle_path.write_text(json.dumps(audit_export.json()), encoding="utf-8")
            rollback_process = subprocess.run(
                verifier, cwd=Path(__file__).resolve().parents[1], env=verifier_env,
                capture_output=True, text=True, check=False,
            )
            assert rollback_process.returncode == 1 and "rollback" in rollback_process.stdout.lower(), (
                rollback_process.stdout + rollback_process.stderr
            )
            bundle_path.write_text(json.dumps(advanced_bundle), encoding="utf-8")
            audit_bundle["events"][0]["payload"]["forged"] = True
            bundle_path.write_text(json.dumps(audit_bundle), encoding="utf-8")
            rejected_process = subprocess.run(verifier, cwd=Path(__file__).resolve().parents[1],
                                              env=verifier_env, capture_output=True, text=True, check=False)
            assert rejected_process.returncode == 1 and "INVALID" in rejected_process.stdout
        with tempfile.TemporaryDirectory() as directory:
            evidence_path = Path(directory) / "receipt.json"
            key_path = Path(directory) / "verification-key.json"
            evidence_path.write_text(json.dumps(receipt), encoding="utf-8")
            key_path.write_text(json.dumps(verification_key), encoding="utf-8")
            verifier_env = os.environ.copy()
            verifier_env["SECURA_SIGNING_KEY_PATH"] = str(Path(directory) / "must-not-be-read.key")
            verified_process = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("verify_capability.py")), str(evidence_path), str(key_path)],
                cwd=Path(__file__).resolve().parents[1], env=verifier_env,
                capture_output=True, text=True, check=False,
            )
            assert verified_process.returncode == 0, verified_process.stdout + verified_process.stderr
        altered_receipt = dict(receipt)
        altered_receipt["claims"] = receipt["claims"].replace("synthetic-", "forged-")
        assert verify_export(altered_receipt, verification_key)[0] is False
        retried = client.post("/nlip/", headers=agent_headers, json=commit_request.model_dump(mode="json")).json()
        assert retried == committed
        prepared_again = client.post("/nlip/", headers=agent_headers, json=prepare_request.model_dump(mode="json")).json()
        assert prepared_again["content"]["result"]["id"] == operation["id"]
        account_export = client.get("/api/v1/finance/accounts", headers=admin_headers)
        assert account_export.status_code == 200, account_export.text
        cash_view = next(row for row in account_export.json() if row["code"] == "operating_cash")
        payable_view = next(row for row in account_export.json() if row["code"] == "accounts_payable")
        assert cash_view["balance_minor"] == 50000 and payable_view["balance_minor"] == 12345
        journal_export = client.get("/api/v1/finance/ledger", headers=admin_headers)
        assert journal_export.status_code == 200, journal_export.text
        assert all(row["balanced"] for row in journal_export.json())
        assert any(row["operation_id"] == operation["id"] and row["entry_kind"] == "payment"
                   and len(row["postings"]) == 2 for row in journal_export.json())
        assert any(row["operation_id"] == reversal["id"] and row["entry_kind"] == "reversal"
                   and len(row["postings"]) == 2 for row in journal_export.json())
        assert client.get("/api/v1/finance/accounts", headers=agent_headers).status_code == 409
        assert client.get("/api/v1/vendors", headers=agent_headers).status_code == 409
        vendor_key = f"smoke-{suffix}-vendor-create"
        vendor_response = client.post(
            "/api/v1/vendors", headers=admin_headers,
            json={"name": "Smoke New Supplier", "destination": f"synthetic-new-{suffix}",
                  "idempotency_key": vendor_key},
        )
        assert vendor_response.status_code == 201, vendor_response.text
        vendor_payload = vendor_response.json()
        vendor_replay = client.post(
            "/api/v1/vendors", headers=admin_headers,
            json={"name": "Smoke New Supplier", "destination": f"synthetic-new-{suffix}",
                  "idempotency_key": vendor_key},
        )
        assert vendor_replay.status_code == 201 and vendor_replay.json()["id"] == vendor_payload["id"]

        invoice_key = f"smoke-{suffix}-invoice-create"
        invoice_response = client.post(
            "/api/v1/invoices", headers=admin_headers,
            json={"vendor_id": vendor_payload["id"], "amount_minor": 2345,
                  "currency": "USD", "idempotency_key": invoice_key},
        )
        assert invoice_response.status_code == 201, invoice_response.text
        created_invoice = invoice_response.json()
        invoice_replay = client.post(
            "/api/v1/invoices", headers=admin_headers,
            json={"vendor_id": vendor_payload["id"], "amount_minor": 2345,
                  "currency": "USD", "idempotency_key": invoice_key},
        )
        assert invoice_replay.status_code == 201 and invoice_replay.json()["id"] == created_invoice["id"]
        vendor_update = client.put(
            f"/api/v1/vendors/{vendor_payload['id']}", headers=admin_headers,
            json={"expected_version": 1, "name": "Smoke New Supplier",
                  "destination": f"synthetic-updated-{suffix}", "active": True},
        )
        assert vendor_update.status_code == 200 and vendor_update.json()["version"] == 2
        vendor_replay_after_edit = client.post(
            "/api/v1/vendors", headers=admin_headers,
            json={"name": "Smoke New Supplier", "destination": f"synthetic-new-{suffix}",
                  "idempotency_key": vendor_key},
        )
        assert vendor_replay_after_edit.status_code == 201
        assert vendor_replay_after_edit.json()["id"] == vendor_payload["id"]
        stale_vendor_update = client.put(
            f"/api/v1/vendors/{vendor_payload['id']}", headers=admin_headers,
            json={"expected_version": 1, "name": "Smoke New Supplier",
                  "destination": f"synthetic-stale-{suffix}", "active": True},
        )
        assert stale_vendor_update.status_code == 409 and stale_vendor_update.json()["code"] == "RESOURCE_STALE"
        account_export = client.get("/api/v1/finance/accounts", headers=admin_headers)
        cash_view = next(row for row in account_export.json() if row["code"] == "operating_cash")
        payable_view = next(row for row in account_export.json() if row["code"] == "accounts_payable")
        expense_view = next(row for row in account_export.json() if row["code"] == "invoice_expense")
        assert cash_view["balance_minor"] == 50000
        assert payable_view["balance_minor"] == expense_view["balance_minor"] == 14690
        journal_after_invoice = client.get("/api/v1/finance/ledger", headers=admin_headers).json()
        invoice_entry = next(row for row in journal_after_invoice if row["entry_kind"] == "invoice")
        assert invoice_entry["balanced"] and invoice_entry["operation_id"] is None
        assert invoice_entry["invoice_id"] == created_invoice["id"]
        assert {(line["side"], line["amount_minor"]) for line in invoice_entry["postings"]} == {
            ("debit", 2345), ("credit", 2345),
        }

    with SessionLocal() as session:
        invoice = session.get(Invoice, invoice_id)
        newly_created_invoice = session.get(Invoice, created_invoice["id"])
        budget = session.get(Budget, budget_id)
        entries = session.scalars(select(LedgerEntry).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id.is_not(None),
        )).all()
        assert invoice is not None and invoice.settled and invoice.reversed
        assert newly_created_invoice is not None and not newly_created_invoice.settled
        assert budget is not None and budget.spent_minor == 0
        assert len(entries) == 2 and all(entry.debit_minor == entry.credit_minor == 12345 for entry in entries)
        postings = session.scalars(select(LedgerPosting).where(
            LedgerPosting.tenant_id == tenant, LedgerPosting.entry_id == entries[0].id,
        )).all()
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        assert len(postings) == 2
        assert {(posting.side, posting.amount_minor) for posting in postings} == {("debit", 12345), ("credit", 12345)}
        assert cash is not None and cash.balance_minor == 50000
        assert payable is not None and payable.balance_minor == 14690
        parent_grant = session.get(CapabilityGrant, root_grant.id)
        child_grant_row = session.get(CapabilityGrant, child_grant.id)
        assert parent_grant is not None and parent_grant.spent_minor == 12345
        assert parent_grant.delegated_minor == 7655
        assert child_grant_row is not None and child_grant_row.spent_minor == 12345
        reverse_grant_row = session.get(CapabilityGrant, reversal_grant.id)
        assert reverse_grant_row is not None and reverse_grant_row.spent_minor == 12345
        receipt_row = session.scalar(select(ExecutionReceipt).where(ExecutionReceipt.operation_id == operation["id"]))
        assert receipt_row is not None and receipt_row.id == receipt["id"]

    journal_mutation_rejected = False
    with SessionLocal() as session:
        try:
            session.execute(text(
                "UPDATE secura_ledger_postings SET amount_minor=amount_minor+1 WHERE entry_id=:entry"
            ), {"entry": entries[0].id})
            session.commit()
        except DBAPIError:
            session.rollback()
            journal_mutation_rejected = True
    assert journal_mutation_rejected
    balance_tampering_rejected = False
    with SessionLocal() as session:
        try:
            session.execute(text(
                "UPDATE secura_finance_accounts SET balance_minor=balance_minor+1 "
                "WHERE tenant_id=:tenant AND code='operating_cash'"
            ), {"tenant": tenant})
            session.commit()
        except DBAPIError:
            session.rollback()
            balance_tampering_rejected = True
    assert balance_tampering_rejected

    link_mutation_rejected = False
    with SessionLocal() as session:
        invoice_link = session.scalar(select(LedgerInvoiceLink).where(
            LedgerInvoiceLink.tenant_id == tenant,
        ).limit(1))
        assert invoice_link is not None
        try:
            session.execute(text(
                "UPDATE secura_ledger_invoice_links SET invoice_id=:invoice "
                "WHERE tenant_id=:tenant AND entry_id=:entry"
            ), {"invoice": invoice_link.invoice_id, "tenant": tenant, "entry": invoice_link.entry_id})
            session.commit()
        except DBAPIError:
            session.rollback()
            link_mutation_rejected = True
    assert link_mutation_rejected

    missing_invoice_link_rejected = False
    rejected_entry_id = str(uuid4())
    try:
        with SessionLocal.begin() as session:
            payable = session.scalar(select(FinanceAccount).where(
                FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
            ).with_for_update())
            expense = session.scalar(select(FinanceAccount).where(
                FinanceAccount.tenant_id == tenant, FinanceAccount.code == "invoice_expense",
            ).with_for_update())
            assert payable is not None and expense is not None
            payable.balance_minor += 1
            expense.balance_minor += 1
            entry = LedgerEntry(
                id=rejected_entry_id, tenant_id=tenant, operation_id=None,
                debit_minor=1, credit_minor=1, currency="USD", entry_kind="invoice",
            )
            session.add(entry)
            session.flush()
            session.add_all([
                LedgerPosting(tenant_id=tenant, entry_id=entry.id, account_id=expense.id,
                              side="debit", amount_minor=1, currency="USD"),
                LedgerPosting(tenant_id=tenant, entry_id=entry.id, account_id=payable.id,
                              side="credit", amount_minor=1, currency="USD"),
            ])
    except DBAPIError:
        missing_invoice_link_rejected = True
    assert missing_invoice_link_rejected
    with SessionLocal() as session:
        assert session.get(LedgerEntry, rejected_entry_id) is None

    wrong_action_rejected = False
    fake_operation_id, wrong_action_entry_id = str(uuid4()), str(uuid4())
    try:
        with SessionLocal.begin() as session:
            payable = session.scalar(select(FinanceAccount).where(
                FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
            ).with_for_update())
            expense = session.scalar(select(FinanceAccount).where(
                FinanceAccount.tenant_id == tenant, FinanceAccount.code == "invoice_expense",
            ).with_for_update())
            assert payable is not None and expense is not None
            payable.balance_minor += 1
            expense.balance_minor += 1
            session.add(Operation(
                id=fake_operation_id, tenant_id=tenant, principal_id=child_agent.id,
                action="invoice.pay", idempotency_key=f"smoke-{suffix}-invalid-link-action",
                effect_digest="0" * 64, invoice_id=invoice_id, invoice_version=1,
                vendor_id=vendor_id, vendor_version=1, capability_id=child_grant.id,
                destination=f"synthetic-{suffix}", amount_minor=1, currency="USD",
                state="committed", approved_by=approver.id, decided_by=approver.id,
                decided_at=datetime.now(timezone.utc),
            ))
            session.flush()
            entry = LedgerEntry(
                id=wrong_action_entry_id, tenant_id=tenant, operation_id=fake_operation_id,
                debit_minor=1, credit_minor=1, currency="USD", entry_kind="reversal",
            )
            session.add(entry)
            session.flush()
            session.add(LedgerInvoiceLink(
                tenant_id=tenant, entry_id=entry.id, invoice_id=invoice_id,
            ))
            session.add_all([
                LedgerPosting(tenant_id=tenant, entry_id=entry.id, account_id=expense.id,
                              side="debit", amount_minor=1, currency="USD"),
                LedgerPosting(tenant_id=tenant, entry_id=entry.id, account_id=payable.id,
                              side="credit", amount_minor=1, currency="USD"),
            ])
    except DBAPIError:
        wrong_action_rejected = True
    assert wrong_action_rejected
    with SessionLocal() as session:
        assert session.get(Operation, fake_operation_id) is None

    with SessionLocal.begin() as session:
        issuer = session.get(Principal, agent.id)
        revoked = revoke_grant(session, actor=issuer, grant_id=child_grant.id)
        assert revoked.revoked_at is not None
    with SessionLocal() as session:
        parent_grant = session.get(CapabilityGrant, root_grant.id)
        assert parent_grant is not None and parent_grant.delegated_minor == 0
    # Retain the isolated synthetic tenant. Its signed share grants and linked
    # audit/read history are intentionally durable and must not be partially cleaned.
    print("PASS: delegated payment/invoice; admin vendor and invoice management with idempotent creation, versioned destination edits, stale-write rejection and balanced invoice journal; append-only invoice links with database rejection of missing, mutated, or action-mismatched provenance; immutable version publication, trigger-enforced history and projected release; exact-version sharing over REST/NLIP with signed receipts, field projection, serialized read limits, team membership enforcement and concurrent revocation safety; chained audit/checkpoint and offline tamper rejection; budget conservation, approval, signed payment/reversal receipts and journal, retry and revocation")


if __name__ == "__main__":
    main()
