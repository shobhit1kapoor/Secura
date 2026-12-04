"""Exercise protected-document release recovery around PostgreSQL commit."""
from __future__ import annotations

import hashlib
import os
import secrets
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlalchemy import func, select

from secura.capabilities import issue_root_grant
from secura.db import SessionLocal
from secura.documents import create_protected_document, release_document
from secura.models import AuditEvent, CapabilityGrant, DocumentDisclosure, Principal
from secura.signing import create_signing_key, verify_claims


def _crash_worker(document_id: str, principal_id: str, idempotency_key: str, stage: str) -> None:
    if stage == "before-commit":
        session = SessionLocal()
        try:
            actor = session.get(Principal, principal_id)
            if actor is None:
                os._exit(90)
            release_document(
                session, principal=actor, document_id=document_id,
                idempotency_key=idempotency_key,
            )
            # Disclosure row, grant counter and audit event are staged but not
            # durable. Abrupt process death must roll back all three.
            os._exit(71)
        except BaseException:
            os._exit(91)
    if stage == "after-commit":
        try:
            with SessionLocal.begin() as session:
                actor = session.get(Principal, principal_id)
                if actor is None:
                    os._exit(90)
                release_document(
                    session, principal=actor, document_id=document_id,
                    idempotency_key=idempotency_key,
                )
            # Simulate a durable release whose response is lost in transit.
            os._exit(72)
        except BaseException:
            os._exit(92)
    os._exit(93)


def _assert_state(tenant: str, grant_id: str, expected_releases: int,
                  expected_audit: int) -> list[DocumentDisclosure]:
    with SessionLocal() as session:
        grant = session.get(CapabilityGrant, grant_id)
        disclosures = session.scalars(select(DocumentDisclosure).where(
            DocumentDisclosure.tenant_id == tenant,
        ).order_by(DocumentDisclosure.idempotency_key)).all()
        audit_count = session.scalar(select(func.count(AuditEvent.id)).where(
            AuditEvent.tenant_id == tenant,
            AuditEvent.event_type == "document.disclosed",
        ))
        assert grant is not None and grant.spent_minor == expected_releases
        assert len(disclosures) == expected_releases
        assert audit_count == expected_audit == expected_releases
        for row in disclosures:
            assert "SECRET-" not in row.projection_json
            assert row.projection_digest == hashlib.sha256(row.projection_json.encode()).hexdigest()
            assert verify_claims(row.key_id, row.claims_json.encode(), row.signature)
        return disclosures


def main() -> None:
    if len(sys.argv) == 6 and sys.argv[1] == "--worker":
        _crash_worker(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
        return

    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()
    suffix = uuid4().hex[:12]
    tenant = f"disclosure-crash-{suffix}"
    agent = Principal(
        tenant_id=tenant, name="Disclosure Agent", role="agent",
        token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
    )
    admin = Principal(
        tenant_id=tenant, name="Disclosure Admin", role="admin",
        token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
    )
    document_id = f"doc-{suffix}"
    keys = [f"disclosure-crash-{suffix}-before-commit-key",
            f"disclosure-crash-{suffix}-after-commit-key"]

    with SessionLocal.begin() as session:
        session.add_all([agent, admin])
        session.flush()
        create_protected_document(
            session, actor=admin, document_id=document_id,
            title="Incident contact sheet", classification="confidential",
            content={
                "summary": "Synthetic incident response contacts",
                "on_call": "team-red@example.invalid",
                "restricted_token": "SECRET-never-release-this",
            },
            projection_fields=["summary", "on_call"],
        )
        grant = issue_root_grant(
            session, issuer=admin, subject=agent,
            actions={"document.read"}, resources={document_id},
            limit_minor=2,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
            budget_unit="DOCUMENT_READ",
        )

    script = str(Path(__file__).resolve())
    python = sys.executable
    env = dict(os.environ, SECURA_DISCLOSURE_CRASH_STAGE="before-commit")
    before = subprocess.run(
        [python, script, "--worker", document_id, agent.id, keys[0], "before-commit"],
        env=env, check=False,
    )
    assert before.returncode == 71, f"unexpected pre-commit worker exit: {before.returncode}"
    assert _assert_state(tenant, grant.id, 0, 0) == []

    with SessionLocal.begin() as session:
        actor = session.get(Principal, agent.id)
        first = release_document(
            session, principal=actor, document_id=document_id,
            idempotency_key=keys[0],
        )
    first_row = _assert_state(tenant, grant.id, 1, 1)[0]
    assert first["projection"] == {
        "summary": "Synthetic incident response contacts",
        "on_call": "team-red@example.invalid",
    }
    assert first["receipt"]["id"] == first_row.id

    env = dict(os.environ, SECURA_DISCLOSURE_CRASH_STAGE="after-commit")
    after = subprocess.run(
        [python, script, "--worker", document_id, agent.id, keys[1], "after-commit"],
        env=env, check=False,
    )
    assert after.returncode == 72, f"unexpected post-commit worker exit: {after.returncode}"
    rows = _assert_state(tenant, grant.id, 2, 2)
    second_row = next(row for row in rows if row.idempotency_key == keys[1])
    with SessionLocal.begin() as session:
        actor = session.get(Principal, agent.id)
        replay = release_document(
            session, principal=actor, document_id=document_id,
            idempotency_key=keys[1],
        )
    rows_after_replay = _assert_state(tenant, grant.id, 2, 2)
    assert replay["receipt"]["id"] == second_row.id
    assert replay["receipt"]["signature"] == second_row.signature
    assert len(rows_after_replay) == 2
    print("PASS: pre-commit process death rolled back disclosure, quota charge and audit event; retry released once")
    print("PASS: post-commit process death retained the signed projection; same-key retry returned that exact release")
    print(f"TENANT: {tenant} | GRANT: {grant.id} | DISCLOSURES: {len(rows_after_replay)}")


if __name__ == "__main__":
    main()
