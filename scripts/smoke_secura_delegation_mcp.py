"""Demonstrate attenuated two-agent authority through the live API and official MCP."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import requests
from mcp import Client, StdioServerParameters
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secura.capabilities import issue_root_grant
from secura.db import SessionLocal
from secura.finance import initialize_finance_accounts
from secura.models import (
    AuditEvent, Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount,
    Invoice, LedgerEntry, Operation, Principal, Vendor,
)
from secura.signing import create_signing_key, verify_claims


def _principal(tenant: str, name: str, role: str) -> tuple[Principal, str]:
    token = secrets.token_urlsafe(32)
    return Principal(
        tenant_id=tenant, name=name, role=role,
        token_digest=hashlib.sha256(token.encode()).hexdigest(),
    ), token


def _assert_no_effect(tenant: str, invoice_id: str) -> None:
    with SessionLocal() as session:
        invoice = session.get(Invoice, invoice_id)
        budget = session.get(Budget, f"budget-{tenant}")
        assert invoice is not None and not invoice.settled
        assert budget is not None and budget.spent_minor == 0
        assert session.scalar(select(LedgerEntry.id).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id.is_not(None),
        )) is None


async def _delegate_via_mcp(*, api_url: str, token: str, ca_bundle: str | None,
                            root_grant_id: str, worker_id: str,
                            allowed_invoice: str, outside_parent_invoice: str,
                            expiry: str) -> str:
    repository = Path(__file__).resolve().parents[1]
    child_env = {
        "SECURA_API_BASE_URL": api_url,
        "SECURA_AGENT_TOKEN": token,
        "PYTHONPATH": os.pathsep.join(filter(None, [
            os.getenv("SECURA_MCP_SDK_PATH", ""), str(repository / "src"),
        ])),
    }
    if ca_bundle:
        child_env["SECURA_CA_BUNDLE"] = ca_bundle
        child_env["REQUESTS_CA_BUNDLE"] = ca_bundle
        child_env["SSL_CERT_FILE"] = ca_bundle
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "secura.mcp_server"],
        env=child_env, cwd=repository,
    )
    async with Client(parameters) as client:
        available_tools = await client.list_tools()
        names = {tool.name for tool in available_tools.tools}
        assert "delegate_capability" in names
        assert "approve_payment" not in names and "create_root_capability" not in names
        sibling = (await client.call_tool("read_invoice", {
            "invoice_id": allowed_invoice,
        })).structured_content
        assert sibling["ok"], sibling
        delegated = (await client.call_tool("delegate_capability", {
            "parent_grant_id": root_grant_id,
            "subject_id": worker_id,
            "actions": ["invoice.read", "invoice.pay"],
            "resources": [allowed_invoice],
            "limit_minor": 2000,
            "expires_at": expiry,
        })).structured_content
        assert delegated["ok"], delegated
        child_grant_id = delegated["data"]["id"]
        broadened = (await client.call_tool("delegate_capability", {
            "parent_grant_id": root_grant_id,
            "subject_id": worker_id,
            "actions": ["invoice.read", "invoice.pay"],
            "resources": [allowed_invoice, outside_parent_invoice],
            "limit_minor": 2000,
            "expires_at": expiry,
        })).structured_content
        assert not broadened["ok"] and broadened["code"] == "DELEGATION_BROADENED", broadened
    print("PASS: coordinator used official MCP to attenuate authority; Secura rejected a resource outside its parent grant")
    return child_grant_id


async def _worker_flow(*, api_url: str, token: str, ca_bundle: str | None,
                       approver_token: str, tenant: str, worker_id: str,
                       child_grant_id: str, allowed_invoice: str,
                       forbidden_invoice: str, root_grant_id: str) -> None:
    repository = Path(__file__).resolve().parents[1]
    child_env = {
        "SECURA_API_BASE_URL": api_url,
        "SECURA_AGENT_TOKEN": token,
        "PYTHONPATH": os.pathsep.join(filter(None, [
            os.getenv("SECURA_MCP_SDK_PATH", ""), str(repository / "src"),
        ])),
    }
    if ca_bundle:
        child_env["SECURA_CA_BUNDLE"] = ca_bundle
        child_env["REQUESTS_CA_BUNDLE"] = ca_bundle
        child_env["SSL_CERT_FILE"] = ca_bundle

    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "secura.mcp_server"],
        env=child_env, cwd=repository,
    )
    async with Client(parameters) as client:
        available_tools = await client.list_tools()
        names = {tool.name for tool in available_tools.tools}
        assert "prepare_invoice_payment" in names and "commit_payment" in names
        assert "approve_payment" not in names and "create_root_capability" not in names

        listed = (await client.call_tool("list_invoices", {"limit": 50})).structured_content
        assert listed["ok"], listed
        visible = {row["id"] for row in listed["items"]}
        assert visible == {allowed_invoice}, visible

        read = (await client.call_tool("read_invoice", {"invoice_id": allowed_invoice})).structured_content
        assert read["ok"] and read["data"]["amount_minor"] == 2000, read

        out_of_scope = (await client.call_tool("read_invoice", {
            "invoice_id": forbidden_invoice,
        })).structured_content
        assert not out_of_scope["ok"] and out_of_scope["code"] == "AUTHORITY_REQUIRED", out_of_scope

        prepared = (await client.call_tool("prepare_invoice_payment", {
            "invoice_id": allowed_invoice,
            "idempotency_key": f"delegated-mcp-{uuid4().hex}-prepare",
        })).structured_content
        assert prepared["ok"], prepared
        operation_id = prepared["data"]["id"]

        premature = (await client.call_tool("commit_payment", {
            "operation_id": operation_id,
        })).structured_content
        assert not premature["ok"] and premature["code"] == "APPROVAL_REQUIRED", premature
        _assert_no_effect(tenant, allowed_invoice)

        approval = requests.post(
            f"{api_url.rstrip('/')}/api/v1/payments/{operation_id}/approve",
            headers={"Authorization": f"Bearer {approver_token}"}, timeout=(2, 8),
            allow_redirects=False,
        )
        assert approval.status_code == 200, approval.text

        committed = (await client.call_tool("commit_payment", {
            "operation_id": operation_id,
        })).structured_content
        assert committed["ok"] and committed["data"]["operation_id"] == operation_id, committed
        receipt = (await client.call_tool("get_payment_receipt", {
            "operation_id": operation_id,
        })).structured_content
        assert receipt["ok"] and verify_claims(
            receipt["data"]["key_id"], receipt["data"]["claims"].encode(),
            receipt["data"]["signature"],
        )

    with SessionLocal() as session:
        invoice = session.get(Invoice, allowed_invoice)
        forbidden = session.get(Invoice, forbidden_invoice)
        budget = session.get(Budget, f"budget-{tenant}")
        child = session.get(CapabilityGrant, child_grant_id)
        root = session.get(CapabilityGrant, root_grant_id)
        worker = session.get(Principal, worker_id)
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        ledger_rows = session.scalars(select(LedgerEntry).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id == operation_id,
        )).all()
        stored_receipt = session.scalar(select(ExecutionReceipt).where(
            ExecutionReceipt.tenant_id == tenant, ExecutionReceipt.operation_id == operation_id,
        ))
        delegation_event = session.scalar(select(AuditEvent.id).where(
            AuditEvent.tenant_id == tenant, AuditEvent.event_type == "capability.delegated",
            AuditEvent.object_ref == child_grant_id,
        ))
        assert invoice is not None and invoice.settled
        assert forbidden is not None and not forbidden.settled
        assert session.scalar(select(Operation.id).where(
            Operation.tenant_id == tenant, Operation.invoice_id == forbidden_invoice,
        )) is None
        assert budget is not None and budget.spent_minor == 2000
        assert child is not None and child.subject_id == worker_id and child.spent_minor == 2000
        assert root is not None and root.spent_minor == 2000 and root.delegated_minor == 0
        assert worker is not None and worker.role == "agent"
        assert cash is not None and cash.balance_minor == 8000
        assert payable is not None and payable.balance_minor == 6000
        assert len(ledger_rows) == 1 and stored_receipt is not None and delegation_event is not None
        print("PASS: one agent delegated a 2,000-unit, single-invoice child grant to a distinct agent identity")
        print("PASS: official MCP exposed the allowed invoice only; out-of-scope read and broadened delegation were denied")
        print("PASS: separate approver was required; the delegated MCP commit created one balanced ledger entry and verifiable receipt")
        print(f"TENANT: {tenant} | CHILD_GRANT: {child_grant_id} | OPERATION: {operation_id}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-url", default=os.getenv("SECURA_API_BASE_URL", "http://127.0.0.1:8000"))
    args = parser.parse_args()
    api_url = args.api_url.rstrip("/")
    health = requests.get(f"{api_url}/health", timeout=(2, 8), allow_redirects=False)
    assert health.status_code == 200, f"Secura API is not healthy at {api_url}: {health.status_code}"
    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()

    suffix = uuid4().hex[:12]
    tenant = f"delegation-mcp-{suffix}"
    coordinator, coordinator_token = _principal(tenant, "Procurement Coordinator", "agent")
    worker, worker_token = _principal(tenant, "Delegated Procurement Agent", "agent")
    approver, approver_token = _principal(tenant, "Independent Approver", "approver")
    admin, _admin_token = _principal(tenant, "Tenant Administrator", "admin")
    vendor_id = f"vendor-{tenant}"
    allowed_invoice = f"invoice-allowed-{tenant}"
    forbidden_invoice = f"invoice-coordinator-only-{tenant}"
    outside_parent_invoice = f"invoice-outside-parent-{tenant}"

    with SessionLocal.begin() as session:
        session.add_all([coordinator, worker, approver, admin])
        session.flush()
        session.add(Vendor(
            id=vendor_id, tenant_id=tenant, name="Synthetic Delegation Vendor",
            destination=f"synthetic-destination-{suffix}",
        ))
        session.flush()
        session.add_all([
            Invoice(id=allowed_invoice, tenant_id=tenant, vendor_id=vendor_id,
                    amount_minor=2000, currency="USD"),
            Invoice(id=forbidden_invoice, tenant_id=tenant, vendor_id=vendor_id,
                    amount_minor=5000, currency="USD"),
            Invoice(id=outside_parent_invoice, tenant_id=tenant, vendor_id=vendor_id,
                    amount_minor=1000, currency="USD"),
            Budget(id=f"budget-{tenant}", tenant_id=tenant,
                   limit_minor=10000, spent_minor=0),
        ])
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=10000)
        root = issue_root_grant(
            session, issuer=admin, subject=coordinator,
            actions={"invoice.read", "invoice.pay"},
            resources={allowed_invoice, forbidden_invoice}, limit_minor=10000,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
        root_id = root.id

    expiry = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    child_id = asyncio.run(_delegate_via_mcp(
        api_url=api_url, token=coordinator_token,
        ca_bundle=os.getenv("SECURA_CA_BUNDLE"), root_grant_id=root_id,
        worker_id=worker.id, allowed_invoice=allowed_invoice,
        outside_parent_invoice=outside_parent_invoice, expiry=expiry,
    ))
    asyncio.run(_worker_flow(
        api_url=api_url, token=worker_token, ca_bundle=os.getenv("SECURA_CA_BUNDLE"),
        approver_token=approver_token, tenant=tenant, worker_id=worker.id,
        child_grant_id=child_id, allowed_invoice=allowed_invoice,
        forbidden_invoice=forbidden_invoice, root_grant_id=root_id,
    ))


if __name__ == "__main__":
    main()
