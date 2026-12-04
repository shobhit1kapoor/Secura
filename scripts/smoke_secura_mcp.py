"""Exercise Secura through an official MCP stdio client and live REST backend."""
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
    Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice,
    LedgerEntry, Principal, Vendor,
)
from secura.signing import create_signing_key, verify_claims


def _principal(tenant: str, name: str, role: str) -> tuple[Principal, str]:
    token = secrets.token_urlsafe(32)
    return Principal(
        tenant_id=tenant, name=name, role=role,
        token_digest=hashlib.sha256(token.encode()).hexdigest(),
    ), token


async def _exercise(api_url: str, agent_token: str, approver_token: str,
                    invoice_id: str, tenant: str, grant_id: str) -> None:
    repository = Path(__file__).resolve().parents[1]
    sdk_root = os.getenv("SECURA_MCP_SDK_PATH", "")
    python_paths = [str(repository / "src")]
    if sdk_root:
        python_paths.insert(0, sdk_root)
    child_env = {
        "SECURA_API_BASE_URL": api_url,
        "SECURA_AGENT_TOKEN": agent_token,
        "PYTHONPATH": os.pathsep.join(python_paths),
    }
    if os.getenv("SECURA_SIGNING_KEY_PATH"):
        child_env["SECURA_SIGNING_KEY_PATH"] = os.environ["SECURA_SIGNING_KEY_PATH"]
    if os.getenv("SECURA_VERIFICATION_KEYS_DIR"):
        child_env["SECURA_VERIFICATION_KEYS_DIR"] = os.environ["SECURA_VERIFICATION_KEYS_DIR"]
    for variable in ("SECURA_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
        if os.getenv(variable):
            child_env[variable] = os.environ[variable]
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "secura.mcp_server"],
        env=child_env, cwd=repository,
    )
    async with Client(parameters) as client:
        available_tools = await client.list_tools()
        names = {tool.name for tool in available_tools.tools}
        assert "prepare_invoice_payment" in names and "commit_payment" in names
        assert "approve_payment" not in names, names

        invoices = (await client.call_tool("list_invoices", {"limit": 50})).structured_content
        assert invoices["ok"] and any(row["id"] == invoice_id for row in invoices["items"])
        invoice = (await client.call_tool("read_invoice", {"invoice_id": invoice_id})).structured_content
        assert invoice["ok"] and invoice["data"]["amount_minor"] == 2000

        prepared = (await client.call_tool("prepare_invoice_payment", {
            "invoice_id": invoice_id,
            "idempotency_key": f"mcp-smoke-{uuid4().hex}-prepare",
        })).structured_content
        assert prepared["ok"], prepared
        operation_id = prepared["data"]["id"]

        premature = (await client.call_tool("commit_payment", {
            "operation_id": operation_id,
        })).structured_content
        assert not premature["ok"] and premature["code"] == "APPROVAL_REQUIRED", premature

        with SessionLocal() as session:
            assert session.get(Invoice, invoice_id).settled is False
            assert session.get(Budget, f"budget-{tenant}").spent_minor == 0
            assert session.get(CapabilityGrant, grant_id).spent_minor == 0
            assert session.scalar(select(LedgerEntry.id).where(
                LedgerEntry.tenant_id == tenant,
                LedgerEntry.operation_id == operation_id,
            )) is None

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
        status = (await client.call_tool("get_payment_status", {
            "operation_id": operation_id,
        })).structured_content
        assert status["ok"] and status["data"]["state"] == "committed", status
        receipt = (await client.call_tool("get_payment_receipt", {
            "operation_id": operation_id,
        })).structured_content
        assert receipt["ok"] and receipt["data"]["operation_id"] == operation_id, receipt
        assert verify_claims(
            receipt["data"]["key_id"], receipt["data"]["claims"].encode(),
            receipt["data"]["signature"],
        )

    with SessionLocal() as session:
        invoice = session.get(Invoice, invoice_id)
        budget = session.get(Budget, f"budget-{tenant}")
        grant = session.get(CapabilityGrant, grant_id)
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        ledger_count = session.scalar(select(LedgerEntry.id).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id == operation_id,
        ))
        stored_receipt = session.scalar(select(ExecutionReceipt).where(
            ExecutionReceipt.tenant_id == tenant,
            ExecutionReceipt.operation_id == operation_id,
        ))
        assert invoice is not None and invoice.settled
        assert budget is not None and budget.spent_minor == 2000
        assert grant is not None and grant.spent_minor == 2000
        assert cash is not None and cash.balance_minor == 8000
        assert payable is not None and payable.balance_minor == 0
        assert ledger_count is not None and stored_receipt is not None
        print("PASS: official MCP stdio tools used the authenticated Secura REST/kernel path end to end")
        print("PASS: commit was denied before separate approval, then produced one balanced ledger effect and signed receipt")
        print(f"TENANT: {tenant} | OPERATION: {operation_id}")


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
    tenant = f"mcp-smoke-{suffix}"
    agent, agent_token = _principal(tenant, "MCP Agent", "agent")
    approver, approver_token = _principal(tenant, "MCP Approver", "approver")
    admin, _admin_token = _principal(tenant, "MCP Admin", "admin")
    vendor_id = f"vendor-{tenant}"
    invoice_id = f"invoice-{tenant}"

    with SessionLocal.begin() as session:
        session.add_all([agent, approver, admin])
        session.flush()
        session.add(Vendor(
            id=vendor_id, tenant_id=tenant, name="MCP Smoke Vendor",
            destination="synthetic-mcp-smoke-destination",
        ))
        session.flush()
        session.add(Invoice(
            id=invoice_id, tenant_id=tenant, vendor_id=vendor_id,
            amount_minor=2000, currency="USD",
        ))
        session.add(Budget(
            id=f"budget-{tenant}", tenant_id=tenant,
            limit_minor=10000, spent_minor=0,
        ))
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=10000)
        grant = issue_root_grant(
            session, issuer=admin, subject=agent,
            actions={"invoice.read", "invoice.pay"}, resources={invoice_id},
            limit_minor=10000,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )

    asyncio.run(_exercise(api_url, agent_token, approver_token, invoice_id, tenant, grant.id))


if __name__ == "__main__":
    main()
