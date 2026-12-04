import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from src.secura.db import Base
from src.secura.capabilities import delegate_grant, issue_root_grant, revoke_grant, validate_commit_grant, verify_grant
from src.secura.kernel import Denied, approve_payment, commit_payment, prepare_payment, prepare_reversal
from src.secura.models import AuditEvent, Budget, CapabilityGrant, DocumentDisclosure, DocumentShare, DocumentShareRead, ExecutionReceipt, FinanceAccount, Invoice, LedgerEntry, LedgerInvoiceLink, LedgerPosting, Principal, ProtectedDocument, ProtectedDocumentVersion, Vendor
from src.secura.finance import create_invoice, create_vendor, initialize_finance_accounts, update_vendor
from src.secura.documents import (
    commit_document_share, create_document_version, create_protected_document,
    list_accessible_documents, prepare_document_share, read_document_share, release_document,
    revoke_document_share,
)
from src.secura.evidence import verify_export
from src.secura.audit import append_audit_event, checkpoint_export, create_checkpoint, event_export, verify_audit_bundle
from src.secura.signing import active_key_id, create_signing_key, sign_claims, verification_key_catalog, verification_key_record, verify_claims


class SecuraKernelTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.previous_key_path = os.environ.get("SECURA_SIGNING_KEY_PATH")
        self.previous_verification_keys_dir = os.environ.get("SECURA_VERIFICATION_KEYS_DIR")
        os.environ["SECURA_SIGNING_KEY_PATH"] = str(Path(self.tempdir.name) / "signing.key")
        os.environ["SECURA_VERIFICATION_KEYS_DIR"] = str(Path(self.tempdir.name) / "verification-keys")
        create_signing_key()
        self.engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)
        self.agent = Principal(tenant_id="tenant-a", name="agent", role="agent",
                              token_digest=hashlib.sha256(b"agent").hexdigest())
        self.approver = Principal(tenant_id="tenant-a", name="approver", role="approver",
                                  token_digest=hashlib.sha256(b"approver").hexdigest())
        self.admin = Principal(tenant_id="tenant-a", name="admin", role="admin",
                               token_digest=hashlib.sha256(b"admin").hexdigest())
        self.session.add_all([self.agent, self.approver, self.admin])
        self.session.flush()
        self.session.add_all([
            Vendor(id="vendor-a", tenant_id="tenant-a", name="Vendor A", destination="acct-a"),
            Invoice(id="invoice-a", tenant_id="tenant-a", vendor_id="vendor-a", amount_minor=1200, currency="USD"),
            Budget(id="budget-a", tenant_id="tenant-a", limit_minor=5000, spent_minor=0),
        ])
        self.session.flush()
        initialize_finance_accounts(self.session, tenant_id="tenant-a")
        self.root_grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent, actions={"invoice.pay"},
            resources={"invoice-a"}, limit_minor=5000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        self.session.commit()

    def tearDown(self):
        self.session.close()
        self.engine.dispose()
        if self.previous_key_path is None:
            os.environ.pop("SECURA_SIGNING_KEY_PATH", None)
        else:
            os.environ["SECURA_SIGNING_KEY_PATH"] = self.previous_key_path
        if self.previous_verification_keys_dir is None:
            os.environ.pop("SECURA_VERIFICATION_KEYS_DIR", None)
        else:
            os.environ["SECURA_VERIFICATION_KEYS_DIR"] = self.previous_verification_keys_dir
        self.tempdir.cleanup()

    def test_approved_payment_changes_all_local_state_once_and_retry_returns_same_result(self):
        operation = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0001")
        self.session.commit()
        approve_payment(self.session, operation_id=operation.id, approver=self.approver)
        self.session.commit()

        first = commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.session.commit()
        second = commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.session.commit()

        invoice = self.session.get(Invoice, "invoice-a")
        budget = self.session.get(Budget, "budget-a")
        entries = self.session.scalars(select(LedgerEntry).where(LedgerEntry.operation_id == operation.id)).all()
        self.assertEqual(first, second)
        self.assertTrue(invoice.settled)
        self.assertEqual(budget.spent_minor, 1200)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].debit_minor, entries[0].credit_minor)
        self.assertEqual(self.session.get(LedgerInvoiceLink, ("tenant-a", entries[0].id)).invoice_id, "invoice-a")
        self.assertEqual(self.session.get(CapabilityGrant, self.root_grant.id).spent_minor, 1200)
        cash = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "operating_cash",
        ))
        payable = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "accounts_payable",
        ))
        postings = self.session.scalars(select(LedgerPosting).where(
            LedgerPosting.entry_id == entries[0].id,
        ).order_by(LedgerPosting.side)).all()
        self.assertEqual((cash.balance_minor, payable.balance_minor), (3800, 0))
        self.assertEqual([(row.side, row.amount_minor) for row in postings], [("credit", 1200), ("debit", 1200)])
        receipt = self.session.scalar(select(ExecutionReceipt).where(ExecutionReceipt.operation_id == operation.id))
        self.assertIsNotNone(receipt)
        self.assertTrue(verify_claims(receipt.key_id, receipt.claims_json.encode(), receipt.signature))

    def test_authorized_reversal_posts_inverse_journal_and_is_idempotent(self):
        payment = prepare_payment(
            self.session, principal=self.agent, invoice_id="invoice-a",
            idempotency_key="payment-for-reversal-001",
        )
        self.session.commit()
        approve_payment(self.session, operation_id=payment.id, approver=self.approver)
        self.session.commit()
        commit_payment(self.session, operation_id=payment.id, principal=self.agent)
        self.session.commit()

        issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"invoice.reverse"}, resources={"invoice-a"}, limit_minor=5000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        self.session.commit()
        reversal = prepare_reversal(
            self.session, principal=self.agent, original_operation_id=payment.id,
            idempotency_key="reversal-for-payment-001",
        )
        self.session.commit()
        approve_payment(self.session, operation_id=reversal.id, approver=self.approver)
        self.session.commit()

        first = commit_payment(self.session, operation_id=reversal.id, principal=self.agent)
        self.session.commit()
        replay = commit_payment(self.session, operation_id=reversal.id, principal=self.agent)
        self.session.commit()

        invoice = self.session.get(Invoice, "invoice-a")
        budget = self.session.get(Budget, "budget-a")
        cash = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "operating_cash",
        ))
        payable = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "accounts_payable",
        ))
        entries = self.session.scalars(select(LedgerEntry).where(
            LedgerEntry.operation_id == reversal.id,
        )).all()
        postings = self.session.scalars(select(LedgerPosting).where(
            LedgerPosting.entry_id == entries[0].id,
        )).all()
        receipt = self.session.scalar(select(ExecutionReceipt).where(
            ExecutionReceipt.operation_id == reversal.id,
        ))
        claims = json.loads(receipt.claims_json)

        self.assertEqual(first, replay)
        self.assertEqual(first["action"], "invoice.reverse")
        self.assertEqual(first["reverses_operation_id"], payment.id)
        self.assertTrue(invoice.settled)
        self.assertTrue(invoice.reversed)
        self.assertEqual(budget.spent_minor, 0)
        self.assertEqual((cash.balance_minor, payable.balance_minor), (5000, 1200))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].entry_kind, "reversal")
        self.assertEqual({(row.side, row.amount_minor) for row in postings}, {
            ("debit", 1200), ("credit", 1200),
        })
        self.assertEqual(claims["action"], "invoice.reverse")
        self.assertEqual(claims["reverses_operation_id"], payment.id)
        self.assertTrue(verify_claims(receipt.key_id, receipt.claims_json.encode(), receipt.signature))

        with self.assertRaises(Denied) as duplicate:
            prepare_reversal(
                self.session, principal=self.agent, original_operation_id=payment.id,
                idempotency_key="test-idem-kernel-race",
            )
        self.assertEqual(duplicate.exception.code, "REVERSAL_NOT_AVAILABLE")

    def test_admin_invoice_creation_posts_double_entry_and_vendor_change_invalidates_pending_payment(self):
        vendor = create_vendor(
            self.session, actor=self.admin, name="New Supplier",
            destination="synthetic-account-before", idempotency_key="vendor-create-key-0001",
        )
        self.session.commit()
        replay_vendor = create_vendor(
            self.session, actor=self.admin, name="New Supplier",
            destination="synthetic-account-before", idempotency_key="vendor-create-key-0001",
        )
        self.assertEqual(replay_vendor.id, vendor.id)

        invoice = create_invoice(
            self.session, actor=self.admin, vendor_id=vendor.id,
            amount_minor=2300, currency="USD", idempotency_key="invoice-create-key-001",
        )
        self.session.commit()
        replay_invoice = create_invoice(
            self.session, actor=self.admin, vendor_id=vendor.id,
            amount_minor=2300, currency="USD", idempotency_key="invoice-create-key-001",
        )
        self.session.commit()
        self.assertEqual(replay_invoice.id, invoice.id)

        invoice_entries = self.session.scalars(select(LedgerEntry).where(
            LedgerEntry.tenant_id == "tenant-a", LedgerEntry.entry_kind == "invoice",
        )).all()
        self.assertEqual(len(invoice_entries), 1)
        self.assertEqual(self.session.get(LedgerInvoiceLink, ("tenant-a", invoice_entries[0].id)).invoice_id, invoice.id)
        invoice_postings = self.session.scalars(select(LedgerPosting).where(
            LedgerPosting.entry_id == invoice_entries[0].id,
        )).all()
        self.assertEqual({(row.side, row.amount_minor) for row in invoice_postings}, {
            ("debit", 2300), ("credit", 2300),
        })
        cash = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "operating_cash",
        ))
        payable = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "accounts_payable",
        ))
        expense = self.session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == "tenant-a", FinanceAccount.code == "invoice_expense",
        ))
        self.assertEqual((cash.balance_minor, payable.balance_minor, expense.balance_minor), (5000, 3500, 3500))

        grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"invoice.pay"}, resources={invoice.id}, limit_minor=5000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.session.commit()
        operation = prepare_payment(
            self.session, principal=self.agent, invoice_id=invoice.id,
            idempotency_key="new-invoice-payment-001",
        )
        self.session.commit()
        changed_vendor = update_vendor(
            self.session, actor=self.admin, vendor_id=vendor.id,
            expected_version=1, name=vendor.name,
            destination="synthetic-account-after", active=True,
        )
        self.session.commit()
        self.assertEqual(changed_vendor.version, 2)
        self.assertEqual(create_vendor(
            self.session, actor=self.admin, name="New Supplier",
            destination="synthetic-account-before", idempotency_key="vendor-create-key-0001",
        ).id, vendor.id)
        self.assertEqual(update_vendor(
            self.session, actor=self.admin, vendor_id=vendor.id,
            expected_version=1, name=vendor.name,
            destination="synthetic-account-after", active=True,
        ).version, 2)
        with self.assertRaises(Denied) as stale_edit:
            update_vendor(
                self.session, actor=self.admin, vendor_id=vendor.id,
                expected_version=1, name=vendor.name,
                destination="synthetic-account-forged", active=True,
            )
        self.assertEqual(stale_edit.exception.code, "RESOURCE_STALE")
        self.session.rollback()

        approve_payment(self.session, operation_id=operation.id, approver=self.approver)
        self.session.commit()
        with self.assertRaises(Denied) as stale_payment:
            commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.assertEqual(stale_payment.exception.code, "RESOURCE_STALE")
        self.session.rollback()
        self.assertEqual(self.session.get(CapabilityGrant, grant.id).spent_minor, 0)
        self.assertFalse(self.session.get(Invoice, invoice.id).settled)

    def test_document_release_is_projected_signed_charged_once_and_idempotent(self):
        create_protected_document(
            self.session, actor=self.admin, document_id="doc-a",
            title="Supplier review", classification="confidential",
            content={"vendor_name": "Vendor A", "bank_account": "SECRET-123", "risk_score": 12},
            projection_fields=["vendor_name", "risk_score"],
        )
        grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.read"}, resources={"doc-a"}, limit_minor=1,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30), budget_unit="DOCUMENT_READ",
        )
        self.session.commit()

        first = release_document(self.session, principal=self.agent, document_id="doc-a", idempotency_key="document-release-key-001")
        self.session.commit()
        replay = release_document(self.session, principal=self.agent, document_id="doc-a", idempotency_key="document-release-key-001")
        self.session.commit()

        self.assertEqual(first, replay)
        self.assertEqual(first["projection"], {"vendor_name": "Vendor A", "risk_score": 12})
        self.assertNotIn("bank_account", first["projection"])
        self.assertTrue(verify_claims(first["receipt"]["key_id"], first["receipt"]["claims"].encode(), first["receipt"]["signature"]))
        self.assertEqual(self.session.get(CapabilityGrant, grant.id).spent_minor, 1)
        self.assertEqual(self.session.scalar(select(DocumentDisclosure.id).where(DocumentDisclosure.id == first["receipt"]["id"])), first["receipt"]["id"])

        with self.assertRaises(Denied) as ctx:
            release_document(self.session, principal=self.agent, document_id="doc-a", idempotency_key="document-release-key-002")
        self.assertEqual(ctx.exception.code, "DISCLOSURE_BUDGET_EXHAUSTED")
        self.session.rollback()

    def test_document_release_rejects_cross_resource_idempotency_replay(self):
        for document_id in ("doc-a", "doc-b"):
            create_protected_document(
                self.session, actor=self.admin, document_id=document_id,
                title=document_id, classification="confidential",
                content={"name": "safe"}, projection_fields=["name"],
            )
            issue_root_grant(
                self.session, issuer=self.admin, subject=self.agent,
                actions={"document.read"}, resources={document_id}, limit_minor=1,
                expires_at=datetime.now(timezone.utc) + timedelta(days=30), budget_unit="DOCUMENT_READ",
            )
        self.session.commit()
        release_document(self.session, principal=self.agent, document_id="doc-a", idempotency_key="document-release-shared-key")
        self.session.commit()
        with self.assertRaises(Denied) as ctx:
            release_document(self.session, principal=self.agent, document_id="doc-b", idempotency_key="document-release-shared-key")
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_CONFLICT")

    def test_document_release_rejects_float_values_that_cannot_be_canonicalized_consistently(self):
        document = ProtectedDocument(
            id="doc-float", tenant_id="tenant-a", owner_id=self.admin.id,
            title="Ambiguous number", classification="confidential",
            content_json='{"score":1.25}', projection_fields_json='["score"]',
        )
        self.session.add(document)
        self.session.flush()
        self.session.add(ProtectedDocumentVersion(
            tenant_id="tenant-a", document_id=document.id, version=1,
            title=document.title, classification=document.classification,
            content_json=document.content_json, projection_fields_json=document.projection_fields_json,
            content_digest=hashlib.sha256((document.content_json + "\0" + document.projection_fields_json).encode()).hexdigest(),
            created_by=self.admin.id,
        ))
        issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.read"}, resources={"doc-float"}, limit_minor=1,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30), budget_unit="DOCUMENT_READ",
        )
        self.session.commit()
        with self.assertRaises(Denied) as ctx:
            release_document(self.session, principal=self.agent, document_id="doc-float", idempotency_key="document-float-key-001")
        self.assertEqual(ctx.exception.code, "DOCUMENT_PROJECTION_UNSUPPORTED")

    def test_document_versions_are_immutable_and_replay_binds_the_released_snapshot(self):
        create_protected_document(
            self.session, actor=self.admin, document_id="doc-versioned",
            title="Supplier snapshot", classification="confidential",
            content={"vendor_name": "Original", "bank_account": "HIDDEN-1"},
            projection_fields=["vendor_name"],
        )
        issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.read"}, resources={"doc-versioned"}, limit_minor=3,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30), budget_unit="DOCUMENT_READ",
        )
        self.session.commit()
        original = release_document(
            self.session, principal=self.agent, document_id="doc-versioned",
            idempotency_key="document-version-one-key",
        )
        self.session.commit()
        second_version = create_document_version(
            self.session, actor=self.admin, document_id="doc-versioned", expected_version=1,
            title="Supplier snapshot", content={"vendor_name": "Updated", "bank_account": "HIDDEN-2"},
            projection_fields=["vendor_name"],
        )
        self.session.commit()
        latest = release_document(
            self.session, principal=self.agent, document_id="doc-versioned",
            idempotency_key="document-version-two-key",
        )
        self.session.commit()
        replay = release_document(
            self.session, principal=self.agent, document_id="doc-versioned",
            idempotency_key="document-version-one-key",
        )
        self.session.commit()

        self.assertEqual(second_version.version, 2)
        self.assertEqual(latest["projection"], {"vendor_name": "Updated"})
        self.assertEqual(latest["document_version"], 2)
        self.assertEqual(replay, original)
        self.assertEqual(replay["projection"], {"vendor_name": "Original"})
        self.assertEqual(self.session.get(ProtectedDocumentVersion, second_version.id).content_json,
                         '{"bank_account":"HIDDEN-2","vendor_name":"Updated"}')
        with self.assertRaises(Denied) as ctx:
            create_document_version(
                self.session, actor=self.admin, document_id="doc-versioned", expected_version=1,
                content={"vendor_name": "Stale"}, projection_fields=["vendor_name"],
            )
        self.assertEqual(ctx.exception.code, "RESOURCE_STALE")

    def test_document_share_pins_version_limits_reads_and_revokes_access(self):
        recipient = Principal(tenant_id="tenant-a", name="research recipient", role="agent",
                             token_digest=hashlib.sha256(b"research-recipient").hexdigest())
        self.session.add(recipient)
        self.session.flush()
        create_protected_document(
            self.session, actor=self.admin, document_id="share-doc",
            title="Research source", classification="restricted",
            content={"abstract": "Permitted summary", "private_note": "Never share", "version": 1},
            projection_fields=["abstract", "private_note", "version"],
        )
        share_grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.share"}, resources={"share-doc"}, limit_minor=2,
            budget_unit="DOCUMENT_READ", expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.session.commit()
        expiry = datetime.now(timezone.utc) + timedelta(hours=4)
        prepared = prepare_document_share(
            self.session, principal=self.agent, recipient_id=recipient.id,
            document_id="share-doc", document_version=1,
            projection_fields=["abstract", "version"], capability_id=share_grant.id,
            idempotency_key="share-effect-idempotency-001", read_limit=2, expires_at=expiry,
        )
        self.session.commit()
        self.assertEqual(prepared["state"], "prepared")
        self.assertIsNone(prepared["receipt"])
        self.assertNotIn("private_note", json.dumps(prepared))
        access_row = next(row for row in list_accessible_documents(self.session, principal=self.agent) if row["id"] == "share-doc")
        self.assertTrue(access_row["can_share"])
        self.assertFalse(access_row["can_release"])
        self.assertEqual(access_row["projection_fields"], ["abstract", "private_note", "version"])
        self.assertEqual(prepare_document_share(
            self.session, principal=self.agent, recipient_id=recipient.id,
            document_id="share-doc", document_version=1,
            projection_fields=["version", "abstract"], capability_id=share_grant.id,
            idempotency_key="share-effect-idempotency-001", read_limit=2, expires_at=expiry,
        )["id"], prepared["id"])
        with self.assertRaises(Denied) as not_committed:
            read_document_share(
                self.session, recipient=recipient, share_id=prepared["id"],
                idempotency_key="share-read-before-commit",
            )
        self.assertEqual(not_committed.exception.code, "DOCUMENT_SHARE_INACTIVE")
        committed = commit_document_share(self.session, principal=self.agent, share_id=prepared["id"])
        self.session.commit()
        self.assertEqual(committed["state"], "committed")
        self.assertTrue(verify_claims(committed["receipt"]["key_id"], committed["receipt"]["claims"].encode(), committed["receipt"]["signature"]))
        self.assertTrue(verify_export(
            {"id": committed["id"], **committed["receipt"]},
            verification_key_record(committed["receipt"]["key_id"]),
        )[0])
        wrong_recipient = Principal(tenant_id="tenant-a", name="wrong recipient", role="agent",
                                    token_digest=hashlib.sha256(b"wrong-recipient").hexdigest())
        self.session.add(wrong_recipient)
        self.session.commit()
        with self.assertRaises(Denied) as forged:
            read_document_share(
                self.session, recipient=wrong_recipient, share_id=prepared["id"],
                idempotency_key="forged-share-read-key",
            )
        self.assertEqual(forged.exception.code, "DOCUMENT_SHARE_NOT_FOUND")

        first = read_document_share(
            self.session, recipient=recipient, share_id=prepared["id"],
            idempotency_key="recipient-read-idempotency-001",
        )
        self.session.commit()
        self.assertEqual(first["projection"], {"abstract": "Permitted summary", "version": 1})
        self.assertTrue(verify_claims(first["receipt"]["key_id"], first["receipt"]["claims"].encode(), first["receipt"]["signature"]))
        self.assertTrue(verify_export(first["receipt"], verification_key_record(first["receipt"]["key_id"]))[0])
        self.assertEqual(json.loads(first["receipt"]["claims"])["grant_chain"], [share_grant.id])
        replay = read_document_share(
            self.session, recipient=recipient, share_id=prepared["id"],
            idempotency_key="recipient-read-idempotency-001",
        )
        self.session.commit()
        self.assertEqual(replay, first)
        version_two = create_document_version(
            self.session, actor=self.admin, document_id="share-doc", expected_version=1,
            title="Research source v2", classification="restricted",
            content={"abstract": "Replacement summary", "private_note": "Still secret", "version": 2},
            projection_fields=["abstract", "private_note", "version"],
        )
        self.session.commit()
        self.assertEqual(version_two.version, 2)
        second = read_document_share(
            self.session, recipient=recipient, share_id=prepared["id"],
            idempotency_key="recipient-read-idempotency-002",
        )
        self.session.commit()
        self.assertEqual(second["document_version"], 1)
        self.assertEqual(second["projection"]["abstract"], "Permitted summary")
        self.assertEqual(self.session.get(DocumentShare, prepared["id"]).read_count, 2)
        with self.assertRaises(Denied) as exhausted:
            read_document_share(
                self.session, recipient=recipient, share_id=prepared["id"],
                idempotency_key="recipient-read-idempotency-003",
            )
        self.assertEqual(exhausted.exception.code, "DOCUMENT_SHARE_READ_LIMIT")
        self.session.rollback()
        revoked = revoke_document_share(self.session, actor=self.agent, share_id=prepared["id"])
        self.session.commit()
        self.assertEqual(revoked["state"], "revoked")
        with self.assertRaises(Denied) as denied_after_revoke:
            read_document_share(
                self.session, recipient=recipient, share_id=prepared["id"],
                idempotency_key="recipient-read-after-revoke",
            )
        self.assertEqual(denied_after_revoke.exception.code, "DOCUMENT_SHARE_INACTIVE")
        self.session.rollback()
        self.assertEqual(self.session.get(CapabilityGrant, share_grant.id).spent_minor, 1)
        self.assertEqual(len(self.session.scalars(select(DocumentShareRead).where(DocumentShareRead.share_id == prepared["id"])).all()), 2)

    def test_document_share_commit_rejects_replaced_version_without_charging_authority(self):
        recipient = Principal(tenant_id="tenant-a", name="share recipient", role="agent",
                             token_digest=hashlib.sha256(b"share-recipient-2").hexdigest())
        self.session.add(recipient)
        self.session.flush()
        create_protected_document(
            self.session, actor=self.admin, document_id="stale-share-doc",
            title="Pinned", classification="internal", content={"summary": "v1"},
            projection_fields=["summary"],
        )
        share_grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.share"}, resources={"stale-share-doc"}, limit_minor=2,
            budget_unit="DOCUMENT_READ", expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.session.commit()
        prepared = prepare_document_share(
            self.session, principal=self.agent, recipient_id=recipient.id,
            document_id="stale-share-doc", document_version=1,
            projection_fields=["summary"], capability_id=share_grant.id,
            idempotency_key="stale-share-effect-001", read_limit=3,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
        )
        self.session.commit()
        create_document_version(
            self.session, actor=self.admin, document_id="stale-share-doc", expected_version=1,
            content={"summary": "v2"}, projection_fields=["summary"],
        )
        self.session.commit()
        retried_prepare = prepare_document_share(
            self.session, principal=self.agent, recipient_id=recipient.id,
            document_id="stale-share-doc", document_version=1,
            projection_fields=["summary"], capability_id=share_grant.id,
            idempotency_key="stale-share-effect-001", read_limit=3,
            expires_at=datetime.fromisoformat(prepared["expires_at"]),
        )
        self.assertEqual(retried_prepare["id"], prepared["id"])
        with self.assertRaises(Denied) as stale:
            commit_document_share(self.session, principal=self.agent, share_id=prepared["id"])
        self.assertEqual(stale.exception.code, "RESOURCE_STALE")
        self.session.rollback()
        self.assertEqual(self.session.get(CapabilityGrant, share_grant.id).spent_minor, 0)

    def test_revoking_share_authority_blocks_future_recipient_retrieval(self):
        recipient = Principal(tenant_id="tenant-a", name="revocation recipient", role="agent",
                             token_digest=hashlib.sha256(b"share-recipient-revocation").hexdigest())
        self.session.add(recipient)
        self.session.flush()
        create_protected_document(
            self.session, actor=self.admin, document_id="revocation-share-doc",
            title="Revocation test", classification="internal", content={"summary": "share me"},
            projection_fields=["summary"],
        )
        share_grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.share"}, resources={"revocation-share-doc"}, limit_minor=2,
            budget_unit="DOCUMENT_READ", expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.session.commit()
        prepared = prepare_document_share(
            self.session, principal=self.agent, recipient_id=recipient.id,
            document_id="revocation-share-doc", document_version=1,
            projection_fields=["summary"], capability_id=share_grant.id,
            idempotency_key="revocation-share-effect-001", read_limit=3,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
        )
        self.session.commit()
        commit_document_share(self.session, principal=self.agent, share_id=prepared["id"])
        self.session.commit()
        revoke_grant(self.session, actor=self.admin, grant_id=share_grant.id)
        self.session.commit()
        with self.assertRaises(Denied) as revoked_authority:
            read_document_share(
                self.session, recipient=recipient, share_id=prepared["id"],
                idempotency_key="revoked-authority-read-001",
            )
        self.assertEqual(revoked_authority.exception.code, "AUTHORITY_REVOKED")

    def test_document_share_rejects_cross_tenant_recipient_and_detects_tampered_scope(self):
        recipient = Principal(tenant_id="tenant-a", name="authorized recipient", role="agent",
                             token_digest=hashlib.sha256(b"share-recipient-tamper").hexdigest())
        foreign = Principal(tenant_id="tenant-b", name="foreign recipient", role="agent",
                            token_digest=hashlib.sha256(b"foreign-recipient").hexdigest())
        self.session.add_all([recipient, foreign])
        self.session.flush()
        create_protected_document(
            self.session, actor=self.admin, document_id="tamper-share-doc",
            title="Tamper test", classification="internal",
            content={"summary": "safe", "private_note": "secret"},
            projection_fields=["summary"],
        )
        share_grant = issue_root_grant(
            self.session, issuer=self.admin, subject=self.agent,
            actions={"document.share"}, resources={"tamper-share-doc"}, limit_minor=2,
            budget_unit="DOCUMENT_READ", expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.session.commit()
        with self.assertRaises(Denied) as cross_tenant:
            prepare_document_share(
                self.session, principal=self.agent, recipient_id=foreign.id,
                document_id="tamper-share-doc", document_version=1,
                projection_fields=["summary"], capability_id=share_grant.id,
                idempotency_key="cross-tenant-share-001", read_limit=2,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        self.assertEqual(cross_tenant.exception.code, "DOCUMENT_SHARE_RECIPIENT_INVALID")
        self.session.rollback()
        prepared = prepare_document_share(
            self.session, principal=self.agent, recipient_id=recipient.id,
            document_id="tamper-share-doc", document_version=1,
            projection_fields=["summary"], capability_id=share_grant.id,
            idempotency_key="signed-share-effect-001", read_limit=2,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
        self.session.commit()
        commit_document_share(self.session, principal=self.agent, share_id=prepared["id"])
        self.session.commit()
        share_row = self.session.get(DocumentShare, prepared["id"])
        share_row.projection_fields_json = '["private_note"]'
        self.session.commit()
        with self.assertRaises(Denied) as tampered:
            read_document_share(
                self.session, recipient=recipient, share_id=prepared["id"],
                idempotency_key="tampered-scope-read-001",
            )
        self.assertEqual(tampered.exception.code, "DOCUMENT_SHARE_TAMPERED")

    def test_pre_budget_unit_signed_grants_keep_their_original_usd_semantics(self):
        claims = json.loads(self.root_grant.claims_json)
        claims.pop("budget_unit")
        legacy_canonical = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.root_grant.claims_json = legacy_canonical
        self.root_grant.key_id, self.root_grant.signature = sign_claims(legacy_canonical.encode())
        self.session.commit()
        self.assertEqual(self.root_grant.budget_unit, "USD_MINOR")
        self.assertTrue(verify_grant(self.root_grant))
        self.root_grant.budget_unit = "DOCUMENT_READ"
        self.assertFalse(verify_grant(self.root_grant))

    def test_audit_chain_checkpoint_verifies_and_detects_event_tampering(self):
        append_audit_event(
            self.session, tenant_id="tenant-a", actor_id=self.agent.id,
            event_type="test.transition", object_ref="resource-a",
            payload={"result": "committed", "version": 2},
        )
        checkpoint_one = create_checkpoint(self.session, tenant_id="tenant-a", actor_id=self.admin.id)
        self.session.commit()
        append_audit_event(
            self.session, tenant_id="tenant-a", actor_id=self.admin.id,
            event_type="test.followup", object_ref="resource-b", payload={"result": "updated"},
        )
        checkpoint = create_checkpoint(self.session, tenant_id="tenant-a", actor_id=self.admin.id)
        self.session.commit()
        events = self.session.scalars(select(AuditEvent).where(
            AuditEvent.tenant_id == "tenant-a",
        ).order_by(AuditEvent.sequence)).all()
        bundle = {
            "events": [event_export(event) for event in events],
            "checkpoint": checkpoint_export(checkpoint),
            "checkpoints": [checkpoint_export(checkpoint_one), checkpoint_export(checkpoint)],
            "verification_key": verification_key_record(checkpoint.key_id),
            "verification_keys": [verification_key_record(checkpoint.key_id)],
        }
        self.assertTrue(verify_audit_bundle(bundle)[0], verify_audit_bundle(bundle)[1])
        bundle["events"][0]["payload"]["result"] = "forged"
        self.assertFalse(verify_audit_bundle(bundle)[0])

    def test_audit_payload_rejects_cross_language_ambiguous_numbers(self):
        with self.assertRaises(Denied) as ctx:
            append_audit_event(
                self.session, tenant_id="tenant-a", actor_id=self.agent.id,
                event_type="test.invalid", object_ref="resource-a", payload={"score": 1.25},
            )
        self.assertEqual(ctx.exception.code, "AUDIT_EVENT_INVALID")

    def test_vendor_change_after_approval_prevents_effect(self):
        operation = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0002")
        self.session.commit()
        approve_payment(self.session, operation_id=operation.id, approver=self.approver)
        self.session.commit()
        vendor = self.session.get(Vendor, "vendor-a")
        vendor.destination = "attacker-account"
        vendor.version += 1
        self.session.commit()

        with self.assertRaises(Denied) as ctx:
            commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.assertEqual(ctx.exception.code, "RESOURCE_STALE")
        self.assertFalse(self.session.get(Invoice, "invoice-a").settled)
        self.assertEqual(self.session.get(Budget, "budget-a").spent_minor, 0)

    def test_idempotency_key_cannot_be_reused_for_a_different_effect(self):
        original = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0003")
        self.session.commit()
        retry = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0003")
        self.assertEqual(original.id, retry.id)
        invoice = self.session.get(Invoice, "invoice-a")
        invoice.amount_minor = 1300
        invoice.version += 1
        self.session.add(Invoice(id="invoice-b", tenant_id="tenant-a", vendor_id="vendor-a", amount_minor=1400, currency="USD"))
        self.session.commit()
        with self.assertRaises(Denied) as ctx:
            prepare_payment(self.session, principal=self.agent, invoice_id="invoice-b", idempotency_key="payment-key-0003")
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_CONFLICT")

    def test_unapproved_operation_cannot_commit(self):
        operation = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0004")
        self.session.commit()
        with self.assertRaises(Denied) as ctx:
            commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.assertEqual(ctx.exception.code, "APPROVAL_REQUIRED")

    def test_payment_is_rejected_when_currency_or_account_balances_do_not_match(self):
        self.session.add(Invoice(
            id="invoice-eur", tenant_id="tenant-a", vendor_id="vendor-a",
            amount_minor=500, currency="EUR",
        ))
        self.session.commit()
        with self.assertRaises(Denied) as currency_error:
            prepare_payment(
                self.session, principal=self.agent, invoice_id="invoice-eur",
                idempotency_key="test-idem-kernel-replay",
            )
        self.assertEqual(currency_error.exception.code, "CURRENCY_MISMATCH")
        self.session.rollback()
        low_agent = Principal(tenant_id="tenant-low-cash", name="low cash agent", role="agent",
                              token_digest=hashlib.sha256(b"low-cash-agent").hexdigest())
        low_approver = Principal(tenant_id="tenant-low-cash", name="low cash approver", role="approver",
                                 token_digest=hashlib.sha256(b"low-cash-approver").hexdigest())
        low_admin = Principal(tenant_id="tenant-low-cash", name="low cash admin", role="admin",
                              token_digest=hashlib.sha256(b"low-cash-admin").hexdigest())
        low_vendor = Vendor(id="vendor-low-cash", tenant_id="tenant-low-cash", name="Vendor", destination="synthetic")
        low_invoice = Invoice(id="invoice-low-cash", tenant_id="tenant-low-cash", vendor_id=low_vendor.id,
                              amount_minor=1200, currency="USD")
        low_budget = Budget(id="budget-low-cash", tenant_id="tenant-low-cash", limit_minor=5000, spent_minor=0)
        self.session.add_all([low_agent, low_approver, low_admin, low_vendor, low_invoice, low_budget])
        self.session.flush()
        initialize_finance_accounts(self.session, tenant_id="tenant-low-cash", opening_cash_minor=100)
        issue_root_grant(
            self.session, issuer=low_admin, subject=low_agent,
            actions={"invoice.pay"}, resources={low_invoice.id}, limit_minor=5000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        operation = prepare_payment(
            self.session, principal=low_agent, invoice_id=low_invoice.id,
            idempotency_key="test-idem-kernel-replay",
        )
        self.session.commit()
        approve_payment(self.session, operation_id=operation.id, approver=low_approver)
        self.session.commit()
        with self.assertRaises(Denied) as funds_error:
            commit_payment(self.session, operation_id=operation.id, principal=low_agent)
        self.assertEqual(funds_error.exception.code, "INSUFFICIENT_FUNDS")
        self.session.rollback()
        self.assertFalse(self.session.get(Invoice, low_invoice.id).settled)
        self.assertEqual(self.session.get(Budget, low_budget.id).spent_minor, 0)

    def test_revoked_approver_cannot_authorize_a_later_commit(self):
        operation = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0005")
        self.session.commit()
        approve_payment(self.session, operation_id=operation.id, approver=self.approver)
        self.session.commit()
        self.approver.active = False
        self.session.commit()

        with self.assertRaises(Denied) as ctx:
            commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.assertEqual(ctx.exception.code, "AUTHORITY_REVOKED")
        self.assertFalse(self.session.get(Invoice, "invoice-a").settled)
        self.assertEqual(self.session.get(Budget, "budget-a").spent_minor, 0)

    def test_operation_digest_is_revalidated_at_commit(self):
        operation = prepare_payment(self.session, principal=self.agent, invoice_id="invoice-a", idempotency_key="payment-key-0006")
        self.session.commit()
        approve_payment(self.session, operation_id=operation.id, approver=self.approver)
        self.session.commit()
        operation.effect_digest = "0" * 64
        self.session.commit()

        with self.assertRaises(Denied) as ctx:
            commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.assertEqual(ctx.exception.code, "EFFECT_MISMATCH")
        self.assertFalse(self.session.get(Invoice, "invoice-a").settled)
        self.assertEqual(self.session.get(Budget, "budget-a").spent_minor, 0)

    def test_child_grant_reserves_parent_budget_and_signature_is_verifiable(self):
        child_agent = Principal(tenant_id="tenant-a", name="agent-b", role="agent",
                               token_digest=hashlib.sha256(b"agent-b").hexdigest())
        self.session.add(child_agent)
        self.session.commit()
        child = delegate_grant(
            self.session, delegator=self.agent, parent_id=self.root_grant.id,
            subject_id=child_agent.id, actions={"invoice.pay"}, resources={"invoice-a"},
            limit_minor=3000, expires_at=self.root_grant.expires_at,
        )
        self.session.commit()
        self.assertEqual(self.session.get(CapabilityGrant, self.root_grant.id).delegated_minor, 3000)
        self.assertTrue(verify_claims(child.key_id, child.claims_json.encode(), child.signature))

    def test_retained_public_key_verifies_claim_after_signer_rotation(self):
        operation = prepare_payment(
            self.session, principal=self.agent, invoice_id="invoice-a",
            idempotency_key="rotation-payment-before-rotation",
        )
        self.session.commit()
        approve_payment(self.session, operation_id=operation.id, approver=self.approver)
        self.session.commit()
        outcome = commit_payment(self.session, operation_id=operation.id, principal=self.agent)
        self.session.commit()
        receipt = self.session.scalar(select(ExecutionReceipt).where(
            ExecutionReceipt.operation_id == operation.id,
        ))
        self.assertIsNotNone(receipt)
        self.assertEqual(outcome["receipt_id"], receipt.id)
        old_receipt = {
            "id": receipt.id, "key_id": receipt.key_id,
            "claims": receipt.claims_json, "signature": receipt.signature,
        }
        old_key_id = receipt.key_id
        old_key_record = verification_key_record(old_key_id)
        claims = b"{\"schema\":\"secura.test.v1\"}"
        old_claim_key_id, old_signature = sign_claims(claims)
        self.assertEqual(old_claim_key_id, old_key_id)

        os.environ["SECURA_SIGNING_KEY_PATH"] = str(Path(self.tempdir.name) / "rotated.key")
        create_signing_key()
        new_key_id = active_key_id()
        self.assertNotEqual(new_key_id, old_key_id)
        self.assertTrue(verify_claims(old_key_id, claims, old_signature))
        self.assertTrue(verify_grant(self.root_grant))
        child_agent = Principal(
            tenant_id="tenant-a", name="post-rotation-agent", role="agent",
            token_digest=hashlib.sha256(b"post-rotation-agent").hexdigest(),
        )
        self.session.add(child_agent)
        self.session.commit()
        child_grant = delegate_grant(
            self.session, delegator=self.agent, parent_id=self.root_grant.id,
            subject_id=child_agent.id, actions={"invoice.pay"},
            resources={"invoice-a"}, limit_minor=1000,
            expires_at=self.root_grant.expires_at,
        )
        self.session.commit()
        self.assertEqual(child_grant.key_id, new_key_id)
        self.assertTrue(verify_grant(self.root_grant))
        self.assertTrue(verify_grant(child_grant))
        new_claim_key_id, new_signature = sign_claims(b"{\"schema\":\"secura.test.v2\"}")
        self.assertEqual(new_claim_key_id, new_key_id)
        self.assertTrue(verify_claims(new_key_id, b"{\"schema\":\"secura.test.v2\"}", new_signature))
        self.assertTrue(verify_export(old_receipt, old_key_record)[0])
        catalog = {record["key_id"] for record in verification_key_catalog()}
        self.assertIn(old_key_id, catalog)
        self.assertIn(new_key_id, catalog)

    def test_delegation_rejects_broader_action_and_resource_scope(self):
        child_agent = Principal(tenant_id="tenant-a", name="agent-b", role="agent",
                               token_digest=hashlib.sha256(b"agent-b").hexdigest())
        self.session.add(child_agent)
        self.session.commit()
        with self.assertRaises(Denied) as ctx:
            delegate_grant(
                self.session, delegator=self.agent, parent_id=self.root_grant.id,
                subject_id=child_agent.id, actions={"invoice.pay", "invoice.delete"},
                resources={"invoice-a"}, limit_minor=1000,
                expires_at=self.root_grant.expires_at,
            )
        self.assertEqual(ctx.exception.code, "DELEGATION_BROADENED")

    def test_parent_revocation_invalidates_child_authority(self):
        child_agent = Principal(tenant_id="tenant-a", name="agent-b", role="agent",
                               token_digest=hashlib.sha256(b"agent-b").hexdigest())
        self.session.add(child_agent)
        self.session.commit()
        child = delegate_grant(
            self.session, delegator=self.agent, parent_id=self.root_grant.id,
            subject_id=child_agent.id, actions={"invoice.pay"}, resources={"invoice-a"},
            limit_minor=3000, expires_at=self.root_grant.expires_at,
        )
        self.session.commit()
        revoke_grant(self.session, actor=self.admin, grant_id=self.root_grant.id)
        self.session.commit()
        with self.assertRaises(Denied) as ctx:
            validate_commit_grant(
                self.session, tenant_id="tenant-a", grant_id=child.id,
                principal_id=child_agent.id, action="invoice.pay", resource_id="invoice-a",
                amount_minor=100,
            )
        self.assertEqual(ctx.exception.code, "AUTHORITY_REVOKED")


if __name__ == "__main__":
    unittest.main()
