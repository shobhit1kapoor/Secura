"""NLIP server adapter that routes requests through the Secura domain kernel."""
from __future__ import annotations

import contextvars
import hashlib
import json
from collections import Counter
from datetime import datetime

from fastapi import FastAPI
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message, NLIP_SubMessage
from nlip_server.server import NLIP_Session, SafeApplication, setup_server
from sqlalchemy import or_, select

from .capabilities import authorize_invoice_read, delegate_grant, issue_root_grant, revoke_grant
from .assurance import ASSURANCE_PROFILES, invoice_payment_profile, invoice_reversal_profile
from .db import SessionLocal
from .kernel import Denied, approve_payment, commit_payment, deny_payment, prepare_payment, prepare_reversal
from .models import CapabilityGrant, ExecutionReceipt, Invoice, Operation, Principal
from .documents import (
    commit_document_share, list_document_shares, prepare_document_share,
    read_document_share, release_document, revoke_document_share,
)


_authorization: contextvars.ContextVar[str | None] = contextvars.ContextVar("secura_nlip_authorization", default=None)

# Keep the application schema explicit. This makes misspellings and fields
# smuggled from another action fail closed instead of being silently ignored.
NLIP_ACTION_FIELDS: dict[str, frozenset[str]] = {
    "secura.discovery.v1": frozenset(),
    "secura.resource.read.v1": frozenset({"invoice_id"}),
    "secura.document.read.v1": frozenset({"document_id", "idempotency_key"}),
    "secura.document.share.prepare.v1": frozenset({
        "recipient_id", "document_id", "document_version", "projection_fields",
        "capability_id", "idempotency_key", "read_limit", "expires_at",
    }),
    "secura.document.share.commit.v1": frozenset({"share_id"}),
    "secura.document.share.retrieve.v1": frozenset({"share_id", "idempotency_key"}),
    "secura.document.share.revoke.v1": frozenset({"share_id"}),
    "secura.document.share.list.v1": frozenset(),
    "secura.operation.prepare.v1": frozenset({"invoice_id", "idempotency_key"}),
    "secura.operation.approve.v1": frozenset({"operation_id"}),
    "secura.operation.reverse.prepare.v1": frozenset({"original_operation_id", "idempotency_key"}),
    "secura.operation.deny.v1": frozenset({"operation_id", "reason"}),
    "secura.operation.commit.v1": frozenset({"operation_id"}),
    "secura.operation.status.v1": frozenset({"operation_id"}),
    "secura.receipt.get.v1": frozenset({"operation_id"}),
    "secura.capability.list.v1": frozenset(),
    "secura.capability.issue.v1": frozenset({
        "subject_id", "actions", "resources", "limit_minor", "expires_at", "budget_unit",
    }),
    "secura.capability.delegate.v1": frozenset({
        "parent_id", "subject_id", "actions", "resources", "limit_minor", "expires_at",
    }),
    "secura.capability.revoke.v1": frozenset({"grant_id"}),
}

MAX_NLIP_BODY_BYTES = 1024 * 1024
MAX_NLIP_JSON_DEPTH = 64
NLIP_ENVELOPE_FIELDS = frozenset({"messagetype", "format", "subformat", "content", "label", "submessages"})
NLIP_SUBMESSAGE_FIELDS = frozenset({"format", "subformat", "content", "label"})


class _DuplicateJsonKey(ValueError):
    pass


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    folded: set[str] = set()
    for key, value in pairs:
        canonical = key.casefold()
        if key in result or canonical in folded:
            raise _DuplicateJsonKey("duplicate or case-colliding JSON member")
        result[key] = value
        folded.add(canonical)
    return result


def _json_depth_exceeded(raw: bytes, limit: int = MAX_NLIP_JSON_DEPTH) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { [
            depth += 1
            if depth > limit:
                return True
        elif byte in (0x7D, 0x5D):  # } ]
            depth -= 1
    return False


def _normalize_nlip_envelope(parsed: object) -> object:
    if not isinstance(parsed, dict):
        return parsed
    normalized: dict[str, object] = {}
    for key, value in parsed.items():
        canonical = key.casefold()
        if canonical not in NLIP_ENVELOPE_FIELDS:
            raise ValueError("unsupported NLIP envelope field")
        if canonical == "format" and isinstance(value, str):
            value = value.casefold()
        elif canonical == "messagetype" and isinstance(value, str):
            value = value.casefold()
        elif canonical == "label" and isinstance(value, str):
            value = value.casefold()
        normalized[canonical] = value
    submessages = normalized.get("submessages")
    if isinstance(submessages, list):
        normalized_submessages: list[object] = []
        for submessage in submessages:
            if not isinstance(submessage, dict):
                normalized_submessages.append(submessage)
                continue
            normalized_submessage: dict[str, object] = {}
            for key, value in submessage.items():
                canonical = key.casefold()
                if canonical not in NLIP_SUBMESSAGE_FIELDS:
                    raise ValueError("unsupported NLIP submessage field")
                if canonical == "format" and isinstance(value, str):
                    value = value.casefold()
                elif canonical == "label" and isinstance(value, str):
                    value = value.casefold()
                normalized_submessage[canonical] = value
            normalized_submessages.append(normalized_submessage)
        normalized["submessages"] = normalized_submessages
    return normalized


async def _respond_to_non_object_secura_content(parsed: object, send) -> bool:
    """Return an NLIP-level notice for valid JSON values outside Secura's object schema."""
    if not isinstance(parsed, dict):
        return False
    content = parsed.get("content")
    message_type = parsed.get("messagetype")
    label = parsed.get("label")
    if ("content" not in parsed or not isinstance(parsed.get("format"), str)
            or parsed.get("format") != "structured" or not isinstance(parsed.get("subformat"), str)
            or (message_type is not None and not isinstance(message_type, str))
            or (label is not None and not isinstance(label, str))
            or str(parsed.get("subformat", "")).casefold() != "json"
            or isinstance(content, (str, dict))):
        return False
    submessages = parsed.get("submessages")
    token_submessages: list[dict[str, object]] = []
    if submessages is not None:
        if not isinstance(submessages, list):
            return False
        for submessage in submessages:
            if not isinstance(submessage, dict):
                return False
            fmt = submessage.get("format")
            if not isinstance(fmt, str) or not isinstance(submessage.get("subformat"), str) or "content" not in submessage:
                return False
            label = submessage.get("label")
            if label is not None and not isinstance(label, str):
                return False
            if fmt.casefold() == "token":
                token_submessages.append(submessage)
    response: dict[str, object] = {
        "format": "text",
        "subformat": "English",
        "content": "Secura action content must be a JSON object. Send secura.discovery.v1 for supported actions.",
        "label": "secura.protocol.notice.v1",
    }
    if parsed.get("messagetype") == "control":
        response["messagetype"] = "control"
    if token_submessages:
        response["submessages"] = token_submessages
    payload = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    await send({"type": "http.response.start", "status": 200, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode("ascii")),
    ]})
    await send({"type": "http.response.body", "body": payload})
    return True


def _reject_non_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _token_identity(item: NLIP_SubMessage) -> tuple[object, ...]:
    content = json.dumps(item.content, sort_keys=True, separators=(",", ":"))
    return item.format, item.subformat, content, item.label


async def _send_json_error(send, status: int, code: str) -> None:
    payload = json.dumps({"detail": {"code": code}}, separators=(",", ":")).encode("utf-8")
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode("ascii")),
    ]})
    await send({"type": "http.response.body", "body": payload})


class AuthorizationHeaderContext:
    """Carry the transport credential into the official NLIP session execution."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        raw_headers = scope.get("headers", [])
        authorization_values = [value for key, value in raw_headers if key.lower() == b"authorization"]
        if (scope.get("method") == "POST" and scope.get("path", "").rstrip("/") == "/nlip"
                and len(authorization_values) > 1):
            await _send_json_error(send, 400, "NLIP_HEADER_AMBIGUITY")
            return
        credential = authorization_values[0].decode("latin-1") if authorization_values else None
        token = _authorization.set(credential)
        try:
            if scope.get("method") == "POST" and scope.get("path", "").rstrip("/") == "/nlip":
                content_lengths = [value for key, value in raw_headers if key.lower() == b"content-length"]
                transfer_encodings = [value for key, value in raw_headers if key.lower() == b"transfer-encoding"]
                if len(content_lengths) > 1 or len(transfer_encodings) > 1 or (content_lengths and transfer_encodings):
                    await _send_json_error(send, 400, "NLIP_HEADER_AMBIGUITY")
                    return
                if content_lengths:
                    try:
                        raw_length = content_lengths[-1].decode("ascii")
                        if not raw_length.isdigit():
                            raise ValueError("invalid Content-Length")
                        if int(raw_length) > MAX_NLIP_BODY_BYTES:
                            await _send_json_error(send, 413, "NLIP_BODY_TOO_LARGE")
                            return
                    except (UnicodeDecodeError, ValueError):
                        await _send_json_error(send, 400, "NLIP_CONTENT_LENGTH_INVALID")
                        return
                chunks: list[bytes] = []
                size = 0
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    size += len(chunk)
                    if size > MAX_NLIP_BODY_BYTES:
                        await _send_json_error(send, 413, "NLIP_BODY_TOO_LARGE")
                        return
                    chunks.append(chunk)
                    if not message.get("more_body", False):
                        break
                raw = b"".join(chunks)
                if _json_depth_exceeded(raw):
                    await _send_json_error(send, 400, "NLIP_JSON_DEPTH_EXCEEDED")
                    return
                try:
                    parsed = json.loads(
                        raw, object_pairs_hook=_unique_json_object,
                        parse_constant=_reject_non_json_constant,
                    )
                except _DuplicateJsonKey:
                    await _send_json_error(send, 400, "NLIP_JSON_KEY_COLLISION")
                    return
                except (UnicodeDecodeError, json.JSONDecodeError):
                    await _send_json_error(send, 400, "NLIP_JSON_INVALID")
                    return
                except ValueError:
                    await _send_json_error(send, 400, "NLIP_JSON_INVALID")
                    return
                try:
                    normalized = _normalize_nlip_envelope(parsed)
                except ValueError:
                    await _send_json_error(send, 400, "NLIP_FIELD_UNSUPPORTED")
                    return
                if await _respond_to_non_object_secura_content(normalized, send):
                    return
                raw = json.dumps(normalized, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                sent = False

                async def replay():
                    nonlocal sent
                    if not sent:
                        sent = True
                        return {"type": "http.request", "body": raw, "more_body": False}
                    return {"type": "http.request", "body": b"", "more_body": False}

                await self.app(scope, replay, send)
                return
            await self.app(scope, receive, send)
        finally:
            _authorization.reset(token)


class SecuraNLIPApplication(SafeApplication):
    def create_session(self) -> NLIP_Session:
        return SecuraNLIPSession()


class SecuraNLIPSession(NLIP_Session):
    async def correlated_execute(self, msg: NLIP_Message) -> NLIP_Message:
        response = await super().correlated_execute(msg)
        # ECMA-430 requires every token submessage to be returned unchanged.
        # A returned authentication token is never treated as Secura identity;
        # that comes only from the authenticated transport credential.
        echoed = Counter(
            _token_identity(item)
            for item in (response.submessages or [])
            if item.format.lower() == "token"
        )
        for item in msg.submessages or []:
            if item.format.lower() != "token":
                continue
            identity = _token_identity(item)
            if echoed[identity] == 0:
                response.add_submessage(NLIP_SubMessage(
                    format=item.format, subformat=item.subformat,
                    content=item.content, label=item.label,
                ))
            else:
                echoed[identity] -= 1
        return response

    async def execute(self, msg: NLIP_Message) -> NLIP_Message:
        if msg.is_control_msg():
            return NLIP_Factory.create_text(
                "This Secura endpoint does not offer optional out-of-band transfer controls.",
                language="English", messagetype="control", label="secura.protocol.notice.v1",
            )
        if msg.format.lower() != "structured" or msg.subformat.lower() != "json" or not isinstance(msg.content, dict):
            return NLIP_Factory.create_text(
                "This Secura endpoint supports structured JSON actions. Send secura.discovery.v1 for its action list.",
                language="English", label="secura.protocol.notice.v1",
            )
        action = msg.label
        body = msg.content
        if not action:
            return self._reply(False, "ACTION_REQUIRED", "Set the Secura action label.")

        allowed_fields = NLIP_ACTION_FIELDS.get(action)
        if allowed_fields is not None:
            unexpected = sorted(set(body) - allowed_fields)
            if unexpected:
                return self._reply(False, "UNEXPECTED_FIELD", "The action contains unsupported fields.", {
                    "fields": unexpected,
                })

        if action == "secura.discovery.v1":
            return self._reply(True, "OK", "Supported Secura NLIP actions.", {
                "actions": [
                    "secura.discovery.v1", "secura.resource.read.v1", "secura.document.read.v1",
                    "secura.document.share.prepare.v1", "secura.document.share.commit.v1",
                    "secura.document.share.retrieve.v1", "secura.document.share.revoke.v1",
                    "secura.document.share.list.v1",
                    "secura.operation.prepare.v1", "secura.operation.approve.v1",
                    "secura.operation.reverse.prepare.v1",
                    "secura.operation.deny.v1", "secura.operation.commit.v1",
                    "secura.operation.status.v1", "secura.receipt.get.v1",
                    "secura.capability.list.v1",
                    "secura.capability.issue.v1", "secura.capability.delegate.v1",
                    "secura.capability.revoke.v1",
                ],
                "request_format": "structured/JSON",
                "response_label": "secura.operation.decision.v1",
                "application_schema": "secura-actions.v1",
                "protocol": {
                    "message_standard": "ECMA-430:2025",
                    "http_binding": "ECMA-431:2025",
                    "endpoint": "/nlip",
                    "case_insensitive_envelope_fields": True,
                    "token_submessage_echo": True,
                    "max_request_bytes": MAX_NLIP_BODY_BYTES,
                },
                "assurance_profiles": ASSURANCE_PROFILES,
                "operations": [invoice_payment_profile(), invoice_reversal_profile()],
            })

        principal, auth_error = self._principal_from_transport()
        if auth_error:
            return self._reply(False, auth_error, "A valid Secura bearer identity is required.")

        try:
            with SessionLocal() as session:
                if action == "secura.resource.read.v1":
                    invoice_id = self._required_string(body, "invoice_id", 1, 100)
                    invoice = session.scalar(select(Invoice).where(
                        Invoice.id == invoice_id, Invoice.tenant_id == principal.tenant_id
                    ))
                    if invoice is None:
                        raise Denied("RESOURCE_NOT_FOUND", "Invoice was not found.")
                    if principal.role == "agent":
                        authorize_invoice_read(session, tenant_id=principal.tenant_id,
                                               principal_id=principal.id, invoice_id=invoice.id)
                    result = {
                        "id": invoice.id, "vendor_id": invoice.vendor_id,
                        "amount_minor": invoice.amount_minor, "currency": invoice.currency,
                        "version": invoice.version, "settled": invoice.settled,
                        "reversed": invoice.reversed,
                    }
                elif action == "secura.document.read.v1":
                    result = release_document(
                        session, principal=principal,
                        document_id=self._required_string(body, "document_id", 1, 100),
                        idempotency_key=self._required_string(body, "idempotency_key", 16, 200),
                    )
                    session.commit()
                elif action == "secura.document.share.prepare.v1":
                    result = prepare_document_share(
                        session, principal=principal,
                        recipient_id=self._required_string(body, "recipient_id", 1, 36),
                        document_id=self._required_string(body, "document_id", 1, 100),
                        document_version=self._required_positive_int(body, "document_version"),
                        projection_fields=sorted(self._required_string_set(body, "projection_fields")),
                        capability_id=self._required_string(body, "capability_id", 1, 36),
                        idempotency_key=self._required_string(body, "idempotency_key", 16, 200),
                        read_limit=self._required_positive_int(body, "read_limit"),
                        expires_at=self._required_datetime(body, "expires_at"),
                    )
                    session.commit()
                elif action == "secura.document.share.commit.v1":
                    result = commit_document_share(
                        session, principal=principal,
                        share_id=self._required_string(body, "share_id", 1, 36),
                    )
                    session.commit()
                elif action == "secura.document.share.retrieve.v1":
                    result = read_document_share(
                        session, recipient=principal,
                        share_id=self._required_string(body, "share_id", 1, 36),
                        idempotency_key=self._required_string(body, "idempotency_key", 16, 200),
                    )
                    session.commit()
                elif action == "secura.document.share.revoke.v1":
                    result = revoke_document_share(
                        session, actor=principal,
                        share_id=self._required_string(body, "share_id", 1, 36),
                    )
                    session.commit()
                elif action == "secura.document.share.list.v1":
                    result = list_document_shares(session, actor=principal)
                elif action == "secura.operation.prepare.v1":
                    operation = prepare_payment(
                        session, principal=principal,
                        invoice_id=self._required_string(body, "invoice_id", 1, 100),
                        idempotency_key=self._required_string(body, "idempotency_key", 16, 200),
                    )
                    session.commit()
                    result = self._operation_view(operation)
                elif action == "secura.operation.reverse.prepare.v1":
                    operation = prepare_reversal(
                        session, principal=principal,
                        original_operation_id=self._required_string(body, "original_operation_id", 1, 36),
                        idempotency_key=self._required_string(body, "idempotency_key", 16, 200),
                    )
                    session.commit()
                    result = self._operation_view(operation)
                elif action == "secura.operation.approve.v1":
                    operation = approve_payment(
                        session, operation_id=self._required_string(body, "operation_id", 1, 36), approver=principal
                    )
                    session.commit()
                    result = self._operation_view(operation)
                elif action == "secura.operation.deny.v1":
                    operation = deny_payment(
                        session,
                        operation_id=self._required_string(body, "operation_id", 1, 36),
                        approver=principal,
                        reason=self._required_string(body, "reason", 1, 500),
                    )
                    session.commit()
                    result = self._operation_view(operation)
                elif action == "secura.operation.commit.v1":
                    result = commit_payment(
                        session, operation_id=self._required_string(body, "operation_id", 1, 36), principal=principal
                    )
                    session.commit()
                elif action == "secura.operation.status.v1":
                    operation = session.scalar(select(Operation).where(
                        Operation.id == self._required_string(body, "operation_id", 1, 36),
                        Operation.tenant_id == principal.tenant_id,
                    ))
                    if operation is None or (principal.role == "agent" and operation.principal_id != principal.id):
                        raise Denied("OPERATION_NOT_FOUND", "Operation was not found.")
                    result = {
                        "id": operation.id, "state": operation.state,
                        "action": operation.action,
                        "reverses_operation_id": operation.reverses_operation_id,
                        "effect_digest": operation.effect_digest,
                        "result": json.loads(operation.result_json) if operation.result_json else None,
                    }
                elif action == "secura.receipt.get.v1":
                    operation_id = self._required_string(body, "operation_id", 1, 36)
                    operation = session.scalar(select(Operation).where(
                        Operation.id == operation_id, Operation.tenant_id == principal.tenant_id,
                    ))
                    if operation is None or (principal.role == "agent" and operation.principal_id != principal.id):
                        raise Denied("OPERATION_NOT_FOUND", "Operation was not found.")
                    if operation.state != "committed":
                        raise Denied("RECEIPT_NOT_READY", "A signed receipt is available after commit.")
                    receipt = session.scalar(select(ExecutionReceipt).where(
                        ExecutionReceipt.tenant_id == principal.tenant_id,
                        ExecutionReceipt.operation_id == operation.id,
                    ))
                    if receipt is None:
                        raise Denied("RECEIPT_NOT_FOUND", "The committed operation has no receipt.")
                    result = {
                        "id": receipt.id, "operation_id": receipt.operation_id,
                        "key_id": receipt.key_id, "claims": receipt.claims_json,
                        "signature": receipt.signature,
                    }
                elif action == "secura.capability.list.v1":
                    query = select(CapabilityGrant).where(CapabilityGrant.tenant_id == principal.tenant_id)
                    if principal.role == "agent":
                        query = query.where(or_(
                            CapabilityGrant.subject_id == principal.id,
                            CapabilityGrant.issuer_id == principal.id,
                        ))
                    elif principal.role not in {"admin", "approver"}:
                        raise Denied("FORBIDDEN", "This identity cannot inspect capability grants.")
                    grants = session.scalars(query.order_by(CapabilityGrant.created_at.desc()).limit(100)).all()
                    result = [self._capability_view(grant) for grant in grants]
                elif action == "secura.capability.issue.v1":
                    if principal.role != "admin":
                        raise Denied("FORBIDDEN", "Only a tenant admin can issue root capability grants.")
                    budget_unit = body.get("budget_unit", "USD_MINOR")
                    if not isinstance(budget_unit, str):
                        raise ValueError("budget_unit must be a supported string.")
                    subject = session.scalar(select(Principal).where(
                        Principal.id == self._required_string(body, "subject_id", 1, 36),
                        Principal.tenant_id == principal.tenant_id,
                    ))
                    if subject is None:
                        raise Denied("DELEGATION_SUBJECT_INVALID", "The target principal was not found.")
                    grant = issue_root_grant(
                        session, issuer=principal, subject=subject,
                        actions=self._required_string_set(body, "actions"),
                        resources=self._required_string_set(body, "resources"),
                        limit_minor=self._required_positive_int(body, "limit_minor"),
                        expires_at=self._required_datetime(body, "expires_at"),
                        budget_unit=budget_unit,
                    )
                    session.commit()
                    result = self._capability_view(grant)
                elif action == "secura.capability.delegate.v1":
                    grant = delegate_grant(
                        session, delegator=principal,
                        parent_id=self._required_string(body, "parent_id", 1, 36),
                        subject_id=self._required_string(body, "subject_id", 1, 36),
                        actions=self._required_string_set(body, "actions"),
                        resources=self._required_string_set(body, "resources"),
                        limit_minor=self._required_positive_int(body, "limit_minor"),
                        expires_at=self._required_datetime(body, "expires_at"),
                    )
                    session.commit()
                    result = self._capability_view(grant)
                elif action == "secura.capability.revoke.v1":
                    grant = revoke_grant(
                        session, actor=principal,
                        grant_id=self._required_string(body, "grant_id", 1, 36),
                    )
                    session.commit()
                    result = self._capability_view(grant)
                else:
                    raise Denied("ACTION_NOT_SUPPORTED", "The requested Secura NLIP action is not supported.")
            return self._reply(True, "OK", "Secura action completed.", result)
        except Denied as exc:
            return self._reply(False, exc.code, str(exc))
        except ValueError as exc:
            return self._reply(False, "INVALID_REQUEST", str(exc))
        except Exception:
            # Do not send database, token, or traceback details over the protocol.
            return self._reply(False, "INTERNAL_ERROR", "Secura could not complete this action.")

    @staticmethod
    def _required_string(body: dict[str, object], field: str, minimum: int, maximum: int) -> str:
        value = body.get(field)
        if not isinstance(value, str) or not minimum <= len(value) <= maximum:
            raise ValueError(f"{field} must be a string with {minimum} to {maximum} characters.")
        return value

    @staticmethod
    def _required_string_set(body: dict[str, object], field: str) -> set[str]:
        value = body.get(field)
        if not isinstance(value, list) or not value or len(value) > 100 or any(not isinstance(item, str) or not item for item in value):
            raise ValueError(f"{field} must be a non-empty array of strings.")
        return set(value)

    @staticmethod
    def _required_positive_int(body: dict[str, object], field: str) -> int:
        value = body.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"{field} must be a positive integer.")
        return value

    @staticmethod
    def _required_datetime(body: dict[str, object], field: str) -> datetime:
        value = body.get(field)
        if not isinstance(value, str):
            raise ValueError(f"{field} must be an ISO-8601 timestamp.")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{field} must be an ISO-8601 timestamp.") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"{field} must include a timezone.")
        return parsed

    @staticmethod
    def _principal_from_transport() -> tuple[Principal | None, str | None]:
        authorization = _authorization.get()
        if not authorization or not authorization.startswith("Bearer "):
            return None, "AUTH_REQUIRED"
        credential = authorization[7:].strip()
        if not credential:
            return None, "AUTH_REQUIRED"
        digest = hashlib.sha256(credential.encode("utf-8")).hexdigest()
        with SessionLocal() as session:
            principal = session.scalar(select(Principal).where(Principal.token_digest == digest))
            if principal is None or not principal.active:
                return None, "AUTH_REQUIRED"
            # Detach so the principal remains usable after the lookup session closes.
            session.expunge(principal)
            return principal, None

    @staticmethod
    def _operation_view(operation: Operation) -> dict[str, object]:
        return {
            "id": operation.id, "state": operation.state,
            "action": operation.action,
            "reverses_operation_id": operation.reverses_operation_id,
            "effect_digest": operation.effect_digest,
            "invoice_id": operation.invoice_id, "vendor_id": operation.vendor_id,
            "destination": operation.destination, "amount_minor": operation.amount_minor,
            "currency": operation.currency, "invoice_version": operation.invoice_version,
            "vendor_version": operation.vendor_version,
            "capability_id": operation.capability_id,
        }

    @staticmethod
    def _capability_view(grant: CapabilityGrant) -> dict[str, object]:
        return {
            "id": grant.id, "parent_id": grant.parent_id, "issuer_id": grant.issuer_id,
            "subject_id": grant.subject_id, "actions": json.loads(grant.actions_json),
            "resources": json.loads(grant.resources_json), "limit_minor": grant.limit_minor,
            "budget_unit": grant.budget_unit,
            "spent_minor": grant.spent_minor, "delegated_minor": grant.delegated_minor,
            "available_minor": grant.limit_minor - grant.spent_minor - grant.delegated_minor,
            "expires_at": grant.expires_at.isoformat(),
            "revoked_at": grant.revoked_at.isoformat() if grant.revoked_at else None,
            "key_id": grant.key_id, "signature": grant.signature, "claims": grant.claims_json,
        }

    @staticmethod
    def _reply(
        ok: bool, code: str, message: str, result: object | None = None,
        *, messagetype: str | None = None,
    ) -> NLIP_Message:
        return NLIP_Factory.create_json(
            {"ok": ok, "code": code, "message": message, "result": result},
            messagetype=messagetype, label="secura.operation.decision.v1",
        )


def create_nlip_app() -> FastAPI:
    application = SecuraNLIPApplication()
    application.session_list = []
    app = setup_server(application)
    # Mounted ASGI apps do not enter FastAPI's nested lifespan in every host.
    # Initialize the documented server state explicitly for request sessions.
    app.state.client_app = application

    async def chat_without_trailing_slash(msg: NLIP_Message) -> NLIP_Message:
        # ECMA-431 names /nlip as the required endpoint. Keep the SDK route's
        # /nlip/ form for compatibility while serving the standard URI directly.
        return await SecuraNLIPSession().correlated_execute(msg)

    app.add_api_route("/nlip", chat_without_trailing_slash, methods=["POST"], include_in_schema=False)
    app.add_middleware(AuthorizationHeaderContext)
    return app
