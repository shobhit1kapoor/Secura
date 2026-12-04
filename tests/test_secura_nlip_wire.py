from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient
from nlip_sdk.nlip import NLIP_Factory

from secura.nlip import AuthorizationHeaderContext, MAX_NLIP_BODY_BYTES, SecuraNLIPSession, create_nlip_app


def test_recorded_ecma_wire_vectors() -> None:
    corpus_path = Path(__file__).parent / "vectors" / "nlip" / "ecma430_431_wire_vectors.json"
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    assert corpus["corpus_version"] == "1.0.0"
    client = TestClient(create_nlip_app())
    for vector in corpus["vectors"]:
        if "raw_request" in vector:
            response = client.post(
                "/nlip", content=vector["raw_request"], headers={"content-type": "application/json"}
            )
        else:
            response = client.post("/nlip", json=vector["request"])
        expected = vector["expect"]
        assert response.status_code == expected["status"], vector["id"]
        body = response.json()
        if "error_code" in expected:
            assert body["detail"]["code"] == expected["error_code"], vector["id"]
        if "messagetype" in expected:
            assert body["messagetype"].casefold() == expected["messagetype"].casefold(), vector["id"]
        if "format" in expected:
            assert body["format"].casefold() == expected["format"].casefold(), vector["id"]
        if "subformat" in expected:
            assert body["subformat"].casefold() == expected["subformat"].casefold(), vector["id"]
        if expected.get("content_ok"):
            assert body["content"]["ok"] is True, vector["id"]
        if "application_schema" in expected:
            assert body["content"]["result"]["application_schema"] == expected["application_schema"], vector["id"]
        if "echo_token" in expected:
            assert any(item.get("content") == expected["echo_token"] for item in body.get("submessages", [])), vector["id"]
        if "content_contains" in expected:
            assert expected["content_contains"] in body["content"].casefold(), vector["id"]


def test_discovery_accepts_case_insensitive_standard_format_fields() -> None:
    app = create_nlip_app()
    client = TestClient(app)
    response = client.post("/nlip/", json={
        "messagetype": None,
        "format": "STRUCTURED",
        "subformat": "JSON",
        "content": {},
        "label": "secura.discovery.v1",
        "submessages": None,
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["content"]["ok"] is True
    result = payload["content"]["result"]
    assert "secura.operation.prepare.v1" in result["actions"]
    assert result["application_schema"] == "secura-actions.v1"
    assert result["protocol"]["http_binding"] == "ECMA-431:2025"
    assert result["protocol"]["endpoint"] == "/nlip"


def test_ecma431_endpoint_is_available_without_trailing_slash() -> None:
    client = TestClient(create_nlip_app())
    response = client.post(
        "/nlip", json=NLIP_Factory.create_json({}, label="secura.discovery.v1").model_dump()
    )
    assert response.status_code == 200
    assert response.json()["content"]["ok"] is True


def test_action_rejects_unknown_fields_before_auth_or_domain_access() -> None:
    message = NLIP_Factory.create_json(
        {"invoice_id": "inv-1", "approval": True}, label="secura.resource.read.v1"
    )
    result = asyncio.run(SecuraNLIPSession().execute(message))
    assert result.content == {
        "ok": False,
        "code": "UNEXPECTED_FIELD",
        "message": "The action contains unsupported fields.",
        "result": {"fields": ["approval"]},
    }


def test_wire_rejects_duplicate_and_case_colliding_json_members() -> None:
    client = TestClient(create_nlip_app())
    for body in (
        b'{"format":"structured","format":"text"}',
        b'{"content":{"invoice_id":"a","Invoice_ID":"b"}}',
    ):
        response = client.post("/nlip/", content=body, headers={"content-type": "application/json"})
        assert response.status_code == 400
        assert response.json()["detail"]["code"] == "NLIP_JSON_KEY_COLLISION"


def test_wire_normalizes_case_insensitive_envelope_and_submessage_names() -> None:
    client = TestClient(create_nlip_app())
    response = client.post("/nlip/", json={
        "MessageType": "DATA",
        "FORMAT": "STRUCTURED",
        "SubFormat": "JSON",
        "CONTENT": {},
        "LABEL": "SECURA.DISCOVERY.V1",
        "SubMessages": [{
            "FORMAT": "TOKEN", "SubFormat": "Authentication", "CONTENT": "opaque-client-token",
        }],
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["content"]["ok"] is True
    assert any(
        item["format"] == "token" and item["subformat"] == "Authentication"
        and item["content"] == "opaque-client-token"
        for item in payload["submessages"]
    )


def test_control_message_returns_control_and_text_request_gets_english_notice() -> None:
    client = TestClient(create_nlip_app())
    control = client.post("/nlip/", json={
        "MessageType": "CONTROL", "Format": "TEXT", "Subformat": "English",
        "Content": "request an upload endpoint",
    })
    assert control.status_code == 200
    control_body = control.json()
    assert control_body["messagetype"] == "control"
    assert control_body["format"] == "text"
    assert "does not offer" in control_body["content"]

    text_request = client.post("/nlip/", json={
        "format": "text", "subformat": "English", "content": "hello Secura",
    })
    assert text_request.status_code == 200
    text_body = text_request.json()
    assert text_body["format"] == "text"
    assert text_body["subformat"].casefold() == "english"
    assert "secura.discovery.v1" in text_body["content"].casefold()


def test_non_object_json_values_receive_protocol_valid_application_notice() -> None:
    client = TestClient(create_nlip_app())
    for content in (["nested", 4], 7, False, None):
        response = client.post("/nlip", json={
            "format": "structured", "subformat": "json", "content": content,
            "label": "secura.discovery.v1",
            "submessages": [{
                "format": "token", "subformat": "authentication", "content": {"opaque": [1, 2]},
            }],
        })
        assert response.status_code == 200
        payload = response.json()
        assert payload["format"] == "text"
        assert payload["subformat"] == "English"
        assert "JSON object" in payload["content"]
        assert payload["submessages"][0]["content"] == {"opaque": [1, 2]}


def test_wire_rejects_excessive_json_depth_and_unknown_envelope_fields() -> None:
    client = TestClient(create_nlip_app())
    deep = b'{"format":"structured","subformat":"json","content":' + b"[" * 66 + b"0" + b"]" * 66 + b"}"
    too_deep = client.post("/nlip/", content=deep, headers={"content-type": "application/json"})
    assert too_deep.status_code == 400
    assert too_deep.json()["detail"]["code"] == "NLIP_JSON_DEPTH_EXCEEDED"

    unknown = client.post("/nlip/", json={
        "format": "structured", "subformat": "json", "content": {},
        "label": "secura.discovery.v1", "authority": "admin",
    })
    assert unknown.status_code == 400
    assert unknown.json()["detail"]["code"] == "NLIP_FIELD_UNSUPPORTED"


def test_wire_rejects_duplicate_authorization_headers() -> None:
    async def unexpected_app(scope, receive, send):
        raise AssertionError("ambiguous credentials must be rejected before dispatch")

    sent: list[dict[str, object]] = []

    async def receive():
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "method": "POST", "path": "/nlip/", "headers": [
            (b"authorization", b"Bearer first"), (b"authorization", b"Bearer second"),
        ],
    }
    asyncio.run(AuthorizationHeaderContext(unexpected_app)(scope, receive, send))
    assert sent[0]["status"] == 400
    assert b"NLIP_HEADER_AMBIGUITY" in sent[1]["body"]


def test_wire_rejects_ambiguous_http_body_framing() -> None:
    async def unexpected_app(scope, receive, send):
        raise AssertionError("ambiguous request framing must be rejected before dispatch")

    async def receive():
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def run(headers: list[tuple[bytes, bytes]]) -> list[dict[str, object]]:
        sent: list[dict[str, object]] = []

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/nlip", "headers": headers}
        await AuthorizationHeaderContext(unexpected_app)(scope, receive, send)
        return sent

    for headers in (
        [(b"content-length", b"2"), (b"content-length", b"3")],
        [(b"content-length", b"2"), (b"transfer-encoding", b"chunked")],
    ):
        sent = asyncio.run(run(headers))
        assert sent[0]["status"] == 400
        assert b"NLIP_HEADER_AMBIGUITY" in sent[1]["body"]


def test_wire_rejects_oversized_body_before_protocol_decode() -> None:
    client = TestClient(create_nlip_app())
    response = client.post(
        "/nlip/", content=b" " * (MAX_NLIP_BODY_BYTES + 1),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "NLIP_BODY_TOO_LARGE"
