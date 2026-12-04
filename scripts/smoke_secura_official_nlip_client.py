"""Exercise Secura discovery through the separate official NLIP HTTPX client."""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import sys
import tomllib
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-source", type=Path, required=True,
                        help="checkout of nlip-project/nlip_client at the documented pinned commit")
    parser.add_argument("--ca-bundle", type=Path, required=True,
                        help="CA bundle used to verify the NLIP HTTPS endpoint")
    parser.add_argument("--url", default="https://localhost:8443/nlip")
    args = parser.parse_args()

    client_source = args.client_source.resolve()
    if not (client_source / "nlip_client" / "nlip_client.py").is_file():
        parser.error("--client-source must point to the root of the official nlip_client checkout")
    try:
        client_metadata = tomllib.loads((client_source / "pyproject.toml").read_text(encoding="utf-8"))
        client_version = client_metadata["tool"]["poetry"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        parser.error(f"could not read the official client version from pyproject.toml: {exc}")
    ca_bundle = args.ca_bundle.resolve(strict=True)
    if not ca_bundle.is_file():
        parser.error("--ca-bundle must name a readable CA file")

    # httpx honors SSL_CERT_FILE when trust_env is enabled (the official
    # upstream client's default), so certificate verification stays active.
    os.environ["SSL_CERT_FILE"] = str(ca_bundle)
    sys.path.insert(0, str(client_source))
    from nlip_client.nlip_client import NLIP_HTTPX_Client
    from nlip_sdk.nlip import NLIP_Factory

    client = NLIP_HTTPX_Client.create_from_url(args.url)
    request = NLIP_Factory.create_json({}, label="secura.discovery.v1")
    request.add_conversation_token("secura-official-client-smoke")
    response = client.send(request)

    if response.label != "secura.operation.decision.v1":
        raise SystemExit("official NLIP client received an unexpected response label")
    if not isinstance(response.content, dict) or response.content.get("ok") is not True:
        raise SystemExit("official NLIP client did not receive a successful Secura discovery response")
    result = response.content.get("result")
    if not isinstance(result, dict) or "secura.operation.prepare.v1" not in result.get("actions", []):
        raise SystemExit("official NLIP client received an incomplete Secura action catalog")
    token_echoed = response.extract_conversation_token() == "secura-official-client-smoke"
    if not token_echoed:
        raise SystemExit("Secura did not echo the official client's conversation token")

    print(json.dumps({
        "status": "pass",
        "client_repository": "https://github.com/nlip-project/nlip_client",
        "client_commit": "b91edb72a387882ecdc912d5949e707d4727b203",
        "nlip_client_version": client_version,
        "nlip_sdk_version": importlib.metadata.version("nlip-sdk"),
        "https_certificate_verification": "passed",
        "response_label": response.label,
        "action_count": len(result["actions"]),
        "conversation_token_echo": token_echoed,
        "authenticated_action_tested": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
