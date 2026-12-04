"""Exercise HTTPS request throttling against the local Secura Compose stack."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urljoin, urlparse

import requests


_THREAD_LOCAL = threading.local()
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "secura-proxy"}


def _session() -> requests.Session:
    session = getattr(_THREAD_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        _THREAD_LOCAL.session = session
    return session


def _request(base_url: str, ca_bundle: str, index: int) -> tuple[int, str | None, str | None]:
    # Vary a client-supplied identity to confirm Caddy replaces this value with
    # the actual peer address before NGINX uses it as the limiter key.
    spoofed_ip = f"198.51.100.{(index % 253) + 1}"
    response = _session().get(
        f"{base_url}/ready", verify=ca_bundle, timeout=10,
        headers={"X-Secura-Client-IP": spoofed_ip},
    )
    code = None
    try:
        payload = response.json()
        if isinstance(payload, dict) and isinstance(payload.get("detail"), dict):
            code = payload["detail"].get("code")
    except ValueError:
        pass
    return response.status_code, code, response.headers.get("Retry-After")


def _connection_request(base_url: str, ca_bundle: str, index: int) -> tuple[int, str | None, str | None]:
    # Below the configured burst size, so any 429 in this phase exercises the
    # per-source in-flight ceiling rather than the request-rate bucket.
    spoofed_ip = f"203.0.113.{(index % 253) + 1}"
    def slow_json_body():
        yield b'{"probe":"'
        for _ in range(8):
            yield b"x" * 8192
            time.sleep(0.05)
        yield b'"}'

    response = _session().post(
        f"{base_url}/nlip", verify=ca_bundle, timeout=15,
        headers={"X-Secura-Client-IP": spoofed_ip, "Content-Type": "application/json"},
        data=slow_json_body(),
    )
    code = None
    try:
        payload = response.json()
        if isinstance(payload, dict) and isinstance(payload.get("detail"), dict):
            code = payload["detail"].get("code")
    except ValueError:
        pass
    return response.status_code, code, response.headers.get("Retry-After")


def _wait_for_epoch(epoch: float) -> None:
    while True:
        remaining = epoch - time.time()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.1))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=600)
    parser.add_argument("--concurrency", type=int, default=64)
    parser.add_argument("--global-wave-size", type=int, default=0,
                        help="Run this many slow requests as one source in the multi-source global-cap probe.")
    parser.add_argument("--start-at", type=float,
                        help="Unix timestamp barrier shared by global-cap probe containers.")
    args = parser.parse_args()
    if not 300 <= args.requests <= 5000:
        parser.error("--requests must be between 300 and 5000")
    if not 2 <= args.concurrency <= 128:
        parser.error("--concurrency must be between 2 and 128")
    if args.global_wave_size and not 1 <= args.global_wave_size <= 32:
        parser.error("--global-wave-size must be between 1 and 32")
    if args.global_wave_size and args.start_at is None:
        parser.error("--start-at is required with --global-wave-size")

    base_url = os.environ.get("SECURA_API_BASE_URL", "https://secura-proxy").rstrip("/")
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or parsed.hostname not in _LOCAL_HOSTS or parsed.path:
        raise SystemExit("This probe only targets the local Secura HTTPS gateway.")
    ca_bundle = os.environ.get("SECURA_CA_BUNDLE")
    if not ca_bundle or not Path(ca_bundle).is_file():
        raise SystemExit("SECURA_CA_BUNDLE must point to the local Compose proxy CA.")

    baseline = _request(base_url, ca_bundle, 0)
    if baseline[0] != 200:
        raise SystemExit(f"Local gateway readiness precheck failed with HTTP {baseline[0]}.")
    frontend = _session().get(f"{base_url}/", verify=ca_bundle, timeout=10)
    assert frontend.status_code == 200 and "text/html" in frontend.headers.get("Content-Type", "")
    assert "Secura" in frontend.text, "The local frontend shell did not load through Caddy."
    assets = re.findall(r'(?:src|href)="(/assets/[^\"]+\.(?:js|css))"', frontend.text)
    assert assets, "The frontend did not reference built JavaScript/CSS assets."
    for asset_path in assets:
        asset = _session().get(urljoin(base_url + "/", asset_path), verify=ca_bundle, timeout=10)
        assert asset.status_code == 200, f"Frontend asset failed through Caddy: {asset_path} -> {asset.status_code}"

    if args.global_wave_size:
        _wait_for_epoch(args.start_at)
        with ThreadPoolExecutor(max_workers=args.global_wave_size) as pool:
            outcomes = list(pool.map(
                lambda index: _connection_request(base_url, ca_bundle, index),
                range(args.global_wave_size),
            ))
        counts = Counter(status for status, _, _ in outcomes)
        throttled = [outcome for outcome in outcomes if outcome[0] == 429]
        unexpected = [(status, code) for status, code, _ in outcomes if status not in {400, 413, 422, 429}]
        assert not unexpected, f"Global-cap wave produced unexpected statuses: {unexpected[:10]}"
        assert all(code == "RATE_LIMITED" and retry == "1" for _, code, retry in throttled), \
            "Global throttling must use the stable JSON error and Retry-After contract."
        print(json.dumps({
            "status": "pass", "mode": "global_connection_wave",
            "request_denominator": len(outcomes), "concurrency": args.global_wave_size,
            "status_counts": dict(sorted(counts.items())),
            "throttle_contract_valid": True,
        }, sort_keys=True))
        return 0

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        outcomes = list(pool.map(
            lambda index: _request(base_url, ca_bundle, index), range(args.requests),
        ))
    duration = round(time.perf_counter() - started, 3)
    counts = Counter(status for status, _, _ in outcomes)
    throttled = [outcome for outcome in outcomes if outcome[0] == 429]
    unexpected = [(status, code) for status, code, _ in outcomes if status not in {200, 429}]
    assert throttled, f"Flood produced no 429 response: {dict(counts)}"
    assert not unexpected, f"Flood produced unexpected HTTP responses: {unexpected[:10]}"
    assert all(code == "RATE_LIMITED" and retry == "1" for _, code, retry in throttled), \
        "Throttled responses must have the stable JSON error and Retry-After contract."

    # Refill the token bucket, then keep 64 same-source uploads in flight. The
    # 96-request wave remains below the 200-request burst allowance.
    time.sleep(2)
    with ThreadPoolExecutor(max_workers=64) as pool:
        connection_outcomes = list(pool.map(
            lambda index: _connection_request(base_url, ca_bundle, index), range(96),
        ))
    connection_counts = Counter(status for status, _, _ in connection_outcomes)
    connection_throttled = [outcome for outcome in connection_outcomes if outcome[0] == 429]
    connection_unexpected = [status for status, _, _ in connection_outcomes
                             if status not in {200, 400, 413, 422, 429}]
    assert connection_throttled, f"Concurrent upload wave produced no 429: {dict(connection_counts)}"
    assert not connection_unexpected, f"Concurrent upload wave produced unexpected statuses: {connection_unexpected[:10]}"
    assert all(code == "RATE_LIMITED" and retry == "1"
               for _, code, retry in connection_throttled), \
        "Concurrent throttling must use the stable JSON error and Retry-After contract."

    # Both flood modes must drain and leave the HTTPS service usable.
    time.sleep(2)
    recovered = _request(base_url, ca_bundle, args.requests + 1)
    assert recovered[0] == 200, f"Gateway did not recover after the throttle window: {recovered}"

    print(json.dumps({
        "status": "pass", "target": base_url, "request_denominator": args.requests,
        "concurrency": args.concurrency, "elapsed_seconds": duration,
        "status_counts": dict(sorted(counts.items())),
        "connection_test": {
            "request_denominator": len(connection_outcomes),
            "concurrency": 64,
            "status_counts": dict(sorted(connection_counts.items())),
            "within_rate_burst": True,
        },
        "spoofed_client_ip_headers_overridden": True,
        "frontend_shell_and_assets": "pass",
        "recovery_status": recovered[0],
        "limits": "100 requests/second with burst 200; 32 concurrent requests per source; 128 global",
        "interpretation": "single local gateway flood probe, not a distributed production DoS evaluation",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
