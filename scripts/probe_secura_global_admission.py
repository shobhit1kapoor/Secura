"""Run the global NGINX concurrency check from several isolated Compose clients."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.secura-stack.yml"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--connections-per-client", type=int, default=32)
    args = parser.parse_args()
    if not 5 <= args.clients <= 8:
        parser.error("--clients must be between 5 and 8")
    if args.connections_per_client != 32:
        parser.error("--connections-per-client must be 32 to stay within the per-source cap")
    if not os.environ.get("SECURA_RUNTIME_DIR") or not os.environ.get("SECURA_EVAL_HOST_DIR"):
        raise SystemExit("Run this probe through scripts/compose_secura.ps1 verify-global-admission.")

    start_at = time.time() + 20
    commands = [[
        "docker", "compose", "--profile", "evaluation", "-f", str(COMPOSE),
        "run", "--no-deps", "--rm", "secura-evaluation",
        "python", "scripts/probe_secura_admission.py",
        "--global-wave-size", str(args.connections_per_client),
        "--start-at", f"{start_at:.6f}",
    ] for _ in range(args.clients)]
    processes: list[subprocess.Popen[str]] = []
    try:
        processes = [subprocess.Popen(
            command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        ) for command in commands]
        address_map = _wait_for_distinct_gateway_sources(args.clients, timeout=15)
        outputs = [process.communicate(timeout=90)[0] for process in processes]
    except (OSError, subprocess.TimeoutExpired) as error:
        for process in processes:
            if process.poll() is None:
                process.kill()
        raise SystemExit(f"Global admission probe could not finish cleanly: {error}") from error

    results = []
    for index, (process, output) in enumerate(zip(processes, outputs), start=1):
        if process.returncode != 0:
            raise SystemExit(f"Client {index} failed (exit {process.returncode}):\n{output[-4000:]}")
        try:
            result = json.loads(output.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as error:
            raise SystemExit(f"Client {index} did not return a JSON result:\n{output[-4000:]}") from error
        if result.get("status") != "pass" or result.get("mode") != "global_connection_wave":
            raise SystemExit(f"Client {index} returned an invalid result: {result}")
        results.append(result)

    counts: dict[str, int] = {}
    for result in results:
        for status, count in result["status_counts"].items():
            counts[status] = counts.get(status, 0) + count
    total = args.clients * args.connections_per_client
    throttled = counts.get("429", 0)
    if total <= 128 or throttled == 0:
        raise SystemExit(
            f"The shared 128-request ceiling did not reject any excess request: {counts}"
        )
    if set(counts) - {"400", "413", "422", "429"}:
        raise SystemExit(f"The probe received unexpected application responses: {counts}")

    print(json.dumps({
        "status": "pass",
        "mode": "multi_source_global_concurrency",
        "source_containers": args.clients,
        "connections_per_source": args.connections_per_client,
        "distinct_gateway_source_addresses": len(address_map),
        "total_connections": total,
        "global_limit": 128,
        "status_counts": dict(sorted(counts.items())),
        "throttled_excess_requests": throttled,
        "per_source_limit_respected": True,
        "interpretation": "local single-gateway test using separate Compose client addresses; not distributed or production DoS evidence",
    }, sort_keys=True))
    return 0


def _inspect_networks(container_ids: list[str]) -> list[dict[str, dict[str, str]]]:
    completed = subprocess.run(
        ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", *container_ids],
        check=True, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return [json.loads(line) for line in completed.stdout.splitlines()]


def _wait_for_distinct_gateway_sources(expected: int, timeout: float) -> set[str]:
    deadline = time.monotonic() + timeout
    last_state = "evaluation clients are still starting"
    while time.monotonic() < deadline:
        clients = subprocess.run(
            ["docker", "ps", "-q", "--filter", "label=com.docker.compose.service=secura-evaluation"],
            check=True, capture_output=True, text=True, encoding="utf-8", errors="replace",
        ).stdout.splitlines()
        proxies = subprocess.run(
            ["docker", "ps", "-q", "--filter", "label=com.docker.compose.service=secura-proxy"],
            check=True, capture_output=True, text=True, encoding="utf-8", errors="replace",
        ).stdout.splitlines()
        if len(clients) == expected and len(proxies) == 1:
            client_networks = _inspect_networks(clients)
            proxy_networks = _inspect_networks(proxies)
            shared_names = set(proxy_networks[0]).intersection(
                *(set(networks) for networks in client_networks)
            )
            addresses = {}
            for network_name in shared_names:
                candidate = {networks[network_name]["IPAddress"] for networks in client_networks}
                if all(candidate) and len(candidate) == expected:
                    addresses = candidate
                    break
            if addresses:
                return addresses
            last_state = "client containers do not have distinct addresses on a network shared with Caddy"
        time.sleep(0.25)
    raise SystemExit(f"Could not verify distinct Caddy source addresses: {last_state}.")


if __name__ == "__main__":
    sys.exit(main())
