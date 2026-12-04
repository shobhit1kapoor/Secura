"""Reproducible proof of the local reference agent's container boundary."""
from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path


def check_service_name_is_unreachable(name: str) -> bool:
    try:
        socket.getaddrinfo(name, None)
        return False
    except OSError:
        return True


def has_default_route() -> bool:
    try:
        with Path("/proc/net/route").open(encoding="ascii") as routes:
            next(routes, None)
            return any(line.split()[1] == "00000000" for line in routes if len(line.split()) > 2)
    except OSError:
        return True


def root_mount_is_read_only() -> bool:
    try:
        with Path("/proc/mounts").open(encoding="ascii") as mounts:
            for line in mounts:
                fields = line.split()
                if len(fields) > 3 and fields[1] == "/":
                    return "ro" in fields[3].split(",")
    except OSError:
        pass
    return False


def main() -> int:
    status = {line.split(":", 1)[0]: line.split(":", 1)[1].strip()
              for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines()
              if line.startswith(("CapEff:", "NoNewPrivs:"))}
    checks = {
        "unprivileged_uid": os.geteuid() != 0,
        "all_capabilities_dropped": int(status.get("CapEff", "-1"), 16) == 0,
        "no_new_privileges": status.get("NoNewPrivs") == "1",
        "root_filesystem_read_only": root_mount_is_read_only(),
        "temporary_filesystem_writable": os.access("/tmp", os.W_OK),
        "database_url_not_mounted": not Path("/run/secrets/secura_database_url").exists(),
        "database_password_not_mounted": not Path("/run/secrets/secura_postgres_password").exists(),
        "signing_key_not_mounted": not Path("/var/lib/secura/signing/secura-ed25519.key").exists(),
        "database_service_unresolvable": check_service_name_is_unreachable("secura-postgres"),
        "api_service_unresolvable": check_service_name_is_unreachable("secura-api"),
        "web_service_unresolvable": check_service_name_is_unreachable("secura-web"),
        "no_default_network_route": not has_default_route(),
    }
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=1):
            checks["public_internet_unreachable"] = False
    except OSError:
        checks["public_internet_unreachable"] = True

    print(json.dumps(checks, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
