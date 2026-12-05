"""Strict parsing for explicitly configured browser origins."""
from __future__ import annotations

from urllib.parse import urlsplit


def parse_cors_origins(value: str) -> list[str]:
    """Return normalized HTTP(S) origins; reject wildcard and URL paths."""
    origins: list[str] = []
    seen: set[str] = set()
    for item in value.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        if candidate == "*":
            raise ValueError("SECURA_CORS_ORIGINS must list exact origins; wildcard origins are not allowed.")
        try:
            parts = urlsplit(candidate)
            port = parts.port
        except ValueError as error:
            raise ValueError("SECURA_CORS_ORIGINS contains an invalid origin.") from error
        if (parts.scheme.lower() not in {"http", "https"} or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.path not in {"", "/"} or parts.query or parts.fragment):
            raise ValueError("SECURA_CORS_ORIGINS must contain only exact HTTP(S) origins.")
        scheme = parts.scheme.lower()
        hostname = parts.hostname.lower()
        host = f"[{hostname}]" if ":" in hostname else hostname
        if port is not None and not (scheme == "https" and port == 443 or scheme == "http" and port == 80):
            host = f"{host}:{port}"
        origin = f"{scheme}://{host}"
        if origin not in seen:
            seen.add(origin)
            origins.append(origin)
    return origins
