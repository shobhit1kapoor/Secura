"""Ed25519 signing material for local Secura authority grants."""
from __future__ import annotations

import base64
import hashlib
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _key_path() -> Path:
    return Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key")).expanduser()


def _public_keys_dir() -> Path:
    return Path(os.getenv("SECURA_VERIFICATION_KEYS_DIR", ".runtime/secura-verification-keys")).expanduser()


def _public_key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:32]


def _persist_public_key(public_raw: bytes) -> str:
    if len(public_raw) != 32:
        raise RuntimeError("Secura Ed25519 public key must contain exactly 32 raw bytes.")
    key_id = _public_key_id(public_raw)
    directory = _public_keys_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{key_id}.pub"
    try:
        with path.open("xb") as key_file:
            key_file.write(public_raw)
    except FileExistsError:
        if path.read_bytes() != public_raw:
            raise RuntimeError(f"Verification key registry conflict for key ID {key_id}.")
    return key_id


def public_key_for_id(key_id: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{32}", key_id):
        raise ValueError("Verification key ID must be 32 lowercase hexadecimal characters.")
    path = _public_keys_dir() / f"{key_id}.pub"
    try:
        public_raw = path.read_bytes()
    except FileNotFoundError:
        # Bootstrap existing local previews into the append-only registry.
        current = _load_private_key().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        if _public_key_id(current) != key_id:
            raise
        _persist_public_key(current)
        public_raw = current
    if len(public_raw) != 32 or _public_key_id(public_raw) != key_id:
        raise RuntimeError(f"Verification key registry entry {key_id} is invalid.")
    return public_raw


def verification_key_record(key_id: str) -> dict[str, str]:
    public_raw = public_key_for_id(key_id)
    return {
        "algorithm": "Ed25519", "key_id": key_id,
        "public_key": base64.urlsafe_b64encode(public_raw).decode().rstrip("="),
    }


def verification_key_catalog() -> list[dict[str, str]]:
    directory = _public_keys_dir()
    if not directory.exists():
        active_key_id()
    records = []
    for path in sorted(directory.glob("*.pub")):
        records.append(verification_key_record(path.stem))
    return records


def create_signing_key() -> Path:
    path = _key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    try:
        with path.open("xb") as key_file:
            key_file.write(raw)
    except FileExistsError as exc:
        raise RuntimeError(f"Signing key already exists at {path}; refusing to replace it.") from exc
    if os.name != "nt":
        path.chmod(0o600)
    return path


def _load_private_key() -> Ed25519PrivateKey:
    raw = _key_path().read_bytes()
    if len(raw) != 32:
        raise RuntimeError("Secura Ed25519 private key file must contain exactly 32 raw bytes.")
    return Ed25519PrivateKey.from_private_bytes(raw)


def active_key_id() -> str:
    public = _load_private_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    return _persist_public_key(public)


def active_public_key() -> str:
    public = _load_private_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    _persist_public_key(public)
    return base64.urlsafe_b64encode(public).decode().rstrip("=")


def sign_claims(canonical_claims: bytes) -> tuple[str, str]:
    private = _load_private_key()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    key_id = _persist_public_key(public)
    return key_id, base64.urlsafe_b64encode(private.sign(canonical_claims)).decode().rstrip("=")


def verify_claims(key_id: str, canonical_claims: bytes, signature: str) -> bool:
    try:
        public_raw = public_key_for_id(key_id)
    except (OSError, RuntimeError, ValueError):
        return False
    return verify_claims_with_public_key(key_id, canonical_claims, signature, public_raw)


def verify_claims_with_public_key(
    key_id: str, canonical_claims: bytes, signature: str, public_key_raw: bytes,
) -> bool:
    """Verify an exported claim using public material only, outside Secura's process."""
    if len(public_key_raw) != 32:
        return False
    if hashlib.sha256(public_key_raw).hexdigest()[:32] != key_id:
        return False
    try:
        padded = signature + "=" * (-len(signature) % 4)
        Ed25519PublicKey.from_public_bytes(public_key_raw).verify(base64.urlsafe_b64decode(padded), canonical_claims)
        return True
    except Exception:
        return False
