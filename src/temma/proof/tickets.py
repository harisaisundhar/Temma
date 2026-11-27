"""Ed25519 certificates and one signed ticket per tool call.

A ticket is `{cert_hash, step_id, tool, args_hash, exp}`. The proxy reads it from the
call's MCP `_meta` (`temma_ticket`). Verification uses the public key from `temma keygen`.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from temma.policy.ir import Certificate


def keygen(path: str | Path) -> Path:
    dest = Path(path)
    key = Ed25519PrivateKey.generate()
    dest.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    dest.chmod(0o600)
    pub = dest.with_suffix(".pub")
    pub.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return dest


def _private(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("expected an Ed25519 private key")
    return key


def _public(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("expected an Ed25519 public key")
    return key


def _token(payload: bytes, signature: bytes) -> str:
    return base64.b64encode(payload).decode() + "." + base64.b64encode(signature).decode()


def _open(token: str, pub: str | Path) -> bytes | None:
    try:
        body, sig = token.split(".", 1)
        payload, signature = base64.b64decode(body), base64.b64decode(sig)
        _public(pub).verify(signature, payload)
    except Exception:
        return None
    return payload


def sign_certificate(cert: Certificate, key_path: str | Path) -> Certificate:
    body = cert.model_copy(update={"signature": ""})
    payload = body.model_dump_json().encode()
    signature = _private(key_path).sign(payload)
    return body.model_copy(update={"signature": base64.b64encode(signature).decode()})


def verify_certificate(cert: Certificate, pub_path: str | Path) -> bool:
    if not cert.signature:
        return False
    body = cert.model_copy(update={"signature": ""})
    try:
        _public(pub_path).verify(base64.b64decode(cert.signature), body.model_dump_json().encode())
    except Exception:
        return False
    return True


def make_ticket(key_path: str | Path, *, cert_hash: str, step_id: str, tool: str, args_hash: str, exp: float) -> str:
    payload = json.dumps(
        {"cert_hash": cert_hash, "step_id": step_id, "tool": tool, "args_hash": args_hash, "exp": exp},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return _token(payload, _private(key_path).sign(payload))


def check_ticket(
    pub_path: str | Path,
    token: str,
    *,
    cert_hash: str,
    tool: str,
    args_hash: str,
    now: float | None = None,
) -> str:
    """`ok`, `tampered`, `expired`, or `missing`."""
    if not token:
        return "missing"
    raw = _open(token, pub_path)
    if raw is None:
        return "tampered"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return "tampered"
    if data.get("cert_hash") != cert_hash or data.get("tool") != tool or data.get("args_hash") != args_hash:
        return "tampered"
    if float(data.get("exp", 0)) < (time.time() if now is None else now):
        return "expired"
    return "ok"
