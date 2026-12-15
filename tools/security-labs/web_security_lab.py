#!/usr/bin/env python3
"""Synthetic local web-security lab (Python 3.9+ stdlib only).

Compares vulnerable vs. hardened implementations across three core web-security
boundaries in a strictly local, in-memory / temporary-directory educational sandbox:

1. SQLite query construction (`sqlite3` `:memory:`):
   - `lookup_user_vulnerable`: unsafe string interpolation (SQL injection)
   - `lookup_user_hardened`: parameterized `?` query binding
2. Session token integrity & verification (`hmac`, `hashlib`):
   - `issue_naive_token` / `verify_token_naive`: unsigned base64/JSON token
     susceptible to role tampering (`"user"` -> `"admin"`)
   - `issue_signed_token` / `verify_token_hardened`: HMAC-SHA256 authenticated
     token verified with `hmac.compare_digest` and expiration checks
3. File path lookup confinement (`pathlib`):
   - `resolve_doc_vulnerable`: naive `os.path.join` susceptible to traversal,
     absolute-path override, and symlink escapes
   - `resolve_doc_hardened`: canonical `.resolve(strict=False)` confined
     strictly inside the resolved root directory
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple, Union

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_TOKEN_VERSION = "v1"
_SHA256_DIGEST_BYTES = 32


class TokenVerificationError(ValueError):
    """Raised when a hardened session token fails integrity or expiry checks."""


class PathConfinementError(ValueError):
    """Raised when a requested path escapes or violates the root directory."""


# ---------------------------------------------------------------------------
# Pair 1: SQLite query construction (in-memory)
# ---------------------------------------------------------------------------


def create_in_memory_users_db() -> sqlite3.Connection:
    """Create a synthetic in-memory SQLite database populated with sample users."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL
        )
        """
    )
    conn.executemany(
        "INSERT INTO users (id, username, role) VALUES (?, ?, ?)",
        [
            (1, "alice", "user"),
            (2, "bob", "user"),
            (3, "admin", "admin"),
        ],
    )
    conn.commit()
    return conn


def lookup_user_vulnerable(
    conn: sqlite3.Connection,
    username: str,
) -> List[Tuple[int, str, str]]:
    """Vulnerable user lookup using unsafe SQL string interpolation.

    Susceptible to SQL injection payloads such as ``"' OR '1'='1"``.
    """
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    return list(conn.execute(query).fetchall())


def lookup_user_hardened(
    conn: sqlite3.Connection,
    username: str,
) -> List[Tuple[int, str, str]]:
    """Hardened user lookup using parameterized SQLite ``?`` binding."""
    if not isinstance(username, str) or "\x00" in username:
        raise ValueError("username must be a valid string without NUL bytes")
    cursor = conn.execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (username,),
    )
    return list(cursor.fetchall())


# ---------------------------------------------------------------------------
# Pair 2: Session token integrity & verification
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not _B64URL_RE.match(encoded):
        raise TokenVerificationError("Invalid base64url characters")
    if len(encoded) % 4 == 1:
        raise TokenVerificationError("Invalid base64url length")
    padded = encoded + ("=" * (-len(encoded) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # pragma: no cover - defensive guard
        raise TokenVerificationError("Malformed base64url payload") from exc
    if _b64url_encode(decoded) != encoded:
        raise TokenVerificationError("Non-canonical base64url encoding")
    return decoded


def issue_naive_token(
    subject: str,
    role: str = "user",
    exp: Optional[int] = None,
) -> str:
    """Issue an unsigned base64url-encoded JSON token (insecure demo helper)."""
    payload = {
        "sub": subject,
        "role": role,
        "exp": int(time.time()) + 300 if exp is None else int(exp),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return _b64url_encode(raw)


def verify_token_naive(token: str) -> Dict[str, Any]:
    """Vulnerable token verifier that trusts unsigned base64url JSON claims.

    Anyone can decode the token, alter ``"role": "user"`` to ``"role": "admin"``,
    re-encode it, and pass verification.
    """
    padded = token + ("=" * (-len(token) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Token payload must be a JSON object")
    return data


def issue_signed_token(
    subject: str,
    role: str,
    secret: bytes,
    *,
    ttl_seconds: int = 300,
    now: Optional[int] = None,
) -> str:
    """Issue an HMAC-SHA256 authenticated session token with issued/expiry timestamps."""
    if not isinstance(subject, str) or not subject:
        raise ValueError("subject must be a non-empty string")
    if not isinstance(role, str) or not role:
        raise ValueError("role must be a non-empty string")
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ValueError("secret must be non-empty bytes")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")

    issued_at = int(time.time()) if now is None else int(now)
    payload = {
        "sub": subject,
        "role": role,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signing_input = f"{_TOKEN_VERSION}.{payload_b64}".encode("ascii")
    signature = hmac.new(bytes(secret), signing_input, hashlib.sha256).digest()
    return f"{_TOKEN_VERSION}.{payload_b64}.{_b64url_encode(signature)}"


def verify_token_hardened(
    token: str,
    secret: bytes,
    *,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify an HMAC-SHA256 token using constant-time comparison and expiry checks."""
    if not isinstance(token, str) or not token:
        raise TokenVerificationError("Token must be a non-empty string")
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise TokenVerificationError("Verification secret must be non-empty bytes")

    parts = token.split(".")
    if len(parts) != 3:
        raise TokenVerificationError("Malformed token structure")
    version, payload_b64, sig_b64 = parts
    if version != _TOKEN_VERSION:
        raise TokenVerificationError("Unsupported token version")

    provided_sig = _b64url_decode(sig_b64)
    if len(provided_sig) != _SHA256_DIGEST_BYTES:
        raise TokenVerificationError("Invalid signature length")

    signing_input = f"{version}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(bytes(secret), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise TokenVerificationError("Invalid token signature")

    payload_bytes = _b64url_decode(payload_b64)
    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TokenVerificationError("Invalid token JSON payload") from exc

    if not isinstance(claims, dict):
        raise TokenVerificationError("Token claims must be a JSON object")

    subject = claims.get("sub")
    role = claims.get("role")
    iat = claims.get("iat")
    exp = claims.get("exp")

    if not isinstance(subject, str) or not subject:
        raise TokenVerificationError("Missing or invalid 'sub' claim")
    if not isinstance(role, str) or not role:
        raise TokenVerificationError("Missing or invalid 'role' claim")
    if isinstance(iat, bool) or not isinstance(iat, int):
        raise TokenVerificationError("Missing or invalid 'iat' claim")
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise TokenVerificationError("Missing or invalid 'exp' claim")
    if exp <= iat:
        raise TokenVerificationError("Invalid token lifetime bounds")

    current_time = int(time.time()) if now is None else int(now)
    if current_time >= exp:
        raise TokenVerificationError("Token has expired")

    return claims


# ---------------------------------------------------------------------------
# Pair 3: File path lookup confinement
# ---------------------------------------------------------------------------


def resolve_doc_vulnerable(root: Union[str, Path], rel_path: str) -> Path:
    """Vulnerable path resolver using naive ``os.path.join``.

    Susceptible to ``../`` directory traversal, absolute path override, and
    symlinks escaping ``root``.
    """
    return Path(os.path.join(str(root), rel_path))


def resolve_doc_hardened(root: Union[str, Path], rel_path: str) -> Path:
    """Hardened path resolver enforcing canonical confinement strictly inside ``root``.

    Rejects NUL bytes, empty paths, absolute paths, ``..`` traversal outside
    ``root``, and symlinks whose canonical target leaves ``root``.
    """
    if not isinstance(rel_path, str) or not rel_path:
        raise PathConfinementError("rel_path must be a non-empty string")
    if "\x00" in rel_path:
        raise PathConfinementError("rel_path must not contain NUL bytes")
    if rel_path.startswith(("/", "\\")) or Path(rel_path).is_absolute():
        raise PathConfinementError("Absolute paths are not permitted")

    root_resolved = Path(root).resolve(strict=False)
    candidate = (root_resolved / rel_path).resolve(strict=False)

    if candidate == root_resolved or not candidate.is_relative_to(root_resolved):
        raise PathConfinementError(
            f"Resolved path {candidate} escapes confined root {root_resolved}"
        )
    return candidate
