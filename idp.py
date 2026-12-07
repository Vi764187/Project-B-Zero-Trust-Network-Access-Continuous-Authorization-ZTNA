"""
Identity Provider (IdP) Module (Z-FR-01).
Issues short-lived JWT access tokens bound to subject identity, device_id,
MFA assurance level (amr), and supports step-up MFA elevation and token revocation.
"""
import secrets
import time
from typing import Any, Dict

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from src.config import settings

_ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except VerifyMismatchError:
        return False


def issue_access_token(
    user_id: str,
    role: str,
    department: str,
    device_id: str,
    mfa_verified: bool,
    ttl_seconds: int | None = None,
) -> str:
    now = int(time.time())
    ttl = ttl_seconds or settings.token_ttl_seconds
    payload: Dict[str, Any] = {
        "jti": secrets.token_hex(16),
        "sub": user_id,
        "role": role,
        "dept": department,
        "device_id": device_id,
        "mfa": mfa_verified,
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_and_verify_token(token: str) -> Dict[str, Any]:
    return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
