"""MalVim SOC Analyst Authentication & Role-Based Access Control (RBAC).

Supports dual-mode authentication:
1. API Keys (X-API-Key header) for automated SOAR/SIEM playbooks & CLI pipelines.
2. JWT Bearer Tokens (Authorization: Bearer <token>) for interactive web users.
3. Role-Based Access Control (Analyst vs Administrator privileges).
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status

from .config import settings

logger = logging.getLogger("malvim.core.auth")


@dataclass
class User:
    """Authenticated user context with assigned RBAC role."""

    user_id: str
    role: str  # "admin" or "analyst"
    token_type: str = "api_key"  # "api_key", "bearer", or "bypass"

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_analyst(self) -> bool:
        return self.role in ("analyst", "admin")


def create_access_token(
    user_id: str,
    role: str = "analyst",
    expires_delta: timedelta | None = None,
) -> str:
    """Generate a signed HMAC-SHA256 JWT access token."""
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(hours=settings.JWT_EXPIRATION_HOURS)
    )
    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and cryptographically verify a JWT access token."""
    return jwt.decode(
        token,
        settings.JWT_SECRET,
        algorithms=[settings.JWT_ALGORITHM],
    )


async def get_current_user(request: Request) -> User:
    """FastAPI dependency resolving authenticated user from API Key or Bearer Token.

    Order of evaluation:
    1. X-API-Key header against ADMIN_API_KEY and ANALYST_API_KEY.
    2. Authorization: Bearer <token> header verifying signed JWT.
    3. Fallback test bypass if AUTH_ENABLED is False or MALVIM_TEST_AUTH_BYPASS is set.
    """
    # 1. Check API Key
    api_key = request.headers.get("X-API-Key")
    if api_key:
        if api_key == settings.ADMIN_API_KEY:
            return User(user_id="admin_api_user", role="admin", token_type="api_key")
        elif api_key == settings.ANALYST_API_KEY:
            return User(user_id="analyst_api_user", role="analyst", token_type="api_key")
        
        try:
            from ..auth.rbac import global_api_key_manager
            from ..db.multitenancy import global_multitenant_manager
            record = global_api_key_manager.validate_key(api_key) or global_multitenant_manager.validate_key(api_key)
            if record:
                role_str = record.role.value if hasattr(record.role, "value") else str(record.role)
                return User(user_id=record.key_id, role=role_str, token_type="api_key")
        except Exception:
            pass

        if not settings.AUTH_ENABLED or os.environ.get("MALVIM_TEST_AUTH_BYPASS") == "1":
            return User(user_id="test_admin", role="admin", token_type="bypass")

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API Key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # 2. Check Bearer Token
    auth_header = request.headers.get("Authorization")
    if auth_header:
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            try:
                payload = decode_access_token(token)
                user_id = str(payload.get("sub") or payload.get("user_id") or "jwt_user")
                role = str(payload.get("role", "analyst"))
                return User(user_id=user_id, role=role, token_type="bearer")
            except (jwt.PyJWTError, ValueError) as err:
                logger.warning("JWT verification failed: %s", err)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired token",
                    headers={"WWW-Authenticate": "Bearer"},
                )
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authorization header format. Expected 'Bearer <token>'",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # 3. Fallback test bypass when authentication is disabled or running under test fixtures
    if not settings.AUTH_ENABLED or os.environ.get("MALVIM_TEST_AUTH_BYPASS") == "1":
        return User(user_id="test_admin", role="admin", token_type="bypass")

    # 4. No credentials provided and auth is strictly enforced
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication credentials required",
        headers={"WWW-Authenticate": "ApiKey, Bearer"},
    )


async def require_admin(user: User = Depends(get_current_user)) -> User:
    """FastAPI dependency enforcing administrator role privileges."""
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required",
        )
    return user


async def require_analyst(user: User = Depends(get_current_user)) -> User:
    """FastAPI dependency enforcing analyst (or admin) role privileges."""
    if not user.is_analyst:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst privileges required",
        )
    return user
