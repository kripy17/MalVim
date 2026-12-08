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
from fastapi import Depends, HTTPException, Request, WebSocket, status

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


def _is_auth_bypass_active() -> bool:
    """Return True when authentication is explicitly disabled or test bypass is active."""
    return not settings.AUTH_ENABLED or os.environ.get("MALVIM_TEST_AUTH_BYPASS") == "1"


def _resolve_api_key_user(api_key: str) -> User | None:
    """Validate an X-API-Key against configured static keys and managed RBAC stores."""
    if api_key == settings.ADMIN_API_KEY:
        return User(user_id="admin_api_user", role="admin", token_type="api_key")
    if api_key == settings.ANALYST_API_KEY:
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
    return None


def _resolve_jwt_user(token: str) -> User:
    """Decode a signed JWT token and construct a User context."""
    payload = decode_access_token(token.strip())
    user_id = str(payload.get("sub") or payload.get("user_id") or "jwt_user")
    role = str(payload.get("role", "analyst"))
    return User(user_id=user_id, role=role, token_type="bearer")


async def get_current_user(request: Request) -> User:
    """FastAPI dependency resolving authenticated user from API Key or Bearer Token.

    Order of evaluation:
    1. Reject API keys passed in URL query strings (`?api_key=` / `?x-api-key=`).
    2. X-API-Key header against ADMIN_API_KEY, ANALYST_API_KEY, and managed keys.
    3. Authorization: Bearer <token> header verifying signed JWT.
    4. `?token=<jwt>` ONLY on safe read-only streaming/media GET routes (`/events`, `/screenshot`, `/report.html`).
    5. Signed `openware_access_token` HttpOnly cookie (set by `/api/v1/system/token`).
    6. Fallback test bypass if AUTH_ENABLED is False or MALVIM_TEST_AUTH_BYPASS is set.
    """
    # 1. Never accept API keys in query strings (prevents URL leakage in logs/referrer)
    if request.query_params.get("api_key") is not None or request.query_params.get("x-api-key") is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API keys must not be passed in URL query parameters; use X-API-Key header",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # 2. Check X-API-Key header
    api_key = request.headers.get("X-API-Key")
    if api_key:
        resolved = _resolve_api_key_user(api_key)
        if resolved:
            return resolved
        if _is_auth_bypass_active():
            return User(user_id="test_admin", role="admin", token_type="bypass")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API Key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # 3. Check Authorization Bearer Token
    auth_header = request.headers.get("Authorization")
    if auth_header:
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            try:
                return _resolve_jwt_user(token)
            except (jwt.PyJWTError, ValueError) as err:
                logger.warning("JWT verification failed: %s", err)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired token",
                    headers={"WWW-Authenticate": "Bearer"},
                )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header format. Expected 'Bearer <token>'",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 4. Safe read-only query ?token=<jwt> ONLY for EventSource SSE / image / standalone HTML preview
    query_token = request.query_params.get("token")
    if query_token is not None:
        safe_stream_paths = ("/events", "/screenshot", "/report.html")
        if request.method != "GET" or not request.url.path.endswith(safe_stream_paths):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Query token is restricted to read-only streaming/media endpoints",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return _resolve_jwt_user(query_token)
        except (jwt.PyJWTError, ValueError) as err:
            logger.warning("Query JWT verification failed: %s", err)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired stream token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # 5. Check HttpOnly browser cookie JWT (for EventSource, img/src, direct downloads after login)
    cookie_token = request.cookies.get("openware_access_token")
    if cookie_token:
        try:
            return _resolve_jwt_user(cookie_token)
        except (jwt.PyJWTError, ValueError) as err:
            logger.warning("Cookie JWT verification failed: %s", err)
            if not _is_auth_bypass_active():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired session cookie",
                    headers={"WWW-Authenticate": "Bearer"},
                )

    # 6. Fallback test bypass when authentication is disabled or running under test fixtures
    if _is_auth_bypass_active():
        return User(user_id="test_admin", role="admin", token_type="bypass")

    # 7. No credentials provided and auth is strictly enforced
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication credentials required",
        headers={"WWW-Authenticate": "ApiKey, Bearer"},
    )


async def authenticate_websocket(websocket: WebSocket) -> User | None:
    """Authenticate WebSocket upgrade from cookie, X-API-Key, Bearer header, or ?token=<jwt>.

    Explicitly rejects `?api_key=` / `?x-api-key=` query leaks. Returns None when
    authentication fails and AUTH_ENABLED=true without test bypass.
    """
    if (
        websocket.query_params.get("api_key") is not None
        or websocket.query_params.get("x-api-key") is not None
    ):
        return None

    api_key = websocket.headers.get("X-API-Key")
    if api_key:
        resolved = _resolve_api_key_user(api_key)
        if resolved:
            return resolved
        return User(user_id="test_admin", role="admin", token_type="bypass") if _is_auth_bypass_active() else None

    auth_header = websocket.headers.get("Authorization")
    if auth_header:
        if not auth_header.startswith("Bearer "):
            return None
        try:
            return _resolve_jwt_user(auth_header[7:])
        except (jwt.PyJWTError, ValueError):
            return None

    query_token = websocket.query_params.get("token")
    if query_token is not None:
        try:
            return _resolve_jwt_user(query_token)
        except (jwt.PyJWTError, ValueError):
            return None

    cookie_token = websocket.cookies.get("openware_access_token")
    if cookie_token:
        try:
            return _resolve_jwt_user(cookie_token)
        except (jwt.PyJWTError, ValueError):
            if not _is_auth_bypass_active():
                return None

    if _is_auth_bypass_active():
        return User(user_id="test_admin", role="admin", token_type="bypass")

    return None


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
