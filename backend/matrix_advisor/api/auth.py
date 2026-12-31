"""Single-administrator authentication with a signed session cookie."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import UTC, datetime

from fastapi import HTTPException, Request, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from ..config import SECRET_FIELDS
from ..i18n import Message, localize

COOKIE = "ma_session"
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
_HASH_PREFIX = "scrypt$"


def _serializer(request: Request) -> URLSafeTimedSerializer:
    secret = request.app.state.ctx.config.settings.server.session_secret
    return URLSafeTimedSerializer(secret, salt="matrix-advisor-session")


def check_password(request: Request, password: str) -> bool:
    expected = request.app.state.ctx.config.settings.server.admin_password
    if expected.startswith(_HASH_PREFIX):
        return _check_hash(password, expected)
    return bool(expected) and hmac.compare_digest(password.encode(), expected.encode())


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)


def _check_hash(password: str, stored: str) -> bool:
    try:
        salt, digest = (base64.b64decode(x, validate=True) for x in stored.removeprefix(_HASH_PREFIX).split("$"))
    except ValueError:
        return False
    return hmac.compare_digest(_scrypt(password, salt), digest)


def password_from_env() -> bool:
    return bool(os.environ.get(SECRET_FIELDS["server.admin_password"]))


def set_password(request: Request, password: str) -> None:
    """Store the hash of a new password. The generated one, now useless, is deleted from the data folder."""
    config = request.app.state.ctx.config
    salt = secrets.token_bytes(16)
    encoded = "$".join(base64.b64encode(x).decode() for x in (salt, _scrypt(password, salt)))
    config.save({"server": {"admin_password": _HASH_PREFIX + encoded}})
    config.path.with_name("initial-admin-password").unlink(missing_ok=True)


def _password_tag(request: Request) -> str:
    """Ties a session to the current password: changing it signs out every other session."""
    server = request.app.state.ctx.config.settings.server
    return hmac.new(server.session_secret.encode(), server.admin_password.encode(), hashlib.sha256).hexdigest()[:32]


def login(request: Request, response: Response) -> None:
    token = _serializer(request).dumps({"p": _password_tag(request)})
    hours = request.app.state.ctx.config.settings.server.session_hours
    response.set_cookie(
        COOKIE, token, max_age=hours * 3600, httponly=True, samesite="strict",
        secure=request.url.scheme == "https", path="/",
    )


def logout(response: Response) -> None:
    response.delete_cookie(COOKIE, path="/")


def current_user(request: Request) -> str | None:
    """User name of the administrator if the session is valid; it signs the decisions and the audit log."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    hours = request.app.state.ctx.config.settings.server.session_hours
    try:
        data = _serializer(request).loads(token, max_age=hours * 3600)
    except (BadSignature, SignatureExpired):
        return None
    if not hmac.compare_digest(str(data.get("p", "")), _password_tag(request)):
        return None
    return request.app.state.ctx.profile.username


def session_age_s(request: Request) -> float:
    """Seconds since the sign-in behind the current session (to be used after ``require_user``)."""
    try:
        _, signed_at = _serializer(request).loads(request.cookies.get(COOKIE, ""), return_timestamp=True)
    except BadSignature:
        return float("inf")
    return (datetime.now(UTC) - signed_at).total_seconds()


def lang(request: Request) -> str:
    """Language of user-facing messages: the global setting ``ui.language``."""
    return request.app.state.ctx.config.settings.ui.language


def require_user(request: Request) -> str:
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail=localize(Message("auth_required"), lang(request)))
    return user
