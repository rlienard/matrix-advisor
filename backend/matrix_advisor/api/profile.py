"""REST API of the user menu: profile, picture, password and passkeys of the administrator."""

from __future__ import annotations

import base64
import binascii
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from ..i18n import Message, localize
from ..profile import ProfileError, image_type
from . import auth
from .passkeys import PasskeyError

router = APIRouter(prefix="/api")

SETUP_SIGN_IN_S = 15 * 60


def _fail(request: Request, status: int, error: Exception | Message) -> HTTPException:
    return HTTPException(status, localize(error, auth.lang(request)))


def _confirm_password(request: Request, password: str) -> None:
    # 403, not 401: the session is valid, the UI must not go back to the login page.
    if not auth.check_password(request, password):
        time.sleep(1)
        raise _fail(request, 403, Message("wrong_password"))


def _view(request: Request) -> dict:
    p = request.app.state.ctx.profile
    return {
        "username": p.username, "email": p.email, "picture": p.picture,
        "password_from_env": auth.password_from_env(), "password_min_length": auth.MIN_PASSWORD_LENGTH,
        "passkeys": [{k: x[k] for k in ("id", "name", "host", "synced", "created_at", "last_used_at")}
                     for x in p.passkeys()],
    }


@router.get("/profile")
def get_profile(request: Request, _: str = Depends(auth.require_user)):
    return _view(request)


class ProfileBody(BaseModel):
    username: str
    email: str = ""


@router.put("/profile")
def put_profile(body: ProfileBody, request: Request, user: str = Depends(auth.require_user)):
    c = request.app.state.ctx
    email = c.profile.email
    try:
        c.profile.update(body.username, body.email)
    except ProfileError as e:
        raise _fail(request, 422, e) from e
    # Under the former name; the address itself stays out of the audit log, which can be exported.
    c.store.audit(user, "profile", {"username": c.profile.username, "email_changed": email != c.profile.email})
    return _view(request)


@router.post("/setup/done")
def setup_done(request: Request, user: str = Depends(auth.require_user)):
    """The setup wizard was completed or skipped: it no longer opens by itself."""
    c = request.app.state.ctx
    if c.profile.setup_pending:
        c.profile.finish_setup()
        c.store.audit(user, "setup_done", {})
    return {"ok": True}


# ---------------------------------------------------------------- picture
class PictureBody(BaseModel):
    data: str


@router.get("/profile/picture")
def get_picture(request: Request, _: str = Depends(auth.require_user)):
    p = request.app.state.ctx.profile
    if not p.picture:
        raise HTTPException(404)
    data = p.picture_path.read_bytes()
    return Response(data, media_type=image_type(data) or "application/octet-stream",
                    headers={"Cache-Control": "private, max-age=86400", "X-Content-Type-Options": "nosniff"})


@router.put("/profile/picture")
def put_picture(body: PictureBody, request: Request, user: str = Depends(auth.require_user)):
    c = request.app.state.ctx
    try:
        data = base64.b64decode(body.data, validate=True)
    except (binascii.Error, ValueError):
        data = b""
    try:
        c.profile.set_picture(data)
    except ProfileError as e:
        raise _fail(request, 422, e) from e
    c.store.audit(user, "profile_picture", {"status": "changed"})
    return _view(request)


@router.delete("/profile/picture")
def delete_picture(request: Request, user: str = Depends(auth.require_user)):
    c = request.app.state.ctx
    c.profile.remove_picture()
    c.store.audit(user, "profile_picture", {"status": "removed"})
    return _view(request)


# ---------------------------------------------------------------- password
class PasswordBody(BaseModel):
    current: str
    new: str


@router.post("/profile/password")
def change_password(body: PasswordBody, request: Request, response: Response, user: str = Depends(auth.require_user)):
    if auth.password_from_env():
        raise _fail(request, 409, Message("password_from_env"))
    _confirm_password(request, body.current)
    if not auth.MIN_PASSWORD_LENGTH <= len(body.new) <= auth.MAX_PASSWORD_LENGTH:
        raise _fail(request, 422, Message("password_length", min=auth.MIN_PASSWORD_LENGTH, max=auth.MAX_PASSWORD_LENGTH))
    auth.set_password(request, body.new)
    auth.login(request, response)  # the change signs every session out: keep this one
    request.app.state.ctx.store.audit(user, "password_change", {})
    return {"ok": True}


# ---------------------------------------------------------------- passkeys
class PasskeyOptionsBody(BaseModel):
    password: str = ""


def _just_signed_in_for_setup(request: Request) -> bool:
    """First passkey, created in the setup wizard right after typing the password: not asked for again."""
    p = request.app.state.ctx.profile
    return p.setup_pending and not p.passkeys() and auth.session_age_s(request) <= SETUP_SIGN_IN_S


class PasskeyBody(BaseModel):
    name: str
    credential: dict


@router.post("/profile/passkeys/options")
def passkey_options(body: PasskeyOptionsBody, request: Request, _: str = Depends(auth.require_user)):
    # A passkey is a lasting way in: an open session alone must not be enough to add one.
    if body.password or not _just_signed_in_for_setup(request):
        if not body.password:
            raise _fail(request, 403, Message("password_needed"))
        _confirm_password(request, body.password)
    try:
        return request.app.state.passkeys.registration_options(request)
    except PasskeyError as e:
        raise _fail(request, 400, e) from e


@router.post("/profile/passkeys")
def add_passkey(body: PasskeyBody, request: Request, user: str = Depends(auth.require_user)):
    try:
        key = request.app.state.passkeys.register(request, body.name, body.credential)
    except (PasskeyError, ProfileError) as e:
        raise _fail(request, 400, e) from e
    request.app.state.ctx.store.audit(user, "passkey_add", {"name": key["name"], "host": key["host"]})
    return _view(request)


@router.delete("/profile/passkeys/{cid}")
def remove_passkey(cid: str, request: Request, user: str = Depends(auth.require_user)):
    c = request.app.state.ctx
    key = c.profile.remove_passkey(cid)
    if not key:
        raise _fail(request, 404, Message("passkey_unknown"))
    c.store.audit(user, "passkey_remove", {"name": key["name"], "host": key["host"]})
    return _view(request)


# ---------------------------------------------------------------- sign-in with a passkey (public)
class PasskeyLoginBody(BaseModel):
    credential: dict


@router.post("/auth/passkey/options")
def passkey_login_options(request: Request):
    try:
        return request.app.state.passkeys.login_options(request)
    except PasskeyError as e:
        raise _fail(request, 400, e) from e


@router.post("/auth/passkey")
def passkey_login(body: PasskeyLoginBody, request: Request, response: Response):
    try:
        request.app.state.passkeys.login(request, body.credential)
    except PasskeyError as e:
        time.sleep(1)
        raise _fail(request, 401, e) from e
    auth.login(request, response)
    return {"user": request.app.state.ctx.profile.username}
