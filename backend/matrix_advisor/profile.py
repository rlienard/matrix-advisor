"""Profile of the administrator account: user name, e-mail, picture and passkeys.

Stored in ``profile.json`` (mode 0600) and ``profile-picture`` next to config.yaml. The password is not
here: it stays with the other secrets (config.py). Passkeys are public keys, not secrets.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import threading
from copy import deepcopy
from pathlib import Path

from .i18n import Message
from .store import utcnow

log = logging.getLogger(__name__)

DEFAULT_USERNAME = "admin"
RESERVED_USERNAMES = {"system"}  # actor of the automatic entries in the audit log
MAX_PICTURE_BYTES = 512 * 1024
_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


class ProfileError(ValueError):
    pass


def image_type(data: bytes) -> str | None:
    """Media type from the content. Only bitmap formats: an SVG can carry scripts."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


class ProfileStore:
    def __init__(self, directory: Path):
        self.path = Path(directory) / "profile.json"
        self.picture_path = self.path.with_name("profile-picture")
        self._lock = threading.RLock()
        self._data = {"username": DEFAULT_USERNAME, "email": "", "picture": None, "user_handle": "",
                      "passkeys": [], "setup": None, **self._read()}

    def _read(self) -> dict:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text())
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        aside = self.path.with_name("profile.json.invalid")
        log.error("%s is unreadable: kept as %s, starting with a default profile", self.path, aside)
        self.path.replace(aside)
        return {}

    def _write(self, path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        tmp.replace(path)

    def _save(self, **changes) -> None:
        data = {**self._data, **changes}
        self._write(self.path, json.dumps(data, ensure_ascii=False, indent=2).encode())
        self._data = data

    # ------------------------------------------------------------ identity
    @property
    def username(self) -> str:
        return self._data["username"]

    @property
    def email(self) -> str:
        return self._data["email"]

    def update(self, username: str, email: str) -> None:
        username, email = username.strip(), email.strip()
        if not username or len(username) > 64 or not username.isprintable() or username.lower() in RESERVED_USERNAMES:
            raise ProfileError(Message("profile_username_invalid"))
        if email and (len(email) > 254 or not _EMAIL_RE.fullmatch(email)):
            raise ProfileError(Message("profile_email_invalid"))
        with self._lock:
            self._save(username=username, email=email)

    # ------------------------------------------------------------ first-run setup
    def init_setup(self, first_run: bool) -> None:
        """Decide once whether the setup wizard opens by itself: not on an installation already in use."""
        with self._lock:
            if self._data["setup"] is None:
                self._save(setup="pending" if first_run else "done")

    @property
    def setup_pending(self) -> bool:
        return self._data["setup"] == "pending"

    def finish_setup(self) -> None:
        with self._lock:
            self._save(setup="done")

    # ------------------------------------------------------------ picture
    @property
    def picture(self) -> str | None:
        """Version of the picture (changes at every upload), None without a picture."""
        return self._data["picture"] if self.picture_path.exists() else None

    def set_picture(self, data: bytes) -> None:
        if len(data) > MAX_PICTURE_BYTES or not image_type(data):
            raise ProfileError(Message("profile_picture_invalid", kb=MAX_PICTURE_BYTES // 1024))
        with self._lock:
            self._write(self.picture_path, data)
            self._save(picture=secrets.token_hex(4))

    def remove_picture(self) -> None:
        with self._lock:
            self._save(picture=None)
            self.picture_path.unlink(missing_ok=True)

    # ------------------------------------------------------------ passkeys
    def user_handle(self) -> bytes:
        """Random WebAuthn user id: it must not reveal the user name."""
        with self._lock:
            if not self._data["user_handle"]:
                self._save(user_handle=secrets.token_hex(32))
            return bytes.fromhex(self._data["user_handle"])

    def passkeys(self, host: str | None = None) -> list[dict]:
        """Registered passkeys, or only those of ``host``: a browser offers a passkey to its own site only."""
        with self._lock:
            return deepcopy([p for p in self._data["passkeys"] if host is None or p["host"] == host])

    def add_passkey(self, *, cid: str, name: str, host: str, public_key: str, sign_count: int, synced: bool) -> dict:
        name = name.strip()
        if not name or len(name) > 64 or not name.isprintable():
            raise ProfileError(Message("passkey_name_invalid"))
        key = {"id": cid, "name": name, "host": host, "public_key": public_key, "sign_count": sign_count,
               "synced": synced, "created_at": utcnow().isoformat(), "last_used_at": None}
        with self._lock:
            if any(p["id"] == cid for p in self._data["passkeys"]):
                raise ProfileError(Message("passkey_exists"))
            self._save(passkeys=[*self._data["passkeys"], key])
        return key

    def passkey_used(self, cid: str, sign_count: int) -> None:
        with self._lock:
            self._save(passkeys=[
                {**p, "sign_count": sign_count, "last_used_at": utcnow().isoformat()} if p["id"] == cid else p
                for p in self._data["passkeys"]])

    def remove_passkey(self, cid: str) -> dict | None:
        with self._lock:
            found = next((p for p in self._data["passkeys"] if p["id"] == cid), None)
            if found:
                self._save(passkeys=[p for p in self._data["passkeys"] if p["id"] != cid])
            return found
