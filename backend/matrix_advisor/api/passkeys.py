"""WebAuthn ceremonies (passkeys): options for the browser and verification of its answers.

The relying party is the host the browser uses: passkeys work over HTTPS with a DNS name, or on
localhost, never on an IP address (WebAuthn rule). User verification (biometrics or PIN) is required,
since a passkey replaces the password.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time

import webauthn
from fastapi import Request
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from ..i18n import Message
from ..profile import ProfileStore

RP_NAME = "Matrix Advisor"
CHALLENGE_TTL_S = 300
MAX_CHALLENGES = 1000
# What decoding a credential that no browser would send can raise.
_MALFORMED = (AttributeError, KeyError, TypeError, ValueError)


class PasskeyError(Exception):
    pass


class Challenges:
    """Challenges issued and not answered yet. Each one is accepted once, for a few minutes."""

    def __init__(self):
        self._lock = threading.Lock()
        self._issued: dict[bytes, float] = {}

    def add(self, challenge: bytes) -> None:
        now = time.monotonic()
        with self._lock:
            self._issued = {c: t for c, t in self._issued.items() if t > now}
            while len(self._issued) >= MAX_CHALLENGES:
                self._issued.pop(next(iter(self._issued)))
            self._issued[challenge] = now + CHALLENGE_TTL_S

    def take(self, credential: dict) -> bytes:
        """The issued challenge that ``credential`` answers; it cannot be used again."""
        try:
            data = json.loads(base64url_to_bytes(credential["response"]["clientDataJSON"]))
            challenge = base64url_to_bytes(data["challenge"])
        except _MALFORMED as e:
            raise PasskeyError(Message("passkey_refused")) from e
        with self._lock:
            expires = self._issued.pop(challenge, 0.0)
        if expires <= time.monotonic():
            raise PasskeyError(Message("passkey_expired"))
        return challenge


class Passkeys:
    def __init__(self, profile: ProfileStore):
        self.profile = profile
        # Separate sets: an answer to a sign-in request can never register a passkey.
        self._registrations = Challenges()
        self._logins = Challenges()

    @staticmethod
    def site(request: Request) -> tuple[str, str]:
        """(host, origin) of the page, or PasskeyError where browsers do not allow passkeys."""
        host = request.url.hostname or ""
        try:
            ipaddress.ip_address(host)
            raise PasskeyError(Message("passkey_needs_name"))
        except ValueError:
            pass
        local = host == "localhost" or host.endswith(".localhost")
        if request.url.scheme != "https" and not local:
            raise PasskeyError(Message("passkey_needs_https"))
        return host, f"{request.url.scheme}://{request.url.netloc}"

    def available(self, request: Request) -> bool:
        """True if a passkey can be used to sign in from this page."""
        try:
            host, _ = self.site(request)
        except PasskeyError:
            return False
        return bool(self.profile.passkeys(host))

    def _descriptors(self, host: str) -> list[PublicKeyCredentialDescriptor]:
        return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(p["id"])) for p in self.profile.passkeys(host)]

    def registration_options(self, request: Request) -> dict:
        host, _ = self.site(request)
        options = webauthn.generate_registration_options(
            rp_id=host, rp_name=RP_NAME, user_id=self.profile.user_handle(), user_name=self.profile.username,
            user_display_name=self.profile.username, exclude_credentials=self._descriptors(host),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED))
        self._registrations.add(options.challenge)
        return json.loads(webauthn.options_to_json(options))

    def register(self, request: Request, name: str, credential: dict) -> dict:
        host, origin = self.site(request)
        challenge = self._registrations.take(credential)
        try:
            v = webauthn.verify_registration_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=host, expected_origin=origin,
                require_user_verification=True)
        except (WebAuthnException, *_MALFORMED) as e:
            raise PasskeyError(Message("passkey_refused")) from e
        return self.profile.add_passkey(
            cid=bytes_to_base64url(v.credential_id), name=name, host=host, sign_count=v.sign_count,
            public_key=bytes_to_base64url(v.credential_public_key), synced=v.credential_backed_up)

    def login_options(self, request: Request) -> dict:
        # No list of credentials: this endpoint is public, and the browser finds its own passkeys.
        host, _ = self.site(request)
        options = webauthn.generate_authentication_options(
            rp_id=host, user_verification=UserVerificationRequirement.REQUIRED)
        self._logins.add(options.challenge)
        return json.loads(webauthn.options_to_json(options))

    def login(self, request: Request, credential: dict) -> dict:
        """Verify a sign-in and return the passkey used."""
        host, origin = self.site(request)
        challenge = self._logins.take(credential)
        key = next((p for p in self.profile.passkeys(host) if p["id"] == credential.get("id")), None)
        if key is None:
            raise PasskeyError(Message("passkey_unknown"))
        try:
            v = webauthn.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=host, expected_origin=origin,
                credential_public_key=base64url_to_bytes(key["public_key"]),
                credential_current_sign_count=key["sign_count"], require_user_verification=True)
        except (WebAuthnException, *_MALFORMED) as e:
            raise PasskeyError(Message("passkey_refused")) from e
        self.profile.passkey_used(key["id"], v.new_sign_count)
        return key
