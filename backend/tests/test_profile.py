"""User menu: profile, picture, password change and passkeys (with a software authenticator)."""

import base64
import hashlib
import json
import stat

import cbor2
import pytest
import yaml
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from matrix_advisor.api import passkeys as passkeys_mod
from matrix_advisor.api import profile as profile_api
from matrix_advisor.main import build_context, create_app
from matrix_advisor.ops import Backups
from matrix_advisor.profile import ProfileStore

PASSWORD = "initial-password"
NEW_PASSWORD = "a much longer one"
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32


@pytest.fixture(autouse=True)
def _no_delay(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.delenv("MA_ADMIN_PASSWORD", raising=False)


@pytest.fixture()
def app(tmp_path):
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({
        "ui": {"language": "en"},
        "collector": {"input_file": str(tmp_path / "none.ndjson"), "parquet_dir": str(tmp_path / "pq")},
        "server": {"admin_password": PASSWORD},
    }))
    return create_app(build_context(str(tmp_path / "config.yaml"), ":memory:"), start_workers=False)


def _client(app, url="https://ma.test", password=PASSWORD):
    c = TestClient(app, base_url=url)
    if password:
        assert c.post("/api/auth/login", json={"password": password}).status_code == 200
    return c


def _audit(c, action):
    return [a for a in c.get("/api/audit").json() if a["action"] == action]


# ---------------------------------------------------------------- identity and picture
def test_username_signs_the_audit_log(app, tmp_path):
    c = _client(app)
    r = c.put("/api/profile", json={"username": " Raphaël ", "email": "r@example.com"}).json()
    assert (r["username"], r["email"]) == ("Raphaël", "r@example.com")
    assert c.get("/api/auth/me").json()["user"] == "Raphaël"
    c.put("/api/profile", json={"username": "Raphaël", "email": ""})
    last, first = _audit(c, "profile")
    assert (first["actor"], last["actor"]) == ("admin", "Raphaël")
    assert "example.com" not in json.dumps(c.get("/api/audit").json())
    assert stat.S_IMODE((tmp_path / "profile.json").stat().st_mode) == 0o600
    assert ProfileStore(tmp_path).username == "Raphaël"  # survives a restart


@pytest.mark.parametrize("body", [
    {"username": " "}, {"username": "x" * 65}, {"username": "a\nb"}, {"username": "System"},
    {"username": "ok", "email": "not-an-address"}, {"username": "ok", "email": "a b@example.com"},
])
def test_invalid_profile_is_refused(app, body):
    c = _client(app)
    assert c.put("/api/profile", json=body).status_code == 422
    assert c.get("/api/profile").json()["username"] == "admin"


def test_picture(app):
    c = _client(app)
    assert c.get("/api/profile/picture").status_code == 404
    first = c.put("/api/profile/picture", json={"data": base64.b64encode(PNG).decode()}).json()["picture"]
    r = c.get("/api/profile/picture")
    assert r.content == PNG and r.headers["content-type"] == "image/png"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert _client(app, password=None).get("/api/profile/picture").status_code == 401
    for bad in (b"<svg onload='alert(1)'/>", PNG + b"\0" * 600_000, b""):
        assert c.put("/api/profile/picture", json={"data": base64.b64encode(bad).decode()}).status_code == 422
    assert c.put("/api/profile/picture", json={"data": "%%%"}).status_code == 422
    assert c.get("/api/auth/me").json()["picture"] == first
    assert c.delete("/api/profile/picture").json()["picture"] is None
    assert c.get("/api/profile/picture").status_code == 404


def test_everything_needs_a_session(app):
    c = _client(app, password=None)
    for method, path in [("GET", ""), ("PUT", ""), ("PUT", "/picture"), ("DELETE", "/picture"), ("POST", "/password"),
                         ("POST", "/passkeys/options"), ("POST", "/passkeys"), ("DELETE", "/passkeys/x")]:
        body = {"username": "x", "data": "", "current": PASSWORD, "new": NEW_PASSWORD, "password": PASSWORD,
                "name": "x", "credential": {}}
        assert c.request(method, "/api/profile" + path, json=body).status_code == 401, path


def test_unreadable_profile_is_kept_aside(tmp_path):
    (tmp_path / "profile.json").write_text("{broken")
    store = ProfileStore(tmp_path)
    store.update("someone", "")
    assert (tmp_path / "profile.json.invalid").read_text() == "{broken"


def test_backup_includes_the_profile(app, tmp_path):
    c = _client(app)
    c.put("/api/profile", json={"username": "someone"})
    c.put("/api/profile/picture", json={"data": base64.b64encode(PNG).decode()})
    ctx = app.state.ctx
    ctx.store.path, ctx.store.backup = str(tmp_path / "x.duckdb"), lambda target: None  # database copy: test_ops
    folder = Backups(ctx, tmp_path / "backups", hours=24, keep=1).run_once()
    assert {"profile.json", "profile-picture", "config.yaml"} <= {f.name for f in folder.iterdir()}


# ---------------------------------------------------------------- password
def test_password_change(app, tmp_path):
    (tmp_path / "initial-admin-password").write_text(PASSWORD)
    c, other = _client(app), _client(app)
    r = c.post("/api/profile/password", json={"current": "wrong", "new": NEW_PASSWORD})
    assert r.status_code == 403 and r.json()["detail"] == "Incorrect password."
    assert c.post("/api/profile/password", json={"current": PASSWORD, "new": "short"}).status_code == 422
    assert other.get("/api/profile").status_code == 200

    assert c.post("/api/profile/password", json={"current": PASSWORD, "new": NEW_PASSWORD}).status_code == 200
    assert c.get("/api/profile").status_code == 200  # this session goes on
    assert other.get("/api/profile").status_code == 401  # the others are signed out
    assert not (tmp_path / "initial-admin-password").exists()
    stored = (tmp_path / "config.yaml").read_text() + (tmp_path / "secrets.json").read_text()
    assert NEW_PASSWORD not in stored and PASSWORD not in stored
    assert NEW_PASSWORD not in json.dumps(c.get("/api/audit").json()) and len(_audit(c, "password_change")) == 1

    restarted = create_app(build_context(str(tmp_path / "config.yaml"), ":memory:"), start_workers=False)
    assert _client(restarted, password=None).post("/api/auth/login", json={"password": PASSWORD}).status_code == 401
    _client(restarted, password=NEW_PASSWORD)


def test_password_from_the_environment_is_not_changed(app, monkeypatch):
    c = _client(app)
    monkeypatch.setenv("MA_ADMIN_PASSWORD", PASSWORD)
    assert c.get("/api/profile").json()["password_from_env"] is True
    assert c.post("/api/profile/password", json={"current": PASSWORD, "new": NEW_PASSWORD}).status_code == 409


def test_settings_cannot_change_the_password(app):
    c = _client(app)
    assert c.put("/api/config", json={"config": {"server": {"admin_password": NEW_PASSWORD}}}).status_code == 200
    _client(app, password=PASSWORD)


# ---------------------------------------------------------------- passkeys
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Authenticator:
    """Software authenticator: one P-256 credential, "none" attestation."""

    def __init__(self, host="ma.test", origin="https://ma.test", verified=True):
        self.host, self.origin, self.verified = host, origin, verified
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid, self.count = hashlib.sha256(str(id(self)).encode()).digest(), 0

    def _auth_data(self, attested=b"") -> bytes:
        flags = 0x01 | (0x04 if self.verified else 0) | (0x40 if attested else 0)
        return hashlib.sha256(self.host.encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big") + attested

    def _client_data(self, kind, options) -> bytes:
        return json.dumps({"type": kind, "challenge": options["challenge"], "origin": self.origin}).encode()

    def _credential(self, **response) -> dict:
        return {"id": _b64(self.cid), "rawId": _b64(self.cid), "type": "public-key",
                "response": {k: _b64(v) for k, v in response.items()}}

    def create(self, options) -> dict:
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        attested = bytes(16) + len(self.cid).to_bytes(2, "big") + self.cid + cose
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._auth_data(attested)})
        return self._credential(clientDataJSON=self._client_data("webauthn.create", options), attestationObject=att)

    def get(self, options) -> dict:
        self.count += 1
        auth, client = self._auth_data(), self._client_data("webauthn.get", options)
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self._credential(clientDataJSON=client, authenticatorData=auth, signature=sig)


def _options(c, password=PASSWORD):
    return c.post("/api/profile/passkeys/options", json={"password": password})


def _register(c, device, name="MacBook"):
    return c.post("/api/profile/passkeys", json={"name": name, "credential": device.create(_options(c).json())})


def _sign_in(c, device, options=None):
    options = options or c.post("/api/auth/passkey/options").json()
    return c.post("/api/auth/passkey", json={"credential": device.get(options)})


def test_passkey_registration_and_sign_in(app):
    c, device = _client(app), Authenticator()
    assert c.get("/api/auth/me").json()["passkey"] is False
    options = _options(c).json()
    assert options["rp"]["id"] == "ma.test"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    (key,) = _register(c, device).json()["passkeys"]
    assert (key["name"], key["host"], key["last_used_at"]) == ("MacBook", "ma.test", None) and "public_key" not in key
    assert len(_options(c).json()["excludeCredentials"]) == 1

    visitor = _client(app, password=None)
    assert visitor.get("/api/auth/me").json()["passkey"] is True
    assert not visitor.post("/api/auth/passkey/options").json().get("allowCredentials")  # nothing leaks before sign-in
    assert _sign_in(visitor, device).json() == {"user": "admin"}
    assert visitor.get("/api/profile").json()["passkeys"][0]["last_used_at"]

    c.post("/api/profile/password", json={"current": PASSWORD, "new": NEW_PASSWORD})
    assert _sign_in(_client(app, password=None), device).status_code == 200  # independent of the password

    assert c.delete(f"/api/profile/passkeys/{key['id']}").json()["passkeys"] == []
    assert _sign_in(_client(app, password=None), device).status_code == 401
    assert c.delete(f"/api/profile/passkeys/{key['id']}").status_code == 404
    assert _audit(c, "passkey_add") and _audit(c, "passkey_remove")


def test_adding_a_passkey_needs_the_password(app):
    c = _client(app)
    assert _options(c, "wrong").status_code == 403
    login_options = c.post("/api/auth/passkey/options").json()  # public: must not open the registration
    r = c.post("/api/profile/passkeys", json={"name": "x", "credential": Authenticator().create(login_options)})
    assert r.status_code == 400 and c.get("/api/profile").json()["passkeys"] == []


@pytest.mark.parametrize("device", [
    Authenticator(origin="https://evil.test"), Authenticator(host="evil.test"), Authenticator(verified=False)])
def test_registration_from_another_site_or_without_verification_is_refused(app, device):
    c = _client(app)
    assert _register(c, device).status_code == 400
    assert c.get("/api/profile").json()["passkeys"] == []


def test_forged_or_replayed_sign_in_is_refused(app, monkeypatch):
    device = Authenticator()
    _register(_client(app), device)
    v = _client(app, password=None)

    options = v.post("/api/auth/passkey/options").json()
    answer = device.get(options)
    assert v.post("/api/auth/passkey", json={"credential": answer}).status_code == 200
    v.cookies.clear()
    assert v.post("/api/auth/passkey", json={"credential": answer}).status_code == 401  # replayed

    thief = Authenticator()
    thief.cid = device.cid
    thief.count = 50
    assert _sign_in(v, thief).status_code == 401  # wrong private key
    assert _sign_in(v, Authenticator()).status_code == 401  # never registered
    device.count = 0
    assert _sign_in(v, device).status_code == 401  # counter going back: cloned authenticator
    device.count, device.verified = 60, False
    assert _sign_in(v, device).status_code == 401  # no biometrics or PIN
    device.verified, device.origin = True, "https://evil.test"
    assert _sign_in(v, device).status_code == 401
    device.origin = "https://ma.test"
    monkeypatch.setattr(passkeys_mod, "CHALLENGE_TTL_S", -1)
    assert _sign_in(v, device).status_code == 401  # expired
    for junk in ({}, {"response": None}, {"response": {"clientDataJSON": "W10"}}, {"response": {"clientDataJSON": 3}}):
        assert v.post("/api/auth/passkey", json={"credential": junk}).status_code == 401
    assert v.get("/api/profile").status_code == 401


@pytest.mark.parametrize(("url", "allowed"), [
    ("https://ma.test", True), ("http://localhost:8080", True), ("http://ma.test", False),
    ("https://192.0.2.10", False), ("http://127.0.0.1:8080", False),
])
def test_where_passkeys_are_allowed(app, url, allowed):
    c = _client(app, url)
    assert _options(c).status_code == (200 if allowed else 400)
    assert c.post("/api/auth/passkey/options").status_code == (200 if allowed else 400)


def test_passkey_is_offered_on_its_own_host_only(app):
    _register(_client(app, "http://localhost:8080"), Authenticator("localhost", "http://localhost:8080"))
    assert _client(app, "http://localhost:8080", None).get("/api/auth/me").json()["passkey"] is True
    assert _client(app, "https://ma.test", None).get("/api/auth/me").json()["passkey"] is False


# ---------------------------------------------------------------- first-run setup
def _restart(tmp_path, db):
    return create_app(build_context(str(tmp_path / "config.yaml"), db), start_workers=False)


def test_setup_opens_on_a_first_run_until_it_is_done(app, tmp_path):
    db = str(tmp_path / "ma.duckdb")
    (tmp_path / "profile.json").unlink()
    first = _restart(tmp_path, db)
    assert _client(first, password=None).get("/api/auth/me").json()["setup"] is False  # nothing before sign-in
    assert _client(first).get("/api/auth/me").json()["setup"] is True
    first.state.ctx.store.close()

    again = _restart(tmp_path, db)  # restarted halfway: still to do, although the database now exists
    c = _client(again)
    assert c.get("/api/auth/me").json()["setup"] is True
    assert c.post("/api/setup/done").status_code == c.post("/api/setup/done").status_code == 200
    assert c.get("/api/auth/me").json()["setup"] is False
    assert len(_audit(c, "setup_done")) == 1
    assert ProfileStore(tmp_path).setup_pending is False


def test_setup_does_not_open_on_an_installation_already_in_use(app, tmp_path):
    db = tmp_path / "ma.duckdb"
    before = _restart(tmp_path, str(db))
    before.state.ctx.store.close()
    (tmp_path / "profile.json").write_text(json.dumps({"username": "someone"}))  # written by an earlier version
    c = _client(_restart(tmp_path, str(db)))
    assert c.get("/api/auth/me").json()["setup"] is False and c.get("/api/profile").json()["username"] == "someone"


def test_first_passkey_of_the_setup_does_not_ask_for_the_password_again(app, monkeypatch):
    c = _client(app)
    assert _options(c, "wrong").status_code == 403
    monkeypatch.setattr(profile_api, "SETUP_SIGN_IN_S", -1)  # signed in too long ago
    r = _options(c, "")
    assert r.status_code == 403 and r.json()["detail"] == "Enter your current password."
    monkeypatch.undo()
    options = _options(c, "")
    assert options.status_code == 200
    r = c.post("/api/profile/passkeys", json={"name": "Mac", "credential": Authenticator().create(options.json())})
    assert r.status_code == 200
    assert _options(c, "").status_code == 403  # only the first one


def test_passkey_needs_the_password_once_the_setup_is_done(app):
    c = _client(app)
    c.post("/api/setup/done")
    assert _options(c, "").status_code == 403 and _options(c).status_code == 200


def test_language_alone_can_be_changed(app):
    c = _client(app)
    before = c.get("/api/config").json()
    after = c.put("/api/config", json={"config": {"ui": {"language": "fr"}}}).json()
    assert after == {**before, "ui": {"language": "fr"}}
    assert c.get("/api/auth/me").json()["language"] == "fr"
