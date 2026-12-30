"""pxGrid account password: stored when ISE creates the account, erasable from the settings."""

import asyncio
import base64
import json
import stat

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from matrix_advisor.config import SECRET_MASK, ConfigStore
from matrix_advisor.main import build_context, create_app

DOTTED = "ise.pxgrid.password"


class FakePxGrid:
    """Like ISE: gives the password once, refuses an existing name, rejects a wrong password."""

    def __init__(self, activate_status: int = 200):
        self.accounts: dict[str, str] = {}
        self.activate_status = activate_status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        op = request.url.path.rsplit("/", 1)[-1]
        if op == "AccountCreate":
            name = json.loads(request.content)["nodeName"]
            if name in self.accounts:
                return httpx.Response(409, text="account exists")
            self.accounts[name] = f"issued-{len(self.accounts)}"
            return httpx.Response(200, json={"nodeName": name, "password": self.accounts[name]})
        user, _, password = base64.b64decode(request.headers["authorization"][6:]).decode().partition(":")
        if self.accounts.get(user) != password:
            return httpx.Response(401)
        return httpx.Response(self.activate_status, json={"accountState": "PENDING"})


def _write_config(tmp_path, **pxgrid):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({
        "ise": {"pan": "pan.test", "pxgrid": {"node": "px1.test", "auth": "password", **pxgrid}},
        "collector": {"input_file": str(tmp_path / "none.ndjson"), "parquet_dir": str(tmp_path / "pq")},
        "server": {"admin_password": "secret"},
    }))
    return path


def _activate(ctx, ise) -> str:
    async def run():
        px = ctx.ise.pxgrid
        px.http = httpx.AsyncClient(transport=httpx.MockTransport(ise))
        return await px.ensure_account()

    return asyncio.run(run())


def _stored(tmp_path) -> dict:
    return json.loads((tmp_path / "secrets.json").read_text())


def test_created_account_survives_a_restart(tmp_path):
    path, ise = _write_config(tmp_path), FakePxGrid()
    assert _activate(build_context(str(path), ":memory:"), ise) == "PENDING"
    assert _stored(tmp_path)[DOTTED] == ise.accounts["matrix-advisor"]
    assert stat.S_IMODE((tmp_path / "secrets.json").stat().st_mode) == 0o600
    assert ise.accounts["matrix-advisor"] not in path.read_text()
    # a second creation would be refused (409): the restarted application must reuse the password
    assert _activate(build_context(str(path), ":memory:"), ise) == "PENDING"


def test_password_is_stored_even_if_the_activation_fails(tmp_path):
    path, ise = _write_config(tmp_path), FakePxGrid(activate_status=503)
    with pytest.raises(Exception, match="AccountActivate: HTTP 503"):
        _activate(build_context(str(path), ":memory:"), ise)
    assert _stored(tmp_path)[DOTTED] == ise.accounts["matrix-advisor"]


def test_password_of_a_former_client_name_is_not_stored(tmp_path):
    ctx, ise = build_context(str(_write_config(tmp_path)), ":memory:"), FakePxGrid()
    ctx.config.save({"ise": {"pxgrid": {"client_name": "other"}}})  # the running client still has the old name
    _activate(ctx, ise)
    assert DOTTED not in _stored(tmp_path)


def test_only_null_erases_the_stored_password(tmp_path):
    path = _write_config(tmp_path)
    store = ConfigStore(path)
    store.save({"ise": {"pxgrid": {"password": "old"}, "openapi": {"password": "ers"}}})
    for kept in ("", SECRET_MASK):
        store.save({"ise": {"pxgrid": {"password": kept}}})
        assert ConfigStore(path).settings.ise.pxgrid.password == "old"
    store.save({"ise": {"pxgrid": {"password": None}, "openapi": {"password": None}},
                "server": {"admin_password": None}})
    assert store.settings.ise.pxgrid.password == "" and DOTTED not in _stored(tmp_path)
    again = ConfigStore(path).settings
    assert again.ise.pxgrid.password == ""
    assert again.ise.openapi.password == "ers" and again.server.admin_password == "secret"  # not erasable


def test_connection_test_does_not_create_an_account(sim_url, tmp_path):
    ctx = build_context(str(_write_config(tmp_path, base_url=sim_url, client_name="never-created")), ":memory:")
    with TestClient(create_app(ctx, start_workers=False)) as c:
        c.post("/api/auth/login", json={"password": "secret"})
        r = c.post("/api/config/test/pxgrid", json={"config": c.get("/api/config").json()}).json()
    assert r["ok"] is False and "never-created" in r["message"]
    import ise_sim
    assert "never-created" not in ise_sim.STATE["accounts"]
