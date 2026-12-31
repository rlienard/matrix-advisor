"""End-to-end workflow against the ISE simulator: flows -> proposals -> decisions -> ISE writes."""

import json
from datetime import timedelta

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from matrix_advisor.main import build_context, create_app
from matrix_advisor.store import utcnow


@pytest.fixture()
def client(sim_url, tmp_path):
    httpx.post(sim_url + "/sim/reset")
    cfg = {
        "llm": {"provider": "ollama", "endpoint": "http://127.0.0.1:9", "learning_days": 0, "timeout_s": 2},
        "ise": {
            "pan": "sim", "openapi": {"base_url": sim_url, "username": "matrix-advisor", "password": "demo-password"},
            "static_bindings": {
                "10.10.1.0/24": "Employees", "10.10.2.0/24": "Contractors", "10.10.3.0/24": "IT_Admins",
                "10.20.1.0/24": "Web_Servers", "10.20.2.0/24": "HR_Servers", "10.20.4.0/24": "Finance_DB",
            },
        },
        "collector": {"input_file": str(tmp_path / "none.ndjson"), "parquet_dir": str(tmp_path / "pq")},
        "server": {"admin_password": "secret"},
    }
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg))
    ctx = build_context(str(tmp_path / "config.yaml"), ":memory:")
    now = utcnow()

    def flows(src_net, dst, port, n, hosts, proto="TCP"):
        rows = []
        for i in range(n):
            ts = (now - timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S.%f")
            src = f"{src_net}.{10 + i % hosts}"
            rows.append((ts, "10.0.0.1", src, 50000, dst, port, proto, 1000, 10,
                         ctx.resolver.resolve(src), ctx.resolver.resolve(dst)))
        return rows

    ctx.resolver.set_static(cfg["ise"]["static_bindings"])
    ctx.store.ingest(
        flows("10.10.1", "10.20.1.20", 443, 40, 20) + flows("10.10.1", "10.20.1.20", 80, 10, 5)
        + flows("10.10.1", "10.20.2.20", 443, 20, 10) + flows("10.10.1", "10.20.2.20", 8443, 10, 10)
        + flows("10.10.2", "10.20.1.20", 443, 15, 8) + flows("10.10.2", "10.20.4.20", 1433, 6, 3)
        + flows("10.10.3", "10.20.4.20", 22, 6, 2) + flows("10.10.3", "10.20.4.20", 1433, 6, 2)
    )
    app = create_app(ctx, start_workers=False)
    with TestClient(app) as c:
        assert c.post("/api/auth/login", json={"password": "secret"}).status_code == 200
        assert c.post("/api/ise/sync").status_code == 200
        assert c.post("/api/agent/run").json()["created"] == 4
        c.sim = sim_url
        yield c


def _props(c):
    return {(p["src"], p["dst"]): p for p in c.get("/api/proposals").json()}


def _sim(c):
    return httpx.get(c.sim + "/sim/state").json()


def test_ise_sync_loads_sgt_values_for_flow_tags(client):
    resolver = client.app.state.ctx.resolver
    assert (resolver.tag_name(4), resolver.tag_name(13), resolver.tag_name(999)) == ("Employees", "Finance_DB", None)


def test_auth_required(client):
    client.post("/api/auth/logout")
    assert client.get("/api/dashboard").status_code == 401


def test_proposal_kinds(client):
    props = _props(client)
    assert props[("Employees", "HR_Servers")]["kind"] == "extend"
    assert props[("Contractors", "Web_Servers")]["kind"] == "reuse"
    assert props[("Contractors", "Web_Servers")]["base_contract"] == "Web_Access"
    assert props[("Contractors", "Finance_DB")]["risk"] == "high"
    assert props[("IT_Admins", "Finance_DB")]["kind"] == "new"
    kpi = client.get("/api/dashboard").json()["kpi"]
    assert kpi["allowed"] == 1 and kpi["partial"] == 1 and kpi["pending"] == 4


def test_reuse_edit_is_cloned_when_it_would_break_other_pairs(client):
    p = _props(client)[("Contractors", "Web_Servers")]
    edit = "permit tcp dst eq 443\ndeny ip"
    analysis = client.post(f"/api/proposals/{p['id']}/analyse", json={"acl": edit}).json()
    assert analysis["impacts"] and not analysis["inplace_allowed"]
    r = client.post(f"/api/proposals/{p['id']}/approve", json={"acl": edit, "mode": "inplace"})
    assert r.status_code == 409
    r = client.post(f"/api/proposals/{p['id']}/approve", json={"acl": edit, "mode": "clone"})
    assert r.status_code == 200, r.text
    state = _sim(client)
    assert state["sgacls"]["MA_Web_Access_Contractors"] == "permit tcp dst eq 443\ndeny ip"
    assert state["sgacls"]["Web_Access"].count("permit") == 2  # untouched


def test_extend_keeps_existing_cell_status(client):
    p = _props(client)[("Employees", "HR_Servers")]
    assert client.post(f"/api/proposals/{p['id']}/approve", json={}).status_code == 200
    cell = next(c for c in _sim(client)["cells"] if c["src"] == "Employees" and c["dst"] == "HR_Servers")
    assert cell["status"] == "ENABLED"
    assert "8443" in _sim(client)["sgacls"]["HR_Portal"]


def test_conflict_then_merge(client):
    p = _props(client)[("IT_Admins", "Finance_DB")]
    httpx.post(client.sim + "/sim/conflict", json={"src": "IT_Admins", "dst": "Finance_DB"})
    r = client.post(f"/api/proposals/{p['id']}/approve", json={})
    assert r.status_code == 409 and r.json()["current_contracts"] == ["DBA_Maintenance"]
    r = client.post(f"/api/proposals/{p['id']}/approve", json={"merge": True})
    assert r.status_code == 200
    cell = next(c for c in _sim(client)["cells"] if c["src"] == "IT_Admins" and c["dst"] == "Finance_DB")
    assert cell["sgacls"] == ["DBA_Maintenance", "MA_IT_Admins_to_Finance_DB"] and cell["status"] == "ENABLED"


def test_reject_and_reopen(client):
    p = _props(client)[("Contractors", "Finance_DB")]
    assert client.post(f"/api/proposals/{p['id']}/reject").json()["status"] == "rejected"
    links = {link["id"]: link for link in client.get("/api/dashboard").json()["links"]}
    assert links["Contractors|Finance_DB"]["status"] == "rejected"
    assert client.post(f"/api/proposals/{p['id']}/reopen").json()["status"] == "pending"


def test_invalid_edit_rejected(client):
    p = _props(client)[("Contractors", "Finance_DB")]
    r = client.put(f"/api/proposals/{p['id']}/edit", json={"acl": "permit everything"})
    assert r.status_code == 400 and r.json()["errors"]


def test_config_masks_secrets(client):
    cfg = client.get("/api/config").json()
    assert cfg["ise"]["openapi"]["password"] == "********"
    cfg["ise"]["sgacl_prefix"] = "AI_"
    assert client.put("/api/config", json={"config": cfg}).json()["ise"]["sgacl_prefix"] == "AI_"
    nodes = client.post("/api/ise/pxgrid-nodes", json={"config": cfg}).json()
    assert [n["hostname"] for n in nodes["pxgrid"]] == ["ise-px1", "ise-px2"]


def _ingest(c, src, dst, proto, port, days_ago, n=3):
    """Flows of one SGT pair ``days_ago`` days back, rolled up as the ingest loop would."""
    store = c.app.state.ctx.store
    day = utcnow() - timedelta(days=days_ago)
    store.ingest([((day - timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S.%f"), "10.0.0.1", f"10.99.0.{i}",
                   50000, "10.99.1.1", port, proto, 1000, 10, src, dst) for i in range(n)])
    if days_ago:
        store.rollup_daily(day)


def test_monthly_job_seen_weeks_ago_gets_a_rare_flow_proposal(client):
    _ingest(client, "Contractors", "HR_Servers", "TCP", 22, days_ago=20)
    assert client.post("/api/agent/run").json()["created"] == 1
    p = _props(client)[("Contractors", "HR_Servers")]
    assert p["features"]["activity"] == {"days_seen": 1, "observed_days": 21, "last_seen_days_ago": 20}
    assert p["risk"] != "low" and p["recommendation"] != "approve"
    assert any(r.startswith("trafic rare") for r in p["features"]["heuristics"])
    links = {link["id"]: link for link in client.get("/api/dashboard?range=30d").json()["links"]}
    assert links["Contractors|HR_Servers"]["rare"] is True
    obs = client.get("/api/status").json()["observation"]
    assert obs == {"days": 21, "recommended_days": 30, "retention_days": 30, "sufficient": False}


def test_rare_flow_of_another_pair_blocks_in_place_change(client):
    # Employees -> Print_Servers uses Printing (9100, 631); its 631 traffic is a job seen 20 days ago only.
    _ingest(client, "Employees", "Print_Servers", "TCP", 631, days_ago=20)
    _ingest(client, "Contractors", "Print_Servers", "TCP", 9100, days_ago=0)
    client.post("/api/agent/run")
    p = _props(client)[("Contractors", "Print_Servers")]
    assert (p["kind"], p["base_contract"]) == ("reuse", "Printing")
    analysis = client.post(f"/api/proposals/{p['id']}/analyse", json={"acl": "permit tcp dst eq 9100\ndeny ip"}).json()
    assert analysis["impacts"] == [{"src": "Employees", "dst": "Print_Servers", "spec": "TCP/631", "flows": 3}]
    assert not analysis["inplace_allowed"]


def _set_language(c, lang):
    cfg = c.get("/api/config").json()
    cfg["ui"]["language"] = lang
    assert c.put("/api/config", json={"config": cfg}).json()["ui"]["language"] == lang


def test_api_messages_follow_the_global_language(client):
    p = _props(client)[("Contractors", "Finance_DB")]
    assert client.get("/api/auth/me").json() == {"user": "admin", "language": "fr", "picture": None, "setup": True,
                                                   "passkey": False}
    r = client.put(f"/api/proposals/{p['id']}/edit", json={"acl": "permit everything"})
    assert r.json()["detail"] == "La SGACL contient des erreurs."  # French by default, as before
    cfg = client.get("/api/config").json()
    assert client.put("/api/config", json={"config": {**cfg, "ui": {"language": "de"}}}).status_code == 422
    _set_language(client, "en")
    # A browser asking for French does not override the global setting.
    r = client.put(f"/api/proposals/{p['id']}/edit", json={"acl": "permit everything"},
                   headers={"Accept-Language": "fr"})
    assert r.json() == {"detail": "The SGACL contains errors.",
                        "errors": ["Line 1: “permit everything” is not a recognised ACE."]}
    assert client.get("/api/proposals/nope").json()["detail"] == "Proposal not found."
    analysis = client.post(f"/api/proposals/{p['id']}/analyse", json={"acl": "permit tcp dst eq 1433"}).json()
    assert analysis["validation"]["infos"] == ["No final “deny ip”: the default policy of the cell or the matrix applies."]
    client.post("/api/auth/logout")
    me = client.get("/api/auth/me").json()
    assert (me["user"], me["language"]) == (None, "en")  # login page language
    assert client.get("/api/status").json()["detail"] == "Authentication required."
    assert client.post("/api/auth/login", json={"password": "x"}).json() == {"detail": "Incorrect password."}


def test_ise_error_status_is_localised(client, sim_url):
    _set_language(client, "en")
    cfg = client.get("/api/config").json()
    cfg["ise"]["openapi"]["password"] = "wrong"
    r = client.post("/api/config/test/ise", json={"config": cfg})
    message = r.json()["message"]
    assert r.json()["ok"] is False
    assert message.startswith(f"OpenAPI: {sim_url} refused the authentication (check the ERS user")
    assert "clear that field to reach the PAN" in message  # the demo configuration overrides the PAN address


def _mock_llm(c, answer: dict, translation: str = "") -> list:
    """Make the LLM answer and report online; returns the system prompts it received."""
    ctx = c.app.state.ctx
    prompts = []

    def handler(request: httpx.Request) -> httpx.Response:
        system = json.loads(request.content)["messages"][0]["content"]
        prompts.append(system)
        out = {"justification": translation} if system.startswith("You translate") else answer
        return httpx.Response(200, json={"message": {"content": json.dumps(out)}})

    ctx.llm.client.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ctx.llm.status["online"] = True
    return prompts


def _all(c):
    return {p["id"]: p for p in c.get("/api/proposals?status=all").json()}


def test_llm_back_online_reanalyses_open_proposals(client):
    """Proposals created while the LLM was down get its opinion once it answers again."""
    before = _props(client)
    assert not any(p["llm_used"] for p in before.values())
    _mock_llm(client, {"risk": "low", "recommendation": "approve", "justification": "Avis du modèle."})
    assert client.post("/api/agent/run").json()["created"] == 0
    props = _props(client)
    assert all(p["llm_used"] and p["justification"] == "Avis du modèle." for p in props.values())
    assert {k: p["id"] for k, p in props.items()} == {k: p["id"] for k, p in before.items()}
    # Heuristics stay a floor: the model cannot lower the risk.
    assert props[("Contractors", "Finance_DB")]["risk"] == "high"


def test_language_change_rewrites_proposals_and_translates_decisions(client):
    props = _props(client)
    rejected = props[("Contractors", "Web_Servers")]
    client.post(f"/api/proposals/{rejected['id']}/reject")
    edited = props[("Contractors", "Finance_DB")]
    acl = "permit tcp dst eq 1433\ndeny ip"
    assert client.put(f"/api/proposals/{edited['id']}/edit", json={"acl": acl}).status_code == 200
    assert "flux observés" in edited["justification"]

    # LLM down: heuristic texts are rewritten in English, decided ones included; nothing else changes.
    _set_language(client, "en")
    client.post("/api/agent/run")
    after = _all(client)
    assert all("flows observed" in p["justification"] and p["features"]["language"] == "en"
               for p in after.values()), after
    assert after[rejected["id"]]["status"] == "rejected"
    assert after[edited["id"]]["edited_acl"] == acl and after[edited["id"]]["risk"] == "high"
    assert after[edited["id"]]["features"]["heuristics"][0].startswith("direct database access")

    # LLM up: pending proposals are re-analysed by the model in English.
    prompts = _mock_llm(client, {"risk": "low", "recommendation": "approve", "justification": "Model's view."})
    client.post("/api/agent/run")
    assert prompts and all("in English" in s for s in prompts)
    after = _all(client)
    assert all(p["justification"] == "Model's view." for p in after.values() if p["status"] == "pending")
    reviewed = after[rejected["id"]]  # heuristic text of a decision: not sent to the model
    assert not reviewed["llm_used"] and "flows observed" in reviewed["justification"]

    # A decision taken on the model's text: only the text is translated, risk and recommendation stay.
    client.post(f"/api/proposals/{edited['id']}/reject")
    decided = _all(client)[edited["id"]]
    assert decided["llm_used"] and (decided["risk"], decided["recommendation"]) == ("high", "reject")
    client.app.state.ctx.llm.status["online"] = False
    _set_language(client, "fr")
    client.post("/api/agent/run")
    # LLM down: the model's texts wait (never replaced by bare heuristics), heuristic ones are rewritten.
    after = _all(client)
    assert after[edited["id"]]["justification"] == "Model's view."
    assert "flux observés" in after[rejected["id"]]["justification"]
    prompts = _mock_llm(client, {"risk": "low", "justification": "Avis du modèle."}, translation="Avis traduit.")
    client.post("/api/agent/run")
    after = _all(client)
    assert any(s.startswith("You translate") and "into French" in s for s in prompts)
    d = after[edited["id"]]
    assert (d["justification"], d["risk"], d["recommendation"], d["status"]) == ("Avis traduit.", "high", "reject",
                                                                              "rejected")
    assert all(p["justification"] == "Avis du modèle." for p in after.values() if p["status"] == "pending")


def test_store_does_not_overwrite_a_concurrent_decision(client):
    store = client.app.state.ctx.store
    p = _props(client)[("Contractors", "Finance_DB")]
    client.post(f"/api/proposals/{p['id']}/reject")
    assert store.save_proposal_if_unchanged({**p, "justification": "late"}, p["updated_at"]) is None
    assert store.proposal(p["id"])["status"] == "rejected"


def test_approval_rereads_only_the_written_cell(client):
    ctx = client.app.state.ctx
    calls = {"full": 0, "requested": 0}
    read_matrix, request = ctx.ise.client.read_matrix, ctx.ise.request_reconcile

    async def counting_read_matrix(*a, **kw):
        calls["full"] += 1
        return await read_matrix(*a, **kw)

    def counting_request():
        calls["requested"] += 1
        request()

    ctx.ise.client.read_matrix, ctx.ise.request_reconcile = counting_read_matrix, counting_request
    p = _props(client)[("Contractors", "Finance_DB")]
    assert client.post(f"/api/proposals/{p['id']}/approve", json={}).status_code == 200
    # The cache is exact for the pair at once; the full read is left to the debounced loop.
    assert calls == {"full": 0, "requested": 1}
    cell = ctx.ise.matrix.cell("Contractors", "Finance_DB")
    assert cell and [ctx.ise.matrix.sgacls[i].name for i in cell.sgacl_ids] == [p["features"]["new_name"]]
    assert ctx.ise.matrix.coverage("Contractors", "Finance_DB", p["specs"])["status"] == "allowed"
