"""Splunk HEC export and threat-intelligence feeds."""

import asyncio
import json
from datetime import timedelta

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from matrix_advisor.agent import prompts, risk
from matrix_advisor.agent.llm import assert_no_ip
from matrix_advisor.integrations.splunk import SplunkExporter
from matrix_advisor.integrations.threat_intel import Indicators, parse_feed
from matrix_advisor.main import build_context, create_app
from matrix_advisor.store import utcnow


# ---------------------------------------------------------------- feeds
def test_parse_feed_and_lookup():
    nets, skipped = parse_feed("# header\n198.51.100.7\n203.0.113.0/24 ; botnet C2\n2001:db8::/32\nnot-an-ip\n\n")
    assert len(nets) == 3 and skipped == 1
    ind = Indicators(nets)
    assert "198.51.100.7" in ind and "203.0.113.200" in ind and "2001:db8::1" in ind
    assert "198.51.100.8" not in ind and "10.0.0.1" not in ind and "garbage" not in ind
    assert ind.count_listed(["198.51.100.7", "198.51.100.7", "203.0.113.1", "10.0.0.1"]) == 2


def _features(**extra):
    return {"src": "Contractors", "dst": "Web_Servers", "ports": [{"spec": "tcp/443", "flows": 20, "hosts": 8}],
            "total_flows": 20, "source_hosts": 8, "first_seen": "2026-12-01",
            "behaviour": {"off_hours_ratio": 0, "periodic_host_pairs": 0, "host_pairs": 8}, **extra}


@pytest.mark.parametrize("lang,word", [("fr", "renseignement sur les menaces"), ("en", "threat-intelligence")])
def test_listed_address_is_high_risk(lang, word):
    assert risk.assess(_features(), lang)["risk"] == "low"
    a = risk.assess(_features(threat_intel={"sources": 0, "destinations": 2}), lang)
    assert a["risk"] == "high" and a["recommendation"] == "reject"
    assert word in a["reasons"][0] and "2" in a["reasons"][0]


def test_prompt_carries_counts_never_addresses():
    f = _features(threat_intel={"sources": 1, "destinations": 2})
    a = risk.assess(f, "en")
    text = prompts.user_prompt(f, a, {"kind": "new", "base_contract": None, "proposed_acl": "permit tcp dst eq 443"})
    payload = json.loads(text)
    assert payload["threat_intel"] == {"listed_source_addresses": 1, "listed_destination_addresses": 2}
    assert_no_ip(text)


# ---------------------------------------------------------------- end to end
@pytest.fixture()
def app(sim_url, tmp_path, monkeypatch):
    httpx.post(sim_url + "/sim/reset")
    feed = tmp_path / "feed.txt"
    feed.write_text("# lab feed\n10.20.4.20\n")
    cfg = {
        "llm": {"provider": "ollama", "endpoint": "http://127.0.0.1:9", "learning_days": 0, "timeout_s": 2},
        "ise": {
            "pan": "sim", "openapi": {"base_url": sim_url, "username": "matrix-advisor", "password": "demo-password"},
            "static_bindings": {"10.10.1.0/24": "Employees", "10.10.2.0/24": "Contractors",
                                "10.20.2.0/24": "HR_Servers", "10.20.4.0/24": "Finance_DB"},
        },
        "collector": {"input_file": str(tmp_path / "none.ndjson"), "parquet_dir": str(tmp_path / "pq")},
        "server": {"admin_password": "secret"},
        "splunk": {"enabled": True, "hec_url": "https://splunk.test:8088", "hec_token": "hec-token-123",
                   "index": "trustsec"},
        "threat_intel": {"enabled": True, "feeds": [str(feed)]},
    }
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg))
    received: list[dict] = []
    state = {"fail": False}

    def hec(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/services/collector/event"
        assert request.headers["authorization"] == "Splunk hec-token-123"
        if state["fail"]:
            return httpx.Response(503, json={"text": "Server is busy", "code": 9})
        received.extend(json.loads(line) for line in request.content.decode().splitlines())
        return httpx.Response(200, json={"text": "Success", "code": 0})

    monkeypatch.setattr(SplunkExporter, "transport", httpx.MockTransport(hec))
    ctx = build_context(str(tmp_path / "config.yaml"), ":memory:")
    ctx.resolver.set_static(cfg["ise"]["static_bindings"])
    now = utcnow()
    rows = []
    for src_net, dst, port, n, hosts in [("10.10.1", "10.20.2.20", 8443, 10, 5), ("10.10.2", "10.20.4.20", 1433, 6, 3)]:
        for i in range(n):
            ts = (now - timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S.%f")
            src = f"{src_net}.{10 + i % hosts}"
            rows.append((ts, "10.0.0.1", src, 50000, dst, port, "TCP", 1000, 10,
                         ctx.resolver.resolve(src), ctx.resolver.resolve(dst)))
    ctx.store.ingest(rows)
    asyncio.run(ctx.threat_intel.refresh())
    with TestClient(create_app(ctx, start_workers=False)) as c:
        assert c.post("/api/auth/login", json={"password": "secret"}).status_code == 200
        assert c.post("/api/ise/sync").status_code == 200
        assert c.post("/api/agent/run").json()["created"] == 2
        c.ctx, c.received, c.hec_state = ctx, received, state
        yield c


def _props(c):
    return {(p["src"], p["dst"]): p for p in c.get("/api/proposals").json()}


def test_threat_intel_flags_the_pair_without_storing_addresses(app):
    props = _props(app)
    db = props[("Contractors", "Finance_DB")]
    assert db["features"]["threat_intel"] == {"sources": 0, "destinations": 1}
    assert db["risk"] == "high" and any("menaces" in r for r in db["features"]["heuristics"])
    hr = props[("Employees", "HR_Servers")]
    assert hr["features"]["threat_intel"] == {"sources": 0, "destinations": 0}
    assert "10.20.4.20" not in json.dumps(db["features"])
    status = app.get("/api/status").json()["threat_intel"]
    assert status["enabled"] and status["indicators"] == 1


def test_splunk_receives_proposals_decisions_and_coverage(app):
    p = _props(app)[("Employees", "HR_Servers")]
    assert app.post(f"/api/proposals/{p['id']}/approve", json={}).status_code == 200
    assert asyncio.run(app.ctx.splunk.flush()) > 0
    events = [e["event"] for e in app.received]
    assert all(e["index"] == "trustsec" and e["sourcetype"] == "matrix_advisor" for e in app.received)
    kinds = {e["type"] for e in events}
    assert {"proposal", "audit", "coverage"} <= kinds
    approved = [e for e in events if e["type"] == "proposal" and e["status"] == "approved"]
    assert approved and approved[0]["src"] == "Employees" and approved[0]["dst"] == "HR_Servers"
    flagged = [e for e in events if e["type"] == "proposal" and e.get("threat_intel", {}).get("destinations")]
    assert flagged and flagged[0]["risk"] == "high"
    assert app.get("/api/status").json()["splunk"]["online"] is True


def test_splunk_outage_keeps_events_queued(app):
    app.hec_state["fail"] = True
    queued = len(app.ctx.splunk.queue)
    assert asyncio.run(app.ctx.splunk.flush()) == 0
    assert len(app.ctx.splunk.queue) == queued and app.ctx.splunk.status["online"] is False
    assert "503" in app.ctx.splunk.status["last_error"]
    app.hec_state["fail"] = False
    assert asyncio.run(app.ctx.splunk.flush()) == queued and not app.ctx.splunk.queue


def test_connection_tests_and_secret_masking(app, tmp_path):
    r = app.post("/api/config/test/splunk", json={"config": {}}).json()
    assert r["ok"] and "trustsec" in r["message"]
    r = app.post("/api/config/test/threat_intel", json={"config": {}}).json()
    assert r["ok"] and "1" in r["message"]
    bad = {"threat_intel": {"feeds": [str(tmp_path / "missing.txt")]}}
    assert app.post("/api/config/test/threat_intel", json={"config": bad}).json()["ok"] is False
    assert app.get("/api/config").json()["splunk"]["hec_token"] == "********"
    assert app.put("/api/config", json={"config": {"ui": {"language": "en"}}}).status_code == 200
    saved = (app.ctx.config.path).read_text()
    assert "hec-token-123" not in saved and "${MA_SPLUNK_HEC_TOKEN}" in saved


def test_feed_must_be_url_or_absolute_path(app):
    r = app.put("/api/config", json={"config": {"threat_intel": {"feeds": ["feeds/local.txt"]}}})
    assert r.status_code == 422
