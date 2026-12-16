"""Export to a Splunk HTTP Event Collector (HEC).

Three event types, all with ``sourcetype`` from the configuration:

- ``audit``: every decision and write (approve, reject, edit, ISE write, configuration change);
- ``proposal``: a new proposal, or a change of its status, risk or kind;
- ``coverage``: the matrix coverage snapshot recorded after each advisor run.

Events are queued in memory and sent in batches by a background worker; while Splunk is
unreachable they stay queued (up to ``MAX_QUEUE``, oldest dropped first).
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import ssl
from collections import deque

import httpx

from ..config import ConfigStore, SplunkConfig
from ..store import utcnow

log = logging.getLogger(__name__)

MAX_QUEUE = 10_000
BATCH = 500
# Proposal fields worth sending: what an analyst filters or charts on in Splunk.
PROPOSAL_FIELDS = ("id", "src", "dst", "kind", "base_contract", "proposed_acl", "edited_acl", "risk",
                   "recommendation", "status", "mode", "llm_used", "decided_by", "decided_at")


class SplunkError(Exception):
    pass


def _verify(cfg: SplunkConfig) -> ssl.SSLContext | bool:
    if not cfg.verify_tls:
        return False
    if cfg.ca_cert:
        return ssl.create_default_context(cafile=cfg.ca_cert)
    return True


def endpoint(cfg: SplunkConfig) -> str:
    url = cfg.hec_url.rstrip("/")
    return url if url.endswith("/services/collector/event") else url + "/services/collector/event"


def proposal_event(p: dict) -> dict:
    event = {k: p.get(k) for k in PROPOSAL_FIELDS}
    features = p.get("features") or {}
    event["heuristics"] = features.get("heuristics") or []
    if features.get("threat_intel"):
        event["threat_intel"] = features["threat_intel"]
    return event


class SplunkExporter:
    # Tests replace it with an httpx.MockTransport.
    transport: httpx.AsyncBaseTransport | None = None

    def __init__(self, config: ConfigStore):
        self.config = config
        self.queue: deque[dict] = deque(maxlen=MAX_QUEUE)
        self.host = socket.gethostname()
        self.status: dict = {"enabled": False, "online": None, "sent": 0, "queued": 0, "dropped": 0,
                             "last_sent": None, "last_error": None}

    @property
    def enabled(self) -> bool:
        s = self.config.settings.splunk
        return s.enabled and bool(s.hec_url) and bool(s.hec_token)

    # ------------------------------------------------------------ events
    def envelope(self, kind: str, event: dict, cfg: SplunkConfig | None = None) -> dict:
        cfg = cfg or self.config.settings.splunk
        env = {"time": round(utcnow().timestamp(), 3), "host": self.host, "source": cfg.source,
               "sourcetype": cfg.sourcetype, "event": {"type": kind, **event}}
        if cfg.index:
            env["index"] = cfg.index
        return env

    def emit(self, kind: str, event: dict) -> None:
        """Queue an event (no-op when the export is off). Safe to call from any thread."""
        if not self.enabled:
            return
        if len(self.queue) == self.queue.maxlen:
            self.status["dropped"] += 1
        self.queue.append(self.envelope(kind, event))
        self.status["queued"] = len(self.queue)

    def on_store_event(self, kind: str, payload: dict) -> None:
        """Listener registered on the Store (audit, proposal, coverage)."""
        self.emit(kind, proposal_event(payload) if kind == "proposal" else payload)

    # ------------------------------------------------------------ sending
    @classmethod
    async def post(cls, cfg: SplunkConfig, events: list[dict]) -> None:
        body = "\n".join(json.dumps(e, default=str, ensure_ascii=False) for e in events)
        try:
            async with httpx.AsyncClient(verify=_verify(cfg), timeout=httpx.Timeout(15.0, connect=5.0),
                                         transport=cls.transport) as c:
                r = await c.post(endpoint(cfg), content=body.encode(),
                                 headers={"Authorization": f"Splunk {cfg.hec_token}",
                                          "Content-Type": "application/json"})
        except (httpx.HTTPError, OSError) as e:
            raise SplunkError(str(e) or type(e).__name__) from e
        if r.status_code != 200:
            try:
                text = r.json().get("text") or r.text
            except ValueError:
                text = r.text
            raise SplunkError(f"HTTP {r.status_code}: {text[:200]}")

    async def flush(self) -> int:
        """Send what is queued. Returns the number of events sent."""
        sent = 0
        cfg = self.config.settings.splunk
        while self.queue and self.enabled:
            batch = [self.queue.popleft() for _ in range(min(BATCH, len(self.queue)))]
            try:
                await self.post(cfg, batch)
            except SplunkError as e:
                self.queue.extendleft(reversed(batch))  # keep the order, retry on the next flush
                self.status.update(online=False, last_error=str(e), queued=len(self.queue))
                log.warning("Splunk HEC export failed: %s", e)
                return sent
            sent += len(batch)
            self.status.update(online=True, last_error=None, last_sent=utcnow(),
                               sent=self.status["sent"] + len(batch))
        self.status["queued"] = len(self.queue)
        return sent

    async def test(self, cfg: SplunkConfig) -> None:
        """Send one test event with ``cfg`` (the settings being edited). Raises SplunkError."""
        if not cfg.hec_url or not cfg.hec_token:
            raise SplunkError("HEC URL and token required")
        await self.post(cfg, [self.envelope("test", {"message": "Matrix Advisor connection test"}, cfg)])

    async def run(self) -> None:
        while True:
            self.status["enabled"] = self.enabled
            if self.enabled:
                await self.flush()
            await asyncio.sleep(self.config.settings.splunk.flush_seconds)
