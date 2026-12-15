"""Threat-intelligence feeds: IP addresses and networks known to be malicious.

Feeds are loaded into memory and refreshed periodically. The advisor asks how many of the
addresses seen on an SGT pair are listed; only that count is stored in the proposal and sent to the
LLM, never the addresses.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Iterable
from pathlib import Path

import httpx

from ..config import ConfigStore, ThreatIntelConfig
from ..store import utcnow

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_feed(text: str) -> tuple[list[Network], int]:
    """Networks listed in a feed (one address or CIDR per line, ``#`` comments), and the lines skipped."""
    nets: list[Network] = []
    skipped = 0
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        # Some feeds add columns after the address (";", "," or whitespace separated).
        entry = entry.replace(";", " ").replace(",", " ").split()[0]
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            skipped += 1
    return nets, skipped


class Indicators:
    """Set of networks, looked up by prefix length (a few dozen set probes per address)."""

    def __init__(self, nets: Iterable[Network] = ()):
        self._by_len: dict[tuple[int, int], set[int]] = {}
        self.count = 0
        for n in nets:
            key = (n.version, n.prefixlen)
            bucket = self._by_len.setdefault(key, set())
            value = int(n.network_address)
            if value not in bucket:
                bucket.add(value)
                self.count += 1
        self._lengths = sorted(self._by_len)

    def __contains__(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        value = int(ip)
        bits = ip.max_prefixlen
        for version, plen in self._lengths:
            if version != ip.version:
                continue
            mask = ((1 << plen) - 1) << (bits - plen) if plen else 0
            if value & mask in self._by_len[(version, plen)]:
                return True
        return False

    def count_listed(self, addresses: Iterable[str]) -> int:
        return sum(1 for a in set(addresses) if a in self)


class ThreatIntel:
    """Live indicator set built from the configured feeds."""

    def __init__(self, config: ConfigStore):
        self.config = config
        self.indicators = Indicators()
        self.status: dict = {"enabled": False, "indicators": 0, "feeds": [], "last_refresh": None}
        self._wake = asyncio.Event()
        config.on_change(self._on_change)

    @property
    def enabled(self) -> bool:
        return self.config.settings.threat_intel.enabled

    def _on_change(self, old, new) -> None:
        if old.threat_intel != new.threat_intel:
            if not new.threat_intel.enabled:
                self.indicators = Indicators()
            self._wake.set()

    @staticmethod
    async def fetch(feed: str, timeout: float = 30.0) -> str:
        if feed.startswith(("http://", "https://")):
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
                r = await client.get(feed)
                r.raise_for_status()
                return r.text
        return await asyncio.to_thread(Path(feed).read_text)

    @classmethod
    async def load(cls, cfg: ThreatIntelConfig) -> tuple[Indicators, list[dict]]:
        """Load every feed; a feed that fails is reported and skipped."""
        nets: list[Network] = []
        report: list[dict] = []
        for feed in cfg.feeds:
            try:
                parsed, skipped = parse_feed(await cls.fetch(feed))
            except (OSError, httpx.HTTPError) as e:
                report.append({"feed": feed, "ok": False, "error": str(e) or type(e).__name__})
                continue
            nets.extend(parsed)
            report.append({"feed": feed, "ok": True, "entries": len(parsed), "skipped": skipped})
        return Indicators(nets), report

    async def refresh(self) -> None:
        cfg = self.config.settings.threat_intel
        if not cfg.enabled:
            self.status = {"enabled": False, "indicators": 0, "feeds": [], "last_refresh": None}
            return
        indicators, report = await self.load(cfg)
        self.indicators = indicators
        self.status = {"enabled": True, "indicators": indicators.count, "feeds": report,
                       "last_refresh": utcnow()}
        failed = [r["feed"] for r in report if not r["ok"]]
        if failed:
            log.warning("Threat-intelligence feeds not loaded: %s", ", ".join(failed))

    def match(self, sources: Iterable[str], destinations: Iterable[str]) -> dict[str, int]:
        """Number of listed source and destination addresses. Counts only, never addresses."""
        return {"sources": self.indicators.count_listed(sources),
                "destinations": self.indicators.count_listed(destinations)}

    async def run(self) -> None:
        while True:
            try:
                await self.refresh()
            except Exception:  # a bad feed must not stop the worker
                log.exception("Threat-intelligence refresh failed")
            self._wake.clear()
            minutes = self.config.settings.threat_intel.refresh_minutes
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=minutes * 60)
            except TimeoutError:
                pass
