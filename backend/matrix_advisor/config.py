"""Configuration loading and saving.

The configuration lives in a YAML file (``config.yaml``). Secrets are never written
to that file: they are referenced as ``${ENV_VAR}`` placeholders and resolved from
the environment, or from a ``secrets.json`` file (mode 0600) when an operator
enters them through the web UI. Environment variables always win.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

SECRET_MASK = "********"

# Dotted path of every secret field -> environment variable that can provide it.
SECRET_FIELDS: dict[str, str] = {
    "llm.api_key": "MA_LLM_API_KEY",
    "ise.openapi.password": "MA_ISE_PASSWORD",
    "ise.pxgrid.password": "MA_PXGRID_PASSWORD",
    "ise.pxgrid.client_key_password": "MA_PXGRID_KEY_PASSWORD",
    "server.admin_password": "MA_ADMIN_PASSWORD",
    "server.session_secret": "MA_SESSION_SECRET",
    "splunk.hec_token": "MA_SPLUNK_HEC_TOKEN",
}

# Secrets that the UI can erase by sending null (an empty value or the mask keeps the stored one).
CLEARABLE_SECRETS = {"ise.pxgrid.password"}

_ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


class LLMConfig(BaseModel):
    provider: Literal["ollama", "openai", "anthropic", "azure"] = "ollama"
    # Ollama and vLLM only. local: the server runs on the same machine as Matrix Advisor and only
    # the port is configured (the host is found automatically when Matrix Advisor runs in a
    # container, see agent.llm.effective_endpoint). remote: the endpoint URL is used as is.
    location: Literal["local", "remote"] = "remote"
    port: int = Field(11434, ge=1, le=65535)
    endpoint: str = "http://ollama:11434"
    model: str = "qwen2.5:14b"
    api_key: str = ""
    api_version: str = "2024-06-01"  # Azure OpenAI only
    temperature: float = Field(0.1, ge=0, le=2)  # not shown in the UI: low on purpose
    timeout_s: int = Field(60, ge=1, le=600)
    trigger: Literal["event", "scheduled"] = "event"
    scheduled_minutes: int = Field(60, ge=5, le=1440)
    learning_days: int = Field(14, ge=0, le=90)
    # Not configurable on purpose: the model only ever sees SGT names, ports and volumes.
    send_ip_addresses: Literal[False] = False

    @property
    def is_cloud(self) -> bool:
        return self.provider in ("anthropic", "azure")

    @property
    def is_local(self) -> bool:
        return self.provider in ("ollama", "openai") and self.location == "local"


class OpenAPIConfig(BaseModel):
    # Override for labs and the simulator, e.g. "http://ise-sim:9060". Default: https://<pan>:<port>
    base_url: str = ""
    username: str = "matrix-advisor"
    password: str = ""
    port: int = 443


class PxGridConfig(BaseModel):
    node: str = ""
    secondary_node: str = ""  # used when the primary node stops answering
    # Override for labs and the simulator. Default: https://<node>:<port>
    base_url: str = ""
    client_name: str = "matrix-advisor"
    auth: Literal["certificate", "password"] = "certificate"
    # generate: self-signed certificate made by Matrix Advisor (POST /api/ise/pxgrid/certificate);
    # upload: certificate and key uploaded from the UI. Both end up as files under <data>/certs.
    cert_mode: Literal["generate", "upload"] = "generate"
    cert_cn: str = ""  # default: client_name
    cert_days: int = Field(730, ge=1, le=3650)
    # Import the generated public certificate into the ISE trusted store (explicit, audited write).
    import_to_ise_trust: bool = True
    client_cert: str = ""
    client_key: str = ""
    client_key_password: str = ""
    password: str = ""
    port: int = 8910
    subscribe: bool = True  # websocket subscription; falls back to polling
    poll_seconds: int = Field(60, ge=10, le=3600)


class ISEConfig(BaseModel):
    pan: str = "ise-pan.lab.local"
    # TLS towards ISE, for ERS/OpenAPI and pxGrid alike: verify against ca_cert (the ISE chain),
    # or the system store when it is empty.
    verify_tls: bool = True
    ca_cert: str = ""
    openapi: OpenAPIConfig = OpenAPIConfig()
    pxgrid: PxGridConfig = PxGridConfig()
    # monitor: approved cells are written with status MONITOR (logged, not enforced)
    # enforce: approved cells are written with status ENABLED
    write_mode: Literal["monitor", "enforce"] = "monitor"
    sgacl_prefix: str = "MA_"
    reconcile_minutes: int = Field(15, ge=1, le=1440)
    # What the matrix does for a pair with no cell. Default-deny is the target state.
    matrix_default: Literal["deny", "permit"] = "deny"
    # A firewall filters traffic between the LAN and the Internet: proposed contracts towards
    # Unknown (SGT 0, mostly Internet-bound traffic) are permissive. Off: least privilege as well.
    egress_firewall: bool = True
    # Static IP -> SGT bindings (CIDR -> SGT name), merged with pxGrid sessions.
    static_bindings: dict[str, str] = {}

    @field_validator("sgacl_prefix")
    @classmethod
    def _prefix(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", v):
            raise ValueError("letters, digits and _ only, starting with a letter")
        return v


class CollectorConfig(BaseModel):
    type: Literal["goflow2"] = "goflow2"
    input_file: str = "/flows/goflow2.ndjson"
    listen: str = "0.0.0.0"
    ipfix_port: int = Field(4739, ge=1, le=65535)
    netflow_v9_port: int = Field(2055, ge=1, le=65535)
    allowed_exporters: list[str] = ["10.0.0.0/8"]
    parquet_dir: str = "/data/parquet"
    duckdb_path: str = "/data/matrix-advisor.duckdb"
    rotate_minutes: int = Field(60, ge=1, le=1440)
    retention_days: int = Field(30, ge=1, le=365)
    aggregation_seconds: int = Field(60, ge=5, le=3600)
    stale_after_seconds: int = Field(300, ge=30)
    # auto: use the SGT exported in flow records (Cisco CTS fields) when ISE knows its value,
    # resolve the IP address otherwise. ip: always resolve IP addresses.
    sgt_source: Literal["auto", "ip"] = "auto"


class ServerConfig(BaseModel):
    admin_password: str = ""
    session_secret: str = ""
    session_hours: int = 12
    cors_origins: list[str] = []


class UIConfig(BaseModel):
    # Language of the web UI, API messages and proposal justifications, for every user
    # (set in Configuration > Language).
    language: Literal["fr", "en"] = "fr"


class SplunkConfig(BaseModel):
    """Export to a Splunk HTTP Event Collector: decisions (audit log), proposals and coverage.

    Off by default. Events go to the organisation's own Splunk, so they may name addresses
    (audit details); nothing from here ever reaches the LLM.
    """

    enabled: bool = False
    hec_url: str = ""  # e.g. https://splunk.lab.local:8088
    hec_token: str = ""
    index: str = ""  # empty: the token's default index
    sourcetype: str = "matrix_advisor"
    source: str = "matrix-advisor"
    verify_tls: bool = True
    ca_cert: str = ""
    flush_seconds: int = Field(5, ge=1, le=300)


class ThreatIntelConfig(BaseModel):
    """Threat-intelligence feeds checked against the addresses seen on each SGT pair.

    A feed is an http(s) URL or an absolute file path holding one IP address or CIDR per line
    (``#`` starts a comment). Only the number of listed addresses reaches a proposal and the LLM,
    never the addresses themselves.
    """

    enabled: bool = False
    feeds: list[str] = []
    refresh_minutes: int = Field(360, ge=5, le=10080)
    lookback_days: int = Field(7, ge=1, le=30)

    @field_validator("feeds")
    @classmethod
    def _feeds(cls, v: list[str]) -> list[str]:
        out = [f.strip() for f in v if f.strip()]
        for f in out:
            if not f.startswith(("http://", "https://", "/")):
                raise ValueError("http(s) URL or absolute file path expected")
        return out


class Settings(BaseModel):
    ui: UIConfig = UIConfig()
    llm: LLMConfig = LLMConfig()
    ise: ISEConfig = ISEConfig()
    collector: CollectorConfig = CollectorConfig()
    server: ServerConfig = ServerConfig()
    splunk: SplunkConfig = SplunkConfig()
    threat_intel: ThreatIntelConfig = ThreatIntelConfig()


# ---------------------------------------------------------------- helpers

def _get(d: dict, dotted: str) -> Any:
    cur: Any = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _set(d: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = d
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = value


def _expand_env(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _expand_env(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_expand_env(v) for v in node]
    if isinstance(node, str):
        return _ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), node)
    return node


class ConfigStore:
    """Thread-safe holder for the live configuration."""

    def __init__(self, path: str | Path, secrets_path: str | Path | None = None):
        self.path = Path(path)
        self.secrets_path = Path(secrets_path) if secrets_path else self.path.with_name("secrets.json")
        self._lock = threading.RLock()
        self._listeners: list = []
        self.settings = self._load()

    # -- loading
    def _read_secrets(self) -> dict[str, str]:
        if self.secrets_path.exists():
            try:
                return json.loads(self.secrets_path.read_text())
            except (OSError, json.JSONDecodeError):
                return {}
        return {}

    def _load(self) -> Settings:
        raw: dict = {}
        if self.path.exists():
            raw = yaml.safe_load(self.path.read_text()) or {}
        data = _expand_env(raw)
        # Before ui.language was the only language setting, justifications followed llm.language.
        old = (data.get("llm") or {}).pop("language", None)
        if old in ("fr", "en") and not (data.get("ui") or {}).get("language"):
            data.setdefault("ui", {})["language"] = old
        _migrate_ise_tls(data)
        stored = self._read_secrets()
        for dotted, env in SECRET_FIELDS.items():
            if os.environ.get(env):
                _set(data, dotted, os.environ[env])
            elif not _get(data, dotted) and stored.get(dotted):
                _set(data, dotted, stored[dotted])
        return Settings.model_validate(data)

    def reload(self) -> Settings:
        with self._lock:
            self.settings = self._load()
            return self.settings

    def on_change(self, fn) -> None:
        self._listeners.append(fn)

    # -- public views
    def masked(self) -> dict:
        """Configuration as JSON for the UI, secrets replaced by a mask (or '')."""
        with self._lock:
            data = self.settings.model_dump()
        for dotted, env in SECRET_FIELDS.items():
            value = _get(data, dotted)
            _set(data, dotted, SECRET_MASK if value else "")
            _set(data, dotted + "_from_env", bool(os.environ.get(env)))
        data["server"].pop("session_secret", None)
        data["server"].pop("session_secret_from_env", None)
        return data

    # -- saving
    def preview(self, incoming: dict) -> Settings:
        """Settings that ``incoming`` (as sent by the UI) would produce, without saving.

        ``incoming`` is deep-merged over the current settings; secret fields that are empty
        or equal to the mask keep their current value. ``None`` erases the CLEARABLE_SECRETS.
        """
        with self._lock:
            current = self.settings.model_dump()
        merged = _deep_merge(current, json.loads(json.dumps(incoming)))
        for dotted in SECRET_FIELDS:
            parent = _get(merged, dotted.rsplit(".", 1)[0])
            if isinstance(parent, dict):
                parent.pop(dotted.rsplit(".", 1)[1] + "_from_env", None)
            value = _get(merged, dotted)
            if value is None and dotted in CLEARABLE_SECRETS:
                _set(merged, dotted, "")
            elif value in (None, "", SECRET_MASK):
                _set(merged, dotted, _get(current, dotted) or "")
        merged["server"]["session_secret"] = current["server"]["session_secret"]
        return Settings.model_validate(merged)

    def save(self, incoming: dict) -> Settings:
        """Validate and persist settings coming from the UI.

        New secret values go to secrets.json (0600); the YAML keeps ``${ENV}`` placeholders.
        """
        new = self.preview(incoming)
        with self._lock:
            secrets = self._read_secrets()
            yaml_data = new.model_dump()
            for dotted, env in SECRET_FIELDS.items():
                value = _get(yaml_data, dotted)
                if value and not os.environ.get(env):
                    secrets[dotted] = value
                elif not value:
                    secrets.pop(dotted, None)
                _set(yaml_data, dotted, "${" + env + "}")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(yaml.safe_dump(yaml_data, sort_keys=False, allow_unicode=True))
            tmp.replace(self.path)
            self._write_secrets(secrets)
            old, self.settings = self.settings, new
        for fn in self._listeners:
            fn(old, new)
        return new

    def _write_secrets(self, secrets: dict) -> None:
        self.secrets_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.secrets_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(secrets, fh)

    def ensure_secret(self, dotted: str, value: str) -> None:
        """Persist a generated secret (first run, pxGrid account) unless one is already configured."""
        with self._lock:
            if _get(self.settings.model_dump(), dotted):
                return
            secrets = self._read_secrets()
            secrets[dotted] = value
            self._write_secrets(secrets)
            self.settings = self._load()


def _migrate_ise_tls(data: dict) -> None:
    """TLS settings used to be per API (ise.openapi.* and ise.pxgrid.*): they are one ise.* setting now."""
    ise = data.get("ise")
    if not isinstance(ise, dict):
        return
    verify: list[bool] = []
    cas: list[str] = []
    for sub in ("openapi", "pxgrid"):
        part = ise.get(sub)
        if isinstance(part, dict):
            if "verify_tls" in part:
                verify.append(bool(part.pop("verify_tls")))
            if part.get("ca_cert"):
                cas.append(part["ca_cert"])
            part.pop("ca_cert", None)
    if verify and "verify_tls" not in ise:
        ise["verify_tls"] = all(verify)
    if cas and not ise.get("ca_cert"):
        ise["ca_cert"] = cas[0]


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def default_config_path() -> str:
    return os.environ.get("MA_CONFIG", "/data/config.yaml")
