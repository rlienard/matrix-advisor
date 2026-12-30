"""Explicit connection errors towards ISE: rejected certificates (real TLS handshakes) and refused credentials."""

import asyncio
import http.server
import ipaddress
import ssl
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from matrix_advisor.config import ISEConfig, OpenAPIConfig, PxGridConfig
from matrix_advisor.i18n import localize
from matrix_advisor.ise.client import ISEClient, ISEError
from matrix_advisor.ise.pxgrid import PxGridClient, PxGridError


class _Unauthorized(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_GET

    def log_message(self, *args):
        pass


@contextmanager
def _tls_server(tmp_path, san="127.0.0.1", days_left=30):
    """HTTPS server on 127.0.0.1 answering 401, with a self-signed certificate. Yields (port, cert path)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ise-test")])
    end = datetime.now(UTC) + timedelta(days=days_left)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(end - timedelta(days=60)).not_valid_after(end)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "ise.pem", tmp_path / "ise.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Unauthorized)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *a: None  # rejected handshakes are expected
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, str(cert_path)
    finally:
        server.shutdown()
        server.server_close()


def _ers_error(cfg: ISEConfig) -> ISEError:
    async def run():
        client = ISEClient(cfg)
        try:
            await client.ping()
        finally:
            await client.close()

    with pytest.raises(ISEError) as e:
        asyncio.run(run())
    return e.value


def _pxgrid_error(cfg: PxGridConfig, **tls) -> PxGridError:
    async def run():
        px = PxGridClient(cfg, **tls)
        try:
            await px.ensure_account()
        finally:
            await px.close()

    with pytest.raises(PxGridError) as e:
        asyncio.run(run())
    return e.value


@pytest.mark.parametrize(("server", "trusted", "key", "text"), [
    ({}, False, "ise_cert_untrusted", "not signed by a trusted authority"),
    ({"san": "192.0.2.1"}, True, "ise_cert_name_mismatch", "not issued for “127.0.0.1”"),
    ({"days_left": -1}, True, "ise_cert_expired", "has expired"),
])
def test_rejected_certificate_is_explained(tmp_path, server, trusted, key, text):
    with _tls_server(tmp_path, **server) as (port, cert):
        ca = cert if trusted else ""
        ers = _ers_error(ISEConfig(pan="127.0.0.1", ca_cert=ca, openapi=OpenAPIConfig(port=port)))
        px = _pxgrid_error(PxGridConfig(node="127.0.0.1", port=port, auth="password", password="x"), ca_cert=ca)
    for e in (ers, px):
        assert e.args[0].key == key
        message = localize(e, "en")
        assert f"127.0.0.1:{port}" in message and text in message


def test_refused_credentials_name_the_address(tmp_path):
    with _tls_server(tmp_path) as (port, cert):
        url = f"https://127.0.0.1:{port}"
        ers = _ers_error(ISEConfig(pan="127.0.0.1", ca_cert=cert, openapi=OpenAPIConfig(port=port)))
        px = _pxgrid_error(PxGridConfig(node="127.0.0.1", port=port, auth="password", password="x"), ca_cert=cert)
    assert ers.status == 401
    for e in (ers, px):
        message = localize(e, "en")
        assert url in message and "Advanced options" not in message


def test_refused_credentials_point_at_the_base_url_override(tmp_path):
    with _tls_server(tmp_path) as (port, cert):
        url = f"https://127.0.0.1:{port}"
        ers = _ers_error(ISEConfig(pan="ise.example.local", ca_cert=cert, openapi=OpenAPIConfig(base_url=url)))
        px = _pxgrid_error(PxGridConfig(node="px1", base_url=url, auth="password", password="x"), ca_cert=cert)
    assert url in localize(ers, "en") and "clear that field to reach the PAN" in localize(ers, "en")
    assert url in localize(px, "fr") and "videz ce champ pour joindre le nœud" in localize(px, "fr")


def test_other_connection_errors_are_unchanged():
    e = _ers_error(ISEConfig(pan="127.0.0.1", openapi=OpenAPIConfig(port=1)))
    assert "ConnectError" in str(e) and isinstance(e.__cause__, httpx.ConnectError)
