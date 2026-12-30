"""Explicit messages for TLS certificate failures towards ISE (ERS/OpenAPI and pxGrid)."""

from __future__ import annotations

import ssl

import httpx

from ..i18n import Message

# OpenSSL X509_V_ERR_* codes
_EXPIRED = {10}
_UNTRUSTED = {18, 19, 20, 21}  # self-signed certificate or chain, issuer not found
_NAME_MISMATCH = {62, 64}  # host name, IP address


def certificate_error(e: BaseException, url: httpx.URL | str) -> Message | None:
    """The message for a certificate verification failure behind ``e``, or None for any other error."""
    cause: BaseException | None = e
    while cause is not None and not isinstance(cause, ssl.SSLCertVerificationError):
        cause = cause.__cause__ or cause.__context__
    if cause is None:
        return None
    url = httpx.URL(url)
    host = f"{url.host}:{url.port or 443}"
    if cause.verify_code in _UNTRUSTED:
        return Message("ise_cert_untrusted", host=host)
    if cause.verify_code in _NAME_MISMATCH:
        return Message("ise_cert_name_mismatch", host=host, name=url.host)
    if cause.verify_code in _EXPIRED:
        return Message("ise_cert_expired", host=host)
    return Message("ise_cert_invalid", host=host, reason=cause.verify_message)
