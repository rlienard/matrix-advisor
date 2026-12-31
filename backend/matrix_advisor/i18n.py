"""User-facing messages in French and English.

API error messages and connection-test results are rendered in the global ``ui.language`` setting
(French by default). Errors raised deep in the code carry a :class:`Message`, a ``str`` holding the
French text (so logs and ``str(e)`` keep working) plus the key and parameters needed to render it
again in another language at the API boundary.
"""

from __future__ import annotations

from typing import Literal, Self

Lang = Literal["fr", "en"]
DEFAULT: Lang = "fr"

CATALOG: dict[str, dict[Lang, str]] = {
    # authentication
    "auth_required": {"fr": "Authentification requise.", "en": "Authentication required."},
    "password_needed": {"fr": "Saisissez votre mot de passe actuel.", "en": "Enter your current password."},
    "password_from_env": {
        "fr": "Le mot de passe est défini par la variable d’environnement MA_ADMIN_PASSWORD : changez-le là.",
        "en": "The password is set by the MA_ADMIN_PASSWORD environment variable: change it there.",
    },
    "password_length": {"fr": "Le nouveau mot de passe doit compter entre {min} et {max} caractères.",
                        "en": "The new password must have between {min} and {max} characters."},
    "profile_username_invalid": {"fr": "Nom d’utilisateur invalide : 1 à 64 caractères, « system » est réservé.",
                                 "en": "Invalid user name: 1 to 64 characters, “system” is reserved."},
    "profile_email_invalid": {"fr": "Adresse e-mail invalide.", "en": "Invalid e-mail address."},
    "profile_picture_invalid": {"fr": "Image refusée : PNG, JPEG ou WebP de {kb} Ko au plus.",
                                "en": "Picture rejected: PNG, JPEG or WebP, {kb} KB at most."},
    "passkey_name_invalid": {"fr": "Donnez un nom à la clé d’accès (64 caractères au plus).",
                             "en": "Give the passkey a name (64 characters at most)."},
    "passkey_exists": {"fr": "Cette clé d’accès est déjà enregistrée.", "en": "This passkey is already registered."},
    "passkey_unknown": {"fr": "Clé d’accès inconnue de Matrix Advisor.", "en": "Passkey unknown to Matrix Advisor."},
    "passkey_refused": {"fr": "Clé d’accès refusée : la vérification a échoué.",
                        "en": "Passkey rejected: the verification failed."},
    "passkey_expired": {"fr": "La demande a expiré. Recommencez.", "en": "The request has expired. Try again."},
    "passkey_needs_https": {"fr": "Les clés d’accès demandent HTTPS (ou localhost).",
                            "en": "Passkeys need HTTPS (or localhost)."},
    "passkey_needs_name": {
        "fr": "Les clés d’accès ne fonctionnent pas sur une adresse IP : ouvrez l’application par son nom.",
        "en": "Passkeys do not work on an IP address: open the application by its name.",
    },
    "wrong_password": {"fr": "Mot de passe incorrect.", "en": "Incorrect password."},
    # proposals
    "proposal_not_found": {"fr": "Proposition introuvable.", "en": "Proposal not found."},
    "proposal_decided": {"fr": "Proposition déjà traitée ({status}).", "en": "Proposal already decided ({status})."},
    "acl_has_errors": {"fr": "La SGACL contient des erreurs.", "en": "The SGACL contains errors."},
    "unknown_mode": {"fr": "Mode inconnu.", "en": "Unknown mode."},
    "reopen_rejected_only": {"fr": "Seule une proposition rejetée peut être rouverte.",
                             "en": "Only a rejected proposal can be reopened."},
    "external_no_cell": {
        "fr": "Source ou destination sans SGT : aucune cellule TrustSec ne peut porter ce contrat. "
              "Traitez ce flux sur le pare-feu de sortie, ou rejetez la proposition.",
        "en": "Source or destination without an SGT: no TrustSec cell can carry this contract. "
              "Handle this flow on the egress firewall, or reject the proposal.",
    },
    "inplace_refused": {"fr": "Modification sur place refusée : elle bloquerait du trafic d’autres paires.",
                        "en": "In-place change refused: it would block traffic of other pairs."},
    "unknown_sgt": {"fr": "SGT inconnu dans ISE : resynchronisez la matrice.",
                    "en": "SGT unknown to ISE: resynchronise the matrix."},
    "cell_read_failed": {"fr": "Lecture de la cellule impossible : {error}", "en": "Cannot read the cell: {error}"},
    "cell_changed": {"fr": "La cellule a été modifiée dans ISE depuis la proposition. Rien n’a été écrit.",
                     "en": "The cell was changed in ISE since the proposal. Nothing was written."},
    "sgacl_changed": {"fr": "{name} a été modifié dans ISE depuis la proposition.",
                      "en": "{name} was changed in ISE since the proposal."},
    "ise_write_refused": {"fr": "Écriture refusée par ISE : {error}", "en": "ISE refused the write: {error}"},
    # ISE / pxGrid
    "ise_auth_refused": {
        "fr": "Authentification refusée par {url} (vérifiez l’utilisateur ERS, son mot de passe et son rôle).{hint}",
        "en": "{url} refused the authentication (check the ERS user, its password and its role).{hint}",
    },
    "ise_override_hint": {
        "fr": " Cette adresse vient de « URL de base ERS/OpenAPI » (Options avancées), qui remplace le nœud PAN : "
              "videz ce champ pour joindre le PAN.",
        "en": " This address comes from “ERS/OpenAPI base URL” (Advanced options), which replaces the PAN node: "
              "clear that field to reach the PAN.",
    },
    "pxgrid_unauthorized": {
        "fr": "{op}: non autorisé par {url} (compte pxGrid « {client} » inconnu ou refusé).{hint}",
        "en": "{op}: unauthorised by {url} (pxGrid account “{client}” unknown or refused).{hint}",
    },
    "pxgrid_override_hint": {
        "fr": " Cette adresse vient de « URL de base pxGrid » (Options avancées), qui remplace le nœud pxGrid : "
              "videz ce champ pour joindre le nœud.",
        "en": " This address comes from “pxGrid base URL” (Advanced options), which replaces the pxGrid node: "
              "clear that field to reach the node.",
    },
    "ise_cert_untrusted": {
        "fr": "Certificat de {host} refusé : il n’est pas signé par une autorité de confiance. Importez la CA racine "
              "qui l’a signé dans « Chaîne de certification d’ISE » (Cluster ISE).",
        "en": "Certificate of {host} rejected: it is not signed by a trusted authority. Upload the root CA that "
              "signed it in “ISE certificate chain” (ISE cluster).",
    },
    "ise_cert_name_mismatch": {
        "fr": "Certificat de {host} refusé : il n’est pas émis pour « {name} ». Utilisez un nom ou une adresse IP "
              "présents dans le certificat (champ SAN).",
        "en": "Certificate of {host} rejected: it is not issued for “{name}”. Use a name or an IP address listed in "
              "the certificate (SAN field).",
    },
    "ise_cert_expired": {"fr": "Certificat de {host} refusé : le certificat, ou une CA de sa chaîne, a expiré.",
                         "en": "Certificate of {host} rejected: the certificate, or a CA in its chain, has expired."},
    "ise_cert_invalid": {"fr": "Certificat de {host} refusé : {reason}.",
                         "en": "Certificate of {host} rejected: {reason}."},
    "pxgrid_service_missing": {"fr": "service {service} introuvable (pxGrid activé ? compte approuvé ?)",
                               "en": "service {service} not found (pxGrid enabled? account approved?)"},
    "pxgrid_pubsub_missing": {"fr": "service pubsub introuvable", "en": "pubsub service not found"},
    "pxgrid_account_state": {"fr": "compte pxGrid {state} : approuvez « {client} » dans ISE",
                             "en": "pxGrid account {state}: approve “{client}” in ISE"},
    # LLM
    "llm_ipv4_refused": {"fr": "refus d’envoi : le message destiné au modèle contient une adresse IP",
                         "en": "not sent: the message for the model contains an IP address"},
    "llm_ipv6_refused": {"fr": "refus d’envoi : le message destiné au modèle contient une adresse IPv6",
                         "en": "not sent: the message for the model contains an IPv6 address"},
    "llm_not_json": {"fr": "réponse du modèle non JSON : {text}", "en": "model answer is not JSON: {text}"},
    "llm_model_missing": {"fr": "modèle {model} absent d’Ollama (ollama pull {model})",
                          "en": "model {model} not found in Ollama (ollama pull {model})"},
    "llm_models_unsupported": {"fr": "liste des modèles indisponible pour {provider} : saisissez le nom du modèle",
                               "en": "no model listing for {provider}: type the model name"},
    "llm_unreachable": {"fr": "{endpoint} injoignable ({error})", "en": "{endpoint} unreachable ({error})"},
    "llm_timeout": {"fr": "aucune réponse de {endpoint} après {seconds} s",
                    "en": "no answer from {endpoint} after {seconds} s"},
    # certificates (pxGrid client, ISE chain)
    "cert_invalid": {"fr": "Certificat illisible : un fichier PEM (.pem, .crt, .cer) est attendu.",
                     "en": "Unreadable certificate: a PEM file (.pem, .crt, .cer) is expected."},
    "key_invalid": {"fr": "Clé privée illisible, ou mot de passe de la clé incorrect.",
                    "en": "Unreadable private key, or wrong key password."},
    "key_mismatch": {"fr": "La clé privée ne correspond pas au certificat client.",
                     "en": "The private key does not match the client certificate."},
    "trust_import_failed": {"fr": "Import dans les certificats de confiance d’ISE refusé : {error}",
                            "en": "Import into the ISE trusted certificates refused: {error}"},
    # connection tests (Settings)
    "test_llm_ok_cloud": {
        "fr": "API joignable · modèle {model} disponible · {ms} ms. Aucune donnée réseau envoyée pendant le test.",
        "en": "API reachable · model {model} available · {ms} ms. No network data was sent during the test.",
    },
    "test_llm_ok_local": {
        "fr": "Endpoint joignable · modèle {model} disponible · {ms} ms. Aucune donnée réseau envoyée pendant le test.",
        "en": "Endpoint reachable · model {model} available · {ms} ms. No network data was sent during the test.",
    },
    "test_openapi_ok": {"fr": "OpenAPI : authentifié sur {pan} · {sgts} SGT.",
                        "en": "OpenAPI: authenticated on {pan} · {sgts} SGTs."},
    "test_openapi_failed": {"fr": "OpenAPI : {error}", "en": "OpenAPI: {error}"},
    "test_pxgrid_ok": {"fr": "pxGrid : client « {client} » approuvé.", "en": "pxGrid: client “{client}” approved."},
    "test_pxgrid_pending": {"fr": "pxGrid : compte {state}, à approuver dans ISE (Administration > pxGrid).",
                            "en": "pxGrid: account {state}, to approve in ISE (Administration > pxGrid)."},
    "test_pxgrid_failed": {"fr": "pxGrid : {error}", "en": "pxGrid: {error}"},
    "test_pxgrid_not_configured": {"fr": "pxGrid : aucun nœud configuré.", "en": "pxGrid: no node configured."},
    "test_pxgrid_no_account": {
        "fr": "pxGrid : pas encore de mot de passe. Une fois la configuration enregistrée, le compte « {client} » est "
              "créé dans ISE sous une minute. Approuvez-le (Administration > pxGrid), puis relancez le test.",
        "en": "pxGrid: no password yet. Once the settings are saved, the account “{client}” is created in ISE within a minute. "
              "Approve it (Administration > pxGrid), then run the test again.",
    },
    "test_pxgrid_node": {"fr": "nœud {node}", "en": "node {node}"},
    "test_tls_unverified": {"fr": "Attention : certificat TLS non vérifié.",
                            "en": "Warning: TLS certificate not verified."},
    "test_exporters_invalid": {"fr": "Exporteurs autorisés invalides : {error}",
                               "en": "Invalid allowed exporters: {error}"},
    "test_goflow_missing": {
        "fr": "Aucune sortie GoFlow2 trouvée ({path}). GoFlow2 est-il démarré avec -transport.file sur ce chemin ?",
        "en": "No GoFlow2 output found ({path}). Is GoFlow2 running with -transport.file on this path?",
    },
    "test_goflow_stale": {
        "fr": "GoFlow2 n’a rien écrit depuis {age} s : aucun flux reçu sur les ports {ipfix}/{v9} ?",
        "en": "GoFlow2 has written nothing for {age} s: no flows received on ports {ipfix}/{v9}?",
    },
    "test_goflow_ok": {"fr": "GoFlow2 actif · environ {rate} flux/s agrégés · dernier flux {last} UTC.",
                       "en": "GoFlow2 running · about {rate} flows/s aggregated · last flow {last} UTC."},
    "test_goflow_waiting": {"fr": "GoFlow2 actif, en attente des premiers flux.",
                            "en": "GoFlow2 running, waiting for the first flows."},
    "test_splunk_ok": {"fr": "Splunk HEC : événement de test accepté (index {index}).",
                       "en": "Splunk HEC: test event accepted (index {index})."},
    "test_splunk_failed": {"fr": "Splunk HEC : {error}", "en": "Splunk HEC: {error}"},
    "test_ti_no_feed": {"fr": "Renseignement sur les menaces : aucun flux configuré.",
                        "en": "Threat intelligence: no feed configured."},
    "test_ti_failed": {"fr": "Flux {feed} illisible : {error}", "en": "Cannot read feed {feed}: {error}"},
    "test_ti_ok": {"fr": "{feeds} flux chargé(s) · {indicators} indicateur(s) (adresses ou réseaux).",
                   "en": "{feeds} feed(s) loaded · {indicators} indicator(s) (addresses or networks)."},
}


def _render(key: str, lang: str, params: dict) -> str:
    texts = CATALOG[key]
    text = texts.get(lang) or texts[DEFAULT]
    return text.format(**{k: localize(v, lang) for k, v in params.items()}) if params else text


class Message(str):
    """A catalog message: the French text, re-renderable in another language with :meth:`render`."""

    key: str
    params: dict

    def __new__(cls, key: str, **params) -> Self:
        obj = super().__new__(cls, _render(key, DEFAULT, params))
        obj.key, obj.params = key, params
        return obj

    def render(self, lang: str) -> str:
        return _render(self.key, lang, self.params)


def localize(value, lang: str):
    """Render a Message (or an exception carrying one) in ``lang``; other values are returned unchanged."""
    if isinstance(value, BaseException):
        arg = value.args[0] if value.args else None
        return arg.render(lang) if isinstance(arg, Message) else str(value)
    if isinstance(value, Message):
        return value.render(lang)
    return value


def message_of(e: BaseException) -> str:
    """The exception's Message when it carries one (kept for later localisation), else ``str(e)``."""
    arg = e.args[0] if e.args else None
    return arg if isinstance(arg, Message) else str(e)
