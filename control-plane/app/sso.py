"""
Single sign-on: OpenID Connect (Keycloak) and LDAP / Active Directory.

Both are off until configured with environment variables. A user from an identity provider
gets a row in `users` (auth_source 'oidc' or 'ldap', password_hash '!' which never verifies),
and the platform role is recomputed from the provider's roles / groups at every login, so
the provider stays the source of truth. Local accounts keep working: the bootstrap admin can
still log in when the provider is down.
"""
import base64
import hashlib
import logging
import os
import re
import secrets
import ssl
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from . import store

log = logging.getLogger(__name__)


class SSOError(Exception):
    """Login refused; the message is shown on the login page."""


def _env(name: str, default: str = "") -> str:
    """Empty counts as unset: compose passes every variable, empty when not configured."""
    return os.getenv(name, "").strip() or default


def _env_list(name: str, default: str = "") -> list[str]:
    return [item.strip().lower().lstrip("/") for item in _env(name, default).split(",") if item.strip()]


def _env_flag(name: str, default: bool) -> bool:
    value = _env(name).lower()
    return default if not value else value in ("1", "true", "yes", "on")


# ── Role mapping (shared by OIDC and LDAP) ─────────────────────────────────────
# Names of provider roles or groups; a Keycloak group path (/team/mcp-admin), an LDAP group DN
# (cn=mcp-admin,ou=groups,...) and a plain name all match by their last element.
ADMIN_GROUPS = _env_list("AGENTIS_SSO_ADMIN_GROUPS", "mcp-admin")
READ_WRITE_GROUPS = _env_list("AGENTIS_SSO_READ_WRITE_GROUPS", "mcp-read-write")
READ_ONLY_GROUPS = _env_list("AGENTIS_SSO_READ_ONLY_GROUPS", "mcp-read-only")
# Role for a provider user in none of the groups above; empty = no access.
DEFAULT_ROLE = _env("AGENTIS_SSO_DEFAULT_ROLE", "")
# CA bundle for a provider with an internal certificate; AGENTIS_SSO_VERIFY_TLS=false only for tests.
CA_FILE = _env("AGENTIS_SSO_CA_FILE", "")
VERIFY_TLS = _env_flag("AGENTIS_SSO_VERIFY_TLS", True)

PUBLIC_URL = os.getenv("AGENTIS_PUBLIC_URL", "http://localhost:18100").rstrip("/")
_ROLES = ("read_only", "read_write", "admin")


def role_for(groups: list[str]) -> str | None:
    names: set[str] = set()
    for group in groups:
        name = str(group).strip().lower().lstrip("/")
        names.add(name)
        names.add(name.rsplit("/", 1)[-1])
        if name.startswith("cn="):
            names.add(name.split(",", 1)[0][3:].strip())
    for role, wanted in (("admin", ADMIN_GROUPS), ("read_write", READ_WRITE_GROUPS), ("read_only", READ_ONLY_GROUPS)):
        if names & set(wanted):
            return role
    return DEFAULT_ROLE if DEFAULT_ROLE in _ROLES else None


def provision_user(source: str, external_id: str, username: str, groups: list[str]) -> dict[str, Any]:
    """Find or create the platform account of a provider user and set its role from the groups."""
    role = role_for(groups)
    if not role:
        raise SSOError("Brak dostępu: konto nie należy do żadnej grupy uprawnionej do Agentis")
    username = re.sub(r"[^a-zA-Z0-9._@-]", "", username)[:80]
    if not username:
        raise SSOError("Dostawca tożsamości nie przekazał nazwy użytkownika")
    row = store.one("SELECT * FROM users WHERE auth_source=? AND external_id=?", (source, external_id))
    now = store.now_iso()
    if row is None:
        # Never take over an existing account (e.g. the local admin) because the name matches.
        if store.one("SELECT id FROM users WHERE username=?", (username,)):
            raise SSOError(f"Login {username} jest już zajęty przez inne konto platformy — poproś administratora o zmianę")
        store.execute(
            "INSERT INTO users(username,password_hash,role,active,auth_source,external_id,created_at,updated_at) "
            "VALUES(?,?,?,1,?,?,?,?)",
            (username, "!", role, source, external_id, now, now),
        )
        store.audit(username, "sso_user_created", "user", username, {"source": source, "role": role})
        row = store.one("SELECT * FROM users WHERE auth_source=? AND external_id=?", (source, external_id))
    elif not row["active"]:
        raise SSOError("Konto jest wyłączone przez administratora platformy")
    elif row["role"] != role:
        store.execute("UPDATE users SET role=?, updated_at=? WHERE id=?", (role, now, row["id"]))
        store.audit(row["username"], "sso_role_changed", "user", row["username"], {"from": row["role"], "to": role})
    return {**row, "role": role}


# ── OpenID Connect (Keycloak) ──────────────────────────────────────────────────
OIDC_ISSUER = _env("AGENTIS_OIDC_ISSUER", "").rstrip("/")  # e.g. https://sso.example/realms/main
OIDC_CLIENT_ID = _env("AGENTIS_OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = _env("AGENTIS_OIDC_CLIENT_SECRET", "")  # empty = public client (PKCE only)
OIDC_SCOPES = _env("AGENTIS_OIDC_SCOPES", "openid profile email")
OIDC_USERNAME_CLAIM = _env("AGENTIS_OIDC_USERNAME_CLAIM", "preferred_username")
OIDC_LABEL = _env("AGENTIS_OIDC_LABEL", "Keycloak")
_LOGIN_MAX_AGE_SECONDS = 600
_SIGNING_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]
_cache: dict[str, Any] = {}


def oidc_enabled() -> bool:
    return bool(OIDC_ISSUER and OIDC_CLIENT_ID)


def _redirect_uri() -> str:
    return f"{PUBLIC_URL}/login/oidc/callback"


def _http() -> httpx.Client:
    return httpx.Client(verify=(CA_FILE or True) if VERIFY_TLS else False, timeout=10)


def _discovery() -> dict[str, Any]:
    cached = _cache.get("discovery")
    if cached and cached[0] > time.monotonic():
        return cached[1]
    try:
        with _http() as client:
            doc = client.get(f"{OIDC_ISSUER}/.well-known/openid-configuration").raise_for_status().json()
    except (httpx.HTTPError, ValueError) as exc:
        raise SSOError(f"{OIDC_LABEL} jest niedostępny") from exc
    if doc.get("issuer", "").rstrip("/") != OIDC_ISSUER:
        raise SSOError(f"{OIDC_LABEL}: issuer {doc.get('issuer')!r} nie zgadza się z AGENTIS_OIDC_ISSUER")
    _cache["discovery"] = (time.monotonic() + 3600, doc)
    return doc


def _signing_key(kid: str | None) -> Any:
    for refresh in (False, True):
        keys = _cache.get("jwks")
        if refresh or keys is None:
            with _http() as client:
                keys = jwt.PyJWKSet.from_dict(client.get(_discovery()["jwks_uri"]).raise_for_status().json())
            _cache["jwks"] = keys
        for key in keys.keys:
            if kid is None or key.key_id == kid:
                return key.key
    raise SSOError(f"{OIDC_LABEL}: nieznany klucz podpisu tokenu")


def _decode(token: str, audience: str | None) -> dict[str, Any]:
    header = jwt.get_unverified_header(token)
    if header.get("alg") not in _SIGNING_ALGORITHMS:
        raise SSOError(f"{OIDC_LABEL}: niedozwolony algorytm podpisu tokenu")
    return jwt.decode(
        token, _signing_key(header.get("kid")), algorithms=[header["alg"]], audience=audience,
        issuer=OIDC_ISSUER, leeway=30, options={"verify_aud": audience is not None},
    )


def oidc_start(next_url: str) -> tuple[str, str]:
    """Authorization URL and the state value the browser has to bring back."""
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=_LOGIN_MAX_AGE_SECONDS)).isoformat()
    store.execute("DELETE FROM oidc_logins WHERE created_at < ?", (cutoff,))
    store.execute(
        "INSERT INTO oidc_logins(state, nonce, verifier, next_url, created_at) VALUES (?, ?, ?, ?, ?)",
        (state, nonce, verifier, next_url, store.now_iso()),
    )
    query = urlencode({
        "response_type": "code", "client_id": OIDC_CLIENT_ID, "redirect_uri": _redirect_uri(),
        "scope": OIDC_SCOPES, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    return f"{_discovery()['authorization_endpoint']}?{query}", state


def oidc_finish(code: str, state: str) -> tuple[dict[str, Any], str, str]:
    """Exchange the code; returns (user, id_token, next_url)."""
    with store.db() as conn:
        login = conn.execute("SELECT * FROM oidc_logins WHERE state=?", (state,)).fetchone()
        conn.execute("DELETE FROM oidc_logins WHERE state=?", (state,))
    if not login or not code:
        raise SSOError("Sesja logowania wygasła — spróbuj ponownie")
    created = datetime.fromisoformat(login["created_at"])
    if (datetime.now(timezone.utc) - created).total_seconds() > _LOGIN_MAX_AGE_SECONDS:
        raise SSOError("Sesja logowania wygasła — spróbuj ponownie")
    data = {
        "grant_type": "authorization_code", "code": code, "redirect_uri": _redirect_uri(),
        "client_id": OIDC_CLIENT_ID, "code_verifier": login["verifier"],
    }
    if OIDC_CLIENT_SECRET:
        data["client_secret"] = OIDC_CLIENT_SECRET
    try:
        with _http() as client:
            response = client.post(_discovery()["token_endpoint"], data=data)
        tokens = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise SSOError(f"{OIDC_LABEL} jest niedostępny") from exc
    if response.status_code != 200 or "id_token" not in tokens:
        raise SSOError(f"{OIDC_LABEL} odrzucił logowanie: {tokens.get('error_description') or tokens.get('error') or response.status_code}")
    try:
        claims = _decode(tokens["id_token"], audience=OIDC_CLIENT_ID)
    except jwt.PyJWTError as exc:
        raise SSOError(f"{OIDC_LABEL}: nieprawidłowy token ({exc})") from exc
    if not secrets.compare_digest(str(claims.get("nonce", "")), login["nonce"]):
        raise SSOError(f"{OIDC_LABEL}: nieprawidłowy token (nonce)")
    # Keycloak puts realm / client roles into the access token only; it came from the token
    # endpoint together with the ID token, and its signature is checked like the ID token's.
    access: dict[str, Any] = {}
    try:
        access = _decode(tokens.get("access_token", ""), audience=None)
        if access.get("azp") not in (None, OIDC_CLIENT_ID) or access.get("sub") != claims.get("sub"):
            access = {}
    except jwt.PyJWTError:
        pass
    groups: list[str] = []
    for source in (claims, access):
        groups += list(source.get("groups") or [])
        groups += list((source.get("realm_access") or {}).get("roles") or [])
        groups += list(((source.get("resource_access") or {}).get(OIDC_CLIENT_ID) or {}).get("roles") or [])
    username = str(claims.get(OIDC_USERNAME_CLAIM) or access.get(OIDC_USERNAME_CLAIM) or claims["sub"])
    user = provision_user("oidc", str(claims["sub"]), username, groups)
    return user, tokens["id_token"], login["next_url"]


def oidc_logout_url(id_token: str) -> str | None:
    """Ends the Keycloak session too; None when the provider has no logout endpoint."""
    try:
        endpoint = _discovery().get("end_session_endpoint")
    except SSOError:
        return None
    if not endpoint:
        return None
    params = {"client_id": OIDC_CLIENT_ID, "post_logout_redirect_uri": f"{PUBLIC_URL}/login"}
    if id_token:
        params["id_token_hint"] = id_token
    return f"{endpoint}?{urlencode(params)}"


# ── LDAP / Active Directory ────────────────────────────────────────────────────
LDAP_URL = _env("AGENTIS_LDAP_URL", "")  # ldaps://dc.example:636 or ldap://...
LDAP_STARTTLS = _env_flag("AGENTIS_LDAP_STARTTLS", False)
LDAP_BIND_DN = _env("AGENTIS_LDAP_BIND_DN", "")  # service account used to find the user
LDAP_BIND_PASSWORD = os.getenv("AGENTIS_LDAP_BIND_PASSWORD", "")
LDAP_USER_BASE_DN = _env("AGENTIS_LDAP_USER_BASE_DN", "")
LDAP_USER_FILTER = _env("AGENTIS_LDAP_USER_FILTER", "(|(uid={username})(sAMAccountName={username}))")
LDAP_GROUP_ATTR = _env("AGENTIS_LDAP_GROUP_ATTR", "memberOf")
# Optional group search for directories without memberOf (plain OpenLDAP).
LDAP_GROUP_BASE_DN = _env("AGENTIS_LDAP_GROUP_BASE_DN", "")
LDAP_GROUP_FILTER = _env("AGENTIS_LDAP_GROUP_FILTER", "(|(member={user_dn})(uniqueMember={user_dn})(memberUid={username}))")


def ldap_enabled() -> bool:
    return bool(LDAP_URL and LDAP_USER_BASE_DN)


def ldap_login(username: str, password: str) -> dict[str, Any] | None:
    """Platform account for valid directory credentials; None when they are wrong."""
    from ldap3 import NONE, SUBTREE, Connection, Server, Tls
    from ldap3.core.exceptions import LDAPCommunicationError, LDAPException
    from ldap3.utils.conv import escape_filter_chars

    # An empty password is an unauthenticated bind, which many servers accept for any DN.
    if not username or not password:
        return None
    tls = Tls(validate=ssl.CERT_REQUIRED if VERIFY_TLS else ssl.CERT_NONE, ca_certs_file=CA_FILE or None)
    # No schema download: with it ldap3 rejects filters naming attributes this directory lacks,
    # and the default filter names both uid (OpenLDAP) and sAMAccountName (Active Directory).
    server = Server(LDAP_URL, use_ssl=LDAP_URL.lower().startswith("ldaps://"), tls=tls,
                    connect_timeout=5, get_info=NONE)

    def connect(user: str | None, secret: str | None) -> Connection:
        conn = Connection(server, user=user, password=secret, receive_timeout=10)
        conn.open()
        if LDAP_STARTTLS:
            conn.start_tls()
        return conn

    service = user_conn = None
    try:
        service = connect(LDAP_BIND_DN or None, LDAP_BIND_PASSWORD or None)
        if not service.bind():
            raise SSOError("Konto serwisowe LDAP nie może się zalogować (AGENTIS_LDAP_BIND_DN)")
        service.search(
            LDAP_USER_BASE_DN, LDAP_USER_FILTER.format(username=escape_filter_chars(username)),
            SUBTREE, attributes=[LDAP_GROUP_ATTR] if LDAP_GROUP_ATTR else [],
        )
        if len(service.entries) != 1:
            return None
        entry = service.entries[0]
        user_dn = entry.entry_dn
        user_conn = connect(user_dn, password)
        if not user_conn.bind():
            return None
        groups = [str(g) for g in entry.entry_attributes_as_dict.get(LDAP_GROUP_ATTR, [])] if LDAP_GROUP_ATTR else []
        if LDAP_GROUP_BASE_DN:
            service.search(
                LDAP_GROUP_BASE_DN,
                LDAP_GROUP_FILTER.format(user_dn=escape_filter_chars(user_dn), username=escape_filter_chars(username)),
                SUBTREE, attributes=[],
            )
            groups += [group.entry_dn for group in service.entries]
    except LDAPCommunicationError as exc:
        log.warning("LDAP unreachable: %s", exc)
        raise SSOError("Serwer LDAP jest niedostępny") from exc
    except LDAPException as exc:
        log.error("LDAP error: %s", exc)
        raise SSOError("Błąd LDAP — sprawdź konfigurację AGENTIS_LDAP_* (szczegóły w logu)") from exc
    finally:
        for conn in (service, user_conn):
            if conn is not None:
                conn.unbind()
    return provision_user("ldap", username.lower(), username, groups)
