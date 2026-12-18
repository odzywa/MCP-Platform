"""Login, logout, registration, user settings and user administration."""
import os
import re
import secrets
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from markupsafe import Markup

from .. import queries as sql
from .. import sso, store, totp
from ..auth import create_session, current_user, delete_session, hash_password, verify_password
from ..config import AUTH_COOKIE, SESSION_TTL_H
from ..rendering import render
from ..services import safe_return_to
from ..web import render_page

try:  # QR code for authenticator setup; without it the secret is shown as text only
    import segno
except ImportError:  # pragma: no cover
    segno = None


router = APIRouter()


_SECURE_COOKIES = os.getenv("MCP_HTTPS_ONLY", "").lower() in ("1", "true", "yes")
# Binds an OIDC login to the browser that started it (login CSRF).
_OIDC_STATE_COOKIE = "mcp_oidc_state"


def _login_error(message: str, next_url: str) -> RedirectResponse:
    return RedirectResponse(f"/login?error={quote(message)}&next={quote(next_url)}", status_code=303)


def _logged_in(user: dict[str, Any], next_url: str, id_token: str = "") -> RedirectResponse:
    token = create_session(user["id"], user["username"], user["role"], id_token)
    store.audit(user["username"], "login", "user", user["username"], {"source": user.get("auth_source") or "local"})
    resp = RedirectResponse(next_url, status_code=303)
    resp.set_cookie(AUTH_COOKIE, token, httponly=True, samesite="lax",
                    max_age=SESSION_TTL_H * 3600, secure=_SECURE_COOKIES)
    return resp


@router.get("/login", response_class=HTMLResponse)
def login_page(error: str = "", next: str = "/") -> str:
    return render(
        "auth/login.html", title='Logowanie', error=error, next=next,
        oidc_label=sso.OIDC_LABEL if sso.oidc_enabled() else "", ldap_enabled=sso.ldap_enabled(),
    )


@router.post("/login")
async def login_post(request: Request) -> Any:
    form = await request.form()
    username = str(form.get("username") or "").strip()
    password = str(form.get("password") or "")
    next_url = safe_return_to(str(form.get("next") or ""), "/")
    user = store.one("SELECT * FROM users WHERE username=?", (username,))
    source = (user or {}).get("auth_source") or "local"
    if user and source == "local":
        if not user["active"] or not verify_password(password, user["password_hash"]):
            user = None
    elif sso.ldap_enabled() and source in ("local", "ldap"):
        # Unknown login or an account that came from LDAP: the directory decides.
        try:
            user = sso.ldap_login(username, password)
        except sso.SSOError as exc:
            return _login_error(str(exc), next_url)
    else:
        user = None  # an OIDC account logs in through the provider only
    if not user:
        return _login_error("Nieprawidłowy login lub hasło", next_url)
    return _logged_in(user, next_url)


@router.get("/login/oidc")
def login_oidc(next: str = "/") -> Any:
    next_url = safe_return_to(next, "/")
    if not sso.oidc_enabled():
        return _login_error("Logowanie przez SSO nie jest skonfigurowane", next_url)
    try:
        url, state = sso.oidc_start(next_url)
    except sso.SSOError as exc:
        return _login_error(str(exc), next_url)
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(_OIDC_STATE_COOKIE, state, httponly=True, samesite="lax", max_age=600,
                    secure=_SECURE_COOKIES, path="/login/oidc")
    return resp


@router.get("/login/oidc/callback")
def login_oidc_callback(request: Request, code: str = "", state: str = "", error: str = "",
                        error_description: str = "") -> Any:
    if error:
        return _login_error(f"{sso.OIDC_LABEL}: {error_description or error}", "/")
    if not state or not secrets.compare_digest(request.cookies.get(_OIDC_STATE_COOKIE, ""), state):
        return _login_error("Sesja logowania wygasła — spróbuj ponownie", "/")
    try:
        user, id_token, next_url = sso.oidc_finish(code, state)
    except sso.SSOError as exc:
        return _login_error(str(exc), "/")
    resp = _logged_in(user, safe_return_to(next_url, "/"), id_token)
    resp.delete_cookie(_OIDC_STATE_COOKIE, path="/login/oidc")
    return resp


@router.post("/logout")
async def logout(request: Request) -> Any:
    token = request.cookies.get(AUTH_COOKIE, "")
    session = store.one("SELECT id_token FROM sessions WHERE token=?", (token,)) if token else None
    if token:
        delete_session(token)
    target = "/login"
    if session and session["id_token"] and sso.oidc_enabled():
        target = sso.oidc_logout_url(session["id_token"]) or target
    resp = RedirectResponse(target, status_code=303)
    resp.delete_cookie(AUTH_COOKIE)
    return resp


@router.get("/register", response_class=HTMLResponse)
def register_page(error: str = "", ok: str = "") -> str:
    return render("auth/register.html", title='Rejestracja', error=error, ok=ok)


@router.post("/register")
async def register_post(request: Request) -> Any:
    form = await request.form()
    username = re.sub(r"[^a-zA-Z0-9._-]", "", str(form.get("username") or "")).strip()
    password = str(form.get("password") or "")
    password2 = str(form.get("password2") or "")
    role = str(form.get("requested_role") or "read_write")
    if role not in {"read_only", "read_write"}:
        role = "read_write"
    if not username or len(username) < 2:
        return RedirectResponse(f"/register?error={quote('Login musi mieć min. 2 znaki')}", status_code=303)
    if len(password) < 6:
        return RedirectResponse(f"/register?error={quote('Hasło musi mieć min. 6 znaków')}", status_code=303)
    if password != password2:
        return RedirectResponse(f"/register?error={quote('Hasła nie są zgodne')}", status_code=303)
    if store.one("SELECT id FROM users WHERE username=?", (username,)):
        return RedirectResponse(f"/register?error={quote('Ten login jest już zajęty')}", status_code=303)
    if store.one("SELECT id FROM registration_requests WHERE username=? AND status='pending'", (username,)):
        return RedirectResponse(f"/register?error={quote('Prośba o ten login już oczekuje na akceptację')}", status_code=303)
    store.execute(
        "INSERT INTO registration_requests(username,password_hash,status,requested_role,created_at,updated_at) VALUES(?,?,?,?,?,?)",
        (username, hash_password(password), "pending", role, store.now_iso(), store.now_iso()),
    )
    store.audit("system", "registration_request", "user", username, {"role": role})
    return RedirectResponse(f"/register?ok={quote('Prośba wysłana! Administrator otrzyma powiadomienie i wkrótce aktywuje Twoje konto.')}", status_code=303)


@router.get("/user/settings", response_class=HTMLResponse)
def user_settings_page(error: str = "", ok: str = "") -> str:
    user = current_user.get() or {}
    account = store.one("SELECT role, totp_secret, totp_enabled, auth_source FROM users WHERE id=?", (user.get("user_id"),)) or {}
    # A generated but not yet confirmed secret: show the QR code until the first valid code arrives.
    pending_secret = account.get("totp_secret") if account.get("totp_secret") and not account.get("totp_enabled") else ""
    totp_qr = ""
    if pending_secret and segno is not None:
        uri = totp.provisioning_uri(pending_secret, user.get("username", "user"))
        totp_qr = Markup(segno.make(uri, error="m").svg_inline(scale=5, border=3, dark="#000000", light="#ffffff"))
    return render_page(
        "settings",
        "pages/user_settings.html",
        error=error,
        ok=ok,
        user=user,
        totp_enabled=bool(account.get("totp_enabled")),
        totp_secret=pending_secret,
        totp_qr=totp_qr,
        can_approve=account.get("role") in ("admin", "read_write"),
        # SSO accounts have no platform password: it is changed at the provider
        local_account=(account.get("auth_source") or "local") == "local",
    )


def _own_account() -> dict[str, Any] | None:
    """The logged-in user's row; None for the service API token (it has no account)."""
    user = current_user.get() or {}
    if not user.get("user_id"):
        return None
    return store.one("SELECT * FROM users WHERE id=?", (user["user_id"],))


def _settings_redirect(**message: str) -> RedirectResponse:
    query = "&".join(f"{key}={quote(value)}" for key, value in message.items())
    return RedirectResponse(f"/user/settings?{query}#totp", status_code=303)


@router.post("/api/user/totp/setup")
async def totp_setup() -> Any:
    """Generate a new secret; it becomes active only after the first valid code (totp_enable)."""
    account = _own_account()
    if not account:
        raise HTTPException(status_code=403, detail="Wymagane zalogowanie na konto użytkownika")
    if account["totp_enabled"]:
        return _settings_redirect(error="Aplikacja uwierzytelniająca jest już włączona")
    store.execute(
        "UPDATE users SET totp_secret=?, totp_enabled=0, totp_last_step=0, updated_at=? WHERE id=?",
        (totp.generate_secret(), store.now_iso(), account["id"]),
    )
    return _settings_redirect(ok="Zeskanuj kod QR i wpisz pierwszy kod z aplikacji")


@router.post("/api/user/totp/enable")
async def totp_enable(request: Request) -> Any:
    account = _own_account()
    if not account:
        raise HTTPException(status_code=403, detail="Wymagane zalogowanie na konto użytkownika")
    form = await request.form()
    code = re.sub(r"\D", "", str(form.get("code") or ""))
    if not account["totp_secret"] or account["totp_enabled"]:
        return _settings_redirect(error="Najpierw wygeneruj kod QR")
    step = totp.verify(account["totp_secret"], code)
    if step is None:
        return _settings_redirect(error="Nieprawidłowy kod — sprawdź godzinę w telefonie i spróbuj ponownie")
    store.execute(
        "UPDATE users SET totp_enabled=1, totp_last_step=?, updated_at=? WHERE id=?",
        (step, store.now_iso(), account["id"]),
    )
    store.audit(account["username"], "totp_enabled", "user", account["username"], {})
    return _settings_redirect(ok="Aplikacja uwierzytelniająca włączona — możesz zatwierdzać operacje kodem w czacie")


@router.post("/api/user/totp/disable")
async def totp_disable(request: Request) -> Any:
    account = _own_account()
    if not account:
        raise HTTPException(status_code=403, detail="Wymagane zalogowanie na konto użytkownika")
    form = await request.form()
    if (account["auth_source"] or "local") == "local":
        if not verify_password(str(form.get("current_password") or ""), account["password_hash"]):
            return _settings_redirect(error="Nieprawidłowe hasło")
    elif totp.verify(account["totp_secret"], re.sub(r"\D", "", str(form.get("code") or ""))) is None:
        # No platform password for an SSO account — a current code proves it is the owner.
        return _settings_redirect(error="Nieprawidłowy kod z aplikacji")
    store.execute(
        "UPDATE users SET totp_secret='', totp_enabled=0, totp_last_step=0, updated_at=? WHERE id=?",
        (store.now_iso(), account["id"]),
    )
    store.audit(account["username"], "totp_disabled", "user", account["username"], {})
    return _settings_redirect(ok="Aplikacja uwierzytelniająca wyłączona")


@router.post("/api/user/change-password")
async def change_password(request: Request) -> Any:
    user = current_user.get()
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    current_pw = str(form.get("current_password") or "")
    new_pw = str(form.get("new_password") or "")
    new_pw2 = str(form.get("new_password2") or "")
    db_user = store.one("SELECT * FROM users WHERE id=?", (user["user_id"],))
    if db_user and (db_user["auth_source"] or "local") != "local":
        return RedirectResponse(f"/user/settings?error={quote('Hasło konta SSO zmienia się u dostawcy tożsamości')}", status_code=303)
    if not db_user or not verify_password(current_pw, db_user["password_hash"]):
        return RedirectResponse(f"/user/settings?error={quote('Nieprawidłowe aktualne hasło')}", status_code=303)
    if len(new_pw) < 6:
        return RedirectResponse(f"/user/settings?error={quote('Nowe hasło musi mieć min. 6 znaków')}", status_code=303)
    if new_pw != new_pw2:
        return RedirectResponse(f"/user/settings?error={quote('Hasła nie są zgodne')}", status_code=303)
    store.execute("UPDATE users SET password_hash=?,updated_at=? WHERE id=?", (hash_password(new_pw), store.now_iso(), db_user["id"]))
    store.audit("admin", "change_password", "user", db_user["username"], {})
    return RedirectResponse(f"/user/settings?ok={quote('Hasło zostało zmienione!')}", status_code=303)


@router.get("/admin/users", response_class=HTMLResponse)
def admin_users_page(ok: str = "") -> str:
    users = store.rows("SELECT * FROM users ORDER BY role, username")
    requests = store.rows("SELECT * FROM registration_requests WHERE status='pending' ORDER BY created_at")

    return render_page('admin', 'pages/admin_users.html', ok=ok, requests=requests, users=users)


@router.post("/admin/users/approve/{req_id}")
async def approve_registration(req_id: int, request: Request) -> Any:
    form = await request.form()
    role = str(form.get("role") or "read_only")
    if role not in {"read_only", "read_write", "admin"}:
        role = "read_only"
    req = store.one("SELECT * FROM registration_requests WHERE id=?", (req_id,))
    if not req:
        raise HTTPException(404, "Request not found")
    store.execute(
        "INSERT OR IGNORE INTO users(username,password_hash,role,active,created_at,updated_at) VALUES(?,?,?,1,?,?)",
        (req["username"], req["password_hash"], role, store.now_iso(), store.now_iso()),
    )
    store.execute("UPDATE registration_requests SET status='approved',updated_at=? WHERE id=?", (store.now_iso(), req_id))
    store.audit("admin", "approve_registration", "user", req["username"], {"role": role})
    msg = f"Konto {req['username']} aktywowane z rolą {role}"
    return RedirectResponse(f"/admin/users?ok={quote(msg)}", status_code=303)


@router.post("/admin/users/reject/{req_id}")
async def reject_registration(req_id: int) -> Any:
    req = store.one("SELECT username FROM registration_requests WHERE id=?", (req_id,))
    store.execute("UPDATE registration_requests SET status='rejected',updated_at=? WHERE id=?", (store.now_iso(), req_id))
    store.audit("admin", "reject_registration", "user", (req or {}).get("username", "?"), {})
    return RedirectResponse(f"/admin/users?ok={quote('Prośba odrzucona.')}", status_code=303)


@router.post("/admin/users/role/{user_id}")
async def change_user_role(user_id: int, request: Request) -> Any:
    form = await request.form()
    role = str(form.get("role") or "read_only")
    if role not in {"read_only", "read_write", "admin"}:
        raise HTTPException(400, "Invalid role")
    u = store.one("SELECT username, auth_source FROM users WHERE id=?", (user_id,))
    if u and (u["auth_source"] or "local") != "local":
        raise HTTPException(400, "Rola konta SSO wynika z grup u dostawcy tożsamości")
    store.execute("UPDATE users SET role=?,updated_at=? WHERE id=?", (role, store.now_iso(), user_id))
    # Invalidate existing sessions for this user
    store.execute(sql.DELETE_SESSIONS_BY_USER, (user_id,))
    store.audit("admin", "change_role", "user", (u or {}).get("username", "?"), {"role": role})
    return RedirectResponse(f"/admin/users?ok={quote('Rola zmieniona.')}", status_code=303)


@router.post("/admin/users/toggle/{user_id}")
async def toggle_user(user_id: int) -> Any:
    u = store.one("SELECT username, active FROM users WHERE id=?", (user_id,))
    if not u:
        raise HTTPException(404)
    new_active = 0 if u["active"] else 1
    store.execute("UPDATE users SET active=?,updated_at=? WHERE id=?", (new_active, store.now_iso(), user_id))
    if not new_active:
        store.execute(sql.DELETE_SESSIONS_BY_USER, (user_id,))
    store.audit("admin", "toggle_user", "user", u["username"], {"active": new_active})
    return RedirectResponse(f"/admin/users?ok={quote('Status użytkownika zmieniony.')}", status_code=303)
