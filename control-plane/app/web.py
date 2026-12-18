"""UI layer: page layout context (sidebar, topbar), render_page() and helpers exposed to templates."""
import json
import shlex
from typing import Any

from markupsafe import Markup

from .auth import current_user
from .config import _FAVICON_TAG
from .rendering import env as templates_env
from .rendering import render, render_markup, static_text
from .services import adapter_contract, enabled_adapters, schema_defaults


def schema_form(schema: dict[str, Any], prefix: str, values: dict[str, Any] | None = None) -> Markup:
    values = {**schema_defaults(schema), **(values or {})}
    required = set(schema.get("required") or [])
    fields = []
    for name, spec in (schema.get("properties") or {}).items():
        if not isinstance(spec, dict):
            continue
        value = values.get(name, "")
        field_type = spec.get("type", "string")
        if field_type in {"array", "object"} and (value == "" or value is None):
            value = [] if field_type == "array" else {}
        fields.append({
            "name": f"{prefix}.{name}",
            "label": str(spec.get("title") or name.replace("_", " ").title()),
            "required": name in required,
            "enum": [str(item) for item in spec.get("enum") or []],
            "type": field_type,
            "value": value,
        })
    return render_markup("partials/schema_form.html", fields=fields)


def action_forms(runtime_id: str) -> Markup:
    """Deploy/stop/restart/... buttons with inline feedback for the runtime detail page."""
    return render_markup("partials/action_forms.html", msg_id=f"act-msg-{runtime_id}", rid=runtime_id)


def _validation_ui(tool: dict[str, Any]) -> Markup:
    schema = json.loads(tool["input_schema_json"] or "{}")
    params = []
    for pname, pdef in (schema.get("properties") or {}).items():
        val = pdef.get("validation") or {}
        params.append({
            "name": pname,
            "allowed": ", ".join(val.get("allowed_values") or []),
            "blocked": ", ".join(val.get("blocked_words") or []),
            "pattern": val.get("pattern") or "",
            "max_len": val.get("max_length") or "",
        })
    return render_markup("partials/validation_ui.html", params=params)


def tool_edit_form(runtime_id: str, tool: dict[str, Any]) -> Markup:
    config = json.loads(tool["config_json"] or "{}")
    is_shell = tool["execution_type"] in ("shell", "ssh")
    input_schema_json = json.dumps(json.loads(tool["input_schema_json"] or "{}"), indent=2, ensure_ascii=False)
    output_schema_json = json.dumps(json.loads(tool["output_schema_json"] or "{}"), indent=2, ensure_ascii=False)
    if is_shell:
        cmd_parts = config.get("command") or []
        exec_ctx = {
            "cmd_str": " ".join(shlex.quote(p) if " " in str(p) else str(p) for p in cmd_parts),
            "timeout_val": config.get("timeout_seconds", 30),
        }
    else:
        exec_ctx = {
            "body_json": json.dumps(config.get("body", {}), indent=2, ensure_ascii=False),
            "headers_json": json.dumps(config.get("headers", {}), indent=2, ensure_ascii=False),
        }
    return render_markup(
        "partials/tool_edit_form.html",
        config=config,
        is_shell=is_shell,
        input_schema_json=input_schema_json,
        output_schema_json=output_schema_json,
        adapter_names=[a["name"] for a in enabled_adapters()],
        runtime_id=runtime_id,
        tool=tool,
        **exec_ctx,
    )


def masked_secret(value: str) -> str:
    if not value:
        return ""
    return "***" + value[-4:] if len(value) > 4 else "***"


_PAGE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "dashboard":  ("🏠 Dashboard", "Przegląd całej platformy — działające serwery, ostatnie operacje i logi błędów. Tu widzisz od razu co wymaga uwagi."),
    "quickstart": ("⚡ Szybki start", "Utwórz gotowy serwer MCP w kilku krokach bez pisania kodu. Wybierz gotowy zestaw z katalogu lub zaimportuj konfigurację."),
    "create":     ("🛠️ Kreator zaawansowany", "5-krokowy kreator z pełną kontrolą — wybierz źródło tools, środowisko Docker, zdefiniuj narzędzie, ustaw politykę bezpieczeństwa i uruchom serwer."),
    "runtimes":   ("🖥️ Moje serwery MCP", "Lista wszystkich serwerów MCP na platformie — statusy, endpointy do podłączenia w AI oraz zarządzanie (deploy, stop, restart, logi)."),
    "external":   ("🔗 Zewnętrzne MCP", "Rejestruj i monitoruj serwery MCP działające poza platformą — np. pobrane z GitHuba lub uruchomione ręcznie. Platforma sprawdza ich dostępność i wylistowuje tools."),
    "webhooks":   ("🔔 Webhooki", "Powiadomienia HTTP gdy serwer MCP padnie, health check się nie powiedzie lub tool zwróci błąd. Integracja ze Slackiem, Teams, Discordem lub własnym systemem."),
    "packages":   ("🏗️ Gotowe MCP", "Wbudowane szablony + serwery z Kreatora zaawansowanego. Wdróż jednym kliknięciem; własne obrazy z dodatkowymi narzędziami zbudujesz w zakładce Obrazy."),
    "adapters":   ("⚙️ Typy wykonywania", "Sposób, w jaki serwer wywołuje narzędzie: http_request (zapytanie HTTP), shell (komenda w kontenerze), ssh (zdalna komenda). To globalny katalog mechanizmów — każde narzędzie ma dokładnie jeden typ wykonywania. Które z nich wolno użyć, decyduje Typ środowiska serwera."),
    "classes":    ("🧱 Typy środowisk", "Obraz Dockera, w którym działa serwer (jakie binarki są w środku, np. nmap czy kubectl), wraz z listą dozwolonych Typów wykonywania. Jeden typ środowiska zwykle dopuszcza kilka typów wykonywania. Nowe typy środowisk powstają automatycznie przy budowaniu obrazu w zakładce Obrazy."),
    "images":     ("🐳 Obrazy", "Zbuduj własny obraz kontenera: wybierz obraz bazowy i doinstaluj do niego narzędzia (pakiety systemowe, pip). Niżej lista obrazów ze statusem budowania."),
    "security":   ("🔒 Bezpieczeństwo", "Przegląd polityk bezpieczeństwa wszystkich serwerów i globalny hardening kontenerów. Każdy kontener działa jako user 1000, bez uprawnień root, z read-only filesystem."),
    "audit":      ("🔍 Audit log", "Historia wszystkich operacji na platformie — kto i kiedy uruchomił deploy, zmienił konfigurację, otworzył stronę serwera lub wywołał akcję. Przydatne do audytu dostępu."),
    "logs":       ("📋 Logi", "Logi diagnostyczne kontenerów runtime — błędy startowania, komunikaty aplikacji, wyniki health checków. Pomocne przy debugowaniu problemów z serwerem."),
    "admin":      ("👥 Użytkownicy", "Zarządzanie kontami — zatwierdzanie rejestracji, zmiana ról (read_only / read_write / admin), włączanie i wyłączanie kont."),
    "docs":       ("📖 Jak to działa?", "Przewodnik po platformie — architektura, przepływ danych, różnice między kreatorami, bezpieczeństwo kontenerów i FAQ dla użytkowników technicznych i nietech."),
}


# Sidebar: (section title, [(key, label, icon, href, description, minimal role)]).
# Icons are names from templates/partials/icons.html.
_NAV_GROUPS: list[tuple[str, list[tuple[str, str, str, str, str, str]]]] = [
    ("", [
        ("dashboard",  "Dashboard",            "home",      "/",                "Przegląd stanu platformy — działające serwery, ostatnie operacje i logi", "read_only"),
    ]),
    ("Serwery MCP", [
        ("quickstart", "Szybki start",         "zap",       "/quick-start",     "Utwórz gotowy serwer MCP w 2 krokach — bez pisania kodu",                "read_write"),
        ("create",     "Kreator zaawansowany", "sliders",   "/create",          "Kreator krok po kroku z pełną kontrolą — wybór paczki, typu wykonywania, polityki", "read_write"),
        ("runtimes",   "Moje serwery",         "server",    "/runtimes",        "Lista wszystkich serwerów MCP — status, endpointy, zarządzanie",          "read_only"),
        ("external",   "Zewnętrzne MCP",       "link",      "/external-mcp",    "Rejestruj i monitoruj serwery MCP uruchomione poza platformą",            "read_only"),
    ]),
    ("Katalog", [
        ("packages",   "Gotowe MCP",           "package",   "/tool-packages",   "Wdrażaj serwery MCP z gotowych paczek, importuj własne paczki",           "read_only"),
        ("adapters",   "Typy wykonywania",     "cpu",       "/tool-types",      "Sposób wywołania narzędzia: http_request, shell, ssh (katalog globalny)",  "admin"),
        ("classes",    "Typy środowisk",       "layers",    "/runtime-classes", "Obraz Dockera serwera + dozwolone w nim typy wykonywania",                "admin"),
        ("images",     "Obrazy",               "boxes",     "/runtime-images",  "Własne obrazy: obraz bazowy + doinstalowane narzędzia",                   "admin"),
    ]),
    ("Nadzór", [
        ("security",   "Bezpieczeństwo",       "shield",    "/security",        "Przegląd polityk i hardening kontenerów",                                 "read_only"),
        ("audit",      "Audit",                "clipboard", "/audit",           "Historia wszystkich operacji — deploy, stop, reload, błędy",              "read_only"),
        ("logs",       "Logi",                 "file",      "/logs",            "Logi runtimeów — informacje diagnostyczne i błędy kontenerów",            "read_only"),
        ("webhooks",   "Webhooki",             "bell",      "/webhooks",        "Powiadomienia gdy serwer padnie lub tool zwróci błąd",                    "admin"),
    ]),
    ("Administracja", [
        ("admin",      "Użytkownicy",          "users",     "/admin/users",     "Zarządzanie użytkownikami — role, rejestracje, hasła",                    "admin"),
        ("docs",       "Jak to działa?",       "book",      "/docs",            "Przewodnik po platformie dla użytkowników technicznych i nietech",        "read_only"),
    ]),
]
_PAGE_TITLES = {"settings": ("Ustawienia konta", "Hasło i aplikacja uwierzytelniająca do zatwierdzania operacji")}
_ROLE_ORDER = {"read_only": 0, "read_write": 1, "admin": 2}
# role -> (text, background, border) CSS variables of the badge next to the user name
_ROLE_COLORS = {
    "admin": ("--purple", "--purple-bg", "--purple-border"),
    "read_write": ("--success", "--success-bg", "--success-border"),
    "read_only": ("--muted", "--surface-3", "--border-strong"),
}


_lang_js_cache: str = ""


def _cached_lang_js() -> str:
    """Standalone translator for pages outside base.html; dictionary shared with static/js/i18n.js."""
    global _lang_js_cache
    if _lang_js_cache:
        return _lang_js_cache
    src = static_text("js/i18n.js")
    start = src.find("var TRANS_RAW = [")
    end = src.find("];", start) + 2
    raw_block = src[start:end]
    _lang_js_cache = render("lang.js", trans_raw=raw_block)
    return _lang_js_cache


def _shell_context(active: str) -> dict[str, Any]:
    user = current_user.get()
    role = (user or {}).get("role", "admin")
    user_level = _ROLE_ORDER.get(role, 2)
    nav_groups = []
    page_title, page_sub = _PAGE_TITLES.get(active, ("Agentis", ""))
    for title, items in _NAV_GROUPS:
        tabs = [
            {"key": key, "label": label, "icon": icon, "href": href, "desc": desc}
            for key, label, icon, href, desc, min_role in items
            if _ROLE_ORDER.get(min_role, 0) <= user_level
        ]
        if tabs:
            nav_groups.append({"title": title, "tabs": tabs})
        for tab in tabs:
            if tab["key"] == active:
                # the long description (if any) explains the page better than the nav tooltip
                page_title, page_sub = tab["label"], (_PAGE_DESCRIPTIONS.get(active) or ("", tab["desc"]))[1]
    role_color, role_bg, role_border = _ROLE_COLORS.get(role, _ROLE_COLORS["read_only"])
    return {
        "active": active,
        "nav_groups": nav_groups,
        "page_title": page_title,
        "page_sub": page_sub,
        "username": (user or {}).get("username", ""),
        "role": role,
        "role_color": role_color,
        "role_bg": role_bg,
        "role_border": role_border,
    }


def render_page(active: str, template: str, /, **ctx: Any) -> str:
    """Render a page template that extends base.html (sidebar, topbar, i18n)."""
    return render(template, shell=_shell_context(active), **ctx)


# Helpers callable from templates (all return Markup or plain values).
templates_env.globals.update(
    _FAVICON_TAG=Markup(_FAVICON_TAG),
    _validation_ui=_validation_ui,
    action_forms=action_forms,
    adapter_contract=adapter_contract,
    masked_secret=masked_secret,
    schema_form=schema_form,
    tool_edit_form=tool_edit_form,
)
