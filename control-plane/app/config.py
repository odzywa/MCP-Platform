"""Static configuration: cookies, auth path patterns, on-disk file locations."""
import re

from . import store

# ── Auth / RBAC ────────────────────────────────────────────────────────────────
AUTH_COOKIE = "mcp_session"
SESSION_TTL_H = 24

# Token serwisowy dla wywołań maszynowych (platform-manager, skrypty, CI).
# Pusty = mechanizm wyłączony, zostaje samo uwierzytelnianie cookie.
API_TOKEN_HEADER = "X-API-Key"

# Public paths that never require login
# Uwaga: /api/auto-create, /api/runtimes i /api/runtimes/<id> BYŁY tu publiczne.
# Pierwsze pozwalało bez logowania utworzyć i wdrożyć runtime z dowolną komendą
# shell, drugie i trzecie zwracały mcp_auth_token każdego serwera. Wywołania
# maszynowe (platform-manager) uwierzytelniają się teraz nagłówkiem X-API-Key —
# patrz AGENTIS_API_TOKEN w AuthMiddleware.
# Endpointy callbackowe runtime'ów zostają publiczne — kontenery nie mają cookie.
_PUBLIC = re.compile(r"^/(login|register)(/?|\?.*)$|^/login/oidc(/callback)?$|^/api/runtimes/[^/]+/openwebui-tool\.py$|^/api/tool-call$|^/api/runtime-callback|^/api/platform-docs$|^/api/tool-packages/?$|^/api/lang\.js$|^/api/webhook-event$|^/api/approval-request$|^/api/approval-(status|consume|code)/[^/]+$")
# Paths that are read-only (any logged-in user can GET them)
_READONLY_GET = re.compile(
    r"^/(|runtimes.*|audit.*|logs.*|security.*|docs.*|external-mcp.*"
    r"|api/runtimes/[^/]+/status|api/user/.*)$"
)
# Paths blocked for read_write (admin only)
_ADMIN_ONLY = re.compile(
    r"^/(tool-packages/generate|runtime-classes.*|tool-types.*|adapters.*|admin.*"
    r"|api/(tool-packages.*|runtime-images.*|runtime-classes.*|adapters.*))"
)

# Rola `agent` (token AGENTIS_AGENT_TOKEN, AgentPlatform): tylko te ścieżki i tylko GET.
# `export-backup` wykluczone z segmentu {id}: zbiorczy backup omija filtr agent_can_see i zwraca pełną konfigurację wszystkich serwerów.
_AGENT_ALLOWED = re.compile(r"^/api/(runtimes(/(?!export-backup$)[^/]+(/connection)?)?|external-mcp(/[^/]+/connection)?)$")

_FAVICON_TAG = '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2064%2064%22%20fill%3D%22none%22%20role%3D%22img%22%20aria-label%3D%22Agentis%22%3E%20%3Cdefs%3E%20%3ClinearGradient%20id%3D%22agentis-top%22%20x1%3D%228%22%20y1%3D%228%22%20x2%3D%2256%22%20y2%3D%2234%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%20%3Cstop%20offset%3D%220%22%20stop-color%3D%22%236ab0ff%22%2F%3E%20%3Cstop%20offset%3D%221%22%20stop-color%3D%22%232f7ff0%22%2F%3E%20%3C%2FlinearGradient%3E%20%3C%2Fdefs%3E%20%3Cpath%20d%3D%22M32%2040%20L56%2052%20L32%2064%20L8%2052%20Z%22%20fill%3D%22%232f7ff0%22%20opacity%3D%220.30%22%2F%3E%20%3Cpath%20d%3D%22M32%2028%20L56%2040%20L32%2052%20L8%2040%20Z%22%20fill%3D%22%232f7ff0%22%20opacity%3D%220.60%22%2F%3E%20%3Cpath%20d%3D%22M32%206%20L56%2018%20L32%2030%20L8%2018%20Z%22%20fill%3D%22url%28%23agentis-top%29%22%2F%3E%20%3C%2Fsvg%3E">'

CUSTOM_TEMPLATES_FILE = store.CONFIG_ROOT / "custom_policy_templates.json"
