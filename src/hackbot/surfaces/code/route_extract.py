"""Zero-LLM deterministic static route, GraphQL, hostname, and auth-middleware extractor (`surfaces/code/route_extract.py`).

Runs strictly locally inside `CodeSurfaceDriver.prepare` with zero imports from `surfaces/web/`
and zero LLM calls. Extracted routes/hosts/GraphQL ops are merged into `var/twins/<twin_key(program_id)>/`
sidecars and auth/endpoint summaries are recorded in SQLite `facts` scoped to `program_id`.
"""

from __future__ import annotations

import json
import os
import stat
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        "vendor",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        "out",
    }
)

_SOURCE_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rb",
        ".java",
        ".kt",
        ".php",
        ".rs",
        ".cs",
        ".graphql",
        ".gql",
        ".yaml",
        ".yml",
        ".json",
    }
)

_MAX_FILE_BYTES = 512 * 1024
_MAX_FILES = 4000

_NOISE_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "example.com",
        "example.org",
        "example.net",
        "w3.org",
        "www.w3.org",
        "schema.org",
        "json-schema.org",
        "spdx.org",
        "opensource.org",
        "apache.org",
        "www.apache.org",
        "creativecommons.org",
        "ietf.org",
        "tools.ietf.org",
        "datatracker.ietf.org",
        "mozilla.org",
        "developer.mozilla.org",
        "github.com",
        "raw.githubusercontent.com",
        "npmjs.org",
        "registry.npmjs.org",
        "pypi.org",
        "python.org",
        "docs.python.org",
        "reactjs.org",
        "typescriptlang.org",
        "golang.org",
        "pkg.go.dev",
        "crates.io",
        "docs.rs",
    }
)

# ------------------------------------------------------------------ HTTP routes
_ROUTE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Python decorators: @app.route("/..."), @router.get("/..."), @bp.post("/..."), @app.api_route("/...")
    re.compile(
        r"""@\s*[A-Za-z_][A-Za-z0-9_.]*\.(?:route|api_route|get|post|put|patch|delete|options|head)\s*\(\s*["']([^"'\n]+)["']"""
    ),
    # Django path("..."), re_path(r"^..."), url(r"^...")
    re.compile(r"""\b(?:re_path|path|url)\s*\(\s*r?["']([^"'\n]+)["']"""),
    # Flask add_url_rule("/...") / aiohttp web.get("/...")
    re.compile(
        r"""\b(?:add_url_rule|web\.(?:get|post|put|patch|delete|route))\s*\(\s*["']([^"'\n]+)["']"""
    ),
    # Express / Fastify / Koa / Hono / Fiber / Gin / Echo / Chi / Axum:
    # app.get("/..."), router.POST("/..."), r.HandleFunc("/..."), .route("/...", ...)
    re.compile(
        r"""\.(?:get|post|put|patch|delete|all|use|route|GET|POST|PUT|PATCH|DELETE|Handle|HandleFunc|Any|Group)\s*\(\s*["'`]([^"'`\n]+)["'`]"""
    ),
    # Spring / JAX-RS / NestJS / Rust Rocket/Actix annotations:
    # @GetMapping("/..."), @RequestMapping(value="/..."), @Path("/..."), @Get("..."), #[get("/...")]
    re.compile(
        r"""(?:@(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping|Path|Get|Post|Put|Patch|Delete)|#\[(?:get|post|put|patch|delete|route))\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"'\n]+)["']"""
    ),
    # Ruby Rails / Sinatra: get "/...", post '/...'
    re.compile(r"""^\s*(?:get|post|put|patch|delete|match)\s+["'](/[^"'\n]*)["']""", re.MULTILINE),
)

_NEST_CONTROLLER_RE = re.compile(r"""@Controller\s*\(\s*["']([^"'\n]*)["']\s*\)""")
_PREFIX_ROUTER_RE = re.compile(r"""APIRouter\s*\([^)]*prefix\s*=\s*["']([^"'\n]+)["']""")

# --------------------------------------------------------------- GraphQL ops
_GQL_OP_RE = re.compile(r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,63})\b""")
_GQL_TYPE_BLOCK_RE = re.compile(r"""\btype\s+(Query|Mutation|Subscription)\s*\{([^}]*)\}""", re.DOTALL)
_GQL_FIELD_RE = re.compile(r"""^\s*([A-Za-z_][A-Za-z0-9_]{1,63})\s*(?:\(|\:)""", re.MULTILINE)
_GQL_INLINE_RE = re.compile(r"""(?:gql|graphql)\s*(?:\(\s*)?`([^`]+)`""", re.DOTALL)

# ------------------------------------------------------------------ Hostnames
_URL_HOST_RE = re.compile(r"""https?://([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})+)""")

# ------------------------------------------------------- Auth middleware hints
_AUTH_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "jwt",
        "JWT auth/verification",
        re.compile(
            r"""\b(?:jwt\.verify|jwt\.decode|jsonwebtoken|PyJWT|JwtAuthGuard|jwks_uri|JWKS|BearerAuth|HTTPBearer)\b""",
            re.IGNORECASE,
        ),
    ),
    (
        "oauth",
        "OAuth2/OIDC flow",
        re.compile(
            r"""\b(?:OAuth2PasswordBearer|passport\.authenticate|openid-configuration|authorization_code|code_verifier|oauth2?/(?:token|authorize))\b""",
            re.IGNORECASE,
        ),
    ),
    (
        "session_cookie",
        "Cookie/session middleware",
        re.compile(
            r"""\b(?:express-session|cookie-session|flask_login|SessionMiddleware|session_cookie|HttpOnly|SameSite)\b""",
            re.IGNORECASE,
        ),
    ),
    (
        "rbac_guard",
        "Auth/RBAC middleware or guard",
        re.compile(
            r"""\b(?:requireAuth|requireAdmin|requireRole|isAuthenticated|login_required|permission_required|PreAuthorize|RolesAllowed|UseGuards|AuthMiddleware|get_current_user)\b"""
        ),
    ),
    (
        "api_key",
        "API key header authentication",
        re.compile(r"""\b(?:APIKeyHeader|X-API-Key|x-api-key|api_key_auth)\b"""),
    ),
    (
        "csrf",
        "CSRF protection middleware",
        re.compile(r"""\b(?:csrf_protect|CSRFProtect|csurf|X-CSRF-Token|csrfToken)\b"""),
    ),
)


def normalize_route_path(raw: str, *, prefix: str = "") -> str | None:
    """Normalize a statically extracted HTTP route pattern to a clean `/...` path template."""
    s = (raw or "").strip()
    if not s:
        return None
    # Strip Django regex anchors
    s = s.lstrip("^").rstrip("$")
    # Strip query string and fragment
    s = s.split("?", 1)[0].split("#", 1)[0].strip()
    if not s or " " in s or "\t" in s or "://" in s:
        return None
    # Reject obvious non-route strings (file globs, MIME types, relative imports like ./foo or ../bar)
    if s.startswith(("./", "../")) or s.endswith((".js", ".ts", ".css", ".png", ".svg", ".ico", ".map")):
        return None
    if prefix:
        p = "/" + prefix.strip("/")
        if s == "/" or not s:
            s = p
        elif not s.startswith(p + "/") and s != p:
            s = p + "/" + s.lstrip("/")
    if not s.startswith("/"):
        # Allow relative paths only when they look like URL segments (e.g., Django `api/users/<int:id>/`)
        if "/" not in s and not re.match(r"^[a-zA-Z0-9_:{}-]+$", s):
            return None
        s = "/" + s
    # Normalize parameter syntax: `:id`, `<int:id>`, `<id>`, `[id]`, `[...slug]` -> `{id}`
    s = re.sub(r"<(?:[A-Za-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>", r"{\1}", s)
    s = re.sub(r"\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]", r"{\1}", s)
    s = re.sub(r"\[([A-Za-z_][A-Za-z0-9_]*)\]", r"{\1}", s)
    s = re.sub(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", s)
    # Collapse duplicate slashes and strip trailing slash (except root `/`)
    s = re.sub(r"/{2,}", "/", s)
    if len(s) > 1 and s.endswith("/"):
        s = s.rstrip("/")
    # Keep only valid URL path characters
    if not re.match(r"^/[A-Za-z0-9._~:/@!$&'()*+,;={}-]*$", s):
        return None
    if len(s) > 180:
        return None
    return s


def _extract_nextjs_file_route(rel_posix: str) -> str | None:
    """Extract Next.js pages/api/* or app/api/*/route.* paths from repository relative path."""
    m = re.search(r"(?:^|/)pages/(api/.+)\.(?:[jt]sx?|mjs)$", rel_posix)
    if m:
        seg = m.group(1)
        seg = re.sub(r"/index$", "", seg)
        return normalize_route_path("/" + seg)
    m2 = re.search(r"(?:^|/)app/(api/.+)/route\.(?:[jt]sx?|mjs)$", rel_posix)
    if m2:
        return normalize_route_path("/" + m2.group(1))
    return None


def _extract_openapi_spec(text: str, ext: str, routes: set[str], hosts: set[str]) -> bool:
    """If *text* is an OpenAPI/Swagger JSON or YAML spec, extract its paths and server hosts."""
    if '"openapi"' not in text and '"swagger"' not in text and "openapi:" not in text and "swagger:" not in text:
        return False
    try:
        doc = json.loads(text) if ext == ".json" else yaml.safe_load(text)
    except Exception:
        return False
    if not isinstance(doc, dict) or ("openapi" not in doc and "swagger" not in doc):
        return False
    paths = doc.get("paths")
    if isinstance(paths, dict):
        for p in paths.keys():
            norm = normalize_route_path(str(p))
            if norm:
                routes.add(norm)
    servers = doc.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if isinstance(srv, dict) and srv.get("url"):
                host = (urlparse(str(srv["url"])).hostname or "").lower().strip(".")
                if host and host not in _NOISE_HOSTS and "." in host:
                    hosts.add(host)
    if isinstance(doc.get("host"), str):
        host = str(doc["host"]).split(":", 1)[0].lower().strip(".")
        if host and host not in _NOISE_HOSTS and "." in host:
            hosts.add(host)
    return True


def _extract_gql_text(blob: str, gql_ops: set[str]) -> None:
    for m in _GQL_OP_RE.finditer(blob):
        gql_ops.add(f"{m.group(1).lower()} {m.group(2)}")
    for block in _GQL_TYPE_BLOCK_RE.finditer(blob):
        kind = block.group(1).lower()
        body = block.group(2)
        for fm in _GQL_FIELD_RE.finditer(body):
            gql_ops.add(f"{kind} {fm.group(1)}")


def extract_static_surface(source_path: Path) -> dict[str, list[str]]:
    """Deterministically extract HTTP routes, GraphQL ops, hostnames, and auth hints from *source_path*.

    Zero LLM calls, zero network calls, zero cross-surface imports.
    """
    root = Path(source_path)
    if not root.is_dir():
        return {"routes": [], "hosts": [], "graphql_ops": [], "auth_hints": []}

    routes: set[str] = set()
    hosts: set[str] = set()
    gql_ops: set[str] = set()
    auth_hits: dict[str, list[str]] = {}
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            if scanned >= _MAX_FILES:
                break
            if fname.endswith(".min.js") or fname.endswith(".bundle.js"):
                continue
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            if ext not in _SOURCE_EXTS:
                continue
            try:
                st = fpath.lstat()  # target repos are untrusted: never follow a file symlink out of the tree
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_FILE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned += 1
            rel_posix = fpath.relative_to(root).as_posix()

            # Next.js file-based API routes
            nxt = _extract_nextjs_file_route(rel_posix)
            if nxt:
                routes.add(nxt)

            # OpenAPI / Swagger specs
            if ext in (".json", ".yaml", ".yml"):
                _extract_openapi_spec(text, ext, routes, hosts)
                if ext == ".json":
                    # Avoid false-positive route/auth regex hits on package-lock.json etc.
                    for hm in _URL_HOST_RE.finditer(text):
                        h = hm.group(1).lower().strip(".")
                        if h and h not in _NOISE_HOSTS and "." in h:
                            hosts.add(h)
                    continue

            # GraphQL SDL/operations
            if ext in (".graphql", ".gql"):
                _extract_gql_text(text, gql_ops)
                continue
            for inline in _GQL_INLINE_RE.finditer(text):
                _extract_gql_text(inline.group(1), gql_ops)

            # Optional controller/router prefix in this file
            prefix = ""
            cm = _NEST_CONTROLLER_RE.search(text) or _PREFIX_ROUTER_RE.search(text)
            if cm:
                prefix = cm.group(1).strip()

            # HTTP routes
            for pat in _ROUTE_PATTERNS:
                for m in pat.finditer(text):
                    raw_path = m.group(1)
                    # Ignore non-path middleware strings in .use("cors") unless starting with /
                    if pat.pattern.startswith(r"\.(?:get|post") and not raw_path.startswith("/"):
                        continue
                    norm = normalize_route_path(raw_path, prefix=prefix)
                    if norm and norm != "/":
                        routes.add(norm)

            # Hostnames from URL literals
            for hm in _URL_HOST_RE.finditer(text):
                h = hm.group(1).lower().strip(".")
                if h and h not in _NOISE_HOSTS and "." in h and not h.endswith(".localdomain"):
                    hosts.add(h)

            # Auth middleware / flow hints
            for key, label, rule_re in _AUTH_RULES:
                m = rule_re.search(text)
                if m:
                    lineno = text.count("\n", 0, m.start()) + 1
                    bucket = auth_hits.setdefault(f"{key}|{label}", [])
                    loc = f"{rel_posix}:{lineno} ({m.group(0)})"
                    if len(bucket) < 4 and loc not in bucket:
                        bucket.append(loc)
        if scanned >= _MAX_FILES:
            break

    auth_hints: list[str] = []
    for key_label in sorted(auth_hits.keys()):
        _, label = key_label.split("|", 1)
        locs = ", ".join(auth_hits[key_label])
        auth_hints.append(f"Static code auth hint ({label}): {locs}")

    return {
        "routes": sorted(routes),
        "hosts": sorted(hosts),
        "graphql_ops": sorted(gql_ops),
        "auth_hints": auth_hints,
    }
