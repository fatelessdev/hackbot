"""Unified host-layer offline SPA static analyzer (`surfaces/web/spa_analyzer.py`).

Shared by Stage-0 (`stage0.py`), on-demand JS intelligence (`js_intel.py`), and
site-repo materialization (`site_repo.py`). Runs strictly offline (0 RPS, 0 LLM
tokens) with every external binary (`wakaru`, `jsluice`, `ast-grep`,
`wasm-decompile`) executed through `hostexec.wrap_offline_argv` (`bwrap
--unshare-all`, `share_net=False`, read-only binds) and bounded per-tool timeouts.

When `ast-grep`, `jsluice`, `wakaru`, or `wasm-decompile` is missing or times
out, the analyzer falls back cleanly to pure-Python pattern/manifest extraction
and records explicit entries in `unknowns[]`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterable
from urllib.parse import urlparse

from hackbot.core.paths import SafePathError, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import safe_json_loads, sha256_text
from hackbot.gateway import hostexec

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.core.config import HackbotConfig

SPA_SOURCE_SUFFIXES: tuple[str, ...] = (
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".vue",
    ".svelte",
)
_MANIFEST_HTML_SUFFIXES: tuple[str, ...] = (".html", ".htm")
_MAX_FILES = 400
_MAX_SINK_HITS = 400

AST_GREP_RULES_DIR: Path = Path(__file__).resolve().parent / "ast_grep_rules"
AST_GREP_CONFIG_PATH: Path = AST_GREP_RULES_DIR / "sgconfig.yml"

DEFAULT_WAKARU_TIMEOUT_S = 60.0
DEFAULT_WASM_TIMEOUT_S = 30.0
DEFAULT_JSLUICE_TIMEOUT_S = 30.0
DEFAULT_AST_GREP_TIMEOUT_S = 45.0

# Sync runner signature: (argv, env, timeout_s) -> hostexec.ProcResult
OfflineRunner = Callable[[list[str], dict[str, str], float], hostexec.ProcResult]

_GRAPHQL_RE = re.compile(
    r"\b(query|mutation|subscription)\b[ \t]*([A-Za-z_]\w*)?[ \t]*(\([^)]*\))?[ \t]*\{",
    re.S,
)
_API_ROUTE_RE = re.compile(r"""["'`](/api/[A-Za-z0-9_./{}:-]+)["'`]""")
_HIDDEN_ROUTE_RE = re.compile(
    r"""["'`](/api/(?:internal|admin|debug|private|staff|beta)/[A-Za-z0-9_./{}:-]+)["'`]"""
)
_FLAG_RE = re.compile(
    r"""(?:__FEATURE_FLAGS__|__FLAGS__|featureFlags|isFeatureEnabled|useFlag)[^;\n]{0,120}"""
)
_FLAG_KEY_RE = re.compile(
    r"""(?:isFeatureEnabled|useFlag)\s*\(\s*["']([A-Za-z0-9_.:-]+)["']\s*\)|"""
    r"""(?:__FEATURE_FLAGS__|__FLAGS__|featureFlags)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*["']([A-Za-z0-9_.:-]+)["']\s*\])"""
)
_CLIENT_ROLE_RE = re.compile(
    r"""(?:isAdmin|role\s*===?\s*["'](?:admin|staff|owner|superadmin)["']|hasRole\s*\()"""
)
_STRICT_ORIGIN_RE = re.compile(r"""\.origin\s*(?:===|!==)""")

# Pure-Python fallback patterns (mirroring the bundled ast-grep YAML rule pack).
_PY_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cspt",
        re.compile(
            r"""(?:fetch\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|[^,\n)]+\+[^,\n)]+)|"""
            r"""axios(?:\.(?:get|post|put|patch|delete|head|options|request))?\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|[^,\n)]+\+[^,\n)]+)|"""
            r"""\.open\s*\(\s*["'](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|[^,\n)]+\+[^,\n)]+))""",
            re.I,
        ),
    ),
    (
        "prototype_pollution",
        re.compile(
            r"""(?:__proto__\s*(?:=|\[|\.[A-Za-z_$][\w$]*\s*=)|\[["']__proto__["']\]\s*=|constructor\.prototype\s*(?:\[|\.[A-Za-z_$][\w$]*\s*=)|"""
            r"""Object\.prototype\s*(?:\[[^\]]+\]|\.[A-Za-z_$][\w$]*)\s*=|"""
            r"""(?:_\.(?:merge|defaultsDeep)|deep[Mm]erge|(?:\$\.)?extend\s*\(\s*true\s*,)\s*\(|"""
            r"""[A-Za-z_$][\w$]*\[[^\]]+\]\[[^\]]+\]\s*=)"""
        ),
    ),
    ("postmessage_send", re.compile(r"""\bpostMessage\s*\(""")),
    ("dangerouslySetInnerHTML", re.compile(r"""\bdangerouslySetInnerHTML\b""")),
    (
        "innerHTML_assign",
        re.compile(r"""(?:\.(?:innerHTML|outerHTML)\s*=|\.insertAdjacentHTML\s*\()"""),
    ),
    ("document_write", re.compile(r"""\bdocument\.write(?:ln)?\s*\(""")),
    ("eval", re.compile(r"""(?:\beval\s*\(|\bnew\s+Function\s*\()""")),
    (
        "dom_navigation_sink",
        re.compile(
            r"""(?:(?:window\.)?location\.href\s*=|(?:window\.)?location\.(?:assign|replace)\s*\(|window\.open\s*\()"""
        ),
    ),
    ("vue_v_html", re.compile(r"""\bv-html\s*=""")),
    (
        "angular_bypass_security",
        re.compile(r"""\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\("""),
    ),
    ("svelte_at_html", re.compile(r"""\{@html\b""")),
)

_MESSAGE_LISTENER_RE = re.compile(
    r"""(?:(?:\b(?:window|self|globalThis)\.)?addEventListener\s*\(\s*["']message["']\s*,|"""
    r"""\b(?:window|self|globalThis)?\.?onmessage\s*=)"""
)

# Map ast-grep rule IDs -> canonical sink category names shared across Stage-0, js_intel, and site_repo.
_AST_GREP_RULE_CATEGORY: dict[str, str] = {
    "cspt-fetch-template": "cspt",
    "cspt-fetch-concat": "cspt",
    "cspt-axios-template": "cspt",
    "cspt-axios-concat": "cspt",
    "cspt-xhr-open": "cspt",
    "prototype-pollution-proto-assign": "prototype_pollution",
    "prototype-pollution-deep-merge": "prototype_pollution",
    "prototype-pollution-dynamic-nested-assign": "prototype_pollution",
    "postmessage-receiver-no-origin": "postmessage_receiver",
    "postmessage-onmessage-no-origin": "postmessage_receiver",
    "postmessage-wildcard-send": "postmessage_send",
    "dom-xss-dangerously-set-inner-html": "dangerouslySetInnerHTML",
    "dom-xss-inner-html": "innerHTML_assign",
    "dom-xss-document-write": "document_write",
    "dom-xss-eval": "eval",
    "dom-navigation-sink": "dom_navigation_sink",
    "angular-bypass-security-trust": "angular_bypass_security",
    "angular-bypass-security-trust-js": "angular_bypass_security",
    "vue-v-html-template": "vue_v_html",
    "svelte-at-html-template": "svelte_at_html",
}

# Manifest regexes
_NEXT_DATA_SCRIPT_RE = re.compile(
    r"""<script[^>]+id=["']__NEXT_DATA__["'][^>]*>(.*?)</script>""",
    re.I | re.S,
)
_NEXT_SORTED_PAGES_RE = re.compile(r"""sortedPages\s*:\s*(\[(?:[^\[\]]|\[[^\]]*\]){1,8000}\])""", re.S)
_NEXT_MANIFEST_ROUTE_KEY_RE = re.compile(
    r"""["'](/[A-Za-z0-9_.\-\[\]/]+)["']\s*:\s*\[[^\]]*["'][^"']*static/chunks/"""
)
_NEXT_SSG_MANIFEST_RE = re.compile(
    r"""__SSG_MANIFEST\s*=\s*new\s+Set\s*\(\s*(\[(?:[^\[\]]|\[[^\]]*\]){1,8000}\])\s*\)""",
    re.S,
)
_NUXT_DATA_SCRIPT_RE = re.compile(
    r"""<script[^>]+id=["']__NUXT_DATA__["'][^>]*>(.*?)</script>""",
    re.I | re.S,
)
_NUXT_WINDOW_RE = re.compile(r"""window\.__NUXT__\s*=\s*(\{.*?\})(?:\s*;|\s*</script>)""", re.S)
_NUXT_ROUTE_FIELD_RE = re.compile(
    r"""(?:routePath|baseURL|apiBase|path)\s*:\s*["'](/[A-Za-z0-9_.\-/:*[\]]+)["']"""
)
_SVELTEKIT_MARKER_RE = re.compile(r"""(?:__sveltekit_|sveltekit|kit\.start\s*\()""", re.I)
_SVELTEKIT_ROUTE_ID_RE = re.compile(
    r"""\bid\s*:\s*["'](/[A-Za-z0-9_.\-\[\]()/]*)["']"""
)
_QUOTED_ROUTE_RE = re.compile(r"""["'](/[A-Za-z0-9_.\-\[\]()/:]*)["']""")


# --------------------------------------------------------------------------- pure helpers
def _sanitize_source_path(src: str) -> str:
    s = str(src)
    for prefix in ("webpack://", "webpack:///", "ng://", "rollup://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    s = s.replace("\x00", "").lstrip("/")
    parts = [p for p in s.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or f"source-{sha256_text(src)[:12]}.js"


def _ensure_safe_out_dir(out_dir: Path) -> Path:
    """Ensure ``out_dir`` exists without traversing or creating through any symlink."""
    if out_dir.is_symlink():
        raise SafePathError(f"refusing to write through symlinked output directory: {out_dir}")
    if out_dir.exists():
        if not out_dir.is_dir():
            raise SafePathError(f"output path is not a directory: {out_dir}")
        return out_dir
    anc = out_dir.parent
    while not anc.exists() and not anc.is_symlink() and anc != anc.parent:
        anc = anc.parent
    if anc.is_symlink():
        raise SafePathError(f"refusing to create output directory under symlinked ancestor: {anc}")
    return safe_mkdir(anc, out_dir)


def _read_text_safe(path: Path, root: Path | None) -> str:
    if root is not None:
        return safe_read_text(root, path, encoding="utf-8", errors="replace")
    if path.is_symlink():
        raise SafePathError(f"refusing to read through symlink: {path}")
    return path.read_text(encoding="utf-8", errors="replace")


def unpack_sourcemap(map_text: str, out_dir: Path, *, root: Path | None = None) -> list[str]:
    """Unpack a `.js.map` source map into original `.ts`/`.tsx`/`.vue`/`.svelte`/`.js` files (pure Python)."""
    data = json.loads(map_text)
    if not isinstance(data, dict):
        raise ValueError("source map is not a JSON object")
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    eff_root = root if root is not None else _ensure_safe_out_dir(out_dir)
    written: list[str] = []
    for i, src in enumerate(sources):
        if i >= len(contents) or contents[i] is None:
            continue
        dest = out_dir / _sanitize_source_path(str(src))
        safe_path = safe_write_text(eff_root, dest, str(contents[i]), encoding="utf-8")
        written.append(str(safe_path))
    return written


def reconstruct_graphql(js_text: str) -> list[dict[str, str]]:
    """Recover GraphQL operations embedded in (decompiled) JS even when server introspection is disabled."""
    ops: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for m in _GRAPHQL_RE.finditer(js_text or ""):
        op_type = m.group(1)
        explicit_name = m.group(2)
        start = m.end() - 1
        depth = 0
        end = start
        for j in range(start, min(len(js_text), start + 2000)):
            c = js_text[j]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    end = j + 1
                    break
        snippet = " ".join(js_text[m.start() : end].split())[:400]
        if explicit_name:
            name = explicit_name
            key = (op_type, name)
        else:
            snippet_hash = sha256_text(snippet)
            name = f"anonymous_{snippet_hash[:8]}"
            key = (op_type, snippet_hash)
        if key in seen:
            continue
        seen.add(key)
        ops.append({"type": op_type, "name": name, "snippet": snippet})
    return ops


def collect_files(base: Path, suffixes: tuple[str, ...], *, max_files: int = _MAX_FILES) -> list[Path]:
    if base.is_symlink() or not base.exists():
        return []
    if base.is_file():
        return [base] if base.suffix.lower() in suffixes else []
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink():
                continue
            if p.is_file() and p.suffix.lower() in suffixes and len(out) < max_files:
                out.append(p)
    return out


def resolve_tool_bin(configured: str) -> str | None:
    """Resolve an offline tool binary path if installed on the host."""
    if not configured:
        return None
    if Path(configured).is_file():
        return configured
    found = shutil.which(configured)
    if found:
        return found
    name = Path(configured).name
    if name and name != configured:
        return shutil.which(name)
    return None


def _default_sync_runner(argv: list[str], env: dict[str, str], timeout_s: float) -> hostexec.ProcResult:
    try:
        proc = subprocess.run(
            argv,
            env=env,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        return hostexec.ProcResult(proc.returncode, proc.stdout or b"", proc.stderr or b"")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
        err = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
        return hostexec.ProcResult(None, out, err, timed_out=True)


def run_offline_tool(
    cfg: "HackbotConfig",
    tool_argv: list[str],
    *,
    ro_binds: Iterable[tuple[str, str]] = (),
    rw_binds: Iterable[tuple[str, str]] = (),
    timeout_s: float = 60.0,
    runner: OfflineRunner | None = None,
) -> tuple[str, str, int | None, bool]:
    """Execute an offline analyzer/decompiler through `hostexec.wrap_offline_argv` (`bwrap --unshare-all`, `share_net=False`)."""
    wrapped, env = hostexec.wrap_offline_argv(
        cfg,
        tool_argv,
        ro_binds=list(ro_binds),
        rw_binds=list(rw_binds),
    )
    if runner is not None:
        res = runner(wrapped, env, timeout_s)
    else:
        bwrap_path = resolve_tool_bin(cfg.bwrap_bin)
        if not bwrap_path:
            raise RuntimeError(f"bwrap ({cfg.bwrap_bin}) unavailable; refusing unsandboxed offline execution")
        wrapped[0] = bwrap_path
        res = _default_sync_runner(wrapped, hostexec.host_launch_env(), timeout_s)
    stdout = res.stdout.decode("utf-8", errors="replace") if isinstance(res.stdout, bytes) else str(res.stdout or "")
    stderr = res.stderr.decode("utf-8", errors="replace") if isinstance(res.stderr, bytes) else str(res.stderr or "")
    return stdout, stderr, res.returncode, bool(res.timed_out)


# --------------------------------------------------------------------------- framework manifests
def _normalize_manifest_route(raw: str) -> str | None:
    rt = str(raw or "").strip()
    if not rt.startswith("/") or len(rt) > 200:
        return None
    if rt.startswith(("//", "/_next/static/", "/static/", "/assets/")):
        return None
    if any(ch in rt for ch in ("\n", "\r", " ", "<", ">", '"', "'")):
        return None
    return rt.split("?", 1)[0]


def _extract_feature_flags_from_dict(obj: Any, source_label: str, out: dict[str, Any]) -> None:
    if not isinstance(obj, dict):
        return
    for key in ("featureFlags", "flags", "features", "publicRuntimeConfig", "runtimeConfig"):
        val = obj.get(key)
        if isinstance(val, dict):
            for fk, fv in list(val.items())[:40]:
                if isinstance(fv, (bool, str, int, float)):
                    out.setdefault(str(fk), {"value": fv, "source": source_label})


def parse_framework_manifests(search_roots: Iterable[Path], *, root: Path | None = None) -> dict[str, Any]:
    """Pure-Python parser for Next.js, Nuxt, and SvelteKit route manifests over captured pages & mirrored JS.

    Strictly offline: reads only already-scoped files inside `<shared>/` and returns unverified route leads
    (never auto-fetched).
    """
    routes: list[str] = []
    routes_seen: set[str] = set()
    frameworks: list[str] = []
    feature_flags: dict[str, Any] = {}
    manifest_hits: list[dict[str, Any]] = []

    def _add_route(raw: str, fw: str, src: str) -> None:
        rt = _normalize_manifest_route(raw)
        if not rt or rt == "/":
            return
        if rt not in routes_seen:
            routes_seen.add(rt)
            routes.append(rt)
            manifest_hits.append({"framework": fw, "route": rt, "source": src})

    def _add_fw(fw: str) -> None:
        if fw not in frameworks:
            frameworks.append(fw)

    files: list[Path] = []
    seen_paths: set[Path] = set()
    allowed = SPA_SOURCE_SUFFIXES + _MANIFEST_HTML_SUFFIXES
    for search_root in search_roots:
        if search_root is None or not search_root.exists():
            continue
        for f in collect_files(search_root, allowed, max_files=_MAX_FILES):
            rp = f.resolve()
            if rp not in seen_paths:
                seen_paths.add(rp)
                files.append(f)

    for f in files:
        try:
            text = _read_text_safe(f, root)
        except (SafePathError, OSError):
            continue
        src_name = f.name

        # 1. Next.js: __NEXT_DATA__
        for m in _NEXT_DATA_SCRIPT_RE.finditer(text):
            _add_fw("Next.js")
            payload = safe_json_loads(m.group(1).strip(), None)
            if isinstance(payload, dict):
                if isinstance(payload.get("page"), str):
                    _add_route(payload["page"], "Next.js", src_name)
                _extract_feature_flags_from_dict(payload, src_name, feature_flags)
                props = payload.get("props")
                if isinstance(props, dict):
                    _extract_feature_flags_from_dict(props.get("pageProps"), src_name, feature_flags)

        # 2. Next.js: _buildManifest.js
        if "sortedPages" in text or "__BUILD_MANIFEST" in text or "_buildmanifest" in src_name.lower():
            for m in _NEXT_SORTED_PAGES_RE.finditer(text):
                _add_fw("Next.js")
                for rm in _QUOTED_ROUTE_RE.finditer(m.group(1)):
                    _add_route(rm.group(1), "Next.js", src_name)
            for m in _NEXT_MANIFEST_ROUTE_KEY_RE.finditer(text):
                _add_fw("Next.js")
                _add_route(m.group(1), "Next.js", src_name)

        # 3. Next.js: _ssgManifest.js
        if "__SSG_MANIFEST" in text or "_ssgmanifest" in src_name.lower():
            _add_fw("Next.js")
            for m in _NEXT_SSG_MANIFEST_RE.finditer(text):
                for rm in _QUOTED_ROUTE_RE.finditer(m.group(1)):
                    _add_route(rm.group(1), "Next.js", src_name)

        # 4. Nuxt: window.__NUXT__ / __NUXT_DATA__
        if "__NUXT__" in text or "__NUXT_DATA__" in text:
            _add_fw("Nuxt")
            for m in _NUXT_DATA_SCRIPT_RE.finditer(text):
                parsed = safe_json_loads(m.group(1).strip(), None)
                if isinstance(parsed, dict):
                    for rk in ("routePath", "path", "apiBase"):
                        if isinstance(parsed.get(rk), str):
                            _add_route(parsed[rk], "Nuxt", src_name)
                    _extract_feature_flags_from_dict(parsed, src_name, feature_flags)
                elif isinstance(parsed, list):
                    for item in parsed[:200]:
                        if isinstance(item, str) and item.startswith("/") and len(item) > 1 and not item.startswith("/_nuxt/"):
                            _add_route(item, "Nuxt", src_name)
                        elif isinstance(item, dict):
                            _extract_feature_flags_from_dict(item, src_name, feature_flags)
            for m in _NUXT_WINDOW_RE.finditer(text):
                parsed = safe_json_loads(m.group(1), None)
                if isinstance(parsed, dict):
                    for rk in ("routePath", "path", "apiBase"):
                        if isinstance(parsed.get(rk), str):
                            _add_route(parsed[rk], "Nuxt", src_name)
                    _extract_feature_flags_from_dict(parsed, src_name, feature_flags)
            for m in _NUXT_ROUTE_FIELD_RE.finditer(text):
                _add_route(m.group(1), "Nuxt", src_name)

        # 5. SvelteKit route manifests
        if _SVELTEKIT_MARKER_RE.search(text) or f.suffix.lower() == ".svelte":
            if _SVELTEKIT_MARKER_RE.search(text):
                _add_fw("SvelteKit")
                for m in _SVELTEKIT_ROUTE_ID_RE.finditer(text):
                    _add_route(m.group(1), "SvelteKit", src_name)
            else:
                _add_fw("Svelte")

    return {
        "routes": routes,
        "frameworks": frameworks,
        "feature_flags": feature_flags,
        "manifest_hits": manifest_hits,
    }


# --------------------------------------------------------------------------- pure-Python static sink & UI scan
def _rel_label(path: Path, base: Path, rel_prefix: str) -> str:
    try:
        rel = str(path.relative_to(base)).replace("\\", "/")
    except ValueError:
        rel = path.name
    if rel_prefix:
        return f"{rel_prefix.rstrip('/')}/{rel}"
    return rel


def _handler_has_strict_origin_check(lines: list[str], start_lineno: int, max_lines: int = 14) -> bool:
    """Check whether the message handler starting at 1-based `start_lineno` contains a strict `.origin ===` / `!==` check.

    Stops at the end of the handler's brace block or before any subsequent `message` listener registration so an
    adjacent safe listener never masks an unsafe one.
    """
    idx = start_lineno - 1
    end = min(len(lines), idx + max_lines)
    depth = 0
    saw_brace = False
    for cur in range(idx, end):
        ln = lines[cur]
        if cur > idx and _MESSAGE_LISTENER_RE.search(ln):
            break
        if _STRICT_ORIGIN_RE.search(ln):
            return True
        opens = ln.count("{")
        closes = ln.count("}")
        if opens:
            saw_brace = True
        depth += opens - closes
        if saw_brace and depth <= 0:
            break
    return False


def scan_sinks_and_ui_static(
    base_dir: Path,
    *,
    rel_prefix: str = "",
    include_html: bool = False,
    root: Path | None = None,
) -> dict[str, Any]:
    """Pure-Python offline sink, `message` event listener, feature flag, route, and GraphQL scanner."""
    suffixes = SPA_SOURCE_SUFFIXES + (_MANIFEST_HTML_SUFFIXES if include_html else ())
    files = collect_files(base_dir, suffixes, max_files=_MAX_FILES)

    sink_hits: list[dict[str, Any]] = []
    sink_seen: set[tuple[str, str, int]] = set()
    event_listeners: list[dict[str, Any]] = []
    listener_seen: set[tuple[str, int]] = set()
    feature_flags: dict[str, Any] = {}
    whitebox_leads: list[dict[str, Any]] = []
    lead_seen: set[tuple[str, str, int]] = set()
    api_routes: list[str] = []
    api_routes_seen: set[str] = set()
    graphql_ops: list[dict[str, str]] = []
    gql_seen: set[tuple[str, str]] = set()

    for sf in files:
        try:
            text = _read_text_safe(sf, root)
        except (SafePathError, OSError):
            continue
        rel = _rel_label(sf, base_dir, rel_prefix)
        lines = text.splitlines()

        for op in reconstruct_graphql(text):
            k = (op["type"], op["name"])
            if k not in gql_seen:
                gql_seen.add(k)
                graphql_ops.append(op)

        for m in _API_ROUTE_RE.finditer(text):
            rt = m.group(1)
            if rt not in api_routes_seen:
                api_routes_seen.add(rt)
                api_routes.append(rt)

        for lineno, line in enumerate(lines, 1):
            # 1. Message event receivers (with brace-bounded strict event.origin check lookahead)
            if _MESSAGE_LISTENER_RE.search(line):
                has_origin = _handler_has_strict_origin_check(lines, lineno)
                snippet = line.strip()[:140]
                lkey = (rel, lineno)
                if lkey not in listener_seen:
                    listener_seen.add(lkey)
                    event_listeners.append(
                        {
                            "event": "message",
                            "kind": "onmessage" if "onmessage" in line else "addEventListener",
                            "file": rel,
                            "line": lineno,
                            "has_strict_origin_check": has_origin,
                            "snippet": snippet,
                        }
                    )
                if not has_origin:
                    skey = ("postmessage_receiver", rel, lineno)
                    if skey not in sink_seen and len(sink_hits) < _MAX_SINK_HITS:
                        sink_seen.add(skey)
                        sink_hits.append(
                            {
                                "sink": "postmessage_receiver",
                                "rule_id": "postmessage-receiver-no-origin",
                                "file": rel,
                                "line": lineno,
                                "snippet": snippet,
                                "engine": "python",
                            }
                        )
                    if skey not in lead_seen:
                        lead_seen.add(skey)
                        whitebox_leads.append(
                            {"kind": "postmessage_receiver", "location": f"{rel}:{lineno}", "snippet": snippet}
                        )

            # 2. All other sink patterns
            for sink_name, rx in _PY_SINK_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                skey = (sink_name, rel, lineno)
                snippet = m.group(0).strip()[:140]
                if skey not in sink_seen and len(sink_hits) < _MAX_SINK_HITS:
                    sink_seen.add(skey)
                    sink_hits.append(
                        {
                            "sink": sink_name,
                            "rule_id": f"py-{sink_name}",
                            "file": rel,
                            "line": lineno,
                            "snippet": snippet,
                            "engine": "python",
                        }
                    )
                if skey not in lead_seen:
                    lead_seen.add(skey)
                    whitebox_leads.append(
                        {"kind": sink_name, "location": f"{rel}:{lineno}", "snippet": snippet}
                    )

            # 3. Whitebox leads: hidden routes, feature flags, client-only role checks
            for kind, rx in (
                ("hidden_route", _HIDDEN_ROUTE_RE),
                ("feature_flag", _FLAG_RE),
                ("client_only_role_check", _CLIENT_ROLE_RE),
            ):
                m = rx.search(line)
                if m:
                    lkey = (kind, rel, lineno)
                    if lkey not in lead_seen:
                        lead_seen.add(lkey)
                        whitebox_leads.append(
                            {"kind": kind, "location": f"{rel}:{lineno}", "snippet": m.group(0)[:140]}
                        )
                    if kind == "feature_flag":
                        fm = _FLAG_KEY_RE.search(line)
                        flag_name = next((g for g in (fm.groups() if fm else ()) if g), f"flag@{sf.name}:{lineno}")
                        feature_flags.setdefault(
                            flag_name,
                            {"file": rel, "line": lineno, "snippet": m.group(0)[:140]},
                        )

    return {
        "files_scanned": len(files),
        "sink_hits": sink_hits,
        "event_listeners": event_listeners,
        "feature_flags": feature_flags,
        "whitebox_leads": whitebox_leads,
        "routes": api_routes,
        "graphql_ops": graphql_ops,
    }


# --------------------------------------------------------------------------- external tool wrappers (bwrap)
def decompile_offline_artifacts(
    cfg: "HackbotConfig",
    base_dir: Path,
    out_dir: Path,
    *,
    root: Path | None = None,
    runner: OfflineRunner | None = None,
    wakaru_timeout_s: float = DEFAULT_WAKARU_TIMEOUT_S,
    wasm_timeout_s: float = DEFAULT_WASM_TIMEOUT_S,
) -> dict[str, Any]:
    """Unpack sourcemaps, unbundle with `wakaru`, and decompile `.wasm` via `hostexec.wrap_offline_argv`."""
    eff_root = root if root is not None else _ensure_safe_out_dir(out_dir)
    safe_mkdir(eff_root, out_dir)
    unknowns: list[str] = []
    sourcemaps: list[dict[str, Any]] = []
    sourcemaps_files_count = 0

    for js in collect_files(base_dir, (".js", ".mjs", ".cjs")):
        if "decompiled" in js.parts:
            continue
        for cand in (js.with_name(js.name + ".map"), js.with_suffix(js.suffix + ".map")):
            if cand.is_symlink():
                unknowns.append(f"skipped symlinked source map {cand.name}")
                break
            if cand.is_file():
                try:
                    map_text = _read_text_safe(cand, root)
                except SafePathError:
                    unknowns.append(f"skipped symlinked source map {cand.name}")
                    break
                try:
                    written = unpack_sourcemap(
                        map_text,
                        out_dir / (js.stem + "-src"),
                        root=eff_root,
                    )
                    sourcemaps.append({"js": js.name, "sources_written": len(written)})
                    sourcemaps_files_count += len(written)
                except SafePathError:
                    raise
                except (ValueError, json.JSONDecodeError, OSError) as exc:
                    unknowns.append(f"source map {cand.name} unparseable: {exc}")
                break

    # Also unpack any standalone *.map files directly in base_dir if not paired with a .js above
    seen_maps = {s["js"] + ".map" for s in sourcemaps}
    if base_dir.is_dir() and not base_dir.is_symlink():
        for sm in sorted(base_dir.glob("*.map")):
            if sm.name in seen_maps or sm.with_suffix("").name in {s["js"] for s in sourcemaps}:
                continue
            if sm.is_symlink():
                unknowns.append(f"skipped symlinked source map {sm.name}")
                continue
            try:
                map_text = _read_text_safe(sm, root)
            except SafePathError:
                unknowns.append(f"skipped symlinked source map {sm.name}")
                continue
            try:
                written = unpack_sourcemap(
                    map_text,
                    out_dir / (sm.stem + "-src"),
                    root=eff_root,
                )
                sourcemaps.append({"js": sm.name, "sources_written": len(written)})
                sourcemaps_files_count += len(written)
            except SafePathError:
                raise
            except (ValueError, json.JSONDecodeError, OSError) as exc:
                unknowns.append(f"source map {sm.name} unparseable: {exc}")

    unbundled = False
    wakaru_bin = resolve_tool_bin(cfg.wakaru_bin)
    raw_js_files = [f for f in collect_files(base_dir, (".js", ".mjs", ".cjs")) if "decompiled" not in f.parts]
    if wakaru_bin:
        if raw_js_files:
            try:
                wakaru_out = safe_mkdir(eff_root, out_dir / "wakaru")
                _out, _err, rc, timed_out = run_offline_tool(
                    cfg,
                    [os.path.abspath(wakaru_bin), "unpacker", str(base_dir), "--output", str(wakaru_out)],
                    ro_binds=[(str(base_dir), str(base_dir))],
                    rw_binds=[(str(wakaru_out), str(wakaru_out))],
                    timeout_s=wakaru_timeout_s,
                    runner=runner,
                )
                if timed_out:
                    unknowns.append(f"wakaru unbundle timed out after {int(wakaru_timeout_s)}s")
                elif rc not in (None, 0):
                    detail = (_err or _out or "").strip()[:200]
                    unknowns.append(f"wakaru unbundle failed (rc={rc}): {detail}" if detail else f"wakaru unbundle failed (rc={rc})")
                else:
                    unbundled = True
            except SafePathError:
                raise
            except Exception as exc:
                unknowns.append(f"wakaru unbundle failed: {exc}")
    else:
        unknowns.append("wakaru not installed: minified Webpack/Vite bundles left as-is")

    wasm_files = collect_files(base_dir, (".wasm",))
    wasm_decompiled: list[str] = []
    if wasm_files:
        wasm_bin = resolve_tool_bin(cfg.wasm_decompile_bin)
        if wasm_bin:
            for w in wasm_files:
                try:
                    stdout, _err, _rc, timed_out = run_offline_tool(
                        cfg,
                        [os.path.abspath(wasm_bin), str(w)],
                        ro_binds=[(str(w), str(w))],
                        timeout_s=wasm_timeout_s,
                        runner=runner,
                    )
                    if timed_out:
                        unknowns.append(f"wasm-decompile timed out on {w.name} after {int(wasm_timeout_s)}s")
                        continue
                    dest = safe_write_text(eff_root, out_dir / (w.stem + ".wasm.dcmp"), stdout, encoding="utf-8", errors="replace")
                    wasm_decompiled.append(str(dest))
                except SafePathError:
                    raise
                except Exception as exc:
                    unknowns.append(f"wasm-decompile failed on {w.name}: {exc}")
        else:
            unknowns.append(f"{len(wasm_files)} .wasm module(s) found but wasm-decompile not installed")

    return {
        "sourcemaps_unpacked": sourcemaps,
        "sourcemaps_files_count": sourcemaps_files_count,
        "unbundled": unbundled,
        "wasm_files": [str(w) for w in wasm_files],
        "wasm_decompiled": wasm_decompiled,
        "out_dir": str(out_dir),
        "unknowns": unknowns,
    }


def _run_jsluice_mode(
    cfg: "HackbotConfig",
    jsluice_bin: str,
    mode: str,
    target: Path,
    *,
    runner: OfflineRunner | None = None,
    timeout_s: float = DEFAULT_JSLUICE_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], bool]:
    stdout, _err, _rc, timed_out = run_offline_tool(
        cfg,
        [jsluice_bin, mode, str(target)],
        ro_binds=[(str(target), str(target))],
        timeout_s=timeout_s,
        runner=runner,
    )
    rows: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows, timed_out


def _run_ast_grep_scan(
    cfg: "HackbotConfig",
    ast_grep_bin: str,
    target_dir: Path,
    *,
    runner: OfflineRunner | None = None,
    timeout_s: float = DEFAULT_AST_GREP_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], str | None]:
    """Run bundled YAML rules in a single `ast-grep scan --config <sgconfig.yml> --json <target>` pass."""
    stdout, stderr, _rc, timed_out = run_offline_tool(
        cfg,
        [ast_grep_bin, "scan", "--config", str(AST_GREP_CONFIG_PATH), "--json", str(target_dir)],
        ro_binds=[
            (str(AST_GREP_RULES_DIR), str(AST_GREP_RULES_DIR)),
            (str(target_dir), str(target_dir)),
        ],
        timeout_s=timeout_s,
        runner=runner,
    )
    if timed_out:
        return [], f"ast-grep scan timed out after {int(timeout_s)}s: fell back to pure-Python patterns"
    raw = stdout.strip()
    if not raw:
        return [], None
    matches: list[Any] = []
    if raw.startswith("["):
        parsed = safe_json_loads(raw, [])
        if isinstance(parsed, list):
            matches = parsed
    else:
        for ln in raw.splitlines():
            obj = safe_json_loads(ln.strip(), None)
            if isinstance(obj, dict):
                matches.append(obj)
    if not matches and stderr and "error" in stderr.lower():
        return [], f"ast-grep scan error: {stderr.strip()[:160]}"

    hits: list[dict[str, Any]] = []
    for m in matches:
        if not isinstance(m, dict):
            continue
        rule_id = str(m.get("ruleId") or m.get("rule_id") or "").strip()
        sink_cat = _AST_GREP_RULE_CATEGORY.get(rule_id, rule_id or "ast_grep_sink")
        fpath = str(m.get("file") or "")
        rel = _rel_label(Path(fpath), target_dir, "") if fpath else ""
        rng = m.get("range") if isinstance(m.get("range"), dict) else {}
        start = rng.get("start") if isinstance(rng.get("start"), dict) else {}
        # ast-grep lines are 0-indexed in JSON output
        line_raw = start.get("line")
        lineno = int(line_raw) + 1 if isinstance(line_raw, int) else 1
        snippet = str(m.get("text") or m.get("lines") or "").strip().splitlines()[0][:140] if (m.get("text") or m.get("lines")) else rule_id
        hits.append(
            {
                "sink": sink_cat,
                "rule_id": rule_id,
                "file": rel or Path(fpath).name,
                "line": lineno,
                "snippet": snippet,
                "engine": "ast-grep",
            }
        )
    return hits, None


# --------------------------------------------------------------------------- unified entry point
def analyze_offline_spa(
    cfg: "HackbotConfig",
    js_dir: Path,
    *,
    pages_dir: Path | None = None,
    out_dir: Path | None = None,
    run_decompile: bool = False,
    root: Path | None = None,
    runner: OfflineRunner | None = None,
) -> dict[str, Any]:
    """Unified offline SPA analyzer shared by `stage0.py` and `js_intel.py` (0 RPS, 0 LLM tokens)."""
    unknowns: list[str] = []
    decompile_res: dict[str, Any] = {
        "sourcemaps_unpacked": [],
        "sourcemaps_files_count": 0,
        "unbundled": False,
        "wasm_files": [],
        "wasm_decompiled": [],
    }
    if run_decompile and js_dir.exists() and not js_dir.is_symlink():
        target_out = out_dir or (js_dir / "decompiled")
        decompile_res = decompile_offline_artifacts(cfg, js_dir, target_out, root=root, runner=runner)
        unknowns.extend(decompile_res["unknowns"])
    else:
        wasm_files = collect_files(js_dir, (".wasm",))
        existing_dcmp = (
            [str(p) for p in collect_files(js_dir, (".dcmp",)) if p.name.endswith(".wasm.dcmp")]
            if js_dir.is_dir() and not js_dir.is_symlink()
            else []
        )
        decompile_res["wasm_files"] = [str(w) for w in wasm_files]
        decompile_res["wasm_decompiled"] = existing_dcmp
        if wasm_files and not existing_dcmp and not resolve_tool_bin(cfg.wasm_decompile_bin):
            unknowns.append(f"{len(wasm_files)} .wasm module(s) found but wasm-decompile not installed")

    files = collect_files(js_dir, SPA_SOURCE_SUFFIXES, max_files=_MAX_FILES)
    urls: list[str] = []
    urls_seen: set[str] = set()
    routes: list[str] = []
    routes_seen: set[str] = set()
    secrets: list[dict[str, str]] = []
    secrets_seen: set[tuple[str, str]] = set()

    def _add_route(rt: str) -> None:
        cleaned = rt.split("?", 1)[0][:200].strip()
        if cleaned and cleaned not in routes_seen:
            routes_seen.add(cleaned)
            routes.append(cleaned)

    # 1. jsluice urls + jsluice secrets (sandboxed via wrap_offline_argv)
    jsluice_bin = resolve_tool_bin(cfg.jsluice_bin)
    if jsluice_bin:
        if files:
            for mode in ("urls", "secrets"):
                try:
                    rows, timed_out = _run_jsluice_mode(cfg, jsluice_bin, mode, js_dir, runner=runner)
                    if timed_out:
                        unknowns.append(f"jsluice {mode} timed out after {int(DEFAULT_JSLUICE_TIMEOUT_S)}s")
                        continue
                    if mode == "urls":
                        for row in rows:
                            u = str(row.get("url") or "").strip()
                            if not u:
                                continue
                            u_short = u[:300]
                            if u_short not in urls_seen:
                                urls_seen.add(u_short)
                                urls.append(u_short)
                            parsed = urlparse(u)
                            if parsed.path and (
                                parsed.path.startswith("/api")
                                or "/v1" in parsed.path
                                or "/v2" in parsed.path
                                or "graphql" in parsed.path.lower()
                            ):
                                _add_route(parsed.path)
                            elif u.startswith("/"):
                                _add_route(u)
                    else:
                        for row in rows:
                            fname = Path(str(row.get("filename") or row.get("file") or js_dir.name)).name
                            kind = str(row.get("kind") or row.get("name") or "secret")[:80]
                            skey = (fname, kind)
                            if skey not in secrets_seen:
                                secrets_seen.add(skey)
                                # Never store raw secret values in artifacts
                                secrets.append({"file": fname, "kind": kind})
                except Exception as exc:
                    unknowns.append(f"jsluice {mode} failed: {exc}")
    else:
        unknowns.append("jsluice not installed: hidden URL/secret extraction skipped")

    # 2. Pure-Python static scan (always extracts listeners, feature flags, GraphQL, and fallback sinks)
    py_scan = scan_sinks_and_ui_static(js_dir, rel_prefix="", include_html=False, root=root)
    for rt in py_scan["routes"]:
        _add_route(rt)

    # Also extract listeners/feature-flags from captured HTML pages if present
    event_listeners = list(py_scan["event_listeners"])
    feature_flags = dict(py_scan["feature_flags"])
    if pages_dir is not None and pages_dir.is_dir() and not pages_dir.is_symlink():
        page_scan = scan_sinks_and_ui_static(pages_dir, rel_prefix="pages", include_html=True, root=root)
        event_listeners.extend(page_scan["event_listeners"])
        for fk, fv in page_scan["feature_flags"].items():
            feature_flags.setdefault(fk, fv)

    # 3. Single-pass ast-grep scan via bundled YAML rules (with graceful pure-Python fallback)
    ast_grep_hits: list[dict[str, Any]] = []
    ast_grep_used = False
    ast_grep_bin = resolve_tool_bin(cfg.ast_grep_bin)
    if ast_grep_bin:
        if files:
            try:
                ast_grep_hits, ag_err = _run_ast_grep_scan(cfg, ast_grep_bin, js_dir, runner=runner)
                if ag_err:
                    unknowns.append(ag_err)
                else:
                    ast_grep_used = True
            except Exception as exc:
                unknowns.append(f"ast-grep scan failed: {exc}; fell back to pure-Python patterns")
    else:
        unknowns.append("ast-grep not installed: fell back to pure-Python SPA sink scan")

    # Combine hits: prefer ast-grep hits when available, and merge pure-Python hits (especially
    # for .vue/.svelte templates or when ast-grep is absent) deduplicated by (sink, file, line).
    merged_sink_hits: list[dict[str, Any]] = []
    seen_hits: set[tuple[str, str, int]] = set()
    for h in ast_grep_hits:
        key = (h["sink"], h["file"], int(h["line"]))
        if key not in seen_hits:
            seen_hits.add(key)
            merged_sink_hits.append(h)
    for h in py_scan["sink_hits"]:
        # If ast-grep succeeded, still merge template/fallback sinks it didn't already report
        key = (h["sink"], h["file"], int(h["line"]))
        if key not in seen_hits and len(merged_sink_hits) < _MAX_SINK_HITS:
            seen_hits.add(key)
            merged_sink_hits.append(h)

    # Summarize sinks by category and by `sink@filename` tags (for Stage-0 / twin sidecars)
    by_sink: dict[str, list[dict[str, Any]]] = defaultdict(list)
    sink_tags: list[str] = []
    sink_tags_seen: set[str] = set()
    for h in merged_sink_hits:
        by_sink[h["sink"]].append(h)
        tag = f"{h['sink']}@{Path(h['file']).name}"
        if tag not in sink_tags_seen:
            sink_tags_seen.add(tag)
            sink_tags.append(tag)

    sinks_summary: list[dict[str, Any]] = [
        {"sink": cat, "count": len(items)}
        for cat, items in sorted(by_sink.items())
    ]

    # 4. Framework manifest parsing (Next.js, Nuxt, SvelteKit) over js_dir + pages_dir
    manifest_roots = [js_dir]
    if pages_dir is not None and pages_dir.is_dir() and not pages_dir.is_symlink():
        manifest_roots.append(pages_dir)
    manifests = parse_framework_manifests(manifest_roots, root=root)
    for rt in manifests["routes"]:
        _add_route(rt)
    for fk, fv in manifests["feature_flags"].items():
        feature_flags.setdefault(fk, fv)

    # Deduplicate unknowns preserving order
    dedup_unknowns: list[str] = []
    for u in unknowns:
        if u not in dedup_unknowns:
            dedup_unknowns.append(u)

    return {
        "files_scanned": len(files),
        "urls": urls,
        "routes": routes,
        "manifest_routes": manifests["routes"],
        "frameworks": manifests["frameworks"],
        "secrets": secrets,
        "secrets_count": len(secrets),
        "sinks": sinks_summary,
        "sink_tags": sink_tags,
        "sink_hits": merged_sink_hits,
        "ast_grep_used": ast_grep_used,
        "graphql_ops": py_scan["graphql_ops"],
        "event_listeners": event_listeners,
        "feature_flags": feature_flags,
        "sourcemaps_unpacked": decompile_res["sourcemaps_unpacked"],
        "sourcemaps_files_count": decompile_res["sourcemaps_files_count"],
        "unbundled": decompile_res["unbundled"],
        "wasm_files": decompile_res["wasm_files"],
        "wasm_decompiled": decompile_res["wasm_decompiled"],
        "unknowns": dedup_unknowns,
    }
