"""Unified host-layer offline SPA static analyzer (`surfaces/web/spa_analyzer.py`).

Shared by Stage-0 (`stage0.py`), on-demand JS intelligence (`js_intel.py`), and
site-repo materialization (`site_repo.py`). Runs strictly offline (0 RPS, 0 LLM
tokens) with every external binary (`wakaru`, `jsluice`, `ast-grep`,
`wasm-decompile`) executed through `hostexec.wrap_offline_argv` (`bwrap
--unshare-all`, read-only binds) and bounded per-tool timeouts.

When `ast-grep`, `jsluice`, `wakaru`, or `wasm-decompile` is missing or times
out, the analyzer falls back cleanly to pure-Python pattern/manifest extraction
and records explicit entries in `unknowns[]`.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Iterable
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
_MAX_SINK_HITS_PER_FILE = 24
_MAX_SINK_HITS_PER_FILE_CATEGORY = 6

MAX_DOSSIER_SINKS_PER_FILE = 3
MAX_DOSSIER_SINKS_PER_CATEGORY = 3
MAX_DOSSIER_SINKS_TOTAL = 15
MAX_DOSSIER_SINK_TAG_LEN = 80

MAX_ATTACK_TARGET_LEADS_PER_FILE = 8
MAX_ATTACK_TARGET_LEADS_PER_CATEGORY = 8
MAX_ATTACK_TARGET_LEADS_PER_FILE_CATEGORY = 3
MAX_ATTACK_TARGET_LEADS_TOTAL = 60

AST_GREP_RULES_DIR: Path = Path(__file__).resolve().parent / "ast_grep_rules"
AST_GREP_CONFIG_PATH: Path = AST_GREP_RULES_DIR / "sgconfig.yml"

DEFAULT_WAKARU_TIMEOUT_S = 60.0
DEFAULT_WASM_TIMEOUT_S = 30.0
DEFAULT_JSLUICE_TIMEOUT_S = 30.0
DEFAULT_AST_GREP_TIMEOUT_S = 45.0

JSLUICE_BATCH_SIZE = 50
JSLUICE_CONCURRENCY = 4
JSLUICE_INNER_CONCURRENCY = 4

# Sync/async runner signatures: (argv, env, timeout_s) -> hostexec.ProcResult
OfflineRunner = Callable[[list[str], dict[str, str], float], hostexec.ProcResult]
AsyncOfflineRunner = Callable[[list[str], dict[str, str], float], Awaitable[hostexec.ProcResult]]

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


def collect_files(
    base: Path,
    suffixes: tuple[str, ...],
    *,
    max_files: int = _MAX_FILES,
    allowed_root: Path | None = None,
) -> list[Path]:
    root = allowed_root.resolve(strict=False) if allowed_root is not None else None

    def _is_confined(p: Path) -> Path | None:
        if p.is_symlink():
            return None
        try:
            resolved = p.resolve(strict=True)
        except (OSError, RuntimeError):
            return None
        if root is not None and resolved != root and not resolved.is_relative_to(root):
            return None
        return resolved if resolved.is_file() else None

    if base.is_symlink() or not base.exists():
        return []
    if base.is_file():
        if base.suffix.lower() not in suffixes:
            return []
        resolved = _is_confined(base)
        return [resolved] if resolved is not None else []
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix.lower() not in suffixes or len(out) >= max_files:
                continue
            resolved = _is_confined(p)
            if resolved is not None:
                out.append(resolved)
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
    """Execute an offline analyzer/decompiler through `hostexec.wrap_offline_argv` (`bwrap --unshare-all`)."""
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


async def run_offline_tool_async(
    cfg: "HackbotConfig",
    tool_argv: list[str],
    *,
    ro_binds: Iterable[tuple[str, str]] = (),
    rw_binds: Iterable[tuple[str, str]] = (),
    timeout_s: float = 60.0,
    runner: AsyncOfflineRunner,
) -> tuple[str, str, int | None, bool]:
    """Async counterpart of `run_offline_tool`: wraps argv in `hostexec.wrap_offline_argv` on the active event loop."""
    wrapped, env = hostexec.wrap_offline_argv(
        cfg,
        tool_argv,
        ro_binds=list(ro_binds),
        rw_binds=list(rw_binds),
    )
    res = await runner(wrapped, env, timeout_s)
    stdout = res.stdout.decode("utf-8", errors="replace") if isinstance(res.stdout, bytes) else str(res.stdout or "")
    stderr = res.stderr.decode("utf-8", errors="replace") if isinstance(res.stderr, bytes) else str(res.stderr or "")
    return stdout, stderr, res.returncode, bool(res.timed_out)


def secret_entry(row: dict[str, Any], fallback_name: str) -> dict[str, str]:
    """Build a secret record using basename only so full host paths never leak into output."""
    raw_fn = row.get("filename") or row.get("file")
    fname = (Path(str(raw_fn)).name if raw_fn else "") or fallback_name
    kind = str(row.get("kind") or row.get("name") or "secret")[:80]
    return {"file": fname, "kind": kind}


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
        for f in collect_files(search_root, allowed, max_files=_MAX_FILES, allowed_root=root):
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


def _lead_file_key(location: str) -> str:
    loc = str(location or "").strip()
    if ":" in loc:
        head, tail = loc.rsplit(":", 1)
        if tail.isdigit():
            return head
    return loc


def cap_sink_tags(
    sink_tags: Iterable[str],
    *,
    max_per_file: int = MAX_DOSSIER_SINKS_PER_FILE,
    max_per_category: int = MAX_DOSSIER_SINKS_PER_CATEGORY,
    max_total: int = MAX_DOSSIER_SINKS_TOTAL,
    max_tag_len: int = MAX_DOSSIER_SINK_TAG_LEN,
) -> tuple[list[str], int]:
    """Cap `sink@file` (or `sink:count`) tags per-file and per-category for inline dossier compilation.

    Uses diversity-first selection (1 tag per distinct category before repeat category tags) so
    minified vendor runtimes cannot flood the 12 KB Stage-0 inline dossier or crowd out other
    sink categories. Returns `(selected_tags, omitted_count)`.
    """
    tags = [str(t).strip() for t in sink_tags if str(t).strip()]
    parsed: list[tuple[str, str, str]] = []
    for tag in tags:
        if "@" in tag:
            cat, fname = tag.split("@", 1)
        elif ":" in tag:
            cat, fname = tag.split(":", 1)[0], ""
        else:
            cat, fname = tag, ""
        parsed.append((tag, cat, fname))

    selected: list[str] = []
    selected_idx: set[int] = set()
    per_file: dict[str, int] = defaultdict(int)
    per_cat: dict[str, int] = defaultdict(int)

    # Pass 1: 1 representative tag per distinct category (subject to per-file cap)
    # Pass 2: remaining tags up to per-category, per-file, and total caps
    for cat_limit in (1, max_per_category):
        for idx, (tag, cat, fname) in enumerate(parsed):
            if len(selected) >= max_total:
                break
            if idx in selected_idx:
                continue
            if per_cat[cat] >= min(cat_limit, max_per_category):
                continue
            if fname and per_file[fname] >= max_per_file:
                continue
            selected_idx.add(idx)
            per_cat[cat] += 1
            if fname:
                per_file[fname] += 1
            selected.append(tag[:max_tag_len])
    return selected, max(0, len(tags) - len(selected))


def cap_whitebox_leads(
    leads: Iterable[dict[str, Any]],
    *,
    max_per_file: int = MAX_ATTACK_TARGET_LEADS_PER_FILE,
    max_per_category: int = MAX_ATTACK_TARGET_LEADS_PER_CATEGORY,
    max_per_file_category: int = MAX_ATTACK_TARGET_LEADS_PER_FILE_CATEGORY,
    max_total: int = MAX_ATTACK_TARGET_LEADS_TOTAL,
) -> tuple[list[dict[str, Any]], int]:
    """Cap extracted white-box leads per-file, per-(file, category), and per-category.

    Uses diversity-first selection (1 lead per distinct `(file, category)` before repeat hits in
    the same file/category) so a single minified vendor bundle or noisy sink class cannot flood
    `attack-targets.md` or crowd out first-party application sinks. Returns `(selected_leads, omitted_count)`.
    """
    all_leads = [h for h in leads if isinstance(h, dict)]
    selected: list[dict[str, Any]] = []
    selected_idx: set[int] = set()
    per_file: dict[str, int] = defaultdict(int)
    per_cat: dict[str, int] = defaultdict(int)
    per_file_cat: dict[tuple[str, str], int] = defaultdict(int)

    for fc_limit in (1, max_per_file_category):
        for idx, h in enumerate(all_leads):
            if len(selected) >= max_total:
                break
            if idx in selected_idx:
                continue
            cat = str(h.get("kind") or "unknown").strip()
            fkey = _lead_file_key(str(h.get("location") or ""))
            if per_cat[cat] >= max_per_category:
                continue
            if fkey and per_file[fkey] >= max_per_file:
                continue
            if fkey and per_file_cat[(fkey, cat)] >= min(fc_limit, max_per_file_category):
                continue
            selected_idx.add(idx)
            per_cat[cat] += 1
            if fkey:
                per_file[fkey] += 1
                per_file_cat[(fkey, cat)] += 1
            selected.append(h)
    return selected, max(0, len(all_leads) - len(selected))


def scan_sinks_and_ui_static(
    base_dir: Path,
    *,
    rel_prefix: str = "",
    include_html: bool = False,
    root: Path | None = None,
) -> dict[str, Any]:
    """Pure-Python offline sink, `message` event listener, feature flag, route, and GraphQL scanner."""
    suffixes = SPA_SOURCE_SUFFIXES + (_MANIFEST_HTML_SUFFIXES if include_html else ())
    files = collect_files(base_dir, suffixes, max_files=_MAX_FILES, allowed_root=root)

    sink_hits: list[dict[str, Any]] = []
    sink_seen: set[tuple[str, str, int]] = set()
    sink_file_counts: dict[str, int] = defaultdict(int)
    sink_file_cat_counts: dict[tuple[str, str], int] = defaultdict(int)
    event_listeners: list[dict[str, Any]] = []
    listener_seen: set[tuple[str, int]] = set()
    feature_flags: dict[str, Any] = {}
    whitebox_leads: list[dict[str, Any]] = []
    lead_seen: set[tuple[str, str, int]] = set()
    lead_file_counts: dict[str, int] = defaultdict(int)
    lead_file_cat_counts: dict[tuple[str, str], int] = defaultdict(int)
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
                    if (
                        skey not in sink_seen
                        and len(sink_hits) < _MAX_SINK_HITS
                        and sink_file_counts[rel] < _MAX_SINK_HITS_PER_FILE
                        and sink_file_cat_counts[(rel, "postmessage_receiver")] < _MAX_SINK_HITS_PER_FILE_CATEGORY
                    ):
                        sink_seen.add(skey)
                        sink_file_counts[rel] += 1
                        sink_file_cat_counts[(rel, "postmessage_receiver")] += 1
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
                    if (
                        skey not in lead_seen
                        and lead_file_counts[rel] < _MAX_SINK_HITS_PER_FILE
                        and lead_file_cat_counts[(rel, "postmessage_receiver")] < _MAX_SINK_HITS_PER_FILE_CATEGORY
                    ):
                        lead_seen.add(skey)
                        lead_file_counts[rel] += 1
                        lead_file_cat_counts[(rel, "postmessage_receiver")] += 1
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
                if (
                    skey not in sink_seen
                    and len(sink_hits) < _MAX_SINK_HITS
                    and sink_file_counts[rel] < _MAX_SINK_HITS_PER_FILE
                    and sink_file_cat_counts[(rel, sink_name)] < _MAX_SINK_HITS_PER_FILE_CATEGORY
                ):
                    sink_seen.add(skey)
                    sink_file_counts[rel] += 1
                    sink_file_cat_counts[(rel, sink_name)] += 1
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
                if (
                    skey not in lead_seen
                    and lead_file_counts[rel] < _MAX_SINK_HITS_PER_FILE
                    and lead_file_cat_counts[(rel, sink_name)] < _MAX_SINK_HITS_PER_FILE_CATEGORY
                ):
                    lead_seen.add(skey)
                    lead_file_counts[rel] += 1
                    lead_file_cat_counts[(rel, sink_name)] += 1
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
                    if (
                        lkey not in lead_seen
                        and lead_file_counts[rel] < _MAX_SINK_HITS_PER_FILE
                        and lead_file_cat_counts[(rel, kind)] < _MAX_SINK_HITS_PER_FILE_CATEGORY
                    ):
                        lead_seen.add(lkey)
                        lead_file_counts[rel] += 1
                        lead_file_cat_counts[(rel, kind)] += 1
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

    for js in collect_files(base_dir, (".js", ".mjs", ".cjs"), allowed_root=root):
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
    raw_js_files = [
        f for f in collect_files(base_dir, (".js", ".mjs", ".cjs"), allowed_root=root) if "decompiled" not in f.parts
    ]
    if wakaru_bin:
        if raw_js_files:
            try:
                wakaru_out = safe_mkdir(eff_root, out_dir / "wakaru")
                _out, _err, rc, timed_out = run_offline_tool(
                    cfg,
                    [os.path.abspath(wakaru_bin), "--unpack", "--force", str(base_dir), "--output", str(wakaru_out)],
                    ro_binds=[(str(base_dir), str(base_dir))],
                    rw_binds=[(str(wakaru_out), str(wakaru_out))],
                    timeout_s=wakaru_timeout_s,
                    runner=runner,
                )
                if timed_out:
                    unknowns.append(f"wakaru unbundle timed out after {int(wakaru_timeout_s)}s")
                elif rc not in (None, 0):
                    detail = (_err or _out or "").strip()[:200]
                    if "no bundle or chunk files detected" not in detail.lower():
                        unknowns.append(f"wakaru unbundle failed (rc={rc}): {detail}" if detail else f"wakaru unbundle failed (rc={rc})")
                else:
                    unbundled = True
            except SafePathError:
                raise
            except Exception as exc:
                unknowns.append(f"wakaru unbundle failed: {exc}")
    else:
        unknowns.append("wakaru not installed: minified Webpack/Vite bundles left as-is")

    wasm_files = collect_files(base_dir, (".wasm",), allowed_root=root)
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


def _parse_jsluice_rows(stdout: str) -> list[dict[str, Any]]:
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
    return rows


def _run_jsluice_mode(
    cfg: "HackbotConfig",
    jsluice_bin: str,
    mode: str,
    target: Path,
    *,
    files: list[Path] | None = None,
    runner: OfflineRunner | None = None,
    timeout_s: float = DEFAULT_JSLUICE_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], bool, str | None]:
    """Run `jsluice <mode>` on individual files (real `jsluice` rejects directory arguments with
    `error: read <dir>: is a directory` while still exiting 0). Returns `(rows, timed_out, err_msg)`."""
    if files is not None:
        targets = [p for p in files if p.is_file() and not p.is_symlink()]
        base = target if target.is_dir() else target.parent
    elif target.is_dir():
        targets = collect_files(target, SPA_SOURCE_SUFFIXES, max_files=_MAX_FILES)
        base = target
    else:
        targets = [target]
        base = target.parent

    if not targets:
        return [], False, None

    all_rows: list[dict[str, Any]] = []
    any_err: str | None = None
    for i in range(0, len(targets), JSLUICE_BATCH_SIZE):
        chunk = targets[i : i + JSLUICE_BATCH_SIZE]
        argv = [jsluice_bin, mode, "-c", str(JSLUICE_INNER_CONCURRENCY), *(str(p) for p in chunk)]
        stdout, stderr, rc, timed_out = run_offline_tool(
            cfg,
            argv,
            ro_binds=[(str(base), str(base))],
            timeout_s=timeout_s,
            runner=runner,
        )
        if timed_out:
            return all_rows, True, None
        parsed = _parse_jsluice_rows(stdout)
        all_rows.extend(parsed)
        if rc not in (None, 0):
            detail = (stderr or stdout or "").strip()[:160]
            any_err = f"jsluice {mode} failed (rc={rc}): {detail}" if detail else f"jsluice {mode} failed (rc={rc})"
        elif not parsed and stderr and "error:" in stderr.lower():
            any_err = f"jsluice {mode} error: {stderr.strip()[:160]}"
    return all_rows, False, any_err


async def _run_jsluice_batch_async(
    cfg: "HackbotConfig",
    jsluice_bin: str,
    mode: str,
    base: Path,
    chunk: list[Path],
    *,
    runner: AsyncOfflineRunner,
    timeout_s: float = DEFAULT_JSLUICE_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], bool]:
    """Run `jsluice <mode> -c 4` over a bounded chunk of files in a single offline sandbox."""
    if not chunk:
        return [], False
    argv = [jsluice_bin, mode, "-c", str(JSLUICE_INNER_CONCURRENCY), *(str(p) for p in chunk)]
    stdout, _err, _rc, timed_out = await run_offline_tool_async(
        cfg,
        argv,
        ro_binds=[(str(base), str(base))],
        timeout_s=timeout_s,
        runner=runner,
    )
    return _parse_jsluice_rows(stdout), timed_out


def _parse_ast_grep_output(
    stdout: str,
    stderr: str,
    rc: int | None,
    timed_out: bool,
    target_dir: Path,
    timeout_s: float,
) -> tuple[list[dict[str, Any]], str | None]:
    if timed_out:
        return [], f"ast-grep scan timed out after {int(timeout_s)}s: fell back to pure-Python patterns"
    if rc not in (None, 0):
        detail = (stderr or stdout or "").strip()[:160]
        msg = f"ast-grep scan failed (rc={rc}): {detail}" if detail else f"ast-grep scan failed (rc={rc})"
        return [], f"{msg}; fell back to pure-Python patterns"
    raw = stdout.strip()
    if not raw:
        return [], None
    matches: list[Any] = []
    if raw.startswith("["):
        parsed = safe_json_loads(raw, None)
        if not isinstance(parsed, list):
            return [], "ast-grep scan returned invalid JSON: fell back to pure-Python patterns"
        matches = parsed
    else:
        for ln in raw.splitlines():
            obj = safe_json_loads(ln.strip(), None)
            if isinstance(obj, dict):
                matches.append(obj)
        if not matches:
            return [], "ast-grep scan returned non-JSON output: fell back to pure-Python patterns"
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
        snippet = (
            str(m.get("text") or m.get("lines") or "").strip().splitlines()[0][:140]
            if (m.get("text") or m.get("lines"))
            else rule_id
        )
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


def _run_ast_grep_scan(
    cfg: "HackbotConfig",
    ast_grep_bin: str,
    target_dir: Path,
    *,
    runner: OfflineRunner | None = None,
    timeout_s: float = DEFAULT_AST_GREP_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], str | None]:
    """Run bundled YAML rules in a single `ast-grep scan --config <sgconfig.yml> --json <target>` pass."""
    stdout, stderr, rc, timed_out = run_offline_tool(
        cfg,
        [ast_grep_bin, "scan", "--config", str(AST_GREP_CONFIG_PATH), "--json", str(target_dir)],
        ro_binds=[
            (str(AST_GREP_RULES_DIR), str(AST_GREP_RULES_DIR)),
            (str(target_dir), str(target_dir)),
        ],
        timeout_s=timeout_s,
        runner=runner,
    )
    return _parse_ast_grep_output(stdout, stderr, rc, timed_out, target_dir, timeout_s)


async def _run_ast_grep_scan_async(
    cfg: "HackbotConfig",
    ast_grep_bin: str,
    target_dir: Path,
    *,
    runner: AsyncOfflineRunner,
    timeout_s: float = DEFAULT_AST_GREP_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], str | None]:
    """Async single-pass `ast-grep scan --config <sgconfig.yml> --json <target>`."""
    stdout, stderr, rc, timed_out = await run_offline_tool_async(
        cfg,
        [ast_grep_bin, "scan", "--config", str(AST_GREP_CONFIG_PATH), "--json", str(target_dir)],
        ro_binds=[
            (str(AST_GREP_RULES_DIR), str(AST_GREP_RULES_DIR)),
            (str(target_dir), str(target_dir)),
        ],
        timeout_s=timeout_s,
        runner=runner,
    )
    return _parse_ast_grep_output(stdout, stderr, rc, timed_out, target_dir, timeout_s)


def _ingest_jsluice_rows(
    mode: str,
    rows: list[dict[str, Any]],
    fallback_name: str,
    *,
    urls: list[str],
    urls_seen: set[str],
    routes: list[str],
    routes_seen: set[str],
    secrets: list[dict[str, str]],
    secrets_seen: set[tuple[str, str]],
) -> None:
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
            cand_route = ""
            if parsed.path and (
                parsed.path.startswith("/api")
                or "/v1" in parsed.path
                or "/v2" in parsed.path
                or "graphql" in parsed.path.lower()
            ):
                cand_route = parsed.path
            elif u.startswith("/"):
                cand_route = u
            cleaned = cand_route.split("?", 1)[0][:200].strip()
            if cleaned and cleaned not in routes_seen:
                routes_seen.add(cleaned)
                routes.append(cleaned)
    else:
        for row in rows:
            entry = secret_entry(row, fallback_name)
            skey = (entry["file"], entry["kind"])
            if skey not in secrets_seen:
                secrets_seen.add(skey)
                # Never store raw secret values in artifacts
                secrets.append(entry)


def _finalize_spa_analysis(
    *,
    files_scanned: int,
    urls: list[str],
    routes: list[str],
    routes_seen: set[str],
    secrets: list[dict[str, str]],
    py_scan: dict[str, Any],
    page_scan: dict[str, Any] | None,
    ast_grep_hits: list[dict[str, Any]],
    ast_grep_used: bool,
    manifests: dict[str, Any],
    decompile_res: dict[str, Any],
    unknowns: list[str],
) -> dict[str, Any]:
    def _add_route(rt: str) -> None:
        cleaned = rt.split("?", 1)[0][:200].strip()
        if cleaned and cleaned not in routes_seen:
            routes_seen.add(cleaned)
            routes.append(cleaned)

    for rt in py_scan["routes"]:
        _add_route(rt)

    event_listeners = list(py_scan["event_listeners"])
    feature_flags = dict(py_scan["feature_flags"])
    if page_scan is not None:
        event_listeners.extend(page_scan["event_listeners"])
        for fk, fv in page_scan["feature_flags"].items():
            feature_flags.setdefault(fk, fv)

    # Combine hits: prefer ast-grep hits when available, and merge pure-Python hits (especially
    # for .vue/.svelte templates or when ast-grep is absent) deduplicated by (sink, file, line),
    # while bounding per-file and per-(file, category) counts so minified vendor runtimes cannot
    # exhaust `_MAX_SINK_HITS` and starve first-party application files.
    merged_sink_hits: list[dict[str, Any]] = []
    seen_hits: set[tuple[str, str, int]] = set()
    merged_file_counts: dict[str, int] = defaultdict(int)
    merged_file_cat_counts: dict[tuple[str, str], int] = defaultdict(int)
    for h in (*ast_grep_hits, *py_scan["sink_hits"]):
        if len(merged_sink_hits) >= _MAX_SINK_HITS:
            break
        sink_cat = str(h["sink"])
        fpath = str(h["file"])
        key = (sink_cat, fpath, int(h["line"]))
        if (
            key in seen_hits
            or merged_file_counts[fpath] >= _MAX_SINK_HITS_PER_FILE
            or merged_file_cat_counts[(fpath, sink_cat)] >= _MAX_SINK_HITS_PER_FILE_CATEGORY
        ):
            continue
        seen_hits.add(key)
        merged_file_counts[fpath] += 1
        merged_file_cat_counts[(fpath, sink_cat)] += 1
        merged_sink_hits.append(h)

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

    for rt in manifests["routes"]:
        _add_route(rt)
    for fk, fv in manifests["feature_flags"].items():
        feature_flags.setdefault(fk, fv)

    dedup_unknowns: list[str] = []
    for u in unknowns:
        if u not in dedup_unknowns:
            dedup_unknowns.append(u)

    return {
        "files_scanned": files_scanned,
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


def _collect_wasm_state(cfg: "HackbotConfig", js_dir: Path, *, root: Path | None) -> tuple[dict[str, Any], list[str]]:
    unknowns: list[str] = []
    wasm_files = collect_files(js_dir, (".wasm",), allowed_root=root)
    existing_dcmp = (
        [str(p) for p in collect_files(js_dir, (".dcmp",), allowed_root=root) if p.name.endswith(".wasm.dcmp")]
        if js_dir.is_dir() and not js_dir.is_symlink()
        else []
    )
    if wasm_files and not existing_dcmp and not resolve_tool_bin(cfg.wasm_decompile_bin):
        unknowns.append(f"{len(wasm_files)} .wasm module(s) found but wasm-decompile not installed")
    return (
        {
            "sourcemaps_unpacked": [],
            "sourcemaps_files_count": 0,
            "unbundled": False,
            "wasm_files": [str(w) for w in wasm_files],
            "wasm_decompiled": existing_dcmp,
        },
        unknowns,
    )


# --------------------------------------------------------------------------- unified entry points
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
    """Unified offline SPA analyzer shared by `stage0.py` and sync callers (0 RPS, 0 LLM tokens)."""
    unknowns: list[str] = []
    if run_decompile and js_dir.exists() and not js_dir.is_symlink():
        target_out = out_dir or (js_dir / "decompiled")
        decompile_res = decompile_offline_artifacts(cfg, js_dir, target_out, root=root, runner=runner)
        unknowns.extend(decompile_res["unknowns"])
    else:
        decompile_res, wasm_unknowns = _collect_wasm_state(cfg, js_dir, root=root)
        unknowns.extend(wasm_unknowns)

    files = collect_files(js_dir, SPA_SOURCE_SUFFIXES, max_files=_MAX_FILES, allowed_root=root)
    urls: list[str] = []
    urls_seen: set[str] = set()
    routes: list[str] = []
    routes_seen: set[str] = set()
    secrets: list[dict[str, str]] = []
    secrets_seen: set[tuple[str, str]] = set()

    # 1. jsluice urls + jsluice secrets (sandboxed via wrap_offline_argv, per-file chunks)
    jsluice_bin = resolve_tool_bin(cfg.jsluice_bin)
    if jsluice_bin:
        if files:
            for mode in ("urls", "secrets"):
                try:
                    rows, timed_out, js_err = _run_jsluice_mode(
                        cfg, jsluice_bin, mode, js_dir, files=files, runner=runner
                    )
                    if timed_out:
                        unknowns.append(f"jsluice {mode} timed out after {int(DEFAULT_JSLUICE_TIMEOUT_S)}s")
                        continue
                    if js_err:
                        unknowns.append(js_err)
                    _ingest_jsluice_rows(
                        mode,
                        rows,
                        js_dir.name,
                        urls=urls,
                        urls_seen=urls_seen,
                        routes=routes,
                        routes_seen=routes_seen,
                        secrets=secrets,
                        secrets_seen=secrets_seen,
                    )
                except Exception as exc:
                    unknowns.append(f"jsluice {mode} failed: {exc}")
    else:
        unknowns.append("jsluice not installed: hidden URL/secret extraction skipped")

    # 2. Pure-Python static scan (always extracts listeners, feature flags, GraphQL, and fallback sinks)
    py_scan = scan_sinks_and_ui_static(js_dir, rel_prefix="", include_html=False, root=root)
    page_scan = (
        scan_sinks_and_ui_static(pages_dir, rel_prefix="pages", include_html=True, root=root)
        if pages_dir is not None and pages_dir.is_dir() and not pages_dir.is_symlink()
        else None
    )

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

    # 4. Framework manifest parsing (Next.js, Nuxt, SvelteKit) over js_dir + pages_dir
    manifest_roots = [js_dir]
    if pages_dir is not None and pages_dir.is_dir() and not pages_dir.is_symlink():
        manifest_roots.append(pages_dir)
    manifests = parse_framework_manifests(manifest_roots, root=root)

    return _finalize_spa_analysis(
        files_scanned=len(files),
        urls=urls,
        routes=routes,
        routes_seen=routes_seen,
        secrets=secrets,
        py_scan=py_scan,
        page_scan=page_scan,
        ast_grep_hits=ast_grep_hits,
        ast_grep_used=ast_grep_used,
        manifests=manifests,
        decompile_res=decompile_res,
        unknowns=unknowns,
    )


async def analyze_offline_spa_async(
    cfg: "HackbotConfig",
    js_dir: Path,
    *,
    pages_dir: Path | None = None,
    root: Path | None = None,
    runner: AsyncOfflineRunner,
) -> dict[str, Any]:
    """Async unified offline SPA analyzer for `js_intel.extract_async` (batched `jsluice -c 4` + single-pass `ast-grep`)."""
    unknowns: list[str] = []
    decompile_res, wasm_unknowns = await asyncio.to_thread(_collect_wasm_state, cfg, js_dir, root=root)
    unknowns.extend(wasm_unknowns)

    files = await asyncio.to_thread(collect_files, js_dir, SPA_SOURCE_SUFFIXES, max_files=_MAX_FILES, allowed_root=root)
    urls: list[str] = []
    urls_seen: set[str] = set()
    routes: list[str] = []
    routes_seen: set[str] = set()
    secrets: list[dict[str, str]] = []
    secrets_seen: set[tuple[str, str]] = set()

    # 1. Batched concurrent `jsluice <mode> -c 4` under Semaphore(JSLUICE_CONCURRENCY)
    jsluice_bin = resolve_tool_bin(cfg.jsluice_bin)
    if jsluice_bin:
        if files:
            chunks = [files[i : i + JSLUICE_BATCH_SIZE] for i in range(0, len(files), JSLUICE_BATCH_SIZE)]
            sem = asyncio.Semaphore(JSLUICE_CONCURRENCY)

            async def _run_batch(mode: str, chunk: list[Path]) -> tuple[str, list[Path], list[dict[str, Any]], bool, str | None]:
                async with sem:
                    try:
                        rows, timed_out = await _run_jsluice_batch_async(cfg, jsluice_bin, mode, js_dir, chunk, runner=runner)
                        return mode, chunk, rows, timed_out, None
                    except Exception as exc:
                        return mode, chunk, [], False, f"jsluice {mode} failed: {exc}"

            batch_tasks = [_run_batch("urls", chunk) for chunk in chunks] + [_run_batch("secrets", chunk) for chunk in chunks]
            for mode, chunk, rows, timed_out, err in await asyncio.gather(*batch_tasks):
                if err:
                    unknowns.append(err)
                    continue
                if timed_out:
                    unknowns.append(f"jsluice {mode} timed out after {int(DEFAULT_JSLUICE_TIMEOUT_S)}s")
                    continue
                fallback_name = chunk[0].name if chunk else js_dir.name
                _ingest_jsluice_rows(
                    mode,
                    rows,
                    fallback_name,
                    urls=urls,
                    urls_seen=urls_seen,
                    routes=routes,
                    routes_seen=routes_seen,
                    secrets=secrets,
                    secrets_seen=secrets_seen,
                )
    else:
        unknowns.append("jsluice not installed: hidden URL/secret extraction skipped")

    # 2. Single-pass ast-grep scan via bundled YAML rules (with graceful pure-Python fallback)
    ast_grep_hits: list[dict[str, Any]] = []
    ast_grep_used = False
    ast_grep_bin = resolve_tool_bin(cfg.ast_grep_bin)
    if ast_grep_bin:
        if files:
            try:
                ast_grep_hits, ag_err = await _run_ast_grep_scan_async(cfg, ast_grep_bin, js_dir, runner=runner)
                if ag_err:
                    unknowns.append(ag_err)
                else:
                    ast_grep_used = True
            except Exception as exc:
                unknowns.append(f"ast-grep scan failed: {exc}; fell back to pure-Python patterns")
    else:
        unknowns.append("ast-grep not installed: fell back to pure-Python SPA sink scan")

    # 3. Pure-Python static scan & framework manifests (offloaded to worker thread)
    def _static_scans() -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
        ps = scan_sinks_and_ui_static(js_dir, rel_prefix="", include_html=False, root=root)
        pgs = (
            scan_sinks_and_ui_static(pages_dir, rel_prefix="pages", include_html=True, root=root)
            if pages_dir is not None and pages_dir.is_dir() and not pages_dir.is_symlink()
            else None
        )
        m_roots = [js_dir]
        if pages_dir is not None and pages_dir.is_dir() and not pages_dir.is_symlink():
            m_roots.append(pages_dir)
        mf = parse_framework_manifests(m_roots, root=root)
        return ps, pgs, mf

    py_scan, page_scan, manifests = await asyncio.to_thread(_static_scans)

    return _finalize_spa_analysis(
        files_scanned=len(files),
        urls=urls,
        routes=routes,
        routes_seen=routes_seen,
        secrets=secrets,
        py_scan=py_scan,
        page_scan=page_scan,
        ast_grep_hits=ast_grep_hits,
        ast_grep_used=ast_grep_used,
        manifests=manifests,
        decompile_res=decompile_res,
        unknowns=unknowns,
    )
