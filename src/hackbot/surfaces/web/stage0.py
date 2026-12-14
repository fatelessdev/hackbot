"""Shared 0-Token Deterministic Live Stage-0 Host Collector (`surfaces/web/stage0.py`).

Populates real live artifacts for ANY web target (Template 0, Variant 04 Solo, Variant 06 Decompile,
Variant 07 AttackGraph) with ZERO LLM tokens while strictly enforcing ScopeChecker + public-IP/metadata
SSRF guards + program safe-harbor headers (`programs.required_headers_json`):

1. Seed hosts & base URLs from `programs.scope_json`.
2. Optional passive OSINT (`subfinder`, `gau`) on public domains (never loopback), strictly scope-filtered.
3. Curated `.well-known` & API schema probes (`robots.txt`, `sitemap.xml`, `openapi.json`, `swagger.json`,
   `.well-known/openid-configuration`, `.well-known/jwks.json`, etc.) via scoped HTTP.
4. Real Browser A SPA open (`AgentBrowserDriver` via `BrowserABroker(use_agent_browser=True)`) on up to 3
   in-scope seed URLs: captures real HAR 1.2 flows, extracts `<script src>` URLs, and syncs cookies.
5. Scoped JS & `.js.map` mirror into `<shared>/js/`.
6. Offline 0-RPS decompile & static extraction: pure-Python `.js.map` unpack, `wakaru` unbundle,
   `jsluice urls`/`secrets`, `ast-grep` sink scan, and `reconstruct_graphql()`.
7. Merges discovered `hosts`, `routes`, `graphql_ops`, `sinks` into twin sidecars, writes
   `<shared>/evidence-index.json` (with explicit `unknowns[]`), and compiles `<shared>/surface-dossier.md`.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

from hackbot.core.models import is_anti_ai_eligible
from hackbot.core.net import verify_resolved_host_public
from hackbot.core.util import canonical_path_shape, safe_json_loads, utc_now_iso
from hackbot.gateway import hostexec
from hackbot.surfaces.web import html_forms, js_intel, spa_analyzer
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web.browse import BrowserABroker
from hackbot.surfaces.web.driver import compile_surface_dossier
from hackbot.surfaces.web.evidence_index import merge_evidence_index
from hackbot.surfaces.web.proxy import (
    EphemeralWebScopeProxy,
    probe_proxy_url_sync,
    proxy_env_vars,
    read_proxy_state,
    validate_proxy_ca_bundle,
    validate_proxy_url,
)
from hackbot.surfaces.web.scope import ScopeChecker

from hackbot.core.transport import (
    UpstreamTransportConfig,
    build_pd_httpx_flags,
    is_literal_private_or_metadata_host,
    is_metadata_or_link_local_host,
)

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
_HREF_LINK_RE = re.compile(r"""<a[^>]+href=["']([^"'#?][^"']*)["']""", re.I)
_ROBOTS_PATH_RE = re.compile(r"""^(?:Disallow|Allow)\s*:\s*(/\S+)""", re.I | re.M)
_JS_URL_RE = re.compile(r"""https?://[^\s"'<>]+\.(?:js|mjs)(?:\?[^\s"'<>]*)?""", re.I)
_WELL_KNOWN_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api-docs",
    "/docs",
    "/help",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
)
_PASSIVE_TIMEOUT_S = 25.0
_PD_HTTPX_DENY_CIDRS = ",".join(
    (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "::ffff:10.0.0.0/104",
        "::ffff:100.64.0.0/106",
        "::ffff:127.0.0.0/104",
        "::ffff:169.254.0.0/112",
        "::ffff:172.16.0.0/108",
        "::ffff:192.168.0.0/112",
    )
)


def _resolve_bin(configured: str) -> str | None:
    if configured and Path(configured).exists():
        return configured
    if configured:
        found = shutil.which(configured)
        if found:
            return found
        name = Path(configured).name
        if name != configured:
            return shutil.which(name)
    return None


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in ("localhost", "127.0.0.1", "::1") or h.endswith(".localhost")


def _seed_entries(scope: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Return `(seed_urls, seed_hosts, wildcard_domains)` from `scope_json['include']`."""
    urls: list[str] = []
    hosts: list[str] = []
    wildcards: list[str] = []
    for raw in scope.get("include") or []:
        s = str(raw).strip()
        if not s:
            continue
        if s.startswith("*."):
            dom = s[2:].split("/", 1)[0].split(":", 1)[0].lower()
            if dom and dom not in wildcards:
                wildcards.append(dom)
            continue
        if "://" in s:
            u = s.rstrip("/")
            if u not in urls:
                urls.append(u)
            h = (urlparse(u).hostname or "").lower()
            if h and "*" not in h and h not in hosts:
                hosts.append(h)
        else:
            h = s.split("/", 1)[0].split(":", 1)[0].lower()
            if h and "*" not in h:
                if h not in hosts:
                    hosts.append(h)
                u = f"https://{h}"
                if u not in urls:
                    urls.append(u)
    return urls, hosts, wildcards


def _persist_http_obs(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    url: str,
    method: str,
    req_headers: dict[str, str],
    resp: dict[str, Any],
    *,
    actor: str = "unauth",
) -> str:
    body = str(resp.get("body") or "")
    ct = str(resp.get("content_type") or "")
    status = int(resp.get("status") or 0)
    persisted = web_ops.persist_observation(
        store,
        cfg.flows_dir,
        target_id=target_id,
        actor=actor,
        method=method,
        url=url,
        req_headers=req_headers,
        req_body=None,
        status=status,
        resp_headers=resp.get("headers") or {},
        resp_body=body,
        content_type=ct,
        stitch_workflow=False,
    )
    return str(persisted["flow_id"])


_HTTP_METHODS_LOWER = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


def _parse_openapi_spec(body: str) -> dict[str, Any] | None:
    """Parse OpenAPI 3.x / Swagger 2.0 JSON into canonical routes and parameter contracts."""
    stripped = (body or "").lstrip()
    if not stripped.startswith("{"):
        return None
    try:
        doc = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    if not ("openapi" in doc or "swagger" in doc) or not isinstance(doc.get("paths"), dict):
        return None

    base_path = str(doc.get("basePath") or "").rstrip("/")
    routes: list[str] = []
    operations: list[dict[str, Any]] = []
    for raw_path, path_item in doc["paths"].items():
        if not isinstance(path_item, dict):
            continue
        full_path = f"{base_path}{raw_path}" if base_path and not str(raw_path).startswith(base_path) else str(raw_path)
        if not full_path.startswith("/"):
            full_path = "/" + full_path
        canon = canonical_path_shape(full_path)
        if canon not in routes:
            routes.append(canon)
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for m_key, op_def in path_item.items():
            ml = str(m_key).lower()
            if ml not in _HTTP_METHODS_LOWER or not isinstance(op_def, dict):
                continue
            q_params: list[str] = []
            b_params: list[str] = []
            all_params = [*path_params, *(op_def.get("parameters") if isinstance(op_def.get("parameters"), list) else [])]
            for param in all_params:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                pname = str(param["name"])
                loc = str(param.get("in") or "").lower()
                if loc == "query" and pname not in q_params:
                    q_params.append(pname)
                elif loc in ("formdata", "body") and pname not in b_params:
                    b_params.append(pname)
            rb = op_def.get("requestBody")
            if isinstance(rb, dict) and isinstance(rb.get("content"), dict):
                for media in rb["content"].values():
                    sch = media.get("schema") if isinstance(media, dict) else None
                    if isinstance(sch, dict) and isinstance(sch.get("properties"), dict):
                        for pk in sch["properties"].keys():
                            pks = str(pk)
                            if pks not in b_params:
                                b_params.append(pks)
            operations.append(
                {
                    "method": ml.upper(),
                    "path": full_path,
                    "path_shape": canon,
                    "query_params": sorted(q_params),
                    "body_params": sorted(b_params),
                }
            )
    return {"spec": doc, "routes": routes, "operations": operations}


def _parse_oidc_discovery(body: str) -> dict[str, Any] | None:
    """Parse `.well-known/openid-configuration` JSON into issuer + endpoint URLs."""
    stripped = (body or "").lstrip()
    if not stripped.startswith("{"):
        return None
    try:
        doc = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(doc, dict) or not doc.get("issuer"):
        return None
    endpoints: dict[str, str] = {}
    for k, v in doc.items():
        if isinstance(v, str) and v.startswith(("http://", "https://")) and (k.endswith("_endpoint") or k == "jwks_uri"):
            endpoints[str(k)] = v
    if not endpoints:
        return None
    return {
        "issuer": str(doc["issuer"]),
        "endpoints": endpoints,
        "grant_types_supported": list(doc.get("grant_types_supported") or [])[:20],
        "response_types_supported": list(doc.get("response_types_supported") or [])[:20],
        "scopes_supported": list(doc.get("scopes_supported") or [])[:30],
    }


def _parse_jwks(body: str) -> dict[str, Any] | None:
    """Parse JWKS JSON (`{"keys": [...]}`) into key metadata."""
    stripped = (body or "").lstrip()
    if not stripped.startswith("{"):
        return None
    try:
        doc = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        return None
    keys: list[dict[str, Any]] = []
    for k in doc["keys"]:
        if isinstance(k, dict) and k.get("kty"):
            keys.append(
                {
                    "kid": k.get("kid"),
                    "kty": k.get("kty"),
                    "alg": k.get("alg"),
                    "use": k.get("use"),
                }
            )
    if not keys:
        return None
    return {"count": len(keys), "keys": keys, "raw": doc}


def _parse_xml_sitemap(body: str) -> list[str]:
    """Parse standard XML `<urlset>` / `<sitemapindex>` and return `<loc>` URLs."""
    stripped = (body or "").lstrip()
    if not stripped.startswith("<"):
        return []
    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        return []
    tag_low = root.tag.lower()
    if not (tag_low.endswith("urlset") or tag_low.endswith("sitemapindex")):
        return []
    urls: list[str] = []
    for elem in root.iter():
        if elem.tag.lower().endswith("loc") and elem.text:
            u = elem.text.strip()
            if u.startswith(("http://", "https://")) and u not in urls:
                urls.append(u)
    return urls


def _run_passive_cmd(
    argv: list[str],
    *,
    timeout_s: float = _PASSIVE_TIMEOUT_S,
    env: dict[str, str] | None = None,
) -> list[str]:
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
        check=False,
    )
    return [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]


def _glob_to_re2(raw: str) -> str:
    """Convert a simple `*`/`?` glob into a Go RE2-safe regex fragment."""
    parts: list[str] = []
    for ch in raw:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return "".join(parts)


def _scope_entry_to_re2(entry: str) -> str | None:
    """Convert a `ScopeChecker` include/exclude entry into an anchored RE2 URL regex for `katana`."""
    e = str(entry or "").strip()
    if not e:
        return None
    port: int | None = None
    if "://" in e:
        parsed = urlparse(e)
        host = (parsed.hostname or "").lower().strip().rstrip(".")
        port = parsed.port
        raw_path = parsed.path if parsed.path not in ("", "/") else ""
    else:
        host_port, _, rest = e.partition("/")
        raw_path = f"/{rest}" if rest else ""
        if ":" in host_port and not host_port.startswith("["):
            h_part, p_part = host_port.rsplit(":", 1)
            host = h_part.lower().strip().rstrip(".")
            port = int(p_part) if p_part.isdigit() else None
        else:
            host = host_port.lower().strip().rstrip(".")
    if not host:
        return None
    if host.startswith("*."):
        host_re = r"(?:[^/]+\.)?" + re.escape(host[2:])
    elif "*" in host or "?" in host:
        host_re = _glob_to_re2(host)
    else:
        host_re = re.escape(host)
    port_re = f":{port}" if port is not None else r"(?::\d+)?"
    if not raw_path:
        path_re = r"(?:/|$)"
    elif any(c in raw_path for c in "*?"):
        path_re = _glob_to_re2(raw_path)
    else:
        trimmed = raw_path.rstrip("/") or "/"
        path_re = re.escape(trimmed) + r"(?:/|$)"
    return f"(?i)^https?://{host_re}{port_re}{path_re}"


def _blocked_path_to_re2(path_pat: str) -> str | None:
    p = str(path_pat or "").strip()
    if not p:
        return None
    if not p.startswith("/"):
        p = "/" + p
    return f"(?i)^https?://[^/]+{_glob_to_re2(p)}"


def _katana_scope_args(base: str, checker: ScopeChecker) -> list[str]:
    """Build explicit pre-request `-fs`, `-cs`, and `-cos` flags for `katana` from `ScopeChecker`."""
    args: list[str] = ["-fs", "fqdn"]
    seen_cs: set[str] = set()
    for inc in checker.include:
        pat = _scope_entry_to_re2(inc)
        if pat and pat not in seen_cs:
            seen_cs.add(pat)
            args.extend(["-cs", pat])
    if not seen_cs:
        base_pat = _scope_entry_to_re2(base)
        if base_pat:
            args.extend(["-cs", base_pat])

    seen_cos: set[str] = set()
    for ex in checker.exclude:
        pat = _scope_entry_to_re2(ex)
        if pat and pat not in seen_cos:
            seen_cos.add(pat)
            args.extend(["-cos", pat])
    for bp in checker.blocked_paths:
        pat = _blocked_path_to_re2(bp)
        if pat and pat not in seen_cos:
            seen_cos.add(pat)
            args.extend(["-cos", pat])
    return args


def _extra_bin_ro_binds(bin_path: str, cfg: "HackbotConfig") -> list[tuple[str, str]]:
    """Return read-only file binds for an offline tool binary when it lives outside `/usr` and `cfg.hb_tools_root`."""
    binds: list[tuple[str, str]] = []
    tools_root = Path(cfg.hb_tools_root).resolve()
    candidates: list[Path] = [Path(os.path.abspath(bin_path))]
    try:
        resolved = candidates[0].resolve(strict=True)
        if resolved != candidates[0]:
            candidates.append(resolved)
    except OSError:
        pass
    seen: set[str] = set()
    for p in candidates:
        s = str(p)
        if s in seen:
            continue
        if p.is_relative_to(Path("/usr")) or p.is_relative_to(Path("/bin")) or p.is_relative_to(Path("/lib")) or p.is_relative_to(tools_root):
            continue
        seen.add(s)
        binds.append((s, s))
    return binds


def _run_offline_sandboxed(
    cfg: "HackbotConfig",
    tool_argv: list[str],
    *,
    ro_binds: list[tuple[str, str]],
    rw_binds: list[tuple[str, str]] = [],
    timeout_s: float,
) -> subprocess.CompletedProcess[str]:
    """Run an offline decompiler inside `bwrap --unshare-all --clearenv`; fail closed if `bwrap` is unavailable."""
    bwrap_path = _resolve_bin(cfg.bwrap_bin)
    if not bwrap_path:
        raise RuntimeError(f"bwrap ({cfg.bwrap_bin}) unavailable; refusing unsandboxed offline execution")
    wrapped, _sandbox_env = hostexec.wrap_offline_argv(
        cfg,
        tool_argv,
        ro_binds=ro_binds,
        rw_binds=rw_binds,
    )
    wrapped[0] = bwrap_path
    return subprocess.run(
        wrapped,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
        env=hostexec.host_launch_env(),
    )


def _extract_script_urls(base_url: str, html_text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_SRC_RE.finditer(html_text or ""):
        u = urljoin(base_url, m.group(1).strip())
        if u not in seen:
            seen.add(u)
            out.append(u)
    for m in _JS_URL_RE.finditer(html_text or ""):
        u = m.group(0).strip()
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _extract_entrypage_urls(base_url: str, *, html_text: str = "", robots_text: str = "") -> list[str]:
    """Extract same-origin HTML entrypages (e.g. `/app`, `/login`) from `robots.txt` and `<a href>` links
    so Stage 0 still harvests JS bundles served behind landing redirects or sub-paths."""
    base_host = (urlparse(base_url).hostname or "").lower()
    out: list[str] = []
    seen: set[str] = set()
    skip_ext = (".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".xml", ".json")

    def _add(raw_path: str) -> None:
        cleaned = raw_path.strip().split("*", 1)[0].strip()
        if not cleaned or cleaned.startswith(("mailto:", "javascript:", "tel:")):
            return
        full = urljoin(base_url, cleaned)
        pu = urlparse(full)
        if pu.scheme not in ("http", "https") or (pu.hostname or "").lower() != base_host:
            return
        path_low = (pu.path or "/").lower()
        if path_low == "/" or path_low.endswith(skip_ext) or path_low.startswith("/api/"):
            return
        if full not in seen:
            seen.add(full)
            out.append(full)

    for m in _ROBOTS_PATH_RE.finditer(robots_text or ""):
        _add(m.group(1))
    for m in _HREF_LINK_RE.finditer(html_text or ""):
        _add(m.group(1))
    return out


def _probe_hosts_pd_httpx(
    pd_bin: str,
    urls: list[str],
    *,
    req_headers: dict[str, str],
    rate_limit: int,
    proxy_url: str | None = None,
    proxy_env: dict[str, str] | None = None,
    timeout_s: float = 25.0,
    allow_local_fixture_scope: bool = False,
    upstream_transport: UpstreamTransportConfig | None = None,
    diagnostics_out: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run ProjectDiscovery `pd-httpx` (`-fr=false`, no redirect following) on pre-validated in-scope URLs
    through `WebScopeProxy` to collect live status, title, server, content-length, and Wappalyzer tech fingerprints."""
    if not urls:
        return []
    argv = [
        pd_bin,
        "-silent",
        "-duc",
        "-json",
        "-td",
        "-title",
        "-status-code",
        "-server",
        "-content-length",
        "-nc",
        "-t",
        "8",
        "-rl",
        str(max(1, int(rate_limit))),
        "-timeout",
        "8",
    ]
    # When routing through local WebScopeProxy (-http-proxy http://127.0.0.1:<port>), do NOT pass
    # `-deny 127.0.0.0/8,...` to pd-httpx: pd-httpx applies `-deny` to the proxy dial itself and
    # silently drops every probe! WebScopeProxy + verify_resolved_host_public enforce SSRF upstream.
    if not allow_local_fixture_scope and not proxy_url:
        argv.extend(["-deny", _PD_HTTPX_DENY_CIDRS])
    if proxy_url:
        argv.extend(["-http-proxy", proxy_url])
    elif upstream_transport is not None:
        argv.extend(build_pd_httpx_flags(upstream_transport))
    for hk, hv in req_headers.items():
        argv.extend(["-H", f"{hk}: {hv}"])
    env = {**os.environ, **proxy_env} if proxy_env else None
    proc = subprocess.run(
        argv,
        input="\n".join(urls) + "\n",
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
        check=False,
    )
    if diagnostics_out is not None:
        diagnostics_out["returncode"] = int(proc.returncode)
        err_txt = " ".join((proc.stderr or "").split()).strip()
        if err_txt:
            diagnostics_out["stderr"] = err_txt[:300]
    out: list[dict[str, Any]] = []
    for ln in (proc.stdout or "").splitlines():
        if not ln.strip():
            continue
        try:
            row = json.loads(ln)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("url"):
            out.append(
                {
                    "url": str(row.get("url")),
                    "host": str(row.get("host") or urlparse(str(row.get("url"))).hostname or ""),
                    "status": int(row.get("status_code") or 0),
                    "title": str(row.get("title") or "")[:140],
                    "server": str(row.get("webserver") or ""),
                    "content_length": int(row.get("content_length") or 0),
                    "tech": [str(x) for x in (row.get("tech") or [])][:25],
                }
            )
    return out


def collect_live_stage0(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    allow_local_fixture_scope: bool = False,
    enable_network: bool = True,
    max_seed_pages: int = 3,
    max_well_known: int = 12,
    max_js_mirror: int = 30,
    require_existing_proxy: bool = False,
) -> dict[str, Any]:
    """Run 0-LLM-token deterministic Stage-0 collection into `<shared>/` + SQLite + twin sidecars."""
    import httpx
    from hackbot.core.paths import SafePathError, safe_mkdir, safe_read_text, safe_write_text

    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    if p is None:
        raise KeyError(f"program for {target_id} not found")

    handle = str(p["handle"])
    anti_ai_status = str(p["anti_ai_status"]).strip().lower() if p["anti_ai_status"] is not None else "unknown"
    scope = safe_json_loads(p["scope_json"], {})
    checker = ScopeChecker(
        scope,
        str(p["approved_scope_hash"]),
        anti_ai_status=anti_ai_status,
        allow_local_fixture=allow_local_fixture_scope,
    )
    req_headers = dict(safe_json_loads(p["required_headers_json"], {}) or {})
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    js_dir = safe_mkdir(shared, shared / "js")
    decompiled_dir = safe_mkdir(shared, js_dir / "decompiled")
    for d in (shared / "har", shared / "artifacts", shared / "scratch"):
        safe_mkdir(shared, d)

    seed_urls, seed_hosts, wildcard_domains = _seed_entries(scope)
    discovered_hosts: list[str] = list(seed_hosts)
    discovered_routes: list[str] = []
    discovered_js_urls: list[str] = []
    discovered_forms: list[dict[str, Any]] = []
    discovered_meta_csrf: list[dict[str, str]] = []
    parsed_openapi_specs: list[dict[str, Any]] = []
    oidc_discovery: dict[str, Any] | None = None
    jwks_metadata: dict[str, Any] | None = None
    sitemap_urls: list[str] = []
    live_hosts: list[dict[str, Any]] = []
    tech_stack: list[str] = []
    unknowns: list[str] = []
    well_known_hits: list[dict[str, Any]] = []
    browser_pages: list[dict[str, Any]] = []
    mirrored_js: list[dict[str, Any]] = []

    transport_cfg = cfg.upstream_transport()
    if os.environ.get("HACKBOT_STAGE0_OFFLINE") == "1":
        enable_network = False

    if enable_network and not is_anti_ai_eligible(anti_ai_status, allow_local_fixture=allow_local_fixture_scope):
        store.append_event(
            "anti_ai_denied",
            {
                "target_id": target_id,
                "program_id": str(p["program_id"]),
                "anti_ai_status": anti_ai_status,
                "via": "stage0",
            },
        )
        unknowns.append(
            f"anti_ai_denied: program anti_ai_status={anti_ai_status!r} blocks live Stage-0 collection"
        )
        enable_network = False

    ephemeral_proxy: EphemeralWebScopeProxy | None = None
    proxy_http_client: httpx.Client | None = None
    active_proxy_url = ""
    active_ca_bundle: Path | None = None
    active_proxy_env: dict[str, str] = {}
    active_allow_local = bool(allow_local_fixture_scope)

    def _fail_proxy_dead(proxy_url: str, reason: str) -> None:
        store.append_event(
            "web_proxy_dead",
            {"target_id": target_id, "proxy_url": proxy_url, "reason": reason, "via": "stage0"},
        )
        raise RuntimeError(
            f"web_proxy_dead: scope proxy {proxy_url or '(missing)'} for target {target_id} is not reachable ({reason})"
        )

    def _safe_http_get(url: str) -> dict[str, Any] | None:
        if not checker.check_url(url).allowed:
            return None
        target_host = (urlparse(url).hostname or "").strip().strip("[]")
        if is_metadata_or_link_local_host(target_host):
            unknowns.append(f"blocked link-local/metadata host for {url}")
            return None
        if not active_allow_local:
            if transport_cfg.uses_remote_proxy_dns:
                if is_literal_private_or_metadata_host(target_host):
                    unknowns.append(f"blocked literal private host for {url}")
                    return None
            else:
                try:
                    verify_resolved_host_public(url)
                except Exception as exc:
                    unknowns.append(f"blocked non-public host for {url}: {exc}")
                    return None
        if proxy_http_client is None:
            unknowns.append(f"web_proxy_dead: refusing direct HTTP GET for {url}")
            return None
        try:
            headers = {"User-Agent": cfg.recon_user_agent, "X-HB-Actor": "unauth", **req_headers}
            resp = proxy_http_client.get(url, headers=headers)
            return {
                "status": int(resp.status_code),
                "headers": dict(resp.headers.items()),
                "content_type": str(resp.headers.get("content-type") or ""),
                "body": resp.text,
                "flow_id": str(resp.headers.get("x-hb-flow-id") or "").strip(),
            }
        except Exception as exc:
            unknowns.append(f"http GET {url} failed: {exc}")
            return None

    def _stage0_http_call(
        actor: str,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if not checker.check_url(url).allowed:
            return {"ok": False, "error": "scope denied"}
        target_host = (urlparse(url).hostname or "").strip().strip("[]")
        if is_metadata_or_link_local_host(target_host):
            return {"ok": False, "error": f"ssrf denied: link-local/metadata host {target_host}"}
        if not active_allow_local:
            if transport_cfg.uses_remote_proxy_dns:
                if is_literal_private_or_metadata_host(target_host):
                    return {"ok": False, "error": f"ssrf denied: private literal host {target_host}"}
            else:
                try:
                    verify_resolved_host_public(url)
                except Exception as exc:
                    return {"ok": False, "error": f"ssrf denied: {exc}"}
        if proxy_http_client is None:
            return {"ok": False, "error": "web_proxy_dead"}
        is_local = active_allow_local or _is_loopback_host(target_host)
        if not is_local and ephemeral_proxy is None:
            # External non-ephemeral proxy fallback: space requests per effective_host_rps without double-sleeping WebScopeProxy.
            time.sleep(max(0.05, 1.0 / max(cfg.effective_host_rps(float(p["max_rps"] or 2.0)), 0.05)))
        req_hdrs: dict[str, str] = {"User-Agent": cfg.recon_user_agent, "X-HB-Actor": actor or "unauth", **req_headers}
        raw_content: bytes | None = None
        if body is not None:
            if isinstance(body, (dict, list)):
                raw_content = json.dumps(body).encode("utf-8")
                if "content-type" not in {k.lower() for k in (headers or {})}:
                    req_hdrs["Content-Type"] = "application/json"
            else:
                raw_content = str(body).encode("utf-8")
        if headers:
            for hk, hv in headers.items():
                low = str(hk).lower()
                if low == "content-type":
                    req_hdrs = {k: v for k, v in req_hdrs.items() if k.lower() != "content-type"}
                if low not in ("host", "content-length", "transfer-encoding"):
                    req_hdrs[str(hk)] = str(hv)
        try:
            resp = proxy_http_client.request(method.upper(), url, headers=req_hdrs, content=raw_content)
            st = int(resp.status_code)
            rbody = resp.text
            fid = str(resp.headers.get("x-hb-flow-id") or "").strip() or None
            if st == 429:
                low_b = rbody.lower()
                err_tok = "waf_frozen" if ("waf" in low_b or "freeze" in low_b) else "rate_limit"
                return {"ok": False, "status": st, "flow_id": fid, "error": err_tok, "body": rbody}
            return {
                "ok": True,
                "status": st,
                "headers": dict(resp.headers.items()),
                "body": rbody,
                "flow_id": fid,
            }
        except Exception as exc:
            return {"ok": False, "error": f"transport_error: {exc}"}

    parser_diff_hits: list[dict[str, Any]] = []
    parser_diff_crashes: list[dict[str, Any]] = []
    parser_diff_checked = 0

    try:
        if enable_network:
            pstate = read_proxy_state(cfg, target_id)
            if pstate is not None:
                active_proxy_url = str(pstate.get("proxy_url") or "").strip()
                if not active_proxy_url:
                    _fail_proxy_dead("", "corrupt or empty proxy state")
                try:
                    validate_proxy_url(active_proxy_url)
                except ValueError as exc:
                    _fail_proxy_dead(active_proxy_url, str(exc))
                alive, reason = probe_proxy_url_sync(active_proxy_url)
                if not alive:
                    _fail_proxy_dead(active_proxy_url, reason)
                ca_raw = str(pstate.get("ca_bundle") or "").strip()
                if ca_raw:
                    try:
                        active_ca_bundle = validate_proxy_ca_bundle(cfg, ca_raw)
                    except ValueError as exc:
                        _fail_proxy_dead(active_proxy_url, str(exc))
                if pstate.get("allow_local_fixture_scope"):
                    active_allow_local = True
            elif require_existing_proxy:
                _fail_proxy_dead("", "missing proxy state")
            else:
                ephemeral_proxy = EphemeralWebScopeProxy(
                    store,
                    cfg,
                    target_id,
                    allow_local_fixture_scope=allow_local_fixture_scope,
                    upstream_transport=transport_cfg,
                )
                try:
                    info = ephemeral_proxy.start()
                except Exception as exc:
                    _fail_proxy_dead("", str(exc))
                active_proxy_url = str(info.get("proxy_url") or ephemeral_proxy.url).strip()
                active_ca_bundle = ephemeral_proxy.ca_bundle
                alive, reason = probe_proxy_url_sync(active_proxy_url)
                if not alive:
                    _fail_proxy_dead(active_proxy_url, reason)

            if active_ca_bundle is None or not active_ca_bundle.is_file():
                fallback_ca = cfg.data_dir / "proxy-ca" / "ca-bundle.pem"
                if fallback_ca.is_file():
                    active_ca_bundle = fallback_ca

            verify_arg: ssl.SSLContext | bool = (
                ssl.create_default_context(cafile=str(active_ca_bundle))
                if (active_ca_bundle and active_ca_bundle.is_file())
                else True
            )
            active_proxy_env = proxy_env_vars(
                active_proxy_url,
                active_ca_bundle if active_ca_bundle is not None else Path(""),
                allow_local_fixture_scope=active_allow_local,
            )
            if active_ca_bundle is None or not active_ca_bundle.is_file():
                for k in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"):
                    active_proxy_env.pop(k, None)

            proxy_http_client = httpx.Client(
                proxy=active_proxy_url,
                verify=verify_arg,
                follow_redirects=False,
                timeout=min(cfg.http_timeout_seconds, 12.0),
                trust_env=False,
            )

            # 1. Passive subdomain discovery ONLY on wildcard scopes (`*.example.com`, never exact-host or loopback)
            public_wildcards = [d for d in wildcard_domains if not _is_loopback_host(d)]
            public_domains = list(dict.fromkeys([*public_wildcards, *[h for h in seed_hosts if not _is_loopback_host(h)]]))
            subfinder = _resolve_bin(cfg.subfinder_bin)
            if subfinder and public_wildcards:
                for dom in public_wildcards[:2]:
                    try:
                        for host in _run_passive_cmd([subfinder, "-silent", "-d", dom])[:100]:
                            if checker.check_url(f"https://{host}").allowed and host not in discovered_hosts:
                                discovered_hosts.append(host)
                    except Exception as exc:
                        unknowns.append(f"subfinder failed on {dom}: {exc}")
            elif public_wildcards and not subfinder:
                unknowns.append("subfinder not available: passive subdomain discovery skipped")

            gau = _resolve_bin(cfg.gau_bin)
            if gau and public_domains:
                for dom in public_domains[:2]:
                    try:
                        for raw_u in _run_passive_cmd([gau, "--subs", "--threads", "2", dom])[:200]:
                            if not checker.check_url(raw_u).allowed:
                                continue
                            pu = urlparse(raw_u)
                            path = pu.path or "/"
                            if path.endswith((".js", ".mjs")) and raw_u not in discovered_js_urls:
                                discovered_js_urls.append(raw_u)
                            elif path not in discovered_routes and not path.endswith((".png", ".jpg", ".svg", ".css", ".woff2", ".ico")):
                                discovered_routes.append(path)
                    except Exception as exc:
                        unknowns.append(f"gau failed on {dom}: {exc}")

            # 1b. Live host & Wappalyzer tech probing via `pd-httpx` (strictly routed through WebScopeProxy)
            pd_httpx = _resolve_bin(cfg.pd_httpx_bin)
            probe_candidates: list[str] = []
            for u in seed_urls[:10]:
                if u not in probe_candidates:
                    probe_candidates.append(u)
            for h in discovered_hosts[:50]:
                hu = f"https://{h}"
                if hu not in probe_candidates and not any((urlparse(x).hostname or "").lower() == h for x in probe_candidates):
                    probe_candidates.append(hu)
            safe_probe_urls: list[str] = []
            for pu in probe_candidates:
                if not checker.check_url(pu).allowed:
                    continue
                pu_host = (urlparse(pu).hostname or "").strip().strip("[]")
                if is_metadata_or_link_local_host(pu_host):
                    continue
                if not active_allow_local:
                    if transport_cfg.uses_remote_proxy_dns:
                        if is_literal_private_or_metadata_host(pu_host):
                            continue
                    else:
                        try:
                            verify_resolved_host_public(pu)
                        except Exception:
                            continue
                safe_probe_urls.append(pu)
            if pd_httpx and safe_probe_urls:
                is_local_probe = all(_is_loopback_host(urlparse(u).hostname or "") for u in safe_probe_urls)
                rl = 15 if is_local_probe else max(1, int(cfg.effective_host_rps(float(p["max_rps"] or 2.0))))
                try:
                    httpx_diag: dict[str, Any] = {}
                    live_hosts = _probe_hosts_pd_httpx(
                        pd_httpx,
                        safe_probe_urls,
                        req_headers=req_headers,
                        rate_limit=rl,
                        proxy_url=active_proxy_url,
                        proxy_env=active_proxy_env,
                        allow_local_fixture_scope=active_allow_local,
                        diagnostics_out=httpx_diag,
                    )
                    tech_set = {t_name for row in live_hosts for t_name in (row.get("tech") or [])}
                    tech_stack = sorted(tech_set)[:40]
                    if not live_hosts or int(httpx_diag.get("returncode") or 0) != 0:
                        rc = httpx_diag.get("returncode")
                        err_snip = str(httpx_diag.get("stderr") or "").strip()
                        if not live_hosts:
                            detail = f" (rc={rc}" + (f", stderr={err_snip}" if err_snip else "") + ")" if rc not in (None, 0) or err_snip else ""
                            unknowns.append(
                                f"pd-httpx returned 0 live hosts for {len(safe_probe_urls)} in-scope URL(s) via {active_proxy_url or 'direct'}{detail}"
                            )
                            store.append_event(
                                "stage0_pd_httpx_empty",
                                {
                                    "target_id": target_id,
                                    "urls": len(safe_probe_urls),
                                    "proxied": bool(active_proxy_url),
                                    **({"returncode": rc} if rc is not None else {}),
                                    **({"stderr": err_snip} if err_snip else {}),
                                },
                            )
                        elif rc not in (None, 0):
                            unknowns.append(
                                f"pd-httpx exited rc={rc} after partial results" + (f": {err_snip}" if err_snip else "")
                            )
                    for row in live_hosts:
                        lu = str(row.get("url") or "").rstrip("/")
                        if lu and lu not in seed_urls and checker.check_url(lu).allowed and 200 <= int(row.get("status") or 0) < 400:
                            seed_urls.append(lu)
                except Exception as exc:
                    unknowns.append(f"pd-httpx live probe failed: {exc}")

            # 2. Curated .well-known & API schema probes (strictly scoped through WebScopeProxy)
            captured_pages: list[dict[str, Any]] = []
            pages_dir = shared / "site-repo" / "pages"
            api_dir = shared / "site-repo" / "api"

            def _save_captured_page(
                final_u: str,
                status_code: int,
                body_text: str,
                content_type: str = "",
                *,
                structured_spec: bool = False,
            ) -> None:
                if not body_text or len(captured_pages) >= 25:
                    return
                path_part = urlparse(final_u).path or "/"
                if any(p["path"] == path_part for p in captured_pages):
                    return
                slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", path_part.strip("/")) or "index"
                ct_low = content_type.lower()
                if "json" in ct_low or body_text.lstrip().startswith(("{", "[")):
                    ext = ".json"
                elif path_part.lower().endswith(".xml") or "xml" in ct_low:
                    ext = ".xml"
                elif path_part.lower().endswith(".txt") or "text/plain" in ct_low:
                    ext = ".txt"
                else:
                    ext = ".html"
                base_slug = slug[:80]
                fname = base_slug if base_slug.lower().endswith(ext) else f"{base_slug}{ext}"
                content_to_write = body_text if structured_spec else body_text[:131_072]
                out_file = safe_write_text(shared, pages_dir / fname, content_to_write, encoding="utf-8", errors="replace")
                captured_pages.append(
                    {
                        "path": path_part,
                        "url": final_u,
                        "status": status_code,
                        "bytes": len(body_text.encode("utf-8", errors="replace")),
                        "file": str(out_file.relative_to(shared.resolve())),
                    }
                )

            robots_entrypages: list[str] = []
            for base in seed_urls[:2]:
                is_local = _is_loopback_host(urlparse(base).hostname or "")
                for wk_path in _WELL_KNOWN_PATHS[:max_well_known]:
                    wk_url = base.rstrip("/") + wk_path
                    resp = _safe_http_get(wk_url)
                    if resp is None:
                        continue
                    status = int(resp.get("status") or 0)
                    body = str(resp.get("body") or "")
                    if 200 <= status < 300 and body.strip():
                        fid = str(resp.get("flow_id") or "").strip() or _persist_http_obs(store, cfg, target_id, wk_url, "GET", req_headers, resp)
                        well_known_hits.append({"url": wk_url, "status": status, "flow_id": fid, "bytes": len(body)})
                        if wk_path not in discovered_routes:
                            discovered_routes.append(wk_path)
                        ct_hdr = str(resp.get("content_type") or "") or next(
                            (str(v) for k, v in (resp.get("headers") or {}).items() if str(k).lower() == "content-type"),
                            "",
                        )
                        is_spec = False
                        openapi_parsed = _parse_openapi_spec(body)
                        oidc_parsed = None if openapi_parsed else _parse_oidc_discovery(body)
                        jwks_parsed = None if (openapi_parsed or oidc_parsed) else _parse_jwks(body)
                        sm_urls = [] if (openapi_parsed or oidc_parsed or jwks_parsed) else _parse_xml_sitemap(body)

                        if openapi_parsed is not None:
                            is_spec = True
                            parsed_openapi_specs.append(openapi_parsed)
                            spec_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", wk_path.strip("/")) or "openapi"
                            if not spec_slug.lower().endswith(".json"):
                                spec_slug += ".json"
                            safe_write_text(shared, api_dir / f"stage0-{spec_slug}", body, encoding="utf-8", errors="replace")
                            safe_write_text(
                                shared,
                                api_dir / "openapi-stage0.json",
                                json.dumps(
                                    {
                                        "source_url": wk_url,
                                        "routes": openapi_parsed["routes"],
                                        "operations": openapi_parsed["operations"],
                                    },
                                    indent=2,
                                    ensure_ascii=True,
                                )
                                + "\n",
                                encoding="utf-8",
                            )
                            for rt in openapi_parsed["routes"]:
                                if rt not in discovered_routes:
                                    discovered_routes.append(rt)
                        elif oidc_parsed is not None:
                            is_spec = True
                            oidc_discovery = oidc_parsed
                            safe_write_text(
                                shared,
                                api_dir / "oidc-discovery.json",
                                json.dumps({"source_url": wk_url, **oidc_parsed}, indent=2, ensure_ascii=True) + "\n",
                                encoding="utf-8",
                            )
                            for ep_url in oidc_parsed["endpoints"].values():
                                if checker.check_url(ep_url).allowed:
                                    ep_path = canonical_path_shape(urlparse(ep_url).path or "/")
                                    if ep_path not in discovered_routes:
                                        discovered_routes.append(ep_path)
                        elif jwks_parsed is not None:
                            is_spec = True
                            jwks_metadata = {"count": jwks_parsed["count"], "keys": jwks_parsed["keys"]}
                            safe_write_text(
                                shared,
                                api_dir / "jwks.json",
                                json.dumps({"source_url": wk_url, **jwks_parsed}, indent=2, ensure_ascii=True) + "\n",
                                encoding="utf-8",
                            )
                        elif sm_urls:
                            is_spec = True
                            scoped_sm = [u for u in sm_urls if checker.check_url(u).allowed]
                            for su in scoped_sm:
                                if su not in sitemap_urls:
                                    sitemap_urls.append(su)
                                sp = canonical_path_shape(urlparse(su).path or "/")
                                if sp not in discovered_routes:
                                    discovered_routes.append(sp)
                                if su not in robots_entrypages and len(robots_entrypages) < 30:
                                    robots_entrypages.append(su)
                            if scoped_sm:
                                safe_write_text(
                                    shared,
                                    api_dir / "sitemap-urls.json",
                                    json.dumps({"source_url": wk_url, "count": len(sitemap_urls), "urls": sitemap_urls}, indent=2, ensure_ascii=True) + "\n",
                                    encoding="utf-8",
                                )

                        _save_captured_page(wk_url, status, body, ct_hdr, structured_spec=is_spec)
                        if wk_path == "/robots.txt":
                            for ep in _extract_entrypage_urls(base, robots_text=body):
                                if checker.check_url(ep).allowed and ep not in robots_entrypages:
                                    robots_entrypages.append(ep)
                        elif not is_spec and ("html" in str(resp.get("content_type") or "").lower() or "<form" in body.lower()):
                            parsed_wk = html_forms.extract_forms_and_links(wk_url, body)
                            if parsed_wk["forms"]:
                                discovered_forms = html_forms.merge_forms(discovered_forms, parsed_wk["forms"])
                            if parsed_wk.get("meta_csrf"):
                                discovered_meta_csrf = html_forms.merge_meta_csrf(discovered_meta_csrf, parsed_wk["meta_csrf"])
                            for lk in parsed_wk["links"]:
                                if checker.check_url(lk).allowed and lk not in robots_entrypages:
                                    robots_entrypages.append(lk)
                    if not is_local and ephemeral_proxy is None:
                        time.sleep(max(0.05, 1.0 / max(cfg.effective_host_rps(float(p["max_rps"] or 2.0)), 0.05)))

            # 2b. Scoped shallow Katana crawl (depth 2, JS endpoint extraction, RPS-capped, 20s duration cap)
            # Routed through WebScopeProxy (-proxy) AND constrained with explicit -fs/-cs/-cos flags so
            # ScopeChecker + verify_resolved_host_public enforce scope, self-lockout, and SSRF BEFORE any request is sent.
            katana = _resolve_bin(cfg.katana_bin)
            if katana and seed_urls:
                k_env = {**os.environ, **active_proxy_env}
                for base in seed_urls[:2]:
                    if not checker.check_url(base).allowed:
                        continue
                    if not active_allow_local:
                        try:
                            verify_resolved_host_public(base)
                        except Exception as exc:
                            unknowns.append(f"blocked non-public host for katana {base}: {exc}")
                            continue
                    is_local = _is_loopback_host(urlparse(base).hostname or "")
                    eff_rl = 10 if is_local else max(1, int(cfg.effective_host_rps(float(p["max_rps"] or 2.0))))
                    k_argv = [
                        katana,
                        "-u",
                        base,
                        "-duc",
                        "-d",
                        "2",
                        "-jc",
                        "-ct",
                        "15s" if is_local else "20s",
                        "-timeout",
                        "1" if is_local else "8",  # katana exits only after one full -timeout of queue idleness; loopback answers in ms
                        "-c",
                        "4" if is_local else "2",
                        "-rl",
                        str(eff_rl),
                        "-ef",
                        "png,jpg,jpeg,gif,svg,css,ico,woff,woff2",
                        "-proxy",
                        active_proxy_url,
                        "-dr",
                        *([] if is_local else ["-e", "private-ips"]),
                        *_katana_scope_args(base, checker),
                        "-silent",
                    ]
                    for hk, hv in req_headers.items():
                        k_argv.extend(["-H", f"{hk}: {hv}"])
                    try:
                        for raw_u in _run_passive_cmd(k_argv, timeout_s=30.0, env=k_env)[:200]:
                            if not checker.check_url(raw_u).allowed:
                                continue
                            pu = urlparse(raw_u)
                            path = pu.path or "/"
                            if path.endswith((".js", ".mjs")) and raw_u not in discovered_js_urls:
                                discovered_js_urls.append(raw_u)
                            elif path not in discovered_routes:
                                discovered_routes.append(path)
                    except Exception as exc:
                        unknowns.append(f"katana crawl failed on {base}: {exc}")

            # 3. Real Browser A SPA load (captures rendered DOM, HAR 1.2 flows, JS bundles, cookies via WebScopeProxy)
            broker = BrowserABroker(
                store,
                config=cfg,
                proxy_url=active_proxy_url,
                proxy_bypass=active_proxy_env.get("AGENT_BROWSER_PROXY_BYPASS"),
                ca_bundle=active_ca_bundle,
            )
            for seed in seed_urls[:max_seed_pages]:
                if not checker.check_url(seed).allowed:
                    continue
                try:
                    res = broker.run_action(
                        target_id,
                        "unauth",
                        "goto",
                        {"url": seed},
                        checker,
                        workspace_dir=shared / "artifacts",
                        required_headers=req_headers,
                        allow_local_fixture_scope=active_allow_local,
                        proxy_url=active_proxy_url,
                        proxy_bypass=active_proxy_env.get("AGENT_BROWSER_PROXY_BYPASS"),
                        ca_bundle=active_ca_bundle,
                    )
                    ok_browser = bool(res.get("ok"))
                    browser_pages.append({"url": seed, "ok": ok_browser, "flows": len(res.get("flow_ids") or []), "real_browser": True})
                    if not ok_browser:
                        err_msg = str(res.get("error") or "unknown error").strip()
                        unknowns.append(f"Browser A open {seed} failed: {err_msg}")
                        store.append_event(
                            "stage0_browser_error",
                            {"target_id": target_id, "url": seed, "error": err_msg[:240]},
                        )
                    dom_text = str(res.get("dom_text") or "")
                    for js_u in _extract_script_urls(seed, dom_text):
                        if checker.check_url(js_u).allowed and js_u not in discovered_js_urls:
                            discovered_js_urls.append(js_u)
                except Exception as exc:
                    unknowns.append(f"Browser A open {seed} failed: {exc}")

            # Also fetch raw landing HTML (following up to 3 same-origin 3xx redirects) AND up to 6
            # same-origin entrypages discovered in robots.txt / landing links (e.g. `/app`, `/login`)
            # so `<script src>` bundles behind sub-paths are always harvested.
            def _fetch_html_following_redirects(start_url: str, max_hops: int = 3) -> tuple[str, dict[str, Any] | None]:
                cur_u = start_url
                for _ in range(max_hops + 1):
                    r = _safe_http_get(cur_u)
                    if r is None:
                        return cur_u, None
                    st = int(r.get("status") or 0)
                    if st in (301, 302, 303, 307, 308):
                        hdrs = r.get("headers") or {}
                        loc = next((str(v) for k, v in hdrs.items() if str(k).lower() == "location"), "")
                        if not loc:
                            return cur_u, r
                        nxt = urljoin(cur_u, loc.strip())
                        if not checker.check_url(nxt).allowed:
                            return cur_u, r
                        cur_u = nxt
                        continue
                    return cur_u, r
                return cur_u, None

            html_entrypages: list[str] = list(robots_entrypages)
            for seed in seed_urls[:max_seed_pages]:
                final_u, resp = _fetch_html_following_redirects(seed)
                if resp and 200 <= int(resp.get("status") or 0) < 300:
                    body = str(resp.get("body") or "")
                    ct_hdr = next((str(v) for k, v in (resp.get("headers") or {}).items() if str(k).lower() == "content-type"), "")
                    _save_captured_page(final_u, int(resp.get("status") or 200), body, ct_hdr)
                    parsed_html = html_forms.extract_forms_and_links(final_u, body)
                    if parsed_html["forms"]:
                        discovered_forms = html_forms.merge_forms(discovered_forms, parsed_html["forms"])
                    if parsed_html.get("meta_csrf"):
                        discovered_meta_csrf = html_forms.merge_meta_csrf(discovered_meta_csrf, parsed_html["meta_csrf"])
                    for js_u in [*_extract_script_urls(final_u, body), *parsed_html["scripts"]]:
                        if checker.check_url(js_u).allowed and js_u not in discovered_js_urls:
                            discovered_js_urls.append(js_u)
                    for ep in [*_extract_entrypage_urls(final_u, html_text=body), *parsed_html["links"]]:
                        if checker.check_url(ep).allowed and ep not in html_entrypages:
                            html_entrypages.append(ep)

            for ep_url in html_entrypages[:12]:
                final_u, resp = _fetch_html_following_redirects(ep_url)
                if resp and 200 <= int(resp.get("status") or 0) < 300:
                    ep_path = urlparse(final_u).path or "/"
                    if ep_path not in discovered_routes:
                        discovered_routes.append(ep_path)
                    body = str(resp.get("body") or "")
                    ct_hdr = next((str(v) for k, v in (resp.get("headers") or {}).items() if str(k).lower() == "content-type"), "")
                    _save_captured_page(final_u, int(resp.get("status") or 200), body, ct_hdr)
                    parsed_ep = html_forms.extract_forms_and_links(final_u, body)
                    if parsed_ep["forms"]:
                        discovered_forms = html_forms.merge_forms(discovered_forms, parsed_ep["forms"])
                        for frm in parsed_ep["forms"]:
                            ap = str(frm.get("action_path") or "")
                            if ap and ap not in discovered_routes:
                                discovered_routes.append(ap)
                    if parsed_ep.get("meta_csrf"):
                        discovered_meta_csrf = html_forms.merge_meta_csrf(discovered_meta_csrf, parsed_ep["meta_csrf"])
                    for js_u in [*_extract_script_urls(final_u, body), *parsed_ep["scripts"]]:
                        if checker.check_url(js_u).allowed and js_u not in discovered_js_urls:
                            discovered_js_urls.append(js_u)

            if captured_pages:
                safe_write_text(
                    shared,
                    pages_dir / "index.json",
                    json.dumps({"pages": captured_pages, "count": len(captured_pages)}, indent=2, ensure_ascii=True),
                    encoding="utf-8",
                )

            # Pull any JS URLs captured in SQLite observations (e.g., HAR flows loaded dynamically by Chromium)
            for obs in store.list_observations(target_id, limit=500):
                fpath = Path(str(obs["flow_file_ref"]))
                obs_url = ""
                if fpath.is_file():
                    try:
                        with gzip.open(fpath, "rt", encoding="utf-8") as gz:
                            obs_url = str(json.loads(gz.read()).get("url") or "")
                    except Exception:
                        obs_url = ""
                path_shape = str(obs["path_shape"] or "")
                ct = str(obs["content_type"] or "")
                obs_status = int(obs["status"] or 0)
                if (
                    path_shape.startswith("/api/")
                    and path_shape not in discovered_routes
                    and (200 <= obs_status < 400 or obs_status in (401, 403, 405, 422))
                ):
                    discovered_routes.append(path_shape)
                if (path_shape.endswith((".js", ".mjs")) or "javascript" in ct) and obs_url:
                    if checker.check_url(obs_url).allowed and obs_url not in discovered_js_urls:
                        discovered_js_urls.append(obs_url)

            # 4. Scoped JS + .js.map mirror into `<shared>/js/`
            for js_u in discovered_js_urls[:max_js_mirror]:
                resp = _safe_http_get(js_u)
                if not resp:
                    continue
                body = str(resp.get("body") or "")
                resp_hdrs = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
                ct = next((str(v) for k, v in resp_hdrs.items() if str(k).lower() == "content-type"), "")
                valid_js, _ = js_intel.is_valid_js_response(int(resp.get("status") or 0), ct, body)
                if not valid_js:
                    continue
                fid = str(resp.get("flow_id") or "").strip() or _persist_http_obs(store, cfg, target_id, js_u, "GET", req_headers, resp)
                fname = js_intel._slug(js_u)
                if not fname.endswith((".js", ".mjs")):
                    fname += ".js"
                dest = safe_write_text(shared, js_dir / fname, body, encoding="utf-8", errors="replace")
                entry: dict[str, Any] = {"url": js_u, "file": str(dest), "flow_id": fid, "bytes": len(body.encode("utf-8"))}
                resolved_map = js_intel.resolve_sourcemap(
                    js_u,
                    body,
                    resp.get("headers") if isinstance(resp.get("headers"), dict) else {},
                    checker=checker,
                    verify_public=None if active_allow_local else verify_resolved_host_public,
                )
                if resolved_map is not None:
                    if resolved_map["kind"] == "inline":
                        safe_write_text(shared, js_dir / (fname + ".map"), resolved_map["map_body"], encoding="utf-8", errors="replace")
                        entry["source_map"] = True
                    elif resolved_map["kind"] == "url":
                        map_resp = _safe_http_get(resolved_map["url"])
                        if map_resp and int(map_resp.get("status") or 0) == 200:
                            map_body = str(map_resp.get("body") or "")
                            if map_body.strip().startswith("{"):
                                safe_write_text(shared, js_dir / (fname + ".map"), map_body, encoding="utf-8", errors="replace")
                                entry["source_map"] = True
                mirrored_js.append(entry)

            # 4c. Bounded deterministic parser-differential sweep over safe discovered forms & OpenAPI write ops.
            if discovered_forms or parsed_openapi_specs:
                from hackbot.surfaces.web.sweep import ParameterSweeper

                pdiff_res = ParameterSweeper(store).parser_diff_auto_surface(
                    target_id,
                    _stage0_http_call,
                    actor="unauth",
                    limit=6,
                    max_total_requests=48,
                    discovered_forms=discovered_forms,
                    openapi_specs=parsed_openapi_specs,
                )
                parser_diff_checked = int(pdiff_res.get("endpoints_checked") or 0)
                parser_diff_hits = list(pdiff_res.get("differentials") or [])
                parser_diff_crashes = list(pdiff_res.get("crash_anomalies") or [])
    finally:
        if proxy_http_client is not None:
            proxy_http_client.close()
        if ephemeral_proxy is not None:
            ephemeral_proxy.stop()

    # 5. Offline 0-RPS decompile & static extraction over `<shared>/js/` + `<shared>/site-repo/pages/`
    #    via shared host-layer `spa_analyzer` (all external tools wrapped in `hostexec.wrap_offline_argv`).
    spa_analysis = spa_analyzer.analyze_offline_spa(
        cfg,
        js_dir,
        pages_dir=shared / "site-repo" / "pages",
        out_dir=decompiled_dir,
        run_decompile=True,
        root=shared,
    )
    sourcemaps_unpacked = int(spa_analysis["sourcemaps_files_count"])
    jsluice_urls: list[str] = list(spa_analysis["urls"])
    gql_ops: list[dict[str, str]] = list(spa_analysis["graphql_ops"])
    sinks: list[str] = list(spa_analysis["sink_tags"])
    secrets: list[dict[str, str]] = list(spa_analysis["secrets"])
    wasm_decompiled: list[str] = list(spa_analysis["wasm_decompiled"])
    manifest_routes: list[str] = list(spa_analysis["manifest_routes"])
    frameworks: list[str] = list(spa_analysis["frameworks"])
    for rt in spa_analysis["routes"]:
        if rt not in discovered_routes:
            discovered_routes.append(rt)
    for fw in frameworks:
        if fw not in tech_stack:
            tech_stack.append(fw)
    for u in spa_analysis["unknowns"]:
        if u not in unknowns:
            unknowns.append(u)

    # Persist extracted HTML forms and meta_csrf into `<shared>/site-repo/api/forms.json`
    forms_path = html_forms.write_forms_artifact(shared, discovered_forms, meta_csrf=discovered_meta_csrf)
    merged_forms = html_forms.read_forms_artifact(shared)
    merged_meta_csrf = html_forms.read_meta_csrf_artifact(shared)

    # Merge into twin sidecars + write evidence-index.json + compile surface-dossier.md
    program_id = str(p["program_id"])
    if discovered_hosts:
        store.merge_twin_sidecar(program_id, "hosts", discovered_hosts)
    if discovered_routes:
        store.merge_twin_sidecar(program_id, "routes", discovered_routes)
    if gql_ops:
        store.merge_twin_sidecar(program_id, "graphql_ops", [f"{o['type']} {o['name']}" for o in gql_ops])
    if sinks:
        store.merge_twin_sidecar(program_id, "sinks", sinks)

    idx_path = shared / "evidence-index.json"
    merge_evidence_index(
        idx_path,
        {
            "target_id": target_id,
            "llm_tokens_used": 0,
            "network_enabled": enable_network,
            "hosts": discovered_hosts[:100],
            "live_hosts": live_hosts[:50],
            "tech_stack": tech_stack,
            "frameworks": frameworks,
            "routes": discovered_routes[:200],
            "manifest_routes": manifest_routes[:100],
            "forms_count": len(merged_forms),
            "forms_path": str(forms_path),
            "meta_csrf": merged_meta_csrf,
            "openapi_specs_count": len(parsed_openapi_specs),
            **({"oidc_discovery": oidc_discovery} if oidc_discovery else {}),
            **({"jwks": jwks_metadata} if jwks_metadata else {}),
            **({"sitemap_urls_count": len(sitemap_urls)} if sitemap_urls else {}),
            "graphql_ops": [f"{o['type']} {o['name']}" for o in gql_ops][:100],
            "sinks": sinks[:100],
            "sink_tags": sinks[:100],
            "sink_categories": spa_analysis["sinks"][:50],
            "secrets_count": len(secrets),
            "secrets": secrets[:50],
            "wasm_files": spa_analysis["wasm_files"][:50],
            "wasm_decompiled": wasm_decompiled[:50],
            "event_listeners_count": len(spa_analysis["event_listeners"]),
            "well_known_hits": well_known_hits,
            "browser_pages": browser_pages,
            "mirrored_js": mirrored_js,
            "sourcemaps_unpacked": sourcemaps_unpacked,
            "jsluice_urls": jsluice_urls[:100],
            "parser_diff_endpoints_checked": parser_diff_checked,
            "parser_diff_hits": parser_diff_hits[:20],
            "parser_diff_crashes": parser_diff_crashes[:10],
            "unknowns": unknowns[:40],
        },
        root=shared,
    )

    dossier_path = compile_surface_dossier(store, target_id, shared)
    turn1_snapshot = shared / "surface-dossier.turn1.md"
    if not turn1_snapshot.exists() and dossier_path.is_file():
        safe_write_text(
            shared,
            turn1_snapshot,
            dossier_path.read_text(encoding="utf-8", errors="replace"),
            encoding="utf-8",
        )
    store.append_event(
        "stage0_collected",
        {
            "target_id": target_id,
            "hosts": len(discovered_hosts),
            "live_hosts": len(live_hosts),
            "tech_stack": len(tech_stack),
            "routes": len(discovered_routes),
            "forms": len(merged_forms),
            "mirrored_js": len(mirrored_js),
            "sourcemaps_unpacked": sourcemaps_unpacked,
            "graphql_ops": len(gql_ops),
            "secrets": len(secrets),
            "wasm_decompiled": len(wasm_decompiled),
            "parser_diff_hits": len(parser_diff_hits),
            "llm_tokens_used": 0,
        },
    )
    return {
        "ok": True,
        "target_id": target_id,
        "llm_tokens_used": 0,
        "hosts": len(discovered_hosts),
        "live_hosts": len(live_hosts),
        "tech_stack": tech_stack,
        "frameworks": frameworks,
        "routes": len(discovered_routes),
        "manifest_routes": len(manifest_routes),
        "forms": len(merged_forms),
        "forms_path": str(forms_path),
        "meta_csrf": merged_meta_csrf,
        "openapi_specs": len(parsed_openapi_specs),
        **({"oidc_discovery": oidc_discovery} if oidc_discovery else {}),
        **({"jwks": jwks_metadata} if jwks_metadata else {}),
        "sitemap_urls": len(sitemap_urls),
        "well_known_hits": len(well_known_hits),
        "browser_pages": browser_pages,
        "mirrored_js": len(mirrored_js),
        "sourcemaps_unpacked": sourcemaps_unpacked,
        "graphql_ops": len(gql_ops),
        "sinks": len(sinks),
        "secrets_count": len(secrets),
        "wasm_decompiled": wasm_decompiled,
        "evidence_index": str(idx_path),
        "dossier_path": str(dossier_path),
        "unknowns": unknowns,
    }
