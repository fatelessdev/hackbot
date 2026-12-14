"""Multi-format CLI scope importer (Burp Suite JSON, OpenAPI 2.0/3.x JSON/YAML, Postman v2.x, HAR, GraphQL introspection/SDL, URL lists)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlparse

SUPPORTED_IMPORT_FORMATS: tuple[str, ...] = ("auto", "burp", "openapi", "postman", "har", "graphql", "urls")

_BURP_OPT_SUBDOMAIN_RE = re.compile(r"^(?:\(\?:|\()(?:\.\+|\.\*)\\\.\)\?(.+)$")
_BURP_REQ_SUBDOMAIN_RE = re.compile(r"^(?:\.\*|\.\+|\[[^\]]+\]\+)\\\.(.+)$")
_UNREPRESENTABLE_REGEX_RE = re.compile(r"[()[\]{}|+\\]")
_TEMPLATE_VAR_RE = re.compile(r"\{\{([^{}]+)\}\}")
_OPENAPI_VAR_RE = re.compile(r"\{([^{}]+)\}")
_GRAPHQL_SDL_RE = re.compile(
    r"^\s*(?:"
    r"schema\s*(?:@[^{]*)?\{"
    r"|(?:extend\s+)?type\s+(?:Query|Mutation|Subscription)\b[^{]*\{"
    r"|(?:extend\s+)?(?:type|input|interface|enum)\s+[A-Za-z_]\w*\s*(?:implements\s+[^{]+)?(?:@[^{]*)?\{"
    r")",
    re.MULTILINE,
)
_GRAPHQL_COMMENT_URL_RE = re.compile(
    r"^\s*#\s*(?:endpoint|url|server|base[_-]?url|graphql[_-]?endpoint)\s*[:=]\s*(https?://[^\s#\"'<>]+)",
    re.IGNORECASE | re.MULTILINE,
)
_GRAPHQL_DIRECTIVE_URL_RE = re.compile(
    r"@(?:server|endpoint|graphql|http)\s*\([^)]*(?:url|base[_-]?url|baseURL|endpoint)\s*:\s*\"(https?://[^\"]+)\"",
    re.IGNORECASE,
)
_GRAPHQL_URL_KEYS = ("endpoint", "url", "server", "servers", "endpoints")


@dataclass(slots=True)
class ScopeImportResult:
    format: str
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source: str = ""
    formats: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "formats": self.formats or ([self.format] if self.format else []),
            "include": list(self.include),
            "exclude": list(self.exclude),
            "include_count": len(self.include),
            "exclude_count": len(self.exclude),
            "warnings": list(self.warnings),
            "source": self.source,
        }


def _dedupe(items: Sequence[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = item.strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _origin_from_url(raw_url: str) -> str | None:
    """Extract normalized scheme://host[:port] origin from an HTTP(S) URL."""
    s = raw_url.strip()
    if not s or "://" not in s:
        return None
    parsed = urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host_fmt = f"[{host}]" if ":" in host else host
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{scheme}://{host_fmt}:{port}"
    return f"{scheme}://{host_fmt}"


def _normalize_url_with_path(raw_url: str) -> str | None:
    """Normalize an HTTP(S) URL preserving explicit port and non-root base path."""
    s = raw_url.strip()
    if not s or "://" not in s:
        return None
    parsed = urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host_fmt = f"[{host}]" if ":" in host else host
    origin = f"{scheme}://{host_fmt}"
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        origin = f"{origin}:{port}"
    path = (parsed.path or "").rstrip("/")
    if path and path != "/":
        return f"{origin}{path}"
    return origin


def _burp_regex_to_hosts(raw_host: str, warnings: list[str]) -> list[str]:
    """Convert a Burp target scope host string or regex into one or more Hackbot host patterns."""
    h = raw_host.strip()
    if not h:
        return []
    # Strip regex anchors
    if h.startswith("^"):
        h = h[1:]
    if h.endswith("$"):
        h = h[:-1]
    h = h.strip()
    if not h:
        return []

    # Optional subdomain regex: ^(.+\.)?example\.com$ or ^(?:.+\.)?example\.com$
    m_opt = _BURP_OPT_SUBDOMAIN_RE.match(h)
    if m_opt:
        domain = m_opt.group(1).replace(r"\.", ".").strip(".")
        if domain and not _UNREPRESENTABLE_REGEX_RE.search(domain):
            return [domain.lower(), f"*.{domain.lower()}"]

    # Required subdomain regex: ^.*\.example\.com$ or ^.+\.example\.com$
    m_req = _BURP_REQ_SUBDOMAIN_RE.match(h)
    if m_req:
        domain = m_req.group(1).replace(r"\.", ".").strip(".")
        if domain and not _UNREPRESENTABLE_REGEX_RE.search(domain):
            return [f"*.{domain.lower()}"]

    # Plain escaped host or wildcard
    unescaped = h.replace(r"\.", ".").replace(".*", "*")
    if _UNREPRESENTABLE_REGEX_RE.search(unescaped):
        warnings.append(f"skipped unrepresentable Burp host regex: {raw_host!r}")
        return []
    return [unescaped.lower()]


def _burp_regex_to_port(raw_port: Any, warnings: list[str]) -> int | None:
    if raw_port is None:
        return None
    s = str(raw_port).strip()
    if not s or s in (".*", "^.*$", "*"):
        return None
    if s.startswith("^"):
        s = s[1:]
    if s.endswith("$"):
        s = s[:-1]
    if s.isdigit():
        port = int(s)
        if 1 <= port <= 65535:
            return port
    warnings.append(f"ignored unparseable Burp port pattern: {raw_port!r}")
    return None


def _burp_regex_to_path(raw_file: Any, warnings: list[str]) -> str:
    if raw_file is None:
        return ""
    s = str(raw_file).strip()
    if not s:
        return ""
    if s.startswith("^"):
        s = s[1:]
    if s.endswith("$"):
        s = s[:-1]
    s = s.replace(r"\.", ".").replace(r"\/", "/").replace(".*", "*")
    if s in ("", "/", "/*", "*"):
        return ""
    if _UNREPRESENTABLE_REGEX_RE.search(s):
        warnings.append(f"ignored complex Burp file regex {raw_file!r}; keeping host-level rule")
        return ""
    return s if s.startswith("/") else "/" + s


def _parse_burp_rule(rule: Any, warnings: list[str]) -> list[str]:
    if isinstance(rule, str):
        s = rule.strip()
        return [s] if s else []
    if not isinstance(rule, dict):
        warnings.append(f"skipped unexpected Burp scope entry: {rule!r}")
        return []
    if rule.get("enabled") is False:
        warnings.append(f"skipped disabled Burp rule for host {rule.get('host')!r}")
        return []
    raw_host = str(rule.get("host") or "").strip()
    if not raw_host:
        warnings.append(f"skipped Burp rule with empty host: {rule!r}")
        return []
    hosts = _burp_regex_to_hosts(raw_host, warnings)
    if not hosts:
        return []
    proto = str(rule.get("protocol") or "").strip().lower()
    scheme = proto if proto in ("http", "https") else ""
    port = _burp_regex_to_port(rule.get("port"), warnings)
    path = _burp_regex_to_path(rule.get("file"), warnings)

    entries: list[str] = []
    for h in hosts:
        host_fmt = f"[{h}]" if (":" in h and not h.startswith("[")) else h
        authority = f"{host_fmt}:{port}" if port is not None else host_fmt
        prefix = f"{scheme}://" if scheme else ""
        entries.append(f"{prefix}{authority}{path}")
    return entries


def _parse_burp(data: dict[str, Any], source: str = "") -> ScopeImportResult:
    warnings: list[str] = []
    scope_node: dict[str, Any] = data
    if isinstance(data.get("target"), dict) and isinstance(data["target"].get("scope"), dict):
        scope_node = data["target"]["scope"]
    elif isinstance(data.get("scope"), dict) and (
        "include" in data["scope"] or "exclude" in data["scope"] or "in_scope" in data["scope"]
    ):
        scope_node = data["scope"]

    raw_inc = scope_node.get("include")
    if raw_inc is None:
        raw_inc = scope_node.get("in_scope") or []
    raw_exc = scope_node.get("exclude")
    if raw_exc is None:
        raw_exc = scope_node.get("out_of_scope") or []

    if not isinstance(raw_inc, list) or not isinstance(raw_exc, list):
        raise ValueError("Burp/scope JSON must have list values for include/exclude")

    inc: list[str] = []
    exc: list[str] = []
    for r in raw_inc:
        inc.extend(_parse_burp_rule(r, warnings))
    for r in raw_exc:
        exc.extend(_parse_burp_rule(r, warnings))

    return ScopeImportResult(
        format="burp",
        include=_dedupe(inc),
        exclude=_dedupe(exc),
        warnings=warnings,
        source=source,
        formats=["burp"],
    )


def _expand_openapi_server(server: dict[str, Any], warnings: list[str]) -> list[str]:
    raw_url = str(server.get("url") or "").strip()
    if not raw_url:
        return []
    variables = server.get("variables")
    vars_dict = variables if isinstance(variables, dict) else {}

    urls = [raw_url]
    for var_name in _OPENAPI_VAR_RE.findall(raw_url):
        meta = vars_dict.get(var_name)
        if not isinstance(meta, dict):
            continue
        enum_vals = meta.get("enum")
        default_val = meta.get("default")
        candidates: list[str] = []
        if isinstance(enum_vals, list) and enum_vals:
            candidates = [str(v) for v in enum_vals if str(v).strip()]
        elif default_val is not None and str(default_val).strip():
            candidates = [str(default_val)]
        if candidates:
            expanded: list[str] = []
            for u in urls:
                for val in candidates:
                    expanded.append(u.replace("{" + var_name + "}", val))
            urls = expanded

    out: list[str] = []
    for u in urls:
        if _OPENAPI_VAR_RE.search(u):
            warnings.append(f"skipped OpenAPI server URL with unresolved template variable: {u!r}")
            continue
        norm = _normalize_url_with_path(u)
        if norm:
            out.append(norm)
        else:
            warnings.append(f"skipped relative or non-HTTP OpenAPI server URL: {u!r}")
    return out


def _parse_openapi(data: dict[str, Any], source: str = "") -> ScopeImportResult:
    warnings: list[str] = []
    inc: list[str] = []

    if "openapi" in data:
        servers = data.get("servers")
        if isinstance(servers, list):
            for srv in servers:
                if isinstance(srv, dict):
                    inc.extend(_expand_openapi_server(srv, warnings))
        # Also inspect path-level or operation-level servers if present
        paths = data.get("paths")
        if isinstance(paths, dict):
            for path_item in paths.values():
                if not isinstance(path_item, dict):
                    continue
                if isinstance(path_item.get("servers"), list):
                    for srv in path_item["servers"]:
                        if isinstance(srv, dict):
                            inc.extend(_expand_openapi_server(srv, warnings))
                for op in path_item.values():
                    if isinstance(op, dict) and isinstance(op.get("servers"), list):
                        for srv in op["servers"]:
                            if isinstance(srv, dict):
                                inc.extend(_expand_openapi_server(srv, warnings))
    elif "swagger" in data:
        host = str(data.get("host") or "").strip()
        if not host:
            warnings.append("OpenAPI 2.0 (Swagger) document is missing 'host'")
        else:
            base_path = str(data.get("basePath") or "").strip().rstrip("/")
            if base_path and not base_path.startswith("/"):
                base_path = "/" + base_path
            schemes = [
                str(s).strip().lower()
                for s in (data.get("schemes") or [])
                if str(s).strip().lower() in ("http", "https")
            ]
            if schemes:
                for scheme in schemes:
                    inc.append(f"{scheme}://{host}{base_path}")
            else:
                inc.append(f"{host}{base_path}")
    else:
        raise ValueError("document does not look like OpenAPI 2.0 or 3.x")

    return ScopeImportResult(
        format="openapi",
        include=_dedupe(inc),
        exclude=[],
        warnings=warnings,
        source=source,
        formats=["openapi"],
    )


def _substitute_postman_vars(raw: str, variables: dict[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        return variables.get(key, match.group(0))

    return _TEMPLATE_VAR_RE.sub(_repl, raw)


def _extract_postman_url(url_obj: Any, variables: dict[str, str]) -> str | None:
    if isinstance(url_obj, str):
        return _substitute_postman_vars(url_obj.strip(), variables)
    if isinstance(url_obj, dict):
        raw = url_obj.get("raw")
        if isinstance(raw, str) and raw.strip():
            return _substitute_postman_vars(raw.strip(), variables)
        proto = _substitute_postman_vars(str(url_obj.get("protocol") or "https").strip(), variables)
        host_field = url_obj.get("host")
        if isinstance(host_field, list):
            host = ".".join(str(p).strip() for p in host_field if str(p).strip())
        else:
            host = str(host_field or "").strip()
        host = _substitute_postman_vars(host, variables)
        if not host:
            return None
        port = _substitute_postman_vars(str(url_obj.get("port") or "").strip(), variables)
        authority = f"{host}:{port}" if port else host
        if "://" in authority:
            return authority
        return f"{proto}://{authority}"
    return None


def _parse_postman(data: dict[str, Any], source: str = "") -> ScopeImportResult:
    if not isinstance(data.get("item"), list):
        raise ValueError("Postman collection JSON must contain an 'item' list")

    variables: dict[str, str] = {}
    for var in data.get("variable") or []:
        if isinstance(var, dict) and var.get("key") is not None and var.get("value") is not None:
            variables[str(var["key"]).strip()] = str(var["value"]).strip()

    warnings: list[str] = []
    origins: list[str] = []

    def _walk(items: list[Any]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                _walk(item["item"])
            req = item.get("request")
            if isinstance(req, dict) and "url" in req:
                resolved = _extract_postman_url(req["url"], variables)
                if not resolved:
                    continue
                if _TEMPLATE_VAR_RE.search(resolved):
                    warnings.append(f"skipped Postman URL with unresolved variable: {resolved!r}")
                    continue
                origin = _origin_from_url(resolved)
                if origin:
                    origins.append(origin)
                else:
                    warnings.append(f"skipped non-HTTP Postman URL: {resolved!r}")

    _walk(data["item"])
    return ScopeImportResult(
        format="postman",
        include=_dedupe(origins),
        exclude=[],
        warnings=warnings,
        source=source,
        formats=["postman"],
    )


def _parse_har(data: dict[str, Any], source: str = "") -> ScopeImportResult:
    log = data.get("log")
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ValueError("HAR JSON must contain 'log.entries' list")

    warnings: list[str] = []
    origins: list[str] = []
    skipped_non_http = 0
    for entry in log["entries"]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        if not isinstance(req, dict):
            continue
        url = str(req.get("url") or "").strip()
        if not url:
            continue
        origin = _origin_from_url(url)
        if origin:
            origins.append(origin)
        else:
            skipped_non_http += 1
    if skipped_non_http:
        warnings.append(f"skipped {skipped_non_http} non-HTTP(S) HAR request entries")

    return ScopeImportResult(
        format="har",
        include=_dedupe(origins),
        exclude=[],
        warnings=warnings,
        source=source,
        formats=["har"],
    )


def _parse_urls(text: str, source: str = "") -> ScopeImportResult:
    inc: list[str] = []
    exc: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments preceded by whitespace
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        elif "\t#" in line:
            line = line.split("\t#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("!", "-")):
            target = line[1:].strip()
            if target:
                exc.append(target)
        else:
            inc.append(line)
    return ScopeImportResult(
        format="urls",
        include=_dedupe(inc),
        exclude=_dedupe(exc),
        warnings=[],
        source=source,
        formats=["urls"],
    )


def _is_graphql_introspection(data: dict[str, Any]) -> bool:
    if isinstance(data.get("__schema"), dict):
        return True
    inner = data.get("data")
    if isinstance(inner, dict) and isinstance(inner.get("__schema"), dict):
        return True
    return False


def _looks_like_graphql_sdl(text: str) -> bool:
    return bool(_GRAPHQL_SDL_RE.search(text))


def _collect_graphql_urls(value: Any, inc: list[str], warnings: list[str]) -> None:
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return
        norm = _normalize_url_with_path(raw)
        if norm:
            inc.append(norm)
        else:
            warnings.append(f"skipped non-HTTP GraphQL endpoint URL: {raw!r}")
    elif isinstance(value, dict):
        for key in ("url", "endpoint"):
            if key in value:
                _collect_graphql_urls(value[key], inc, warnings)
    elif isinstance(value, list):
        for item in value:
            _collect_graphql_urls(item, inc, warnings)


def _parse_graphql_dict(data: dict[str, Any], source: str = "") -> ScopeImportResult:
    if not _is_graphql_introspection(data):
        raise ValueError("GraphQL introspection JSON must contain '__schema' or 'data.__schema'")
    warnings: list[str] = []
    inc: list[str] = []

    containers: list[dict[str, Any]] = [data]
    for nested_key in ("data", "extensions", "__schema"):
        nested = data.get(nested_key)
        if isinstance(nested, dict):
            containers.append(nested)
            if nested_key == "data" and isinstance(nested.get("__schema"), dict):
                containers.append(nested["__schema"])

    for container in containers:
        for key in _GRAPHQL_URL_KEYS:
            if key in container:
                _collect_graphql_urls(container[key], inc, warnings)

    deduped = _dedupe(inc)
    if not deduped:
        warnings.append(
            "GraphQL schema omits a base/endpoint URL; supply an in-scope --url or another spec with origins"
        )
    return ScopeImportResult(
        format="graphql",
        include=deduped,
        exclude=[],
        warnings=warnings,
        source=source,
        formats=["graphql"],
    )


def _parse_graphql_sdl(text: str, source: str = "") -> ScopeImportResult:
    if not _looks_like_graphql_sdl(text):
        raise ValueError(f"failed to parse graphql scope input{f' ({source})' if source else ''}")
    warnings: list[str] = []
    inc: list[str] = []

    for m in _GRAPHQL_COMMENT_URL_RE.finditer(text):
        norm = _normalize_url_with_path(m.group(1))
        if norm:
            inc.append(norm)
        else:
            warnings.append(f"skipped non-HTTP GraphQL endpoint URL: {m.group(1)!r}")

    for m in _GRAPHQL_DIRECTIVE_URL_RE.finditer(text):
        norm = _normalize_url_with_path(m.group(1))
        if norm:
            inc.append(norm)
        else:
            warnings.append(f"skipped non-HTTP GraphQL endpoint URL: {m.group(1)!r}")

    deduped = _dedupe(inc)
    if not deduped:
        warnings.append(
            "GraphQL schema omits a base/endpoint URL; supply an in-scope --url or another spec with origins"
        )
    return ScopeImportResult(
        format="graphql",
        include=deduped,
        exclude=[],
        warnings=warnings,
        source=source,
        formats=["graphql"],
    )


def _detect_dict_format(data: dict[str, Any]) -> str | None:
    if isinstance(data.get("log"), dict) and isinstance(data["log"].get("entries"), list):
        return "har"
    if "openapi" in data or "swagger" in data:
        return "openapi"
    if _is_graphql_introspection(data):
        return "graphql"
    if isinstance(data.get("target"), dict) and isinstance(data["target"].get("scope"), dict):
        return "burp"
    if isinstance(data.get("scope"), dict) and (
        "include" in data["scope"] or "exclude" in data["scope"] or "in_scope" in data["scope"]
    ):
        return "burp"
    info = data.get("info")
    if isinstance(info, dict) and isinstance(data.get("item"), list):
        schema_str = str(info.get("schema") or "").lower()
        if "_postman_id" in info or "postman" in schema_str or "collection" in schema_str:
            return "postman"
        return "postman"
    if any(k in data for k in ("include", "exclude", "in_scope", "out_of_scope")):
        return "burp"
    return None


def _load_structured(text: str, *, allow_yaml: bool = True) -> dict[str, Any] | None:
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        if not allow_yaml:
            return None
    import yaml

    try:
        parsed_yaml = yaml.safe_load(text)
        return parsed_yaml if isinstance(parsed_yaml, dict) else None
    except yaml.YAMLError:
        return None


def import_scope_text(text: str, *, fmt: str = "auto", source: str = "") -> ScopeImportResult:
    """Parse scope text in the given format (or auto-detect) and return normalized include/exclude lists."""
    clean_fmt = (fmt or "auto").strip().lower()
    if clean_fmt not in SUPPORTED_IMPORT_FORMATS:
        raise ValueError(f"unsupported import format {fmt!r}; expected one of {', '.join(SUPPORTED_IMPORT_FORMATS)}")

    if clean_fmt == "urls":
        return _parse_urls(text, source=source)

    if clean_fmt == "graphql":
        data = _load_structured(text, allow_yaml=False)
        if data is not None:
            return _parse_graphql_dict(data, source=source)
        return _parse_graphql_sdl(text, source=source)

    if clean_fmt == "auto":
        data = _load_structured(text, allow_yaml=True)
        if data is not None:
            detected = _detect_dict_format(data)
            if detected == "burp":
                return _parse_burp(data, source=source)
            if detected == "openapi":
                return _parse_openapi(data, source=source)
            if detected == "postman":
                return _parse_postman(data, source=source)
            if detected == "har":
                return _parse_har(data, source=source)
            if detected == "graphql":
                return _parse_graphql_dict(data, source=source)
        if _looks_like_graphql_sdl(text):
            return _parse_graphql_sdl(text, source=source)
        return _parse_urls(text, source=source)

    allow_yaml = clean_fmt == "openapi"
    data = _load_structured(text, allow_yaml=allow_yaml)
    if data is None:
        raise ValueError(f"failed to parse {clean_fmt} scope input{f' ({source})' if source else ''}")
    if clean_fmt == "burp":
        return _parse_burp(data, source=source)
    if clean_fmt == "openapi":
        return _parse_openapi(data, source=source)
    if clean_fmt == "postman":
        return _parse_postman(data, source=source)
    if clean_fmt == "har":
        return _parse_har(data, source=source)
    raise ValueError(f"unsupported import format {fmt!r}")


def import_scope_file(path: str | Path, *, fmt: str = "auto") -> ScopeImportResult:
    """Read and parse a single scope file."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"scope import file not found: {p}")
    text = p.read_text(encoding="utf-8")
    return import_scope_text(text, fmt=fmt, source=str(p))


def import_scope_files(paths: Sequence[str | Path], *, fmt: str = "auto") -> ScopeImportResult:
    """Read, parse, and merge one or more scope files."""
    if not paths:
        raise ValueError("at least one scope import file is required")
    all_inc: list[str] = []
    all_exc: list[str] = []
    all_warnings: list[str] = []
    formats: list[str] = []
    for raw_path in paths:
        res = import_scope_file(raw_path, fmt=fmt)
        all_inc.extend(res.include)
        all_exc.extend(res.exclude)
        all_warnings.extend(res.warnings)
        formats.append(res.format)
    unique_formats = _dedupe(formats)
    primary = unique_formats[0] if len(unique_formats) == 1 else "mixed"
    return ScopeImportResult(
        format=primary,
        include=_dedupe(all_inc),
        exclude=_dedupe(all_exc),
        warnings=all_warnings,
        source=", ".join(str(p) for p in paths),
        formats=unique_formats,
    )
