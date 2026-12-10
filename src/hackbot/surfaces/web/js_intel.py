"""Offline website decompilation & JS/WASM/GraphQL intelligence (`hb js mirror|decompile|extract`).

Implements the Tier-0/offline decompile pipeline from implementation.md §3.3 and core-foundation.md §4A/§4C:
mirror in-scope JS through the scoped gateway, unpack `.js.map` into original sources (pure Python), unbundle
with `wakaru`, conditionally run `wasm-decompile`, then extract hidden URLs/routes/secrets with `jsluice` +
`ast-grep`, reconstruct GraphQL operations from the decompiled JS (pure Python, works even with introspection
disabled), and write a summary-first `evidence-index.json` + explicit `unknowns[]` (REA honesty contract).
External binaries degrade gracefully: a missing tool is recorded in `unknowns[]`, never a crash.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import json
import os
import re
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import unquote, urljoin, urlparse, urlunparse

import yaml

from hackbot.core import fs_safe
from hackbot.core.paths import SafePathError, safe_check_existing_path, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import sha256_text
from hackbot.surfaces.web.evidence_index import merge_evidence_index
from hackbot.surfaces.web.sweep import receipt_body

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.hostexec import ProcResult
    from hackbot.gateway.server import GatewayHandler
    from hackbot.surfaces.web.scope import ScopeChecker

_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue")
_MAX_FILES = 400
_MAX_MIRROR = 50
_JSLUICE_BATCH_SIZE = 50
_JSLUICE_CONCURRENCY = 4
_JSLUICE_INNER_CONCURRENCY = 4
# ast-grep structural sink patterns (DOM-XSS / code-exec / origin-trust sinks worth a human look).
_SINK_PATTERNS: tuple[tuple[str, str], ...] = (
    ("dangerouslySetInnerHTML", "dangerouslySetInnerHTML"),
    ("eval", "eval($A)"),
    ("innerHTML_assign", "$EL.innerHTML = $A"),
    ("document_write", "document.write($A)"),
    ("postMessage", "$W.postMessage($A, $B)"),
)
# ast-grep scan --inline-rules requires an explicit language per YAML rule document;
# cover JavaScript (.js/.mjs/.cjs/.jsx), TypeScript (.ts), and Tsx (.tsx) in one pass.
_AST_GREP_LANGUAGES: tuple[tuple[str, str], ...] = (
    ("JavaScript", ""),
    ("TypeScript", "__ts"),
    ("Tsx", "__tsx"),
)


def _build_sink_inline_rules() -> tuple[str, dict[str, str]]:
    """Build a multi-document inline YAML rule string and ruleId->sink label map from `_SINK_PATTERNS`."""
    docs: list[dict[str, Any]] = []
    id_to_label: dict[str, str] = {}
    for label, pattern in _SINK_PATTERNS:
        for language, suffix in _AST_GREP_LANGUAGES:
            rule_id = f"{label}{suffix}"
            id_to_label[rule_id] = label
            docs.append({"id": rule_id, "language": language, "rule": {"pattern": pattern}})
    return yaml.safe_dump_all(docs, sort_keys=False), id_to_label


_SINK_INLINE_RULES_YAML, _SINK_RULE_ID_TO_LABEL = _build_sink_inline_rules()
_GRAPHQL_RE = re.compile(r"\b(query|mutation|subscription)\b[ \t]*([A-Za-z_]\w*)?[ \t]*(\([^)]*\))?[ \t]*\{", re.S)
_SOURCEMAP_LINE_RE = re.compile(r"^[ \t]*//[#@][ \t]*sourceMappingURL=([^\s'\"`]+)", re.M)
_SOURCEMAP_BLOCK_RE = re.compile(r"/\*[#@][ \t]*sourceMappingURL=([^\s*]+)\s*\*/")
_MAX_INLINE_SOURCEMAP_BYTES = 8 * 1024 * 1024


def _decode_inline_sourcemap(data_uri: str) -> str | None:
    """Decode an inline `data:` sourceMappingURL into JSON text (base64 or percent-encoded)."""
    if not data_uri.lower().startswith("data:"):
        return None
    comma = data_uri.find(",")
    if comma < 0:
        return None
    meta = data_uri[5:comma].lower()
    payload = data_uri[comma + 1 :]
    if len(payload) > _MAX_INLINE_SOURCEMAP_BYTES * 2:
        return None
    try:
        if ";base64" in meta:
            raw = base64.b64decode(payload, validate=False)
            text = raw.decode("utf-8", errors="replace")
        else:
            text = unquote(payload)
    except (binascii.Error, ValueError):
        return None
    return text if text.strip().startswith("{") else None


def resolve_sourcemap(
    js_url: str,
    js_body: str,
    response_headers: dict[str, Any] | None,
    *,
    checker: "ScopeChecker",
    verify_public: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    """Resolve a sourcemap reference for a JS asset with fail-closed scope and public-host guards.

    Resolution order (Source Map v3):
    1. `SourceMap` / `X-SourceMap` HTTP response header.
    2. Last `//# sourceMappingURL=` or `/*# sourceMappingURL=... */` directive (including inline `data:` maps).
    3. Fallback `<path>.map` with query string and fragment stripped.

    Returns:
      - `{"kind": "inline", "map_body": <json_str>, "source": "data_uri"}` for inline data maps,
      - `{"kind": "url", "url": <resolved_url>, "source": "header"|"directive"|"fallback"}` for allowed remote URLs,
      - `None` if the resolved URL is invalid, out of scope, or rejected by `verify_public`.
    """
    ref = ""
    source = ""
    if isinstance(response_headers, dict):
        lowered = {str(k).lower(): str(v or "").strip() for k, v in response_headers.items()}
        for hdr_name in ("sourcemap", "x-sourcemap"):
            if lowered.get(hdr_name):
                ref = lowered[hdr_name]
                source = "header"
                break

    if not ref and js_body:
        matches: list[tuple[int, str]] = []
        for m in _SOURCEMAP_LINE_RE.finditer(js_body):
            matches.append((m.start(), m.group(1).strip()))
        for m in _SOURCEMAP_BLOCK_RE.finditer(js_body):
            matches.append((m.start(), m.group(1).strip()))
        if matches:
            matches.sort(key=lambda pair: pair[0])
            ref = matches[-1][1]
            source = "directive"

    if ref:
        if ref.lower().startswith("data:"):
            decoded = _decode_inline_sourcemap(ref)
            if decoded is not None:
                return {"kind": "inline", "map_body": decoded, "source": "data_uri"}
            return None
        candidate_url = urljoin(js_url, ref)
    else:
        parsed = urlparse(js_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None
        candidate_url = urlunparse(parsed._replace(path=(parsed.path or "") + ".map", query="", fragment=""))
        source = "fallback"

    parsed_cand = urlparse(candidate_url)
    if parsed_cand.scheme not in ("http", "https") or not parsed_cand.netloc:
        return None
    if not checker.check_url(candidate_url).allowed:
        return None
    if verify_public is not None:
        try:
            verify_public(candidate_url)
        except Exception:
            return None
    return {"kind": "url", "url": candidate_url, "source": source}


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
    # Find nearest existing ancestor and create missing components safely with dir_fd + O_NOFOLLOW.
    anc = out_dir.parent
    while not anc.exists() and not anc.is_symlink() and anc != anc.parent:
        anc = anc.parent
    if anc.is_symlink():
        raise SafePathError(f"refusing to create output directory under symlinked ancestor: {anc}")
    return safe_mkdir(anc, out_dir)


def unpack_sourcemap(map_text: str, out_dir: Path, *, root: Path | None = None) -> list[str]:
    """Unpack a `.js.map` source map into original `.ts`/`.tsx`/`.vue`/`.js` files (pure Python)."""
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
        # Capture a bounded, brace-balanced selection-set snippet for the operation body.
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


def _slug(url: str) -> str:
    p = urlparse(url)
    tail = (p.path.rsplit("/", 1)[-1] or "index")[:48]
    tail = re.sub(r"[^A-Za-z0-9._-]", "_", tail)
    return f"{sha256_text(url)[:10]}_{tail}"


def _tool_available(path: str) -> bool:
    return bool(path) and (Path(path).exists() or shutil.which(path) is not None)


async def _run_offline_async(
    handler: "GatewayHandler",
    argv: list[str],
    *,
    ro_binds: list[tuple[str, str]] | None = None,
    rw_binds: list[tuple[str, str]] | None = None,
    timeout_s: float = 120.0,
) -> "ProcResult":
    """Run an offline decompiler tool inside `bwrap --unshare-all` (no network) on the active event loop."""
    from hackbot.gateway import hostexec

    wrapped, env = hostexec.wrap_offline_argv(handler.config, argv, ro_binds=ro_binds or [], rw_binds=rw_binds or [])
    return await handler.subprocess_runner(wrapped, env=env, timeout_s=timeout_s)


def _run_offline(
    handler: "GatewayHandler",
    argv: list[str],
    *,
    ro_binds: list[tuple[str, str]] | None = None,
    rw_binds: list[tuple[str, str]] | None = None,
    timeout_s: float = 120.0,
) -> tuple[str, str]:
    """Run an offline decompiler tool inside `bwrap --unshare-all` (no network); returns (stdout, stderr)."""
    from hackbot.gateway.server import run_coro_blocking

    res = run_coro_blocking(_run_offline_async(handler, argv, ro_binds=ro_binds, rw_binds=rw_binds, timeout_s=timeout_s))
    return res.stdout.decode("utf-8", errors="replace"), res.stderr.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- op router
def handle_js_op(handler: "GatewayHandler", run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
    if op == "js_mirror":
        return _mirror(handler, run, payload)
    if op == "js_decompile":
        return _decompile(handler, run, payload)
    if op == "js_extract":
        return _extract(handler, run, payload)
    return {"ok": False, "error": f"unknown js op {op!r}"}


def _shared_dir(handler: "GatewayHandler", target_id: str) -> Path:
    t = handler.store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    return shared


def _shared_js_dir(handler: "GatewayHandler", target_id: str) -> Path:
    shared = _shared_dir(handler, target_id)
    return safe_mkdir(shared, shared / "js")


def _mirror(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    actor = str(payload.get("actor", "user_a"))
    try:
        shared = _shared_dir(handler, target_id)
        jsdir = safe_mkdir(shared, shared / "js")
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}
    urls: list[str] = []
    if isinstance(payload.get("urls"), list) and payload["urls"]:
        urls.extend(str(u) for u in payload["urls"] if str(u).strip())
    if payload.get("url"):
        urls.append(str(payload["url"]))
    if not urls:
        for obs in handler.store.list_observations(target_id, limit=500):
            path = str(obs["path_shape"] or "")
            ct = str(obs["content_type"] or "")
            if path.endswith(".js") or path.endswith(".mjs") or "javascript" in ct:
                urls.append(f"https://{obs['host']}{obs['path_shape']}")
    _prog, _tgt, checker = handler._scope_checker_for_target(target_id)
    verify_pub: Callable[[str], None] | None = None
    if not getattr(handler, "allow_local_fixture_scope", False):
        from hackbot.core.net import verify_resolved_host_public

        verify_pub = verify_resolved_host_public

    def _flow_resp_headers(reply_obj: dict[str, Any]) -> dict[str, Any]:
        hdrs: dict[str, Any] = dict(reply_obj.get("headers") or {})
        fid = reply_obj.get("flow_id")
        if fid:
            obs = handler.store.get_observation(str(fid))
            if obs is not None:
                fpath = Path(str(obs["flow_file_ref"] or ""))
                if fpath.is_file():
                    try:
                        with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                            raw_flow = json.loads(gz.read())
                        if isinstance(raw_flow, dict):
                            fh = raw_flow.get("response_headers") or raw_flow.get("headers") or {}
                            if isinstance(fh, dict):
                                hdrs.update(fh)
                    except (OSError, ValueError):
                        pass
        return hdrs

    seen: set[str] = set()
    mirrored: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    try:
        for u in urls:
            if u in seen or len(mirrored) >= _MAX_MIRROR:
                continue
            seen.add(u)
            reply = handler._execute_scoped_http(run, target_id, actor, "GET", u)
            if reply.get("ok") is False and reply.get("flow_id") is None:
                errors.append({"url": u, "error": reply.get("error")})
                continue
            body = receipt_body(reply)
            name = _slug(u) + ".js"
            dest_js = safe_write_text(shared, jsdir / name, body, encoding="utf-8", errors="replace")
            entry: dict[str, Any] = {"url": u, "file": str(dest_js), "flow_id": reply.get("flow_id"), "bytes": len(body.encode("utf-8"))}
            resp_hdrs = _flow_resp_headers(reply)
            resolved_map = resolve_sourcemap(
                str(reply.get("final_url") or u),
                body,
                resp_hdrs,
                checker=checker,
                verify_public=verify_pub,
            )
            if resolved_map is not None:
                if resolved_map["kind"] == "inline":
                    safe_write_text(shared, jsdir / (name + ".map"), resolved_map["map_body"], encoding="utf-8", errors="replace")
                    entry["source_map"] = True
                elif resolved_map["kind"] == "url":
                    map_reply = handler._execute_scoped_http(run, target_id, actor, "GET", resolved_map["url"])
                    if map_reply.get("ok") is not False and int(map_reply.get("status", 0)) == 200:
                        map_body = receipt_body(map_reply)
                        if map_body.strip().startswith("{"):
                            safe_write_text(shared, jsdir / (name + ".map"), map_body, encoding="utf-8", errors="replace")
                            entry["source_map"] = True
            mirrored.append(entry)
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "mirrored": mirrored, "count": len(mirrored), "errors": errors, "js_dir": str(jsdir)}


def _collect_files(base: Path, suffixes: tuple[str, ...], *, allowed_root: Path | None = None) -> list[Path]:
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

    if base.is_symlink():
        return []
    if base.is_file():
        resolved = _is_confined(base)
        return [resolved] if resolved is not None else []
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            full = Path(dirpath) / fn
            if full.suffix.lower() not in suffixes or len(out) >= _MAX_FILES:
                continue
            resolved = _is_confined(full)
            if resolved is not None:
                out.append(resolved)
    return out


def _resolve_js_path(handler: "GatewayHandler", target_id: str, raw_path: Any, *, create_default: bool) -> tuple[Path, Path, Path]:
    """Return ``(base, shared_root, jsdir)`` with *raw_path* confined strictly inside the target's ``shared_folder``."""
    t = handler.store.get_target(target_id)
    if t is None or not t["shared_folder"]:
        raise fs_safe.PathConfinementError("target shared_folder is not configured")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    shared_root = shared.resolve(strict=True)
    jsdir = safe_mkdir(shared_root, shared_root / "js") if create_default else (shared_root / "js")
    if raw_path:
        base = fs_safe.resolve_confined_path(raw_path, (jsdir, shared_root), require_file=False)
        return base, shared_root, jsdir
    return safe_check_existing_path(shared_root, jsdir), shared_root, jsdir


def _decompile(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    try:
        base, shared, jsdir = _resolve_js_path(handler, target_id, payload.get("path"), create_default=True)
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": f"path rejected: {exc}"}

    try:
        out_dir = safe_mkdir(shared, jsdir / "decompiled")
        unknowns: list[str] = []
        sourcemaps: list[dict[str, Any]] = []
        for js in _collect_files(base, (".js", ".mjs", ".cjs"), allowed_root=shared):
            if "decompiled" in js.parts:
                continue
            for cand in (js.with_name(js.name + ".map"), js.with_suffix(js.suffix + ".map")):
                if cand.is_symlink():
                    unknowns.append(f"skipped symlinked source map {cand.name}")
                    break
                if cand.is_file():
                    try:
                        map_text = safe_read_text(shared, cand, encoding="utf-8", errors="replace")
                    except SafePathError:
                        unknowns.append(f"skipped symlinked source map {cand.name}")
                        break
                    try:
                        written = unpack_sourcemap(map_text, out_dir / (js.stem + "-src"), root=shared)
                        sourcemaps.append({"js": js.name, "sources_written": len(written)})
                    except (ValueError, json.JSONDecodeError) as exc:
                        unknowns.append(f"source map {cand.name} unparseable: {exc}")
                    break

        unbundled = False
        if _tool_available(handler.config.wakaru_bin):
            try:
                wakaru_out = safe_mkdir(shared, out_dir / "wakaru")
                _run_offline(
                    handler,
                    [handler.config.wakaru_bin, "unpacker", str(base), "--output", str(wakaru_out)],
                    ro_binds=[(str(base), str(base))],
                    rw_binds=[(str(wakaru_out), str(wakaru_out))],
                )
                unbundled = True
            except Exception as exc:  # pragma: no cover - defensive
                unknowns.append(f"wakaru unbundle failed: {exc}")
        else:
            unknowns.append("wakaru not installed: minified Webpack/Vite bundles left as-is")

        wasm_files = _collect_files(base, (".wasm",), allowed_root=shared)
        wasm_decompiled: list[str] = []
        if wasm_files:
            if _tool_available(handler.config.wasm_decompile_bin):
                for w in wasm_files:
                    try:
                        stdout, _err = _run_offline(handler, [handler.config.wasm_decompile_bin, str(w)], ro_binds=[(str(w), str(w))])
                        dest = safe_write_text(shared, out_dir / (w.stem + ".wasm.dcmp"), stdout, encoding="utf-8", errors="replace")
                        wasm_decompiled.append(str(dest))
                    except SafePathError:
                        raise
                    except Exception as exc:  # pragma: no cover - defensive
                        unknowns.append(f"wasm-decompile failed on {w.name}: {exc}")
            else:
                unknowns.append(f"{len(wasm_files)} .wasm module(s) found but wasm-decompile not installed")
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}

    return {
        "ok": True,
        "sourcemaps_unpacked": sourcemaps,
        "unbundled": unbundled,
        "wasm_decompiled": wasm_decompiled,
        "out_dir": str(out_dir),
        "unknowns": unknowns,
    }


async def _jsluice_batch_async(
    handler: "GatewayHandler",
    mode: str,
    base: Path,
    chunk: list[Path],
) -> list[dict[str, Any]]:
    """Run `jsluice <mode> -c 4` over a bounded chunk of files in a single offline sandbox."""
    if not chunk:
        return []
    argv = [handler.config.jsluice_bin, mode, "-c", str(_JSLUICE_INNER_CONCURRENCY), *(str(p) for p in chunk)]
    res = await _run_offline_async(handler, argv, ro_binds=[(str(base), str(base))])
    stdout = res.stdout.decode("utf-8", errors="replace")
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


async def _ast_grep_sinks_async(handler: "GatewayHandler", base: Path) -> list[dict[str, Any]]:
    """Run all `_SINK_PATTERNS` in a single `ast-grep scan --inline-rules` invocation."""
    argv = [
        handler.config.ast_grep_bin,
        "scan",
        "--inline-rules",
        _SINK_INLINE_RULES_YAML,
        "--json",
        str(base),
    ]
    try:
        res = await _run_offline_async(handler, argv, ro_binds=[(str(base), str(base))])
    except Exception:  # pragma: no cover - ast-grep best-effort
        return []
    if res.returncode != 0:
        return []
    stdout = res.stdout.decode("utf-8", errors="replace").strip()
    if not stdout.startswith("["):
        return []
    try:
        matches = json.loads(stdout)
    except ValueError:
        return []
    if not isinstance(matches, list):
        return []
    counts: dict[str, int] = {}
    for m in matches:
        if not isinstance(m, dict):
            continue
        rule_id = str(m.get("ruleId") or "")
        label = _SINK_RULE_ID_TO_LABEL.get(rule_id)
        if label:
            counts[label] = counts.get(label, 0) + 1
    return [{"sink": label, "count": counts[label]} for label, _ in _SINK_PATTERNS if counts.get(label)]


def _secret_entry(row: dict[str, Any], fallback_name: str) -> dict[str, str]:
    """Build a secret record using basename only so full host paths never leak into output."""
    raw_fn = row.get("filename")
    fname = (Path(str(raw_fn)).name if raw_fn else "") or fallback_name
    return {"file": fname, "kind": str(row.get("kind") or row.get("name") or "secret")}


def _extract_graphql_ops_from_files(shared: Path, files: list[Path]) -> list[dict[str, str]]:
    graphql_ops: list[dict[str, str]] = []
    gql_seen: set[tuple[str, str]] = set()
    for f in files:
        try:
            text = safe_read_text(shared, f, encoding="utf-8", errors="replace")
        except (SafePathError, OSError):
            continue
        for op in reconstruct_graphql(text):
            key = (op["type"], op["name"])
            if key not in gql_seen:
                gql_seen.add(key)
                graphql_ops.append(op)
    return graphql_ops


def _persist_extract_outputs(
    handler: "GatewayHandler",
    program_id: str,
    api_paths: set[str],
    graphql_ops: list[dict[str, str]],
    sinks: list[dict[str, Any]],
    shared: Path,
    idx_path: Path,
    index_updates: dict[str, Any],
) -> None:
    prog = handler.store.get_program(program_id)
    if prog is not None:
        resolved_program_id = str(prog["program_id"])
        if api_paths:
            handler.store.merge_twin_sidecar(resolved_program_id, "routes", sorted(api_paths))
        if graphql_ops:
            handler.store.merge_twin_sidecar(resolved_program_id, "graphql_ops", [f"{o['type']} {o['name']}" for o in graphql_ops])
        if sinks:
            handler.store.merge_twin_sidecar(resolved_program_id, "sinks", [f"{s['sink']}:{s['count']}" for s in sinks])
    merge_evidence_index(idx_path, index_updates, root=shared)


async def extract_async(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    t = handler.store.get_target(target_id)
    try:
        base, shared, _jsdir = _resolve_js_path(handler, target_id, payload.get("path"), create_default=False)
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": f"path rejected: {exc}"}
    assert t is not None
    files = await asyncio.to_thread(_collect_files, base, _JS_SUFFIXES, allowed_root=shared)
    unknowns: list[str] = []
    urls: set[str] = set()
    api_paths: set[str] = set()
    secrets: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []

    if _tool_available(handler.config.jsluice_bin):
        chunks = [files[i : i + _JSLUICE_BATCH_SIZE] for i in range(0, len(files), _JSLUICE_BATCH_SIZE)]
        sem = asyncio.Semaphore(_JSLUICE_CONCURRENCY)

        async def _run_batch(mode: str, chunk: list[Path]) -> tuple[str, list[Path], list[dict[str, Any]]]:
            async with sem:
                rows = await _jsluice_batch_async(handler, mode, base, chunk)
                return mode, chunk, rows

        batch_tasks = [_run_batch("urls", chunk) for chunk in chunks] + [_run_batch("secrets", chunk) for chunk in chunks]
        for mode, chunk, rows in await asyncio.gather(*batch_tasks):
            if mode == "urls":
                for row in rows:
                    u = str(row.get("url") or "")
                    if not u:
                        continue
                    urls.add(u[:300])
                    parsed = urlparse(u)
                    if parsed.path and (parsed.path.startswith("/api") or "/v1" in parsed.path or "/v2" in parsed.path or "graphql" in parsed.path.lower()):
                        api_paths.add(parsed.path[:200])
                    elif u.startswith("/"):
                        api_paths.add(u.split("?", 1)[0][:200])
            else:
                fallback_name = chunk[0].name if chunk else base.name
                for row in rows:
                    secrets.append(_secret_entry(row, fallback_name))
    else:
        unknowns.append("jsluice not installed: hidden URL/secret extraction skipped")

    if _tool_available(handler.config.ast_grep_bin):
        if files:
            sinks = await _ast_grep_sinks_async(handler, base)
    else:
        unknowns.append("ast-grep not installed: structural DOM-sink scan skipped")

    graphql_ops = await asyncio.to_thread(_extract_graphql_ops_from_files, shared, files)

    idx_path = shared / "evidence-index.json"
    index_updates = {
        "target_id": target_id,
        "files_scanned": len(files),
        "routes": sorted(api_paths)[:100],
        "urls_count": len(urls),
        "graphql_ops": [f"{o['type']} {o['name']}" for o in graphql_ops][:100],
        "sinks": sinks,
        "secrets_count": len(secrets),
        "unknowns": unknowns,
    }
    try:
        await asyncio.to_thread(
            _persist_extract_outputs,
            handler,
            str(t["program_id"]),
            api_paths,
            graphql_ops,
            sinks,
            shared,
            idx_path,
            index_updates,
        )
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}

    return {
        "ok": True,
        "summary": {
            "files_scanned": len(files),
            "routes": len(api_paths),
            "urls": len(urls),
            "graphql_ops": len(graphql_ops),
            "sinks": sinks,
            "secrets": len(secrets),
        },
        "graphql_ops": graphql_ops[:25],
        "evidence_index": str(idx_path),
        "unknowns": unknowns,
    }


def _extract(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    from hackbot.gateway.server import run_coro_blocking

    return run_coro_blocking(extract_async(handler, run, payload))
