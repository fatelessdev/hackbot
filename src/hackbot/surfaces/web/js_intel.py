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
import json
import re
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import yaml

from hackbot.core.util import new_ulid, sha256_text
from hackbot.surfaces.web.sweep import receipt_body

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.hostexec import ProcResult
    from hackbot.gateway.server import GatewayHandler

_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue")
_MAX_FILES = 400
_MAX_MIRROR = 50
_JSLUICE_BATCH_SIZE = 50
_JSLUICE_CONCURRENCY = 4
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


# --------------------------------------------------------------------------- pure helpers
def _sanitize_source_path(src: str) -> str:
    s = str(src)
    for prefix in ("webpack://", "webpack:///", "ng://", "rollup://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    s = s.replace("\x00", "").lstrip("/")
    parts = [p for p in s.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or f"source-{sha256_text(src)[:12]}.js"


def unpack_sourcemap(map_text: str, out_dir: Path) -> list[str]:
    """Unpack a `.js.map` source map into original `.ts`/`.tsx`/`.vue`/`.js` files (pure Python)."""
    data = json.loads(map_text)
    if not isinstance(data, dict):
        raise ValueError("source map is not a JSON object")
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    written: list[str] = []
    for i, src in enumerate(sources):
        if i >= len(contents) or contents[i] is None:
            continue
        dest = out_dir / _sanitize_source_path(str(src))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(contents[i]), encoding="utf-8")
        written.append(str(dest))
    return written


def reconstruct_graphql(js_text: str) -> list[dict[str, str]]:
    """Recover GraphQL operations embedded in (decompiled) JS even when server introspection is disabled."""
    ops: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for m in _GRAPHQL_RE.finditer(js_text or ""):
        op_type = m.group(1)
        name = m.group(2) or "(anonymous)"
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
        key = (op_type, name)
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
    timeout_s: float = 120.0,
) -> "ProcResult":
    """Run an offline decompiler tool inside `bwrap --unshare-all` (no network) on the active event loop."""
    from hackbot.gateway import hostexec

    wrapped, env = hostexec.wrap_offline_argv(handler.config, argv, ro_binds=ro_binds or [])
    return await handler.subprocess_runner(wrapped, env=env, timeout_s=timeout_s)


def _run_offline(handler: "GatewayHandler", argv: list[str], *, ro_binds: list[tuple[str, str]] | None = None, timeout_s: float = 120.0) -> tuple[str, str]:
    """Run an offline decompiler tool inside `bwrap --unshare-all` (no network); returns (stdout, stderr)."""
    from hackbot.gateway.server import run_coro_blocking

    res = run_coro_blocking(_run_offline_async(handler, argv, ro_binds=ro_binds, timeout_s=timeout_s))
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


def _shared_js_dir(handler: "GatewayHandler", target_id: str) -> Path:
    t = handler.store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    d = Path(str(t["shared_folder"])) / "js"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _mirror(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    actor = str(payload.get("actor", "user_a"))
    jsdir = _shared_js_dir(handler, target_id)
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
    seen: set[str] = set()
    mirrored: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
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
        (jsdir / name).write_text(body, encoding="utf-8", errors="replace")
        entry: dict[str, Any] = {"url": u, "file": str(jsdir / name), "flow_id": reply.get("flow_id"), "bytes": len(body.encode("utf-8"))}
        map_reply = handler._execute_scoped_http(run, target_id, actor, "GET", u + ".map")
        if map_reply.get("ok") is not False and int(map_reply.get("status", 0)) == 200:
            map_body = receipt_body(map_reply)
            if map_body.strip().startswith("{"):
                (jsdir / (name + ".map")).write_text(map_body, encoding="utf-8", errors="replace")
                entry["source_map"] = True
        mirrored.append(entry)
    return {"ok": True, "mirrored": mirrored, "count": len(mirrored), "errors": errors, "js_dir": str(jsdir)}


def _collect_files(base: Path, suffixes: tuple[str, ...]) -> list[Path]:
    if base.is_file():
        return [base]
    out: list[Path] = []
    for p in sorted(base.rglob("*")):
        if p.is_file() and p.suffix.lower() in suffixes and len(out) < _MAX_FILES:
            out.append(p)
    return out


def _decompile(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    jsdir = _shared_js_dir(handler, target_id)
    base = Path(str(payload.get("path"))) if payload.get("path") else jsdir
    if not base.exists():
        return {"ok": False, "error": f"path {base} does not exist"}
    out_dir = jsdir / "decompiled"
    out_dir.mkdir(parents=True, exist_ok=True)
    unknowns: list[str] = []
    sourcemaps: list[dict[str, Any]] = []
    for js in _collect_files(base, (".js", ".mjs", ".cjs")):
        if "decompiled" in js.parts:
            continue
        for cand in (js.with_name(js.name + ".map"), js.with_suffix(js.suffix + ".map")):
            if cand.is_file():
                try:
                    written = unpack_sourcemap(cand.read_text(encoding="utf-8", errors="replace"), out_dir / (js.stem + "-src"))
                    sourcemaps.append({"js": js.name, "sources_written": len(written)})
                except (ValueError, json.JSONDecodeError) as exc:
                    unknowns.append(f"source map {cand.name} unparseable: {exc}")
                break

    unbundled = False
    if _tool_available(handler.config.wakaru_bin):
        try:
            _run_offline(handler, [handler.config.wakaru_bin, "unpacker", str(base), "--output", str(out_dir / "wakaru")], ro_binds=[(str(base), str(base))])
            unbundled = True
        except Exception as exc:  # pragma: no cover - defensive
            unknowns.append(f"wakaru unbundle failed: {exc}")
    else:
        unknowns.append("wakaru not installed: minified Webpack/Vite bundles left as-is")

    wasm_files = _collect_files(base, (".wasm",))
    wasm_decompiled: list[str] = []
    if wasm_files:
        if _tool_available(handler.config.wasm_decompile_bin):
            for w in wasm_files:
                try:
                    stdout, _err = _run_offline(handler, [handler.config.wasm_decompile_bin, str(w)], ro_binds=[(str(w), str(w))])
                    dest = out_dir / (w.stem + ".wasm.dcmp")
                    dest.write_text(stdout, encoding="utf-8", errors="replace")
                    wasm_decompiled.append(str(dest))
                except Exception as exc:  # pragma: no cover - defensive
                    unknowns.append(f"wasm-decompile failed on {w.name}: {exc}")
        else:
            unknowns.append(f"{len(wasm_files)} .wasm module(s) found but wasm-decompile not installed")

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
    """Run `jsluice <mode>` over a bounded chunk of files in a single offline sandbox."""
    if not chunk:
        return []
    argv = [handler.config.jsluice_bin, mode, *(str(p) for p in chunk)]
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


def _extract_graphql_ops_from_files(files: list[Path]) -> list[dict[str, str]]:
    graphql_ops: list[dict[str, str]] = []
    gql_seen: set[tuple[str, str]] = set()
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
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
    idx_path: Path,
    index: dict[str, Any],
) -> None:
    prog = handler.store.get_program(program_id)
    if prog is not None:
        handle = str(prog["handle"])
        if api_paths:
            handler.store.merge_twin_sidecar(handle, "routes", sorted(api_paths))
        if graphql_ops:
            handler.store.merge_twin_sidecar(handle, "graphql_ops", [f"{o['type']} {o['name']}" for o in graphql_ops])
        if sinks:
            handler.store.merge_twin_sidecar(handle, "sinks", [f"{s['sink']}:{s['count']}" for s in sinks])
    idx_path.write_text(json.dumps(index, indent=2, ensure_ascii=True), encoding="utf-8")


async def extract_async(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    t = handler.store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    jsdir = shared / "js"
    base = Path(str(payload.get("path"))) if payload.get("path") else jsdir
    if not base.exists():
        return {"ok": False, "error": f"path {base} does not exist"}
    files = await asyncio.to_thread(_collect_files, base, _JS_SUFFIXES)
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
                    raw_fn = row.get("filename")
                    fname = Path(str(raw_fn)).name if raw_fn else fallback_name
                    secrets.append({"file": fname, "kind": str(row.get("kind") or row.get("name") or "secret")})
    else:
        unknowns.append("jsluice not installed: hidden URL/secret extraction skipped")

    if _tool_available(handler.config.ast_grep_bin):
        if files:
            sinks = await _ast_grep_sinks_async(handler, base)
    else:
        unknowns.append("ast-grep not installed: structural DOM-sink scan skipped")

    graphql_ops = await asyncio.to_thread(_extract_graphql_ops_from_files, files)

    index = {
        "generated_at": new_ulid("idx_"),
        "files_scanned": len(files),
        "routes": sorted(api_paths)[:100],
        "urls_count": len(urls),
        "graphql_ops": [f"{o['type']} {o['name']}" for o in graphql_ops][:100],
        "sinks": sinks,
        "secrets_count": len(secrets),
        "unknowns": unknowns,
    }
    idx_path = shared / "evidence-index.json"
    await asyncio.to_thread(
        _persist_extract_outputs,
        handler,
        str(t["program_id"]),
        api_paths,
        graphql_ops,
        sinks,
        idx_path,
        index,
    )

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
