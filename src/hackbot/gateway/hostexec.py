"""Host-side sandboxed execution for ``hb static`` and ``hb recon``.

Everything here is pure argv/env construction, input validation, output
parsing, and a bounded subprocess runner. The Capability Gateway owns policy
(auth, scope, rate limits, persistence) and calls into this module.

Static analyzers run offline inside ``prlimit --as=<cap> bwrap --unshare-all``
with read-only workspace and cache mounts. ProjectDiscovery recon tools run
inside ``bwrap --unshare-all --share-net`` with no workspace or state mounts,
so a hostile target or repo cannot reach host secrets or hackbot state.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlparse

from hackbot.core.config import HB_CACHE_ROOT, RECON_DENY_CIDRS, SEMGREP_RULESETS, HackbotConfig

STATIC_TOOLS: tuple[str, ...] = ("semgrep", "slither")
RECON_ACTIONS: tuple[str, ...] = ("subdomains", "archive", "well_known", "probe", "crawl")

# ~25 curated high-signal well-known paths (config/secret/debug exposure); probed <= 0.8 RPS, soft404-filtered.
WELL_KNOWN_PATHS: tuple[str, ...] = (
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
    "/.well-known/change-password",
    "/.well-known/host-meta",
    "/robots.txt",
    "/sitemap.xml",
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/.DS_Store",
    "/graphql",
    "/graphiql",
    "/openapi.json",
    "/swagger.json",
    "/swagger-ui.html",
    "/api-docs",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/server-status",
    "/metrics",
    "/debug/pprof/",
    "/phpinfo.php",
)
# semgrep and slither need rules and solc builds; never ~/.cargo (a crates.io token) or the rest of the Operator's home (ADR-0011).
STATIC_CACHE_MOUNTS: tuple[str, ...] = ("semgrep-rules", "solc")

_SYSTEM_RO_PATHS: tuple[str, ...] = (
    "/usr",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/ld.so.cache",
    "/etc/alternatives",
    "/etc/localtime",
)
# Arch merges /bin, /sbin, /lib, /lib64 into /usr.
_SYSTEM_SYMLINKS: tuple[tuple[str, str], ...] = (
    ("usr/bin", "/bin"),
    ("usr/bin", "/sbin"),
    ("usr/lib", "/lib"),
    ("usr/lib", "/lib64"),
)
_NETWORK_RO_PATHS: tuple[str, ...] = ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/gai.conf")
_HOST_LAUNCH_ENV: dict[str, str] = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}

_SCRATCH_IGNORE = shutil.ignore_patterns(".git", "out", "cache", "crytic-export", "target", "__pycache__")
MAX_SCRATCH_COPY_BYTES = 1024 * 1024 * 1024
DEFAULT_CAPTURE_BYTES = 16 * 1024 * 1024

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_FORBIDDEN_TARGET_CHARS = set(",;\"'\\`<>{}|^")


# ---------------------------------------------------------------------------- subprocess runner
@dataclass(slots=True)
class ProcResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    stopped_early: bool = False


LineCallback = Callable[[str], bool]
# async (argv, *, env, timeout_s, on_stdout_line=None) -> ProcResult
SubprocessRunner = Callable[..., Awaitable[ProcResult]]


def _terminate(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError):
        pass


async def run_bounded_subprocess(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout_s: float,
    on_stdout_line: LineCallback | None = None,
    max_capture_bytes: int = DEFAULT_CAPTURE_BYTES,
) -> ProcResult:
    """Run *argv* with a wall-clock timeout and capped capture.

    *on_stdout_line* sees each stdout line as it arrives; returning ``False``
    kills the process group immediately (used for WAF aborts and row caps).
    """
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        start_new_session=(os.name == "posix"),
    )
    out = bytearray()
    err = bytearray()
    stopped = False

    async def pump(stream: asyncio.StreamReader, sink: bytearray, on_line: LineCallback | None) -> None:
        nonlocal stopped
        pending = b""
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            if len(sink) < max_capture_bytes:
                sink.extend(chunk[: max_capture_bytes - len(sink)])
            if on_line is None or stopped:
                continue
            pending += chunk
            *lines, pending = pending.split(b"\n")
            if len(pending) > max_capture_bytes:
                pending = b""
            for raw in lines:
                if raw.strip() and on_line(raw.rstrip(b"\r").decode("utf-8", errors="replace")) is False:
                    stopped = True
                    _terminate(proc)
                    break
        if on_line is not None and not stopped and pending.strip():
            on_line(pending.rstrip(b"\r").decode("utf-8", errors="replace"))

    assert proc.stdout is not None and proc.stderr is not None
    timed_out = False
    try:
        await asyncio.wait_for(
            asyncio.gather(pump(proc.stdout, out, on_stdout_line), pump(proc.stderr, err, None), proc.wait()),
            timeout=timeout_s,
        )
    except asyncio.TimeoutError:
        timed_out = True
        _terminate(proc)
        try:
            await asyncio.wait_for(proc.wait(), timeout=10)
        except asyncio.TimeoutError:
            pass
    return ProcResult(proc.returncode, bytes(out), bytes(err), timed_out=timed_out, stopped_early=stopped)


# ---------------------------------------------------------------------------- shared bwrap
def bwrap_base_argv(cfg: HackbotConfig, *, share_net: bool) -> list[str]:
    argv = [cfg.bwrap_bin, "--unshare-all"]
    if share_net:
        argv.append("--share-net")
    argv += ["--die-with-parent", "--new-session", "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for path in _SYSTEM_RO_PATHS:
        argv += ["--ro-bind-try", path, path]
    for target, link in _SYSTEM_SYMLINKS:
        argv += ["--symlink", target, link]
    if share_net:
        for path in _NETWORK_RO_PATHS:
            argv += ["--ro-bind-try", path, path]
    tools_root = str(cfg.hb_tools_root)
    argv += ["--ro-bind-try", tools_root, tools_root]
    return argv


def _setenv_args(env: dict[str, str]) -> list[str]:
    out: list[str] = []
    for key, value in env.items():
        out += ["--setenv", key, value]
    return out


def host_launch_env() -> dict[str, str]:
    """Environment for ``prlimit``/``bwrap`` themselves; the sandbox gets ``--clearenv``."""
    return dict(_HOST_LAUNCH_ENV)


# ---------------------------------------------------------------------------- hb static
def resolve_workspace_subpath(run_cwd: Path, subpath: Any) -> Path:
    """Resolve *subpath* strictly inside *run_cwd* (symlinks followed, then re-checked)."""
    if not isinstance(subpath, str) or not subpath.strip():
        raise ValueError("subpath must be a non-empty relative path")
    raw = subpath.strip()
    if "\x00" in raw:
        raise ValueError("subpath contains a NUL byte")
    if raw.startswith(("/", "\\", "~")) or PureWindowsPath(raw).drive or Path(raw).is_absolute():
        raise ValueError("subpath must be relative to the run workspace")
    if ".." in PurePosixPath(raw.replace("\\", "/")).parts:
        raise ValueError("subpath may not contain '..' traversal")
    root = run_cwd.resolve(strict=True)
    target = (root / raw).resolve(strict=True)
    if target != root and not target.is_relative_to(root):
        raise ValueError("subpath resolves outside the run workspace")
    return target


def resolve_semgrep_ruleset(name: Any, rules_dir: Path) -> list[str]:
    """Map an allowlisted ruleset name to sandbox ``--config`` paths; anything else is refused."""
    if not isinstance(name, str) or name not in SEMGREP_RULESETS:
        raise ValueError(f"unknown semgrep ruleset {str(name)[:64]!r}; allowed: {sorted(SEMGREP_RULESETS)}")
    sandbox_root = f"{HB_CACHE_ROOT}/semgrep-rules"
    paths: list[str] = []
    missing: list[str] = []
    for rel in SEMGREP_RULESETS[name]:
        if (rules_dir / rel).is_dir():
            paths.append(f"{sandbox_root}/{rel}")
        else:
            missing.append(rel)
    if not paths:
        raise ValueError(f"semgrep ruleset {name!r} is not staged under {rules_dir} (missing: {missing})")
    return paths


def make_scratch_copy(project_dir: Path, scratch_parent: Path) -> Path:
    """Writable throwaway copy for tools that emit build output (forge ``out/``, ``cache/``).

    Symlinks are copied as links, never followed, so nothing outside the
    workspace is pulled into the sandbox.
    """
    total = 0
    for dirpath, dirnames, filenames in os.walk(project_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in (".git", "out", "cache", "crytic-export", "target", "__pycache__")]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if not fp.is_symlink():
                total += fp.stat().st_size
        if total > MAX_SCRATCH_COPY_BYTES:
            raise ValueError(f"project exceeds {MAX_SCRATCH_COPY_BYTES} bytes; narrow the subpath")
    scratch_parent.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="hb-static-", dir=str(scratch_parent)))
    shutil.copytree(project_dir, scratch, symlinks=True, ignore=_SCRATCH_IGNORE, dirs_exist_ok=True)
    return scratch


def static_sandbox_env() -> dict[str, str]:
    return {
        "PATH": f"/opt/hb-tools/bin:{HB_CACHE_ROOT}/foundry/bin:{HB_CACHE_ROOT}/cargo/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "XDG_CACHE_HOME": "/tmp/.cache",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "FOUNDRY_FFI": "false",
        "FOUNDRY_OFFLINE": "true",
        "FOUNDRY_DIR": f"{HB_CACHE_ROOT}/foundry",
        "RUSTUP_HOME": f"{HB_CACHE_ROOT}/rustup",
        "CARGO_HOME": f"{HB_CACHE_ROOT}/cargo",
        "CARGO_NET_OFFLINE": "true",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }


def build_semgrep_tool_argv(cfg: HackbotConfig, target: Path, config_paths: list[str]) -> list[str]:
    argv = [
        cfg.semgrep_bin,
        "scan",
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--jobs",
        "1",
        "--timeout",
        "30",
        "--max-target-bytes",
        "2000000",
    ]
    for p in config_paths:
        argv += ["--config", p]
    argv.append(str(target))
    return argv


def build_slither_tool_argv(cfg: HackbotConfig, target: Path) -> list[str]:
    # Forcing the foundry framework keeps crytic-compile from evaluating hardhat/truffle JS configs.
    return [cfg.slither_bin, str(target), "--compile-force-framework", "foundry", "--json", "-", "--disable-color"]


def build_static_argv(
    cfg: HackbotConfig,
    tool: str,
    *,
    run_cwd: Path,
    target: Path,
    config_paths: list[str] | None = None,
    scratch: Path | None = None,
    scratch_mount: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    """``prlimit --as=<cap> bwrap ... -- <semgrep|slither ...>``; returns ``(argv, sandbox_env)``."""
    if tool not in STATIC_TOOLS:
        raise ValueError(f"unsupported static tool {tool!r}")
    env = static_sandbox_env()
    argv = [cfg.prlimit_bin, f"--as={cfg.static_memory_limit_bytes}", *bwrap_base_argv(cfg, share_net=False)]
    argv += ["--ro-bind-try", str(cfg.hb_tools_root), "/opt/hb-tools"]  # forge for slither, read-only
    for name in STATIC_CACHE_MOUNTS:
        argv += ["--ro-bind-try", str((cfg.hb_cache_root / name).resolve()), f"{HB_CACHE_ROOT}/{name}"]
    # forge looks for pre-fetched solc builds in $HOME/.svm.
    argv += ["--ro-bind-try", str((cfg.hb_cache_root / "solc").resolve()), "/tmp/.svm"]
    cwd_str = str(run_cwd.resolve())
    argv += ["--ro-bind", cwd_str, cwd_str]
    if scratch is not None and scratch_mount is not None:
        argv += ["--bind", str(scratch), str(scratch_mount)]
    chdir = target if target.is_dir() else target.parent
    argv += ["--chdir", str(chdir), *_setenv_args(env), "--"]
    if tool == "semgrep":
        argv += build_semgrep_tool_argv(cfg, target, list(config_paths or []))
    else:
        argv += build_slither_tool_argv(cfg, target)
    return argv, env


def _relativize(path: Any, root: Path) -> str:
    p = str(path or "")
    r = str(root).rstrip("/\\")
    if r and p.startswith(r):
        p = p[len(r) :].lstrip("/\\")
    return p[:300]


def _str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value[:120]]
    if isinstance(value, list):
        return [str(v)[:120] for v in value]
    return []


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def parse_semgrep_output(raw: bytes, *, path_root: Path, max_findings: int) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8", errors="replace") or "{}")
    except ValueError as exc:
        return {"findings": [], "parse_error": f"semgrep output is not JSON: {exc}"}
    results = data.get("results") if isinstance(data, dict) else None
    results = results if isinstance(results, list) else []
    findings: list[dict[str, Any]] = []
    for r in results[:max_findings]:
        if not isinstance(r, dict):
            continue
        extra = r.get("extra") if isinstance(r.get("extra"), dict) else {}
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        findings.append(
            {
                "check_id": str(r.get("check_id", ""))[:200],
                "path": _relativize(r.get("path"), path_root),
                "start_line": _as_int((r.get("start") or {}).get("line")),
                "end_line": _as_int((r.get("end") or {}).get("line")),
                "severity": str(extra.get("severity", ""))[:16],
                "message": str(extra.get("message", ""))[:400],
                "cwe": _str_list(meta.get("cwe"))[:3],
            }
        )
    errors = data.get("errors") if isinstance(data, dict) else None
    return {
        "findings": findings,
        "total_results": len(results),
        "truncated": len(results) > max_findings,
        "error_count": len(errors) if isinstance(errors, list) else 0,
    }


def parse_slither_output(raw: bytes, *, path_root: Path, max_findings: int) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8", errors="replace") or "{}")
    except ValueError as exc:
        return {"findings": [], "parse_error": f"slither output is not JSON: {exc}"}
    if not isinstance(data, dict):
        return {"findings": [], "parse_error": "slither output is not a JSON object"}
    results = data.get("results") if isinstance(data.get("results"), dict) else {}
    detectors = results.get("detectors") if isinstance(results.get("detectors"), list) else []
    findings: list[dict[str, Any]] = []
    for d in detectors[:max_findings]:
        if not isinstance(d, dict):
            continue
        locations = []
        for el in (d.get("elements") or [])[:5]:
            sm = el.get("source_mapping") if isinstance(el, dict) and isinstance(el.get("source_mapping"), dict) else {}
            lines = sm.get("lines") if isinstance(sm.get("lines"), list) else []
            locations.append(
                {
                    "file": _relativize(sm.get("filename_relative") or sm.get("filename_absolute"), path_root),
                    "line": _as_int(lines[0]) if lines else 0,
                }
            )
        findings.append(
            {
                "check": str(d.get("check", ""))[:120],
                "impact": str(d.get("impact", ""))[:16],
                "confidence": str(d.get("confidence", ""))[:16],
                "description": str(d.get("description", ""))[:600],
                "locations": locations,
            }
        )
    return {
        "findings": findings,
        "total_results": len(detectors),
        "truncated": len(detectors) > max_findings,
        "success": bool(data.get("success")),
        "tool_error": (str(data.get("error"))[:1000] if data.get("error") else None),
    }


def bound_json_payload(payload: dict[str, Any], max_bytes: int, *, list_key: str = "findings") -> dict[str, Any]:
    """Trim ``payload[list_key]`` from the end until the JSON encoding fits *max_bytes*."""
    items = payload.get(list_key)
    while isinstance(items, list) and items and len(json.dumps(payload, default=str)) > max_bytes:
        if len(items) > 1:
            del items[len(items) // 2 :]
        else:
            items.clear()
        payload["truncated"] = True
    return payload


# ---------------------------------------------------------------------------- hb recon
def normalize_hostname(value: Any) -> str:
    host = str(value or "").strip().lower().rstrip(".")
    if not _HOSTNAME_RE.match(host):
        raise ValueError(f"invalid hostname {str(value)[:120]!r}")
    return host


def _validate_host_or_ip(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return normalize_hostname(host)


def normalize_recon_target(value: Any, *, require_url: bool = False) -> tuple[str, str]:
    """Return ``(tool_argument, scope_url)`` for a host or http(s) URL; refuse flag-like or odd input."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("target must be a non-empty host or URL (<= 2048 chars)")
    if raw.startswith("-") or any(c.isspace() for c in raw) or _FORBIDDEN_TARGET_CHARS & set(raw):
        raise ValueError(f"target {raw[:120]!r} contains forbidden characters")
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"unsupported URL scheme {parsed.scheme!r}")
        if "@" in parsed.netloc or parsed.username or parsed.password:
            raise ValueError("URLs with embedded credentials are refused")
        _validate_host_or_ip(parsed.hostname or "")
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError(f"invalid port: {exc}") from None
        return raw, raw
    if require_url:
        raise ValueError("crawl requires an absolute http(s) URL")
    host = _validate_host_or_ip(raw)
    return host, f"https://{host}/"


@dataclass(slots=True, frozen=True)
class RateArgs:
    rate_limit_minute: int
    delay_ms: int
    delay_s: int


def recon_rate_args(eff_rps: float) -> RateArgs:
    """Per-minute cap for ProjectDiscovery tools.

    ``-rl`` is an integer per-second cap where ``0`` means unlimited and ``1``
    already exceeds 0.8 RPS, so the per-minute ``-rlm`` is used instead, with a
    per-request delay to keep the minute budget from being spent in a burst.
    """
    rps = max(0.01, float(eff_rps))
    return RateArgs(
        rate_limit_minute=max(1, int(rps * 60)),
        delay_ms=max(1, math.ceil(1000.0 / rps)),
        delay_s=max(1, math.ceil(1.0 / rps)),
    )


def sanitize_recon_headers(headers: dict[str, Any], user_agent: str) -> list[tuple[str, str]]:
    merged = {str(k): str(v) for k, v in (headers or {}).items()}
    if not any(k.lower() == "user-agent" for k in merged):
        merged["User-Agent"] = user_agent
    out: list[tuple[str, str]] = []
    for k, v in merged.items():
        if _HEADER_NAME_RE.match(k) and "\r" not in v and "\n" not in v and len(v) <= 1024:
            out.append((k, v))
    return out


def _header_args(headers: Iterable[tuple[str, str]]) -> list[str]:
    out: list[str] = []
    for k, v in headers:
        out += ["-H", f"{k}: {v}"]
    return out


def glob_to_re2(pattern: str) -> str:
    """Translate a scope ``blocked_paths`` glob into an RE2 regex for katana ``-cos``."""
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        elif ch.isalnum() or ch in "/_":
            out.append(ch)
        else:
            out.append("\\" + ch)
    return "".join(out)


def build_subfinder_argv(cfg: HackbotConfig, domain: str, *, provider_config: str | None = None) -> list[str]:
    # Passive sources only: never -active / -nW resolution, never -all.
    argv = [
        cfg.subfinder_bin,
        "-d",
        domain,
        "-oJ",
        "-silent",
        "-nc",
        "-duc",
        "-timeout",
        "30",
        "-max-time",
        str(max(1, cfg.recon_timeout_seconds // 60 - 1)),
    ]
    if provider_config:
        argv += ["-pc", provider_config]
    return argv


def build_gau_argv(cfg: HackbotConfig, domain: str) -> list[str]:
    """Passive historical-URL discovery (gau). Queries archive providers only (0 packets to the target host)."""
    return [
        cfg.gau_bin,
        "--json",
        "--subs",
        "--threads",
        "1",
        "--timeout",
        "30",
        "--providers",
        "wayback,commoncrawl,otx",
        domain,
    ]


def build_pd_httpx_argv(
    cfg: HackbotConfig,
    targets: list[str],
    rate: RateArgs,
    headers: list[tuple[str, str]],
) -> list[str]:
    argv = [
        cfg.pd_httpx_bin,
        "-json",
        "-silent",
        "-nc",
        "-duc",
        "-no-stdin",
        "-sc",
        "-title",
        "-server",
        "-ct",
        "-location",
        "-follow-host-redirects",
        "-max-redirects",
        "3",
        "-deny",
        ",".join(RECON_DENY_CIDRS),
        "-rlm",
        str(rate.rate_limit_minute),
        "-t",
        "1",
        "-delay",
        f"{rate.delay_ms}ms",
        "-timeout",
        "10",
        "-retries",
        "0",
        "-random-agent=false",
        *_header_args(headers),
    ]
    for t in targets:
        argv += ["-u", t]
    return argv


def build_katana_argv(
    cfg: HackbotConfig,
    url: str,
    depth: int,
    rate: RateArgs,
    headers: list[tuple[str, str]],
    *,
    blocked_paths: Iterable[str] = (),
    excluded: Iterable[str] = (),
    crawl_seconds: int,
) -> list[str]:
    # Standard (non-headless) engine only. Redirects are not followed (-dr); Location
    # targets are re-queued through katana's fqdn scope instead of being chased cross-host.
    argv = [
        cfg.katana_bin,
        "-u",
        url,
        "-d",
        str(depth),
        "-jsonl",
        "-silent",
        "-nc",
        "-duc",
        "-or",
        "-ob",
        "-fs",
        "fqdn",
        "-dr",
        "-e",
        ",".join(("private-ips", *RECON_DENY_CIDRS)),
        "-rlm",
        str(rate.rate_limit_minute),
        "-c",
        "1",
        "-p",
        "1",
        "-rd",
        str(rate.delay_s),
        "-timeout",
        "10",
        "-ct",
        f"{max(10, crawl_seconds)}s",
        "-mrs",
        str(2 * 1024 * 1024),
        *_header_args(headers),
    ]
    for bp in blocked_paths:
        argv += ["-cos", glob_to_re2(bp)]
    for ex in excluded:
        argv += ["-cos", exclude_to_re2(ex)]
    return argv


def exclude_to_re2(entry: str) -> str:
    """A scope exclusion as katana's out-of-scope regex: a host glob (any scheme and path), or a URL glob."""
    e = entry.strip()
    if "://" in e:
        return "^" + glob_to_re2(e).lstrip("^")
    host = glob_to_re2(e.split("/", 1)[0].lower()).lstrip("^").rstrip("$")
    return f"^[a-z]+://{host}(:[0-9]+)?(/|$)"


def recon_sandbox_env() -> dict[str, str]:
    return {
        "PATH": "/opt/hb-tools/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
    }


def wrap_recon_argv(
    cfg: HackbotConfig,
    tool_argv: list[str],
    *,
    extra_ro_binds: Iterable[tuple[str, str]] = (),
) -> tuple[list[str], dict[str, str]]:
    env = recon_sandbox_env()
    argv = bwrap_base_argv(cfg, share_net=True)
    for src, dst in extra_ro_binds:
        argv += ["--ro-bind", src, dst]
    argv += ["--chdir", "/tmp", *_setenv_args(env), "--", *tool_argv]
    return argv, env


def wrap_offline_argv(
    cfg: HackbotConfig,
    tool_argv: list[str],
    *,
    ro_binds: Iterable[tuple[str, str]] = (),
) -> tuple[list[str], dict[str, str]]:
    """``bwrap --unshare-all`` (no network) for offline decompilers (jsluice/wakaru/ast-grep/wasm-decompile).

    The JS/WASM inputs are bound read-only at their real paths so the tool's file arguments resolve unchanged;
    a hostile bundle cannot reach the network, the Operator's home, or hackbot state (ADR-0011/ADR-0014).
    """
    env = recon_sandbox_env()
    argv = bwrap_base_argv(cfg, share_net=False)
    argv += ["--ro-bind-try", str(cfg.hb_tools_root), "/opt/hb-tools"]
    for src, dst in ro_binds:
        argv += ["--ro-bind-try", src, dst]
    argv += ["--chdir", "/tmp", *_setenv_args(env), "--", *tool_argv]
    return argv, env


def parse_json_line(line: str) -> dict[str, Any] | None:
    try:
        row = json.loads(line)
    except ValueError:
        return None
    return row if isinstance(row, dict) else None
