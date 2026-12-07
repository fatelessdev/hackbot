"""Out-of-band canary allocation & polling (`hb oob new|poll`, implementation.md §3.3).

Host-managed live `interactsh-client` integration:
- One lazy-started `interactsh-client` subprocess per gateway daemon registers a real session domain
  (written via `-ps -psf <var_dir>/oob/payload.txt`) and streams live DNS/HTTP/SMTP interactions as
  JSONL into `<var_dir>/oob/interactions.jsonl`.
- Each `oob_new` allocates a unique DNS sub-label `p<12-hex>.<registered-domain>`, giving unlimited
  independent probes over one daemon while filtering out bare-domain startup DNS noise and matching
  sub-subdomain exfil (`<data>.<canary_host>`).
- Zero fake fallback: if `interactsh-client` is missing, exits, or cannot register, `oob_new`/`oob_poll`
  fail loudly (`ok=False, daemon_alive=False`) instead of returning unregistered `.oast.fun` strings
  or silently reporting `hits: []`.
"""

from __future__ import annotations

import atexit
import contextlib
import json
import os
import secrets
import subprocess
import threading
import time
import weakref
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.util import utc_now_iso

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_PROTOCOLS = ("dns", "http", "https", "smtp", "ldap")
_DEFAULT_START_TIMEOUT_S = 15.0


class OobUnavailableError(RuntimeError):
    """Raised when the host `interactsh-client` daemon cannot be started or registered."""


def oob_dir(config: "HackbotConfig") -> Path:
    return Path(config.var_dir) / "oob"


def oob_interactions_file(config: "HackbotConfig") -> Path:
    return oob_dir(config) / "interactions.jsonl"


def _probe_match_key(canary_host: str) -> str:
    """Return `<sublabel>.<correlation_id>` matching interactsh's `full-id` field."""
    host = canary_host.strip().lower().rstrip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3:
        return f"{parts[0]}.{parts[1]}"
    return host


def _row_matches_probe(row: dict[str, Any], canary_host: str) -> bool:
    """Match an interactsh JSONL row strictly to *canary_host* (and `<exfil>.<canary_host>`)."""
    host = canary_host.strip().lower().rstrip(".")
    if not host:
        return False
    key = _probe_match_key(host)
    full_id = str(row.get("full-id") or row.get("full_id") or "").strip().lower().rstrip(".")
    if full_id:
        return (
            full_id == key
            or full_id.endswith("." + key)
            or full_id == host
            or full_id.endswith("." + host)
        )
    raw = str(row.get("raw-request") or row.get("raw") or row.get("request") or "").lower()
    return host in raw or (bool(key) and key in raw)


class InteractshManager:
    """Lifecycle manager for the host-side `interactsh-client` subprocess."""

    def __init__(self, config: "HackbotConfig", *, start_timeout_s: float = _DEFAULT_START_TIMEOUT_S) -> None:
        self.config = config
        self.start_timeout_s = float(start_timeout_s)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._stderr_fh: Any = None
        self._base_domain: str = ""
        self._last_error: str = ""
        ref = weakref.ref(self)
        atexit.register(lambda: (mgr := ref()) is not None and mgr.stop())

    @property
    def base_domain(self) -> str:
        return self._base_domain

    @property
    def last_error(self) -> str:
        return self._last_error

    def is_alive(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None and bool(self._base_domain)

    def _stop_unlocked(self) -> None:
        proc = self._proc
        self._proc = None
        self._base_domain = ""
        if proc is not None:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=1.0)
        if self._stderr_fh is not None:
            with contextlib.suppress(Exception):
                self._stderr_fh.close()
            self._stderr_fh = None

    def stop(self) -> None:
        with self._lock:
            self._stop_unlocked()

    def ensure_running(self) -> str:
        """Start `interactsh-client` if needed and return its registered base domain."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is None and self._base_domain:
                return self._base_domain
            self._stop_unlocked()

            bin_path = Path(str(getattr(self.config, "interactsh_bin", "") or "")).expanduser()
            if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
                self._last_error = f"interactsh-client binary missing or not executable: {bin_path}"
                raise OobUnavailableError(self._last_error)

            out_dir = oob_dir(self.config)
            out_dir.mkdir(parents=True, exist_ok=True)
            interactions = oob_interactions_file(self.config)
            payload_file = out_dir / "payload.txt"
            stderr_log = out_dir / "client.stderr.log"
            payload_file.unlink(missing_ok=True)

            cmd = [
                str(bin_path),
                "-json",
                "-o",
                str(interactions),
                "-ps",
                "-psf",
                str(payload_file),
                "-pi",
                "1",
                "-duc",
            ]
            server = str(getattr(self.config, "oob_server", "") or "").strip()
            if server:
                cmd.extend(["-s", server])

            self._stderr_fh = open(stderr_log, "wb")
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=self._stderr_fh,
                    start_new_session=True,
                )
            except OSError as exc:
                self._stop_unlocked()
                self._last_error = f"failed to launch interactsh-client: {exc}"
                raise OobUnavailableError(self._last_error) from exc

            deadline = time.monotonic() + max(1.0, self.start_timeout_s)
            registered = ""
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    break
                if payload_file.is_file():
                    for line in payload_file.read_text(encoding="utf-8", errors="replace").splitlines():
                        cand = line.strip().lower().rstrip(".")
                        if cand and "." in cand and not any(ch.isspace() for ch in cand):
                            registered = cand
                            break
                    if registered:
                        break
                time.sleep(0.1)

            if not registered or self._proc.poll() is not None:
                rc = self._proc.poll() if self._proc is not None else None
                self._stop_unlocked()
                tail = ""
                if stderr_log.is_file():
                    lines = [ln.strip() for ln in stderr_log.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                    tail = " | ".join(lines[-4:])[:300]
                self._last_error = (
                    f"interactsh-client failed to register a live session (rc={rc}"
                    + (f"; {tail}" if tail else "")
                    + ")"
                )
                raise OobUnavailableError(self._last_error)

            self._base_domain = registered
            self._last_error = ""
            return registered

    def allocate_canary(self, label: str = "") -> tuple[str, str]:
        """Return ``(canary_host, sub_label)`` under the live registered interactsh session."""
        del label
        base = self.ensure_running()
        sub = "p" + secrets.token_hex(6)
        return f"{sub}.{base}", sub


def read_interactions(config: "HackbotConfig", probe: Any) -> list[dict[str, Any]]:
    """Read raw interactsh interactions matching *probe* from `<var_dir>/oob/interactions.jsonl`."""
    f = oob_interactions_file(config)
    if not f.is_file():
        return []
    canary_host = str(probe["canary_host"] or "")
    rows: list[dict[str, Any]] = []
    for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and _row_matches_probe(row, canary_host):
            rows.append(row)
    return rows


def _normalize_hit(row: dict[str, Any]) -> dict[str, str]:
    proto = str(row.get("protocol") or row.get("proto") or "dns").strip().lower()
    if proto not in _PROTOCOLS:
        proto = "dns"
    remote = str(row.get("remote-address") or row.get("remote_addr") or row.get("remote_ip") or row.get("source-ip") or "")
    raw = row.get("raw-request") or row.get("raw") or row.get("request") or row.get("raw_request") or ""
    if not isinstance(raw, str):
        raw = json.dumps(raw, ensure_ascii=True, default=str)
    return {"protocol": proto, "remote_ip": remote.split("%", 1)[0][:200], "raw_request": raw[:8000]}


def handle_oob_op(
    store: "HuntStore",
    config: "HackbotConfig",
    run: dict[str, Any],
    op: str,
    payload: dict[str, Any],
    *,
    manager: InteractshManager | None = None,
) -> dict[str, Any]:
    target_id = str(run["target_id"])
    mgr = manager if manager is not None else InteractshManager(config)

    if op == "oob_new":
        label = str(payload.get("label") or "")
        try:
            canary_host, _sub = mgr.allocate_canary(label)
        except OobUnavailableError as exc:
            store.append_event("oob_error", {"target_id": target_id, "op": "oob_new", "error": str(exc)})
            return {"ok": False, "error": f"oob_daemon_unavailable: {exc}", "daemon_alive": False}
        probe_id = store.add_oob_probe(target_id=target_id, run_id=str(run["run_id"]), label=label, canary_host=canary_host)
        store.append_event("oob_new", {"target_id": target_id, "probe_id": probe_id, "canary_host": canary_host})
        return {
            "ok": True,
            "daemon_alive": True,
            "oob_server": mgr.base_domain,
            "probe_id": probe_id,
            "canary_host": canary_host,
            "canary_url": f"http://{canary_host}",
            "canary_https_url": f"https://{canary_host}",
            "hint": (
                f"Host interactsh-client is live and registered. Embed {canary_host} (or http://{canary_host} / "
                f"https://{canary_host}) in target inputs only — never probe the canary yourself or bypass the proxy "
                f"(no direct curl, unsetting proxy env, or direct socket/TLS tools) — then run: hb oob poll {probe_id}"
            ),
        }

    if op == "oob_list":
        rows = list(store.list_oob_probes(target_id))
        items = []
        for pr in rows:
            pid = str(pr["probe_id"])
            host = str(pr["canary_host"])
            items.append(
                {
                    "probe_id": pid,
                    "label": str(pr["label"] or ""),
                    "canary_host": host,
                    "canary_url": f"http://{host}",
                    "canary_https_url": f"https://{host}",
                    "created_at": str(pr["created_at"]),
                    "hit_count": len(store.list_oob_hits(probe_id=pid)),
                }
            )
        return {
            "ok": True,
            "daemon_alive": mgr.is_alive(),
            "oob_server": mgr.base_domain,
            "probes": items,
        }

    # oob_poll (supports optional wait_seconds <= 60s for async SSRF/webhook callbacks)
    probe_id = payload.get("probe_id")
    wait_seconds = max(0.0, min(float(payload.get("wait_seconds") or 0.0), 60.0))
    if probe_id:
        probe = store.get_oob_probe(str(probe_id))
        probes = [probe] if probe is not None and str(probe["target_id"]) == target_id else []
        if not probes:
            return {"ok": False, "error": f"oob probe {probe_id!r} not found for this target"}
    else:
        probes = list(store.list_oob_probes(target_id))

    deadline = time.monotonic() + wait_seconds
    all_hits: list[dict[str, Any]] = []
    new_count = 0
    while True:
        all_hits = []
        new_count = 0
        for probe in probes:
            pid = str(probe["probe_id"])
            existing = store.list_oob_hits(probe_id=pid)
            seen = {(str(h["protocol"]), str(h["remote_ip"]), str(h["raw_request"])) for h in existing}
            for raw in read_interactions(config, probe):
                hit = _normalize_hit(raw)
                key = (hit["protocol"], hit["remote_ip"], hit["raw_request"])
                if key in seen:
                    continue
                seen.add(key)
                hit_id = store.add_oob_hit(
                    probe_id=pid,
                    target_id=target_id,
                    protocol=hit["protocol"],
                    remote_ip=hit["remote_ip"],
                    raw_request=hit["raw_request"],
                )
                new_count += 1
                all_hits.append({"hit_id": hit_id, "probe_id": pid, "canary_host": str(probe["canary_host"]), **hit})
            for h in existing:
                all_hits.append(
                    {
                        "hit_id": str(h["hit_id"]),
                        "probe_id": pid,
                        "canary_host": str(probe["canary_host"]),
                        "protocol": str(h["protocol"]),
                        "remote_ip": str(h["remote_ip"]),
                        "raw_request": str(h["raw_request"])[:2000],
                    }
                )
        if new_count > 0 or time.monotonic() >= deadline or not probes:
            break
        time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
    if new_count:
        store.append_event("oob_hits", {"target_id": target_id, "new": new_count})

    daemon_alive = mgr.is_alive()
    if probes and not daemon_alive:
        return {
            "ok": False,
            "error": (
                "oob_daemon_not_running: host interactsh-client is not active"
                + (f" ({mgr.last_error})" if mgr.last_error else "")
                + "; allocate a fresh probe via `hb oob new` to restart the listener"
            ),
            "daemon_alive": False,
            "last_poll_at": utc_now_iso(),
            "hits": all_hits,
            "new": new_count,
            "probes_polled": len(probes),
        }
    return {
        "ok": True,
        "daemon_alive": daemon_alive,
        "oob_server": mgr.base_domain,
        "last_poll_at": utc_now_iso(),
        "hits": all_hits,
        "new": new_count,
        "probes_polled": len(probes),
    }
