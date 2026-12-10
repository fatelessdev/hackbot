"""Out-of-band canary allocation & polling (`hb oob new|poll`, implementation.md §3.3).

Host-managed live `interactsh-client` integration:
- One lazy-started `interactsh-client` subprocess per gateway daemon registers a real session domain
  (written via `-ps -psf <var_dir>/oob/payload-<session_id>.txt`) and streams live DNS/HTTP/SMTP
  interactions as JSONL into a per-session rotated file `<var_dir>/oob/interactions-<session_id>.jsonl`.
- Each `oob_new` allocates a unique DNS sub-label `p<12-hex>.<registered-domain>`, giving unlimited
  independent probes over one daemon while filtering out bare-domain startup DNS noise and matching
  sub-subdomain exfil (`<data>.<canary_host>`) strictly on DNS label boundaries via `full-id`.
- Zero fake fallback on `oob_new`: if `interactsh-client` is missing, exits, or cannot register,
  `oob_new` fails loudly (`ok=False, daemon_alive=False`). On `oob_poll`, persisted SQLite hits (or
  offline review roles `verifier`/`final_gate`/`jury`) return `ok=True, daemon_alive=False,
  source="store_cache"` even after daemon shutdown, while an active hunter polling a dead daemon with
  zero stored hits still fails loudly (`ok=False`).
"""

from __future__ import annotations

import atexit
import contextlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import weakref
from datetime import timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.redact import redact_body_text
from hackbot.core.util import new_ulid, parse_iso_ts, utc_now_iso

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_PROTOCOLS = ("dns", "http", "https", "smtp", "ldap")
_DEFAULT_START_TIMEOUT_S = 15.0
_OFFLINE_REVIEW_ROLES = frozenset({"verifier", "final_gate", "jury"})
_FRAC_SEC_RE = re.compile(r"(\.\d{6})\d+")
_RFC1918_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_RFC6598_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_RFC4193_ULA = ipaddress.ip_network("fc00::/7")


class OobUnavailableError(RuntimeError):
    """Raised when the host `interactsh-client` daemon cannot be started or registered."""


def oob_dir(config: "HackbotConfig") -> Path:
    return Path(config.var_dir) / "oob"


def oob_interactions_file(config: "HackbotConfig", session_id: str | None = None) -> Path:
    if session_id:
        return oob_dir(config) / f"interactions-{session_id}.jsonl"
    return oob_dir(config) / "interactions.jsonl"


def _probe_match_key(canary_host: str) -> str:
    """Return `<sublabel>.<correlation_id>` matching interactsh's `full-id` field."""
    host = canary_host.strip().lower().rstrip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3:
        return f"{parts[0]}.{parts[1]}"
    return host


def _row_matches_probe(row: dict[str, Any], canary_host: str) -> bool:
    """Match an interactsh JSONL row strictly to *canary_host* (and `<exfil>.<canary_host>`)
    using DNS label boundaries on `full-id` only (no raw substring fallback)."""
    host = canary_host.strip().lower().rstrip(".")
    if not host or any(ch.isspace() for ch in host) or host.startswith(".") or ".." in host:
        return False
    key = _probe_match_key(host)
    full_id = str(row.get("full-id") or row.get("full_id") or "").strip().lower().rstrip(".")
    if not full_id or any(ch.isspace() for ch in full_id) or full_id.startswith(".") or ".." in full_id:
        return False
    return (
        full_id == key
        or full_id.endswith("." + key)
        or full_id == host
        or full_id.endswith("." + host)
    )


def _extract_ip(remote_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an interactsh `remote-address` (IPv4/IPv6, optional port or zone ID) into an IP object."""
    raw = str(remote_ip or "").strip()
    if not raw:
        return None
    raw = raw.split("%", 1)[0].strip()
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return None
        raw = raw[1:end]
    else:
        try:
            ip = ipaddress.ip_address(raw)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                return ip.ipv4_mapped
            return ip
        except ValueError:
            if raw.count(":") == 1:
                raw = raw.rsplit(":", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _local_host_egress_ips(config: "HackbotConfig | None" = None) -> set[str]:
    """Collect host interface IPs and any configured `HACKBOT_HOST_EGRESS_IPS` without outbound calls."""
    ips: set[str] = set()
    env_raw = os.environ.get("HACKBOT_HOST_EGRESS_IPS", "")
    cfg_raw = getattr(config, "oob_host_egress_ips", ()) if config is not None else ()
    raw_items: list[str] = [p.strip() for p in env_raw.split(",") if p.strip()]
    if isinstance(cfg_raw, str):
        raw_items.extend(p.strip() for p in cfg_raw.split(",") if p.strip())
    else:
        raw_items.extend(str(p).strip() for p in (cfg_raw or ()) if str(p).strip())
    for item in raw_items:
        parsed = _extract_ip(item)
        if parsed is not None:
            ips.add(str(parsed))
    with contextlib.suppress(OSError):
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addr = info[4][0]
            parsed = _extract_ip(str(addr))
            if parsed is not None:
                ips.add(str(parsed))
    return ips


def _classify_remote_ip(
    remote_ip: str,
    *,
    allow_local_fixture_scope: bool = False,
    host_egress_ips: set[str] | None = None,
) -> tuple[str, str]:
    """Classify an OOB callback source IP into `(source_status, source_reason)`."""
    if not str(remote_ip or "").strip():
        return "invalid", "missing_remote_ip"
    ip = _extract_ip(remote_ip)
    if ip is None:
        return "invalid", "invalid_remote_ip"
    if allow_local_fixture_scope:
        return "valid", "local_fixture_scope"
    if ip.is_loopback:
        return "invalid", "loopback_ip"
    if ip.is_unspecified:
        return "invalid", "unspecified_ip"
    if ip.is_link_local:
        return "invalid", "link_local_ip"
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in _RFC1918_NETS):
            return "invalid", "rfc1918_private_ip"
        if ip in _RFC6598_CGNAT:
            return "invalid", "cgnat_private_ip"
    elif ip in _RFC4193_ULA:
        return "invalid", "ula_private_ip"
    if ip.is_multicast:
        return "invalid", "multicast_ip"
    if host_egress_ips and str(ip) in host_egress_ips:
        return "invalid", "host_egress_ip"
    return "valid", "external_ip"


def _normalize_interaction_ts(raw: Any) -> str:
    """Normalize an interactsh RFC3339/RFC3339Nano timestamp into a UTC ISO-8601 string."""
    text = str(raw or "").strip()
    if not text:
        return ""
    cleaned = _FRAC_SEC_RE.sub(r"\1", text)
    try:
        dt = parse_iso_ts(cleaned).astimezone(timezone.utc)
    except ValueError:
        return ""
    return dt.isoformat().replace("+00:00", "Z")


def redact_oob_raw_request(raw: str) -> str:
    """Redact credentials, cookies, tokens, and JSON body secrets from raw OOB interaction text."""
    if not raw:
        return ""
    sep = "\r\n\r\n" if "\r\n\r\n" in raw else ("\n\n" if "\n\n" in raw else "")
    if sep:
        head, body = raw.split(sep, 1)
        clean_head = redact_body_text(head) or ""
        clean_body = redact_body_text(body) or ""
        return f"{clean_head}{sep}{clean_body}"
    return redact_body_text(raw) or ""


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
        self._session_id: str = ""
        self._interactions_file: Path | None = None
        ref = weakref.ref(self)
        atexit.register(lambda: (mgr := ref()) is not None and mgr.stop())

    @property
    def base_domain(self) -> str:
        return self._base_domain

    @property
    def last_error(self) -> str:
        return self._last_error

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def interactions_file(self) -> Path | None:
        return self._interactions_file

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
            session_id = new_ulid("sess_")
            interactions = oob_interactions_file(self.config, session_id=session_id)
            payload_file = out_dir / f"payload-{session_id}.txt"
            stderr_log = out_dir / f"client-{session_id}.stderr.log"
            payload_file.unlink(missing_ok=True)
            self._session_id = session_id
            self._interactions_file = interactions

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


def read_interactions(
    config: "HackbotConfig",
    probe: Any,
    *,
    interactions_file: Path | None = None,
) -> list[dict[str, Any]]:
    """Read raw interactsh interactions matching *probe* from rotated `<var_dir>/oob/interactions*.jsonl`."""
    files: list[Path] = []
    if interactions_file is not None:
        if interactions_file.is_file():
            files.append(interactions_file)
    else:
        out_dir = oob_dir(config)
        if out_dir.is_dir():
            files = sorted(
                (p for p in out_dir.glob("interactions*.jsonl") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
            )
    if not files:
        return []
    canary_host = str(probe["canary_host"] or "")
    rows: list[dict[str, Any]] = []
    for f in files:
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


def _normalize_hit(
    row: dict[str, Any],
    *,
    allow_local_fixture_scope: bool = False,
    host_egress_ips: set[str] | None = None,
) -> dict[str, str]:
    proto = str(row.get("protocol") or row.get("proto") or "dns").strip().lower()
    if proto not in _PROTOCOLS:
        proto = "dns"
    remote = str(row.get("remote-address") or row.get("remote_addr") or row.get("remote_ip") or row.get("source-ip") or "")
    clean_remote = remote.split("%", 1)[0][:200]
    raw = row.get("raw-request") or row.get("raw") or row.get("request") or row.get("raw_request") or ""
    if not isinstance(raw, str):
        raw = json.dumps(raw, ensure_ascii=True, default=str)
    redacted_raw = redact_oob_raw_request(raw)[:8000]
    interaction_at = _normalize_interaction_ts(
        row.get("timestamp") or row.get("interaction_at") or row.get("interaction-at") or ""
    )
    source_status, source_reason = _classify_remote_ip(
        clean_remote,
        allow_local_fixture_scope=allow_local_fixture_scope,
        host_egress_ips=host_egress_ips,
    )
    return {
        "protocol": proto,
        "remote_ip": clean_remote,
        "raw_request": redacted_raw,
        "interaction_at": interaction_at,
        "source_status": source_status,
        "source_reason": source_reason,
    }


def handle_oob_op(
    store: "HuntStore",
    config: "HackbotConfig",
    run: dict[str, Any],
    op: str,
    payload: dict[str, Any],
    *,
    manager: InteractshManager | None = None,
    allow_local_fixture_scope: bool | None = None,
) -> dict[str, Any]:
    target_id = str(run["target_id"])
    role = str(run["role"] or "").strip().lower()
    is_offline_reviewer = role in _OFFLINE_REVIEW_ROLES
    local_fixture = (
        bool(allow_local_fixture_scope)
        if allow_local_fixture_scope is not None
        else bool(getattr(config, "allow_local_fixture_scope", False))
    )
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

    host_egress = _local_host_egress_ips(config)
    deadline = time.monotonic() + wait_seconds
    all_hits: list[dict[str, Any]] = []
    new_count = 0
    while True:
        all_hits = []
        new_count = 0
        for probe in probes:
            pid = str(probe["probe_id"])
            existing = store.list_oob_hits(probe_id=pid)
            seen = {
                (
                    str(h["protocol"]),
                    str(h["remote_ip"]),
                    str(h["raw_request"]),
                    str(h["interaction_at"] if "interaction_at" in h.keys() else ""),
                )
                for h in existing
            }
            for raw in read_interactions(config, probe, interactions_file=mgr.interactions_file):
                hit = _normalize_hit(
                    raw,
                    allow_local_fixture_scope=local_fixture,
                    host_egress_ips=host_egress,
                )
                key = (hit["protocol"], hit["remote_ip"], hit["raw_request"], hit["interaction_at"])
                if key in seen:
                    continue
                seen.add(key)
                rec_ts = utc_now_iso()
                hit_id = store.add_oob_hit(
                    probe_id=pid,
                    target_id=target_id,
                    protocol=hit["protocol"],
                    remote_ip=hit["remote_ip"],
                    raw_request=hit["raw_request"],
                    interaction_at=hit["interaction_at"],
                    source_status=hit["source_status"],
                    source_reason=hit["source_reason"],
                    received_at=rec_ts,
                )
                new_count += 1
                all_hits.append(
                    {
                        "hit_id": hit_id,
                        "probe_id": pid,
                        "canary_host": str(probe["canary_host"]),
                        "protocol": hit["protocol"],
                        "remote_ip": hit["remote_ip"],
                        "raw_request": hit["raw_request"][:2000],
                        "interaction_at": hit["interaction_at"] or rec_ts,
                        "received_at": rec_ts,
                        "source_status": hit["source_status"],
                        "source_reason": hit["source_reason"],
                    }
                )
            for h in existing:
                rec_ts = str(h["received_at"])
                inter_ts = str(h["interaction_at"] if "interaction_at" in h.keys() else "") or rec_ts
                all_hits.append(
                    {
                        "hit_id": str(h["hit_id"]),
                        "probe_id": pid,
                        "canary_host": str(probe["canary_host"]),
                        "protocol": str(h["protocol"]),
                        "remote_ip": str(h["remote_ip"]),
                        "raw_request": redact_oob_raw_request(str(h["raw_request"]))[:2000],
                        "interaction_at": inter_ts,
                        "received_at": rec_ts,
                        "source_status": str(h["source_status"] if "source_status" in h.keys() else "valid"),
                        "source_reason": str(h["source_reason"] if "source_reason" in h.keys() else ""),
                    }
                )
        if new_count > 0 or time.monotonic() >= deadline or not probes or not mgr.is_alive():
            break
        time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
    if new_count:
        store.append_event("oob_hits", {"target_id": target_id, "new": new_count})

    daemon_alive = mgr.is_alive()
    if not daemon_alive:
        if all_hits or is_offline_reviewer or not probes:
            return {
                "ok": True,
                "daemon_alive": False,
                "source": "store_cache",
                "oob_server": mgr.base_domain,
                "last_poll_at": utc_now_iso(),
                "hits": all_hits,
                "new": new_count,
                "probes_polled": len(probes),
            }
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
        "daemon_alive": True,
        "source": "live",
        "oob_server": mgr.base_domain,
        "last_poll_at": utc_now_iso(),
        "hits": all_hits,
        "new": new_count,
        "probes_polled": len(probes),
    }
