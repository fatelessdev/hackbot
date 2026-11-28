"""`hb` client rides out a gateway bounce at connect time (the incident: the shared gateway was stopped
mid-run, so every later op got ECONNREFUSED and proven findings could not be filed).

External check for the reconnect fix: a socket that is missing, or present-but-refusing, then comes back
must connect within the retry window; a socket that never returns must fail cleanly (no hang)."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest

from hackbot.cli import HbClient, HbError

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX requires POSIX")


def _serve_after(path: Path, delay: float, stop: threading.Event) -> threading.Thread:
    """Start an accepting AF_UNIX listener at *path* after *delay* seconds; accept until *stop*."""

    def run() -> None:
        time.sleep(delay)
        if path.exists():
            path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(path))
        srv.listen(8)
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            conn.close()
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def test_connect_rides_out_a_late_socket(tmp_path: Path) -> None:
    path = tmp_path / "hb.sock"  # does not exist yet, mirrors the unlink during a restart
    stop = threading.Event()
    server = _serve_after(path, delay=0.5, stop=stop)
    client = HbClient(socket_path=path, cap_token="t")
    client.connect_retry_s = 5.0
    t0 = time.monotonic()
    conn = client.connect()  # must wait for the listener to appear, not fail immediately
    conn.sock.close()
    assert time.monotonic() - t0 >= 0.4
    stop.set()
    server.join(timeout=2)


def test_connect_rides_out_a_refusing_socket(tmp_path: Path) -> None:
    path = tmp_path / "hb.sock"
    # Leave a stale socket file with no listener -> connect() raises ConnectionRefusedError until the real
    # listener replaces it. This is the exact shape of a gateway that died leaving its socket inode behind.
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # file remains, nothing accepts
    assert path.exists()
    stop = threading.Event()
    server = _serve_after(path, delay=0.5, stop=stop)
    client = HbClient(socket_path=path, cap_token="t")
    client.connect_retry_s = 5.0
    conn = client.connect()
    conn.sock.close()
    stop.set()
    server.join(timeout=2)


def test_connect_gives_up_cleanly_when_gateway_never_returns(tmp_path: Path) -> None:
    path = tmp_path / "hb.sock"  # never created
    client = HbClient(socket_path=path, cap_token="t")
    client.connect_retry_s = 0.3
    t0 = time.monotonic()
    with pytest.raises(HbError):
        client.connect()
    assert time.monotonic() - t0 < 3.0  # bounded, no hang
