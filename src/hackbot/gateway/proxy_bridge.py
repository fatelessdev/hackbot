"""In-sandbox loopback TCP-to-AF_UNIX proxy bridge for unshared network namespaces.

Surface-neutral gateway helper: brings up loopback ``lo`` inside an unshared network namespace,
binds ``127.0.0.1`` on an ephemeral (or specified) port, forwards every accepted TCP stream
strictly to a bind-mounted ``AF_UNIX`` proxy socket, exports standard proxy environment variables
(``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY``, ``HB_PROXY_URL``, ``AGENT_BROWSER_PROXY``), and
executes the target command while propagating signals and exit codes.
"""

from __future__ import annotations

import errno
import fcntl
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence

_SIOCGIFFLAGS = 0x8913
_SIOCSIFFLAGS = 0x8914
_IFF_UP = 0x1
_IFF_RUNNING = 0x40
_CHUNK_SIZE = 65536


def bring_up_loopback() -> bool:
    """Bring up the ``lo`` interface inside an unshared network namespace.

    Returns ``True`` if ``lo`` is up (already up or newly brought up), or ``False`` if
    bringing it up failed with an unexpected OS error. ``EPERM``/``EACCES`` is tolerated
    because ``bwrap --unshare-all`` brings up ``lo`` before dropping capabilities.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifreq = struct.pack("16sH14x", b"lo", 0)
        res = fcntl.ioctl(sock.fileno(), _SIOCGIFFLAGS, ifreq)
        flags = struct.unpack("16sH14x", res)[1]
        if flags & _IFF_UP:
            return True
        try:
            fcntl.ioctl(
                sock.fileno(),
                _SIOCSIFFLAGS,
                struct.pack("16sH14x", b"lo", flags | _IFF_UP | _IFF_RUNNING),
            )
            return True
        except PermissionError:
            return bool(flags & _IFF_UP)
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES):
                return bool(flags & _IFF_UP)
            return False
    except OSError:
        return False
    finally:
        sock.close()


def _pipe_half(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(_CHUNK_SIZE)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class TcpToUnixBridge:
    """Lightweight loopback TCP listener forwarding streams strictly to an ``AF_UNIX`` socket."""

    def __init__(self, proxy_socket_path: str, *, host: str = "127.0.0.1", port: int = 0) -> None:
        self.proxy_socket_path = str(proxy_socket_path)
        self.host = host
        self.requested_port = int(port)
        self._srv: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> int:
        bring_up_loopback()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.requested_port))
        srv.listen(128)
        srv.settimeout(0.5)
        self._srv = srv
        self.port = int(srv.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(target=self._accept_loop, name="hb-proxy-bridge", daemon=True)
        self._thread.start()
        return self.port

    def _accept_loop(self) -> None:
        srv = self._srv
        if srv is None:
            return
        while not self._stop.is_set():
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._relay, args=(client,), daemon=True).start()

    def _relay(self, client: socket.socket) -> None:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(self.proxy_socket_path)
        except OSError:
            client.close()
            upstream.close()
            return
        t1 = threading.Thread(target=_pipe_half, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=_pipe_half, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        for s in (client, upstream):
            try:
                s.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def bridge_env_vars(
    local_port: int,
    base_env: Mapping[str, str] | None = None,
    *,
    proxy_auth: str | None = None,
) -> dict[str, str]:
    """Return environment dictionary with standard proxy variables pointing to ``127.0.0.1:<local_port>``."""
    env = dict(base_env if base_env is not None else os.environ)
    auth = proxy_auth if proxy_auth is not None else env.pop("HB_PROXY_AUTH", "")
    url = f"http://{auth}@127.0.0.1:{int(local_port)}" if auth else f"http://127.0.0.1:{int(local_port)}"
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HB_PROXY_URL",
        "AGENT_BROWSER_PROXY",
    ):
        env[key] = url
    return env


def run_command_with_bridge(
    proxy_socket_path: str,
    command: Sequence[str],
    *,
    port: int = 0,
    env: Mapping[str, str] | None = None,
) -> int:
    """Start the loopback TCP-to-UNIX bridge, run ``command`` with proxy env vars, and return its exit code."""
    bridge = TcpToUnixBridge(proxy_socket_path, port=port)
    local_port = bridge.start()
    child_env = bridge_env_vars(local_port, base_env=env)
    proc = subprocess.Popen(list(command), env=child_env)

    def _forward_signal(signum: int, _frame: object) -> None:
        try:
            proc.send_signal(signum)
        except OSError:
            pass

    prev_term = signal.signal(signal.SIGTERM, _forward_signal)
    prev_int = signal.signal(signal.SIGINT, _forward_signal)
    try:
        rc = proc.wait()
        return (128 + abs(rc)) if rc < 0 else rc
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        bridge.stop()


# Self-contained stdlib-only entrypoint executed by ``bwrap_argv`` via
# ``python3 -c BRIDGE_INLINE_SCRIPT <proxy_socket_path> -- <command...>``.
# Requires zero imports from ``hackbot`` so it works with system ``/usr/bin/python3`` inside ``bwrap``.
BRIDGE_INLINE_SCRIPT = (
    "import errno,fcntl,os,signal,socket,struct,subprocess,sys,threading\n"
    "argv=sys.argv[1:]\n"
    "sep=argv.index('--')\n"
    "sock_path=argv[0]\n"
    "cmd=argv[sep+1:]\n"
    "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
    "try:\n"
    " r=fcntl.ioctl(s.fileno(),0x8913,struct.pack('16sH14x',b'lo',0))\n"
    " fl=struct.unpack('16sH14x',r)[1]\n"
    " if not (fl&1):\n"
    "  try: fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sH14x',b'lo',fl|0x41))\n"
    "  except OSError: pass\n"
    "finally:\n"
    " s.close()\n"
    "srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n"
    "srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "srv.bind(('127.0.0.1',0))\n"
    "srv.listen(128)\n"
    "srv.settimeout(0.5)\n"
    "port=srv.getsockname()[1]\n"
    "stop=threading.Event()\n"
    "def pipe(a,b):\n"
    " try:\n"
    "  while True:\n"
    "   d=a.recv(65536)\n"
    "   if not d: break\n"
    "   b.sendall(d)\n"
    " except OSError: pass\n"
    " finally:\n"
    "  try: b.shutdown(socket.SHUT_WR)\n"
    "  except OSError: pass\n"
    "def relay(c):\n"
    " u=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
    " try: u.connect(sock_path)\n"
    " except OSError:\n"
    "  c.close();u.close();return\n"
    " t1=threading.Thread(target=pipe,args=(c,u),daemon=True)\n"
    " t2=threading.Thread(target=pipe,args=(u,c),daemon=True)\n"
    " t1.start();t2.start();t1.join();t2.join()\n"
    " c.close();u.close()\n"
    "def loop():\n"
    " while not stop.is_set():\n"
    "  try: c,_=srv.accept()\n"
    "  except socket.timeout: continue\n"
    "  except OSError: break\n"
    "  threading.Thread(target=relay,args=(c,),daemon=True).start()\n"
    "threading.Thread(target=loop,daemon=True).start()\n"
    "env=dict(os.environ)\n"
    "auth=env.pop('HB_PROXY_AUTH','')\n"
    "url=f'http://{auth}@127.0.0.1:{port}' if auth else f'http://127.0.0.1:{port}'\n"
    "for k in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy','HB_PROXY_URL','AGENT_BROWSER_PROXY'):\n"
    " env[k]=url\n"
    "p=subprocess.Popen(cmd,env=env)\n"
    "def fwd(sig,_f):\n"
    " try: p.send_signal(sig)\n"
    " except OSError: pass\n"
    "signal.signal(signal.SIGTERM,fwd)\n"
    "signal.signal(signal.SIGINT,fwd)\n"
    "rc=p.wait()\n"
    "stop.set()\n"
    "try: srv.close()\n"
    "except OSError: pass\n"
    "sys.exit((128+abs(rc)) if rc<0 else rc)\n"
)
