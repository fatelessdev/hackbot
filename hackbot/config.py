"""Hackbot configuration: defaults <- YAML (~/.config/hackbot/config.yaml) <- environment."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

IS_POSIX = os.name == "posix"

DEFAULT_CONFIG_PATH = Path("~/.config/hackbot/config.yaml").expanduser()
DEFAULT_SOCKET_PATH = "/run/hackbot/hb.sock"
DEFAULT_IPC_PORT = 27690
FALLBACK_IPC_PORT = 27654


def _default_data_dir() -> Path:
    return Path("~/.local/share/hackbot").expanduser()


def _default_ipc_token_path() -> Path:
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            return Path(local) / "Daemon" / "ipc-token"
    return Path("~/.daemon/ipc-token").expanduser()


def _env(name: str) -> str | None:
    val = os.environ.get(name)
    return val if val not in (None, "") else None


def _parse_jitter(value: Any) -> tuple[int, int]:
    if isinstance(value, str):
        parts = [p for p in value.replace("-", ",").split(",") if p.strip()]
        value = [int(p) for p in parts]
    lo, hi = int(value[0]), int(value[1])
    if lo > hi:
        lo, hi = hi, lo
    return (max(0, lo), max(0, hi))


def ensure_private_dir(path: Path, mode: int = 0o700) -> Path:
    """Create *path* (parents included) and enforce *mode* on POSIX."""
    path.mkdir(parents=True, exist_ok=True)
    if IS_POSIX:
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    return path


@dataclass
class HackbotConfig:
    data_dir: Path = field(default_factory=_default_data_dir)
    db_path: Path | None = None
    artifacts_dir: Path | None = None
    socket_path: str = DEFAULT_SOCKET_PATH
    browser_proxy_host: str = "127.0.0.1"
    browser_proxy_port: int = 18940
    ipc_host: str = "127.0.0.1"
    ipc_port: int = DEFAULT_IPC_PORT
    ipc_fallback_port: int = FALLBACK_IPC_PORT
    ipc_token_path: Path = field(default_factory=_default_ipc_token_path)
    huntdeck_url: str = "http://127.0.0.1:8088"
    default_rps: float = 1.5
    jitter_ms: tuple[int, int] = (100, 350)
    default_impersonate: str = "chrome131"
    max_light_io: int = 4
    max_browser: int = 2
    max_heavy_compute: int = 1
    # Test/local override for the SSRF guard. Never enable in production.
    allow_private_targets: bool = False

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser()
        if self.db_path is None:
            self.db_path = self.data_dir / "hunt.sqlite"
        else:
            self.db_path = Path(self.db_path).expanduser()
        if self.artifacts_dir is None:
            self.artifacts_dir = self.data_dir / "artifacts"
        else:
            self.artifacts_dir = Path(self.artifacts_dir).expanduser()
        self.ipc_token_path = Path(self.ipc_token_path).expanduser()
        self.jitter_ms = _parse_jitter(self.jitter_ms)
        self.ipc_port = int(self.ipc_port)
        self.browser_proxy_port = int(self.browser_proxy_port)
        self.default_rps = float(self.default_rps)

    # ------------------------------------------------------------------ io
    def ensure_dirs(self) -> None:
        """Create data/artifact dirs with private permissions (0700 on POSIX)."""
        ensure_private_dir(self.data_dir)
        ensure_private_dir(Path(self.artifacts_dir))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in fields(self):
            v = getattr(self, f.name)
            if isinstance(v, Path):
                v = str(v)
            elif isinstance(v, tuple):
                v = list(v)
            out[f.name] = v
        return out

    @classmethod
    def load(cls, config_path: str | Path | None = None) -> "HackbotConfig":
        """Load defaults, overlay optional YAML, then overlay env vars."""
        values: dict[str, Any] = {}
        path = Path(config_path).expanduser() if config_path else (
            Path(_env("HACKBOT_CONFIG")).expanduser() if _env("HACKBOT_CONFIG") else DEFAULT_CONFIG_PATH
        )
        if path.is_file():
            try:
                import yaml  # type: ignore

                with path.open("r", encoding="utf-8") as fh:
                    loaded = yaml.safe_load(fh) or {}
                if isinstance(loaded, dict):
                    values.update(loaded)
            except Exception as exc:  # pragma: no cover - surfaced to caller
                raise RuntimeError(f"failed to load hackbot config {path}: {exc}") from exc

        env_map: dict[str, tuple[str, Any]] = {
            "HACKBOT_DATA_DIR": ("data_dir", str),
            "HACKBOT_DB_PATH": ("db_path", str),
            "HACKBOT_ARTIFACTS_DIR": ("artifacts_dir", str),
            "HACKBOT_SOCK": ("socket_path", str),
            "HACKBOT_PROXY_HOST": ("browser_proxy_host", str),
            "HACKBOT_PROXY_PORT": ("browser_proxy_port", int),
            "ZERON_IPC_HOST": ("ipc_host", str),
            "ZERON_IPC_PORT": ("ipc_port", int),
            "HACKBOT_IPC_TOKEN_PATH": ("ipc_token_path", str),
            "HACKBOT_HUNTDECK_URL": ("huntdeck_url", str),
            "HACKBOT_DEFAULT_RPS": ("default_rps", float),
            "HACKBOT_JITTER_MS": ("jitter_ms", str),
            "HACKBOT_IMPERSONATE": ("default_impersonate", str),
            "HACKBOT_MAX_LIGHT_IO": ("max_light_io", int),
            "HACKBOT_MAX_BROWSER": ("max_browser", int),
            "HACKBOT_MAX_HEAVY": ("max_heavy_compute", int),
        }
        for env_name, (attr, conv) in env_map.items():
            raw = _env(env_name)
            if raw is not None:
                values[attr] = conv(raw)
        if _env("HACKBOT_ALLOW_PRIVATE_TARGETS") is not None:
            values["allow_private_targets"] = _env("HACKBOT_ALLOW_PRIVATE_TARGETS") in ("1", "true", "yes")

        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in values.items() if k in known})


_CONFIG: HackbotConfig | None = None


def get_config(reload: bool = False) -> HackbotConfig:
    global _CONFIG
    if _CONFIG is None or reload:
        _CONFIG = HackbotConfig.load()
    return _CONFIG
