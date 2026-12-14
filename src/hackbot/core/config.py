"""Runtime configuration, paths, rate limits, and uniform Droid tool policy for Hackbot v8."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BASE_CLI_TOOLS: tuple[str, ...] = (
    "read-cli",
    "edit-cli",
    "create-cli",
    "apply-patch-cli",
    "grep_tool_cli",
    "glob-search-cli",
    "ls-cli",
    "execute-cli",
    "script-cli",
    "wait-for-script-cli",
    "skill",
    "todo_write",
    "structured-output-cli",
    "tool-search-cli",
    "web_search",
)

EXCLUDED_TOOLS: tuple[str, ...] = ("fetch-url",)

SUBAGENT_TOOLS: tuple[str, ...] = (
    "task-cli",
    "task-output-cli",
    "task-stop-cli",
)

WORKSTREAM_LEAD_TOOLS: tuple[str, ...] = (
    "spawn-agent",
    "send-message",
    "list-agents",
    "interrupt-agent",
    "archive-agent",
    "rename-agent",
)

WORKSTREAM_CHILD_TOOLS: tuple[str, ...] = ("send-message",)

HACKBOT_SANDBOX_PROFILE = "hackbot-airgap"
HACKBOT_WORKSTREAM_PROFILE = "hackbot-hq"
DEFAULT_DROID_HARNESS = "acp.daemon-droid"
# The database and the spec say ``agy``; Daemon's id for the same agent, and the effort it takes apart from the model.
DAEMON_HARNESS = {"agy": "antigravity"}
EFFORTS = ("minimal", "low", "medium", "high", "xhigh", "max")


def daemon_route(harness: str, model: str, effort: str | None = None) -> tuple[str, str, str | None]:
    """``("agy", "gemini-4-neon-xhigh")`` as Daemon takes it: ``("antigravity", "gemini-4-neon", "xhigh")``."""
    name = DAEMON_HARNESS.get(harness)
    if name is None:
        return harness, model, effort
    base, _, tail = model.rpartition("-")
    return (name, base, tail) if tail in EFFORTS else (name, model, effort)
HACKBOT_HQ_SECTION = "Hackbot HQ"
MAX_REPLAYS_PER_DOCKET = 5

HB_CACHE_ROOT = "/opt/hb-cache"
HB_TOOLS_BIN = "/opt/hb-tools/bin"

# Named offline semgrep rule packs -> directories relative to semgrep_rules_dir.
# Only these names are accepted by `hb static semgrep --ruleset`.
SEMGREP_RULESETS: dict[str, tuple[str, ...]] = {
    "default": ("python", "javascript", "typescript", "go", "java", "rust", "generic/secrets"),
    "python": ("python",),
    "javascript": ("javascript",),
    "typescript": ("typescript",),
    "go": ("go",),
    "java": ("java",),
    "rust": ("rust",),
    "c": ("c",),
    "php": ("php",),
    "ruby": ("ruby",),
    "solidity": ("solidity",),
    "secrets": ("generic/secrets",),
}


def restrict_tool_ids_for(
    role: str = "agent",
    *,
    allow_subagents: bool = False,
    allow_live_web_tools: bool = True,
) -> list[str]:
    """Return a uniform, non-crippling Droid tool allowlist (CLI-only `hb` via `Execute`/`Script`).

    Every Hackbot role receives the full standard file/search/shell/script/structured-output toolset
    (never stripping `execute-cli`, `create-cli`, `edit-cli`, `grep_tool_cli`, etc. per role).
    `hackbot-airgap` keeps out only host-escaping/interactive tools (`ask-user`, `fetch-url`,
    `search_sessions_cli`, `automation-*`, MCP), while `bwrap` (`allowNetwork=False`) physically
    enforces offline roles. `web_search` is omitted for offline roles.
    """
    offline = role in ("scout_lead", "scout_sub", "final_gate") or not allow_live_web_tools
    tools = list(BASE_CLI_TOOLS)
    if offline:
        tools = [t for t in tools if t != "web_search"]
    if allow_subagents:
        for t in SUBAGENT_TOOLS:
            if t not in tools:
                tools.append(t)
    if role == "workstream_lead":
        for t in WORKSTREAM_LEAD_TOOLS:
            if t not in tools:
                tools.append(t)
    elif role == "workstream_child":
        for t in WORKSTREAM_CHILD_TOOLS:
            if t not in tools:
                tools.append(t)
    return [t for t in tools if t not in EXCLUDED_TOOLS]


DAEMON_ENGINE_PORT = 27690
DEFAULT_GATEWAY_SOCKET_PATH = "/run/hackbot/hb.sock"


def resolve_gateway_socket_path(
    explicit: str | Path | None = None,
    *,
    default: str | Path | None = None,
) -> Path:
    """Resolve the canonical gateway AF_UNIX socket path (`HB_SOCKET` -> default -> `/run/hackbot/hb.sock`)."""
    if explicit:
        return Path(explicit)
    env_val = (os.environ.get("HB_SOCKET") or "").strip()
    if env_val:
        return Path(env_val)
    return Path(default) if default else Path(DEFAULT_GATEWAY_SOCKET_PATH)


def _daemon_data_dir() -> Path:
    """Daemon engine data dir as daemon-v2 ``apps/zgx/src/daemon_identity.rs`` resolves it."""
    explicit = os.environ.get("ZERON_DATA_DIR")
    if explicit:
        return Path(explicit)
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(local) / "Daemon"
    return Path.home() / ".daemon"


def _daemon_ipc_port() -> int:
    raw = os.environ.get("ZERON_IPC_PORT")
    try:
        return int(raw) if raw else DAEMON_ENGINE_PORT
    except ValueError:
        return DAEMON_ENGINE_PORT


def _role_from_env(role: str, default: tuple[str, str]) -> tuple[str, str]:
    """`HACKBOT_<ROLE>="harness|model"` replaces a role's default."""
    parts = [p.strip() for p in os.environ.get(f"HACKBOT_{role}", "").split("|")]
    return (parts[0], parts[1]) if len(parts) == 2 and all(parts) else default


TEST_FLASH_MODEL: tuple[str, str] = (DEFAULT_DROID_HARNESS, "custom:opencode-go-deepseek-v4.1-flash")
TEST_CROSS_MODEL: tuple[str, str] = (DEFAULT_DROID_HARNESS, "custom:claude-plan-haiku-5-5")
PROD_OPUS_MODEL: tuple[str, str] = (DEFAULT_DROID_HARNESS, "custom:claude-plan-opus-4-8")
PROD_GLM_MODEL: tuple[str, str] = (DEFAULT_DROID_HARNESS, "custom:opencode-go-glm-5.3")

_MODEL_FAMILY_RULES: tuple[tuple[str, str], ...] = (
    ("claude", "anthropic"),
    ("opus", "anthropic"),
    ("sonnet", "anthropic"),
    ("haiku", "anthropic"),
    ("gemini", "google"),
    ("neon", "google"),
    ("glm", "zhipu"),
    ("deepseek", "deepseek"),
    ("gpt", "openai"),
    ("muse", "muse"),
    ("mimo", "xiaomi"),
)


# OpenAI reasoning models are bare `o1`/`o3` tokens; a substring test would also match e.g. `mimo1`.
_OPENAI_O_SERIES_RE = re.compile(r"(?<![a-z0-9])o[13](?![a-z0-9])")


def infer_model_family(model_id: str, *, fallback_to_id: bool = False) -> str:
    """Classify a model ID into its provider family."""
    low = model_id.strip().lower()
    for needle, family in _MODEL_FAMILY_RULES:
        if needle in low:
            return family
    if _OPENAI_O_SERIES_RE.search(low):
        return "openai"
    return (low or "unknown") if fallback_to_id else "unknown"


def prod_models_enabled() -> bool:
    """Return True when `HACKBOT_PROD_MODELS=1` unlocks production model defaults."""
    return os.environ.get("HACKBOT_PROD_MODELS", "0").strip() == "1"


def _default_relay_fallback_models() -> tuple[tuple[str, str], ...]:
    return (
        TEST_FLASH_MODEL,
        PROD_OPUS_MODEL if prod_models_enabled() else TEST_CROSS_MODEL,
        PROD_GLM_MODEL,
    )
DEFAULT_WEB_VARIANT: str = "var-04-solo"
WEB_VARIANT_ALIASES: dict[str, str] = {
    "solo": "var-04-solo",
    "var-04": "var-04-solo",
    "var-04-solo": "var-04-solo",
    "relay": "var-08-relay",
    "var-08": "var-08-relay",
    "var-08-relay": "var-08-relay",
    "template-1": "template-1",
    "template1": "template-1",
    "staged": "template-1",
}
WEB_VARIANT_METADATA: dict[str, dict[str, Any]] = {
    "var-04-solo": {
        "label": "Solo",
        "description": "Single unbroken CodeMode hunter with 0-token Step 0 and detached final_gate.",
        "web_deep_script_mode": True,
    },
    "var-08-relay": {
        "label": "Cross-Model Relay",
        "description": "Multi-wave cross-model hunter with unanchored handoffs and detached final_gate.",
        "web_deep_script_mode": True,
    },
    "template-1": {
        "label": "Staged (Template 1)",
        "description": "Classic staged pipeline: cartographer -> web_broad + web_deep -> verifier -> chainer -> final_gate.",
        "web_deep_script_mode": False,
    },
}


def normalize_web_variant(raw: str | None) -> str:
    """Resolve canonical web variant name or alias; fail loud on unknown variants."""
    key = str(raw or "").strip().lower()
    if not key:
        return DEFAULT_WEB_VARIANT
    canonical = WEB_VARIANT_ALIASES.get(key)
    if canonical is None:
        valid = ", ".join(sorted(set(WEB_VARIANT_ALIASES.values())))
        raise ValueError(f"unknown web variant {raw!r} (expected one of: {valid}, or aliases solo, relay)")
    return canonical


def web_variant_label(name: str | None) -> str:
    """Return human-readable label for a web variant name or alias."""
    canonical = normalize_web_variant(name)
    return str(WEB_VARIANT_METADATA[canonical]["label"])


def web_variant_aliases(canonical: str) -> list[str]:
    """Return sorted non-canonical aliases for a canonical web variant name."""
    norm = normalize_web_variant(canonical)
    return sorted(alias for alias, target in WEB_VARIANT_ALIASES.items() if target == norm and alias != norm)


def _read_hq_default_web_variant(cfg: Any | None) -> str | None:
    """Read explicit `default_web_variant` from `<var_dir>/hq.json` if present and valid."""
    if cfg is None:
        return None
    var_dir = getattr(cfg, "var_dir", None)
    if not var_dir:
        return None
    path = Path(var_dir) / "hq.json"
    if not path.is_file():
        return None
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(saved, dict):
        return None
    raw = saved.get("default_web_variant")
    if isinstance(raw, str) and raw.strip():
        try:
            return normalize_web_variant(raw)
        except ValueError:
            return None
    return None


def resolve_target_web_variant(target: Any | None, cfg: Any | None = None) -> str:
    """Single-source per-target web variant resolver.

    Precedence:
      1. `target["web_variant"]` (or `target.web_variant`) if non-empty
      2. `default_web_variant` in `<cfg.var_dir>/hq.json` if explicitly set
      3. `cfg.web_variant` if provided
      4. `DEFAULT_WEB_VARIANT`
    """
    raw_target_variant: Any = None
    if target is not None:
        if isinstance(target, dict):
            raw_target_variant = target.get("web_variant")
        else:
            try:
                raw_target_variant = target["web_variant"]
            except (KeyError, IndexError, TypeError):
                raw_target_variant = getattr(target, "web_variant", None)
    if isinstance(raw_target_variant, str) and raw_target_variant.strip():
        return normalize_web_variant(raw_target_variant)

    hq_default = _read_hq_default_web_variant(cfg)
    if hq_default:
        return hq_default

    cfg_variant = getattr(cfg, "web_variant", None) if cfg is not None else None
    if isinstance(cfg_variant, str) and cfg_variant.strip():
        return normalize_web_variant(cfg_variant)

    return DEFAULT_WEB_VARIANT


def _web_role_default(
    role: str,
    prod_default: tuple[str, str],
    *,
    test_default: tuple[str, str] = TEST_FLASH_MODEL,
) -> tuple[str, str]:
    """Testing mode defaults web roles to cheap models until `HACKBOT_PROD_MODELS=1`."""
    return _role_from_env(role, prod_default if prod_models_enabled() else test_default)


@dataclass(slots=True)
class HackbotConfig:
    """Hackbot v8's configuration: host paths, rate limits, each role's model, filing, and the gateway's tools."""

    repo_root: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_REPO_ROOT", str(Path(__file__).resolve().parents[3])))
    )
    gateway_socket_path: Path = field(default_factory=resolve_gateway_socket_path)
    data_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_DATA_DIR", str(Path.home() / ".local" / "share" / "hackbot")))
    )
    var_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_VAR_DIR", str(Path.home() / "hackbot" / "var")))
    )
    work_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_WORK_DIR", str(Path.home() / "hackbot" / "work")))
    )
    # Droid's transcripts (`<cwd-slug>/<session>.jsonl`): the coverage hook reads the scout's reads from them.
    droid_sessions_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_DROID_SESSIONS_DIR", str(Path.home() / ".factory" / "sessions")))
    )
    # A scout subagent whose transcript changed this recently still counts as working at the lead's stop.
    subagent_quiet_seconds: int = 180
    bounty_chrome_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("HACKBOT_BOUNTY_CHROME_DIR", str(Path.home() / ".local" / "share" / "hackbot" / "bounty-chrome"))
        )
    )
    ipc_token_path: Path = field(
        default_factory=lambda: Path(os.environ.get("ZERON_IPC_TOKEN_PATH") or str(_daemon_data_dir() / "ipc-token"))
    )
    ipc_host: str = "127.0.0.1"
    ipc_port: int = field(default_factory=_daemon_ipc_port)

    # Live Stage-0 deterministic collector (enabled by live `hb orchestrator` or HACKBOT_STAGE0_LIVE=1;
    # defaults False for direct HackbotConfig() unit tests so offline tests never hit the network).
    stage0_live_collect: bool = field(default_factory=lambda: os.environ.get("HACKBOT_STAGE0_LIVE", "0") == "1")
    # Local transparent HTTP/HTTPS Scope/Rate/Header/Flow Proxy for native curl/python3/browser web hunting
    # (enabled by live `hb orchestrator` or HACKBOT_WEB_PROXY=1; defaults False for direct unit tests).
    web_proxy_enabled: bool = field(default_factory=lambda: os.environ.get("HACKBOT_WEB_PROXY", "0") == "1")
    allow_local_fixture_scope: bool = field(default_factory=lambda: os.environ.get("HACKBOT_ALLOW_LOCAL_SCOPE", "0") == "1")

    # Raw home-ISP network safety limits (no-VPN active ceiling 2.0 RPS/host + 8.0 RPS static/browser assets;
    # vpn_mode=True unlocks up to 10.0 RPS/host when program policy allows)
    vpn_mode: bool = field(default_factory=lambda: os.environ.get("HACKBOT_VPN_MODE", "0") == "1")
    max_rps_per_host: float = 2.0
    max_rps_global: float = 5.0
    max_rps_static_per_host: float = 8.0
    max_rps_vpn_ceiling: float = 10.0
    waf_freeze_seconds: int = field(
        default_factory=lambda: max(1, int(os.environ.get("HACKBOT_WAF_FREEZE_SECONDS", "900")))
    )
    max_auto_signup_accounts: int = 2

    # Script mode is measured on and off in Eval #2 before a default is locked (V6 spec 5.4).
    default_script_mode: str = field(
        default_factory=lambda: "on" if os.environ.get("HACKBOT_SCRIPT_MODE", "off").strip().lower() == "on" else "off"
    )
    allow_subagents_in_scripts: bool = False

    # v7 code roles + v8 web roles (implementation.md §1, §3.7)
    scout_lead: tuple[str, str] = field(default_factory=lambda: _role_from_env("SCOUT_LEAD", (DEFAULT_DROID_HARNESS, "custom:opencode-go-muse-spark-1.3-contributor")))
    scout_sub: tuple[str, str] = field(default_factory=lambda: _role_from_env("SCOUT_SUB", (DEFAULT_DROID_HARNESS, "custom:opencode-go-mimo-v2.6-flash")))
    prover: tuple[str, str] = field(default_factory=lambda: _role_from_env("PROVER", TEST_FLASH_MODEL))
    checker: tuple[str, str] = field(default_factory=lambda: _role_from_env("CHECKER", PROD_OPUS_MODEL))
    tiebreaker: tuple[str, str] = field(default_factory=lambda: _role_from_env("TIEBREAKER", ("agy", "gemini-4-neon-high")))
    cartographer: tuple[str, str] = field(default_factory=lambda: _web_role_default("CARTOGRAPHER", TEST_FLASH_MODEL))
    web_broad: tuple[str, str] = field(default_factory=lambda: _web_role_default("WEB_BROAD", TEST_FLASH_MODEL))
    web_deep: tuple[str, str] = field(default_factory=lambda: _web_role_default("WEB_DEEP", PROD_OPUS_MODEL))
    verifier: tuple[str, str] = field(default_factory=lambda: _web_role_default("VERIFIER", PROD_OPUS_MODEL))
    chainer: tuple[str, str] = field(default_factory=lambda: _web_role_default("CHAINER", PROD_OPUS_MODEL))
    final_gate: tuple[str, str] = field(default_factory=lambda: _web_role_default("FINAL_GATE", ("agy", "gemini-4-neon-high")))
    web_variant: str = field(
        default_factory=lambda: normalize_web_variant(os.environ.get("HACKBOT_WEB_VARIANT", DEFAULT_WEB_VARIANT))
    )
    max_role_error_retries: int = 3
    paused_proxy_wrapup_seconds: float = 300.0
    relay_max_waves: int = field(default_factory=lambda: max(1, int(os.environ.get("HACKBOT_RELAY_MAX_WAVES", "2"))))
    relay_min_wave2_minutes: float = field(default_factory=lambda: max(1.0, float(os.environ.get("HACKBOT_RELAY_MIN_WAVE2_MINUTES", "12"))))
    relay_wave1_soft_share: float = 0.60
    relay_wave1_hard_share: float = 0.68
    relay_stall_window_minutes: float = 20.0
    relay_fixation_steer_threshold: int = 2
    relay_wrapup_grace_minutes: float = 5.0
    relay_wave1_model: tuple[str, str] = field(
        default_factory=lambda: _role_from_env(
            "RELAY_WAVE1",
            _web_role_default("WEB_DEEP", TEST_FLASH_MODEL),
        )
    )
    relay_wave2_model: tuple[str, str] = field(
        default_factory=lambda: _web_role_default(
            "RELAY_WAVE2",
            PROD_OPUS_MODEL,
            test_default=TEST_CROSS_MODEL,
        )
    )
    role_reasoning: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_ROLE_REASONING", "high").strip().lower() or "high"
    )
    # A silent agent is replaced by the first of these no live role on its target uses (never downgrades Frontier roles).
    replacement_models: tuple[tuple[str, str], ...] = (
        PROD_GLM_MODEL,
        PROD_OPUS_MODEL,
        TEST_FLASH_MODEL,
        (DEFAULT_DROID_HARNESS, "custom:opencode-go-muse-spark-1.3-contributor"),
    )
    relay_fallback_models: tuple[tuple[str, str], ...] = field(default_factory=_default_relay_fallback_models)
    # §3.7 #9: cut from 900s to 180s; §3.7 #7: 4-hour wall-clock budget (shared across all variants).
    lead_quiet_seconds: int = 180
    max_hunt_minutes: int = field(
        default_factory=lambda: max(1, int(float(os.environ.get("HACKBOT_MAX_HUNT_MINUTES", "240"))))
    )
    max_tokens_per_run: int = field(
        default_factory=lambda: max(0, int(os.environ.get("HACKBOT_MAX_TOKENS_PER_RUN", "0")))
    )
    # Per-role scriptMode defaults (implementation.md §3.4; active solo/relay variants enable CodeMode for web_deep)
    def script_mode_for(self, role: str, web_variant: str | None = None) -> str:
        # Verification / judging roles execute short linear read+prior+verdict flows where script_only
        # adds pre-call JS contract friction without batching benefit; always run them in direct tool mode.
        if role in ("final_gate", "verifier", "checker", "tiebreaker"):
            return "off"
        if role in ("cartographer", "web_broad"):
            return "on"
        if role == "web_deep":
            canonical = normalize_web_variant(web_variant if web_variant is not None else self.web_variant)
            if WEB_VARIANT_METADATA[canonical]["web_deep_script_mode"]:
                return "on"
        return self.default_script_mode

    def reasoning_for(self, role: str) -> str:
        """Per-role Droid reasoning effort: `HACKBOT_<ROLE>_REASONING` > role default (`final_gate`/`tiebreaker` -> `max`) > `role_reasoning`."""
        key = f"HACKBOT_{str(role or '').strip().upper()}_REASONING"
        env_val = os.environ.get(key, "").strip().lower()
        if env_val in EFFORTS:
            return env_val
        if role in ("final_gate", "tiebreaker") and not os.environ.get("HACKBOT_ROLE_REASONING", "").strip():
            return "max"
        return self.role_reasoning if self.role_reasoning in EFFORTS else "high"

    # A report agent 4 approves is filed this long after it, unless the Operator answers first.
    auto_submit_timeout_minutes: int = 10

    # OTP & notifications
    otp_imap_host: str = "imap.gmail.com"
    otp_imap_port: int = 993
    otp_imap_user: str = field(default_factory=lambda: os.environ.get("HACKBOT_OTP_EMAIL", "hackbot-otp@gmail.com"))
    otp_imap_app_password: str = field(default_factory=lambda: os.environ.get("HACKBOT_OTP_APP_PASSWORD", ""))
    discord_webhook_url: str = field(default_factory=lambda: os.environ.get("HACKBOT_DISCORD_WEBHOOK", ""))
    slack_webhook_url: str = field(default_factory=lambda: os.environ.get("HACKBOT_SLACK_WEBHOOK", ""))
    generic_webhook_url: str = field(default_factory=lambda: os.environ.get("HACKBOT_GENERIC_WEBHOOK", ""))
    generic_webhook_secret: str = field(default_factory=lambda: os.environ.get("HACKBOT_GENERIC_WEBHOOK_SECRET", ""))
    notify_min_severity: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_NOTIFY_MIN_SEVERITY", "low").strip().lower() or "low"
    )
    researcher_handle: str = field(default_factory=lambda: os.environ.get("HACKBOT_RESEARCHER_HANDLE", ""))

    # An agent quiet this long in a turn is nudged, then replaced (orchestrator.py).
    stall_timeout_seconds: int = 300
    # A running `hb build` counts as its agent's progress for at most this long.
    build_cpu_progress_s: float = 3600.0

    # Gateway RPC executor pool sizing (isolated fast metadata vs. slow network/I/O lanes)
    gateway_fast_workers: int = field(
        default_factory=lambda: max(1, int(os.environ.get("HACKBOT_GATEWAY_FAST_WORKERS", "4")))
    )
    gateway_network_workers: int = field(
        default_factory=lambda: max(1, int(os.environ.get("HACKBOT_GATEWAY_NETWORK_WORKERS", "8")))
    )

    # Scoped HTTP transport
    http_timeout_seconds: float = 15.0
    max_redirect_hops: int = 5
    upstream_proxy: str | None = field(
        default_factory=lambda: (os.environ.get("HACKBOT_UPSTREAM_PROXY") or "").strip() or None
    )
    upstream_ca_bundle: str | None = field(
        default_factory=lambda: (os.environ.get("HACKBOT_UPSTREAM_CA_BUNDLE") or "").strip() or None
    )
    client_cert: str | None = field(
        default_factory=lambda: (os.environ.get("HACKBOT_CLIENT_CERT") or "").strip() or None
    )
    client_key: str | None = field(
        default_factory=lambda: (os.environ.get("HACKBOT_CLIENT_KEY") or "").strip() or None
    )
    client_key_password: str | None = field(
        default_factory=lambda: os.environ.get("HACKBOT_CLIENT_KEY_PASSWORD") or None
    )
    upstream_insecure_tls: bool = field(
        default_factory=lambda: os.environ.get("HACKBOT_UPSTREAM_INSECURE_TLS", "0").strip().lower() in ("1", "true", "yes")
    )
    upstream_proxy_dns: bool = field(
        default_factory=lambda: os.environ.get("HACKBOT_UPSTREAM_PROXY_DNS", "0").strip().lower() in ("1", "true", "yes")
    )

    # Optional opt-in single-flight session reauth hooks (disabled by default; JSON map of "<target_id>:<actor>" or "<actor>" -> {"cmd": [...], "timeout_s": 30, "cooldown_s": 300})
    session_reauth_hooks_json: str = field(default_factory=lambda: os.environ.get("HACKBOT_SESSION_REAUTH_HOOKS", ""))
    session_reauth_cooldown_s: float = field(
        default_factory=lambda: max(1.0, float(os.environ.get("HACKBOT_SESSION_REAUTH_COOLDOWN_S", "300")))
    )

    # Host-mediated static analysis (`hb static`)
    hb_cache_root: Path = field(default_factory=lambda: Path(os.environ.get("HACKBOT_CACHE_ROOT", HB_CACHE_ROOT)))
    hb_tools_root: Path = field(default_factory=lambda: Path(os.environ.get("HACKBOT_TOOLS_ROOT", "/opt/hb-tools")))
    semgrep_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_SEMGREP_BIN", f"{HB_TOOLS_BIN}/semgrep"))
    slither_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_SLITHER_BIN", f"{HB_TOOLS_BIN}/slither"))
    bwrap_bin: str = "bwrap"
    prlimit_bin: str = "prlimit"
    static_memory_limit_bytes: int = 3 * 1024 * 1024 * 1024
    static_timeout_seconds: int = 900
    static_queue_timeout_seconds: int = 1800
    static_max_findings: int = 300
    static_max_output_bytes: int = 256 * 1024

    # Host-mediated Stage-0 recon & offline web decompilation toolkit (/opt/hb-tools/bin)
    subfinder_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_SUBFINDER_BIN", f"{HB_TOOLS_BIN}/subfinder"))
    gau_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_GAU_BIN", f"{HB_TOOLS_BIN}/gau"))
    katana_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_KATANA_BIN", f"{HB_TOOLS_BIN}/katana"))
    pd_httpx_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_PD_HTTPX_BIN", f"{HB_TOOLS_BIN}/pd-httpx"))
    agent_browser_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_AGENT_BROWSER_BIN", f"{HB_TOOLS_BIN}/agent-browser"))
    browse_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_BROWSE_BIN", str(Path.home() / ".local" / "bin" / "browse")))
    interactsh_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_INTERACTSH_BIN", f"{HB_TOOLS_BIN}/interactsh-client"))
    wakaru_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_WAKARU_BIN", f"{HB_TOOLS_BIN}/wakaru"))
    jsluice_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_JSLUICE_BIN", f"{HB_TOOLS_BIN}/jsluice"))
    ast_grep_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_AST_GREP_BIN", f"{HB_TOOLS_BIN}/ast-grep"))
    wasm_decompile_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_WASM_DECOMPILE_BIN", f"{HB_TOOLS_BIN}/wasm-decompile"))
    oob_server: str = field(default_factory=lambda: os.environ.get("HACKBOT_OOB_SERVER", ""))
    recon_user_agent: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_RECON_UA", "Mozilla/5.0 (compatible; hackbot-research)")
    )

    @property
    def semgrep_rules_dir(self) -> Path:
        return self.hb_cache_root / "semgrep-rules"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "hunt.sqlite"

    @property
    def events_log_path(self) -> Path:
        return self.var_dir / "logs" / "events.jsonl"

    @property
    def twins_dir(self) -> Path:
        return self.var_dir / "twins"

    @property
    def skills_dir(self) -> Path:
        return self.repo_root / "skills"

    @property
    def flows_dir(self) -> Path:
        return self.var_dir / "flows"

    def ensure_dirs(self) -> None:
        for d in (
            self.data_dir,
            self.var_dir,
            self.var_dir / "logs",
            self.twins_dir,
            self.flows_dir,
            self.work_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def effective_host_rps(self, program_max_rps: float) -> float:
        ceiling = self.max_rps_vpn_ceiling if self.vpn_mode else self.max_rps_per_host
        return max(0.05, min(float(program_max_rps), ceiling))

    def effective_global_rps(self) -> float:
        return max(self.max_rps_global, self.max_rps_vpn_ceiling) if self.vpn_mode else self.max_rps_global

    def upstream_transport(self) -> "UpstreamTransportConfig":
        from hackbot.core.transport import UpstreamTransportConfig

        return UpstreamTransportConfig(
            upstream_proxy=self.upstream_proxy,
            upstream_ca_bundle=self.upstream_ca_bundle,
            client_cert=self.client_cert,
            client_key=self.client_key,
            client_key_password=self.client_key_password,
            upstream_verify_tls=not self.upstream_insecure_tls,
            upstream_proxy_dns=self.upstream_proxy_dns,
        )


_DEFAULT_CONFIG: HackbotConfig | None = None


def get_config() -> HackbotConfig:
    global _DEFAULT_CONFIG
    if _DEFAULT_CONFIG is None:
        _DEFAULT_CONFIG = HackbotConfig()
    return _DEFAULT_CONFIG


def set_config(cfg: HackbotConfig | None) -> None:
    global _DEFAULT_CONFIG
    _DEFAULT_CONFIG = cfg
