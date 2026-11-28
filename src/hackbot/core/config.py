"""Runtime configuration, paths, rate limits, and 3-tier tool contracts for Hackbot v7.2."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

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
    "web_search",
)

# Unscoped URL fetching bypasses the gateway's scope/SSRF/rate checks; workers use `hb fetch`.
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

BLOCKED_TOOLS: tuple[str, ...] = (
    "search_sessions_cli",
    "automation-create-cli",
    "automation-edit-cli",
    "automation-delete-cli",
    "propose-workstream",
    "ask-user",
)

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

# Targets that ProjectDiscovery tools must never connect to (passed as -deny / -exclude).
RECON_DENY_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

BWRAP_DENY_READ_PATHS: tuple[str, ...] = (
    "~/.daemon",
    "~/.local/share/hackbot",
    "~/hackbot/var",
    "~/.factory",
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.config",
)

NEUTRAL_CACHE_MOUNTS: tuple[tuple[str, str, str], ...] = (
    ("~/.rustup", "/opt/hb-cache/rustup", "RUSTUP_HOME"),
    ("~/.cargo", "/opt/hb-cache/cargo", "CARGO_HOME"),
    ("~/go/pkg/mod", "/opt/hb-cache/gomod", "GOMODCACHE"),
    ("~/.foundry", "/opt/hb-cache/foundry", "FOUNDRY_DIR"),
    ("~/go/bin", "/opt/hb-cache/gobin", "GOBIN"),
)


# Native Hackbot tools for web roles: HTTP/browser/recon run natively via local transparent WebScopeProxy;
# gateway tools remain strictly for state, findings/verdicts, and deterministic sweep/race/OOB engines.
NATIVE_WEB_CORE_TOOLS: tuple[str, ...] = ("hb-state", "hb-finding")
NATIVE_WEB_DEFERRED_TOOLS: tuple[str, ...] = (
    "hb-sweep-authz-fk-workflow",
    "hb-race-burst",
    "hb-oob-canary",
)


def restrict_tool_ids_for(
    role: str = "agent",
    *,
    allow_subagents: bool = False,
    enable_native_web_tools: bool = False,
    allow_live_web_tools: bool = True,
) -> list[str]:
    """Return the exact @factory/droid-core positive restrictToolIds allowlist (tool-and-skill-delivery.md §3)."""
    tools = list(BASE_CLI_TOOLS)
    if role in ("scout_lead", "scout_sub"):
        # after-r1 §10 Dec. 5: disable WebSearch for code scouts.
        tools = [t for t in tools if t != "web_search"]
    if enable_native_web_tools:
        if role in ("cartographer", "web_broad", "web_deep", "chainer"):
            if allow_live_web_tools:
                for t in (*NATIVE_WEB_CORE_TOOLS, *NATIVE_WEB_DEFERRED_TOOLS, "tool-search-cli"):
                    if t not in tools:
                        tools.append(t)
            else:
                # Strict 0-RPS offline white-box mode (e.g., Variant 06 web_broad analyst): zero live network tools.
                tools = [t for t in tools if t != "web_search"]
                for t in ("hb-state", "hb-finding"):
                    if t not in tools:
                        tools.append(t)
        elif role == "verifier":
            for t in ("hb-state", "hb-finding", "hb-oob-canary", "tool-search-cli", "structured-output-cli"):
                if t not in tools:
                    tools.append(t)
        elif role == "jury":
            tools = ["read-cli", "hb-state", "hb-finding", "structured-output-cli"]
        elif role == "final_gate":
            tools = ["read-cli", "hb-state", "hb-finding", "hb-oob-canary", "tool-search-cli", "structured-output-cli"]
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
    raw = os.environ.get("ZERON_IPC_PORT") or os.environ.get("ZERON_ENGINE_PORT")
    try:
        return int(raw) if raw else DAEMON_ENGINE_PORT
    except ValueError:
        return DAEMON_ENGINE_PORT


def _role_from_env(role: str, default: tuple[str, str]) -> tuple[str, str]:
    """`HACKBOT_<ROLE>="harness|model"` replaces a role's default."""
    parts = [p.strip() for p in os.environ.get(f"HACKBOT_{role}", "").split("|")]
    return (parts[0], parts[1]) if len(parts) == 2 and all(parts) else default


V7_ROLES = ("scout_lead", "scout_sub", "prover", "checker", "tiebreaker")


@dataclass(slots=True)
class HackbotConfig:
    """Hackbot v7's configuration: host paths, rate limits, each role's model, filing, the gateway's tools."""

    repo_root: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_REPO_ROOT", str(Path(__file__).resolve().parents[3])))
    )
    gateway_socket_path: Path = field(
        default_factory=lambda: Path(
            os.environ.get("HB_SOCKET") or os.environ.get("HACKBOT_SOCK") or "/run/hackbot/hb.sock"
        )
    )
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
    ipc_fallback_port: int = 27654

    # Live Stage-0 deterministic collector (enabled by live `hb orchestrator` or HACKBOT_STAGE0_LIVE=1;
    # defaults False for direct HackbotConfig() unit tests so offline tests never hit the network).
    stage0_live_collect: bool = field(default_factory=lambda: os.environ.get("HACKBOT_STAGE0_LIVE", "0") == "1")
    # Local transparent HTTP/HTTPS Scope/Rate/Header/Flow Proxy for native curl/python3/browser web hunting
    # (enabled by live `hb orchestrator` or HACKBOT_WEB_PROXY=1; defaults False for direct unit tests).
    web_proxy_enabled: bool = field(default_factory=lambda: os.environ.get("HACKBOT_WEB_PROXY", "0") == "1")
    allow_local_fixture_scope: bool = field(default_factory=lambda: os.environ.get("HACKBOT_ALLOW_LOCAL_SCOPE", "0") == "1")

    # Raw home-ISP network safety limits (vpn_mode=True unlocks higher max_rps post-Bounty #1)
    vpn_mode: bool = field(default_factory=lambda: os.environ.get("HACKBOT_VPN_MODE", "0") == "1")
    max_rps_per_host: float = 0.8
    max_rps_global: float = 2.5
    max_rps_vpn_ceiling: float = 10.0
    waf_freeze_seconds: int = 900
    max_auto_signup_accounts: int = 2

    # Script mode is measured on and off in Eval #2 before a default is locked (V6 spec 5.4).
    default_script_mode: str = field(
        default_factory=lambda: "on" if os.environ.get("HACKBOT_SCRIPT_MODE", "off").strip().lower() == "on" else "off"
    )
    allow_subagents_in_scripts: bool = False

    # v7 code roles + v8 web roles (implementation.md §1, §3.7)
    scout_lead: tuple[str, str] = field(default_factory=lambda: _role_from_env("SCOUT_LEAD", (DEFAULT_DROID_HARNESS, "custom:opencode-go-muse-spark-1.3-contributor")))
    scout_sub: tuple[str, str] = field(default_factory=lambda: _role_from_env("SCOUT_SUB", (DEFAULT_DROID_HARNESS, "custom:opencode-go-mimo-v2.6-flash")))
    prover: tuple[str, str] = field(default_factory=lambda: _role_from_env("PROVER", (DEFAULT_DROID_HARNESS, "custom:opencode-go-deepseek-v4.1-flash")))
    checker: tuple[str, str] = field(default_factory=lambda: _role_from_env("CHECKER", (DEFAULT_DROID_HARNESS, "custom:claude-plan-opus-4-8")))
    tiebreaker: tuple[str, str] = field(default_factory=lambda: _role_from_env("TIEBREAKER", ("agy", "gemini-4-neon-high")))
    cartographer: tuple[str, str] = field(default_factory=lambda: _role_from_env("CARTOGRAPHER", (DEFAULT_DROID_HARNESS, "custom:opencode-go-deepseek-v4.1-flash")))
    web_broad: tuple[str, str] = field(default_factory=lambda: _role_from_env("WEB_BROAD", (DEFAULT_DROID_HARNESS, "custom:opencode-go-deepseek-v4.1-flash")))
    web_deep: tuple[str, str] = field(default_factory=lambda: _role_from_env("WEB_DEEP", (DEFAULT_DROID_HARNESS, "custom:claude-plan-opus-4-8")))
    verifier: tuple[str, str] = field(default_factory=lambda: _role_from_env("VERIFIER", (DEFAULT_DROID_HARNESS, "custom:claude-plan-opus-4-8")))
    jury: tuple[str, str] = field(default_factory=lambda: _role_from_env("JURY", (DEFAULT_DROID_HARNESS, "custom:opencode-go-deepseek-v4.1-flash")))
    chainer: tuple[str, str] = field(default_factory=lambda: _role_from_env("CHAINER", (DEFAULT_DROID_HARNESS, "custom:claude-plan-opus-4-8")))
    final_gate: tuple[str, str] = field(default_factory=lambda: _role_from_env("FINAL_GATE", ("agy", "gemini-4-neon-high")))
    role_reasoning: str = "high"
    # A silent agent is replaced by the first of these no live role on its target uses (never downgrades Frontier roles).
    replacement_models: tuple[tuple[str, str], ...] = (
        (DEFAULT_DROID_HARNESS, "custom:opencode-go-glm-5.3"),
        (DEFAULT_DROID_HARNESS, "custom:claude-plan-opus-4-8"),
        (DEFAULT_DROID_HARNESS, "custom:opencode-go-deepseek-v4.1-flash"),
        (DEFAULT_DROID_HARNESS, "custom:opencode-go-muse-spark-1.3-contributor"),
    )
    # §3.7 #9: cut from 900s to 180s; §3.7 #7: overnight budget caps.
    lead_quiet_seconds: int = 180
    max_candidates_per_target: int = 25
    max_hunt_minutes: int = 180
    # Per-role scriptMode defaults (implementation.md §3.4)
    def script_mode_for(self, role: str) -> str:
        if role in ("cartographer", "web_broad"):
            return "on"
        return self.default_script_mode

    # A report agent 4 approves is filed this long after it, unless the Operator answers first.
    auto_submit_timeout_minutes: int = 10

    # OTP & notifications
    otp_imap_host: str = "imap.gmail.com"
    otp_imap_port: int = 993
    otp_imap_user: str = field(default_factory=lambda: os.environ.get("HACKBOT_OTP_EMAIL", "hackbot-otp@gmail.com"))
    otp_imap_app_password: str = field(default_factory=lambda: os.environ.get("HACKBOT_OTP_APP_PASSWORD", ""))
    discord_webhook_url: str = field(default_factory=lambda: os.environ.get("HACKBOT_DISCORD_WEBHOOK", ""))
    researcher_handle: str = field(default_factory=lambda: os.environ.get("HACKBOT_RESEARCHER_HANDLE", ""))

    # An agent quiet this long in a turn is nudged, then replaced (orchestrator.py).
    stall_timeout_seconds: int = 300
    # A running `hb build` counts as its agent's progress for at most this long.
    build_cpu_progress_s: float = 3600.0
    signal_bootstrap_target_vdps: int = 3

    # Scoped HTTP transport
    http_timeout_seconds: float = 15.0
    max_redirect_hops: int = 5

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

    # Host-mediated recon & offline web decompilation toolkit (/opt/hb-tools/bin)
    subfinder_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_SUBFINDER_BIN", f"{HB_TOOLS_BIN}/subfinder"))
    pd_httpx_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_PD_HTTPX_BIN", f"{HB_TOOLS_BIN}/pd-httpx"))
    katana_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_KATANA_BIN", f"{HB_TOOLS_BIN}/katana"))
    gau_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_GAU_BIN", f"{HB_TOOLS_BIN}/gau"))
    agent_browser_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_AGENT_BROWSER_BIN", f"{HB_TOOLS_BIN}/agent-browser"))
    browse_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_BROWSE_BIN", str(Path.home() / ".local" / "bin" / "browse")))
    interactsh_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_INTERACTSH_BIN", f"{HB_TOOLS_BIN}/interactsh-client"))
    wakaru_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_WAKARU_BIN", f"{HB_TOOLS_BIN}/wakaru"))
    jsluice_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_JSLUICE_BIN", f"{HB_TOOLS_BIN}/jsluice"))
    ast_grep_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_AST_GREP_BIN", f"{HB_TOOLS_BIN}/ast-grep"))
    wasm_decompile_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_WASM_DECOMPILE_BIN", f"{HB_TOOLS_BIN}/wasm-decompile"))
    oob_server: str = field(default_factory=lambda: os.environ.get("HACKBOT_OOB_SERVER", ""))
    subfinder_provider_config: Path = field(
        default_factory=lambda: Path(
            os.environ.get(
                "HACKBOT_SUBFINDER_PROVIDER_CONFIG",
                str(Path.home() / ".config" / "hackbot" / "subfinder-provider-config.yaml"),
            )
        )
    )
    recon_user_agent: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_RECON_UA", "Mozilla/5.0 (compatible; hackbot-research)")
    )
    recon_timeout_seconds: int = 600
    recon_max_rows: int = 500
    recon_max_probe_targets: int = 25
    recon_max_crawl_depth: int = 3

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
    def patterns_dir(self) -> Path:
        return self.repo_root / "patterns"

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

    def recon_rps(self, program_max_rps: float) -> float:
        """One recon process is all the traffic it makes: never above the global cap either."""
        return min(self.effective_host_rps(program_max_rps), self.max_rps_global)

    def effective_host_rps(self, program_max_rps: float) -> float:
        ceiling = self.max_rps_vpn_ceiling if self.vpn_mode else self.max_rps_per_host
        return max(0.05, min(float(program_max_rps), ceiling))


_DEFAULT_CONFIG: HackbotConfig | None = None


def get_config() -> HackbotConfig:
    global _DEFAULT_CONFIG
    if _DEFAULT_CONFIG is None:
        _DEFAULT_CONFIG = HackbotConfig()
    return _DEFAULT_CONFIG


def set_config(cfg: HackbotConfig | None) -> None:
    global _DEFAULT_CONFIG
    _DEFAULT_CONFIG = cfg
