"""Runtime configuration, paths, rate limits, and 3-tier tool contracts for Hackbot v6 Final."""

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


def restrict_tool_ids_for(
    role: str = "conveyor",
    *,
    allow_subagents: bool = False,
) -> list[str]:
    """Return the exact @factory/droid-core positive restrictToolIds allowlist."""
    tools = list(BASE_CLI_TOOLS)
    if allow_subagents or role in ("deep_swarm_lead", "workstream_lead"):
        for t in SUBAGENT_TOOLS:
            if t not in tools:
                tools.append(t)
    if role in ("deep_swarm_lead", "workstream_lead"):
        for t in WORKSTREAM_LEAD_TOOLS:
            if t not in tools:
                tools.append(t)
    elif role in ("deep_swarm_child", "workstream_child"):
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


def _brake2_from_env() -> tuple[str, str, str] | None:
    parts = [p.strip() for p in os.environ.get("HACKBOT_BRAKE2", "").split("|")]
    return (parts[0], parts[1], parts[2]) if len(parts) == 3 and all(parts) else None


@dataclass(slots=True)
class HackbotConfig:
    """Central v6 Final configuration for Arch host Gateway, DB, Brakes, and UI."""

    repo_root: Path = field(
        default_factory=lambda: Path(os.environ.get("HACKBOT_REPO_ROOT", str(Path(__file__).resolve().parent.parent)))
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

    # Raw home-ISP network safety limits (vpn_mode=True unlocks higher max_rps post-Bounty #1)
    vpn_mode: bool = field(default_factory=lambda: os.environ.get("HACKBOT_VPN_MODE", "0") == "1")
    max_rps_per_host: float = 0.8
    max_rps_global: float = 2.5
    max_rps_vpn_ceiling: float = 10.0
    waf_freeze_seconds: int = 900
    max_auto_signup_accounts: int = 2
    default_target_budget_reqs: int = 5000

    # Resource pools & 4-lane defaults
    max_light_io: int = 4
    max_browser: int = 2
    max_heavy_compute: int = 1
    deep_swarm_max: int = field(default_factory=lambda: int(os.environ.get("HACKBOT_DEEP_SWARM_MAX", "1")))
    max_subagents_per_swarm: int = 3
    fast_pass_ttl_seconds: int = 600
    twin_followup_seconds: int = 180

    # Role-agnostic until Phase 4 Solo-Conveyor Eval #2
    default_harness: str = DEFAULT_DROID_HARNESS
    # Script mode is measured on and off in Eval #2 before a default is locked (V6 spec 5.4).
    default_script_mode: str = field(
        default_factory=lambda: "on" if os.environ.get("HACKBOT_SCRIPT_MODE", "off").strip().lower() == "on" else "off"
    )
    allow_subagents_in_scripts: bool = False
    default_workhorse_model: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_WORKHORSE_MODEL", "custom:opencode-go-glm-5.3")
    )
    default_fast_pass_model: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_FAST_PASS_MODEL", "custom:opencode-go-muse-spark-1.3-contributor")
    )
    default_deep_swarm_model: str = field(
        default_factory=lambda: os.environ.get("HACKBOT_DEEP_SWARM_MODEL", "custom:opencode-go-mimo-v2.6-flash")
    )

    # Brake 2 opposite-family routing map (per-severity/type specifics deferred until Eval #2)
    # HACKBOT_BRAKE2="model|family|harness" replaces it.
    brake2_default_for_non_anthropic: tuple[str, str, str] = field(
        default_factory=lambda: _brake2_from_env()
        or ("custom:claude-plan-opus-4-8", "anthropic", DEFAULT_DROID_HARNESS)
    )
    brake2_default_for_anthropic: tuple[str, str, str] = (
        "gemini-4-neon-xhigh",
        "google",  # the family, as infer_model_family names Gemini's
        "agy",
    )
    brake2_overrides: dict[str, tuple[str, str, str]] = field(default_factory=dict)

    # Stall rotation: a stuck hunter's slice goes to the next of these, by Droid's own ids, whose family has a
    # Brake 2 reviewer of another family. HACKBOT_ROTATION="model,model" replaces it.
    rotation_models: tuple[str, ...] = field(
        default_factory=lambda: tuple(m.strip() for m in os.environ.get("HACKBOT_ROTATION", "").split(",") if m.strip())
        or ("custom:opencode-go-glm-5.3", "custom:opencode-go-deepseek-v4.1-flash", "custom:opencode-go-mimo-v2.6-flash", "custom:opencode-go-muse-spark-1.3-contributor")
    )

    # Neon orchestration gates
    post_run_review_model: str = "gemini-4-neon-xhigh"
    post_run_review_harness: str = "agy"
    final_submit_gate_model: str = "gemini-4-neon-xhigh"
    final_submit_gate_harness: str = "agy"
    auto_submit_timeout_minutes: int = 10

    # OTP & notifications
    otp_imap_host: str = "imap.gmail.com"
    otp_imap_port: int = 993
    otp_imap_user: str = field(default_factory=lambda: os.environ.get("HACKBOT_OTP_EMAIL", "hackbot-otp@gmail.com"))
    otp_imap_app_password: str = field(default_factory=lambda: os.environ.get("HACKBOT_OTP_APP_PASSWORD", ""))
    discord_webhook_url: str = field(default_factory=lambda: os.environ.get("HACKBOT_DISCORD_WEBHOOK", ""))
    researcher_handle: str = field(default_factory=lambda: os.environ.get("HACKBOT_RESEARCHER_HANDLE", ""))

    # Watchdog bounds
    stall_timeout_seconds: int = 300
    # Brake 1 stops a command that has written nothing and used under 0.2 CPU-seconds for this long (stuck);
    # the ceiling is a last resort however busy it is (DEPS-CONSENSUS-v2 point 7). An honest slow build finishes.
    # A hunter's build CPU counts as progress for at most this long after its last Droid turn (ADR-0011).
    build_cpu_progress_s: float = 3600.0
    brake1_idle_s_code: float = 180.0
    brake1_ceiling_s_code: float = 3600.0
    brake1_idle_s_web: float = 60.0
    brake1_ceiling_s_web: float = 300.0
    max_loop_strikes: int = 3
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

    # Host-mediated recon (`hb recon`)
    subfinder_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_SUBFINDER_BIN", f"{HB_TOOLS_BIN}/subfinder"))
    pd_httpx_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_PD_HTTPX_BIN", f"{HB_TOOLS_BIN}/pd-httpx"))
    katana_bin: str = field(default_factory=lambda: os.environ.get("HACKBOT_KATANA_BIN", f"{HB_TOOLS_BIN}/katana"))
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
        return self.repo_root / "var" / "patterns"

    @property
    def skills_dir(self) -> Path:
        return self.repo_root / "skills"

    @property
    def flows_dir(self) -> Path:
        return self.var_dir / "flows"

    @property
    def bundles_dir(self) -> Path:
        return self.data_dir / "bundles"

    def ensure_dirs(self) -> None:
        for d in (
            self.data_dir,
            self.var_dir,
            self.var_dir / "logs",
            self.twins_dir,
            self.flows_dir,
            self.bundles_dir,
            self.work_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def recon_rps(self, program_max_rps: float) -> float:
        """One recon process is all the traffic it makes: never above the global cap either."""
        return min(self.effective_host_rps(program_max_rps), self.max_rps_global)

    def effective_host_rps(self, program_max_rps: float) -> float:
        ceiling = self.max_rps_vpn_ceiling if self.vpn_mode else self.max_rps_per_host
        return max(0.05, min(float(program_max_rps), ceiling))

    def select_brake2_verifier(
        self,
        builder_family: str,
        *,
        severity_est: str | None = None,
        surface_type: str | None = None,
    ) -> tuple[str, str, str]:
        """Always enforce falsifier_family != builder_family; configurable for post-Eval #2 rules."""
        bf = builder_family.strip().lower()
        for key in (
            f"{bf}:{severity_est or ''}:{surface_type or ''}".lower(),
            f"{bf}:{severity_est or ''}".lower(),
            bf,
        ):
            if key in self.brake2_overrides:
                cand = self.brake2_overrides[key]
                if cand[1].lower() != bf:
                    return cand
        if bf == "anthropic":
            return self.brake2_default_for_anthropic
        return self.brake2_default_for_non_anthropic


_DEFAULT_CONFIG: HackbotConfig | None = None


def get_config() -> HackbotConfig:
    global _DEFAULT_CONFIG
    if _DEFAULT_CONFIG is None:
        _DEFAULT_CONFIG = HackbotConfig()
    return _DEFAULT_CONFIG


def set_config(cfg: HackbotConfig | None) -> None:
    global _DEFAULT_CONFIG
    _DEFAULT_CONFIG = cfg
