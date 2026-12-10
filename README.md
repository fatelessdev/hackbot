# Hackbot (v8)

Autonomous bug-bounty research and verification engine running natively on Arch Linux under Zeron `daemon-v2` and Bubblewrap (`hackbot-airgap`).

## Architecture Overview (v8)

- **Code/Web3 Pipeline (`src/hackbot/surfaces/code/` + `src/hackbot/runtime/`):** Streaming Scout Lead + subagents (`hb candidate add`), Prover, blind Checker, and Tiebreaker; offline sandboxed `hb static` (`semgrep`/`slither`) and isolated `hb build`.
- **Live Web/App/API Pipeline (`src/hackbot/surfaces/web/`):** Transparent local `WebScopeProxy` (`hb proxy`, supporting `--upstream-proxy`, `--upstream-ca-bundle`, `--client-cert`, `--client-key`, `--upstream-insecure-tls` and matching `HACKBOT_UPSTREAM_*` / `HACKBOT_CLIENT_*` env vars shared across all web transports) enforcing scope, private-IP/SSRF DNS-pinning, per-host/global rate caps, WAF freezes, `X-HB-Actor` session injection, and passive `observations`/`auto_ids`/`workflow` stitching for native `curl`/`python3`/`agent-browser`; 0-token Stage-0 collector (`hb stage0`); multi-actor `hb sweep`, `hb race`, `hb workflow`, `hb oob`, `hb js`, `hb jwt`, `hb proto`; `arkadiyt/bounty-targets-data` catalog sync (`hb intake`).
- **Capability Gateway (`src/hackbot/gateway/`):** Host daemon bound to `0600` `AF_UNIX` `/run/hackbot/hb.sock` enforcing per-run capability tokens, role-scoped RPC ops, and serialized `hb static`/`hb build`.
- **SQLite WAL Store (`src/hackbot/core/store.py`):** Schema v8 (`programs`, `targets`, `runs`, `sessions`, `observations`, `actor_objects`, `facts` + `facts_fts`, `candidates`, `verdicts`, `reports`, `oob_probes`, `oob_hits`, `workflows`, `ag_*` Attack Graph tables), plus runtime sidecars in `var/`.
- **Unified Web Variants (`src/hackbot/variants/`):** Runtime-selectable in-repo hunting topologies (`var-04-solo` / `solo` default baseline, `var-08-relay` / `relay` cross-model unanchored relay, `template-1` staged pipeline) via `HACKBOT_WEB_VARIANT` or `hb orchestrator --variant <name>` (zero separate git worktrees).
- **Zeron UI Plugin (`hq-plugin/`):** `Hackbot HQ` Luau plugin displaying targets, candidates, verdicts, reports, and operator actions via `hb hq`.

## Directory Layout

- `src/hackbot/` — Core package (`cli.py`, `core/`, `gateway/`, `surfaces/code/`, `surfaces/web/`, `runtime/`, `variants/`)
- `tests/` — Pytest suite (`core/`, `gateway/`, `code/`, `web/`, `runtime/`, `test_architecture_boundaries.py`)
- `hq-plugin/` — Zeron `Hackbot HQ` plugin source (`*.luau`, `zeron-plugin.json`)
- `skills/` — Agent role and domain skills (`bb-*`, linked into `~/.factory/skills/`)
- `docs/` — Current v8 specifications (`docs/specs/`)
- `scripts/` — Variant runner (`run-variant.sh`)
- `deploy/arch/` — Arch Linux systemd user units, slice, and installer (`install-arch.sh`)
- `var/`, `work/`, `evals/` — Local runtime state, role sandboxes, and eval benchmarks (gitignored)

## Running Tests & Deployment

```bash
.venv/bin/python -m pytest -q
hb status --json
```

See [`deploy/arch/install-arch.sh`](deploy/arch/install-arch.sh) for host setup (`/opt/hb-tools`, systemd user services, `~/.daemon/plugins/hackbot-hq`, and `~/.factory/skills/`).
