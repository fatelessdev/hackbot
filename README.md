# Hackbot (v7.2)

Autonomous bug-bounty research and verification engine running natively on Arch Linux under Zeron `daemon-v2` and Bubblewrap (`hackbot-airgap`).

## Architecture Overview (v7.2)

- **One Streaming Scout + Blind Verification (`src/hackbot/runtime/`):** Scout Lead + subagents stream candidates via `hb candidate add`; Agent 2 (Prover), blind Agent 3 (Checker), and blind Agent 4 (Final Check, `hb prior`) independently verify and decide filing.
- **Capability Gateway (`src/hackbot/gateway/`):** Host daemon bound to `0600` `AF_UNIX` `/run/hackbot/hb.sock` enforcing per-run capability tokens, scope/SSRF/DNS pinning, rate limits (`<= 0.8` RPS/host, `<= 2.5` RPS global), 15-minute WAF freezes, sandboxed `hb static` / `hb recon`, and isolated `hb build` jobs.
- **Web & Platform Tooling (`src/hackbot/web/`):** `curl_cffi` HTTP/replay transport, multi-actor `hb sweep`, scope/alias validation, Browser A / Bounty Chrome broker, and Stage-2 live Web/App/API roadmap (`YesWeHack` & `Intigriti`, see [`docs/plans/stage2-web.md`](docs/plans/stage2-web.md)).
- **SQLite WAL Store (`src/hackbot/core/store.py`):** `programs`, `targets`, `runs`, `sessions`, `observations`, `actor_objects`, `facts` + `facts_fts`, `candidates`, `verdicts`, `priors`, `drafts`, `reports`, `asks`, plus runtime sidecars in `var/`.
- **Zeron UI Plugin (`hq-plugin/`):** `Hackbot HQ` Luau plugin displaying targets, candidates, verdicts, reports, and operator actions via `hb hq`.

## Directory Layout

- `src/hackbot/` — Core package (`cli.py`, `core/`, `gateway/`, `web/`, `code/`, `runtime/`)
- `tests/` — Pytest suite mirroring `src/hackbot/` (`core/`, `gateway/`, `code/`, `runtime/`)
- `hq-plugin/` — Zeron `Hackbot HQ` plugin source (`*.luau`, `zeron-plugin.json`)
- `skills/` — Agent role and domain skills (`bb-*`, linked into `~/.factory/skills/`)
- `patterns/` — Bug-hunting YAML patterns
- `docs/` — Specs (`specs/`), roadmaps (`plans/`), and session/spec archives (`history/`)
- `deploy/arch/` — Arch Linux systemd user units, slice, and installer (`install-arch.sh`)
- `var/`, `work/`, `evals/` — Local runtime state, role sandboxes, and eval benchmarks (gitignored)

## Running Tests & Deployment

```bash
.venv/bin/python -m pytest -q
hb status --json
```

See [`deploy/arch/install-arch.sh`](deploy/arch/install-arch.sh) for host setup (`/opt/hb-tools`, systemd user services, `~/.daemon/plugins/hackbot-hq`, and `~/.factory/skills/`).
