# Hackbot v6 Final

Autonomous bug-bounty research, verification, and clean-room triage platform running on barebones Arch Linux with Zeron `daemon-v2`, Desktop (`zgx`), and the Zeron Mobile App.

## Architecture Overview

- **9+3 Store (`hackbot/store.py`):** 9 canonical SQLite WAL tables (`programs`, `targets`, `runs`, `sessions`, `observations`, `actor_objects`, `facts` + `facts_fts`, `hypotheses`, `claims`) plus 3 flat sidecars (`var/logs/events.jsonl`, `var/twins/<program>/*.txt`, `var/patterns/*.yaml`).
- **Capability Gateway (`hackbot/gateway.py`):** Host daemon bound strictly to `0600` `AF_UNIX` `/run/hackbot/hb.sock` enforcing per-run capability tokens (`hunter` vs. `falsifier` locked to `scoped_claim_id`), host/global raw-ISP rate limits (`0.8 RPS/host`, `2.5 RPS` global), 15-minute WAF freezes, Discord notifications, and Hybrid Browser A CDP proxy capture (`hackbot/browse.py`).
- **4-Lane Scheduler (`hackbot/runner.py`):**
  1. `Stage 0` (`intake`, `scope`, `hb slice v2`, `hb sweep`)
  2. `fast_pass` (`fast_pass_done = 1`, never closes slices as `dead_end`)
  3. `conveyor` (deep single-agent pass across all slices; parallel on disjoint slices for fresh `0-48h` drops with `> 3` slices)
  4. `deep_swarm` (bounded `deep_swarm = 1` workstream inheriting full briefs, claims, dead ends, and traces)
- **3-Brake Verification (`hackbot/gate.py` & `hackbot/watchdog.py`):**
  - **Brake 1:** Deterministic mechanical verification (`repro_cmd` + mandatory `neg_control_cmd` with zero exemptions, `bundle_sha256`, `dedup_fingerprint`, scope hash).
  - **Brake 2:** Opposite-family Clean-Room Blind Falsifier (`falsifier_family != builder_family`, max 1 `NEEDS_CLARIFICATION`).
  - **Brake 3:** 10-minute human review window in `Hackbot HQ` / Discord -> `Neon` `FINAL_SUBMIT_GATE` -> `bounty-chrome` CDP submission (pausing cleanly as `captcha_paused` on any CAPTCHA/2FA).
- **Lean UI-Only Plugin (`plugin/hackbot-hq/`):** Zeron user plugin rendering Mission Control status via `hb status --json` and `Approve` / `Stage Draft` / `Hold` controls.

## Offline Checks (Windows / Dev)

```powershell
pytest -q
python -m hackbot slice run C:\Users\dashi\Documents\BB\blindtest-flash\repos\arc-node --program arc-oss --dry-run
```

## Arch Linux Deployment (`deploy/arch/`)

Review and run `bash deploy/arch/install-arch.sh` on Arch Linux to install system dependencies (`python`, `sqlite`, `lsof`, `bubblewrap`, `zram-generator`, `chromium`), configure `zram` + `hackbot-heavy.slice`, export `DROID_EXECUTABLE`, stage `~/.daemon/plugins/hackbot-hq`, and enable `hackbot-gateway.service`.
