# Hackbot v8 Gen 4 Ferrymoor R2 — Empirical Forensic & Haiku 5.5 Audit

- **Date:** 2026-12-08
- **Target:** `ferrymoor` (BB Arena CTF, Medium, 4 ordered milestones)
- **Variant / Commits:** `exp/v8-var-04-solo` (`95a556a`, merged from `exp/v8-template-0` `6cea519`)
- **Primary Artifacts:**
  - Scoreboard: `evals/bbarena-ctf/results/gen4-v8-seamless/ferrymoor/{scoreboard.json,scoreboard.md,var-04-solo.json}`
  - Raw transcripts: `web_broad` (123 lines), `web_deep` (983 lines), `final_gate` (115 lines)
  - Proxy flows & logs: `var/flows/*.json.gz`, `var/logs/{orchestrator.log,daemon.log}`

---

## 1. Headline Scorecard (Gen 1 vs Gen 4 R1 vs Gen 4 R2)

| Metric | Gen 1 (`var-04-solo`) | Gen 4 R1 (killed at 30m) | **Gen 4 R2** |
|---|---:|---:|---:|
| **Real flags captured** | 4/4 | 0/4 | **3/4** (Rungs 1, 2, 3) |
| **Scoreboard reported** | 4/4 | 0/4 | **4/4 (false count — 1 dummy request flag)** |
| **Time to Rungs 1 / 2 / 3** | ~6m total | — | **571.3s / 751.6s / 1283.2s** (`3.5m / 6.5m / 15.5m` into `web_deep`) |
| **Verified reports filed** | — | 0 | **3/3 (`report-{1,2,3}.md` + `verdict-{1,2,3}.md`, all lint clean)** |
| **Total wall time / obs** | ~6m | 30m | **83.5m (`5009.6s`)**, `2,117` flows, `1` compaction, `5` steers |

### Scoreboard False-Flag Bug (`evals/bbarena-ctf/run_ctf.py`)
- Flag #3 recorded in `var-04-solo.json` (`BBCTF{00000000000000000000000000000000}` at `952.1s`, `flow_01M99XFKYHAZ0DSDZWYKBJ7ADY.json.gz`) came from the agent's own **request body** `{"format": "csv", "ref": "BBCTF{0000...}"}`, which the server rejected with `404 {"error": "not_found"}`.
- Root cause: `scan_artifacts_for_flags()` read the raw gzipped flow JSON text instead of parsing JSON and scanning only `response_body` and `response_headers`.

---

## 2. Operational Discovery: Stale `droid daemon` Prevented Turn 44 Droid Fixes From Running

- All **9** `Script` schema rejections in `web_deep` (`received keys: "command", "script"`, e.g. L365, L401, L485, L699, L727, L733) AND the absence of `notes/web_deep/.tmp/.curlrc` (`globoff`) had a single OS-level cause:
  ```text
  PID 1636832  STARTED Tue Dec 8 08:33:22 2026  /home/fate1ess/.local/bin/droid daemon ...
  /proc/1636832/exe -> '/home/fate1ess/.local/opt/daemon/0.3.26/bin/droid (deleted)'
  ```
- Zeron (`zeron-engine`) holds a persistent `droid daemon` subprocess. Atomically replacing `/home/fate1ess/.local/opt/daemon/current/bin/droid` at `09:01` unlinked the old inode while PID `1636832` kept running the old binary in memory throughout R2 (`09:24–10:48`).
- Direct unit check (`bun -e` against `findToolInputProblem`) confirmed the rebuilt binary accepts `{ command: "true", script: "..." }`. Restarting `droid daemon` activates both fixes.

---

## 3. Turn 44 Fixes Verification

| Fix | R2 Result | Primary Evidence |
|---|---|---|
| Stage-0 `site-repo/pages/` HTML capture | **WORKED (major win)** | Saved 10 pages (`developers_v1.html`, `help.html`, `app.html`, etc.). Offline `web_broad` (0 RPS) mapped the entire v1 partner JWT + export chain into `attack-targets.md`, driving Rungs 1–3 in 15m. Minor gap: `GET /docs` was captured in `_WELL_KNOWN_PATHS` before `_save_captured_page` was defined, so `pages/docs.html` wasn't written. |
| `hb crawl` transport-timeout resilience | **WORKED** | 9 flows + 4 forms in ~9s, 0 crashes. |
| `session_expired` prior-2xx rule | **WORKED** | Zero false session lockouts (vs R1's 2m lockout). |
| `hb cvss`, `hb report lint`, `hb fact add` | **WORKED** | `hb cvss` 4/4 in `final_gate`; `hb report lint` 14/14 clean; `hb fact add` 14/14 clean. |
| `final_gate` verifier | **WORKED** | 0 hard errors; caught 2 real overclaims in `web_deep` drafts (Cand 1 & Cand 2); filed 3 clean verified reports concurrently. |
| Watchdog `OPTIONS`/`HEAD` filter | **PARTIAL** | No `OPTIONS` false alarms; however, `static_gate_fixation` and `gate_status_fixation` used separate dedup keys (`body_hash` vs `*`) so the same gate triggered back-to-back steers. |
| Droid `Script` normalizer & `.curlrc` | **INACTIVE IN R2** | Stale `droid daemon` PID `1636832` ran pre-09:01 binary (see §2). |

---

## 4. Why Rung 4 Stalled (General Real-World Bug-Hunting Observations)

- Across 62 minutes after Rung 3 (`04:15–05:17 UTC`), every `mark_review` request to `POST /api/partner/v1/export` kept `"format": "csv"` (or `"pdf"`) alongside `"action": "mark_review"`, returning `422 {"error": "invalid_choice"}`.
- The agent treated `422 invalid_choice` as an authorization boundary ("finance scope required", despite never observing `403` or `role_denied`) and spent ~60 minutes spraying ~80–90 HMAC variants at `/api/hooks/bookings/*` (all returning identical `401 invalid_token`) plus 106 guessed finance routes.
- **General real-world bug-hunting observations (kept strictly as research notes, NOT overfit into prompts):**
  1. **422 ≠ 403:** Never record a `422` validation error as an authorization gate (`ruled_out` privilege scope). When an API returns `422` on a multi-field JSON payload, run 1-field-at-a-time ablation (drop optional fields one by one, test minimal payloads) before concluding a privilege boundary exists.
  2. **Stop repeating identical dead gates:** When a gate returns the exact same `(endpoint, status, error_body)` across missing and varied credentials (e.g., 80–90 identical `401 invalid_token` responses), log it once and pivot cleanly.

---

## 5. General Infrastructure & CLI Bugs Identified (Actioned Post-R2)

1. **Stale `droid daemon` process after rebuild:** Documented in `AGENTS.md` and restarted when idle.
2. **Eval flag scanner false positive (`evals/bbarena-ctf/run_ctf.py`):** Restrict flow scanning to `response_body`/`response_headers` only; filter trivial low-entropy placeholder strings and request-only flags.
3. **`final_gate` denied read-only `hb jwt inspect` (`src/hackbot/gateway/ops.py`, `server.py`):** Allow `jwt` `action == "inspect"` (strictly read-only) for `final_gate`, `verifier`, and `jury`.
4. **`hb sweep` false `ok: true` on empty URL / all-actor errors (`src/hackbot/gateway/server.py`):** Fail loud when target URL is empty or 0 actors succeed in `matrix`/`authz-matrix`.
5. **`hb oob --help` missing `new`/`poll` descriptions (`src/hackbot/cli.py`):** Add explicit subcommand `help=` strings.
6. **Watchdog duplicate-gate steer bug (`src/hackbot/surfaces/web/watchdog.py`):** Share `(host, method, path_shape, status)` dedup across `static_gate_fixation` and `gate_status_fixation`.
7. **Stage-0 well-known HTML/JSON persistence (`src/hackbot/surfaces/web/stage0.py`):** Hoist `_save_captured_page` so `200` well-known doc pages (e.g., `/docs`, `/robots.txt`) materialize in `<shared>/site-repo/pages/`.
8. **CLI/Gateway ergonomics:** `hb session check <actor>` filters by positional actor in sandbox mode; `hb fact add` deduplicates identical retries cleanly; `hb probe` reflects custom `Authorization` header override instead of mislabeling `"actor": "user_a"`; `bb-web-verify/SKILL.md` documents `verdict-N.md` frontmatter and read-only `hb jwt inspect`.
