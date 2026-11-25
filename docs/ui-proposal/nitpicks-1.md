# Nitpicks on `built/`: Round 1

First, what's **right**: the living Territory Strip (hollow quick, solid deep, double-height swarm, always-visible 590 px captions), the `This week` Lead Strip, the overall Zeron typography/density, and `narrow.png` all look genuinely native and calm. Seeing it run on a real seeded database validates the design.

---

## Ranked Nitpicks (highest impact first)

1. **Finding has no plain-English summary and uses a question as its headline** (`built/finding.png`, `built/home.png`) — Make agents write a short declarative title and a 1–2 sentence plain-English explanation when submitting a claim (falling back to the slice question only for old claims), because right now confirmed bugs look grammatically identical to reviewer questions on Home and a non-expert has to decode `cargo test` to learn what the bug actually does.
2. **Finding `More` leaks raw `CWE-345` and a non-clickable truncated `/tmp/...` path** (`built/finding.png`, `finding.luau:131–132`) — Pair the CWE with its plain-English kind (or omit bare CWE codes), and turn `Evidence` (`4 sealed files`) into a clickable row that opens/reveals the bundle instead of printing `/tmp/claude-1000/-home-fate1ess-...`.
3. **`Gateway · Off` on `How it's running` uses internal jargon and inverted copy** (`built/running.png`, `running.luau:139–141`) — `"Gateway"` + `"Agents' only way out of their sandbox"` + amber `"Off"` makes a non-expert wonder if the sandbox is broken or if `Off` is safer; rename it plainly (e.g., `Model gateway`) and match the description to its state (`Off — agents can't reach models right now` vs `On — sandboxed; models only`).
4. **Waiting list mixes questions between unanimous and split findings** (`built/home.png`) — `Does the login check run on /transfer?` (`Answer`) sits between `Review` and `Review`, departing from `AGREED.md`; sort strictly as unanimous findings → split findings → reviewer questions → stuck agents.
5. **Split verdict's two views run together without model names** (`finding.luau:88–91`) — Both sentences sit 2 px apart (`$zeron.space.hair`) in identical flat caption ink with no model attribution; separate them cleanly (`gap = "$space.2"`) with primary-ink lead labels naming each model (`Reviewer · GLM-5.3` / `Final look · Opus 4.6`).
6. **`P.Ask` text area defaults to 320 px wide instead of filling its card** (`parts.luau:241`) — `ds/text_area.luau` defaults to `w = 320` without `w_full = true`, shrinking both the in-place Reviewer Question reply box and the `Not a bug…` reason box; pass `w_full = true` and clear the draft after a successful send.
7. **Empty `Settings.Group` chrome renders on `Learned` when a list is empty** (`target.luau:305, 325–328`) — `Settings.Each` still draws an empty bordered box when `notes` or `learned` has 0 items (stacking an empty card above `"Nothing yet"`); guard both with `ui.show(#list > 0, ...)`.
8. **Raw CLI command (`hb orchestrator --hq`) in Home's banner and `Loop` row** (`init.luau:520`, `running.luau:132`) — Don't print shell flags in user-facing copy; explain in plain English (`"Hackbot's loop isn't running"`) with a Start button if the plugin can launch it, or a quiet copyable command outside the warning prose.
9. **`ledger-api` and `lumen-vault` share the exact same violet `[L]` tile** (`built/home.png`, `init.luau:65–71`) — Two adjacent targets with the same initial and same hue look like duplicates at a glance; avoid colliding hues on targets with the same initial or adjacent order.
10. **Raw snake_case stuck title on Home (`resume_session is stuck`) and wordy `nothing found` pass chips on Target** (`built/home.png`, `built/target.png`) — On Home's stuck row, pair the slice name with its plain question in the subtitle (e.g. `"arc-node · Can an expired ticket reconnect… · quiet for 24m"`) so a non-expert knows *what* is stuck; on Target, shorten `"nothing found"` to `"clear"` (or `"no lead"`) so completed skims don't read like failures or crowd narrow widths.
11. **`Full log` dumps a dead file path and clickable `Just now` / `Full log` rows lack a hover wash** (`init.luau:661`, `parts.luau:215–229`) — Replace the raw mono path at the bottom of `Full log` with a clickable `Open log file` action (as agreed in Round 2), and add `hover = { bg = "$hover" }` to clickable `P.event` rows so pointer rows actually respond.
12. **`"0 by you"` clutter on `How it's running`, plus `limit` stepper doesn't resync on poll** (`built/running.png`, `running.luau:95, 121`) — Omit zero counts from `Stopped`'s breakdown (`"4 didn't reproduce · 1 disproved"`, matching the legend rule), and keep the `Agents at once` stepper synced when `read().settings.max_parallel` updates externally.

---

## Verdict on Your 7 Items

1. **Raw model ids (`custom:opencode-go-deepseek-v4.1-flash`)** — **Fix.** Very jarring on `built/running.png`; format them like `built/finding.png` (`DeepSeek V4.1 Flash`, `GLM-5.3 Flash`).
2. **Empty gap on slices with no passes (`forward`, `put`, `verify`)** — **Fix.** Clearly visible dead space in `built/target.png`; omit the pass row when `#passes == 0`.
3. **Blank reserved hover line above Target's legend** — **Fix (without adding layout jump).** The hole above `All 14` is noticeable in `built/target.png`; share the legend's own single line — show the legend at rest, and swap it to `{slice} · {state}` while hovering a strip segment (you're not clicking the legend while hovering the strip). Zero hole, zero jump.
4. **Target caption (`source code` only) and `Rest`/`Hunt` vs `Pause`/`Resume`** — **Fix both.** Use **`Pause` / `Resume`** everywhere (including removing `"waits for you to say Hunt"` in `add_form`), and bring back the request count / target context on the target subtitle whenever it exists.
5. **Question hidden by `1 for you` on a target with a finding** — **Fix.** On `built/home.png`, `ledger-api` shows **two** blue segments directly under a badge saying `1 for you`, which contradicts itself; sum all `for you` items into **`2 for you`** so badge and blue segments always match 1-to-1.
6. **First run button is secondary instead of primary** — **Fix.** On `built/first.png`, `Add your first target` recedes into the glass; primary white fixes the screen's focal point immediately (and make `Add` primary inside `add_form` when adding the first target).
7. **`exit 1` under the control means nothing to a non-expert** — **Fix.** Replace with plain English (`"Same test, fixed input — failed as expected"`), and drop raw `exit 0` from Block 1's subtitle too (`"Run again in a sandbox, no AI"` is enough).

---

## Ranking the 4 Unbuilt Pieces

1. **Sidebar count** — Highest priority: without it there is no 5-second glance outside HQ (especially since we cut the title bar pill).
2. **`Ask about this`** — Second: essential on split verdicts and complex findings so a non-expert isn't forced into the biased, ended `Finder's chat`.
3. **Two findings both hunting the panel** — Third: reuse a **single** Hackbot `Finding` panel tab (swapping its claim in place when another finding is clicked) so clicking through `Waiting for you` doesn't stack five identical tabs named `"Finding"`.
4. **Composer chip** — Fourth: clean return path from any opened agent chat back to the target/finding; nice polish, lowest blocker.

---

## Verdict on the Finding Title Question

**Worth making agents write one (declarative title + 1–2 sentence summary).** Using the slice's question fails twice: on Home (`built/home.png`), confirmed High bugs (`Can a peer push out someone else's transaction?`) look identical to reviewer questions (`Does the login check run on /transfer?`), and slices with generic questions (`Is input checked before use?` on `forward` and `put` in `built/target.png`) become useless finding headlines. A slice asks a question; a finding should state the answer. Keep the slice question only as a fallback for existing untitled claims.
