# Part 2 — Blunt Critique of `current-proposal/` and the Merge

## First: What to Keep (Credit Where It's Due)

Before tearing into what's broken, `current-proposal/` clears the hardest bar immediately: **it actually looks like Zeron.** The dark-glass card framing (`$zeron.inset.bg`, `$zeron.settings.card`, `Settings.Section`, `Settings.Group`, `ListRow`, `Tile`, `Tabs`, `StatusIcon`) feels calm, native, and completely free of SIEM dashboard clutter.

Specifically, **five things here are genuinely strong and worth keeping:**
1. **Plain-English voice.** Copy like *"It reproduces"*, *"The control fails, as it should"*, *"A different model agreed"*, *"reproduced, control held, GLM agreed"*, and *"Tell the agents something about this target…"* is exceptional for a non-expert. Zero security posturing.
2. **"Waiting for you" at the very top of Home.** Leading with human decisions nails the 5-second priority order.
3. **The pass-by-pass columns on the Target page (`Quick pass | Deep pass | Swarm | Result`)** and their short human labels (`Suspicious`, `Clear`, `Found it`, `Didn't hold`, `Unsure`). That instinct—showing what *each* pass learned rather than collapsing a slice to one status—is smart.
4. **The "This week" honesty metrics on `health.png`** (*"Findings that held up: 6 of 10"*, *"Deep passes that beat the quick pass: 3 of 12"*, *"Stuck agents restarted: 2"*). Those directly answer *"how is Hackbot functioning?"* in plain English.
5. **The quiet `Activity` rail on `target.png`**—one line per real milestone, relative timestamps on the right, zero tool-call spam.

---

## Problems Ranked by How Much They Hurt

### Rank 1 (Critical): It hangs major UI pieces on data the brief explicitly says is unavailable
- **`health.png` → "Models" (`DeepSeek V4.1 Flash: 42% of 5 h`, `GLM-5.3 Flash: 11% of 5 h`)** is the very first section of Health. `BRIEF.md` explicitly warns: *"Hard or unavailable: model quota for every provider, duplicate detection against public reports. Don't hang the design on these."*
- **`claim.png` → "Similar report: One public issue touches this file. [Look]"** is built directly on public-report duplicate detection, which is unavailable.
- **`home.png` → `Today: 23 slices done · 5 claims · 1.4M tokens`** invents token telemetry that doesn't exist in SQLite (SQLite tracks *request* budget/spend per target, runs, slices, claims, facts, observations, cooldowns—not cross-provider token counters).
- **Fix:** Delete the provider quota bars, delete the fake public-dedup row, and replace token counts with real SQLite metrics (slices checked, claims raised, Brake 1/2 survival rate, target request spend). Surface quota only *reactively* when the orchestrator actually pauses on a provider limit (`Paused · DeepSeek limit hit`).

### Rank 2 (Critical): The 7-stage pipeline strip is conceptually false, mathematically self-contradictory, and breaks at 590 px
**Is the pipeline strip right, given that swarm is conditional and a slice can be in several stages? No—it's actively misleading on four counts:**
1. **It mixes four incompatible units across one `→` chain.** `Queued (31)` counts *slices*; `Quick (2)` and `Deep (1)` count *pass runs*; `Swarm (1 · 1 of 1 slots)` counts *workstreams* (which hold 3 agents, immediately contradicting the subtitle `"5 agents on 2 targets"` when the strip's spinning numbers sum `2 + 1 + 1 = 4`!); and `Check (0)`, `Review (1)`, `You (2)` count *claims*. Arrows imply one item flows left-to-right; these numbers cannot flow into each other.
2. **It lies about Swarm.** Putting `Deep → Swarm → Check` tells a non-expert that findings must go through a Swarm before Check. In reality, Swarm is a rare conditional escalation (and `claim.png` itself says *"Found by Deep pass"*, skipping Swarm completely).
3. **It cannot represent a slice in multiple stages.** Quick passes never close a slice, Quick and Deep can run in parallel on fresh targets, and a slice can be back in Deep/Swarm while an earlier claim sits in Review.
4. **At 590 px (`narrow.png`), it collapses into cramped, contextless numbers.** Seven columns squeeze into ~70 px each, the arrows vanish, and `wide()` strips every single `under` line—deleting `"3 of 5 held up"` (the one trust-building number in the entire strip!) and `"1 of 1 slots"`.
- **Fix:** Kill the 7-stage linear strip completely. Replace it with a **two-part honest strip** (stacks cleanly below 720 px):
  - **Running now** (honest live work, no fake arrows): `2 Quick · 1 Deep · 1 Swarm (3 agents)` + `1 in Review`, with live working rings and direct click to Agents.
  - **Brakes this week** (the actual verification funnel, all in one consistent unit—*claims*): `10 agent leads → 6 passed Check → 4 agreed in Review → 2 waiting for you` (plus `Deep beat Quick 3×`). That directly proves the machine works, especially during a 0-finding week.

### Rank 3 (High): Operational alerts and stalled agents are hidden from Home
- **Cooldown buried in the 4th tab:** In `health.png`, `api.ledger.dev` is returning HTTP 429 and cooling down for 11 minutes. On `home.png` (the default view), **there is zero signal of this anywhere.** `ledger-api` simply says `"Review has a question"`, leaving the user oblivious that hunting on `ledger-api` is currently stalled by rate limits.
- **Stalled agents have nowhere to appear:** `Waiting for you` only models findings and reviewer questions. When an agent hits 2 retries or produces no output for 25 minutes, it never surfaces for rescue.
- **`Agents 5` and `Activity` tabs are dead stubs in the fixture** (both fall through to rendering the `Targets` list on line 272 of `hq_proto_fixture.luau`).
- **Two competing `primary` white buttons on Home (`home.png`, `narrow.png`):** `+ New target` and `Review` both use `tone = "primary"`, breaking Zeron's own rule in `ds/button.luau` (*"The way on: one per screen"*). Visually, adding a rare new target shouts as loudly as reviewing a High-severity finding!
- **Fix:** Surface active host cooldowns, quota pauses, and stalled agents directly on Home (a slim warning `Banner` for cooldowns/pauses; stalled-agent rescue rows inside `Waiting for you` with `Open chat` and `Skip`). Demote `+ New target` to `tone = "secondary"` so `Review` is the sole primary white CTA on Home.

### Rank 4 (High): The Target page (`target.png`) is only half-honest and breaks core workflows
**Is the target page honest? Partially—and where it fails, it misleads badly:**
- *What's honest:* Showing `Quick pass | Deep pass | Swarm | Result` per slice truthfully reflects that Quick never closes a slice and Swarm is conditional.
- *Six ways it is dishonest or broken:*
  1. **The repeated pipeline header lies about slice totals:** `arc-node` has **14 slices**, yet the strip at the top shows `1 Queued, 1 Quick, 1 Deep, 1 Swarm` (= 4) while the table only displays 6 slices with no filters or counts for the missing 8 ruled-out/queued slices!
  2. **It promises an interaction the code makes impossible:** The section subtitle says `"14 in all · click a pass to open its chat"`, yet lines 337–345 wrap the **entire slice row** in a single `ListRow`. You cannot click Quick pass vs. Deep pass vs. Swarm separately!
  3. **At 590 px (`narrow()`), it silently erases active Swarms!** Line 326 wraps column 4 (`Swarm`) in `wide(...)`. On the user's common 860 px window, `validator key handling` reads `Quick: Clear | Deep: Unsure | Result: (blank)`—the active **3-agent Swarm disappears completely**! That is actively false on narrow screens.
  4. **Facts don't exist anywhere on the Target page.** Facts (including rejected claims turned into inherited memory) are central to how Hackbot gets smarter and avoids repeating mistakes. Hiding them makes Hackbot feel stateless and untrustworthy.
  5. **The bottom steering input is an unsubmitted orphan.** There is no Add/Save button, no list of notes you already left for agents, and no way to edit or delete old notes.
  6. **Slices show raw file paths (`crates/txpool/src/evict.rs`) without the slice's plain-English question**, and offer **no slice-level steering** (no way to escalate a slice to a Swarm, re-run Deep, or skip a slice).
- **Fix:** Replace the repeated pipeline with the **Territory Strip** (all 14 slices visible at once, hoverable with zero layout shift, filterable by state). Make each pass (`Quick`, `Deep`, conditional `Swarm`) an **actual clickable chip** that stays visible at 590 px (stacking cleanly onto line 2 below the slice title + question rather than deleting the Swarm column!). Add a **`Memory & Notes`** tab for persisted steering notes and inspectable/forgettable Facts, and inline slice expansion for runs + steering (`Send Swarm`, `Re-run`, `Skip`).

### Rank 5 (High): The Claim page (`claim.png`) asks a non-expert to decide without showing the actual evidence
1. **No Back / Breadcrumb navigation.** `claim()` omits breadcrumbs completely—once inside a claim, you're trapped.
2. **Evidence is summarized, not verifiable.** *"It reproduces"* truncates the command to one line with zero stdout or exit code. *"The control fails, as it should"* doesn't even show the control command (`"Same test with a fresh nonce"`). *"A different model agreed"* omits the **reviewer's actual note** (which exists in SQLite!). If a non-expert lost trust or wants to double-check before risking their bounty reputation, they hit a dead end.
3. **Opaque decision actions & missing Reject→Fact loop.** `"Stage draft"` sounds like git staging rather than plain English; `"Hold"` is ambiguous; `"Dismiss"` hides the critical fact that rejecting writes a **Fact** so future agents don't repeat the mistake—and gives no input to explain *why*.
4. **Actions sit *above* the evidence**, nudging a quick click before verification, and there is **no Reviewer Question view** for the `"Answer"` button on Home.
- **Fix:** Add `Breadcrumbs` + top-right `Open agent chat ↗`. Keep `current-proposal`'s wonderful plain-English headers (*"It reproduces"*, *"The control fails, as it should"*, *"A different model agreed"*), and put the **real reproduce command + sandbox output**, **real control command + sandbox output**, **verbatim reviewer note**, and **expandable evidence bundle** right inside them. Move the Brake 3 Decision Bar below the proof with crystal-clear actions (`Approve for submission`, `Hold`, `Reject → save as Fact` with an inline reason box, and explicit *"Hackbot never submits automatically"*). Add a proper **Reviewer Question** view so clicking `"Answer"` on Home actually works.

### Rank 6 (Medium-High): Does "Health" deserve to exist? **No.**
Look at all four blocks in `health.png`:
- **Active cooldown (`api.ledger.dev` 429)** → Must live on **Home** (and on the target row), not hidden in tab 4.
- **Models (5h quota bars)** → Unavailable data. Delete.
- **Parts (`Orchestrator`, `Gateway /run/hackbot/hb.sock`, `Sandbox`, `Submitting reports: Off`)** → Static plumbing + Linux socket path jargon. Nobody visits a tab to check if `Submitting reports` is still `Off`. When healthy, collapse all of this into a single clickable **`● Hunting · 4s`** pill in Home's header; if anything breaks, surface a red `Banner` on Home.
- **This week (`Findings that held up`, `Deep passes that beat quick pass`, `Stuck agents restarted`)** → Genuine gold! Promote to Home's **How Hackbot is working** strip and the on-demand **Engine Inspector**.
- **Fix:** Delete the `Health` tab. Make the `● Hunting · 4s` badge in Home's header an interactive **Engine Pill** that opens the on-demand **Engine Inspector** (`hq.view = "engine"`), holding loop status, active cooldowns, weekly pass effectiveness, concurrency/pause controls, and the toggleable Plain-English / Raw-JSON event log.

### Rank 7 (Medium): Narrow-window polish and DS hygiene
- **`narrow.png` wraps Row 2's title (`... on / \n transfer?`) awkwardly** while the `Question` badge floats detached in mid-air because `Settings.Row` puts `badge` inline beside wrapping labels. Putting the status/severity tag on the metadata line or leading eyebrow prevents broken wrapping at 590 px.
- **Fixed `p = "$space.6"` wastes 64 px horizontally at 590 px** (Zeron's `board.luau` and `auto_page.luau` tighten to `$space.4` below 640 px).
- **`coverage()` on Home (`120 × 4 px` smooth bar)** is non-interactive, mixes dead-ends with findings in green, and gives no slice-level visibility—upgrading it to the interactive **Territory Strip** (discrete slice segments + reserved zero-jump hover caption) makes every target row come alive at 590 px and 1900 px alike.
- **`flow()` uses static `bg = "$zeron.settings.card"`** instead of `material.pick("$zeron.settings.tint", "$zeron.settings.card")` like `Settings.Group`.

---

## Fair Comparison: Part 1 vs. `current-proposal/` — The Verdict & The Merge

**Neither pure version beats the merge—though Part 1 wins on architecture, honesty, and 5-second/1-hour fit, while `current-proposal/` wins on proven Zeron visual rhythm and microcopy.**

| Area | Winner | What enters the final merged design |
|---|---|---|
| **Visual grammar & density** | `current-proposal/` | Exact Zeron `Settings.Group` / `ListRow` / `Tile` / `Tabs` / `StatusIcon` restraint; tight, dark-glass native feel |
| **Microcopy & tone** | `current-proposal/` | Human phrasing (*"It reproduces"*, *"The control fails, as it should"*, *"A different model agreed"*, *"Suspicious" / "Clear" / "Found it" / "Didn't hold"*) |
| **Top-level architecture** | **Part 1** | Ambient shell presence + single priority-ordered Home; **kill `Health` tab** in favor of clickable `● Hunting · 4s` **Engine Pill** → on-demand Engine Inspector; active alerts promoted onto Home; only **one** primary white CTA (`Review`) |
| **Showing how Hackbot works** | **Part 1 + Merge** | Kill the lying 7-stage pipeline; fuse **Running now** (honest live slots) + **This week's brakes** (consistent claim funnel + *"Deep beat quick"* honesty rate) + **Interactive Territory Strip** on every target |
| **Lower Home organization** | **Merge** | Keep `current-proposal`'s crisp lower `Tabs`, reduced cleanly to **`Targets` · `Agents` · `Activity`** (3 real, fully populated tabs—no `Health`!) so Home stays above-the-fold at 590 px while giving 1-click access to all live agents and the plain-English activity story |
| **Target Atlas (`target`)** | **Merge** | Keep `current-proposal`'s multi-pass honesty (`Quick` / `Deep` / `Swarm`) + `Open swarm` button + `Activity` rail; upgrade with the **Interactive Territory Strip**, **individually clickable per-pass chips that never hide Swarm at 590 px**, slice questions & inline expansion, and a dedicated **`Memory & Notes`** tab (persisted Notes + inspectable/forgettable Facts) |
| **Claim & Question (`claim`, `question`)** | **Merge** | Keep `current-proposal`'s *"Why to believe it"* structure; add `Breadcrumbs`, real reproduce/control commands + sandbox output, verbatim reviewer note, expandable evidence bundle, safe bottom Brake 3 Decision Bar with **Reject → Fact** reason loop, and a complete **Reviewer Question** reply view |

This merged design is built in full in `out/hq_neon_fixture.luau`.
