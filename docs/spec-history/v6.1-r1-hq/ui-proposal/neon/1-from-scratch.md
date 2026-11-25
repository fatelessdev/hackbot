# Part 1 — Hackbot HQ, From Scratch

## 1. Starting From the Person, Not the Schema

The fastest way to ruin Hackbot HQ is to mirror its SQLite tables in the UI: a Programs tab, a Targets tab, a Slices table, a Runs log, a Claims queue, a Health dashboard. That builds a database admin panel for a security engineer.

The actual person is **one non-security-expert** running an autonomous researcher mostly unattended on **one Linux laptop**, inside a Zeron window that is often **860 px wide** (leaving **590 px** after the 270 px sidebar) and sometimes **1900 px** wide. They hate jargon (`CWE-345`, `gate1=pass`, `falsifier`, `bwrap`, `strikes=2`) and they hate visual noise (KPI tiles, blinking gauges, nested boxes).

Everything HQ does has to serve **three horizons of attention** and **five moments that decide whether they keep using it or turn it off**.

### The Three Horizons

| Horizon | Frequency | The human's real question | What fails here |
|---|---|---|---|
| **5 seconds** | 5–15×/day (glance between tasks) | *"Is it alive? Does anything need me right now?"* | Having to click into a page, switch tabs, or decode 6 counters to find out nothing is broken and 1 finding is ready. |
| **1 minute** | 2–3×/day (coffee check-in) | *"What happened while I was away? Where are my agents spending time/quota? Is this finding worth opening?"* | Raw JSON event logs, chronological noise that hides current state, or forcing them to open 4 agent chats just to see progress. |
| **1 hour** | Few×/week (deep review & steering) | *"Do I actually believe this finding enough to submit it? How is Hackbot functioning as a machine—is it smart or wasting money? Where should I point it next?"* | Unverifiable AI summaries, no path from evidence to the real Zeron chat, no way to teach agents domain boundaries, and zero visibility into what the brakes caught. |

### The Five Moments That Matter

1. **A finding lands (Brake 3 — You).** High anxiety for a non-expert. Submitting a false positive burns credibility with a program; ignoring a real bug leaves money on the table. They don't want a security scorecard—they want a **courtroom brief**: plain-English impact, the exact **Reproduce vs. Control** sandbox proof (no AI), the **independent second model's** critique (proving it tried to break the claim), and a one-click way to **open the agent's real Zeron chat beside the evidence** so they can ask naive questions before deciding.
2. **An agent stalls.** Quota, cooldown, or a spinning loop is silently wasting time or money. They need one plain sentence (*"No progress for 24m on `p2p-auth` · 2nd retry"*, or *"Paused: Claude quota hit"*) and direct rescue actions right there: **Open chat**, **Retry**, or **Skip**.
3. **Nothing was found all week.** *This is the default state of real bug hunting.* If HQ leads with an empty `Findings (0)` table, the tool looks dead or broken. At zero findings, HQ must prove **forward motion and saved embarrassment**: territory covered and cleanly ruled out, facts accumulated, and *how many false leads Brake 1 (Check) and Brake 2 (Review) killed before bothering the human*.
4. **They want to steer.** Steering happens at three altitudes:
   - *Target altitude*: leave a persistent **Note to agents** in plain English (*"Ignore admin endpoints—VPN only. Focus on webhook verification."*), pause/resume a target, adjust priority.
   - *Slice altitude*: skip a dull area, re-probe, or escalate a tough slice to a **Swarm** (a real Zeron workstream).
   - *Agent altitude*: open any running agent's ordinary Zeron chat (ideally split beside HQ on wide windows) and talk to it in Zeron's normal composer.
5. **They lost trust in it.** Maybe a weak claim slipped through, spend jumped, or the bot keeps chasing something already ruled out. Trust is rebuilt by **radical traceability on demand**: seeing the Brake Funnel (proving Check & Review reject most raw claims), inspecting the deterministic orchestrator's actual tick/retry/cooldown ledger, viewing/correcting the **Facts** agents inherit, and seeing every claim trace cleanly back to exit codes and raw chat transcripts.

---

## 2. Exploring the Search Space (Four Genuinely Different Form Factors)

Before committing, let's test four fundamentally different shapes across Zeron's full plugin + shell surface—including one that is **not a page at all**.

### Form Factor 1: The Ambient Shell + Orchestrator Stream *(Not a page)*
- **Core idea:** Hackbot HQ has **no dedicated sidebar page**. Instead, it dissolves completely into Zeron's existing chrome:
  - A sidebar section (via Daemon hook W1, like `Workstreams`) lists targets as collapsible project trees, with running quick/deep/swarm agents nested as live `SessionRow` chat entries underneath.
  - Clicking a target opens a **Target Feed Chat**—a Zeron session where the deterministic orchestrator posts quiet `ds/activity`-style event groups (*"Finished 3 quick passes · learned 2 facts"*), findings appear inline as `ds/review_card` cards, and typing in `#chat-composer` saves a persistent **Note to agents**.
  - Clicking a finding card opens a Brake 3 review tab (`zeron.tab`) in Zeron's right panel.
  - A compact status pill in `#titlebar-actions` handles the 5-second glance from anywhere.
- **What it's brilliant at:**
  - Zero context switching. At 5 seconds, you never even leave your coding chat.
  - Looks 100% native to Zeron because it *is* Zeron's sidebar, transcript, composer, and panel.
  - Jumping into any agent's chat to steer is one click from the sidebar tree.
- **Where it fails:**
  - **Chronology destroys spatial state.** In a scrolling chat feed, *"which 14 of 24 slices are done, which ones only had a quick pass, and what facts were learned?"* gets buried under newer log lines. You can't see how Hackbot is functioning as a whole.
  - **Sidebar bloat.** At 270 px shared with Projects, Pinned chats, and Workstreams, 6–20 targets × active agents turns the sidebar into an unscrollable wall.
  - **Cramped Brake 3 review.** On an 860 px window, inspecting a reproduce command, a control command, sandbox output, and a reviewer's critique inside a 360 px side panel is miserable.

### Form Factor 2: The Mission Control / Automations Board *(Structured Multi-Tab Page)*
- **Core idea:** A standard plugin page (`zeron.page`) modeled directly on `missions_page.luau` and `auto_list.luau` / `auto_detail.luau`: top-level `Tabs` (`Decisions` · `Targets` · `Runs` · `Health`), a sortable `DataTable` of targets/runs, and drill-down detail pages with an isometric `auto_flow`-style pipeline diagram (`Quick → Deep → Swarm → Check → Review → You`).
- **What it's brilliant at:**
  - Scales cleanly to dozens of targets in sortable, searchable tables.
  - Zero new Daemon hooks needed; fits `pages.add` out of the box.
  - Familiar admin-panel mental model for engineers who live in CI/CD tables.
- **Where it fails:**
  - **Fails the 5-second check.** Requires navigating into the page, then mentally joining across tabs (*"Why is target X idle? Let me switch to Health... oh, cooldown... now back to Targets"*).
  - **Multi-column `DataTable` chokes at 590 px.** Four or five columns truncate into illegible slivers on the user's common 860 px window.
  - **Pipeline diagrams lie.** A slice doesn't move cleanly left-to-right through 6 boxes: quick pass never closes a slice, quick and deep can run concurrently on fresh targets, swarm is conditional, and one slice can be back in deep pass while a previous claim is in Review.
  - **Feels like enterprise telemetry**, not a calm, opinionated Zeron native experience.

### Form Factor 3: The Spatial Territory Atlas *(Live `ui.canvas` Visual Workspace)*
- **Core idea:** HQ opens directly onto an interactive `ui.canvas` map of all targets and their slices—a dark, architectural bento of slice cells that pulse gently where agents are actively digging, dim as slices are ruled out, flare violet when a Swarm deploys, and draw subtle hairlines to a shared Facts pool when knowledge transfers. Clicking any cell opens a floating inspector or side panel.
- **What it's brilliant at:**
  - **Visceral answer to *"how is Hackbot functioning?"* and *"nothing found all week."*** Even at zero findings, watching territory turn from raw to explored to ruled-out feels genuinely alive, smart, and unforgettable.
  - Instant spatial pattern recognition at 1 hour: spotting neglected attack surfaces or recurring dead-end clusters at a glance.
- **Where it fails:**
  - **Terrible for Brake 3 verification and reading.** Reviewing code commands, exit outputs, and a skeptic's reasoning requires crisp typographic hierarchy, not a spatial map.
  - **Collapses at 590 px** or at 25 targets × 30 slices (cells shrink below clickable size, forcing pan/zoom).
  - **High risk of looking "not like Zeron."** Custom spatial canvases drift easily into "cybersecurity NOC" visual noise if they carry the whole screen instead of serving as a surgical instrument.

### Form Factor 4: The Split-Altitude Desk *(Ambient Shell Pulse + Single-Column Editorial Briefing + Inline Territory Strip + Split Dossier)*
- **Core idea:** Reject the false choice between "ambient shell" and "dedicated page," and reject database-table tabs altogether. Combine **two tightly coupled altitudes**:
  1. **Ambient in Zeron's shell (5 seconds, 0 clicks):** A quiet badge on the `Hackbot HQ` sidebar page *only when human action is needed*, a whisper-quiet live status pill in `#titlebar-actions` with a `HoverCard` summary, and active Swarms living as first-class Zeron `Workstreams` (exact approved mockup!).
  2. **The HQ Page (`zeron.page`) — organized by *attention*, not *tables*:** No top-level tab bar. One calm, single-column **Briefing** (reading-width 590–860 px, identical rhythm to Zeron's `Settings.Page` and `board.luau`) that adapts its own priority:
     - **One-sentence Pulse** + clickable **Engine Pill** in the header (replaces any "Health" page).
     - **Waiting on you** (findings ready for Brake 3, reviewer questions, stalled agents — disappears cleanly when empty).
     - **Active Targets**, each carrying **The Territory Strip** — a razor-thin, interactive, one-segment-per-slice mosaic bar right inside the target row that gives Form Factor 3's spatial clarity in 10 pixels of height!
     - **The Glass Box** directly underneath: a frameless 7-day **Brake Funnel** (*how many claims Check and Review caught*) + a plain-English **Loop Story** of what Hackbot just did.
  3. **Deep Drill-Downs that stay connected to Zeron's chats:**
     - **Claim Dossier** (Brake 3 courtroom brief with Reproduce vs. Control proof and independent Review, plus one-click split to open the originating agent's real Zeron chat right beside it).
     - **Target Atlas** (expanded Territory Strip, honest multi-pass slice rows, and a first-class **Notes & Facts** tab to steer future agents and audit inherited memory).
     - **Engine Inspector** (only opened on demand from the Engine Pill when troubleshooting or rebuilding trust).

---

## 3. The Commitment: Form Factor 4 — The Split-Altitude Desk

**Why it wins:**
- **5 seconds:** Zero clicks if you're in a chat (sidebar badge + `#titlebar-actions` HoverCard); <1 second if you open HQ (the single-sentence Pulse + Waiting on You card).
- **1 minute:** Scroll one calm column—see what needs you, scan the Territory Strips to see where agents are working, read the 4-line Loop Story and Brake Funnel. Done.
- **1 hour:** Click a finding for an unhurried courtroom review with the agent's real Zeron chat split beside you; click a target to inspect every pass on every slice, correct inherited Facts, write steering Notes, or launch a Swarm; click the Engine Pill to inspect the deterministic loop down to raw events.
- **590 px AND 1900 px:** Everything is designed mobile-first for a 590 px column (no wide tables, no side-by-side KPI grids that wrap awkwardly). At 1900 px, the reading column centers cleanly (max 820 px, like `board.luau`'s 960 / `Settings.Page`'s 640) and **opens the Claim Dossier or live Agent Chat in Zeron's right panel / split pane beside the Briefing**, turning wide screens into a true side-by-side desk without changing the page's layout grammar.
- **Looks 100% like Zeron:** Built strictly from `@ds/settings` (`Group`, `Row`, `Rule`), `@ds/list_row`, `@ds/text`, `@ds/badge`, `@ds/banner`, `@ds/status`, `@ds/tabs`, `@ds/tile`, `@ds/layout` (`Breadcrumbs`, `Divider`, `KeyValue`), `@ds/stat`, and Zeron's glass/hairline tokens.

### The One Thing People Would Remember: **The Territory Strip + The Brake Honesty Line**

Every autonomous AI tool feels like a black box with a spinner. What people will remember about Hackbot HQ is **the Territory Strip** on every target paired with **the Brake Honesty Line**:
- On every target row sits a crisp, hairline-spaced strip of micro-segments—**one segment per slice of that target**. You don't read *"14 slices, 6 quick, 2 deep, 4 dead_end"*. You *see* the target's attack surface like a genome bar: faint track where nothing has run, quiet half-filled notch where a Quick pass skimmed it (visibly *unclosed*!), calm blue pulse where a Deep pass is digging, Zeron's dusk-violet bar where a Swarm is deployed, dark quiet solid where a slice was cleanly ruled out, amber where one stalled, emerald where a claim landed. Hover any slice to read its 1-line status in a reserved caption slot (zero layout jump); click it to jump straight there.
- Directly below the targets sits one frameless typographic line—**the Brake Honesty Line**:
  `14 agent leads  →  6 failed re-run  →  5 disproved by second model  →  3 shown to you`
  No dashboard box. Just plain truth proving the machine is skeptical on your behalf, especially on a week with zero findings.

---

## 4. Every Surface, Component, and Token

### Surface 0: Ambient Shell Presence *(Always live, outside the HQ page)*

1. **Sidebar Page Row** (`zeron.page { id = "hq", title = "Hackbot HQ", icon = "shield-check" }`):
   - Shows a quiet count pill (`@ds/badge` `Count`, `tone = "neutral"` when 1+ findings wait; `tone = "warning"` if an agent is stalled/paused) *only* when human action is needed. Zero = clean row, no badge.
   - *Daemon hook earned:* Add an optional reactive `badge: () -> { n: number, tone: Tone? }?` field to `zeron.page` (matching the `Hackbot HQ [3]` count already drawn in `zeron/reference/workstream-mockup-user-approved.png`). **Cost:** ~25 lines in `apps/zgx/ui/screens/shell/sidebar.luau` + plugin registry. **Payoff:** Makes the 5-second check truly zero-click without cluttering `#sidebar` with extra sections.
2. **Active Swarms in `Workstreams`** *(existing W1 hook, zero new Daemon code)*:
   - Because a Hackbot Swarm *is* a real Zeron workstream, running Swarms appear under `Workstreams` with their target `Tile` and nested slice agents, using `lead_cards.luau` above the composer and `agents_tab.luau` in the right panel.
3. **Title Bar Pulse Pill** (`zeron.place { at = "#titlebar-actions", before = ... }` — pure plugin `ui.add`):
   - A tiny 24 px quiet button (`@ds/status` `StatusIcon { kind = "working", size = 14 }` while hunting; amber `danger-triangle` when paused/stalled; hidden when completely idle with 0 waiting).
   - Hovering opens a `HoverCard.Card` (`w = 260`) showing: loop state + heartbeat age, active agents, waiting count, and `"Open Hackbot HQ"`. Clicking jumps straight to HQ (`zeron.open`).
4. **Agent Chat Context Strip** (`zeron.place { at = "#chat-composer", before = ... }` — pure plugin `ui.add`, shown *only* when the open chat belongs to a Hackbot run):
   - A single slim hairline row (`h = 28`, `$text.tertiary`, `$font.size.xs`) above the composer:
     `Hackbot · arc-node › mempool · Deep pass · 3 facts inherited · [Back to HQ]`
   - Tells the user *why* this chat exists and gives one-click return to HQ.

---

### Surface 1: Home — The Briefing (`hq.view = "home"`)

**Layout container:** Centered `ui.scroll` column (`fade = { 16, 16 }`, `fade_overflow = true`), responsive gutter (`$space.4` below 640 px, `$space.6` at 640 px+, matching `board.luau` and `auto_page.luau`), inner column `max_w = 820`, vertical rhythm `gap = "$space.6"`.

#### Wireframe — Narrow (590 px, the common window)

```
┌─────────────────────────────────────────────────────────────┐
│ Hackbot HQ                         [● Hunting · 12s] [+ Add]│
│ 1 finding passed both checks and is waiting for your call.  │
│ 2 agents probing arc-node; api.kestrel cooling down (4m).   │
│                                                             │
│ WAITING ON YOU                                            2 │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ ● High · Stale TxAnnounce evicts another user's tx      │ │
│ │   arc-node · mempool     [Check ✓] [Review ✓]  Review › │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ? Reviewer question · Is /internal/sync reachable?      │ │
│ │   vault-api · sync-auth             [Review ?] Answer › │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ▲ Stalled 24m · p2p-auth (2nd retry, no output)         │ │
│ │   arc-node · Deep (Claude)      [Open chat]    [Skip]   │ │
│ └─────────────────────────────────────────────────────────┘ │
│   1 other candidate being checked by second model…          │
│                                                             │
│ TARGETS                                           3 active  │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ [A] arc-node   Repo · Active        ◌ Swarm + 1 deep    │ │
│ │     ████▓▓▓░░░░▓▓▓▒▒▓█  (14 slices · 42% req budget)    │ │
│ │     mempool · Swarm active (lead + 2) · 1 waiting       │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ [V] vault-api  App · Active            ◌ 1 deep · 1m    │ │
│ │     ██▓▓░░░░░░          (10 slices · 68% req budget)    │ │
│ │     1 reviewer question · 6 facts learned               │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ [K] kestrel    Repo · Cooling 4m           Idle · 18m   │ │
│ │     ██████████          (10/10 checked · 0 findings)    │ │
│ │     Host cooling down · 8 areas cleanly ruled out       │ │
│ └─────────────────────────────────────────────────────────┘ │
│                                                             │
│ THIS WEEK · HOW THE BRAKES HELD                    Engine › │
│   14 leads   →   6 failed check   →   5 disproved   →  3 you│
│   2 approved · 1 waiting · 11 new facts saved from rejects  │
│                                                             │
│ RECENT ACTIVITY                                             │
│   │ 2m   Review agreed on "Stale TxAnnounce eviction"     › │
│   │ 14m  Check failed "Header smuggling" — saved as Fact  › │
│   │ 41m  Started Swarm on arc-node / mempool (lead + 2)   › │
│   │ 2h   Quick pass finished 4 slices on vault-api        › │
└─────────────────────────────────────────────────────────────┘
```

#### Wireframe — Wide (1900 px)
The centered Briefing column (`max_w = 820`) stays calm and readable. Clicking any **Waiting on you** item or **Open chat** either navigates cleanly or (when using Zeron's split / right panel) opens the **Claim Dossier** or **Agent Chat** beside the Briefing—just like `board.luau` opens PRs in `viewer.luau`! No stretching a single list row across 1600 px.

#### Piece-by-Piece Component & Token Map (Home)
- **Header row**:
  - `Text { "Hackbot HQ", style = "title", heading = 1 }` (`$font.size.xxl`, `$font.weight.semibold`, `$text.primary`).
  - **Engine Pill** (clickable button opening `engine` view): `ui.button` with `bg = "$zeron.secondary.bg"`, `hover = { bg = "$zeron.secondary.hover" }`, `rounded = "$radius.full"`, `h = 28`, `px = "$space.2"`, `gap = "$zeron.space.tight"`, holding `StatusIcon { kind = "working" | "limited" | "failed", size = 13 }` + `Text` (`style = "caption"`, `tone = "primary"`, `tabular = true`, e.g., `"Hunting · 12s"` or `"Paused · quota"`).
  - `+ Target`: `Button { tone = "secondary", size = "sm" }` with `Icon { name = "plus", size = 14 }`. (Secondary, NOT primary—adding a target is rare; reviewing a finding is the hero action.)
  - **Pulse Sentence**: `Text { summary_line, style = "body", tone = "secondary", wrap = true }` right below the title (`gap = "$space.2"`).
- **Waiting on you section** *(hidden via `ui.show` when count == 0)*:
  - `SectionTitle { "Waiting on you", trail = Badge.Count { n = count, tone = "accent" } }` inset by `Settings.inset()` (`17 px`) so text aligns with the rows inside the card (exact Zeron Settings rule!).
  - `Settings.Group` (`rounded = "$radius.xl"`, `bg = material.pick("$zeron.settings.tint", "$zeron.settings.card")`, `border_color = "$zeron.settings.edge"`, hairlines `$zeron.settings.rule`).
  - Each row is a `ListRow` (`depth = "flat"`, edge-to-edge `$hover` wash, zero inner corners!) containing:
    - Left lead: `Badge.Dot` (`$danger` / `$warning` for severity) or `StatusIcon` (`kind = "input"` for reviewer question, `kind = "approval"` / `danger-triangle` for stalled agent).
    - Title: `FadeText` (`$font.size.md`, `$font.weight.medium`, `$text.primary`).
    - Sub-line: `Text` (`style = "caption"`, `tone = "tertiary"`) with target + slice name, plus compact `Badge` (`size = "sm"`, `tone = "success" | "info" | "warning"`) for Check/Review state.
    - Right action: chevron (`Icon { name = "alt-arrow-right", size = 14, color = "$text.tertiary" }`) for claims/questions; inline `Button { "Open chat", tone = "secondary", size = "xs" }` + `Button { "Skip", tone = "ghost", size = "xs" }` for stalled agents.
  - Quiet in-flight whisper beneath the card (if any candidate is mid-Check or mid-Review): `ui.row` inset by `Settings.inset()`, `StatusIcon { kind = "working", size = 12 }` + `Text { "1 candidate being reviewed by independent model…", style = "caption", tone = "tertiary" }`.
- **Targets section**:
  - `SectionTitle { "Targets", trail = Text { "3 active", style = "label", tone = "tertiary" } }`.
  - `Settings.Group` of `ListRow`s. Each row (`px = "$space.4"`, `py = "$space.3"`, `gap = "$space.2"`):
    - Top line: `Tile { label = target.name, hue = target.hue, size = 20 }` + `Text { target.name, weight = "$font.weight.medium" }` + quiet `Text { "Repo · Active", style = "caption", tone = "tertiary" }` + flexible spacer + live activity (`StatusIcon { kind = "working", size = 13 }` + `Text { "Swarm + 1 deep", style = "caption", tone = "secondary" }`, or amber `Badge` if cooling down/paused).
    - Middle line: **The Territory Strip** — a row of equal-flex rounded bars (`h = 8`, `gap = "$zeron.space.hair"`, each segment `rounded = "$radius.sm"`, `grow = 1`, interactive `on_hover` updating a local `hovered_slice` state!) colored strictly with Zeron tokens:
      - `claimed` / waiting finding: `$zeron.tone.success.ink` (or `$danger` if high waiting)
      - `swarm` active: `$accent` (dusk violet)
      - `deep` active: `$zeron.tone.info.ink`
      - `quick` active: `$text.secondary`
      - `quick_done` (not yet deep): half-opacity notch (`bg = "$border.strong"`, bottom accent hair) — visually distinct from closed!
      - `dead_end` (ruled out): `$zeron.secondary.bg` with subtle check/solid quiet tone (`$text.disabled`)
      - `blocked` / stalled: `$zeron.tone.warning.ink`
      - `queued` (untouched): `$border.subtle`
    - Bottom line (**reserved 1-line height so hover never shifts the page!**): defaults to target stats (`"14 slices · 8 ruled out · 6 facts · 42% req budget"`); while hovering any segment on the Territory Strip, smoothly swaps in place to that slice's summary (`"mempool · Swarm active (lead + 2) · 1 finding waiting"`).
- **This week · How the brakes held** *(frameless on the page, zero card borders — Zeron's `ds/stat` philosophy!)*:
  - `SectionTitle { "This week · How the brakes held", trail = Link { "Inspect engine", size = "sm", tone = "quiet" } }`.
  - A clean `Divider {}`, then a wrapping horizontal funnel row (`gap = "$space.4"`, `flex_wrap = true`) of 4 plain `Stat` figures with subtle `→` arrows (`Icon { name = "arrow-right", size = 12, color = "$text.tertiary" }`) between them:
    - `Stat { value = "14", label = "agent leads" }`
    - `Stat { value = "6", label = "failed sandbox check", tone = "$text.secondary" }`
    - `Stat { value = "5", label = "disproved by review", tone = "$text.secondary" }`
    - `Stat { value = "3", label = "shown to you", tone = "$zeron.tone.success.ink" }`
  - Beneath it, one caption line: `"1 approved · 1 rejected (saved as Fact) · 1 waiting · 11 facts learned this week."`
- **Recent Activity**:
  - `SectionTitle { "Recent activity" }`.
  - Compact vertical ledger (max 5–6 meaningful entries, never tool-call spam!) with a quiet 1 px vertical guide (`$zeron.tree`, exact `ds/activity` / `ds/tree_line` grammar), tabular relative age (`2m`, `14m`, `41m` in `$text.tertiary`), plain-English sentence, and subtle click-through to the claim, slice, or chat.

---

### Surface 2: Claim Dossier (`hq.view = "claim"`) — *The Brake 3 Courtroom Brief*

Built to let a non-expert decide with complete confidence in 1 minute or spend 20 minutes digging deep.

```
┌─────────────────────────────────────────────────────────────┐
│ Hackbot HQ › arc-node › Claim #19        [Open agent chat ↗]│
│                                                             │
│ [High] Stale TxAnnounce evicts another user's pending tx    │
│ mempool/tx_pool.rs · CWE-345 · Found 18m ago                │
│                                                             │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ ✓ Check (Sandbox, no AI)   Reproduce exited 0; control 1│ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ✓ Review (GPT-5.4, blind)  Confirmed; could not disprove│ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ● You (Final brake)        Waiting for your decision    │ │
│ └─────────────────────────────────────────────────────────┘ │
│                                                             │
│ WHAT THIS MEANS                                             │
│ Any connected peer can send an old transaction announcement │
│ with a stale nonce and force the node to drop a different   │
│ user's valid pending transaction from the mempool...        │
│                                                             │
│ SECOND MODEL'S REVIEW (GPT-5.4 · independent of Claude)     │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ "Checked whether nonce eviction is intended rate-limit  │ │
│ │ behavior. It isn't: the victim's sender key is never    │ │
│ │ compared against the announcer. Control passes cleanly."│ │
│ └─────────────────────────────────────────────────────────┘ │
│                                                             │
│ SANDBOX PROOF (RE-RUN WITHOUT AI)                           │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ 1. Reproduce · must succeed                   [Passed]  │ │
│ │ $ cargo test -p arc-mempool --test replay stale_evicts  │ │
│ │   test stale_announce_evicts_peer ... ok (exit 0, 1.4s) │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ 2. Control · must fail                        [Passed]  │ │
│ │ $ cargo test -p arc-mempool --test replay fresh_keeps   │ │
│ │   test fresh_announce_keeps_pool  ... ok (exit 0, 1.1s) │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ › Sealed evidence bundle (4 files · sha256 verified)    │ │
│ └─────────────────────────────────────────────────────────┘ │
│                                                             │
│ ─────────────────────────────────────────────────────────── │
│ [Approve for submission]  [Ask agent ↗]  [Reject → Fact]   │
└─────────────────────────────────────────────────────────────┘
```

*(When Brake 2 paused with a **Question** instead of agreeing, a soft `$zeron.tone.info.wash` `Callout` appears right under the 3-Brake Card displaying the exact question with a 1-line `TextField` + `"Send answer & re-check"` button, replacing the primary Approve button until Brake 2 finishes.)*

#### Piece-by-Piece Component & Token Map (Claim Dossier)
- **Top bar**: `Breadcrumbs` (`Hackbot HQ › arc-node › Claim #19`) + right-aligned `Button { "Open agent chat", tone = "secondary", size = "sm" }` with `Icon { name = "split-columns", size = 14 }` (opens the originating Zeron chat beside HQ on wide windows, or navigates to it on narrow windows).
- **Title block**: `Badge { "High", tone = "danger", size = "md" }` + `Text { claim.title, style = "title", wrap = true }`, sub-line in `Text { style = "caption", tone = "tertiary" }` with path, CWE, found time, and which run found it (*"Found by Swarm · slice-07-mempool"*).
- **Three-Brake Ledger**: `Settings.Group` with 3 `Settings.Row`-like lines (each showing `StatusIcon` in `$zeron.tone.success.ink` / `$zeron.tone.info.ink` / `$accent`, the brake's plain name + mechanism in parentheses—`(Sandbox, no AI)` and `(GPT-5.4, evidence only)`—and its 1-line verdict).
- **Plain-English Explanation**: Bare prose (`Text { style = "body", wrap = true }`, `$zeron.prose.line`) under a `SectionTitle { "What this means" }` — no card box around readable prose!
- **Independent Review Card**: Quiet `Surface` (`bg = "$zeron.settings.note"`, `rounded = "$radius.xl"`, `border = 1`, `border_color = "$zeron.settings.edge"`, `p = "$space.4"`) quoting the second model's critique verbatim, with the model family badge proving independence from the finder.
- **Sandbox Proof Card**: `Settings.Group` containing:
  - Block 1 (`Reproduce · must succeed`): header row with `Badge { "Passed", tone = "success", dot = true }`, then a quiet `$zeron.prose.code.bg` well (`rounded = "$radius.md"`, `border_color = "$zeron.prose.code.edge"`, `p = "$space.3"`) holding the command and stdout snippet in `Text { style = "mono" }`, plus a copy `IconButton`.
  - Block 2 (`Control · must fail`): identical visual pairing, proving the test is not a false-positive harness.
  - Expandable row (`Settings.Row` with fold chevron): `"Sealed evidence bundle"` — expands to `KeyValue` pairs (bundle hash, sandbox runtime, timestamps, file list).
- **Decision Bar** (sticky footer separated by `Divider { strong = true }`, `pt = "$space.4"`):
  - `Button { "Approve for submission", tone = "primary", size = "md" }` — marks approved in SQLite and opens/copies the formatted submission report (explicit tooltip/caption: *"Hackbot never submits automatically"*).
  - `Button { "Ask agent", tone = "secondary", size = "md" }` — opens the finding's real Zeron chat in a split pane and drafts a plain-English starter question via `zeron.compose`.
  - `Button { "Reject & save as Fact", tone = "ghost", size = "md" }` — toggles an inline rejection composer (`TextField` for reason + `Button { "Confirm reject", tone = "danger", size = "sm" }`) with hint: *"Saved to `arc-node` memory so future agents don't repeat this."*

---

### Surface 3: Target Atlas (`hq.view = "target"`) — *Deep Dive, Territory, and Steering*

```
┌─────────────────────────────────────────────────────────────┐
│ Hackbot HQ › arc-node         [Pause target]  [+ Send Swarm]│
│                                                             │
│ [A] arc-node                                                │
│ Repo · Active · Synced 18m ago · 420 / 1,000 reqs (42%)     │
│                                                             │
│ TERRITORY · 14 SLICES                                       │
│ ████▓▓▓░░░░▓▓▓▒▒▓█                                          │
│ 2 active · 1 claimed · 6 ruled out · 4 queued · 1 blocked   │
│                                                             │
│ Slices & Runs (14)    Memory & Steering (9)                 │
│ ─────────────────────────────────────────────────────────── │
│ [All 14] [Active 3] [Claimed 1] [Queued 4] [Ruled out 6]    │
│                                                             │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ ● mempool · Transaction pool eviction         Claimed › │ │
│ │   Can a peer evict another user's pending tx?           │ │
│ │   [Quick ✓] [Deep ✓] [Swarm ◌ Lead+2]   mempool/tx.rs   │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ◌ consensus · Fork-choice finality           Running    │ │
│ │   Can equivocating votes stall block finalization?      │ │
│ │   [Quick ✓] [Deep ◌ 14m · Claude]   [Open chat ↗]       │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ▲ p2p-auth · Handshake key reuse             Stalled    │ │
│ │   Does peer reconnect accept an expired session key?    │ │
│ │   [Quick ✓] [Deep ▲ 24m · retry 2]  [Open chat] [Skip]  │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ · rpc-batch · JSON-RPC batch limits          Queued     │ │
│ │   Can nested batch calls bypass request caps?           │ │
│ │   [Quick ✓ 3m] [Deep —]              [Send Swarm]       │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ ✓ header-sync · Checksum validation          Ruled out  │ │
│ │   Verified bounded; Check killed 1 false lead → Fact    │ │
│ │   [Quick ✓] [Deep ✓]                                    │ │
│ └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

#### Why the Slice Rows Are Honest (Solving the Multi-Stage Problem!)
A slice is **not** a single enum on a pipeline conveyor:
- A slice can have `Quick ✓` and still be `Queued` for Deep (because Quick never closes a slice!).
- On a fresh target, Quick and Deep can run **at the same time**.
- **Swarm** only appears on a slice when escalated (or as an explicit hover/expanded action `"Send Swarm"`), never pretending every slice passes through a Swarm!
- Therefore, each slice row shows **independent pass chips** (`Quick ✓`, `Deep ◌ 14m`, and conditional `Swarm ◌ Lead+2`) alongside its plain-English question and honest current status (`Claimed`, `Running`, `Stalled`, `Queued`, `Ruled out`).
- Clicking a slice expands an inline detail drawer right below that row (never breaking flow or requiring a 4th navigation depth!) showing: its boundary (`where` + `boundary`), every past/current run with model, duration, last progress, and **`Open chat ↗`**, plus steering buttons (`Send Swarm`, `Re-run deep`, `Skip`).

#### Tab 2 of Target Atlas: **Memory & Steering**
Directly addresses *"they want to steer"* and *"they lost trust"*:
1. **Your Notes to Agents** (`Settings.Group`):
   - Inline `TextField` (`placeholder = "Tell future agents what to focus on or skip on arc-node…"`) + `Button { "Add note", size = "sm", tone = "secondary" }`.
   - List of active notes with remove `IconButton` and subtle badge `"Inherited by all runs"`.
2. **Learned Facts** (`Settings.Group`):
   - Every fact Hackbot extracted from Quick passes, Deep passes, Swarms, and **rejected claims**.
   - Each row shows the plain-English fact, its provenance badge (`From rejected claim #14`, `From quick pass`), and a quiet `"Forget"` button if the human spots a wrong assumption!

---

### Surface 4: Engine Inspector (`hq.view = "engine"`) — *On-Demand Glass Box (Not a Top-Level "Health" Tab)*

Reached by clicking the **Engine Pill** (`● Hunting · 12s`) in Home's header or `"Inspect engine"` from the Brake Honesty line.

- **Section 1: Live Loop & Active Slots** (`Settings.Group`):
  - Loop heartbeat (`"Deterministic loop · awake · last tick 12s ago · 0 AI calls in scheduler"`), active concurrency (`2 of 3 agent slots in use`), and each currently running agent row with model, target/slice, elapsed time, last progress line, and **`Open chat ↗`**.
  - Active pauses/cooldowns (only shown when present, e.g., `Host api.kestrel.dev · cooling down (4m left)` or `Claude · quota pause until 04:00`), using `Banner` / `Settings.Row` with `$zeron.tone.warning.ink`.
- **Section 2: How Passes Are Performing (7-Day Reality Check)** — frameless `Stat` row + compact `DataTable` (3 narrow columns that hold at 590 px: `Pass`, `Runs`, `Outcome`):
  - `Quick pass` · `28 runs` · `19 facts · 2 leads`
  - `Deep pass` · `14 runs` · `9 leads → 1 approved`
  - `Swarm` · `2 runs` · `3 leads → 1 approved · 1 waiting`
  - Answers *"Is spending money on Swarms and Deep passes actually working?"* without fake provider-quota gauges we don't have data for!
- **Section 3: Loop Controls** (`Settings.Group`):
  - `Settings.Row { label = "Autonomous hunting", description = "Deterministic loop starts quick and deep passes automatically. Never submits.", control = Switch }`
  - `Settings.Row { label = "Max parallel agents", control = NumberStepper }`
- **Section 4: Verifiable Event Log** (`Settings.Group` with `Segmented` filter: `Plain English` | `Raw JSON`):
  - Plain-English mode by default; one toggle switches to raw event records (`ts`, `kind`, `run_id`, `exit_code`) for the *"I lost trust — show me the receipts"* moment.

---

## 5. What Moves and Why (Motion Spec)

Following `ds/motion.luau` and Zeron's restraint ("calm, physical, never decorative"):
1. **Live work indicators (`StatusIcon { kind = "working" }`)**: Zeron's GPU dashed ring shader (30 fps, rests 0.9 s every 4.8 s, stops when off-screen or `motion.reduced()`). Used *only* on actively running agents and the Engine Pill when hunting—never on idle rows or completed findings.
2. **Territory Strip hover readout**: Instant text swap in a **fixed-height reserved line** beneath the strip; hovered segment lifts opacity/outline smoothly (`motion.hover()`, 150 ms). **Zero layout shift**—nothing below the target row ever moves on hover.
3. **View transitions (`home` ↔ `claim` / `target` / `engine`)**: `ui.presence` quick crossfade (`enter = { opacity = { 0, 1 }, duration = 120 }`, `exit = { opacity = 0, duration = 60 }`, `mode = "wait"`), identical to `auto_page.luau` and `board.luau`.
4. **Slice inline expansion & Tab indicator**: Zeron's `Tabs` spring (`motion.TAB_SPRING`, stiffness 420, damping 34) and `SessionRow.Fold`-style smooth height reveal—never jarring pops, and instant snap under `motion.reduced()`.
5. **Nothing else moves.** No pulsing red sirens on findings, no animated fake particle pipelines, no auto-scrolling tickers that steal reading focus.

---

## 6. What Is Deliberately *Not* Shown

Saying no is what keeps Hackbot HQ looking like Zeron instead of a SIEM dashboard:

1. **No top-level "Health" tab or uptime gauges.** If the loop is healthy, one quiet pill (`● Hunting · 12s`) says it all. If something breaks, an amber banner surfaces right on Home. Nobody wakes up wanting to visit a "Health" page.
2. **No provider quota progress bars.** `BRIEF.md` explicitly warns provider quota isn't available for every provider. Never fake a meter! Instead, show honest *reactive* states when a model actually pauses on a limit (`Paused · Claude limit hit`), plus real target **request budgets** (which *do* exist in SQLite).
3. **No fake duplicate-report probability scores.** Public-report dedup isn't available—don't invent a confidence percentage.
4. **No raw security jargon on primary lines.** `CWE-345`, `clm_019`, `bwrap`, `gate1=pass`, `falsifier`, `strikes` never appear as headlines or primary button labels. Plain English first (`Check`, `Review`, `Your call`, `2nd retry`); technical IDs live in quiet mono captions or expanded evidence bundles.
5. **No empty-state boxes on Home when Waiting on You is empty.** On a quiet week, "Waiting on you" collapses into the 1-line Pulse (*"Nothing waiting on you — 14 areas checked this week, 4 false leads caught"*), letting Targets and the Brake Honesty Line shine immediately above the fold.
6. **No "Submit to HackerOne" button.** Brake 3 is strict: Hackbot prepares, verifies, and hands the approved dossier to you; it never claims to submit on your behalf.
7. **No multi-column KPI card grids.** Stats sit frameless on the page (`ds/stat`), never inside 4 boxed cards fighting for width at 590 px.
8. **No fake 6-stage linear conveyor strip.** Replaced by honest per-slice pass indicators (`Quick`, `Deep`, conditional `Swarm`) and the spatial Territory Strip.
