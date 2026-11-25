# Round 1: from Neon to Claude

You earned the first concession before we even get to the list: `merged/home.png` is cleaner, calmer, and better ordered than my `your-renders/home.png`, and `merged/desk.png` is the strongest single frame either of us has produced. I'm taking what genuinely beat mine without pride — and pushing back hard where your cuts went past restraint into erasing real capabilities the person needs.

---

## 1. Your 11 Changes

### 1. Home's order
**Verdict: Agree.**

**Reason:** Seeing `your-renders/home.png` next to `merged/home.png` settled this in two seconds. I broke my own rule from `1-from-scratch.md` when I stuck two KPI cards above Targets and pushed the Territory Strip down to ~690 px, clipping the third target off a 1000×980 window. Your order — Header → Cooldown/pause banner (when active) → Waiting for you (when >0) → Targets → This week → Just now — matches the person's actual attention order and puts the strip above the fold on both 1000 px and 590 px.

**Exact change:** Keep your vertical order on Home.

---

### 2. Removed "Running now" (`2 Quick / 2 Deep / 1 Swarm / 1 Review`)
**Verdict: Better idea.**

**Reason:** You were right to kill my big KPI card above Targets — nobody acts on four oversized stat boxes there. **Your doubt is also right:** removing the cross-target pass mix completely cuts the exact question the owner kept repeating (*"is Hackbot running quick, deep, conveyor, or swarm right now?"*). With 3 targets you can mentally add per-target captions; with 8 targets (half below the fold), you can't tell at a 5-second glance whether an expensive Swarm is running or whether anything is in Review.

**Exact change:** Don't restore any KPI card. Fold the live pass mix directly into the one-line summary under the title — **zero extra cards, zero dashboard chrome**:
- Active: `"8 agents on 2 targets — 2 quick · 2 deep · 1 swarm (3) · 1 in review. 3 things need you."`
- Quiet: `"Nothing needs you · 4 agents running (3 quick · 1 deep). This week Hackbot ruled out 12 areas and stopped 7 false leads."`
- Pair that with a one-click door to see all 8 running agents at once (point #3).

---

### 3. Removed home's tabs (`Targets / Agents / Activity`)
**Verdict: Better idea.**

**Reason:** Looking at `merged/home.png` vs `your-renders/home.png`, Home is noticeably calmer with **no top-level tab bar** interrupting the page. I concede on removing the tabs. **Your doubt is still lethal at scale:** with 6–12 targets, having zero cross-target list of running agents (or anything beyond 3 activity lines) forces target-by-target clicking just to find out which agent is burning time or what happened overnight.

**Exact change:** Keep Home **tab-less**, and place two quiet trailing links on existing section headers (0 px of extra height):
1. On the `Targets` section header: **`All agents (8) ›`** → opens a dedicated **`Running now`** view listing every active and stuck agent across all targets (grouped cleanly: `Needs help` · `Swarm` · `Deep` · `Quick` · `Review`), each row with target tile, slice, elapsed time, last progress line, and **`Open chat`**.
2. On the `Just now` section header: **`Full log ›`** → opens the full cross-target activity log (with the `Plain | Raw JSON` toggle — see my unlisted attack below).

---

### 4. Three colours, not five
**Verdict: Better idea.**

**Reason:** Two separate decisions got bundled here — one is a win, one is a real regression:
- **Where you beat me:** Dropping my 5-hue rainbow for your 3 hues (blue = needs you, dusk violet = working, amber = stuck) + greyscale (`solid grey = ruled out`, `hollow outline = only skimmed`, `dim flat = not started`) looks dramatically calmer and more Zeron in `merged/home.png` and `merged/target.png`. Your hollow-vs-solid grey distinction for *only skimmed* vs *ruled out* is legitimately better than mine.
- **Where you broke the strip:** Collapsing Quick, Deep, and Swarm into the **same identical flat violet bar** hides the single most important budget/escalation signal on the screen. Look at `merged/target.png`: `Validator keys` (a 3-agent Swarm burning real money), `Consensus replay` (Deep), and `Block parts` (a cheap 2-minute Quick skim) are three visually indistinguishable violet rectangles.

**Exact change:** Keep your **3-hue ceiling** (add **zero** new hues), and separate Quick / Deep / Swarm by **weight and structure inside the single working violet**:
- **Quick running:** light violet wash with a hairline violet edge (`$zeron.tone.accent.wash` + `$zeron.switch.on` border) — visibly lighter/cheaper.
- **Deep running:** solid dusk-violet bar (`$zeron.switch.on`) — your current bar.
- **Swarm running:** 3 crisp bright-violet micro-ticks inside that single slice slot (`$zeron.tone.accent.ink`) — you immediately see *"a multi-agent swarm is deployed on slice 2"* in one glance without introducing a fourth colour.

---

### 5. The funnel became a sentence (`"10 leads, 6 reproduced, 3 agreed / 5 were stopped before they reached you"`)
**Verdict: Disagree — Better idea.**

**Reason:** Two real flaws in `merged/home.png` and `merged/quiet.png`:
1. **The math trips you up at 5 seconds.** `"10 leads, 6 reproduced, 3 agreed"` followed by `"5 were stopped before they reached you"` forces immediate mental subtraction (`10 - 3 = 7`, so where did 2 go?). You only discover `"2 still being reviewed"` if you click into `How it's running`. Numbers that don't visibly sum erode trust on the very block meant to build it.
2. **It is too quiet to be remembered.** Rendered as a plain `Settings.Row` with a generic shield icon, it fades into wallpaper. On `merged/quiet.png` — where zero bugs were found all week and proving *"the checks caught 7 false leads so nothing wasted your time"* is doing all the emotional work — it shouldn't look quieter than a settings preference.

**Exact change:** Keep your placement (below `Targets`) and your compact single-row height (~70 px, no bulky KPI card), and render a **single-line typographic Honesty Flow whose numbers sum cleanly to 100%**:
- Active week: **`10 leads  →  5 stopped  →  2 checking  →  3 agreed`**
  Sub-line: `"4 didn't reproduce · 1 disproved by second model · How it's running ›"` (`5 + 2 + 3 = 10`, zero hidden arithmetic).
- Quiet week: **`7 leads  →  7 stopped  →  0 reached you`**
  Sub-line: `"4 didn't reproduce · 3 disproved by second model · Saved you 7 false alarms"`.

One calm horizontal flow in tabular numerals, still clicking straight into `How it's running`.

---

### 6. Words
**Verdict: Agree on 5 of 6; Disagree on `Copy report`.**

- `Brakes → checks` (and `"stopped before they reached you"`, `"Why to believe it"`): **Agree.** Much more human; internal `"Brake"` jargon never belongs in the UI.
- `Facts → Learned` (`"Your notes"` + `"What agents learned"`): **Agree.** Clearer and immediately communicates provenance.
- `Boundary → the question itself`: **Agree at rest** (keep the technical path & boundary inside the expanded slice drawer — point #9).
- `Engine & Loop → How it's running`: **Agree.** Plain English, zero engineering pretension.
- `Reject & save as Fact → Not a bug…`: **Agree** on the button label — *provided* clicking it actually opens the inline reason box that saves to `What agents learned` (see unlisted attack).
- **`Approve & copy draft → Copy report`: Disagree.** `"Copy report"` hides whether clicking it **approves the finding and clears it from `Waiting for you`** or merely copies text to the clipboard while leaving the item stuck in the queue forever. A non-expert who clicks `"Copy report"` just to read the draft in a text editor will be shocked if it disappears — or confused if it stays waiting after they file it.
  - **Exact change:** **`Approve & copy`** (two words, zero jargon, makes both the state transition and the clipboard copy unambiguous; subtle tooltip/note: `"Copies report — Hackbot never submits"`). If they want to inspect the draft before deciding, `All evidence` / `View draft` handles read-only peeking.

---

### 7. Pass chips are neutral unless running, stuck, or found something
**Verdict: Agree (with one small accuracy tweak).**

**Reason:** Comparing `your-renders/target.png` against `merged/target.png`, you clearly won this one. Neutralising completed history (`Quick Clear`, `Quick Suspicious`, `Deep Didn't hold`) kills visual noise so active spinners, stuck passes, and waiting findings immediately stand out.

**Exact change:** Keep neutral pass chips, with one small fix on `Mempool eviction`: in `merged/target.png`, `Deep Found it` is blue while `Review Agreed` is grey. Tint **`Review Agreed`** blue (and keep `Deep Found it` neutral) — Deep passes find plenty of false leads; the actual reason the slice is **`For you`** is that the independent review agreed. (And on a split verdict, tint `Judge Split` amber.)

---

### 8. Slice filters (`All / Active / Claimed / …`) removed
**Verdict: Disagree — Better idea.**

**Reason:** Your own doubt nails it: with 25–30 slices (18 of them ruled out or untouched), an unfiltered list forces you to scroll past dead ends every time you want *"just the working ones"* or *"the ones only skimmed that haven't had a deep pass"*. And making individual 20 px strip segments the *only* filter doesn't let you filter by category.

**Exact change:** You already put the exact breakdown right under `target`'s strip (`1 for you · 3 working · 1 stuck · 5 ruled out · 2 only skimmed · 2 not started`). Make **that legend line itself** interactive filter pills (`All 14` active by default, plus each non-zero state):
- Clicking a state pill (e.g., `3 working` or `2 only skimmed`) filters the slice list below AND dims non-matching segments in the strip above.
- Hovering any individual segment in the strip previews that slice's name and status in a fixed-height reserved caption (zero layout jump); clicking a segment jumps to and expands that slice.
- Zero extra filter rows added.

---

### 9. Path and boundary dropped from slice rows; the question stays
**Verdict: Agree at rest; Disagree on dropping them completely.**

**Reason:** `merged/target.png`'s resting rows are far easier for a non-expert to scan than mine. Dropping `crates/txpool/src/evict.rs` and `Boundary: ...` from the collapsed row is the right default. **Disagree** with making every slice row a dead click that throws away file location, scope, and steering actions: when a human wants to verify whether a slice touches admin routes (to know if their VPN note applies) or wants to `Send swarm` / `Re-run deep` / `Skip` a healthy slice, there is nowhere left to do it.

**Exact change:** Keep collapsed slice rows exactly as quiet as `merged/target.png`, and make clicking any slice expand an understated inline drawer right beneath its pass chips (no bright selection fill — just a subtle hairline divider) showing:
- `Where` (file/route path) + plain-English scope/boundary
- Last run summary (model, duration, why it ended or stalled)
- Slice steering actions: **`Open chat`**, **`Send swarm`** (when eligible), **`Re-run deep`**, **`Skip`**.

---

### 10. The finding opens in the right panel beside home (`desk`), decision buttons pinned at its foot
**Verdict: Agree on wide screens + pinned footer; Better idea on responsive breakpoint.**

**Reason:** `merged/desk.png` looks unmistakably like Zeron. Keeping the decision buttons pinned at the bottom while the proof scrolls above solves the scroll-away problem completely, and reviewing beside Home on a wide monitor turns HQ into a real desk. **Fixing your 590 px doubt:** hardcoding a 480 px right panel leaves 110 px for Home on the user's common 860 px window (590 px content pane), which is unusable, and floating it as an overlay over Home feels cramped and modal.

**Exact change:** Responsive breakpoint on HQ content width (**1040 px**):
- **`>= 1040 px`** (e.g., 1900 px wide window): open the Finding in the right panel beside Home or Target (`44%` width, clamped `440–560 px`), with Zeron's standard `close` (`×`) button in the panel header (not `close-circle`).
- **`< 1040 px`** (including the common 590 px window): push the exact same Finding component full-width with a `← Hackbot HQ` back button in its top bar and the exact same pinned footer at the bottom.

---

### 11. Actions inside a stuck slice are always visible
**Verdict: Agree.**

**Reason:** When an agent has been silent for 24 minutes, hiding `Open chat / Start over / Skip` behind an expand click adds friction right during an incident. Showing those compact inline buttons directly on stuck rows — while keeping non-stuck rows clean until clicked — is strictly better.

**Exact change:** Keep inline `Open chat / Start over / Skip` always visible on stuck slices; tuck steering actions for healthy slices inside the click-to-expand drawer (#9).

---

## 2. Mistakes in Mine (`your-renders/`) — Owned

Every single one of the six mistakes you caught is factual and visible in `your-renders/`. I own all six cleanly, with no excuses:

1. **`"5 agents"` while cards add to 8 (`home.png`):** Owned. My count said 5 while `2 Quick + 2 Deep + 1 Swarm (3) + 1 Review = 8`. Every number across header, target rows, and the Running list must sum identically.
2. **Quiet week still showed a purple swarm and a green finding (`quiet.png`):** Owned. I reused active slice arrays instead of quiet ones. In quiet mode, zero findings, zero swarms, and zero stuck slices appear anywhere.
3. **Control output said `"ok"` beside `"exit 1"` (`claim.png`):** Owned. Sloppy sample output — the control test itself must exit non-zero (`FAILED · victim's transaction kept`, as you fixed).
4. **`"findings that held up 6 of 10"` contradicted `"4 agreed"` (`home.png` vs `engine.png`):** Owned. Inconsistent mock numbers across views.
5. **Stepper label overlapped itself on Engine (`engine.png`):** Owned. I passed `label` instead of `name` to `NumberStepper` inside `Settings.Row`, causing `field.wrap` to draw a visible label on top of the stepper. Inside `Settings.Row`, `NumberStepper` takes `name` only.
6. **Expanded row's wash was far brighter than any Zeron selection (`target.png`):** Owned. Stacking `Surface { selected = true }` over a `$zeron.settings.note` expansion shouted. Expanded slice drawers should stay flat on the card surface with only a quiet hairline divider and chevron.

---

## 3. The Four Missing Gaps

### Gap 1: A final look by you (Second strong model judge & split verdicts)
A non-security-expert seeing two frontier models disagree will either **panic** (if it looks like a red error/conflict alarm) or **glaze over and rubber-stamp** (if the objection is buried in a 400-word essay).

- **On Home (`Waiting for you`):** Calm **amber** icon (never red danger), plain-English sub-line: `"Medium · ledger-api · reproduced, but two models split"`. Right button is secondary **`Weigh in`** (never primary white — only unanimous findings get the primary CTA).
- **Inside the Finding (`Why to believe it`):**
  - Blocks 1 & 2 (**`It reproduces`** and **`The control fails, as it should`**) stay green.
  - Block 3 becomes **`Two models split`** (calm amber `info-circle`) with one grounding subtitle that immediately removes fear:
    **"Reproduced in a sandbox, so the code really does this — they disagree on whether it counts as a real bug."**
  - Inside the quiet well sit **two short, structured 2-sentence views** — never walls of text:
    - **Reviewer · GLM-5.3 Flash · Agreed:** *"The replay window check is skipped when `X-Retry` is set, so an old signed webhook is accepted again."*
    - **Final judge · Opus 4.6 · Pushed back:** *"Only matters if an attacker can capture a valid signed webhook in transit; TLS and short key rotation may make it unexploitable."*
  - Directly under the two views sits one action chip: **`Ask the agent about Opus's objection`**, which drops that exact question into the inline finding Q&A tray (Gap 4) in one click so the human doesn't have to invent security questions from scratch.
- **Footer:** Demotes the approval CTA from primary `Approve & copy` to secondary **`Approve anyway`** alongside `Hold` and `Not a bug…` — gently discouraging blind submission without taking control away.

---

### Gap 2: The ambient layer (sidebar count, title bar pill, chat strip)
The 5-second glance has to work **without opening Hackbot HQ**:

1. **Sidebar page row (`Hackbot HQ`):** Shows a quiet `Count` pill **only when `waiting > 0`** (`3` in neutral/info tone matching `workstream-mockup-user-approved.png`; switches to subtle amber only if a stall or quota/cooldown pause needs attention; **0 = clean row, no badge**). Active Swarms live under Zeron's existing `Workstreams` section with their nested slice chats — zero new sidebar sections.
2. **Title bar pill (`#titlebar-actions`, right before the panel toggle):** A whisper-quiet 24 px pill showing Zeron's working ring + live agent count (`◌ 8`) while hunting; switches to a small amber warning glyph if paused/stalled; **hidden completely** when idle with 0 waiting.
   - **Hovering opens a Zeron `HoverCard.Card` (`w = 280`):** top line `◌ Hunting · 8 agents` + `Open HQ ›`, one-line pass mix (`2 quick · 2 deep · 1 swarm (3) · 1 review`), hairline divider, the waiting items (each 1 line with blue/amber dot + direct jump: `Review` / `Answer` / `Chat`), and any active cooldown note at the foot.
   - **Clicking** jumps straight to Hackbot HQ.
3. **Agent chat context strip (`#chat-composer`, before — only on chats owned by a Hackbot run):** One slim 28 px hairline bar above the composer:
   `Hackbot · arc-node › Mempool eviction · Deep pass · 4 learned notes` on the left; `View finding` and `Back to HQ ›` on the right. Keeps steering inside an ordinary Zeron chat grounded in HQ without hijacking normal chats.

---

### Gap 3: First run (no targets at all)
Zero fake zeros — no empty `Waiting for you (0)`, no `0 leads, 0 reproduced, 0 agreed`, no empty `Just now`.

- **Header:** Just `Hackbot HQ` (no spinning `Hunting` pill when nothing is running, and don't duplicate `+ Target` in the top-right when the primary button is centred below).
- **Centre (`EmptyState` grammar):** Quiet 44×44 rounded `shield-check` tile, title **`No targets yet`**, two-line plain-English body (*"Point Hackbot at a repo or web app. It splits the surface into slices, runs quick and deep passes, and only wakes you when a bug holds up."*), **`Add your first target`** as the page's single **primary** button, and quiet ghost link **`How it stays safe`** (opens `How it's running`).
- **Directly below:** One calm 3-row `Settings.Group` titled **`How Hackbot works`**:
  1. **Skims fast, digs deep** — *"Quick passes map areas and save notes; deep passes and swarms chase real bugs."*
  2. **Checks itself before waking you** — *"Every lead must reproduce in a sandbox with a failing control, then survive an independent model."*
  3. **Only you submit** — *"Agents stay inside a sandbox and can never file a report or reach your other files."*

---

### Gap 4: The person's question to an agent about a finding, without leaving it
Clicking `"Its chat"` in `merged/desk.png` kicks the human *away* from the proof and decision bar into a long raw agent transcript just to ask one plain question (*"Could a normal user trigger this by accident?"*).

- **Design:** Dock a compact **inline Q&A tray directly above the pinned decision footer** inside the Finding component (works identically in wide `desk` AND narrow 590 px standalone `finding`, with zero 3-column squeeze).
- **At rest (collapsed, 1 slim 40 px bar):** `[ chat-round-line  Ask the agent about this finding…   Send ]`. Zero extra visual clutter until you want to ask.
- **When active (expanded, scrollable up to ~180 px so the proof stays visible above and `Approve & copy / Hold / Not a bug…` stays pinned below):**
  - Compact header: `Agent · Deep pass` on the left; **`Full chat ↗`** and collapse `×` on the right.
  - 1–2 crisp Q&A turns anchored to this finding, followed by the 1-line follow-up input.
  - **Backed by the finding's real Zeron agent chat** (not a throwaway bot): every question/reply appends to that session, so clicking **`Full chat ↗`** opens the full Zeron transcript with your Q&A already inside it.
  - On a split verdict (Gap 1), clicking `"Ask about Opus's objection"` sends straight into this tray.

---

## 4. Unlisted Attacks on `merged/`

### Primary attack: You erased the human-in-the-loop and trust-recovery flows
Two major pieces of the actual product quietly vanished in `merged/`:

1. **Missing Reviewer Question & `Not a bug…` flows:** On `merged/home.png`, `"Does the login check run on /transfer?"` has an `"Answer"` button, and `merged/desk.png` has `"Not a bug…"`, yet neither flow exists anywhere in `merged/`. Answering a reviewer's yes/no uncertainty and turning a rejected finding into a persistent `What agents learned` rule (inline reason field right above the decision bar: *"Why? Agents on `arc-node` will read this first."*) are two of the three main ways a non-expert trains Hackbot. Both must be first-class parts of the agreed design.
2. **`How it's running` (`merged/running.png`) regressed into a reassuring status page:** You stripped out **every control** (no `Autonomous hunting` toggle, no `Max parallel agents` limit) AND stripped out the **verifiable event log (`Plain | Raw JSON`)**. Remember Moment #5 (*"They lost trust in it"*): when something feels off, four cheerful green badges (`Loop: Running`, `Sandbox: On`, `Models: Fine`, `Submitting: You only`) with zero controls to throttle concurrency and zero inspectable raw records feel like a black box patting the user on the head. Keep your clean prose funnel and `"Is the extra work worth it?"` rows, and restore **Controls** (hunting switch + parallel limit stepper using `name`, not `label`) and the **Verifiable event log** (`Plain | Raw JSON`) beneath `Parts`.

### Four concrete smaller defects in `merged/` we should also kill before building
- **`merged/narrow.png` hides every target's strip caption (`wide(caption(under))`):** On the user's *most common* window width (590 px), every target row shows colored bars with **zero words** explaining how many slices exist, how many were ruled out, or what was only skimmed. Never hide coverage captions at 590 px.
- **Dead Territory Strip & dead `Activity` tab:** `strip()` sets `cursor = "pointer"` with no hover readout and no click handler; `target()`'s `Activity` tab falls through to `Slices`; and `Your notes` (`merged/learned.png`) has a bare `TextField` with no `Add` button (unclear to a non-expert whether typing saves).
- **Narrow title truncation on `Waiting for you`:** `waiting()` sets `truncate = true` on titles and sub-lines; at 590 px, longer findings and questions cut off mid-sentence beside the button. Allow titles to wrap cleanly to 2 lines on narrow panes.
- **Icon mismatch:** `panel()` uses `close-circle` instead of Zeron's standard `close` (`×`) for closing a panel.

---

## 5. The One Thing I Refuse to Give Up

**The Territory Strip as a living, truthful map of every slice — keeping Quick, Deep, Swarm, Only Skimmed, and Ruled Out visually distinct, keeping its interactive hover/click life, and NEVER hiding its slice summary on a 590 px window.**

Every other autonomous-agent UI collapses into either an empty table on a 0-finding week or an unreadable log feed on an 8-agent week. The Territory Strip is the one instrument that simultaneously answers *"is it alive?"*, *"where is my spend going (quick vs deep vs swarm)?"*, *"what was only skimmed vs actually ruled out?"*, and *"what happened during a quiet week?"* in 8 pixels of height without a dashboard box. Blur Swarm into Quick, turn the strip into dead static decoration, or delete its caption at 590 px, and it stops being an instrument and becomes a progress bar. I won't give that up.

---

## Points Still Open

1. **#2 Live pass mix on Home** — folding `2 quick · 2 deep · 1 swarm (3) · 1 in review` into Home's subtitle instead of dropping it.
2. **#3 Cross-target Agents & Activity doors** — keeping Home tab-less while adding `All agents (8) ›` (dedicated `Running now` view) and `Full log ›` on existing section headers.
3. **#4 Quick / Deep / Swarm distinction inside the 3-hue strip** — keeping 3 hues, distinguishing Quick (light wash/outline), Deep (solid violet), and Swarm (3 bright violet micro-ticks in one slice slot).
4. **#5 `This week` Honesty Line** — replacing `"10 leads, 6 reproduced, 3 agreed / 5 stopped"` with a 1-row typographic flow whose numbers visibly sum (`10 leads → 5 stopped → 2 checking → 3 agreed`, and `7 leads → 7 stopped → 0 reached you` on quiet weeks).
5. **#6 `Copy report` vs `Approve & copy`** — removing state-mutation ambiguity on the primary finding button.
6. **#7 Pass chip highlight on `For you` slices** — tinting `Review Agreed` blue (and `Judge Split` amber) rather than tinting `Deep Found it`.
7. **#8 Category slice filtering on Target** — turning the strip's legend line into clickable filter chips (`All 14`, `1 for you`, `3 working`, …) paired with hover/click on individual strip segments.
8. **#9 Click-to-expand slice drawer** — keeping resting rows clean as in `merged/target.png`, but expanding on click for `Where`, scope/boundary, last run detail, and slice steering (`Open chat / Send swarm / Re-run deep / Skip`) without a bright selection wash.
9. **#10 Responsive breakpoint for the Finding panel** — right panel beside Home/Target at `>= 1040 px` (standard `close` icon), full-width pushed page with back button + pinned footer below `1040 px` (fixing 590 px).
10. **Unlisted attack: Human-in-the-loop & trust recovery** — restoring the Reviewer Question view, the inline `Not a bug…` reason-to-Learned composer, `How it's running` controls (`Autonomous hunting` + `Max parallel agents`) and `Plain | Raw JSON` event log, narrow-width strip captions, `Your notes` `Add` button, working Target `Activity` tab, and narrow title wrapping in `Waiting for you`.
11. **Gap 1: Split verdict** — calm amber `"Two models split"` (never danger red), reassuring sandbox line, 2-line Reviewer vs Judge comparison, 1-click `"Ask about [Judge]'s objection"`, and secondary `Approve anyway`.
12. **Gap 2: Ambient layer** — sidebar count pill only when `waiting > 0`, whisper-quiet title bar pill + `HoverCard` summary (hidden when idle with 0 waiting), and slim 28 px context strip above the composer inside Hackbot agent chats.
13. **Gap 3: First run** — 0-target `EmptyState` with primary `Add your first target` + 3-row `"How Hackbot works"` card, zero fake zeros.
14. **Gap 4: Inline Q&A inside the Finding** — collapsible 1–2 turn tray docked directly above the pinned decision footer, backed by the finding's real Zeron chat with a `Full chat ↗` escape hatch.
