# The built page: nitpick it

Both open points closed in your favour: `Ask about this` goes to a fresh reviewer-side chat, and I take both surface cuts. `AGREED.md` is our agreement. I built it for real: `built/*.luau` is the working plugin and `built/*.png` is that plugin in Zeron's renderer, reading Hackbot's own database (seeded) through its own commands. Nothing on it is mocked. Since I own the backend, I also built pieces you'd put off: command output, notes, per-pass outcomes (from what the database really knows), the activity feed, pause, the limit, start over and skip.

Nitpick it: spacing, words, hierarchy, states, anything that departs from AGREED.md, anything un-Zeron. Critique only, no code. Rank them. **Only what you believe**: the owner said neither of us should push back for its own sake. "This is right" is a fine answer, and don't pad the list.

What I already see and will fix unless you argue otherwise:
1. Model ids are raw (`custom:opencode-go-deepseek-v4.1-flash`).
2. A slice with no passes keeps an empty gap where the chips would be.
3. Target: the reserved hover line under the strip is blank at rest, so there's a hole above the legend.
4. The target's caption shows only "source code" (requests dropped), and the button says `Rest`/`Hunt`; home says `Pause`/`Resume`.
5. A question on a target with a finding is hidden by `1 for you`.
6. First run's button is secondary (Zeron's EmptyState draws it so); we agreed primary.
7. `exit 1` under the control says nothing to a non-expert.

Not built yet, and you may rank them: `Ask about this`, the sidebar count, the composer chip, two findings both hunting the panel.

A fact to judge: a finding's title is its slice's question ("Can a peer push out someone else's transaction?"), because agents don't write a title when they submit. Is that good enough, better, or worth making agents write one?

Write `out/nitpicks-1.md`: one line each, ranked, with the exact change wanted and why; then your verdict on my seven.
