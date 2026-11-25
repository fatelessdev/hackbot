-- PROTOTYPE (temporary): Hackbot HQ, sample data.
ui.theme.strict("warn")
local ds = require("@ds")
ds.setup()
local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Button = require("@ds/button")
local IconButton = require("@ds/icon_button").IconButton
local Icon = require("@ds/icon")
local Settings = require("@ds/settings")
local DataTable = require("@ds/data_table")
local Tabs = require("@ds/tabs")
local Tile = require("@ds/tile")
local ListRow = require("@ds/list_row").ListRow
local SectionTitle = require("@ds/section_title")
local TextField = require("@ds/text_field")
local ProgressBar = require("@ds/progress").ProgressBar
local Callout = require("@ds/banner").Callout
local status = require("@ds/status")

local view = ui.state("hq.view", "home")
local tab = ui.state("hq.tab", "targets")
local note = ui.state("hq.note", "")
local width = ui.state("hq.w", 960)
local function narrow(): boolean
	return width:get() < 720
end
local function wide(n: Node): Node
	return ui.show(function(): boolean
		return not narrow()
	end, n)
end

local function caption(t: string, tone: any?): Node
	return Text { t, style = "caption", tone = tone or "tertiary", truncate = true, min_w = 0 }
end
local function dot(kind: any): Node
	return status.StatusIcon { kind = kind, size = 14 }
end
local function idle_mark(name: any, tone: string?): Node
	return ui.div { shrink = 0, color = tone or "$text.tertiary", Icon { name = name, size = 14 } }
end

-- The flow: the pipeline itself, a stage a column, how many stand in each.
type Stage = { name: string, n: string, under: string, kind: any?, hot: boolean? }
local function flow(stages: { Stage }): Node
	local out: { Node } = {}
	for i, s in stages do
		if i > 1 then
			table.insert(out, wide(ui.div { shrink = 0, color = "$text.disabled", Icon { name = "alt-arrow-right", size = 14 } }))
		end
		table.insert(out, ui.column {
			grow = 1,
			basis = 0,
			min_w = 0,
			py = "$space.3",
			px = "$space.2",
			gap = "$zeron.space.hair",
			cursor = "pointer",
			hover = { bg = "$hover" },
			ui.row {
				gap = "$zeron.space.tight",
				items = "center",
				h = 24,
				ui.text {
					s.n,
					literal = true,
					tabular = true,
					text_size = "$font.size.xl",
					line_height = "$font.line.xl",
					weight = "$font.weight.semibold",
					color = if s.n == "0" then "$text.disabled" elseif s.hot then "$zeron.tone.info.ink" else "$text.primary",
				},
				if s.kind then dot(s.kind) else nil,
			},
			Text { s.name, style = "label", tone = if s.n == "0" then "tertiary" else "secondary", truncate = true },
			wide(ui.text { s.under, text_size = "$font.size.xs", line_height = "$font.line.xs", color = "$text.tertiary", truncate = true }),
		})
	end
	return ui.row {
		w_full = true,
		items = "center",
		px = "$space.2",
		rounded = "$radius.xl",
		bg = "$zeron.settings.card",
		border = 1,
		border_color = "$zeron.settings.edge",
		overflow = "hidden",
		table.unpack(out),
	}
end

-- A target's coverage: its slices by how far they've got, in one bar.
local function coverage(done: number, deep: number, quick: number, total: number): Node
	local W = 120
	local function seg(n: number, bg: string): Node
		return ui.div { w = ui.raw(W * n / total, "its share"), h = 4, bg = bg }
	end
	return ui.row {
		w = W,
		h = 4,
		shrink = 0,
		rounded = "$radius.full",
		overflow = "hidden",
		bg = "$zeron.secondary.bg",
		seg(done, "$zeron.tone.success.ink"),
		seg(deep, "$zeron.switch.on"),
		seg(quick, "$text.disabled"),
	}
end

local function page(...: Node): Node
	return ui.scroll {
		w_full = true,
		h_full = true,
		ui.column {
			w_full = true,
			items = "center",
			p = "$space.6",
			ui.column { w_full = true, max_w = ui.raw(960, "the plugin pages' column"), gap = "$space.5", on_resize = function(w: any)
				local v = if type(w) == "table" then (w.w or w.width) else w
				if type(v) == "number" then
					width:set(v)
				end
			end, ... },
		},
	}
end

local function target(name: string, hue: string, program: string, now: string, kind: any?, cov: Node, share: string, found: string, tone: any?, when: string): Node
	return ListRow {
		label = name,
		on_click = function() end,
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.3",
			px = "$space.4",
			py = "$space.3",
			Tile { label = name, hue = hue, size = 32 },
			ui.column {
				grow = 1,
				basis = 0,
				min_w = 0,
				gap = "$zeron.space.hair",
				ui.text { name, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", truncate = true },
				ui.switch(function(): string
					return if narrow() then "n" else "w"
				end, { n = caption(now), w = caption(program) }),
			},
			wide(ui.row { w = 210, shrink = 0, gap = "$space.2", items = "center", if kind then dot(kind) else idle_mark("clock-circle"), Text { now, style = "caption", tone = "secondary", truncate = true, min_w = 0 } }),
			ui.column { w = 120, shrink = 0, gap = "$space.1", cov, caption(share) },
			ui.row { w = 88, shrink = 0, justify = "end", if found ~= "" then Badge { found, tone = tone or "neutral" } else caption("None yet") },
			ui.row { w = 36, shrink = 0, justify = "end", caption(when) },
		},
	}
end

local function meter(value: number, words: string, tone: any?): Node
	return ui.row { gap = "$space.2", items = "center", ProgressBar { value = function() return value end, size = "thin", w = 96, tone = tone }, ui.row { w = 92, justify = "end", Text { words, style = "caption", tone = "secondary", tabular = true } } }
end
local function health(): Node
	return ui.column {
		w_full = true,
		gap = "$space.6",
		Callout { tone = "warning", title = "api.ledger.dev is cooling down", body = "It answered 429. Hackbot goes back in 11 minutes.", action = { label = "See requests" } },
		Settings.Section {
			title = "Models",
			Settings.Group {
				Settings.Row { label = "DeepSeek V4.1 Flash", description = "Quick pass, deep pass, swarm", control = meter(0.42, "42% of 5 h") },
				Settings.Row { label = "GLM-5.3 Flash", description = "Review", control = meter(0.11, "11% of 5 h") },
			},
		},
		Settings.Section {
			title = "Parts",
			Settings.Group {
				Settings.Row { label = "Orchestrator", description = "Last turn 4 s ago", control = Badge { "Running", tone = "success", dot = true } },
				Settings.Row { label = "Gateway", description = "/run/hackbot/hb.sock", control = Badge { "Bound", tone = "success", dot = true } },
				Settings.Row { label = "Sandbox", description = "Agents can't reach your files or the network", control = Badge { "On", tone = "success", dot = true } },
				Settings.Row { label = "Submitting reports", description = "Only you can press submit", control = Badge { "Off", tone = "neutral" } },
			},
		},
		Settings.Section {
			title = "This week",
			Settings.Group {
				Settings.Row { label = "Findings that held up", description = "Reproduced, and the reviewer agreed", control = meter(0.6, "6 of 10", "success") },
				Settings.Row { label = "Deep passes that beat the quick pass", description = "Found something the quick pass called clear", control = meter(0.25, "3 of 12") },
				Settings.Row { label = "Stuck agents restarted", control = Text { "2", style = "caption", tone = "secondary" } },
			},
		},
	}
end

local function claim(): Node
	local function fact(k: string, v: Node): Node
		return Settings.Row { label = k, control = v }
	end
	return page(
		ui.column {
			w_full = true, gap = "$space.2",
			ui.row { gap = "$zeron.space.tight", items = "center", Badge { "High", tone = "danger" }, caption("arc-node · mempool eviction") },
			Text { "Stale nonce evicts another peer's transaction", style = "title", heading = 1, wrap = true },
			Text { "A replayed announcement with an old nonce drops another peer's pending transaction. Any connected peer can do it, so one attacker can keep a victim out of the pool.", style = "body", tone = "secondary", wrap = true },
		},
		ui.row { gap = "$space.2", Button { "Stage draft", tone = "primary" }, Button { "Hold", tone = "secondary" }, Button { "Dismiss", tone = "ghost" }, ui.div { grow = 1 }, Button { tone = "ghost", Icon { name = "chat-round-line", size = 16 }, "Open its chat" } },
		Settings.Section {
			title = "Why to believe it",
			Settings.Group {
				Settings.Row { icon = "check-circle", label = "It reproduces", description = "cargo test -p arc-mempool stale_announce_evicts", control = Badge { "Passed", tone = "success" } },
				Settings.Row { icon = "check-circle", label = "The control fails, as it should", description = "Same test with a fresh nonce", control = Badge { "Held", tone = "success" } },
				Settings.Row { icon = "shield-check", label = "A different model agreed", description = "GLM-5.3 Flash, seeing only the evidence", control = Badge { "Agreed", tone = "success" } },
				Settings.Row { icon = "danger-triangle", label = "Similar report", description = "One public issue touches this file. Check before you submit.", control = Button { "Look", tone = "secondary", size = "sm" } },
			},
		},
		Settings.Section {
			title = "Details",
			Settings.Group {
				fact("Severity", Text { "High · 7.1", style = "caption", tone = "secondary" }),
				fact("Kind", Text { "CWE-345", style = "caption", tone = "secondary" }),
				fact("Where", Text { "crates/txpool/src/evict.rs:118", style = "mono", tone = "secondary" }),
				fact("Found by", Text { "Deep pass · DeepSeek V4.1 Flash", style = "caption", tone = "secondary" }),
			},
		}
	)
end

local function home(): Node
	return page(
		ui.column {
			w_full = true,
			gap = "$space.2",
			ui.row {
				w_full = true,
				items = "center",
				gap = "$space.2",
				ui.row { grow = 1, gap = "$space.3", items = "center", Text { "Hackbot HQ", style = "title", heading = 1 }, Badge { "Hunting", tone = "success", dot = true, size = "md" } },
				Button { "Pause", tone = "secondary", size = "sm" },
				Button { tone = "primary", size = "sm", Icon { name = "plus", size = 14 }, "New target" },
			},
			Text { "5 agents on 2 targets. 2 findings are waiting for you.", style = "caption", tone = "secondary" },
		},
		Settings.Section {
			title = "Waiting for you",
			Settings.Group {
				Settings.Row { icon = "shield-check", label = "Stale nonce evicts another peer's transaction", badge = Badge { "High", tone = "danger" }, description = "arc-node · reproduced, control held, GLM agreed", control = ui.row { gap = "$space.2", Button { "Review", tone = "primary", size = "sm" }, Button { "Hold", tone = "ghost", size = "sm" } } },
				Settings.Row { icon = "chat-round-line", label = "Reviewer asks: does auth middleware run on /transfer?", badge = Badge { "Question", tone = "warning" }, description = "ledger-api · GLM can't tell from the evidence", control = ui.row { gap = "$space.2", Button { "Answer", tone = "secondary", size = "sm" } } },
			},
		},
		Settings.Section {
			title = "How it's going",
			trail = caption("Today: 23 slices done · 5 claims · 1.4M tokens"),
			flow {
				{ name = "Queued", n = "31", under = "slices" },
				{ name = "Quick", n = "2", under = "DeepSeek", kind = "working" },
				{ name = "Deep", n = "1", under = "DeepSeek", kind = "working" },
				{ name = "Swarm", n = "1", under = "1 of 1 slots", kind = "working" },
				{ name = "Check", n = "0", under = "3 of 5 held up" },
				{ name = "Review", n = "1", under = "GLM-5.3", kind = "working" },
				{ name = "You", n = "2", under = "waiting", hot = true },
			},
		},
		ui.column {
			w_full = true,
			gap = "$space.3",
			Tabs { value = tab, options = { { value = "targets", label = "Targets", count = 3 }, { value = "agents", label = "Agents", count = 5 }, { value = "activity", label = "Activity" }, { value = "health", label = "Health" } }, rule = true },
			ui.presence(function(): string
				return tab:get()
			end, function(t: string): Node
				if t == "health" then
					return health()
				end
				return Settings.Group {
				target("arc-node", "orange", "Arc · source code", "Swarm · 3 agents", "working", coverage(8, 3, 2, 14), "11 of 14 deep", "1 ready", "info", "2m"),
				target("ledger-api", "violet", "Ledger · source code", "Review has a question", "input", coverage(4, 2, 3, 12), "6 of 12 deep", "1 question", "warning", "9m"),
				target("lumen-vault", "emerald", "Lumen · smart contracts", "Queued", nil, coverage(0, 0, 4, 9), "4 of 9 quick", "", nil, "1h"),
			}
			end, { w_full = true }),
		}
	)
end

local CELL = { hit2 = { "eye", "$zeron.tone.warning.ink" }, none = { "minus", "$text.disabled" }, ok = { "check", "$text.tertiary" }, hit = { "shield-check", "$zeron.tone.info.ink" }, fail = { "close-circle", "$text.tertiary" } }
local function cell(kind: string, words: string): Node
	if kind == "blank" then
		return ui.div {}
	end
	local mark: Node
	if kind == "working" or kind == "input" then
		mark = dot(kind)
	else
		local c = CELL[kind]
		mark = idle_mark(c[1], c[2])
	end
	return ui.row { gap = "$zeron.space.tight", items = "center", min_w = 0, mark, Text { words, style = "caption", tone = if kind == "none" then "tertiary" else "secondary", truncate = true, min_w = 0 } }
end
local SLICES = {
	{ "mempool eviction", "crates/txpool/src/evict.rs", "hit2", "Suspicious", "hit", "Found it", "blank", "", "input", "Ready for you" },
	{ "consensus WAL replay", "crates/malachite-app/src/wal.rs", "ok", "Clear", "working", "Reading, 6m", "blank", "", "none", "" },
	{ "validator key handling", "crates/signer/src/init.rs", "ok", "Clear", "ok", "Unsure", "working", "3 agents", "none", "" },
	{ "peer handshake auth", "crates/p2p/src/auth.rs", "hit2", "Suspicious", "fail", "Didn't hold", "blank", "", "fail", "Dead end" },
	{ "block proposal parts", "crates/node/src/parts.rs", "working", "2m", "none", "Next", "blank", "", "none", "" },
	{ "precompile bounds", "crates/precompiles/src/pq.rs", "none", "Queued", "blank", "", "blank", "", "none", "" },
}
local function rail(rows: { { any } }): Node
	local out: { Node } = {}
	for _, r in rows do
		table.insert(out, ui.row {
			w_full = true,
			gap = "$space.3",
			items = "center",
			h = 28,
			if r[1] == "working" then dot("working") else idle_mark(r[1], r[2]),
			Text { r[3], style = "caption", tone = "primary", truncate = true, min_w = 0, shrink = 0 },
			Text { r[4], style = "caption", tone = "tertiary", truncate = true, grow = 1, min_w = 0 },
			caption(r[5]),
		})
	end
	return ui.column { w_full = true, px = Settings.inset(), table.unpack(out) }
end
local function one(): Node
	local COLS = { {}, { 110 }, { 120 }, { 100 }, { 124 } }
	local head = { "Slice", "Quick pass", "Deep pass", "Swarm", "Result" }
	local function tr(cells: { Node }, header: boolean?): Node
		local out: { Node } = {}
		for i, c in cells do
			table.insert(out, (if i == 4 then wide else function(n: Node): Node return n end)(ui.row { w = COLS[i][1], grow = if COLS[i][1] then 0 else 1, basis = if COLS[i][1] then nil else 0, shrink = if COLS[i][1] then 0 else 1, min_w = 0, c }))
		end
		return ui.row { w_full = true, gap = "$space.3", px = "$space.4", py = if header then "$space.2" else "$zeron.space.snug", items = "center", table.unpack(out) }
	end
	local rows: { Node } = {}
	local h: { Node } = {}
	for _, t in head do
		table.insert(h, Text { t, style = "label", tone = "tertiary" })
	end
	table.insert(rows, tr(h, true))
	for _, s in SLICES do
		table.insert(rows, ListRow {
			label = s[1],
			on_click = function() end,
			tr {
				ui.column { min_w = 0, grow = 1, gap = "$zeron.space.hair", ui.text { s[1], text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", truncate = true }, Text { s[2], style = "mono", tone = "tertiary", truncate = true, min_w = 0 } },
				cell(s[3], s[4]), cell(s[5], s[6]), cell(s[7], s[8]),
				if s[10] ~= "" then cell(s[9], s[10]) else ui.div {},
			},
		})
	end
	return page(
		ui.row { gap = "$zeron.space.tight", items = "center", Text { "Hackbot HQ", style = "caption", tone = "tertiary" }, ui.div { color = "$text.disabled", Icon { name = "alt-arrow-right", size = 12 } }, Text { "arc-node", style = "caption", tone = "secondary" } },
		ui.row {
			w_full = true, items = "center", gap = "$space.3",
			Tile { label = "arc-node", hue = "orange", size = 32 },
			ui.column { grow = 1, min_w = 0, gap = "$zeron.space.hair", Text { "arc-node", style = "title", heading = 1 }, caption("Arc · source code · 412 of 1,200 requests") },
			Button { "Pause", tone = "secondary", size = "sm" },
			Button { tone = "secondary", size = "sm", Icon { name = "users-group-rounded", size = 14 }, "Open swarm" },
		},
		flow {
			{ name = "Queued", n = "1", under = "slice" },
			{ name = "Quick", n = "1", under = "DeepSeek", kind = "working" },
			{ name = "Deep", n = "1", under = "DeepSeek", kind = "working" },
			{ name = "Swarm", n = "1", under = "3 agents", kind = "working" },
			{ name = "Check", n = "0", under = "2 of 3 held up" },
			{ name = "Review", n = "0", under = "1 agreed" },
			{ name = "You", n = "1", under = "waiting", hot = true },
		},
		Settings.Section { title = "Slices", trail = caption("14 in all · click a pass to open its chat"), Settings.Group { ui.column { w_full = true, table.unpack(rows) } } },
		Settings.Section {
			title = "Activity",
			rail {
				{ "working", nil, "Swarm started", "validator key handling · deep pass was unsure", "2m" },
				{ "shield-check", "$zeron.tone.info.ink", "Review agreed", "mempool eviction · GLM-5.3 Flash", "6m" },
				{ "check", "$text.tertiary", "Check held up", "mempool eviction · reproduced, control failed as it should", "8m" },
				{ "close-circle", "$text.tertiary", "Dead end", "peer handshake auth · control succeeded too", "21m" },
			},
		},
		ui.row { w_full = true, TextField { value = note, placeholder = "Tell the agents something about this target…", grow = 1, w_full = true } }
	)
end

return ui.column {
	id = "root",
	w_full = true,
	h_full = true,
	theme = "zeron-dark",
	bg = "$zeron.window",
	p = "$space.1",
	ui.column {
		w_full = true,
		h_full = true,
		rounded = "$zeron.inset.radius",
		bg = "$zeron.inset.bg",
		border = 1,
		border_color = "$zeron.inset.edge",
		overflow = "hidden",
		ui.presence(function(): string
			return view:get()
		end, function(v: string): Node
			return if v == "one" then one() elseif v == "claim" then claim() else home()
		end, { w_full = true, h_full = true }),
	},
}
