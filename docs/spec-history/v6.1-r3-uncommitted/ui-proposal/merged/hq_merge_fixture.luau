-- Views (hq.view): home, quiet, target, learned, finding, running, desk
-- PROTOTYPE (temporary): Hackbot HQ, merged; sample data.
ui.theme.strict("warn")
local ds = require("@ds")
ds.setup()
local Text = require("@ds/text")
local BadgeMod = require("@ds/badge")
local Badge, Count = BadgeMod.Badge, BadgeMod.Count
local Button = require("@ds/button")
local IconButton = require("@ds/icon_button").IconButton
local Icon = require("@ds/icon")
local Settings = require("@ds/settings")
local Tabs = require("@ds/tabs")
local Tile = require("@ds/tile")
local ListRow = require("@ds/list_row").ListRow
local TextField = require("@ds/text_field")
local Banner = require("@ds/banner").Banner
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local status = require("@ds/status")

local view = ui.state("hq.view", "home")
local tab = ui.state("hq.tab", "slices")
local note = ui.state("hq.note", "")
local width = ui.state("hq.w", 960)
local function narrow(): boolean
	return width:get() < 640
end
local function wide(n: Node): Node
	return ui.show(function(): boolean
		return not narrow()
	end, n)
end
local function caption(t: any, tone: any?): Node
	return Text { t, style = "caption", tone = tone or "tertiary", truncate = true, min_w = 0 }
end
local function ring(size: number?): Node
	return status.StatusIcon { kind = "working", size = size or 14 }
end
local function glyph(name: any, tone: string?): Node
	return ui.div { shrink = 0, color = tone or "$text.tertiary", Icon { name = name, size = 14 } }
end
-- Three hues only: working, needs you, stuck. Everything else is ink.
local YOU, STUCK = "$zeron.tone.info.ink", "$zeron.tone.warning.ink"
local SEG: { [string]: string } = { you = YOU, working = "$zeron.switch.on", stuck = STUCK, done = "$text.disabled", skim = "$zeron.secondary.bg", none = "$zeron.secondary.bg" }

local function strip(states: string, h: number): Node
	local KEY = { y = "you", w = "working", s = "stuck", d = "done", k = "skim", n = "none" }
	local out: { Node } = {}
	for c in string.gmatch(states, ".") do
		local s = KEY[c]
		table.insert(out, ui.div {
			grow = 1,
			basis = 0,
			min_w = 0,
			h = h,
			rounded = "$radius.sm",
			bg = SEG[s],
			border = if s == "skim" then 1 else 0,
			border_color = "$border.strong",
			cursor = "pointer",
			opacity = if s == "none" then 0.6 else 1,
		})
	end
	return ui.row { w_full = true, gap = "$zeron.space.hair", items = "center", table.unpack(out) }
end

local function shell(...: Node): Node
	local function gutter(): string
		return if narrow() then "$space.4" else "$space.6"
	end
	return ui.column {
		w_full = true,
		h_full = true,
		on_resize = function(sz: any)
			local v = if type(sz) == "table" then (sz.w or sz.width) else sz
			if type(v) == "number" and v > 0 then
				width:set(math.floor(v))
			end
		end,
		ui.scroll {
			w_full = true,
			h_full = true,
			fade = { 16, 16 },
			fade_overflow = true,
			ui.column { w_full = true, items = "center", px = gutter, pt = gutter, pb = "$space.6", ui.column { w_full = true, max_w = ui.raw(860, "a reading column"), gap = "$space.6", ... } },
		},
	}
end

local function pill(words: string): Node
	return ui.button {
		label = words,
		h = 26,
		px = "$zeron.space.snug",
		gap = "$zeron.space.tight",
		items = "center",
		shrink = 0,
		rounded = "$radius.full",
		bg = "$zeron.secondary.bg",
		hover = { bg = "$zeron.secondary.hover" },
		cursor = "pointer",
		ring(12),
		Text { words, style = "caption", tabular = true },
		ui.div { color = "$text.tertiary", Icon { name = "alt-arrow-right", size = 12 } },
	}
end

local function waiting(icon: any, title: string, under: string, actions: Node, tone: string?): Node
	return ui.row {
		w_full = true,
		items = "center",
		gap = "$space.3",
		px = "$space.4",
		py = "$space.3",
		glyph(icon, tone),
		ui.column {
			grow = 1,
			basis = 0,
			min_w = 0,
			gap = "$zeron.space.hair",
			ui.text { title, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", truncate = true },
			caption(under),
		},
		actions,
	}
end

local function target_row(name: string, hue: string, now: string, kind: string, states: string, under: string, badge: string, tone: any?, when: string): Node
	return ListRow {
		label = name,
		on_click = function()
			view:set("target")
		end,
		ui.column {
			w_full = true,
			gap = "$zeron.space.snug",
			px = "$space.4",
			py = "$space.3",
			ui.row {
				w_full = true,
				items = "center",
				gap = "$space.2",
				Tile { label = name, hue = hue, size = 18 },
				ui.text { name, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", shrink = 0 },
				ui.row { grow = 1, min_w = 0, gap = "$zeron.space.tight", items = "center", if kind == "working" then ring(12) elseif kind == "stuck" then glyph("clock-circle", STUCK) else nil, caption(now) },
				if badge ~= "" then Badge { badge, tone = tone or "neutral" } else nil,
				caption(when),
			},
			strip(states, 6),
			wide(caption(under)),
		},
	}
end

local function result_line(words: string, quiet: string): Node
	return Settings.Group {
		Settings.Row { icon = "shield-check", label = words, description = quiet, on_click = function()
			view:set("running")
		end },
	}
end

local function rail(rows: { { any } }): Node
	local out: { Node } = {}
	for _, r in rows do
		table.insert(out, ui.row { w_full = true, gap = "$space.3", items = "center", h = 28, if r[1] == "working" then ring() else glyph(r[1], r[2]), Text { r[3], style = "caption", truncate = true, min_w = 0, shrink = 0 }, Text { r[4], style = "caption", tone = "tertiary", truncate = true, grow = 1, min_w = 0 }, caption(r[5]) })
	end
	return ui.column { w_full = true, px = Settings.inset(), table.unpack(out) }
end

local function head(sentence: string): Node
	return ui.column {
		w_full = true,
		gap = "$space.2",
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			ui.row { grow = 1, min_w = 0, gap = "$space.3", items = "center", Text { "Hackbot HQ", style = "title", heading = 1 }, pill("Hunting") },
			Button { "Pause", tone = "ghost", size = "sm" },
			Button { tone = "secondary", size = "sm", Icon { name = "plus", size = 14 }, "Target" },
		},
		Text { sentence, style = "caption", tone = "secondary", wrap = true },
	}
end

local function home(quiet: boolean): Node
	return shell(
		ui.column {
			w_full = true,
			gap = "$space.4",
			head(if quiet then "Nothing needs you. This week Hackbot ruled out 12 areas and stopped 7 false leads." else "8 agents on 2 targets. 3 things need you."),
			if quiet then nil else Banner { tone = "warning", title = "ledger-api is cooling down", body = "It asked us to slow down. Back in 11 minutes." },
			if quiet then nil else Settings.Section {
				title = "Waiting for you",
				Settings.Group {
					waiting("shield-check", "Stale nonce evicts another peer's transaction", "High · arc-node · reproduced, and a second model agreed", Button { "Review", tone = "primary", size = "sm" }, YOU),
					waiting("chat-round-line", "Does the login check run on /transfer?", "ledger-api · the reviewer can't tell", Button { "Answer", tone = "secondary", size = "sm" }, YOU),
					waiting("danger-triangle", "Peer handshake agent is stuck", "arc-node · nothing for 24 minutes, second try", Button { "Open chat", tone = "secondary", size = "sm" }, STUCK),
				},
			},
		},
		Settings.Section {
			title = "Targets",
			Settings.Group {
				target_row("arc-node", "orange", if quiet then "1 deep · 1 quick" else "Swarm of 3 · 2 deep · 1 quick", "working", if quiet then "ddwdwdddddkknn" else "ywwswdddddkknn", if quiet then "14 slices · 8 ruled out · 2 only skimmed" else "14 slices · 5 ruled out · 2 only skimmed", if quiet then "" else "1 for you", "info", "2m"),
				target_row("ledger-api", "violet", if quiet then "Resting" else "Cooling down, 11m", if quiet then "idle" else "stuck", if quiet then "ddddkkkknnnn" else "yddddkkkknnn", "12 slices · 4 ruled out · 4 only skimmed", if quiet then "" else "1 question", "info", "9m"),
				target_row("lumen-vault", "emerald", if quiet then "2 quick" else "1 quick · 1 in review", "working", "wwkkknnnn", "9 slices · 3 only skimmed", "", nil, "1m"),
			},
		},
		Settings.Section {
			title = "This week",
			result_line(if quiet then "7 leads, 3 reproduced, 0 agreed" else "10 leads, 6 reproduced, 3 agreed", if quiet then "All 7 were stopped before they reached you" else "5 were stopped before they reached you"),
		},
		Settings.Section {
			title = "Just now",
			rail {
				if quiet then { "check", nil, "Ruled out", "arc-node · header checks", "2m" } else { "working", nil, "Swarm started", "arc-node · validator keys", "2m" },
				if quiet then { "close-circle", nil, "Stopped a false lead", "arc-node · the reviewer disproved it", "6m" } else { "check", nil, "Review agreed", "arc-node · mempool eviction", "6m" },
				{ "close-circle", nil, "Stopped a false lead", "lumen-vault · the control worked too", "21m" },
			},
		}
	)
end

-- A pass: its own button (it opens that agent's chat). Coloured only while
-- it runs, is stuck, or found something.
local function pass(name: string, words: string, kind: string?): Node
	local ink = if kind == "you" then YOU elseif kind == "stuck" then STUCK elseif kind == "working" then "$text.primary" else "$text.secondary"
	return ui.button {
		label = `{name}: {words}`,
		h = 24,
		px = "$space.2",
		gap = "$zeron.space.tight",
		items = "center",
		shrink = 0,
		rounded = "$radius.md",
		bg = "$zeron.secondary.bg",
		hover = { bg = "$zeron.secondary.hover" },
		cursor = "pointer",
		if kind == "working" then ring(12) else nil,
		Text { name, style = "caption", tone = "tertiary" },
		ui.text { words, text_size = "$font.size.sm", line_height = "$font.line.sm", color = ink },
	}
end
local function slice(title: string, ask: string, state: string, state_ink: string?, passes: { Node }, open: Node?): Node
	return ListRow {
		label = title,
		on_click = function() end,
		ui.column {
			w_full = true,
			gap = "$space.2",
			px = "$space.4",
			py = "$space.3",
			ui.row {
				w_full = true,
				gap = "$space.3",
				items = "start",
				ui.column { grow = 1, basis = 0, min_w = 0, gap = "$zeron.space.hair", ui.text { title, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", truncate = true }, caption(ask) },
				ui.text { state, text_size = "$font.size.sm", line_height = "$font.line.md", color = state_ink or "$text.tertiary", shrink = 0 },
			},
			ui.row { w_full = true, gap = "$zeron.space.tight", flex_wrap = true, table.unpack(passes) },
			open,
		},
	}
end

local function learned(): Node
	local function fact(t: string, from: string): Node
		return Settings.Row { label = t, description = from, control = IconButton { icon = "close-circle", label = "Forget this", size = "sm" } }
	end
	return ui.column {
		w_full = true,
		gap = "$space.5",
		Settings.Section {
			title = "Your notes",
			description = "Every agent on this target reads these first.",
			Settings.Group { fact("Admin endpoints are behind a VPN. Skip them.", "You, 2 days ago") },
			ui.row { w_full = true, TextField { value = note, placeholder = "Add a note for the agents…", grow = 1, w_full = true } },
		},
		Settings.Section {
			title = "What agents learned",
			Settings.Group {
				fact("Reconnecting peers must prove their key again", "Stopped lead · the control worked too"),
				fact("Batch calls are capped before they reach the node", "Deep pass · JSON-RPC limits"),
				fact("Block parts are bounded by the header's size", "Quick pass · block proposal parts"),
			},
		},
	}
end

local function target(): Node
	local which = ui.computed(function(): string
		return tab:get()
	end)
	return shell(
		ui.column {
			w_full = true,
			gap = "$space.4",
			Breadcrumbs { size = "sm", items = { { label = "Hackbot HQ", on_click = function() view:set("home") end }, { label = "arc-node" } } },
			ui.row {
				w_full = true,
				items = "center",
				gap = "$space.3",
				Tile { label = "arc-node", hue = "orange", size = 32 },
				ui.column { grow = 1, min_w = 0, gap = "$zeron.space.hair", Text { "arc-node", style = "title", heading = 1 }, caption("Arc · source code · 412 of 1,200 requests") },
				Button { "Pause", tone = "ghost", size = "sm" },
				Button { tone = "secondary", size = "sm", Icon { name = "users-group-rounded", size = 14 }, "Open swarm" },
			},
			ui.column { w_full = true, gap = "$space.2", strip("ywwswdddddkknn", 10), caption("1 for you · 3 working · 1 stuck · 5 ruled out · 2 only skimmed · 2 not started") },
		},
		ui.column {
			w_full = true,
			gap = "$space.4",
			Tabs { value = tab, options = { { value = "slices", label = "Slices", count = 14 }, { value = "learned", label = "Learned", count = 4 }, { value = "activity", label = "Activity" } }, rule = true },
			ui.presence(function(): string
				return which:get()
			end, function(t: string): Node
				if t == "learned" then
					return learned()
				end
				return Settings.Group {
					slice("Mempool eviction", "Can a peer push out someone else's transaction?", "For you", YOU, { pass("Quick", "Suspicious"), pass("Deep", "Found it", "you"), pass("Review", "Agreed") }),
					slice("Peer handshake", "Can an expired ticket reconnect after a key change?", "Stuck", STUCK, { pass("Quick", "Suspicious"), pass("Deep", "Quiet for 24m", "stuck") }, ui.row { gap = "$space.2", pt = "$space.1", Button { "Open chat", tone = "secondary", size = "xs" }, Button { "Start over", tone = "ghost", size = "xs" }, Button { "Skip", tone = "ghost", size = "xs" } }),
					slice("Validator keys", "Can a crash during reload sign twice?", "Swarm", nil, { pass("Quick", "Clear"), pass("Deep", "Unsure"), pass("Swarm", "3 agents, 14m", "working") }),
					slice("Consensus replay", "Can a cut-off log skip a check at start?", "Deep pass", nil, { pass("Quick", "Clear"), pass("Deep", "6m", "working") }),
					slice("Block parts", "Can parts out of order use up memory?", "Quick pass", nil, { pass("Quick", "2m", "working") }),
					slice("Header checks", "Can a forged parent get through?", "Ruled out", nil, { pass("Quick", "Suspicious"), pass("Deep", "Didn't hold") }),
				}
			end, { w_full = true }),
		}
	)
end

local function proof(icon: any, title: string, under: string, body: { Node }): Node
	return ui.column {
		w_full = true,
		gap = "$space.3",
		px = "$space.4",
		py = "$space.3",
		ui.row { w_full = true, gap = "$space.3", items = "center", glyph(icon, "$zeron.tone.success.ink"), ui.column { grow = 1, min_w = 0, gap = "$zeron.space.hair", ui.text { title, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium" }, caption(under) } },
		ui.column { w_full = true, gap = "$zeron.space.hair", px = "$space.3", py = "$space.2", rounded = "$radius.md", bg = "$zeron.secondary.bg", table.unpack(body) },
	}
end
local function mono(t: string, quiet: boolean?): Node
	return Text { t, literal = true, style = "mono", tone = if quiet then "tertiary" else "primary", wrap = true }
end
local function finding_body(): Node
	return ui.column {
		w_full = true,
		gap = "$space.5",
		ui.column {
			w_full = true,
			gap = "$space.2",
			ui.row { gap = "$space.2", items = "center", Badge { "High", tone = "danger" }, caption("arc-node · found by a deep pass, 18m ago") },
			ui.text { "Stale nonce evicts another peer's transaction", heading = 2, text_size = "$font.size.xl", line_height = "$font.line.xl", weight = "$font.weight.semibold", wrap = true },
			Text { "Any peer can resend an old announcement and the node drops someone else's waiting transaction. One attacker can keep a victim out for good.", style = "body", tone = "secondary", wrap = true },
		},
		Settings.Section {
			title = "Why to believe it",
			Settings.Group {
				proof("check-circle", "It reproduces", "Run again in a sandbox, no AI · exit 0", { mono("cargo test stale_announce_evicts"), mono("ok · victim's transaction dropped", true) }),
				proof("check-circle", "The control fails, as it should", "Same attack, fresh nonce · exit 1", { mono("cargo test stale_announce_evicts --features fresh"), mono("FAILED · victim's transaction kept", true) }),
				proof("shield-check", "A different model agreed", "GLM-5.3 Flash, seeing only the evidence", { Text { "evict.rs:118 compares the nonce but never checks who sent it. The control rules out a broken test.", style = "caption", tone = "secondary", wrap = true } }),
			},
		},
		Settings.Section {
			title = "More",
			Settings.Group {
				Settings.Row { label = "Where", control = Text { "crates/txpool/src/evict.rs:118", style = "mono", tone = "secondary" } },
				Settings.Row { label = "Kind", control = Text { "Missing sender check · CWE-345", style = "caption", tone = "secondary" } },
				Settings.Row { label = "All evidence", description = "4 sealed files", on_click = function() end },
			},
		},
	}
end
local function decide(): Node
	return ui.column {
		w_full = true,
		shrink = 0,
		gap = "$space.2",
		px = "$space.4",
		py = "$space.3",
		ui.div { w_full = true, h = 1, bg = "$zeron.settings.rule" },
		ui.row {
			w_full = true,
			gap = "$space.2",
			items = "center",
			Button { "Copy report", tone = "primary", size = "sm" },
			Button { "Hold", tone = "secondary", size = "sm" },
			Button { "Not a bug…", tone = "ghost", size = "sm" },
			ui.div { grow = 1 },
			Button { tone = "ghost", size = "sm", Icon { name = "chat-round-line", size = 14 }, "Its chat" },
		},
	}
end
local function panel(): Node
	return ui.column {
		w_full = true,
		h_full = true,
		ui.row { w_full = true, h = 44, shrink = 0, px = "$space.4", gap = "$space.2", items = "center", glyph("shield-check"), Text { "Finding", style = "caption", tone = "primary", grow = 1 }, IconButton { icon = "close-circle", label = "Close", size = "sm" } },
		ui.scroll { w_full = true, grow = 1, min_h = 0, ui.column { w_full = true, px = "$space.4", pb = "$space.4", finding_body() } },
		decide(),
	}
end

local function running(): Node
	local function part(l: string, d: string, v: string, tone: any?): Node
		return Settings.Row { label = l, description = d, control = Badge { v, tone = tone or "neutral", dot = tone ~= nil } }
	end
	local function num(l: string, d: string, v: string): Node
		return Settings.Row { label = l, description = d, control = Text { v, style = "body", tone = "secondary", tabular = true } }
	end
	return shell(
		ui.column { w_full = true, gap = "$space.4", Breadcrumbs { size = "sm", items = { { label = "Hackbot HQ" }, { label = "How it's running" } } }, Text { "How it's running", style = "title", heading = 1 } },
		Settings.Section {
			title = "This week, from lead to you",
			Settings.Group {
				num("Leads", "Agents thought they found something", "10"),
				num("Reproduced", "Happened again in a sandbox, and the control failed", "6"),
				num("Agreed", "A different model couldn't disprove it", "3"),
				num("Still being reviewed", "1 in review, 1 question for you", "2"),
				num("Stopped", "4 didn't reproduce, 1 was disproved", "5"),
			},
		},
		Settings.Section {
			title = "Is the extra work worth it?",
			Settings.Group {
				num("Deep pass caught what quick pass missed", "Out of 12 the quick pass called clear", "3"),
				num("Agents that got stuck", "2 recovered on their own", "3"),
			},
		},
		Settings.Section {
			title = "Parts",
			Settings.Group {
				part("Loop", "Last turn 4 seconds ago", "Running", "success"),
				part("Sandbox", "Agents can't reach your files or the network", "On", "success"),
				part("Models", "Nothing is out of quota", "Fine", "success"),
				part("Submitting", "Only you can submit a report", "You only"),
			},
		}
	)
end

local function card(n: Node): Node
	return ui.column { w_full = true, h_full = true, rounded = "$zeron.inset.radius", bg = "$zeron.inset.bg", border = 1, border_color = "$zeron.inset.edge", overflow = "hidden", n }
end
return ui.column {
	id = "root",
	w_full = true,
	h_full = true,
	theme = "zeron-dark",
	bg = "$zeron.window",
	p = "$space.1",
	ui.presence(function(): string
		return view:get()
	end, function(v: string): Node
		if v == "desk" then
			return ui.row { w_full = true, h_full = true, gap = "$space.1", ui.div { grow = 1, basis = 0, min_w = 0, h_full = true, card(home(false)) }, ui.div { w = 480, shrink = 0, h_full = true, card(panel()) } }
		end
		return card(if v == "target" then target() elseif v == "running" then running() elseif v == "finding" then panel() else home(v == "quiet"))
	end, { w_full = true, h_full = true }),
}
