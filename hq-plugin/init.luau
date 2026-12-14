--!strict
-- Hackbot HQ: what needs you, what Hackbot is hunting, and how it's going.
-- A scout reads a target and lists candidates; agent 2 proves each, agent 3
-- checks, agent 4 checks last and decides filing; a report then goes to you.
-- It reads `hb hq` and sends your few actions back through it; it holds
-- nothing but the last reading. Architecture: docs/specs/architecture.md. Views: home, adding a target (add_target.luau), a target (target.luau), a finding (finding.luau,
-- in the panel beside the page where there's room), how it's running
-- (running.luau), the log. parts.luau has what they're drawn with.

local zeron = require("./zeron")("hackbot-hq")
local P = require("./parts")
local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Banner = require("@ds/banner").Banner
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local Button = require("@ds/button")
local EmptyState = require("@ds/empty_state")
local ListRow = require("@ds/list_row").ListRow
local Settings = require("@ds/settings")
local Tile = require("@ds/tile")
local status = require("@ds/status")

-- How often the page reads again, in seconds, and the width from which a
-- finding opens beside the page rather than in its place.
local EVERY, BESIDE = 10, 1040
-- And while no page shows it, for the sidebar's count.
local IDLE = 45
local HUES = { "orange", "violet", "emerald", "sky", "rose", "amber", "indigo", "teal" }

-- One hb call: `done(data)`, or `done(nil, why)`. hb prints one JSON object
-- on stdout even when it fails. Optional `opts.stdin` pipes secrets without argv.
local function hb(args: { string }, done: (data: any, why: string?) -> (), opts: { stdin: string?, timeout: number? }?)
	zeron.run("hb", args, { timeout = (opts and opts.timeout) or 60, stdin = opts and opts.stdin }):after(function(res: any)
		local ok, data = pcall(ui.json.decode, res.stdout or "")
		if ok and type(data) == "table" and data.ok then
			done(data)
		elseif ok and type(data) == "table" then
			local msg = data.error
			if msg == nil and type(data.errors) == "table" then
				local parts: { string } = {}
				for k, v in data.errors do
					table.insert(parts, `{k}: {v}`)
				end
				table.sort(parts)
				if #parts > 0 then
					msg = table.concat(parts, "; ")
				end
			end
			done(nil, tostring(msg or "Hackbot reported an error"))
		else
			done(nil, if res.stderr and res.stderr ~= "" then res.stderr else `hb exited with status {res.status}`)
		end
	end, function(why: any)
		done(nil, tostring(why))
	end)
end

local AddTarget = require("./add_target")(zeron, hb, P)
local Finding = require("./finding")(zeron, hb, P)
local Target = require("./target")(zeron, hb, P)
local Running = require("./running")(zeron, hb, P)

-- Bumped when a finding in a panel tab changes something: the page reads again.
local changed = ui.state("hackbot_hq.changed", 0)

-- The one Finding tab's candidate: another finding opened shows there in its place.
local showing = ui.state("hackbot_hq.showing", nil :: string?)
-- How many of those tabs are drawn: with one there, a finding goes to it,
-- however narrow it has made the page.
local beside = ui.state("hackbot_hq.beside", 0)

zeron.tab("finding", function(tab: any): Node
	local given = if type(tab.data) == "table" and tab.data.candidate then tostring(tab.data.candidate) else nil
	ui.effect(function()
		beside:set(beside:peek() + 1)
		ui.on_cleanup(function()
			beside:set(math.max(0, beside:peek() - 1))
		end)
	end)
	return ui.presence(function(): string
		return showing:get() or given or ""
	end, function(id: string): Node
		if id == "" then
			return ui.div {}
		end
		return Finding {
			id = id,
			changed = function()
				changed:set(changed:peek() + 1)
			end,
			open_finding = function(candidate: any)
				showing:set(tostring(candidate))
			end,
		}
	end, { w_full = true, h_full = true })
end)

local function hue_of(name: string): string
	local n = 0
	for i = 1, #name do
		n = (n * 31 + string.byte(name, i)) % 9973
	end
	return HUES[n % #HUES + 1]
end

local ROLE_ORDER = {
	"Scout",
	"Agent 2",
	"Agent 3",
	"Agent 4",
	"Cartographer",
	"Web Broad",
	"Web Deep",
	"Verifier",
	"Chainer",
	"Final Gate",
}

-- "Scout · 2 × Agent 2 · Agent 3".
local function mix(agents: { any }): string
	local n: { [string]: number } = {}
	for _, a in agents do
		if type(a.role) == "string" and a.role ~= "" then
			n[a.role] = (n[a.role] or 0) + 1
		end
	end
	local seen: { [string]: boolean } = {}
	local out: { string } = {}
	for _, k in ROLE_ORDER do
		seen[k] = true
		local c = n[k]
		if c then
			table.insert(out, if c == 1 then k else `{c} × {k}`)
		end
	end
	local extra: { string } = {}
	for k in n do
		if not seen[k] then
			table.insert(extra, k)
		end
	end
	table.sort(extra)
	for _, k in extra do
		local c = n[k]
		table.insert(out, if c == 1 then k else `{c} × {k}`)
	end
	return P.join(out)
end

-- The one reading: the page's, and the sidebar count's.
local data = ui.state("hackbot_hq.data", nil :: any)
local err = ui.state("hackbot_hq.err", nil :: string?)
local show_archived = ui.state("hackbot_hq.show_archived", false)
local reading = false
local pending_reload = false
local load_seq = 0
local function load()
	if reading then
		pending_reload = true
		return
	end
	reading = true
	load_seq += 1
	local seq = load_seq
	local args: { string } = if show_archived:peek() then { "hq", "show", "--include-archived" } else { "hq", "show" }
	hb(args, function(d: any, why: string?)
		reading = false
		if seq == load_seq then
			if d then
				-- Neighbours never share a hue.
				local last: string? = nil
				for _, t in d.targets do
					local h = hue_of(t.name)
					if h == last then
						h = HUES[(table.find(HUES, h) or 1) % #HUES + 1]
					end
					t.hue, last = h, h
				end
				data:set(d)
			end
			err:set(why)
		end
		if pending_reload then
			pending_reload = false
			load()
		end
	end)
end
ui.effect(function()
	ui.after(0, load)
	local stop = zeron.every(IDLE, load)
	ui.on_cleanup(stop)
end)

local HQ = ui.component(function(props: { page: any, panel: any? }): Node
	local view = ui.use_state({ kind = "home" } :: any)
	local width = ui.use_state(960)
	local busy = ui.use_state(nil :: string?)
	local last_warning = ui.use_state(nil :: string?)
	-- (Read where the page is built: a component has no place of its own.)
	local panel = props.panel

	ui.effect(function()
		ui.after(0, load)
		local stop = zeron.every(EVERY, load)
		ui.on_cleanup(stop)
	end)
	ui.effect(function()
		if changed:get() > 0 then
			ui.after(0, load)
		end
	end)
	local function read(): any
		return data:get()
	end
	local function act(key: string, args: { string }, after: ((d: any) -> ())?)
		if busy:peek() then
			return
		end
		busy:set(key)
		hb(args, function(d: any, why: string?)
			busy:set(nil)
			if d then
				if after then
					after(d)
				end
				load()
			else
				zeron.toast(why or "That didn't work")
			end
		end)
	end
	local function is_busy(key: string): () -> boolean
		return function(): boolean
			return busy:get() == key
		end
	end
	local function home()
		view:set({ kind = "home" })
	end
	local function open_add()
		view:set({ kind = "add" })
	end
	local function on_added(d: any)
		-- Target adds (catalog, manual web, local folder) return `warnings` when readiness notes apply.
		local notes: { string } = {}
		if type(d.warnings) == "table" then
			for _, w in d.warnings do
				table.insert(notes, tostring(w))
			end
		end
		last_warning:set(if #notes > 0 then table.concat(notes, "\n") else nil)
		zeron.toast(if #(d.submodules or {}) > 0 then `Added, with {P.count(#d.submodules, "submodule")} filled` else "Added. Press Start when you're ready.")
		home()
		load()
	end
	local function open_finding(candidate: any)
		local id = tostring(candidate)
		if panel and (width:peek() >= BESIDE or beside:peek() > 0) then
			showing:set(id)
			panel.open_tab { kind = "finding", title = "Finding", icon = "shield-check", data = { candidate = id, key = "finding" } }
		else
			view:set({ kind = "finding", id = id, back = view:peek() })
		end
	end
	local function open_target(id: string)
		view:set({ kind = "target", id = id })
	end
	local function target_name(id: string): string
		for _, t in (data:peek() or { targets = {} }).targets do
			if t.id == id then
				return t.name
			end
		end
		return id
	end

	-- Waiting for you: one row a thing. Only a report agent 4 cleared gets the
	-- primary button, and only the first (one per screen).
	local function filed(w: any, under: string): string
		local f = w.filing
		if type(f) == "table" and (f.state == "looking" or f.state == "due") and type(f["in"]) == "number" then
			return P.join { under, if f["in"] > 0 then `files in {f["in"] // 60 + 1}m` else "filing" }
		end
		return under
	end
	local function waiting_row(w0: any, _i: number, now: any): Node
		local function first(): boolean
			local head = (read().waiting or {})[1]
			return head ~= nil and head.report == w0.report and w0.kind == "report"
		end
		local icon: any, ink: any = "shield-check", P.YOU
		local title, under = w0.title, ""
		local action: Node
		if w0.kind == "session_expired" then
			icon, ink = "danger-triangle", P.STUCK
			title = `{target_name(w0.target)}: {w0.actor or "actor"} session expired`
			under = "Refresh credentials to resume hunting"
			action = Button {
				"Refresh",
				tone = "secondary",
				size = "sm",
				on_click = function()
					open_target(w0.target)
				end,
			}
		elseif w0.kind == "paused" then
			icon, ink = "danger-triangle", P.STUCK
			title = `{target_name(w0.target)} stopped`
			under = w0.title
			action = Button {
				"Try again",
				tone = "secondary",
				size = "sm",
				busy = is_busy("retry"),
				on_click = function()
					act("retry", { "hq", "retry" })
				end,
			}
		else
			local split, captcha = w0.kind == "split", w0.kind == "captcha"
			if split or captcha then
				icon, ink = if captcha then "danger-triangle" else "info-circle", P.STUCK
			end
			under = P.join { P.SEVERITY[w0.severity] or w0.severity or "", target_name(w0.target), if captcha then "finish it in the bounty browser" elseif split then "proved, but agent 4 held it" else "proved and checked by two more agents" }
			local function go()
				open_finding(w0.candidate)
			end
			action = ui.switch(function(): string
				return if first() then "first" else "rest"
			end, {
				first = Button { "Review", id = "hackbot-hq-review", tone = "primary", size = "sm", on_click = go },
				rest = Button { "Review", tone = "secondary", size = "sm", on_click = go },
			})
		end
		return ui.row {
			w_full = true,
			items = "center",
			gap = "$space.3",
			px = "$space.4",
			py = "$space.3",
			P.glyph(icon, ink),
			ui.column {
				grow = 1,
				basis = 0,
				min_w = 0,
				gap = "$zeron.space.hair",
				P.name_text(title),
				Text {
					function(): string
						return if w0.kind == "paused" then under else filed(now:get(), under)
					end,
					style = "caption",
					tone = "tertiary",
					wrap = true,
				},
			},
			action,
		}
	end

	-- What a target is doing, in words: why it stopped, its agents, or where it stands.
	local function doing(t: any): string
		if t.paused ~= "" then
			return t.paused
		end
		local q, out = t.queue, {} :: { string }
		if t.status == "scouting" then
			table.insert(out, "The scout is reading")
		end
		for _, k in { { "proving", "proving" }, { "checking", "checking" }, { "tiebreak", "with agent 4" } } do
			if (q[k[1]] or 0) > 0 then
				table.insert(out, `{q[k[1]]} {k[2]}`)
			end
		end
		if #out > 0 then
			return P.join(out)
		end
		return if not t.hunting then (if t.status == "done" then "Finished" else "Resting") elseif read().settings.paused then "HQ paused" else "Waiting its turn"
	end

	local function target_row(t0: any, _i: number, now: any): Node
		local function working(): boolean
			return now:get().agents > 0
		end
		return ListRow {
			id = `hackbot-hq-target-{t0.id}`,
			label = t0.name,
			on_click = function()
				open_target(t0.id)
			end,
			ui.column {
				w_full = true,
				gap = "$zeron.space.tight",
				px = "$space.4",
				py = "$space.3",
				ui.row {
					w_full = true,
					items = "center",
					gap = "$space.2",
					Tile { label = t0.name, hue = t0.hue, size = 18 },
					ui.text { t0.name, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", shrink = 0 },
					ui.row {
						grow = 1,
						min_w = 0,
						gap = "$zeron.space.tight",
						items = "center",
						ui.show(working, P.ring(12)),
						P.caption(function(): string
							return doing(now:get())
						end),
					},
					ui.presence(function(): string
						local w = now:get().warning
						return if type(w) == "string" and w ~= "" then "warn" else ""
					end, function(flag: string): Node
						return if flag ~= "" then Badge { "Check readiness", tone = "warning" } else ui.div {}
					end),
					ui.presence(function(): string
						local t = now:get()
						if t.status == "archived" then
							return "archived"
						end
						local n = t.for_you
						return if n > 0 then `{n} for you` else ""
					end, function(words: string): Node
						if words == "archived" then
							return Badge { "Archived", tone = "neutral" }
						end
						return if words ~= "" then Badge { words, tone = "info" } else ui.div {}
					end),
				},
				ui.presence(function(): string
					local w = now:get().warning
					return if type(w) == "string" then w else ""
				end, function(w: string): Node
					if w == "" then
						return ui.div {}
					end
					return ui.row {
						w_full = true,
						items = "center",
						gap = "$zeron.space.tight",
						P.glyph("danger-triangle", P.STUCK, 12),
						ui.text { w, text_size = "$font.size.sm", line_height = "$font.line.sm", color = P.STUCK, wrap = true, grow = 1, min_w = 0 },
					}
				end, { w_full = true }),
				P.Strip {
					items = function(): { any }
						return P.queue_items(now:get().queue)
					end,
					rest = function(): string
						local t = now:get()
						local out = { P.queue_words(t.queue) }
						if t.scout.ended ~= nil and t.scout.unread > 0 then
							table.insert(out, `scout left {P.count(t.scout.unread, "file")} unread`)
						end
						return P.join(out)
					end,
					on_pick = function()
						open_target(t0.id)
					end,
				},
			},
		}
	end

	local function week_card(): Node
		local function counts(): any
			local w = read().week
			return { reported = w.reported, held = w.held or 0, unproved = w.unproved, closed = w.dropped, queued = w.open }
		end
		local function words(): string
			local w = read().week
			if w.candidates == 0 then
				return "No candidates yet this week"
			end
			local out = { P.count(w.candidates, "candidate") }
			for _, k in { { w.open, "open" }, { w.reported, "reported" }, { w.held or 0, "held" }, { w.unproved, "unproved" }, { w.dropped, "dropped" } } do
				if k[1] > 0 then
					table.insert(out, `{k[1]} {k[2]}`)
				end
			end
			return P.join(out)
		end
		return Settings.Group {
			ListRow {
				label = "How it's running",
				on_click = function()
					view:set({ kind = "running" })
				end,
				ui.column {
					w_full = true,
					gap = "$space.2",
					px = "$space.4",
					py = "$space.3",
					ui.show(function(): boolean
						return read().week.candidates > 0
					end, P.Strip {
						items = function(): { any }
							return P.queue_items(counts())
						end,
						rest = words,
						quiet = true,
					}),
					ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						Text { words, style = "caption", tone = "secondary", grow = 1, min_w = 0, truncate = true },
						P.glyph("alt-arrow-right", "$text.tertiary", 12),
					},
				},
			},
		}
	end

	local function head(): Node
		local function need(): string
			local n = #read().waiting
			return if n == 0 then "Nothing needs you." elseif n == 1 then "1 thing needs you." else `{n} things need you.`
		end
		local function live(): string
			local agents = read().agents or {}
			local m = mix(agents)
			return if m ~= "" then m elseif #agents > 0 then P.count(#agents, "agent") else "Nothing running"
		end
		return ui.column {
			w_full = true,
			gap = "$space.2",
			ui.row {
				w_full = true,
				items = "center",
				gap = "$space.2",
				Text { "Hackbot HQ", style = "title", heading = 1, grow = 1, min_w = 0, truncate = true },
				ui.switch(function(): string
					return if read().settings.paused then "paused" else "hunting"
				end, {
					hunting = Button {
						"Pause all",
						id = "hackbot-hq-pause",
						tone = "ghost",
						size = "sm",
						busy = is_busy("pause"),
						on_click = function()
							act("pause", { "hq", "pause" })
						end,
					},
					paused = Button {
						"Resume all",
						id = "hackbot-hq-resume",
						tone = "secondary",
						size = "sm",
						busy = is_busy("pause"),
						on_click = function()
							act("pause", { "hq", "resume" })
						end,
					},
				}),
				Button {
					id = "hackbot-hq-add",
					tone = "secondary",
					size = "sm",
					on_click = open_add,
					ui.div { shrink = 0, require("@ds/icon") { name = "plus", size = 14 } },
					"Target",
				},
			},
			Text { need, style = "caption", tone = "secondary" },
			P.link {
				id = "hackbot-hq-live",
				label = "How it's running",
				on_click = function()
					view:set({ kind = "running" })
				end,
				ui.show(function(): boolean
					return #read().agents > 0
				end, P.ring(12)),
				ui.text { live, text_size = "$font.size.sm", line_height = "$font.line.sm" },
				P.glyph("alt-arrow-right", "$text.tertiary", 12),
			},
		}
	end

	-- One slim line over everything else when something holds the hunt up.
	local function held(): string
		local d = read()
		if d.settings.paused and #d.settings.hunting > 0 then
			return `All hunting is paused|{P.count(#d.settings.hunting, "target")} set to hunt. Nothing starts until you resume.`
		elseif #d.cooling > 0 then
			local c = d.cooling[1]
			return `{c.host} is cooling down|It asked us to slow down. Back in {math.ceil(c["for"] / 60)} min.`
		elseif not d.settings.paused and #d.settings.hunting > 0 and not d.loop.alive then
			return "Hackbot's loop isn't running|Nothing new starts until it does."
		end
		return ""
	end

	local waiting = ui.computed(function(): { any }
		return (data:get() or { waiting = {} }).waiting
	end)
	local targets = ui.computed(function(): { any }
		return (data:get() or { targets = {} }).targets
	end)
	local events = ui.computed(function(): { any }
		return (data:get() or { activity = {} }).activity
	end)

	local function first_run(): Node
		local function line(t: string, under: string): Node
			return Settings.Row { label = t, description = under }
		end
		return ui.column {
			w_full = true,
			gap = "$space.5",
			Text { "Hackbot HQ", style = "title", heading = 1 },
			ui.column {
				w_full = true,
				EmptyState {
					size = "sm",
					icon = "shield-check",
					title = "No targets yet",
					body = "Pick a live bounty program from the catalog, enter custom web URLs, or point Hackbot at a local source folder. It only wakes you when a bug holds up.",
				},
				ui.row {
					w_full = true,
					justify = "center",
					Button {
						"Add your first target",
						id = "hackbot-hq-add-first",
						tone = "primary",
						on_click = open_add,
					},
				},
			},
			Settings.Section {
				title = "How Hackbot works",
				Settings.Group {
					line("Reads everything, then proves it", "A scout reads the whole target and lists what looks wrong. A second agent tries to prove each with an exploit and a control."),
					line("Checks itself before waking you", "A third agent reruns every proof and rechecks every drop. A fourth checks everything they didn't both drop, each first on its own."),
					line("You have the last word", "Auto-submit files only what agent 4 cleared, after ten minutes without a word from you."),
				},
			},
		}
	end

	local function readiness_notice(): string
		local lw = last_warning:get()
		if type(lw) == "string" and lw ~= "" then
			return `added||Target needs attention|{lw}`
		end
		local warned: { any } = {}
		for _, t in targets:get() do
			if type(t.warning) == "string" and t.warning ~= "" then
				table.insert(warned, t)
			end
		end
		if #warned == 0 then
			return ""
		end
		local first = warned[1]
		local title = if #warned == 1 then `{first.name} needs attention` else `{#warned} targets need attention`
		return `target|{first.id}|{title}|{first.warning}`
	end

	local function home_view(): Node
		return P.page(
			width,
			ui.column {
				w_full = true,
				gap = "$space.4",
				head(),
				ui.presence(readiness_notice, function(raw: string): Node
					if raw == "" then
						return ui.div {}
					end
					local kind, tid, title, body = string.match(raw, "^([^|]+)|([^|]*)|([^|]+)|(.*)$")
					if not title then
						return ui.div {}
					end
					return Banner {
						tone = "warning",
						title = title,
						body = body or "",
						action = if kind == "added"
							then {
								label = "Dismiss",
								on_click = function()
									last_warning:set(nil)
								end,
							}
							elseif tid and tid ~= "" then {
								label = "View target",
								on_click = function()
									open_target(tid)
								end,
							}
							else nil,
					}
				end, { w_full = true }),
				ui.presence(held, function(h: string): Node
					local title, body = string.match(h, "^(.-)|(.*)$")
					local stopped = string.sub(h, 1, 9) == "Hackbot's"
					local cooling = string.find(h, "is cooling down", 1, true) ~= nil
					local hq_paused = title == "All hunting is paused"
					return if title
						then Banner {
							tone = "warning",
							title = title,
							body = body,
							-- HQ paused: resume all. The loop off: start it. A pause it made: try again. A host cooling down: wait.
							action = if hq_paused
								then {
									label = "Resume all",
									on_click = function()
										act("pause", { "hq", "resume" })
									end,
								}
								elseif stopped
								then {
									label = "Start it",
									on_click = function()
										act("start", { "hq", "start" })
									end,
								}
								elseif cooling then nil
								else {
									label = "Try again",
									on_click = function()
										act("retry", { "hq", "retry" })
									end,
								},
						}
						else ui.div {}
				end, { w_full = true }),
				ui.show(function(): boolean
					return #waiting:get() > 0
				end, Settings.Section {
					title = "Waiting for you",
					Settings.Each(waiting, waiting_row, { key = function(w: any): any
						return `{w.kind}:{w.report or w.target}:{w.actor or ""}`
					end }),
				}),
			},
			Settings.Section {
				title = "Targets",
				trail = P.link {
					id = "hackbot-hq-show-archived",
					label = "Show archived",
					on_click = function()
						show_archived:set(not show_archived:peek())
						load()
					end,
					ui.text {
						function(): string
							local n = (data:get() or {}).archived_count or 0
							if show_archived:get() then
								return "Hide archived"
							end
							return if n > 0 then `Show archived ({n})` else "Show archived"
						end,
						text_size = "$font.size.sm",
						line_height = "$font.line.sm",
					},
				},
				Settings.Each(targets, target_row, { key = function(t: any): any
					return t.id
				end }),
				ui.show(function(): boolean
					return #targets:get() == 0
				end, Settings.Group { Settings.Row { label = "No active targets", description = "Toggle Show archived to view archived targets, or add a new target." } }),
			},
			Settings.Section { title = "This week", week_card() },
			ui.show(function(): boolean
				return #events:get() > 0
			end, Settings.Section {
				title = "Just now",
				trail = P.link {
					id = "hackbot-hq-log",
					label = "Full log",
					on_click = function()
						view:set({ kind = "log" })
					end,
					ui.text { "Full log", text_size = "$font.size.sm", line_height = "$font.line.sm" },
				},
				ui.each(events, function(e: any): Node
					return P.event(e, if e.candidate
						then function()
							open_finding(e.candidate)
						end
						elseif e.target then function()
							open_target(e.target)
						end
						else nil)
				end, { key = function(e: any): any
					return `{e.title}|{e.under}|{e.at}`
				end, w_full = true }),
			})
		)
	end

	local function log_view(): Node
		local log = ui.use_state(nil :: any)
		ui.effect(function()
			local alive = true
			ui.on_cleanup(function()
				alive = false
			end)
			ui.after(0, function()
				if not alive then
					return
				end
				hb({ "hq", "log" }, function(d: any)
					if not alive then
						return
					end
					log:set(d or { events = {}, file = "" })
				end)
			end)
		end)
		return P.page(
			width,
			ui.column {
				w_full = true,
				gap = "$space.4",
				Breadcrumbs { size = "sm", items = { { label = "Hackbot HQ", on_click = home }, { label = "Full log" } } },
				Text { "Full log", style = "title", heading = 1 },
			},
			ui.presence(function(): string
				return if log:get() then "ready" else "loading"
			end, function(kind: string): Node
				if kind == "loading" then
					return ui.column { w_full = true, py = "$space.7", items = "center", label = "Full log", status.Spinner { size = 16 } }
				end
				local out: { Node } = {}
				for _, e in log:peek().events do
					table.insert(out, P.event(e, if e.candidate
						then function()
							open_finding(e.candidate)
						end
						elseif e.target then function()
							open_target(e.target)
						end
						else nil))
				end
				if #out == 0 then
					table.insert(out, EmptyState { icon = "list", title = "Nothing has happened yet", size = "sm" })
				end
				table.insert(out, ui.row {
					px = Settings.inset(),
					pt = "$space.3",
					Button {
						"Open log file",
						tone = "ghost",
						size = "sm",
						on_click = function()
							act("log", { "hq", "open", "log" })
						end,
					},
				})
				return ui.column { w_full = true, table.unpack(out) }
			end, { w_full = true })
		)
	end

	return ui.column {
		w_full = true,
		h_full = true,
		ui.presence(function(): string
			if data:get() ~= nil and err:get() ~= nil then
				return err:get() or ""
			end
			return ""
		end, function(why: string): Node
			if why == "" then
				return ui.div {}
			end
			return ui.div {
				w_full = true,
				px = "$space.4",
				pt = "$space.3",
				Banner {
					tone = "warning",
					title = "Showing last reading — refresh failed",
					body = why,
					action = { label = "Try again", on_click = load },
				},
			}
		end, { w_full = true }),
		ui.presence(function(): string
			local v = view:get()
			if data:get() == nil then
				return if err:get() then "failed" else "loading"
			elseif v.kind == "home" then
				local archived_n = (data:get() or {}).archived_count or 0
				return if #targets:get() == 0 and archived_n == 0 and not show_archived:get() then "first" else "home"
			end
			return `{v.kind}:{v.id or ""}`
		end, function(key: string): Node
			local kind, id = string.match(key, "^(%w+):?(.*)$")
			if kind == "loading" then
				return ui.column { w_full = true, h_full = true, items = "center", justify = "center", label = "Hackbot HQ", status.Spinner { size = 16 } }
			elseif kind == "failed" then
				return EmptyState { icon = "danger-triangle", title = "Can't reach Hackbot", body = function(): string
					return err:get() or ""
				end, fill = true, action = { label = "Try again", on_click = load } }
			elseif kind == "first" then
				return P.page(width, first_run())
			elseif kind == "add" then
				return AddTarget {
					width = width,
					back = home,
					added = on_added,
				}
			elseif kind == "target" then
				return Target {
					id = id :: string,
					row = function(): any
						for _, t in targets:get() do
							if t.id == id then
								return t
							end
						end
						return nil
					end,
					width = width,
					back = home,
					finding = open_finding,
					changed = load,
				}
			elseif kind == "running" then
				return Running {
					read = read,
					width = width,
					back = home,
					log = function()
						view:set({ kind = "log" })
					end,
					changed = load,
				}
			elseif kind == "log" then
				return log_view()
			elseif kind == "finding" then
				local back = view:peek().back
				return ui.column {
					w_full = true,
					h_full = true,
					items = "center",
					ui.column {
						w_full = true,
						h_full = true,
						max_w = ui.raw(860, "a reading column"),
						ui.row {
							w_full = true,
							shrink = 0,
							px = "$space.4",
							pt = "$space.4",
							Breadcrumbs {
								size = "sm",
								items = {
									{
										label = if back and back.kind == "target" then target_name(back.id) else "Hackbot HQ",
										on_click = function()
											view:set(back or { kind = "home" })
										end,
									},
									{ label = "Finding" },
								},
							},
						},
						ui.column { w_full = true, grow = 1, min_h = 0, Finding { id = id :: string, changed = load, open_finding = open_finding } },
					},
				}
			end
			return home_view()
		end, { w_full = true, h_full = true }),
	}
end)

zeron.page {
	id = "hackbot-hq",
	title = "Hackbot HQ",
	icon = "shield-check",
	-- How many things need you; amber when a target stopped or a CAPTCHA waits.
	badge = function(): any
		local d = data:get()
		if not d or #d.waiting == 0 then
			return nil
		end
		local stuck = false
		for _, w in d.waiting do
			stuck = stuck or w.kind == "paused" or w.kind == "captcha"
		end
		return { n = #d.waiting, tone = if stuck then "warning" else "info" }
	end,
	build = function(page: any): Node
		return HQ { page = page, panel = zeron.context("panel") }
	end,
}
