--!strict
-- Hackbot HQ: what needs you, what Hackbot is hunting, and how it's going.
-- It reads `hb hq` and sends your few actions back through it; it holds
-- nothing but the last reading. The agreed design is docs/ui-proposal/
-- AGREED.md. Views: home, a target (target.luau), a finding (finding.luau,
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
local TextField = require("@ds/text_field")
local Tile = require("@ds/tile")
local status = require("@ds/status")

-- How often the page reads again, in seconds, and the width from which a
-- finding opens beside the page rather than in its place.
local EVERY, BESIDE = 10, 1040
-- And while no page shows it, for the sidebar's count.
local IDLE = 45
local HUES = { "orange", "violet", "emerald", "sky", "rose", "amber", "indigo", "teal" }

-- One hb call: `done(data)`, or `done(nil, why)`. hb prints one JSON object
-- on stdout even when it fails.
local function hb(args: { string }, done: (data: any, why: string?) -> ())
	zeron.run("hb", args, { timeout = 60 }):after(function(res: any)
		local ok, data = pcall(ui.json.decode, res.stdout or "")
		if ok and type(data) == "table" and data.ok then
			done(data)
		elseif ok and type(data) == "table" then
			done(nil, tostring(data.error or "Hackbot reported an error"))
		else
			done(nil, if res.stderr and res.stderr ~= "" then res.stderr else `hb exited with status {res.status}`)
		end
	end, function(why: any)
		done(nil, tostring(why))
	end)
end

local Finding = require("./finding")(zeron, hb, P)
local Target = require("./target")(zeron, hb, P)
local Running = require("./running")(zeron, hb, P)

-- Bumped when a finding in a panel tab changes something: the page reads again.
local changed = ui.state("hackbot_hq.changed", 0)

-- The one Finding tab's claim: another finding opened shows there in its place.
local showing = ui.state("hackbot_hq.showing", nil :: string?)
-- How many of those tabs are drawn: with one there, a finding goes to it,
-- however narrow it has made the page.
local beside = ui.state("hackbot_hq.beside", 0)

zeron.tab("finding", function(tab: any): Node
	local given = if type(tab.data) == "table" then tab.data.claim else nil
	ui.effect(function()
		beside:set(beside:peek() + 1)
		ui.on_cleanup(function()
			beside:set(math.max(0, beside:peek() - 1))
		end)
	end)
	return ui.presence(function(): string
		return showing:get() or given or ""
	end, function(claim: string): Node
		if claim == "" then
			return ui.div {}
		end
		return Finding {
			claim = claim,
			changed = function()
				changed:set(changed:peek() + 1)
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

-- "2 quick · 1 deep · swarm · 1 in review".
local function mix(agents: { any }): string
	local n: { [string]: number } = {}
	for _, a in agents do
		n[a.lane] = (n[a.lane] or 0) + 1
	end
	local out: { string } = {}
	for _, k in { "quick", "deep", "swarm", "review" } do
		local c = n[k]
		if c then
			table.insert(out, if k == "swarm" then (if c == 1 then "1 swarm" else `{c} swarms`) elseif k == "review" then `{c} in review` else `{c} {k}`)
		end
	end
	return P.join(out)
end

-- The one reading: the page's, and the sidebar count's.
local data = ui.state("hackbot_hq.data", nil :: any)
local err = ui.state("hackbot_hq.err", nil :: string?)
local reading = false
local function load()
	if reading then
		return
	end
	reading = true
	hb({ "hq", "show" }, function(d: any, why: string?)
		reading = false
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
	end)
end
ui.effect(function()
	ui.after(0, load)
	zeron.every(IDLE, load)
end)

local HQ = ui.component(function(props: { page: any, panel: any? }): Node
	local view = ui.use_state({ kind = "home" } :: any)
	local width = ui.use_state(960)
	local busy = ui.use_state(nil :: string?)
	local adding = ui.use_state(false)
	local repo, name = ui.use_state(""), ui.use_state("")
	-- (Read where the page is built: a component has no place of its own.)
	local panel = props.panel

	ui.effect(function()
		ui.after(0, load)
		zeron.every(EVERY, load)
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
	local function open_finding(claim: string)
		if panel and (width:peek() >= BESIDE or beside:peek() > 0) then
			showing:set(claim)
			panel.open_tab { kind = "finding", title = "Finding", icon = "shield-check", data = { claim = claim, key = "finding" } }
		else
			view:set({ kind = "finding", id = claim, back = view:peek() })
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

	-- Waiting for you: one row a thing. Only a finding every check agreed on
	-- gets the primary button, and only the first (one per screen).
	local function filed(w: any, under: string): string
		local f = w.filing
		if type(f) == "table" and (f.state == "looking" or f.state == "due") and type(f["in"]) == "number" then
			return P.join { under, if f["in"] > 0 then `files in {f["in"] // 60 + 1}m{if f.state == "looking" then " if Neon agrees" else ""}` else "filing" }
		end
		return under
	end
	local function waiting_row(w0: any, _i: number, now: any): Node
		local answering = ui.state(`hackbot_hq.answering.{w0.claim or w0.run}`, false)
		local function first(): boolean
			local head = (read().waiting or {})[1]
			return head ~= nil and head.claim == w0.claim and w0.kind == "finding"
		end
		local icon: any, ink: any = "shield-check", P.YOU
		local title, under = w0.title, ""
		local action: Node
		if w0.kind == "stuck" then
			icon, ink = "danger-triangle", P.STUCK
			title = `{w0.title} is stuck`
			action = if type(w0.chat) == "string"
				then Button {
					"Open chat",
					tone = "secondary",
					size = "sm",
					on_click = function()
						zeron.open { session = w0.chat }
					end,
				}
				else Button {
					"Start over",
					tone = "secondary",
					size = "sm",
					busy = is_busy(w0.run),
					on_click = function()
						act(w0.run, { "hq", "restart", w0.run })
					end,
				}
		elseif w0.kind == "question" then
			icon = "chat-round-line"
			under = `{target_name(w0.target)} · the reviewer can't tell from the evidence`
			action = Button {
				"Answer",
				id = "hackbot-hq-answer",
				tone = "secondary",
				size = "sm",
				on_click = function()
					answering:set(not answering:peek())
				end,
			}
		else
			local split, captcha = w0.kind == "split", w0.kind == "captcha"
			if split or captcha then
				icon, ink = if captcha then "danger-triangle" else "info-circle", P.STUCK
			end
			under = P.join { P.SEVERITY[w0.severity] or w0.severity, target_name(w0.target), if captcha then "finish it in the bounty browser" elseif split then "reproduced, but two models split" else "reproduced, and a second model agreed" }
			local function go()
				open_finding(w0.claim)
			end
			action = ui.switch(function(): string
				return if first() then "first" else "rest"
			end, {
				first = Button { "Review", id = "hackbot-hq-review", tone = "primary", size = "sm", on_click = go },
				rest = Button { "Review", tone = "secondary", size = "sm", on_click = go },
			})
		end
		return ui.column {
			w_full = true,
			gap = "$space.3",
			px = "$space.4",
			py = "$space.3",
			ui.row {
				w_full = true,
				items = "center",
				gap = "$space.3",
				P.glyph(icon, ink),
				ui.column {
					grow = 1,
					basis = 0,
					min_w = 0,
					gap = "$zeron.space.hair",
					P.name_text(title),
					Text {
						function(): string
							return if w0.kind == "stuck" then P.join { target_name(w0.target), w0.ask, `quiet for {P.ago(now:get().quiet)}` } else filed(now:get(), under)
						end,
						style = "caption",
						tone = "tertiary",
						wrap = true,
					},
				},
				action,
			},
			if w0.kind == "question"
				then P.Ask {
					open = answering,
					placeholder = "Tell the reviewer what you know",
					send = "Send",
					busy = is_busy(`answer:{w0.claim}`),
					on_send = function(text: string)
						act(`answer:{w0.claim}`, { "hq", "answer", w0.claim, text }, function()
							answering:set(false)
							zeron.toast("The reviewer will look again")
						end)
					end,
				}
				else nil,
		}
	end

	local function target_row(t0: any, _i: number, now: any): Node
		local function doing(): string
			local t = now:get()
			if t.paused ~= "" then
				return t.paused
			end
			local out: { string } = {}
			for _, k in { "swarm", "deep", "quick", "review" } do
				local n = t.lanes[k]
				if n then
					table.insert(out, if k == "swarm" then "swarm" elseif k == "review" then `{n} in review` else `{n} {k}`)
				end
			end
			return if #out > 0 then P.join(out) elseif not t.hunting then "Resting" elseif read().settings.paused then "Paused" else "Waiting its turn"
		end
		local function working(): boolean
			return next(now:get().lanes) ~= nil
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
						P.caption(doing),
					},
					ui.presence(function(): string
						local t = now:get()
						local n = t.for_you + t.questions
						return if n > 0 then `{n} for you` else ""
					end, function(words: string): Node
						return if words ~= "" then Badge { words, tone = "info" } else ui.div {}
					end),
				},
				P.Strip {
					items = function(): { any }
						return now:get().strip
					end,
					rest = function(): string
						local n: { [string]: number } = {}
						for _, s in now:get().strip do
							n[s.state] = (n[s.state] or 0) + 1
						end
						local out = { P.count(#now:get().strip, "slice") }
						for _, k in { "stuck", "done", "skim" } do
							if n[k] then
								table.insert(out, `{n[k]} {P.state_words(k)}`)
							end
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
		local function leads(): { any }
			local out: { any } = {}
			for i, l in read().week.leads do
				table.insert(out, { id = tostring(i), state = l })
			end
			return out
		end
		local function words(): string
			local n: { [string]: number } = {}
			for _, l in read().week.leads do
				n[l] = (n[l] or 0) + 1
			end
			local total = #read().week.leads
			if total == 0 then
				return "No leads yet this week"
			end
			local out = { P.count(total, "lead") }
			for _, k in { { "stopped", "stopped" }, { "checking", "being checked" }, { "agreed", "agreed" } } do
				if n[k[1]] then
					table.insert(out, `{n[k[1]]} {k[2]}`)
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
						return #read().week.leads > 0
					end, P.Strip { items = leads, rest = words, quiet = true }),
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

	local function add_form(): Node
		return ui.show(function(): boolean
			return adding:get()
		end, Settings.Group {
			ui.column {
				w_full = true,
				gap = "$space.3",
				p = "$space.4",
				Text { "A folder with source code you're allowed to test. Hackbot slices it, and waits for you to press Start.", style = "caption", tone = "tertiary", wrap = true },
				TextField { value = repo, placeholder = "/home/you/code/project", label = "Folder", w_full = true },
				TextField { value = name, placeholder = "project", label = "Name", w_full = true },
				ui.row {
					gap = "$space.2",
					Button {
						"Add",
						tone = "secondary",
						size = "sm",
						busy = is_busy("add"),
						on_click = function()
							if string.match(repo:peek(), "%S") then
								local args = { "hq", "add", repo:peek() }
								if string.match(name:peek(), "%S") then
									table.insert(args, "--name")
									table.insert(args, name:peek())
								end
								act("add", args, function(d: any)
									adding:set(false)
									repo:set("")
									name:set("")
									zeron.toast(`Added, in {P.count(d.slices, "slice")}`)
								end)
							end
						end,
					},
					Button {
						"Cancel",
						tone = "ghost",
						size = "sm",
						on_click = function()
							adding:set(false)
						end,
					},
				},
			},
		})
	end

	local function head(): Node
		local function need(): string
			local n = #read().waiting
			return if n == 0 then "Nothing needs you." elseif n == 1 then "1 thing needs you." else `{n} things need you.`
		end
		local function live(): string
			local m = mix(read().agents)
			return if m ~= "" then m else "Nothing running"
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
						"Pause",
						id = "hackbot-hq-pause",
						tone = "ghost",
						size = "sm",
						busy = is_busy("pause"),
						on_click = function()
							act("pause", { "hq", "pause" })
						end,
					},
					paused = Button {
						"Resume",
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
					on_click = function()
						adding:set(not adding:peek())
					end,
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
		if #d.cooling > 0 then
			local c = d.cooling[1]
			return `{c.host} is cooling down|It asked us to slow down. Back in {math.ceil(c["for"] / 60)} min.`
		elseif not d.settings.paused and #d.settings.hunting > 0 and not d.loop.alive then
			return "Hackbot's loop isn't running|Nothing new starts until it does."
		elseif d.loop.reviews_paused ~= "" then
			return `Reviews are paused|{d.loop.reviews_paused}`
		elseif (d.loop.finals_paused or "") ~= "" then
			return `Neon is paused|{d.loop.finals_paused}`
		elseif not d.settings.paused then
			for _, t in d.targets do
				if t.hunting and t.paused ~= "" and string.sub(t.paused, 1, 6) ~= "Parked" then
					return `{t.name} stopped|{t.paused}`
				end
			end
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
				EmptyState { size = "sm", icon = "shield-check", title = "No targets yet", body = "Point Hackbot at source code you're allowed to test. It only wakes you when a bug holds up." },
				ui.show(function(): boolean
					return not adding:get()
				end, ui.row {
					w_full = true,
					justify = "center",
					Button {
						"Add your first target",
						tone = "primary",
						on_click = function()
							adding:set(true)
						end,
					},
				}),
			},
			add_form(),
			Settings.Section {
				title = "How Hackbot works",
				Settings.Group {
					line("Skims fast, digs deep", "Quick passes look everywhere. Deep passes and swarms chase what matters."),
					line("Checks itself before waking you", "Every lead must happen again in a sandbox, then survive a different model."),
					line("You have the last word", "Agents can't file a report. Auto-submit files only what Neon also approves, after ten minutes without a word from you."),
				},
			},
		}
	end

	local function home_view(): Node
		return P.page(
			width,
			ui.column {
				w_full = true,
				gap = "$space.4",
				head(),
				add_form(),
				ui.presence(held, function(h: string): Node
					local title, body = string.match(h, "^(.-)|(.*)$")
					local stopped = string.sub(h, 1, 9) == "Hackbot's"
					local cooling = string.find(h, "is cooling down", 1, true) ~= nil
					return if title
						then Banner {
							tone = "warning",
							title = title,
							body = body,
							-- The loop off: start it. A pause it made: try again. A host cooling down: wait.
							action = if stopped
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
						return `{w.kind}:{w.claim or w.run}`
					end }),
				}),
			},
			Settings.Section {
				title = "Targets",
				Settings.Each(targets, target_row, { key = function(t: any): any
					return t.id
				end }),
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
					return P.event(e, if e.claim
						then function()
							open_finding(e.claim)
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
			ui.after(0, function()
				hb({ "hq", "log" }, function(d: any)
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
					table.insert(out, P.event(e, if e.claim
						then function()
							open_finding(e.claim)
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
			local v = view:get()
			if data:get() == nil then
				return if err:get() then "failed" else "loading"
			elseif v.kind == "home" then
				return if #targets:get() == 0 then "first" else "home"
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
						ui.column { w_full = true, grow = 1, min_h = 0, Finding { claim = id :: string, changed = load } },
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
	-- How many things need you; amber when one is a stuck agent.
	badge = function(): any
		local d = data:get()
		if not d or #d.waiting == 0 then
			return nil
		end
		local stuck = false
		for _, w in d.waiting do
			stuck = stuck or w.kind == "stuck"
		end
		return { n = #d.waiting, tone = if stuck then "warning" else "info" }
	end,
	build = function(page: any): Node
		return HQ { page = page, panel = zeron.context("panel") }
	end,
}
