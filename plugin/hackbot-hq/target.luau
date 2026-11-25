--!strict
-- A target: its strip, whose legend filters its slices; each slice's passes,
-- each its own button; and what agents learned, with your notes.

local Text = require("@ds/text")
local Button = require("@ds/button")
local IconButton = require("@ds/icon_button").IconButton
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local EmptyState = require("@ds/empty_state")
local Settings = require("@ds/settings")
local Tabs = require("@ds/tabs")
local TextField = require("@ds/text_field")
local Tile = require("@ds/tile")
local status = require("@ds/status")

return function(zeron: any, hb: any, P: any): any
	-- A pass: opens its agent's chat. Coloured only while it runs, is stuck,
	-- or is why the slice is yours.
	local function pass(p: any, finding: (claim: string) -> ()): Node
		local ink = if p.stuck then P.STUCK elseif p.words == "split" then P.STUCK elseif p.lane == "review" and p.words == "agreed" then P.YOU elseif p.working then "$text.primary" else "$text.secondary"
		local words = if p.stuck then `quiet for {P.ago(p.quiet)}` elseif p.working then P.ago(p["for"]) else p.words
		local go: (() -> ())? = nil
		if p.claim then
			go = function()
				finding(p.claim)
			end
		elseif type(p.chat) == "string" and p.chat ~= "" then
			go = function()
				zeron.open { session = p.chat }
			end
		end
		return ui.button {
			label = `{P.LANE[p.lane] or p.lane}: {words}`,
			h = 24,
			px = "$space.2",
			gap = "$zeron.space.tight",
			items = "center",
			shrink = 0,
			rounded = "$radius.md",
			bg = "$zeron.secondary.bg",
			hover = if go then { bg = "$zeron.secondary.hover" } else nil,
			cursor = if go then "pointer" else nil,
			on_click = go,
			if p.working and not p.stuck then P.ring(12) else nil,
			Text { P.LANE[p.lane] or p.lane, style = "caption", tone = "tertiary" },
			ui.text { words, text_size = "$font.size.sm", line_height = "$font.line.sm", color = ink },
		}
	end

	return ui.component(function(props: { id: string, row: () -> any, width: State<number>, back: () -> (), finding: (claim: string) -> (), changed: () -> () }): Node
		local d = ui.use_state(nil :: any)
		local err = ui.use_state(nil :: string?)
		local tab = ui.use_state("slices")
		local only = ui.use_state(nil :: string?)
		local opened = ui.use_state({} :: { [string]: boolean })
		local note = ui.use_state("")
		local busy = ui.use_state(false)
		local over = ui.use_state(nil :: any)
		local function load()
			hb({ "hq", "target", props.id }, function(data: any, why: string?)
				if data then
					d:set(data)
				end
				err:set(why)
			end)
		end
		ui.effect(function()
			ui.after(0, load)
			zeron.every(10, load)
		end)
		local function act(args: { string }, said: string?)
			if busy:peek() then
				return
			end
			busy:set(true)
			hb(args, function(data: any, why: string?)
				busy:set(false)
				if data then
					if said then
						zeron.toast(said)
					end
					load()
					props.changed()
				else
					zeron.toast(why or "That didn't work")
				end
			end)
		end
		local function is_busy(): boolean
			return busy:get()
		end
		local function row(): any
			return props.row() or {}
		end

		local function slice(s0: any, _i: number, now: any): Node
			local function open(): boolean
				return opened:get()[s0.id] == true
			end
			local function running(): any
				for _, p in now:get().passes do
					if p.working then
						return p
					end
				end
				return nil
			end
			local function actions(): Node
				local function run(args: { string }, said: string): () -> ()
					return function()
						local p = running()
						if p then
							act({ "hq", args[1], p.run }, said)
						end
					end
				end
				return ui.row {
					gap = "$space.2",
					flex_wrap = true,
					ui.show(function(): boolean
						local p = running()
						return p ~= nil and type(p.chat) == "string"
					end, Button {
						"Open chat",
						tone = "secondary",
						size = "xs",
						on_click = function()
							local p = running()
							if p then
								zeron.open { session = p.chat }
							end
						end,
					}),
					Button { "Start over", id = `hackbot-hq-restart-{s0.id}`, tone = "ghost", size = "xs", busy = is_busy, on_click = run({ "restart" }, "It will start over") },
					Button { "Skip", id = `hackbot-hq-skip-{s0.id}`, tone = "ghost", size = "xs", busy = is_busy, on_click = run({ "skip" }, "Skipped") },
				}
			end
			return ui.column {
				w_full = true,
				ui.column {
					w_full = true,
					gap = "$space.2",
					px = "$space.4",
					py = "$space.3",
					cursor = "pointer",
					hover = { bg = "$hover" },
					on_click = function()
						opened:set_key({ s0.id }, not open())
					end,
					ui.row {
						w_full = true,
						gap = "$space.3",
						items = "start",
						ui.column {
							grow = 1,
							basis = 0,
							min_w = 0,
							gap = "$zeron.space.hair",
							P.name_text(s0.name),
							Text { s0.ask, style = "caption", tone = "tertiary", wrap = true },
						},
						ui.text {
							function(): string
								return P.state_words(now:get().state)
							end,
							text_size = "$font.size.sm",
							line_height = "$font.line.md",
							shrink = 0,
							color = function(): string
								local st = now:get().state
								return if st == "you" then P.YOU elseif st == "stuck" then P.STUCK else "$text.tertiary"
							end,
						},
					},
					ui.show(function(): boolean
						return #now:get().passes > 0
					end, ui.presence(function(): string
						local key: { string } = {}
						for _, p in now:get().passes do
							table.insert(key, `{p.lane}:{p.words}:{p.working}:{p.stuck}:{p.run or p.claim}`)
						end
						return table.concat(key, "|")
					end, function(): Node
						local out: { Node } = {}
						for _, p in now:peek().passes do
							table.insert(out, pass(p, props.finding))
						end
						return ui.row { w_full = true, gap = "$zeron.space.tight", flex_wrap = true, table.unpack(out) }
					end, { w_full = true })),
					ui.show(function(): boolean
						return now:get().state == "stuck" and running() ~= nil
					end, actions()),
				},
				ui.show(open, ui.column {
					w_full = true,
					gap = "$space.2",
					px = "$space.4",
					pb = "$space.3",
					Settings.Rule(),
					Text { s0.where, literal = true, style = "mono", tone = "secondary", wrap = true },
					ui.show(function(): boolean
						return type(now:get().reason) == "string"
					end, Text {
						function(): string
							return tostring(now:get().reason or "")
						end,
						style = "caption",
						tone = "tertiary",
						wrap = true,
					}),
					ui.show(function(): boolean
						return now:get().claim ~= nil
					end, Button {
						"See the finding",
						tone = "secondary",
						size = "xs",
						on_click = function()
							local c = now:peek().claim
							if c then
								props.finding(c)
							end
						end,
					}),
					ui.show(function(): boolean
						return running() ~= nil and now:get().state ~= "stuck"
					end, actions()),
				}),
			}
		end

		local slices = ui.computed(function(): { any }
			local out: { any } = {}
			for _, s in (d:get() or { slices = {} }).slices do
				if only:get() == nil or s.state == only:get() then
					table.insert(out, s)
				end
			end
			return out
		end)

		-- The legend, which is the filter: every state there is any of.
		local function legend(): Node
			return ui.presence(function(): string
				local n: { [string]: number } = {}
				for _, s in row().strip or {} do
					n[s.state] = (n[s.state] or 0) + 1
				end
				local out: { string } = { `all={#(row().strip or {})}` }
				for _, s in P.STATES do
					if n[s.key] then
						table.insert(out, `{s.key}={n[s.key]}`)
					end
				end
				return table.concat(out, ",")
			end, function(key: string): Node
				local out: { Node } = {}
				for k, n in string.gmatch(key, "(%w+)=(%d+)") do
					local me: string? = if k == "all" then nil else k
					table.insert(out, P.link {
						label = k,
						on_click = function()
							only:set(if only:peek() == me then nil else me)
						end,
						ui.text {
							if k == "all" then `All {n}` else `{n} {P.state_words(k)}`,
							text_size = "$font.size.sm",
							line_height = "$font.line.sm",
							color = function(): string
								return if only:get() == me then "$text.primary" else "$text.tertiary"
							end,
						},
					})
				end
				return ui.row { w_full = true, gap = "$space.3", flex_wrap = true, table.unpack(out) }
			end, { w_full = true })
		end

		local function fact(f: any): Node
			return Settings.Row {
				label = f.text,
				description = P.ago(f.age),
				control = IconButton {
					icon = "close",
					label = "Forget this",
					size = "sm",
					on_click = function()
						act({ "hq", "forget", f.id }, "Forgotten")
					end,
				},
			}
		end
		local function listed(field: string): any
			return ui.computed(function(): { any }
				return (d:get() or {})[field] or {}
			end)
		end
		local notes, learned = listed("notes"), listed("learned")
		local function learned_tab(): Node
			local by = { key = function(f: any): any
				return f.id
			end }
			return ui.column {
				w_full = true,
				gap = "$space.6",
				Settings.Section {
					title = "Your notes",
					description = "Every agent on this target reads these first.",
					ui.show(function(): boolean
						return #notes:get() > 0
					end, Settings.Each(notes, fact, by)),
					ui.row {
						w_full = true,
						gap = "$space.2",
						TextField { value = note, placeholder = "Add a note for the agents", grow = 1, w_full = true },
						Button {
							"Add",
							tone = "secondary",
							busy = is_busy,
							on_click = function()
								if string.match(note:peek(), "%S") then
									act({ "hq", "note", props.id, note:peek() }, "Agents will read it")
									note:set("")
								end
							end,
						},
					},
				},
				Settings.Section {
					title = "What agents learned",
					ui.show(function(): boolean
						return #learned:get() > 0
					end, Settings.Each(learned, fact, by)),
					ui.show(function(): boolean
						return #learned:get() == 0
					end, Settings.Group { Settings.Row { label = "Nothing yet", description = "What agents find out, and why leads were stopped, shows here." } }),
				},
			}
		end

		return P.page(
			props.width,
			ui.column {
				w_full = true,
				gap = "$space.4",
				Breadcrumbs { size = "sm", items = { { label = "Hackbot HQ", on_click = props.back }, { label = row().name or props.id } } },
				ui.row {
					w_full = true,
					items = "center",
					gap = "$space.3",
					Tile { label = row().name or props.id, hue = row().hue, size = 32 },
					ui.column {
						grow = 1,
						min_w = 0,
						gap = "$zeron.space.hair",
						Text { row().name or props.id, style = "title", heading = 1, truncate = true, min_w = 0 },
						P.caption(function(): string
							local r = row()
							local out = { r.about or "" }
							if (r.spent or 0) > 0 then
								table.insert(out, `{r.spent} of {r.budget} requests`)
							end
							if r.started and not r.hunting then
								table.insert(out, if next(r.lanes) then "resting once its agents finish" else "resting")
							end
							return P.join(out)
						end),
					},
					ui.switch(function(): string
						return if row().hunting then "on" else "off"
					end, {
						on = Button {
							"Pause",
							id = "hackbot-hq-target-pause",
							tone = "secondary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "rest", props.id }, "Nothing new starts here")
							end,
						},
						off = Button {
							id = "hackbot-hq-target-start",
							if row().started then "Resume" else "Start",
							tone = "secondary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "hunt", props.id }, nil)
							end,
						},
					}),
				},
				ui.column {
					w_full = true,
					gap = "$space.2",
					P.Strip {
						items = function(): { any }
							return row().strip or {}
						end,
						over = over,
						h = 10,
						only = function(): string?
							return only:get()
						end,
						on_pick = function(id: string)
							tab:set("slices")
							only:set(nil)
							opened:set({ [id] = true })
						end,
						quiet = true,
					},
					-- One line for both: the legend, and the hovered slice's name.
					ui.column {
						w_full = true,
						min_h = "$font.line.sm",
						ui.switch(function(): string
							return if over:get() then "over" else "legend"
						end, {
							legend = legend(),
							over = P.caption(function(): string
								local o = over:get()
								return if o then `{o.name} · {P.state_words(o.state)}` else ""
							end, "secondary"),
						}),
					},
				},
			},
			ui.column {
				w_full = true,
				gap = "$space.4",
				Tabs {
					value = tab,
					options = {
						{ value = "slices", label = "Slices", count = function(): number
							return #(row().strip or {})
						end },
						{ value = "learned", label = "Learned", count = function(): number
							return #notes:get() + #learned:get()
						end },
					},
					rule = true,
				},
				ui.presence(function(): string
					return if d:get() == nil then (if err:get() then "failed" else "loading") else tab:get()
				end, function(kind: string): Node
					if kind == "loading" then
						return ui.column { w_full = true, py = "$space.7", items = "center", label = "Slices", status.Spinner { size = 16 } }
					elseif kind == "failed" then
						return EmptyState { icon = "danger-triangle", title = "Can't read this target", body = err:peek() or "", size = "sm", action = { label = "Try again", on_click = load } }
					elseif kind == "learned" then
						return learned_tab()
					end
					return Settings.Each(slices, slice, { key = function(s: any): any
						return s.id
					end })
				end, { w_full = true }),
			}
		)
	end)
end
