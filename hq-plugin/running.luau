--!strict
-- How it's running: every agent at work, this week from candidate to you,
-- and the parts. The one place to see the whole machine.

local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Button = require("@ds/button")
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local NumberStepper = require("@ds/stepper")
local Switch = require("@ds/switch")
local Settings = require("@ds/settings")

-- An agent this quiet is worth a look (Hackbot nudges, then replaces it, on its own).
local QUIET = 600

return function(zeron: any, hb: any, P: any): any
	return ui.component(function(props: { read: () -> any, width: State<number>, back: () -> (), log: () -> (), changed: () -> () }): Node
		local read = props.read
		local agents = ui.computed(function(): { any }
			local out = table.clone(read().agents or {})
			table.sort(out, function(a: any, b: any): boolean
				if a.role ~= b.role then
					return a.role > b.role -- "Scout" first, then agents 4, 3, 2
				end
				return a.run_id < b.run_id
			end)
			return out
		end)
		local function agent(a0: any, _i: number, now: any): Node
			return Settings.Row {
				label = function(): string
					local a = now:get()
					return P.join { a.role, a.target, if a.candidate then `candidate {a.candidate}` else a.doing }
				end,
				description = function(): string
					local a = now:get()
					return P.join { a.model, if (a.quiet or 0) >= QUIET then `quiet for {P.ago(a.quiet)}` else `for {P.ago(a["for"])}` }
				end,
				badge = ui.show(function(): boolean
					return (now:get().quiet or 0) >= QUIET
				end, Badge { "Quiet", tone = "warning" }),
				control = if type(a0.chat) == "string"
					then Button {
						"Open chat",
						tone = "secondary",
						size = "sm",
						on_click = function()
							zeron.open { session = a0.chat }
						end,
					}
					else nil,
			}
		end
		local function number(label: string, under: () -> string, value: () -> number): Node
			return Settings.Row {
				label = label,
				description = under,
				control = Text {
					function(): string
						return tostring(value())
					end,
					style = "body",
					tone = "secondary",
					tabular = true,
				},
			}
		end
		local function week(key: string): () -> number
			return function(): number
				return read().week[key] or 0
			end
		end
		local function fixed(words: string): () -> string
			return function(): string
				return words
			end
		end
		-- A part: its badge is made again only as how it stands changes.
		local function part(label: string, under: () -> string, says: () -> (string, string)): Node
			return Settings.Row {
				label = label,
				description = under,
				control = ui.presence(function(): string
					local words, tone = says()
					return `{tone}|{words}`
				end, function(key: string): Node
					local tone, words = string.match(key, "^(%w+)|(.*)$")
					return Badge { words or "", tone = tone :: any, dot = tone ~= "neutral" }
				end),
			}
		end
		local limit = ui.use_state(read().settings.max_parallel)
		local auto = ui.use_state(read().settings.auto_submit == true)
		ui.effect(function()
			limit:set(read().settings.max_parallel)
			auto:set(read().settings.auto_submit == true)
		end)
		return P.page(
			props.width,
			ui.column {
				w_full = true,
				gap = "$space.4",
				Breadcrumbs { size = "sm", items = { { label = "Hackbot HQ", on_click = props.back }, { label = "How it's running" } } },
				Text { "How it's running", style = "title", heading = 1 },
			},
			Settings.Section {
				title = "Agents",
				Settings.Each(agents, agent, { key = function(a: any): any
					return a.run_id
				end }),
				ui.show(function(): boolean
					return #agents:get() == 0
				end, Settings.Group { Settings.Row { label = "Nothing running" } }),
			},
			Settings.Section {
				title = "This week, from candidate to you",
				Settings.Group {
					number("Candidates", fixed("What the scout thought looked wrong"), week("candidates")),
					number("Being worked on", fixed("Waiting, or with agent 2, 3 or 4"), week("open")),
					number("Dropped", fixed("Agents 2 and 3 agreed, or agent 4 decided, it isn't a bug here"), week("dropped")),
					number("Unproved", fixed("Agent 4 thought it real but nobody could prove it"), week("unproved")),
					number("Held", fixed("Held for operator review"), week("held")),
					number("Reported", fixed("Proved, checked, and written up for you"), week("reported")),
				},
			},
			Settings.Section {
				title = "Parts",
				Settings.Group {
					part("Loop", function(): string
						local b = read().loop.beat
						return if b == nil then "It has never run" elseif read().loop.alive then `Last turn {P.count(b, "second")} ago` else `Last turn {P.ago(b)} ago`
					end, function(): (string, string)
						if read().loop.alive then
							return if read().settings.paused then "HQ paused" else "Running", if read().settings.paused then "neutral" else "success"
						end
						return "Stopped", "warning"
					end),
					part("Request gate", function(): string
						return if read().gateway then "Agents' only way to add candidates, record verdicts and run builds" else "Agents can't add candidates, record verdicts or run builds"
					end, function(): (string, string)
						return if read().gateway then "On" else "Off", if read().gateway then "success" else "warning"
					end),
					Settings.Row {
						label = "Auto-submit",
						description = "Files what agent 4 cleared, after ten minutes without a word from you",
						control = ui.div {
							id = "hackbot-hq-autosubmit",
							Switch {
								value = auto,
								label = "Auto-submit",
								on_change = function(on: boolean)
									hb({ "hq", "autosubmit", if on then "on" else "off" }, function(data: any, why: string?)
										if not data then
											auto:set(not on)
											zeron.toast(why or "That didn't work")
										end
										props.changed()
									end)
								end,
							},
						},
					},
					Settings.Row {
						label = "Targets at once",
						description = "Each runs a scout and agents 2, 3 and 4",
						control = NumberStepper {
							value = limit,
							min = 1,
							max = 8,
							name = "Targets at once",
							on_change = function(n: number)
								local prev = read().settings.max_parallel
								hb({ "hq", "limit", tostring(n) }, function(data: any, why: string?)
									if not data then
										limit:set(prev)
										zeron.toast(why or "That didn't work")
									end
									props.changed()
								end)
							end,
						},
					},
					Settings.Row {
						label = "Default web variant",
						description = function(): string
							local cur = read().settings.default_web_variant or "var-04-solo"
							for _, v in (read().web_variants or {}) do
								if v.name == cur then
									return `{v.label} ({v.name}) — {v.description}`
								end
							end
							return `Used for new web targets without an explicit variant ({cur})`
						end,
						control = ui.presence(function(): string
							return tostring(read().settings.default_web_variant or "var-04-solo")
						end, function(cur: string): Node
							local variants = read().web_variants or {
								{ name = "var-04-solo", label = "Solo" },
								{ name = "var-08-relay", label = "Cross-Model Relay" },
								{ name = "template-1", label = "Staged (Template 1)" },
							}
							local btns: { Node } = {}
							for _, v in variants do
								local active = v.name == cur
								table.insert(btns, Button {
									v.label or v.name,
									tone = if active then "primary" else "secondary",
									size = "sm",
									disabled = active,
									on_click = function()
										if not active then
											hb({ "hq", "default-variant", v.name }, function(data: any, why: string?)
												if data then
													zeron.toast(`Default web variant set to {v.label or v.name}`)
												else
													zeron.toast(why or "That didn't work")
												end
												props.changed()
											end)
										end
									end,
								})
							end
							return ui.row { gap = "$space.2", items = "center", flex_wrap = true, table.unpack(btns) }
						end),
					},
					Settings.Row { label = "Full log", on_click = props.log },
				},
			}
		)
	end)
end
