--!strict
-- How it's running: every agent at work, this week from lead to you, and
-- the parts. The one place to see the whole machine.

local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Button = require("@ds/button")
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local NumberStepper = require("@ds/stepper")
local Switch = require("@ds/switch")
local Settings = require("@ds/settings")

return function(zeron: any, hb: any, P: any): any
	return ui.component(function(props: { read: () -> any, width: State<number>, back: () -> (), log: () -> (), changed: () -> () }): Node
		local read = props.read
		local agents = ui.computed(function(): { any }
			local out = table.clone(read().agents or {})
			local rank = { swarm = 1, deep = 2, quick = 3, review = 4 } :: { [string]: number }
			table.sort(out, function(a: any, b: any): boolean
				if a.stuck ~= b.stuck then
					return a.stuck
				end
				if (rank[a.lane] or 9) ~= (rank[b.lane] or 9) then
					return (rank[a.lane] or 9) < (rank[b.lane] or 9)
				end
				return a.run_id < b.run_id
			end)
			return out
		end)
		local function agent(a0: any, _i: number, now: any): Node
			return Settings.Row {
				label = `{P.LANE[a0.lane] or "Agent"} · {if a0.slice ~= "" then a0.slice else a0.target}`,
				description = function(): string
					local a = now:get()
					return `{a.target} · {a.model} · {if a.stuck then `quiet for {P.ago(a.quiet)}` else P.ago(a["for"])}`
				end,
				badge = ui.show(function(): boolean
					return now:get().stuck
				end, Badge { "Stuck", tone = "warning" }),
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
		local function leads(kind: string): () -> number
			return function(): number
				local n = 0
				for _, l in read().week.leads do
					if l == kind then
						n += 1
					end
				end
				return n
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
				title = "This week, from lead to you",
				Settings.Group {
					number("Leads", fixed("Agents thought they found something"), function(): number
						return #read().week.leads
					end),
					number("Stopped", function(): string
						local w = read().week
						local out: { string } = {}
						for _, p in { { w.not_reproduced, "didn't reproduce" }, { w.disproved, "disproved" }, { w.by_you, "by you" } } do
							if p[1] > 0 then
								table.insert(out, `{p[1]} {p[2]}`)
							end
						end
						return if #out > 0 then P.join(out) else "Before they reached you"
					end, leads("stopped")),
					number("Being checked", fixed("In the sandbox, in review, or waiting on your answer"), leads("checking")),
					number("Agreed", fixed("Reproduced, and a different model couldn't disprove it"), leads("agreed")),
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
							return if read().settings.paused then "Paused" else "Running", if read().settings.paused then "neutral" else "success"
						end
						return "Stopped", "warning"
					end),
					part("Request gate", function(): string
						return if read().gateway then "Agents' only way to reach a target" else "Agents can't reach targets or file findings"
					end, function(): (string, string)
						return if read().gateway then "On" else "Off", if read().gateway then "success" else "warning"
					end),
					part("Reviews", function(): string
						local why = read().loop.reviews_paused
						return if why ~= "" then why else "A different model tries to disprove each lead"
					end, function(): (string, string)
						local why = read().loop.reviews_paused
						return if why ~= "" then "Paused" else "Ready", if why ~= "" then "warning" else "neutral"
					end),
					part("Neon's last look", function(): string
						local why = read().loop.finals_paused
						return if why ~= nil and why ~= "" then why else "Every agreed finding: the rules, duplicates and the report"
					end, function(): (string, string)
						local why = read().loop.finals_paused
						local off = why ~= nil and why ~= ""
						return if off then "Paused" else "Ready", if off then "warning" else "neutral"
					end),
					Settings.Row {
						label = "Auto-submit",
						description = "Files what Neon approves, after ten minutes without a word from you",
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
						label = "Agents at once",
						description = "Swarms count as one",
						control = NumberStepper {
							value = limit,
							min = 1,
							max = 8,
							name = "Agents at once",
							on_change = function(n: number)
								hb({ "hq", "limit", tostring(n) }, function(data: any, why: string?)
									if not data then
										zeron.toast(why or "That didn't work")
									end
									props.changed()
								end)
							end,
						},
					},
					Settings.Row { label = "Full log", on_click = props.log },
				},
			}
		)
	end)
end
