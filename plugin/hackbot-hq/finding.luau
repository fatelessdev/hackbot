--!strict
-- A candidate: what the scout said, each agent's verdict with its proof, the
-- report and Neon's look at it, and the decision, pinned at its foot so the
-- proof is read first and the buttons never scroll away. A panel tab beside
-- the page where there's room, else the page itself.

local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Button = require("@ds/button")
local EmptyState = require("@ds/empty_state")
local Settings = require("@ds/settings")
local status = require("@ds/status")

return function(zeron: any, hb: any, P: any): any
	local function mono(t: string, quiet: boolean?): Node
		return Text { t, literal = true, style = "mono", tone = if quiet then "tertiary" else "primary", wrap = true }
	end
	local function words(t: string): Node
		return Text { t, style = "caption", tone = "secondary", wrap = true }
	end
	local function proof(icon: any, ink: any, title: string, under: string, body: { Node }): Node
		return ui.column {
			w_full = true,
			gap = "$space.3",
			px = "$space.4",
			py = "$space.3",
			ui.row {
				w_full = true,
				gap = "$space.3",
				items = "center",
				P.glyph(icon, ink),
				ui.column { grow = 1, min_w = 0, gap = "$zeron.space.hair", P.name_text(title), Text { under, style = "caption", tone = "tertiary", wrap = true } },
			},
			if #body > 0
				then ui.column { w_full = true, gap = "$zeron.space.hair", px = "$space.3", py = "$space.2", rounded = "$radius.md", bg = "$zeron.secondary.bg", table.unpack(body) }
				else nil,
		}
	end
	local function ran(label: string, run: any, into: { Node })
		if type(run) ~= "table" or not run.cmd then
			return
		end
		table.insert(into, Text { label, style = "caption", tone = "primary", mt = "$space.2" })
		table.insert(into, mono(run.cmd))
		if type(run.out) == "string" and run.out ~= "" then
			table.insert(into, mono(string.sub(run.out, -600), true))
		end
	end
	local OK, QUIET = "$zeron.tone.success.ink", "$text.tertiary"

	-- One agent's verdict: proved with its exploit and control, dropped by a
	-- rule, or couldn't prove it.
	local function verdict(v: any): Node
		local under = P.join { v.model, P.ago(v.age) }
		local body: { Node } = {}
		if v.reason and v.reason ~= "" then
			table.insert(body, words(v.reason))
		end
		if v.verdict == "proved" then
			ran("Exploit", v.exploit, body)
			ran("Control", v.control, body)
			return proof("check-circle", OK, `{v.who} proved it`, under, body)
		elseif v.verdict == "drop" then
			local why = if v.duplicate_of then `a duplicate of candidate {v.duplicate_of}` elseif v.why ~= "" then v.why else (v.rule or "")
			return proof("close-circle", QUIET, `{v.who} dropped it: {why}`, under, body)
		end
		return proof("info-circle", P.STUCK, `{v.who} couldn't prove it`, under, body)
	end

	local function neon(r: any): Node?
		if not r then
			return nil
		elseif not r.neon then
			return proof("clock-circle", QUIET, "Neon is looking", "A last look at the rules, at duplicates and at the report", {})
		elseif r.neon.verdict == "SUBMIT_APPROVED" then
			return proof("shield-check", OK, "Neon agreed", "A last look at the rules, at duplicates and at the report", {})
		end
		return proof("info-circle", P.STUCK, if r.neon.verdict == "REJECT" then "Neon disagreed" else "Neon wasn't sure", "Two models split: you decide", if r.neon.note ~= "" then { words(r.neon.note) } else {})
	end

	return ui.component(function(props: { id: string, changed: (() -> ())?, done: (() -> ())? }): Node
		local d = ui.use_state(nil :: any)
		local err = ui.use_state(nil :: string?)
		local busy = ui.use_state(nil :: string?)
		local asking = ui.use_state(false)
		local filing = ui.use_state(false)
		local function load()
			hb({ "hq", "finding", props.id }, function(data: any, why: string?)
				if data then
					d:set(data)
				end
				err:set(why)
			end)
		end
		ui.effect(function()
			ui.after(0, load)
			zeron.every(15, load)
		end)
		local function act(args: { string }, after: (data: any) -> ())
			if busy:peek() then
				return
			end
			busy:set(args[2])
			hb(args, function(data: any, why: string?)
				busy:set(nil)
				if data then
					after(data)
					load()
					if props.changed then
						(props.changed :: any)()
					end
				else
					zeron.toast(why or "That didn't work")
				end
			end)
		end
		local function is_busy(what: string): () -> boolean
			return function(): boolean
				return busy:get() == what
			end
		end

		local function body(f: any): Node
			local r = f.report
			local severity = if r then r.severity else ""
			local proved: any = nil
			for _, v in f.verdicts do
				if v.verdict == "proved" then
					proved = v
					severity = if severity ~= "" then severity else (v.severity or "")
				end
			end
			local steps: { Node } = {}
			for _, v in f.verdicts do
				table.insert(steps, verdict(v))
			end
			if #steps == 0 then
				table.insert(steps, proof("clock-circle", QUIET, "No verdict yet", f.stage, {}))
			end
			local look = neon(r)
			if look then
				table.insert(steps, look)
			end
			local more: { Node } = {
				Settings.Row { label = "Where", stacked = true, control = mono(table.concat(f.where, "\n")) },
				Settings.Row { label = "Version", control = Text { f.version, style = "caption", tone = "secondary" } },
			}
			if proved and proved.cwe then
				table.insert(more, Settings.Row { label = "Kind", description = if proved.kind ~= "" then proved.kind else nil, control = Text { proved.cwe, style = "caption", tone = "tertiary" } })
			end
			if proved and proved.cvss then
				table.insert(more, Settings.Row { label = "CVSS", stacked = true, control = mono(proved.cvss, true) })
			end
			table.insert(more, Settings.Row {
				label = "Its folder",
				description = if proved and #proved.files > 0 then `{P.count(#proved.files, "change set")}, outputs and the report` else "Outputs and the report",
				on_click = function()
					act({ "hq", "open", tostring(f.id) }, function() end)
				end,
			})
			for _, v in f.verdicts do
				if type(v.chat) == "string" and v.chat ~= "" then
					table.insert(more, Settings.Row {
						label = `{v.who}'s chat`,
						on_click = function()
							zeron.open { session = v.chat }
						end,
					})
				end
			end
			return ui.column {
				w_full = true,
				gap = "$space.5",
				ui.column {
					w_full = true,
					gap = "$space.2",
					ui.row {
						gap = "$space.2",
						items = "center",
						if severity ~= "" then Badge { P.SEVERITY[severity] or severity, tone = if severity == "high" or severity == "critical" then "danger" else "neutral" } else nil,
						P.caption(P.join { f.target, `candidate {f.id}`, f.stage, P.ago(f.age) }),
					},
					ui.text { if r then r.title else f.title, heading = 2, text_size = "$font.size.xl", line_height = "$font.line.xl", weight = "$font.weight.semibold", wrap = true },
					if f.story ~= "" then Text { f.story, style = "body", tone = "secondary", wrap = true } else nil,
					P.caption(`Found by {f.by}`),
				},
				Settings.Section { title = "Why to believe it", Settings.Group(steps) },
				if r
					then Settings.Section {
						title = "The report",
						description = P.join {
							`Written by {r.by}`,
							if r.self_proved then "agent 2 couldn't prove it; agent 3 did" else nil,
						} :: any,
						Settings.Group {
							ui.column { w_full = true, px = "$space.4", py = "$space.3", Text { r.markdown, style = "body", tone = "secondary", wrap = true } },
						},
					}
					else nil,
				Settings.Section { title = "More", Settings.Group(more) },
			}
		end

		local function foot(f: any): Node
			local r = f.report
			if not r then
				return ui.div {}
			end
			local open = r.operator == "pending" or r.operator == "held" or r.operator == "captcha_paused"
			local function said(): string
				local now = d:get()
				return if now and now.report then now.report.filing.words else ""
			end
			local done = ({
				approved = if r.url then `Filed: {r.url}` else "You approved it. Nothing was submitted.",
				dismissed = "You said it's not a bug.",
				held = "On hold.",
			} :: { [string]: string })[r.operator]
			return ui.column {
				w_full = true,
				shrink = 0,
				gap = "$space.2",
				px = "$space.4",
				pb = "$space.3",
				Settings.Rule(),
				P.Ask {
					open = asking,
					placeholder = `Why isn't it a bug? Agents on {f.target} will read this.`,
					send = "Dismiss",
					busy = is_busy("dismiss"),
					on_send = function(text: string)
						act({ "hq", "dismiss", tostring(f.id), "--reason", text }, function()
							asking:set(false)
							zeron.toast("Saved to what agents learned")
						end)
					end,
				},
				P.Ask {
					open = filing,
					placeholder = "The report's URL on the platform",
					send = "Save",
					busy = is_busy("submitted"),
					on_send = function(text: string)
						act({ "hq", "submitted", tostring(f.id), "--url", (string.gsub(text, "%s", "")) }, function()
							filing:set(false)
							zeron.toast("Saved as filed")
						end)
					end,
				},
				if done then P.caption(done) else nil,
				ui.show(function(): boolean
					return said() ~= ""
				end, P.caption(said)),
				if open
					then ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						flex_wrap = true,
						Button {
							"Approve & copy",
							id = "hackbot-hq-approve",
							tone = if r.split then "secondary" else "primary",
							size = "sm",
							busy = is_busy("approve"),
							on_click = function()
								act({ "hq", "approve", tostring(f.id) }, function(data: any)
									local copied = pcall(ui.clipboard.write, data.report)
									zeron.toast(if copied then "Report copied. Nothing was submitted." else "Approved, but the clipboard didn't take it")
								end)
							end,
						},
						if r.operator == "held"
							then nil
							else Button {
								"Hold",
								id = "hackbot-hq-hold",
								tone = "secondary",
								size = "sm",
								busy = is_busy("hold"),
								on_click = function()
									act({ "hq", "hold", tostring(f.id) }, function()
										zeron.toast("On hold")
									end)
								end,
							},
						Button {
							"Not a bug…",
							id = "hackbot-hq-notabug",
							tone = if r.split then "secondary" else "ghost",
							size = "sm",
							on_click = function()
								asking:set(not asking:peek())
							end,
						},
						Button {
							"I filed it…",
							id = "hackbot-hq-filed",
							tone = "ghost",
							size = "sm",
							on_click = function()
								filing:set(not filing:peek())
							end,
						},
					}
					else nil,
			}
		end

		return ui.column {
			w_full = true,
			h_full = true,
			ui.presence(function(): string
				local f = d:get()
				if f then
					local r = f.report
					return `{f.status}|{#f.verdicts}|{if r then `{r.operator}|{r.split}|{r.filing.state}|{if r.neon then r.neon.verdict else ""}` else ""}`
				end
				return if err:get() then "failed" else "loading"
			end, function(kind: string): Node
				if kind == "loading" then
					return ui.column { w_full = true, py = "$space.8", items = "center", label = "Finding", status.Spinner { size = 16 } }
				elseif kind == "failed" then
					return EmptyState { icon = "danger-triangle", title = "Can't read this candidate", body = err:peek() or "", action = { label = "Try again", on_click = load } }
				end
				local f = d:peek()
				return ui.column {
					w_full = true,
					h_full = true,
					ui.scroll { w_full = true, grow = 1, min_h = 0, ui.column { w_full = true, p = "$space.4", body(f) } },
					foot(f),
				}
			end, { w_full = true, h_full = true }),
		}
	end)
end
