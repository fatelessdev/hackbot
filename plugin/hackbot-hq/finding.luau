--!strict
-- A finding: what it is, why to believe it, and the decision, pinned at its
-- foot so the proof is read first and the buttons never scroll away. A panel
-- tab beside the page where there's room, else the page itself.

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
	local function ran(run: any): { Node }
		local out = { mono(run.cmd) }
		if type(run.out) == "string" and run.out ~= "" then
			table.insert(out, mono(string.sub(run.out, -600), true))
		end
		return out
	end

	return ui.component(function(props: { claim: string, changed: (() -> ())?, done: (() -> ())? }): Node
		local d = ui.use_state(nil :: any)
		local err = ui.use_state(nil :: string?)
		local busy = ui.use_state(nil :: string?)
		local asking = ui.use_state(false)
		local function load()
			hb({ "hq", "finding", props.claim }, function(data: any, why: string?)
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
			local checked = f.repro.exit == 0 and f.control.exit ~= nil and f.control.exit ~= 0
			local ok, quiet = "$zeron.tone.success.ink", "$text.tertiary"
			local review: Node
			if f.split then
				review = proof("info-circle", P.STUCK, "Two models split", "Reproduced in a sandbox, so the code really does this. They disagree on whether it counts.", {
					Text { `Reviewer · {f.reviewer.model}`, style = "caption", tone = "primary" },
					Text { f.reviewer.note, style = "caption", tone = "secondary", wrap = true, mb = "$space.2" },
					Text { "Final look", style = "caption", tone = "primary" },
					Text { if f.final then f.final.note else "", style = "caption", tone = "secondary", wrap = true },
				})
			elseif f.reviewer.verdict == "stage" then
				review = proof("shield-check", ok, "A different model agreed", `{f.reviewer.model}, seeing only the evidence`, if f.reviewer.note ~= "" then { Text { f.reviewer.note, style = "caption", tone = "secondary", wrap = true } } else {})
			elseif f.reviewer.verdict == "reject" then
				review = proof("close-circle", quiet, "A different model disproved it", f.reviewer.model or "", { Text { f.reviewer.note, style = "caption", tone = "secondary", wrap = true } })
			elseif f.reviewer.verdict == "needs_clarification" then
				review = proof("chat-round-line", P.YOU, "The reviewer has a question", f.reviewer.model or "", { Text { f.reviewer.question or "", style = "caption", tone = "secondary", wrap = true } })
			else
				review = proof("clock-circle", quiet, "Not reviewed yet", "A different model will try to disprove it", {})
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
						Badge { P.SEVERITY[f.severity] or f.severity, tone = if f.severity == "high" or f.severity == "critical" then "danger" else "neutral" },
						P.caption(`{f.target} · {string.lower(P.LANE[f.lane] or "an agent")} pass · {P.ago(f.age)}`),
					},
					ui.text { f.title, heading = 2, text_size = "$font.size.xl", line_height = "$font.line.xl", weight = "$font.weight.semibold", wrap = true },
					if f.summary ~= "" then Text { f.summary, style = "body", tone = "secondary", wrap = true } else nil,
				},
				Settings.Section {
					title = "Why to believe it",
					Settings.Group {
						if checked
							then proof("check-circle", ok, "It reproduces", "Run again in a sandbox, no AI", ran(f.repro))
							else proof(if f.repro.exit == nil then "clock-circle" else "close-circle", quiet, if f.repro.exit == nil then "Not checked yet" else "It didn't hold up", if f.repro.exit == nil then "It will be run again in a sandbox" else "Run again in a sandbox, it didn't happen", ran(f.repro)),
						if checked
							then proof("check-circle", ok, "The control fails, as it should", "Proves the test doesn't always pass", ran(f.control))
							else proof(if f.control.exit == nil then "clock-circle" else "close-circle", quiet, "The control", if f.control.exit == nil then "It must fail" elseif f.control.exit == 0 then "It should have failed, and it didn't" else "It failed, as it must", ran(f.control)),
						review,
						if not f.split and f.final and f.final.verdict == "submit_approved"
							then proof("shield-check", ok, "Neon agreed too", "A last look at the rules, at duplicates and at the report", {})
							else nil,
					},
				},
				Settings.Section {
					title = "More",
					Settings.Group {
						Settings.Row { label = "Where", stacked = true, control = mono(f.where) },
						if f.kind ~= "" then Settings.Row { label = "Kind", description = f.kind, control = Text { f.cwe, style = "caption", tone = "tertiary" } } else Settings.Row { label = "Kind", control = Text { f.cwe, style = "caption", tone = "secondary" } },
						Settings.Row {
							label = "Evidence",
							description = P.count(#f.files, "sealed file"),
							on_click = function()
								act({ "hq", "open", f.claim }, function() end)
							end,
						},
						Settings.Row {
							label = if f.split then "Ask about this split" else "Ask about this",
							description = "A fresh chat with the reviewer's model, over the evidence alone",
							on_click = function()
								act({ "hq", "ask", f.claim }, function(data: any)
									if type(data.chat) == "string" then
										zeron.open { session = data.chat }
									end
								end)
							end,
						},
						if f.chat
							then Settings.Row {
								label = "Finder's chat",
								on_click = function()
									zeron.open { session = f.chat }
								end,
							}
							else nil,
					},
				},
			}
		end

		local function foot(f: any): Node
			local open = f.stage == "agreed" and (f.human == "pending" or f.human == "held" or f.human == "captcha_paused")
			local function said(): string
				local now = d:get()
				return if now then now.filing.words else ""
			end
			local words = ({ approved = "You approved it. Nothing was submitted.", dismissed = "You said it's not a bug.", held = "On hold." } :: { [string]: string })[f.human]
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
						act({ "hq", "dismiss", f.claim, "--reason", text }, function()
							asking:set(false)
							zeron.toast("Saved to what agents learned")
						end)
					end,
				},
				if words then P.caption(words) else nil,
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
							tone = if f.split then "secondary" else "primary",
							size = "sm",
							busy = is_busy("approve"),
							on_click = function()
								act({ "hq", "approve", f.claim }, function(data: any)
									local copied = pcall(ui.clipboard.write, data.report)
									zeron.toast(if copied then "Report copied. Nothing was submitted." else "Approved, but the clipboard didn't take it")
								end)
							end,
						},
						if f.human == "held"
							then nil
							else Button {
								"Hold",
								id = "hackbot-hq-hold",
								tone = "secondary",
								size = "sm",
								busy = is_busy("hold"),
								on_click = function()
									act({ "hq", "hold", f.claim }, function()
										zeron.toast("On hold")
									end)
								end,
							},
						Button {
							"Not a bug…",
							id = "hackbot-hq-notabug",
							tone = if f.split then "secondary" else "ghost",
							size = "sm",
							on_click = function()
								asking:set(not asking:peek())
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
				return if f then `{f.stage}|{f.human}|{f.split}|{f.filing.state}|{if f.final then f.final.verdict else ""}` elseif err:get() then "failed" else "loading"
			end, function(kind: string): Node
				if kind == "loading" then
					return ui.column { w_full = true, py = "$space.8", items = "center", label = "Finding", status.Spinner { size = 16 } }
				elseif kind == "failed" then
					return EmptyState { icon = "danger-triangle", title = "Can't read this finding", body = err:peek() or "", action = { label = "Try again", on_click = load } }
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
