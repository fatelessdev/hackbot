--!strict
-- A candidate: what the scout said, each agent's verdict with its proof, the
-- report and agent 4's word on filing it, and the decision, pinned at its foot so the
-- proof is read first and the buttons never scroll away. A panel tab beside
-- the page where there's room, else the page itself.

local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Button = require("@ds/button")
local EmptyState = require("@ds/empty_state")
local Settings = require("@ds/settings")
local Tabs = require("@ds/tabs")
local TextArea = require("@ds/text_area")
local TextField = require("@ds/text_field")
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
	local function format_headers(hdrs: any): string
		if type(hdrs) ~= "table" then
			return ""
		end
		local keys: { string } = {}
		for k, _ in hdrs do
			table.insert(keys, tostring(k))
		end
		table.sort(keys)
		local lines: { string } = {}
		for _, k in keys do
			table.insert(lines, `{k}: {tostring(hdrs[k])}`)
		end
		return table.concat(lines, "\n")
	end

	local FlowCard = ui.component(function(props: { flow: any, quiet: boolean? }): Node
		local f = props.flow
		local expanded = ui.use_state(false)
		local found = f.found == true
		local status_code = if type(f.status) == "number" then tostring(f.status) else ""
		local status_tone = if type(f.status) == "number" and f.status >= 400 then "danger" elseif type(f.status) == "number" and f.status >= 200 and f.status < 300 then "success" else "neutral"
		local headline = if found then `{f.method or "GET"} {f.url or f.flow_id}` else tostring(f.flow_id)
		local subline = if found then P.join { tostring(f.flow_id), if f.actor and f.actor ~= "" then tostring(f.actor) else nil, if type(f.body_len) == "number" then `{f.body_len} B` else nil } else "Flow payload not found"
		local req_hdr_str = format_headers(f.request_headers)
		local resp_hdr_str = format_headers(f.response_headers)
		local has_curl = type(f.curl) == "string" and f.curl ~= ""

		return ui.column {
			w_full = true,
			gap = "$space.2",
			px = "$space.3",
			py = "$space.2",
			rounded = "$radius.sm",
			bg = "$zeron.primary.bg",
			ui.row {
				w_full = true,
				gap = "$space.2",
				items = "center",
				if status_code ~= "" then Badge { status_code, tone = status_tone } else nil,
				ui.column {
					grow = 1,
					min_w = 0,
					gap = "$zeron.space.hair",
					mono(headline, props.quiet),
					P.caption(subline),
				},
				if found
					then Button {
						function(): string
							return if expanded:get() then "Hide" else "Inspect"
						end,
						tone = "ghost",
						size = "sm",
						on_click = function()
							expanded:set(not expanded:peek())
						end,
					}
					else nil,
				if has_curl
					then Button {
						"Copy as cURL",
						tone = "secondary",
						size = "sm",
						on_click = function()
							local copied = pcall(ui.clipboard.write, f.curl)
							zeron.toast(if copied then "cURL copied" else "Clipboard didn't take it")
						end,
					}
					else nil,
			},
			if found
				then ui.show(function(): boolean
					return expanded:get()
				end, ui.column {
					w_full = true,
					gap = "$space.2",
					pt = "$space.2",
					Text { "Request", style = "caption", tone = "primary" },
					mono(`{f.method or "GET"} {f.url or ""}`),
					if req_hdr_str ~= "" then mono(req_hdr_str, true) else nil,
					if type(f.request_body) == "string" and f.request_body ~= "" then mono(f.request_body) else nil,
					if f.request_body_truncated then P.caption("Request body preview truncated at 8 KiB") else nil,
					Text { `Response ({status_code})`, style = "caption", tone = "primary", mt = "$space.1" },
					if resp_hdr_str ~= "" then mono(resp_hdr_str, true) else nil,
					if type(f.response_body) == "string" and f.response_body ~= "" then mono(f.response_body, true) else nil,
					if f.response_body_truncated then P.caption("Response body preview truncated at 8 KiB") else nil,
				})
				else nil,
		}
	end)

	local OK, QUIET = "$zeron.tone.success.ink", "$text.tertiary"

	-- Concise verdict summary for the Overview tab (full transcripts & exploit output live in Proofs & Flows).
	local function verdict_summary(v: any): Node
		local under = P.join { v.model, P.ago(v.age) }
		local body: { Node } = {}
		if v.reason and v.reason ~= "" then
			table.insert(body, words(v.reason))
		end
		if v.verdict == "proved" then
			local summary_parts: { string } = {}
			if type(v.exploit) == "table" and v.exploit.cmd then
				table.insert(summary_parts, "exploit")
			end
			if type(v.control) == "table" and v.control.cmd then
				table.insert(summary_parts, "control")
			end
			if type(v.web_proof) == "table" then
				local wp = v.web_proof
				local np = if type(wp.proof_flow_details) == "table" then #wp.proof_flow_details else 0
				local nc = if type(wp.control_flow_details) == "table" then #wp.control_flow_details else 0
				local no = if type(wp.oob_hits) == "table" then #wp.oob_hits else 0
				if np > 0 then
					table.insert(summary_parts, P.count(np, "proof flow"))
				end
				if nc > 0 then
					table.insert(summary_parts, P.count(nc, "control flow"))
				end
				if no > 0 then
					table.insert(summary_parts, P.count(no, "OOB hit"))
				end
			end
			if #summary_parts > 0 then
				table.insert(body, P.caption(`Evidence in Proofs & Flows: {P.join(summary_parts)}`))
			end
			return proof("check-circle", OK, `{v.who} proved it`, under, body)
		elseif v.verdict == "drop" then
			local why = if v.duplicate_of then `a duplicate of candidate {v.duplicate_of}` elseif v.why ~= "" then v.why else (v.rule or "")
			return proof("close-circle", QUIET, `{v.who} dropped it: {why}`, under, body)
		end
		return proof("info-circle", P.STUCK, `{v.who} couldn't prove it`, under, body)
	end

	-- Full proof & HTTP transcript section for the Proofs & Flows tab.
	local function verdict_proofs(v: any): Node?
		if v.verdict ~= "proved" then
			return nil
		end
		local under = P.join { v.model, P.ago(v.age) }
		local body: { Node } = {}
		ran("Exploit", v.exploit, body)
		ran("Control", v.control, body)
		if type(v.web_proof) == "table" then
			local wp = v.web_proof
			if type(wp.proof_flow_details) == "table" and #wp.proof_flow_details > 0 then
				table.insert(body, Text { "Proof flows", style = "caption", tone = "primary", mt = "$space.2" })
				for _, flow_item in wp.proof_flow_details do
					table.insert(body, FlowCard { flow = flow_item })
				end
			end
			if type(wp.control_flow_details) == "table" and #wp.control_flow_details > 0 then
				table.insert(body, Text { "Negative control flows", style = "caption", tone = "primary", mt = "$space.2" })
				for _, flow_item in wp.control_flow_details do
					table.insert(body, FlowCard { flow = flow_item, quiet = true })
				end
			elseif type(wp.no_control_reason) == "string" and wp.no_control_reason ~= "" then
				table.insert(body, Text { "Negative control", style = "caption", tone = "primary", mt = "$space.2" })
				table.insert(body, words(wp.no_control_reason))
			end
			if type(wp.oob_hits) == "table" and #wp.oob_hits > 0 then
				table.insert(body, Text { "OOB hits", style = "caption", tone = "primary", mt = "$space.2" })
				table.insert(body, mono(table.concat(wp.oob_hits, ", ")))
			end
			if type(wp.artifacts) == "table" and #wp.artifacts > 0 then
				table.insert(body, Text { "Artifacts", style = "caption", tone = "primary", mt = "$space.2" })
				table.insert(body, mono(table.concat(wp.artifacts, "\n"), true))
			end
		end
		if #body == 0 then
			return nil
		end
		return proof("check-circle", OK, `{v.who} proved it`, under, body)
	end

	local function count_proof_items(f: any): number
		local total = 0
		for _, v in f.verdicts do
			if v.verdict == "proved" then
				if type(v.exploit) == "table" and v.exploit.cmd then
					total += 1
				end
				if type(v.control) == "table" and v.control.cmd then
					total += 1
				end
				if type(v.web_proof) == "table" then
					local wp = v.web_proof
					if type(wp.proof_flow_details) == "table" then
						total += #wp.proof_flow_details
					end
					if type(wp.control_flow_details) == "table" then
						total += #wp.control_flow_details
					end
					if type(wp.oob_hits) == "table" then
						total += #wp.oob_hits
					end
					if type(wp.artifacts) == "table" then
						total += #wp.artifacts
					end
				end
			end
		end
		return total
	end

	local SECRET_LABELS: { [string]: string } = {
		raw_cookie = "Raw cookie header",
		private_key = "Private key header",
		raw_bearer = "Authorization header",
		raw_jwt = "Raw JWT",
		auth_header = "Auth header",
		api_key = "API key",
		local_path = "Local path",
		url_secret = "URL secret",
		url_credentials = "URL credentials",
		json_secret = "JSON secret",
		csrf_input = "CSRF input",
		session_secret = "Session secret",
		credit_card = "Payment card",
		ssn = "SSN",
		pii_email = "Email address",
	}

	local function secret_check(r: any): Node?
		if not r or type(r.secret_audit) ~= "table" then
			return nil
		end
		local sa = r.secret_audit
		if sa.clean then
			return proof("shield-check", OK, "Secret check passed", "No live credentials or local paths found", {})
		end
		local n = tonumber(sa.issue_count) or (if type(sa.issues) == "table" then #sa.issues else 0)
		local rows: { Node } = {}
		if type(sa.issues) == "table" then
			for i, issue in ipairs(sa.issues) do
				if i > 8 then
					table.insert(rows, P.caption(`+{#sa.issues - 8} more`))
					break
				end
				local ln = tonumber(issue.line) or 0
				local where = if ln > 0 then `Line {ln}` else "Report"
				local kind_lbl = SECRET_LABELS[tostring(issue.kind or "")] or tostring(issue.kind or "Secret")
				local snip = tostring(issue.snippet or "[REDACTED_PREVIEW]")
				table.insert(rows, mono(`• {where} · {kind_lbl} · {snip}`))
			end
		end
		return proof("danger-triangle", P.STUCK, "Secret check blocked approval", `{P.count(n, "credential leak")} found in report draft`, rows)
	end

	local function neon(r: any): Node?
		if not r then
			return nil
		elseif not r.neon then
			return proof("clock-circle", QUIET, "No word on filing", "Agent 4 said nothing on filing it: you decide", {})
		elseif r.neon.verdict == "SUBMIT_APPROVED" then
			return proof("shield-check", OK, "Agent 4 cleared it", "It checked the rules, duplicates and the report", {})
		end
		return proof("info-circle", P.STUCK, "Agent 4 held it", "You decide", if r.neon.note ~= "" then { words(r.neon.note) } else {})
	end

	return ui.component(function(props: { id: string, changed: (() -> ())?, done: (() -> ())? }): Node
		local d = ui.use_state(nil :: any)
		local err = ui.use_state(nil :: string?)
		local busy = ui.use_state(nil :: string?)
		local tab = ui.use_state("overview")
		local asking = ui.use_state(false)
		local filing = ui.use_state(false)
		local editing = ui.use_state(false)
		local edit_title = ui.use_state("")
		local edit_md = ui.use_state("")
		local exporting = ui.use_state(false)
		local confirming_retry = ui.use_state(false)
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
			local proof_cards: { Node } = {}
			for _, v in f.verdicts do
				table.insert(steps, verdict_summary(v))
				local pc = verdict_proofs(v)
				if pc then
					table.insert(proof_cards, pc)
				end
			end
			if #steps == 0 then
				table.insert(steps, proof("clock-circle", QUIET, "No verdict yet", f.stage, {}))
			end
			local look = neon(r)
			if look then
				table.insert(steps, look)
			end
			local check = secret_check(r)
			if check then
				table.insert(steps, check)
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
			local folder_desc = "Outputs and the report"
			if proved and type(proved.web_proof) == "table" then
				local wp = proved.web_proof
				local nf = if type(wp.proof_flows) == "table" then #wp.proof_flows else 0
				local no = if type(wp.oob_hits) == "table" then #wp.oob_hits else 0
				local na = if type(wp.artifacts) == "table" then #wp.artifacts else 0
				local fparts: { string } = { P.count(nf, "flow") }
				if no > 0 then
					table.insert(fparts, P.count(no, "OOB hit"))
				end
				if na > 0 then
					table.insert(fparts, P.count(na, "artifact"))
				end
				table.insert(fparts, "and the report")
				folder_desc = P.join(fparts)
			elseif proved and #proved.files > 0 then
				folder_desc = `{P.count(#proved.files, "change set")}, outputs and the report`
			end
			table.insert(more, Settings.Row {
				label = "Its folder",
				description = folder_desc,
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
			local proof_count = count_proof_items(f)
			return ui.column {
				w_full = true,
				gap = "$space.4",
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
				Tabs {
					value = tab,
					options = {
						{ value = "overview", label = "Overview" },
						{ value = "proofs", label = "Proofs & Flows", count = function(): number
							return proof_count
						end },
						{ value = "report", label = "Report" },
					},
					rule = true,
				},
				ui.presence(function(): string
					return tab:get()
				end, function(active_tab: string): Node
					if active_tab == "proofs" then
						if #proof_cards == 0 then
							return EmptyState {
								icon = "info-circle",
								title = "No proofs or flows yet",
								body = "HTTP transcripts and exploit proofs appear here once an agent proves this candidate.",
							}
						end
						return Settings.Section { title = "Proofs & Flows", Settings.Group(proof_cards) }
					elseif active_tab == "report" then
						if not r then
							return EmptyState {
								icon = "clock-circle",
								title = "No report yet",
								body = "A report is written once this candidate is proved.",
							}
						end
						return Settings.Section {
							title = "The report",
							description = P.join {
								`Written by {r.by}`,
								if r.self_proved then "agents 2 and 3 couldn't prove it; agent 4 did" else nil,
							} :: any,
							trail = if r.operator ~= "submitted" and r.operator ~= "auto_submitted_neon"
								then Button {
									"Edit",
									id = "hackbot-hq-edit-report",
									tone = "ghost",
									size = "sm",
									on_click = function()
										if editing:peek() then
											editing:set(false)
										else
											edit_title:set(r.title or "")
											edit_md:set(r.markdown or "")
											editing:set(true)
										end
									end,
								}
								else nil,
							Settings.Group {
								ui.switch(function(): string
									return if editing:get() then "edit" else "view"
								end, {
									view = ui.column { w_full = true, px = "$space.4", py = "$space.3", Text { r.markdown, style = "body", tone = "secondary", wrap = true } },
									edit = ui.column {
										w_full = true,
										gap = "$space.3",
										px = "$space.4",
										py = "$space.3",
										TextField { id = "hackbot-hq-edit-title", value = edit_title, label = "Title", w_full = true },
										TextArea { id = "hackbot-hq-edit-markdown", value = edit_md, placeholder = "Report markdown", rows = 10, w_full = true },
										ui.row {
											gap = "$space.2",
											Button {
												"Save",
												id = "hackbot-hq-edit-save",
												tone = "primary",
												size = "sm",
												busy = is_busy("edit-report"),
												on_click = function()
													if string.match(edit_title:peek(), "%S") and string.match(edit_md:peek(), "%S") then
														act({ "hq", "edit-report", tostring(f.id), "--title", edit_title:peek(), "--markdown", edit_md:peek() }, function()
															editing:set(false)
															zeron.toast("Report saved")
														end)
													end
												end,
											},
											Button {
												"Cancel",
												tone = "ghost",
												size = "sm",
												on_click = function()
													editing:set(false)
												end,
											},
										},
									},
								}),
							},
						}
					end
					return ui.column {
						w_full = true,
						gap = "$space.5",
						Settings.Section { title = "Why to believe it", Settings.Group(steps) },
						Settings.Section { title = "More", Settings.Group(more) },
					}
				end, { w_full = true }),
			}
		end

		local function foot(f: any): Node
			local r = f.report
			if not r then
				return ui.div {}
			end
			local is_filed = r.operator == "submitted" or r.operator == "auto_submitted_neon"
			local is_approved = r.operator == "approved"
			local is_stopped = r.filing.state == "stopped"
			local open = r.operator == "pending" or r.operator == "held" or r.operator == "captcha_paused"
			local can_reopen = is_approved or r.operator == "dismissed"
			local can_retry = not is_filed and r.operator ~= "dismissed" and r.operator ~= "captcha_paused" and is_stopped
			local interrupted = is_stopped and string.find(r.filing.words or "", "Filing started and didn't finish", 1, true) ~= nil
			local function said(): string
				local now = d:get()
				return if now and now.report then now.report.filing.words else ""
			end
			local sa = if type(r.secret_audit) == "table" then r.secret_audit else nil
			local blocked = sa ~= nil and not sa.clean
			local leak_count = if sa then (tonumber(sa.issue_count) or (if type(sa.issues) == "table" then #sa.issues else 0)) else 0
			local function scrub_and_approve()
				if busy:peek() then
					return
				end
				busy:set("scrub")
				hb({ "hq", "scrub", tostring(f.id) }, function(sdata: any, swhy: string?)
					if not sdata then
						busy:set(nil)
						zeron.toast(swhy or "Scrub failed")
						return
					end
					if sdata.clean then
						busy:set("approve")
						hb({ "hq", "approve", tostring(f.id) }, function(adata: any, awhy: string?)
							busy:set(nil)
							if adata and adata.ok ~= false then
								zeron.toast("Report scrubbed and approved. Nothing was submitted.")
								load()
								if props.changed then
									(props.changed :: any)()
								end
							else
								zeron.toast((adata and adata.error) or awhy or "Approval failed after scrub")
								load()
							end
						end)
					else
						busy:set(nil)
						zeron.toast("Some secrets could not be scrubbed automatically")
						load()
						if props.changed then
							(props.changed :: any)()
						end
					end
				end)
			end
			local done = ({
				approved = "Approved, not filed. Record the platform URL once submitted.",
				submitted = if r.url and r.url ~= "" then `Filed: {r.url}` else "Filed.",
				auto_submitted_neon = if r.url and r.url ~= "" then `Filed: {r.url}` else nil,
				dismissed = "You said it's not a bug.",
				held = "On hold.",
			} :: { [string]: string? })[r.operator]
			local function do_retry()
				act({ "hq", "retry-filing", tostring(f.id) }, function()
					confirming_retry:set(false)
					zeron.toast("Queued to retry auto-submit")
				end)
			end
			local actions: { Node } = {}
			if r.operator == "captcha_paused" then
				table.insert(actions, Button {
					"Resume in browser",
					id = "hackbot-hq-resume-captcha",
					tone = "primary",
					size = "sm",
					busy = is_busy("resume-captcha"),
					on_click = function()
						act({ "hq", "resume-captcha", tostring(f.id) }, function(data: any)
							zeron.toast(if data.opened then "Opened in bounty browser" else (data.note or "Finish CAPTCHA in bounty browser"))
						end)
					end,
				})
				table.insert(actions, Button {
					"Retry filing",
					id = "hackbot-hq-retry-captcha",
					tone = "secondary",
					size = "sm",
					busy = is_busy("resume-captcha"),
					on_click = function()
						act({ "hq", "resume-captcha", tostring(f.id), "--retry" }, function(data: any)
							zeron.toast(if data.operator_status == "auto_submitted_neon" then "Filed" else "Retry complete")
						end)
					end,
				})
			end
			if is_approved then
				table.insert(actions, Button {
					"I filed it…",
					id = "hackbot-hq-filed",
					tone = "primary",
					size = "sm",
					on_click = function()
						asking:set(false)
						exporting:set(false)
						confirming_retry:set(false)
						filing:set(not filing:peek())
					end,
				})
			end
			table.insert(actions, Button {
				"Copy report",
				id = "hackbot-hq-copy",
				tone = "secondary",
				size = "sm",
				busy = is_busy("copy"),
				on_click = function()
					if busy:peek() then
						return
					end
					busy:set("copy")
					hb({ "hq", "export", "--cand-id", tostring(f.id), "--format", "markdown" }, function(data: any, why: string?)
						busy:set(nil)
						if data and type(data.content) == "string" then
							local copied = pcall(ui.clipboard.write, data.content)
							zeron.toast(if copied then "Report copied." else "Couldn't write to the clipboard")
						else
							zeron.toast(why or "Couldn't export report")
						end
					end)
				end,
			})
			table.insert(actions, Button {
				"Export…",
				id = "hackbot-hq-export",
				tone = "secondary",
				size = "sm",
				on_click = function()
					asking:set(false)
					filing:set(false)
					confirming_retry:set(false)
					exporting:set(not exporting:peek())
				end,
			})
			if open then
				if blocked then
					table.insert(actions, Button {
						"Scrub & approve",
						id = "hackbot-hq-scrub-approve",
						tone = if r.operator == "captcha_paused" then "secondary" else "primary",
						size = "sm",
						busy = function(): boolean
							local b = busy:get()
							return b == "scrub" or b == "approve"
						end,
						on_click = scrub_and_approve,
					})
				else
					table.insert(actions, Button {
						"Approve",
						id = "hackbot-hq-approve",
						tone = if r.operator == "captcha_paused" or r.split then "secondary" else "primary",
						size = "sm",
						busy = is_busy("approve"),
						on_click = function()
							act({ "hq", "approve", tostring(f.id) }, function(data: any)
								if data and data.ok == false then
									zeron.toast(data.error or "Approval blocked")
									return
								end
								zeron.toast("Approved. Nothing was submitted.")
							end)
						end,
					})
				end
			end
			if can_retry then
				table.insert(actions, Button {
					"Retry auto-submit",
					id = "hackbot-hq-retry-filing",
					tone = "secondary",
					size = "sm",
					busy = is_busy("retry-filing"),
					on_click = function()
						if interrupted then
							asking:set(false)
							filing:set(false)
							exporting:set(false)
							confirming_retry:set(not confirming_retry:peek())
						else
							do_retry()
						end
					end,
				})
			end
			if open or is_approved then
				if r.operator ~= "held" then
					table.insert(actions, Button {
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
					})
				end
				table.insert(actions, Button {
					"Not a bug…",
					id = "hackbot-hq-notabug",
					tone = if not is_approved and r.split then "secondary" else "ghost",
					size = "sm",
					on_click = function()
						filing:set(false)
						exporting:set(false)
						confirming_retry:set(false)
						asking:set(not asking:peek())
					end,
				})
			end
			if open then
				table.insert(actions, Button {
					"I filed it…",
					id = "hackbot-hq-filed",
					tone = "ghost",
					size = "sm",
					on_click = function()
						asking:set(false)
						exporting:set(false)
						confirming_retry:set(false)
						filing:set(not filing:peek())
					end,
				})
			end
			if can_reopen then
				table.insert(actions, Button {
					"Reopen",
					id = "hackbot-hq-reopen",
					tone = "secondary",
					size = "sm",
					busy = is_busy("reopen"),
					on_click = function()
						act({ "hq", "reopen", tostring(f.id) }, function()
							zeron.toast("Reopened for review (auto-submit cleared)")
						end)
					end,
				})
			end
			return ui.column {
				w_full = true,
				shrink = 0,
				gap = "$space.2",
				px = "$space.4",
				pb = "$space.3",
				Settings.Rule(),
				if done then P.caption(done) else nil,
				if is_stopped
					then ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						P.glyph("info-circle", P.STUCK),
						ui.text { `Auto-submit stopped: {r.filing.words}`, text_size = "$font.size.sm", line_height = "$font.line.sm", color = P.STUCK, wrap = true, grow = 1, min_w = 0 },
					}
					else ui.show(function(): boolean
						return said() ~= ""
					end, P.caption(said)),
				ui.show(function(): boolean
					return confirming_retry:get()
				end, ui.column {
					w_full = true,
					gap = "$space.2",
					px = "$space.3",
					py = "$space.2",
					rounded = "$radius.md",
					bg = "$zeron.secondary.bg",
					ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						P.glyph("danger-triangle", P.STUCK),
						ui.text {
							"Filing started and didn't finish. Check the platform first to make sure this report wasn't already submitted before retrying.",
							text_size = "$font.size.sm",
							line_height = "$font.line.sm",
							color = P.STUCK,
							wrap = true,
							grow = 1,
							min_w = 0,
						},
					},
					ui.row {
						gap = "$space.2",
						Button {
							"Retry anyway",
							id = "hackbot-hq-retry-confirm",
							tone = "secondary",
							size = "sm",
							busy = is_busy("retry-filing"),
							on_click = do_retry,
						},
						Button {
							"Cancel",
							tone = "ghost",
							size = "sm",
							on_click = function()
								confirming_retry:set(false)
							end,
						},
					},
				}),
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
				if (open or is_approved) and blocked then Text { `{P.count(leak_count, "secret")} must be scrubbed before approving or filing.`, style = "caption", color = P.STUCK, wrap = true } else nil,
				ui.show(function(): boolean
					return exporting:get()
				end, ui.row {
					w_full = true,
					gap = "$space.2",
					items = "center",
					flex_wrap = true,
					P.caption("Export as"),
					Button {
						"SARIF",
						id = "hackbot-hq-export-sarif",
						tone = "secondary",
						size = "sm",
						busy = is_busy("export"),
						on_click = function()
							act({ "hq", "export", "--cand-id", tostring(f.id), "--format", "sarif", "--save" }, function(data: any)
								exporting:set(false)
								zeron.toast(`Saved SARIF to {data.output}`)
							end)
						end,
					},
					Button {
						"JSONL",
						id = "hackbot-hq-export-jsonl",
						tone = "secondary",
						size = "sm",
						busy = is_busy("export"),
						on_click = function()
							act({ "hq", "export", "--cand-id", tostring(f.id), "--format", "jsonl", "--save" }, function(data: any)
								exporting:set(false)
								zeron.toast(`Saved JSONL to {data.output}`)
							end)
						end,
					},
					Button {
						"HTML",
						id = "hackbot-hq-export-html",
						tone = "secondary",
						size = "sm",
						busy = is_busy("export"),
						on_click = function()
							act({ "hq", "export", "--cand-id", tostring(f.id), "--format", "html", "--save" }, function(data: any)
								exporting:set(false)
								zeron.toast(`Saved HTML to {data.output}`)
							end)
						end,
					},
					Button {
						"Markdown",
						id = "hackbot-hq-export-markdown",
						tone = "secondary",
						size = "sm",
						busy = is_busy("export"),
						on_click = function()
							act({ "hq", "export", "--cand-id", tostring(f.id), "--format", "markdown", "--save" }, function(data: any)
								exporting:set(false)
								zeron.toast(`Saved Markdown to {data.output}`)
							end)
						end,
					},
				}),
				if #actions > 0
					then ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						flex_wrap = true,
						table.unpack(actions),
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
					local sa_key = if r and type(r.secret_audit) == "table" then `{r.secret_audit.clean}|{r.secret_audit.issue_count}` else ""
					return `{f.status}|{#f.verdicts}|{if r then `{r.operator}|{r.url or ""}|{r.split}|{r.filing.state}|{r.filing.words or ""}|{r.title or ""}|{#(r.markdown or "")}|{if r.neon then r.neon.verdict else ""}|{sa_key}` else ""}`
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
