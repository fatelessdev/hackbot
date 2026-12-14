--!strict
-- A candidate: header with severity/origin/primitive summary, three tabs
-- (Report, Proofs & Flows, Artifacts & Chain), and the operator's decision bar
-- pinned at the foot so it never scrolls away.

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
	local OK, QUIET = "$zeron.tone.success.ink", "$text.tertiary"

	local function mono(t: string, quiet: boolean?): Node
		return Text { t, literal = true, style = "mono", tone = if quiet then "tertiary" else "primary", wrap = true }
	end

	local function words(t: string): Node
		return Text { t, style = "caption", tone = "secondary", wrap = true }
	end

	local function format_bytes(n: number): string
		local s = tostring(math.max(0, math.floor(n)))
		local out = s
		while true do
			local next_s, k = string.gsub(out, "^(-?%d+)(%d%d%d)", "%1,%2")
			out = next_s
			if k == 0 then
				break
			end
		end
		return `{out} bytes`
	end

	local function count_lines(text: string): number
		if text == "" then
			return 0
		end
		local n = 1
		for _ in string.gmatch(text, "\n") do
			n += 1
		end
		return n
	end

	local function copy_text(text: string, what: string)
		local copied = pcall(ui.clipboard.write, text)
		zeron.toast(if copied then `Copied {what}` else `Couldn't copy {what}`)
	end

	local function clone_map(src: { [string]: any }): { [string]: any }
		local dst: { [string]: any } = {}
		for k, v in src do
			dst[k] = v
		end
		return dst
	end

	local function format_headers(hdrs: any): string
		if type(hdrs) ~= "table" then
			return ""
		end
		local keys: { string } = {}
		for k in hdrs do
			table.insert(keys, tostring(k))
		end
		table.sort(keys)
		local lines: { string } = {}
		for _, k in keys do
			table.insert(lines, `{k}: {tostring(hdrs[k])}`)
		end
		return table.concat(lines, "\n")
	end

	local function proof_row(icon: any, ink: any, title: string, under: string, body: { Node }): Node
		local children: { Node } = {
			ui.row {
				w_full = true,
				gap = "$space.3",
				items = "center",
				P.glyph(icon, ink),
				ui.column {
					grow = 1,
					min_w = 0,
					gap = "$zeron.space.hair",
					P.name_text(title),
					Text { under, style = "caption", tone = "tertiary", wrap = true },
				},
			},
		}
		if #body > 0 then
			table.insert(children, ui.column {
				w_full = true,
				gap = "$zeron.space.hair",
				px = "$space.3",
				py = "$space.2",
				rounded = "$radius.md",
				bg = "$zeron.secondary.bg",
				table.unpack(body),
			})
		end
		return ui.column {
			w_full = true,
			gap = "$space.3",
			px = "$space.4",
			py = "$space.3",
			table.unpack(children),
		}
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
			px = "$space.4",
			py = "$space.3",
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
							copy_text(f.curl, "cURL")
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
					px = "$space.3",
					py = "$space.2",
					rounded = "$radius.md",
					bg = "$zeron.secondary.bg",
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

	local function render_markdown_blocks(blocks: any): { Node }
		local out: { Node } = {}
		if type(blocks) ~= "table" then
			return out
		end
		for _, b in blocks do
			if type(b) ~= "table" then
				continue
			end
			local btype = b.type
			if btype == "heading" then
				local lvl = tonumber(b.level) or 2
				local sz = if lvl <= 1 then "$font.size.lg" elseif lvl == 2 then "$font.size.md" else "$font.size.sm"
				local lh = if lvl <= 1 then "$font.line.lg" elseif lvl == 2 then "$font.line.md" else "$font.line.sm"
				table.insert(out, ui.text {
					tostring(b.text or ""),
					heading = math.min(6, math.max(2, lvl + 1)),
					text_size = sz,
					line_height = lh,
					weight = "$font.weight.semibold",
					wrap = true,
					mt = if #out > 0 then "$space.2" else nil,
				})
			elseif btype == "paragraph" then
				table.insert(out, Text { tostring(b.text or ""), style = "body", tone = "secondary", wrap = true })
			elseif btype == "blockquote" then
				table.insert(out, ui.row {
					w_full = true,
					gap = "$space.3",
					px = "$space.3",
					py = "$space.2",
					rounded = "$radius.md",
					bg = "$zeron.secondary.bg",
					ui.div { w = 3, shrink = 0, rounded = "$radius.sm", bg = "$text.tertiary" },
					Text { tostring(b.text or ""), style = "caption", tone = "secondary", wrap = true, grow = 1, min_w = 0 },
				})
			elseif btype == "code" then
				local code_text = tostring(b.code or "")
				local lang = tostring(b.lang or "")
				local code_children: { Node } = {}
				if lang ~= "" then
					table.insert(code_children, Text { lang, style = "caption", tone = "tertiary" })
				end
				table.insert(code_children, mono(code_text))
				table.insert(out, ui.column {
					w_full = true,
					gap = "$space.2",
					px = "$space.3",
					py = "$space.2",
					rounded = "$radius.md",
					bg = "$zeron.secondary.bg",
					table.unpack(code_children),
				})
			elseif btype == "list" then
				local items = if type(b.items) == "table" then b.items else {}
				local ordered = b.ordered == true
				local rows: { Node } = {}
				for idx, item in ipairs(items) do
					local marker = if ordered then `{idx}.` else "•"
					table.insert(rows, ui.row {
						w_full = true,
						gap = "$space.2",
						items = "start",
						Text { marker, style = "body", tone = "tertiary", shrink = 0 },
						Text { tostring(item), style = "body", tone = "secondary", wrap = true, grow = 1, min_w = 0 },
					})
				end
				if #rows > 0 then
					table.insert(out, ui.column { w_full = true, gap = "$space.1", table.unpack(rows) })
				end
			elseif btype == "table" then
				local headers = if type(b.headers) == "table" then b.headers else {}
				local rows = if type(b.rows) == "table" then b.rows else {}
				local trows: { Node } = {}
				if #headers > 0 then
					local hcells: { Node } = {}
					for _, h in ipairs(headers) do
						table.insert(hcells, ui.text {
							tostring(h),
							text_size = "$font.size.sm",
							line_height = "$font.line.sm",
							weight = "$font.weight.semibold",
							grow = 1,
							basis = 0,
							min_w = 0,
							wrap = true,
						})
					end
					table.insert(trows, ui.row {
						w_full = true,
						gap = "$space.3",
						px = "$space.4",
						py = "$space.2",
						bg = "$zeron.secondary.bg",
						table.unpack(hcells),
					})
				end
				for _, r in ipairs(rows) do
					if type(r) == "table" then
						local rcells: { Node } = {}
						for _, cell in ipairs(r) do
							table.insert(rcells, Text { tostring(cell), style = "caption", tone = "secondary", grow = 1, basis = 0, min_w = 0, wrap = true })
						end
						table.insert(trows, ui.row {
							w_full = true,
							gap = "$space.3",
							px = "$space.4",
							py = "$space.2",
							table.unpack(rcells),
						})
					end
				end
				if #trows > 0 then
					table.insert(out, Settings.Group(trows))
				end
			end
		end
		return out
	end

	local function output_card(label: string, run: any): Node?
		if type(run) ~= "table" or (not run.cmd and type(run.out) ~= "table") then
			return nil
		end
		local out_tbl = if type(run.out) == "table" then run.out else { text = tostring(run.out or ""), total_bytes = 0, truncated = false }
		local text = tostring(out_tbl.text or "")
		local total_bytes = tonumber(out_tbl.total_bytes) or #text
		local truncated = out_tbl.truncated == true
		local lines = count_lines(text)
		local meta_parts: { string } = {}
		if total_bytes > 0 then
			table.insert(meta_parts, format_bytes(total_bytes))
		end
		if lines > 0 then
			table.insert(meta_parts, P.count(lines, "line"))
		end
		local meta = P.join(meta_parts)

		local header_left: { Node } = { P.name_text(label) }
		if meta ~= "" then
			table.insert(header_left, P.caption(meta))
		end
		if truncated then
			table.insert(header_left, Badge { `Truncated at 20,000 of {format_bytes(total_bytes)}`, tone = "neutral" })
		end

		local header_children: { Node } = {
			ui.row { grow = 1, min_w = 0, gap = "$space.2", items = "center", flex_wrap = true, table.unpack(header_left) },
		}
		if text ~= "" then
			table.insert(header_children, Button {
				"Copy",
				tone = "secondary",
				size = "sm",
				on_click = function()
					copy_text(text, string.lower(label))
				end,
			})
		end

		local well_children: { Node } = {}
		if type(run.cmd) == "string" and run.cmd ~= "" then
			table.insert(well_children, mono(`$ {run.cmd}`, true))
		end
		if text ~= "" then
			table.insert(well_children, mono(text))
		else
			table.insert(well_children, words("No output recorded."))
		end

		return Settings.Group {
			ui.row {
				w_full = true,
				px = "$space.4",
				py = "$space.3",
				gap = "$space.2",
				items = "center",
				table.unpack(header_children),
			},
			ui.column {
				w_full = true,
				gap = "$space.2",
				px = "$space.4",
				py = "$space.3",
				bg = "$zeron.secondary.bg",
				table.unpack(well_children),
			},
		}
	end

	local function verdict_card(v: any): Node
		local meta_parts: { string } = {}
		if type(v.model) == "string" and v.model ~= "" then
			table.insert(meta_parts, v.model)
		end
		local age_str = P.ago(v.age)
		if age_str ~= "" then
			table.insert(meta_parts, age_str)
		end
		if type(v.origin_tag) == "string" and v.origin_tag ~= "" then
			table.insert(meta_parts, v.origin_tag)
		end
		local under = P.join(meta_parts)
		local body_nodes: { Node } = {}
		if type(v.primitive_summary) == "string" and v.primitive_summary ~= "" then
			table.insert(body_nodes, Text { v.primitive_summary, style = "caption", tone = "primary", wrap = true })
		end
		if type(v.reason) == "string" and v.reason ~= "" then
			table.insert(body_nodes, words(v.reason))
		end
		if v.verdict == "proved" then
			return proof_row("check-circle", OK, `{v.who} proved it`, under, body_nodes)
		elseif v.verdict == "drop" then
			local why = if v.duplicate_of then `a duplicate of candidate {v.duplicate_of}` elseif v.why ~= "" then v.why else (v.rule or "")
			return proof_row("close-circle", QUIET, `{v.who} dropped it: {why}`, under, body_nodes)
		end
		return proof_row("info-circle", P.STUCK, `{v.who} couldn't prove it`, under, body_nodes)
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
			return proof_row("shield-check", OK, "Secret check passed", "No live credentials or local paths found", {})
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
		return proof_row("danger-triangle", P.STUCK, "Secret check blocked approval", `{P.count(n, "credential leak")} found in report draft`, rows)
	end

	local function neon_row(r: any): Node?
		if not r then
			return nil
		elseif not r.neon then
			return proof_row("clock-circle", QUIET, "No word on filing", "Agent 4 said nothing on filing it: you decide", {})
		elseif r.neon.verdict == "SUBMIT_APPROVED" then
			return proof_row("shield-check", OK, "Agent 4 cleared it", "It checked the rules, duplicates and the report", {})
		end
		return proof_row("info-circle", P.STUCK, "Agent 4 held it", "You decide", if r.neon.note ~= "" then { words(r.neon.note) } else {})
	end

	return ui.component(function(props: { id: string, changed: (() -> ())?, done: (() -> ())?, open_finding: ((candidate: any) -> ())? }): Node
		local d = ui.use_state(nil :: any)
		local err = ui.use_state(nil :: string?)
		local busy = ui.use_state(nil :: string?)
		local asking = ui.use_state(false)
		local filing = ui.use_state(false)
		local editing = ui.use_state(false)
		local edit_title = ui.use_state("")
		local edit_md = ui.use_state("")
		local exporting = ui.use_state(false)
		local confirming_retry = ui.use_state(false)
		local tab = ui.use_state("report")
		local open_ev = ui.use_state(nil :: string?)
		local ev_cache = ui.use_state({} :: { [string]: any })
		local ev_loading = ui.use_state(nil :: string?)
		local ev_err = ui.use_state({} :: { [string]: string })
		local alive = true
		local req_seq = 0
		local function load()
			if not alive then
				return
			end
			req_seq += 1
			local seq = req_seq
			hb({ "hq", "finding", props.id }, function(data: any, why: string?)
				if not alive or seq ~= req_seq then
					return
				end
				if data then
					d:set(data)
				end
				err:set(why)
			end)
		end
		ui.effect(function()
			alive = true
			ui.after(0, load)
			local stop = zeron.every(15, load)
			ui.on_cleanup(function()
				alive = false
				stop()
			end)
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

		local function toggle_evidence(cand_id: any, kind: string, ref: string)
			local key = `{kind}:{ref}`
			if open_ev:peek() == key then
				open_ev:set(nil)
				return
			end
			open_ev:set(key)
			if ev_cache:peek()[key] ~= nil or ev_loading:peek() == key then
				return
			end
			ev_loading:set(key)
			hb({ "hq", "evidence", tostring(cand_id), "--kind", kind, "--ref", ref }, function(data: any, why: string?)
				if ev_loading:peek() == key then
					ev_loading:set(nil)
				end
				if data then
					local next_cache = clone_map(ev_cache:peek())
					next_cache[key] = data
					ev_cache:set(next_cache)
					local next_err = clone_map(ev_err:peek())
					next_err[key] = nil
					ev_err:set(next_err)
				else
					local next_err = clone_map(ev_err:peek())
					next_err[key] = why or "Couldn't load evidence"
					ev_err:set(next_err)
				end
			end)
		end

		local function render_evidence_preview(kind: string, key: string): Node
			return ui.presence(function(): string
				if open_ev:get() ~= key then
					return "closed"
				elseif ev_loading:get() == key then
					return "loading"
				elseif ev_cache:get()[key] ~= nil then
					return "ready"
				elseif ev_err:get()[key] ~= nil then
					return "error"
				end
				return "loading"
			end, function(state: string): Node
				if state == "closed" then
					return ui.div {}
				elseif state == "loading" then
					return ui.row { w_full = true, px = "$space.4", py = "$space.3", gap = "$space.2", items = "center", status.Spinner { size = 14 }, P.caption("Loading evidence…") }
				elseif state == "error" then
					return ui.column { w_full = true, px = "$space.4", pb = "$space.3", Text { ev_err:peek()[key] or "Couldn't load evidence", style = "caption", tone = "tertiary", wrap = true } }
				end
				local item = ev_cache:peek()[key]
				if kind == "flow" then
					local req_head = `{item.method or "GET"} {item.url or item.path_shape or ""}`
					local req_hdrs = format_headers(item.request_headers)
					local req_parts: { string } = { req_head }
					if req_hdrs ~= "" then
						table.insert(req_parts, req_hdrs)
					end
					if type(item.request_body) == "string" and item.request_body ~= "" then
						table.insert(req_parts, "")
						table.insert(req_parts, item.request_body)
					end
					local resp_head = `HTTP {tostring(item.status or "")}`
					local resp_hdrs = format_headers(item.response_headers)
					local resp_parts: { string } = { resp_head }
					if resp_hdrs ~= "" then
						table.insert(resp_parts, resp_hdrs)
					end
					if type(item.response_body) == "string" and item.response_body ~= "" then
						table.insert(resp_parts, "")
						table.insert(resp_parts, item.response_body)
					end
					local meta_parts: { string } = {
						`actor {tostring(item.actor or "")}`,
						format_bytes(tonumber(item.body_len) or 0),
					}
					if item.truncated then
						table.insert(meta_parts, "truncated at 20,000 bytes")
					end
					local meta_line = P.join(meta_parts)
					return ui.column {
						w_full = true,
						px = "$space.4",
						pb = "$space.3",
						gap = "$space.2",
						P.caption(meta_line),
						ui.row {
							w_full = true,
							gap = "$space.3",
							flex_wrap = true,
							ui.column {
								grow = 1,
								basis = 280,
								min_w = 0,
								gap = "$space.2",
								px = "$space.3",
								py = "$space.2",
								rounded = "$radius.md",
								bg = "$zeron.secondary.bg",
								Text { "REQUEST", style = "caption", tone = "tertiary" },
								mono(table.concat(req_parts, "\n")),
							},
							ui.column {
								grow = 1,
								basis = 280,
								min_w = 0,
								gap = "$space.2",
								px = "$space.3",
								py = "$space.2",
								rounded = "$radius.md",
								bg = "$zeron.secondary.bg",
								Text { "RESPONSE", style = "caption", tone = "tertiary" },
								mono(table.concat(resp_parts, "\n")),
							},
						},
					}
				elseif kind == "oob" then
					local meta_parts: { string } = { tostring(item.protocol or "OOB") }
					if type(item.remote_ip) == "string" and item.remote_ip ~= "" then
						table.insert(meta_parts, `from {item.remote_ip}`)
					end
					if type(item.received_at) == "string" and item.received_at ~= "" then
						table.insert(meta_parts, item.received_at)
					end
					local meta = P.join(meta_parts)
					return ui.column {
						w_full = true,
						px = "$space.4",
						pb = "$space.3",
						gap = "$space.2",
						P.caption(meta),
						ui.column {
							w_full = true,
							px = "$space.3",
							py = "$space.2",
							rounded = "$radius.md",
							bg = "$zeron.secondary.bg",
							mono(if type(item.raw_request) == "string" and item.raw_request ~= "" then item.raw_request else "(empty OOB payload)"),
						},
					}
				end
				-- Artifact preview
				if item.binary then
					return ui.column {
						w_full = true,
						px = "$space.4",
						pb = "$space.3",
						words(`Binary artifact ({format_bytes(tonumber(item.total_bytes) or 0)}). Use "Its folder" to inspect externally.`),
					}
				end
				local art_parts: { string } = {
					format_bytes(tonumber(item.total_bytes) or 0),
					P.count(count_lines(tostring(item.text or "")), "line"),
				}
				if item.truncated then
					table.insert(art_parts, "truncated at 20,000 bytes")
				end
				local art_meta = P.join(art_parts)
				return ui.column {
					w_full = true,
					px = "$space.4",
					pb = "$space.3",
					gap = "$space.2",
					ui.row {
						w_full = true,
						items = "center",
						gap = "$space.2",
						ui.div { grow = 1, min_w = 0, P.caption(art_meta) },
						Button {
							"Copy",
							tone = "secondary",
							size = "sm",
							on_click = function()
								copy_text(tostring(item.text or ""), tostring(item.name or "artifact"))
							end,
						},
					},
					ui.column {
						w_full = true,
						px = "$space.3",
						py = "$space.2",
						rounded = "$radius.md",
						bg = "$zeron.secondary.bg",
						mono(if type(item.text) == "string" and item.text ~= "" then item.text else "(empty file)"),
					},
				}
			end, { w_full = true })
		end

		local function evidence_row(cand_id: any, kind: string, ref: string, label: string, tag: string): Node
			local key = `{kind}:{ref}`
			return ui.column {
				w_full = true,
				Settings.Row {
					label = label,
					control = Badge { tag, tone = if tag == "Primary exploit" then "info" else "neutral" },
					on_click = function()
						toggle_evidence(cand_id, kind, ref)
					end,
				},
				render_evidence_preview(kind, key),
			}
		end

		local function report_tab(f: any, r: any): Node
			local nodes: { Node } = {}
			if r then
				local block_nodes = render_markdown_blocks(r.blocks)
				if #block_nodes == 0 then
					table.insert(block_nodes, words("Report body is empty."))
				end
				local desc_parts: { string } = {}
				if type(r.by) == "string" and r.by ~= "" then
					table.insert(desc_parts, `Written by {r.by}`)
				end
				if r.self_proved then
					table.insert(desc_parts, "agents 2 and 3 couldn't prove it; agent 4 did")
				end
				table.insert(nodes, Settings.Section {
					title = "The report",
					description = if #desc_parts > 0 then P.join(desc_parts) else nil,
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
							view = ui.column {
								w_full = true,
								gap = "$space.3",
								px = "$space.4",
								py = "$space.3",
								table.unpack(block_nodes),
							},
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
				})
			else
				table.insert(nodes, EmptyState {
					icon = "clock-circle",
					title = "No report written yet",
					body = if f.story ~= "" then f.story else `Status: {f.stage}`,
					size = "sm",
				})
			end
			return ui.column { w_full = true, gap = "$space.5", table.unpack(nodes) }
		end

		local function proofs_tab(f: any, r: any, proved: any): Node
			local nodes: { Node } = {}

			-- Compact verdict summary strip & full verdicts
			local steps: { Node } = {}
			for _, v in f.verdicts do
				table.insert(steps, verdict_card(v))
			end
			if #steps == 0 then
				table.insert(steps, proof_row("clock-circle", QUIET, "No verdict yet", f.stage, {}))
			end
			local look = neon_row(r)
			if look then
				table.insert(steps, look)
			end
			local check = secret_check(r)
			if check then
				table.insert(steps, check)
			end
			table.insert(nodes, Settings.Section { title = "Verdicts", Settings.Group(steps) })

			-- Full exploit & control output cards
			if proved then
				local exploit_card = output_card("Exploit output", proved.exploit)
				if exploit_card then
					table.insert(nodes, exploit_card)
				end
				local control_card = output_card("Control output", proved.control)
				if control_card then
					table.insert(nodes, control_card)
				end

				-- Interactive captured web flows (FlowCard + Copy as cURL) & OOB hits
				if type(proved.web_proof) == "table" then
					local wp = proved.web_proof
					local flow_rows: { Node } = {}
					if type(wp.proof_flow_details) == "table" and #wp.proof_flow_details > 0 then
						for _, flow_item in ipairs(wp.proof_flow_details) do
							table.insert(flow_rows, FlowCard { flow = flow_item })
						end
					end
					if type(wp.control_flow_details) == "table" and #wp.control_flow_details > 0 then
						for _, flow_item in ipairs(wp.control_flow_details) do
							table.insert(flow_rows, FlowCard { flow = flow_item, quiet = true })
						end
					elseif type(wp.no_control_reason) == "string" and wp.no_control_reason ~= "" then
						table.insert(flow_rows, Settings.Row { label = "Negative control", description = wp.no_control_reason })
					end
					if type(wp.oob_hits) == "table" then
						for _, hid in ipairs(wp.oob_hits) do
							table.insert(flow_rows, evidence_row(f.id, "oob", tostring(hid), tostring(hid), "OOB"))
						end
					end
					if #flow_rows > 0 then
						table.insert(nodes, Settings.Section {
							title = "Captured web flows & OOB hits",
							description = "Inspect HTTP transcripts, copy reproducible cURL commands, or load OOB hit payloads.",
							Settings.Group(flow_rows),
						})
					end
				end
			end

			return ui.column { w_full = true, gap = "$space.5", table.unpack(nodes) }
		end

		local function artifacts_tab(f: any, proved: any): Node
			local nodes: { Node } = {}

			-- Clickable chain_of parent candidates
			local chain_rows: { Node } = {}
			if type(f.chain_of) == "table" then
				for _, parent in ipairs(f.chain_of) do
					if type(parent) == "table" and parent.id ~= nil then
						local pid = parent.id
						local ptitle = tostring(parent.title or `Candidate {pid}`)
						local pstage = tostring(parent.stage or parent.status or "unknown")
						table.insert(chain_rows, Settings.Row {
							label = `Candidate {pid}: {ptitle}`,
							description = pstage,
							control = Badge { tostring(parent.status or "unknown"), tone = if parent.status == "reported" then "info" else "neutral" },
							on_click = if parent.exists and props.open_finding
								then function()
									(props.open_finding :: any)(pid)
								end
								else nil,
						})
					end
				end
			end
			if #chain_rows > 0 then
				table.insert(nodes, Settings.Section {
					title = "Chain dependencies",
					description = "Parent primitives chained into this finding.",
					Settings.Group(chain_rows),
				})
			end

			-- Clickable candidate artifacts & patch files
			local artifact_rows: { Node } = {}
			if proved and type(proved.web_proof) == "table" and type(proved.web_proof.artifacts) == "table" then
				for _, art in ipairs(proved.web_proof.artifacts) do
					local ref = tostring(art)
					table.insert(artifact_rows, evidence_row(f.id, "artifact", ref, ref, "Artifact"))
				end
			end
			if proved and type(proved.files) == "table" then
				for _, patch in ipairs(proved.files) do
					local ref = tostring(patch)
					table.insert(artifact_rows, evidence_row(f.id, "artifact", ref, ref, "Patch"))
				end
			end
			if #artifact_rows > 0 then
				table.insert(nodes, Settings.Section {
					title = "Artifacts",
					description = "Click a file to preview bounded text contents inline.",
					Settings.Group(artifact_rows),
				})
			end

			-- Metadata, verified folder opener & chats
			local more: { Node } = {
				Settings.Row { label = "Where", stacked = true, control = mono(table.concat(f.where or {}, "\n")) },
				Settings.Row { label = "Version", control = Text { tostring(f.version or ""), style = "caption", tone = "secondary" } },
			}
			if proved and proved.cwe then
				table.insert(more, Settings.Row {
					label = "Kind",
					description = if proved.kind ~= "" then proved.kind else nil,
					control = Text { tostring(proved.cwe), style = "caption", tone = "tertiary" },
				})
			end
			if proved and proved.cvss then
				table.insert(more, Settings.Row { label = "CVSS", stacked = true, control = mono(tostring(proved.cvss), true) })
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
			elseif proved and type(proved.files) == "table" and #proved.files > 0 then
				folder_desc = `{P.count(#proved.files, "change set")}, outputs and the report`
			end
			table.insert(more, Settings.Row {
				label = "Its folder",
				description = folder_desc,
				on_click = function()
					act({ "hq", "open", tostring(f.id) }, function(data: any)
						zeron.toast(if type(data) == "table" and data.path then `Opened {data.path}` else "Opened candidate folder")
					end)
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
			table.insert(nodes, Settings.Section { title = "Details & actions", Settings.Group(more) })

			return ui.column { w_full = true, gap = "$space.5", table.unpack(nodes) }
		end

		local function body(f: any): Node
			local r = f.report
			local severity = if r then (r.severity or "") else ""
			local proved: any = nil
			local origin_tag = ""
			local primitive_summary = ""
			for _, v in f.verdicts do
				if type(v.origin_tag) == "string" and v.origin_tag ~= "" then
					origin_tag = v.origin_tag
				end
				if type(v.primitive_summary) == "string" and v.primitive_summary ~= "" then
					primitive_summary = v.primitive_summary
				end
				if v.verdict == "proved" then
					proved = v
					severity = if severity ~= "" then severity else (v.severity or "")
				end
			end

			local proof_count = 0
			local artifact_count = if type(f.chain_of) == "table" then #f.chain_of else 0
			if proved then
				if type(proved.web_proof) == "table" then
					local wp = proved.web_proof
					proof_count += if type(wp.proof_flows) == "table" then #wp.proof_flows else 0
					proof_count += if type(wp.control_flows) == "table" then #wp.control_flows else 0
					proof_count += if type(wp.oob_hits) == "table" then #wp.oob_hits else 0
					artifact_count += if type(wp.artifacts) == "table" then #wp.artifacts else 0
				end
				if proof_count == 0 then
					if type(proved.exploit) == "table" and proved.exploit.cmd then
						proof_count += 1
					end
					if type(proved.control) == "table" and proved.control.cmd then
						proof_count += 1
					end
				end
				if type(proved.files) == "table" then
					artifact_count += #proved.files
				end
			end

			local top_row: { Node } = {}
			if severity ~= "" then
				table.insert(top_row, Badge { P.SEVERITY[severity] or severity, tone = if severity == "high" or severity == "critical" then "danger" else "neutral" })
			end
			table.insert(top_row, P.caption(P.join { f.target, `candidate {f.id}`, f.stage, P.ago(f.age) }))

			local title_row: { Node } = {
				ui.text { if r then r.title else f.title, heading = 2, text_size = "$font.size.xl", line_height = "$font.line.xl", weight = "$font.weight.semibold", wrap = true },
			}
			if origin_tag ~= "" then
				table.insert(title_row, Badge { origin_tag, tone = "neutral" })
			end

			local header_nodes: { Node } = {
				ui.row { gap = "$space.2", items = "center", flex_wrap = true, table.unpack(top_row) },
				ui.row { gap = "$space.2", items = "center", flex_wrap = true, table.unpack(title_row) },
			}
			if primitive_summary ~= "" then
				table.insert(header_nodes, Text { primitive_summary, style = "body", tone = "secondary", wrap = true })
			end
			if f.story ~= "" and f.story ~= primitive_summary then
				table.insert(header_nodes, Text { f.story, style = "caption", tone = "tertiary", wrap = true })
			end
			table.insert(header_nodes, P.caption(`Found by {f.by}`))

			return ui.column {
				w_full = true,
				gap = "$space.4",
				ui.column { w_full = true, gap = "$space.2", table.unpack(header_nodes) },
				Tabs {
					value = tab,
					options = {
						{ value = "report", label = "Report" },
						{ value = "proofs", label = "Proofs & Flows", count = function(): number
							return proof_count
						end },
						{ value = "artifacts", label = "Artifacts & Chain", count = function(): number
							return artifact_count
						end },
					},
					rule = true,
				},
				ui.presence(function(): string
					return tab:get()
				end, function(active: string): Node
					if active == "proofs" then
						return proofs_tab(f, r, proved)
					elseif active == "artifacts" then
						return artifacts_tab(f, proved)
					end
					return report_tab(f, r)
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
			local function said(): string
				local now = d:get()
				return if now and now.report and now.report.filing then (now.report.filing.words or "") else ""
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
						local interrupted = is_stopped and string.find(said(), "Filing started and didn't finish", 1, true) ~= nil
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
						ui.text {
							function(): string
								return `Auto-submit stopped: {said()}`
							end,
							text_size = "$font.size.sm",
							line_height = "$font.line.sm",
							color = P.STUCK,
							wrap = true,
							grow = 1,
							min_w = 0,
						},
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
					return `{f.status}|{#f.verdicts}|{if r then `{r.operator}|{r.url or ""}|{r.split}|{r.filing.state}|{r.title or ""}|{P.hash(r.markdown or "")}|{if r.neon then r.neon.verdict else ""}|{sa_key}` else ""}`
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
