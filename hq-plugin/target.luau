--!strict
-- A target: its queue strip, whose legend filters its candidates; the
-- scout's reading; each candidate with its verdicts; its agents; and what
-- agents learned, with your notes.

local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Banner = require("@ds/banner").Banner
local Button = require("@ds/button")
local IconButton = require("@ds/icon_button").IconButton
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local EmptyState = require("@ds/empty_state")
local Settings = require("@ds/settings")
local Switch = require("@ds/switch")
local Tabs = require("@ds/tabs")
local TextArea = require("@ds/text_area")
local TextField = require("@ds/text_field")
local Tile = require("@ds/tile")
local status = require("@ds/status")

-- An agent this quiet is worth a look (Hackbot nudges, then replaces it, on its own).
local QUIET = 600
local WORKING = { proving = true, checking = true, tiebreak = true } :: { [string]: boolean }
local SEV_ORDER = { "critical", "high", "medium", "low" }
local SEV_RANK = { critical = 0, high = 1, medium = 2, low = 3 } :: { [string]: number }
local SORT_MODES = {
	{ key = "stage", label = "Stage" },
	{ key = "severity", label = "Severity" },
	{ key = "age", label = "Newest" },
}

return function(zeron: any, hb: any, P: any): any
	-- A verdict as a chip: "Agent 2: proved", coloured only when it proved.
	local function chip(v: any): Node
		local said = if v.verdict == "proved" then "proved" elseif v.verdict == "drop" then (if v.why ~= "" then v.why else "dropped") else "couldn't prove it"
		return ui.row {
			h = 24,
			px = "$space.2",
			gap = "$zeron.space.tight",
			items = "center",
			shrink = 0,
			rounded = "$radius.md",
			bg = "$zeron.secondary.bg",
			Text { v.who, style = "caption", tone = "tertiary" },
			ui.text { said, text_size = "$font.size.sm", line_height = "$font.line.sm", color = if v.verdict == "proved" then P.YOU else "$text.secondary" },
		}
	end

	return ui.component(function(props: { id: string, row: () -> any, width: State<number>, back: () -> (), finding: (candidate: any) -> (), changed: () -> () }): Node
		local d = ui.use_state(nil :: any)
		local err = ui.use_state(nil :: string?)
		local tab = ui.use_state("candidates")
		local only = ui.use_state(nil :: string?)
		local sev_filter = ui.use_state(nil :: string?)
		local query = ui.use_state("")
		local sort_by = ui.use_state("stage")
		local selected = ui.use_state({} :: { [number]: boolean })
		local bulk_dismissing = ui.use_state(false)
		local note = ui.use_state("")
		local busy = ui.use_state(false)
		local exporting = ui.use_state(false)
		local over = ui.use_state(nil :: any)
		local urls_text = ui.use_state("")
		local excludes_text = ui.use_state("")
		local headers_text = ui.use_state("")
		local max_rps_text = ui.use_state("0.8")
		local policy_text = ui.use_state("")
		local settings_synced = ui.use_state(false)
		local confirm_delete = ui.use_state(false)
		local confirm_delete_actor = ui.use_state(nil :: string?)
		local expanded_actor = ui.use_state(nil :: string?)
		local cookies_in = ui.use_state("")
		local header_in = ui.use_state("")
		local merge_in = ui.use_state(true)
		local auto_opened_sessions = false

		local function format_headers(hdrs: any): string
			if type(hdrs) ~= "table" then
				return ""
			end
			local lines: { string } = {}
			for k, v in hdrs do
				table.insert(lines, `{tostring(k)}: {tostring(v)}`)
			end
			table.sort(lines)
			return table.concat(lines, "\n")
		end

		local function sync_settings_from(data: any)
			local scope = if type(data.scope) == "table" then data.scope else {}
			local inc = if type(scope.include) == "table" then scope.include else {}
			local exc = if type(scope.exclude) == "table" then scope.exclude else {}
			urls_text:set(table.concat(inc, "\n"))
			excludes_text:set(table.concat(exc, "\n"))
			headers_text:set(format_headers(data.required_headers))
			max_rps_text:set(tostring(data.max_rps or 0.8))
			policy_text:set(tostring(data.policy_text or ""))
			settings_synced:set(true)
		end
		local function load()
			hb({ "hq", "target", props.id }, function(data: any, why: string?)
				if data then
					d:set(data)
					if not settings_synced:peek() then
						sync_settings_from(data)
					end
					if not auto_opened_sessions and type(data.sessions) == "table" then
						for _, s in data.sessions do
							if s.status == "expired" or s.jwt_expired == true then
								auto_opened_sessions = true
								tab:set("sessions")
								expanded_actor:set(s.actor)
								break
							end
						end
					end
				end
				err:set(why)
			end)
		end
		ui.effect(function()
			ui.after(0, load)
			zeron.every(10, load)
		end)
		local function act(args: { string }, said: (string | ((data: any) -> string?))?, opts: { stdin: string?, timeout: number? }?, after: ((data: any) -> ())?)
			if busy:peek() then
				return
			end
			busy:set(true)
			hb(args, function(data: any, why: string?)
				busy:set(false)
				if data then
					if after then
						after(data)
					end
					local msg: string? = if type(said) == "function" then (said :: (any) -> string?)(data) else (said :: string?)
					if msg then
						zeron.toast(msg)
					end
					load()
					props.changed()
				else
					zeron.toast(why or "That didn't work")
				end
			end, opts)
		end
		local function export_target(fmt: string, label: string)
			if busy:peek() then
				return
			end
			busy:set(true)
			hb({ "hq", "export", "--target", props.id, "--format", fmt, "--save" }, function(data: any, why: string?)
				busy:set(false)
				if data then
					exporting:set(false)
					zeron.toast(`Exported {P.count(data.count or 0, "report")} ({label}) to {data.output}`)
				else
					zeron.toast(why or "Export failed")
				end
			end)
		end
		local function is_busy(): boolean
			return busy:get()
		end
		local function row(): any
			return props.row() or {}
		end

		local function toggle_select(cid: number)
			local cur = selected:peek()
			local next_sel: { [number]: boolean } = {}
			for k, v in cur do
				next_sel[k] = v
			end
			if next_sel[cid] then
				next_sel[cid] = nil
			else
				next_sel[cid] = true
			end
			selected:set(next_sel)
		end
		local function clear_selection()
			selected:set({})
			bulk_dismissing:set(false)
		end
		local function selected_ids(): { number }
			local out: { number } = {}
			for cid, on in selected:get() do
				if on then
					table.insert(out, cid)
				end
			end
			table.sort(out)
			return out
		end
		local function run_bulk(action: string, reason: string?, on_done: (() -> ())?)
			local ids = selected_ids()
			if #ids == 0 or busy:peek() then
				return
			end
			local args: { string } = { "hq", "bulk", action }
			if reason and string.match(reason, "%S") then
				table.insert(args, "--reason")
				table.insert(args, reason)
			end
			for _, cid in ids do
				table.insert(args, tostring(cid))
			end
			busy:set(true)
			hb(args, function(data: any, why: string?)
				busy:set(false)
				if data then
					local n = if type(data.updated) == "table" then #data.updated else #ids
					if on_done then
						on_done()
					end
					clear_selection()
					zeron.toast(`Updated {P.count(n, "candidate")}`)
					load()
					props.changed()
				else
					zeron.toast(why or "That didn't work")
				end
			end)
		end
		local function export_selected()
			local ids = selected_ids()
			if #ids == 0 or busy:peek() then
				return
			end
			local args: { string } = { "hq", "export", "--format", "markdown" }
			for _, cid in ids do
				table.insert(args, "--cand-id")
				table.insert(args, tostring(cid))
			end
			busy:set(true)
			hb(args, function(data: any, why: string?)
				busy:set(false)
				if data and type(data.content) == "string" then
					local n = tonumber(data.count) or 0
					if n == 0 or data.content == "" then
						zeron.toast("Selected candidates have no reports to export")
						return
					end
					local copied = pcall(ui.clipboard.write, data.content)
					zeron.toast(if copied then `Copied {P.count(n, "redacted report")}` else "Exported, but clipboard write failed")
				else
					zeron.toast(why or "Export failed")
				end
			end)
		end

		local function candidate(c0: any, _i: number, now: any): Node
			local cid = tonumber(c0.id) or 0
			local function is_checked(): boolean
				return selected:get()[cid] == true
			end
			return ui.row {
				w_full = true,
				gap = "$space.3",
				px = "$space.4",
				py = "$space.3",
				items = "start",
				hover = { bg = "$hover" },
				ui.div {
					id = `hackbot-hq-select-{cid}`,
					role = "checkbox",
					label = `Select candidate {cid}`,
					focusable = true,
					shrink = 0,
					w = 18,
					h = 18,
					mt = 2,
					rounded = "$radius.sm",
					border = 1,
					items = "center",
					justify = "center",
					cursor = "pointer",
					border_color = function(): string
						return if is_checked() then P.YOU else "$text.disabled"
					end,
					bg = function(): string?
						return if is_checked() then P.YOU else nil
					end,
					on_click = function()
						toggle_select(cid)
					end,
					ui.show(is_checked, P.glyph("check", "$text.primary", 12)),
				},
				ui.column {
					grow = 1,
					basis = 0,
					min_w = 0,
					gap = "$space.2",
					cursor = "pointer",
					on_click = function()
						props.finding(c0.id)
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
							ui.row {
								w_full = true,
								gap = "$space.2",
								items = "center",
								flex_wrap = true,
								ui.presence(function(): string
									return tostring(now:get().severity or "")
								end, function(sev: string): Node
									if sev == "" then
										return ui.div {}
									end
									return Badge { P.SEVERITY[sev] or sev, tone = P.severity_tone(sev) :: any }
								end),
								P.name_text(c0.title),
							},
							Text { P.join { table.concat(c0.where, ", "), `by {c0.by}`, P.ago(c0.age) }, literal = true, style = "caption", tone = "tertiary", wrap = true },
						},
						ui.row {
							shrink = 0,
							gap = "$zeron.space.tight",
							items = "center",
							ui.show(function(): boolean
								return WORKING[now:get().status] == true
							end, P.ring(12)),
							ui.text {
								function(): string
									return now:get().stage
								end,
								text_size = "$font.size.sm",
								line_height = "$font.line.md",
								color = function(): string
									local st = now:get().status
									return if st == "reported" then P.YOU elseif st == "held" or st == "unproved" then P.STUCK else "$text.tertiary"
								end,
							},
						},
					},
					ui.presence(function(): string
						local key: { string } = {}
						for _, v in now:get().verdicts do
							table.insert(key, `{v.who}:{v.verdict}:{v.rule}`)
						end
						return table.concat(key, "|")
					end, function(key: string): Node
						if key == "" then
							return ui.div {}
						end
						local out: { Node } = {}
						for _, v in now:peek().verdicts do
							table.insert(out, chip(v))
						end
						return ui.row { w_full = true, gap = "$zeron.space.tight", flex_wrap = true, table.unpack(out) }
					end, { w_full = true }),
				},
			}
		end

		local candidates = ui.computed(function(): { any }
			local out: { any } = {}
			local st_f = only:get()
			local sev_f = sev_filter:get()
			local q = string.lower(query:get() or "")
			for _, c in (d:get() or { candidates = {} }).candidates do
				local ok = true
				if st_f ~= nil and c.status ~= st_f then
					ok = false
				end
				if ok and sev_f ~= nil and (c.severity or "") ~= sev_f then
					ok = false
				end
				if ok and q ~= "" then
					local hay = string.lower(`{c.title or ""} {table.concat(c.where or {}, " ")} {c.by or ""}`)
					if string.find(hay, q, 1, true) == nil then
						ok = false
					end
				end
				if ok then
					table.insert(out, c)
				end
			end
			local mode = sort_by:get()
			if mode == "severity" then
				table.sort(out, function(a: any, b: any): boolean
					local ra = SEV_RANK[a.severity or ""] or 9
					local rb = SEV_RANK[b.severity or ""] or 9
					if ra ~= rb then
						return ra < rb
					end
					return (tonumber(a.id) or 0) > (tonumber(b.id) or 0)
				end)
			elseif mode == "age" then
				table.sort(out, function(a: any, b: any): boolean
					local aa = tonumber(a.age) or 999999999
					local ab = tonumber(b.age) or 999999999
					if aa ~= ab then
						return aa < ab
					end
					return (tonumber(a.id) or 0) > (tonumber(b.id) or 0)
				end)
			end
			return out
		end)

		local function filter_bar(): Node
			local sev_links: { Node } = {
				P.link {
					id = "hackbot-hq-sev-all",
					label = "All severities",
					on_click = function()
						sev_filter:set(nil)
					end,
					ui.text {
						"All severities",
						text_size = "$font.size.sm",
						line_height = "$font.line.sm",
						color = function(): string
							return if sev_filter:get() == nil then "$text.primary" else "$text.tertiary"
						end,
					},
				},
			}
			for _, sev in SEV_ORDER do
				table.insert(sev_links, P.link {
					id = `hackbot-hq-sev-{sev}`,
					label = P.SEVERITY[sev] or sev,
					on_click = function()
						sev_filter:set(if sev_filter:peek() == sev then nil else sev)
					end,
					ui.text {
						P.SEVERITY[sev] or sev,
						text_size = "$font.size.sm",
						line_height = "$font.line.sm",
						color = function(): string
							return if sev_filter:get() == sev then "$text.primary" else "$text.tertiary"
						end,
					},
				})
			end
			local sort_btns: { Node } = {}
			for _, m in SORT_MODES do
				table.insert(sort_btns, P.link {
					id = `hackbot-hq-sort-{m.key}`,
					label = `Sort by {m.label}`,
					on_click = function()
						sort_by:set(m.key)
					end,
					ui.text {
						m.label,
						text_size = "$font.size.sm",
						line_height = "$font.line.sm",
						color = function(): string
							return if sort_by:get() == m.key then "$text.primary" else "$text.tertiary"
						end,
					},
				})
			end
			return ui.column {
				w_full = true,
				gap = "$space.2",
				ui.row {
					w_full = true,
					gap = "$space.2",
					items = "center",
					TextField { id = "hackbot-hq-search", value = query, placeholder = "Search title, location, or reporter…", grow = 1, w_full = true },
				},
				ui.row {
					w_full = true,
					gap = "$space.3",
					items = "center",
					flex_wrap = true,
					ui.row { grow = 1, min_w = 0, gap = "$space.3", flex_wrap = true, table.unpack(sev_links) },
					ui.row { shrink = 0, gap = "$space.2", items = "center", Text { "Sort:", style = "caption", tone = "tertiary" }, table.unpack(sort_btns) },
				},
			}
		end

		local function bulk_bar(): Node
			return ui.show(function(): boolean
				return #selected_ids() > 0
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
					flex_wrap = true,
					Text {
						function(): string
							return P.count(#selected_ids(), "selected")
						end,
						style = "caption",
						tone = "primary",
						grow = 1,
					},
					Button {
						"Select all",
						tone = "ghost",
						size = "sm",
						on_click = function()
							local all: { [number]: boolean } = {}
							for _, c in candidates:peek() do
								local cid = tonumber(c.id)
								if cid then
									all[cid] = true
								end
							end
							selected:set(all)
						end,
					},
					Button {
						"Clear",
						tone = "ghost",
						size = "sm",
						on_click = clear_selection,
					},
					Button {
						"Hold",
						id = "hackbot-hq-bulk-hold",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							run_bulk("hold", nil)
						end,
					},
					Button {
						"Dismiss…",
						id = "hackbot-hq-bulk-dismiss",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							bulk_dismissing:set(not bulk_dismissing:peek())
						end,
					},
					Button {
						"Export",
						id = "hackbot-hq-bulk-export",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = export_selected,
					},
				},
				P.Ask {
					open = bulk_dismissing,
					placeholder = `Why aren't these bugs? Agents on {props.id} will read this.`,
					send = "Dismiss selected",
					busy = is_busy,
					on_send = function(text: string, clear: () -> ())
						run_bulk("dismiss", text, clear)
					end,
				},
			})
		end

		-- The legend, which is the filter: every status there is any of.
		local function legend(): Node
			return ui.presence(function(): string
				local q = row().queue or {}
				local total, out = 0, {} :: { string }
				for _, s in P.STATES do
					local n = q[s.key] or 0
					total += n
					if n > 0 then
						table.insert(out, `{s.key}={n}`)
					end
				end
				table.insert(out, 1, `all={total}`)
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

		-- The scout: reading, or done with what it left unread and why.
		local function scout(): Node
			return ui.presence(function(): string
				local x = d:get()
				if not x then
					return ""
				end
				local rel = x.relay
				local rkey = if type(rel) == "table"
					then `{rel.current_wave or 0}/{rel.max_waves or 2}:{rel.wave_state or ""}:{rel.model or ""}:{rel.handoff_reason or ""}:{rel.completed_waves or 0}:{#(rel.waves or {})}`
					else ""
				local active_agents = 0
				for _, a in (x.agents or {}) do
					if a.status == "running" then
						active_agents += 1
					end
				end
				return `{x.scout.ended ~= nil}|{#x.scout.unread}|{x.status}|{x.hunting == true}|{x.hq_paused == true}|{active_agents}|{x.web_variant or ""}|{rkey}`
			end, function(key: string): Node
				local x = d:peek()
				if not x then
					return ui.div {}
				end
				local s = x.scout
				local is_web = x.surface == "web"
				local rows: { Node } = {}
				if x.surface == "web" then
					local vlabel = x.web_variant_label or x.web_variant or "Solo"
					local has_active_run = false
					for _, a in (x.agents or {}) do
						if a.status == "running" then
							has_active_run = true
							break
						end
					end
					local is_mid_run = has_active_run or x.status == "scouting" or x.status == "verifying" or x.status == "chaining"
					local is_paused = x.status == "paused" or x.hq_paused == true
					local is_resting = not (x.hunting == true)
					local can_switch = (not is_mid_run) or is_paused or (is_resting and not has_active_run)
					local vbuttons: { Node } = {}
					for _, v in (x.web_variants or {}) do
						local active = v.name == x.web_variant
						table.insert(vbuttons, Button {
							v.label or v.name,
							tone = if active then "primary" else "secondary",
							size = "sm",
							disabled = active or not can_switch,
							busy = is_busy,
							on_click = function()
								if not active and can_switch then
									act({ "hq", "variant", props.id, v.name }, `Switched strategy to {v.label or v.name}`)
								end
							end,
						})
					end
					table.insert(rows, Settings.Row {
						label = "Web strategy",
						description = if can_switch then (x.web_variant or "") else `{x.web_variant or ""} — rest or pause before switching`,
						badge = Badge { vlabel, tone = "info" },
						control = if #vbuttons > 0 then ui.row { gap = "$space.2", items = "center", flex_wrap = true, table.unpack(vbuttons) } else nil,
					})
					if type(x.relay) == "table" then
						local rel = x.relay
						local rparts: { string } = {}
						if type(rel.model) == "string" and rel.model ~= "" then
							table.insert(rparts, rel.model)
						end
						if type(rel.handoff_reason) == "string" and rel.handoff_reason ~= "" then
							table.insert(rparts, rel.handoff_reason)
						end
						local done_n = tonumber(rel.completed_waves) or 0
						if done_n > 0 then
							table.insert(rparts, `{P.count(done_n, "wave")} completed`)
						end
						table.insert(rows, Settings.Row {
							label = if (rel.current_wave or 0) > 0
								then `Relay wave {rel.current_wave} of {rel.max_waves or 2}`
								else "Relay waves",
							description = if #rparts > 0 then P.join(rparts) else "Waiting for Wave 1",
							badge = Badge { `Wave {rel.current_wave or 0}/{rel.max_waves or 2}`, tone = "info" },
						})
						if type(rel.waves) == "table" and #rel.waves > 0 then
							local hist: { string } = {}
							for _, w in rel.waves do
								local wparts: { string } = { `Wave {w.wave or 0}` }
								if type(w.model) == "string" and w.model ~= "" then
									table.insert(wparts, w.model)
								end
								if type(w.handoff_reason) == "string" and w.handoff_reason ~= "" then
									table.insert(wparts, w.handoff_reason)
								end
								table.insert(wparts, if w.completed then "done" else "active")
								table.insert(hist, P.join(wparts))
							end
							table.insert(rows, Settings.Row {
								label = "Wave history",
								stacked = true,
								control = Text { table.concat(hist, "\n"), literal = true, style = "mono", tone = "secondary", wrap = true },
							})
						end
					end
				end
				if s.ended == nil then
					table.insert(rows, Settings.Row {
						label = if x.status == "scouting" or x.status == "chaining"
							then (if is_web then "Web hunters are mapping the target" else "The scout is reading")
							else (if is_web then "Web hunt hasn't started" else "The scout hasn't run"),
						description = if x.status == "scouting" or x.status == "chaining"
							then (if is_web then "Maps hosts, API routes, JS bundles, and roles before verifying and chaining" else "It ends when it has read every file it should, or says why it can't")
							elseif x.hunting and x.hq_paused then "Waiting for HQ to resume"
							elseif x.hunting then "Waiting its turn"
							else "It starts when you press Start",
						control = if x.status == "scouting" or x.status == "chaining" then P.ring(14) else nil,
					})
				else
					table.insert(rows, Settings.Row {
						label = if is_web then "Web surface coverage logged" else "The scout finished",
						description = if #s.unread == 0
							then (if is_web then `Covered all discovered areas, {P.ago(s.ended)} ago` else `Read everything, {P.ago(s.ended)} ago`)
							else (if is_web then `{P.count(#s.unread, "area")} left untested` else `{P.count(#s.unread, "file")} left unread`),
					})
					if #s.unread > 0 then
						table.insert(rows, Settings.Row { label = if is_web then "Untested" else "Unread", stacked = true, control = Text { table.concat(s.unread, "\n"), literal = true, style = "mono", tone = "secondary", wrap = true } })
						if s.reasons ~= "" then
							table.insert(rows, Settings.Row { label = "Why", stacked = true, control = Text { s.reasons, style = "caption", tone = "secondary", wrap = true } })
						end
					end
				end
				return Settings.Group(rows)
			end, { w_full = true })
		end

		local agents = ui.computed(function(): { any }
			return (d:get() or { agents = {} }).agents
		end)
		local function agent(a0: any, _i: number, now: any): Node
			return Settings.Row {
				label = function(): string
					local a = now:get()
					return P.join { a.role, if a.candidate then `candidate {a.candidate}` else a.doing }
				end,
				description = function(): string
					local a = now:get()
					if a.status ~= "running" then
						return P.join { a.model, a.status }
					end
					return P.join { a.model, if (a.quiet or 0) >= QUIET then `quiet for {P.ago(a.quiet)}` else `for {P.ago(a["for"])}` }
				end,
				badge = ui.show(function(): boolean
					local a = now:get()
					return a.status == "running" and (a.quiet or 0) >= QUIET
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
		local notes, learned, sessions = listed("notes"), listed("learned"), listed("sessions")
		local function is_session_expired(s: any): boolean
			return s.status == "expired" or s.jwt_expired == true
		end
		local function session_summary(s: any): string
			local parts: { string } = {}
			if type(s.cookie_names) == "table" and #s.cookie_names > 0 then
				table.insert(parts, `Cookies: {table.concat(s.cookie_names, ", ")}`)
			end
			if type(s.header_names) == "table" and #s.header_names > 0 then
				table.insert(parts, `Headers: {table.concat(s.header_names, ", ")}`)
			end
			local auth = if type(s.auth) == "table" then s.auth else {}
			if auth.auth_kind == "jwt" then
				local alg = if auth.alg and auth.alg ~= "" then `JWT {auth.alg}` else "JWT"
				table.insert(parts, alg)
				if type(s.expires_in_s) == "number" then
					if s.expires_in_s <= 0 then
						table.insert(parts, `expired {P.ago(-s.expires_in_s)} ago`)
					else
						table.insert(parts, `expires in {P.ago(s.expires_in_s)}`)
					end
				end
			else
				table.insert(parts, "Opaque token")
				if s.age ~= nil then
					table.insert(parts, `updated {P.ago(s.age)} ago`)
				end
			end
			return P.join(parts)
		end
		local function session_row(s0: any, _i: number, now: any): Node
			local actor = tostring(s0.actor or s0.actor_profile or "")
			local function toggle_expand()
				if expanded_actor:peek() == actor then
					expanded_actor:set(nil)
				else
					cookies_in:set("")
					header_in:set("")
					merge_in:set(true)
					expanded_actor:set(actor)
				end
			end
			return ui.column {
				w_full = true,
				Settings.Row {
					label = actor,
					description = function(): string
						return session_summary(now:get())
					end,
					on_click = toggle_expand,
					badge = ui.presence(function(): string
						return if is_session_expired(now:get()) then "expired" else "valid"
					end, function(st: string): Node
						return Badge {
							if st == "expired" then "Expired" else "Valid",
							tone = if st == "expired" then "warning" else "info",
						}
					end),
					control = ui.row {
						gap = "$space.2",
						items = "center",
						shrink = 0,
						Button {
							"Check",
							tone = "secondary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "session-check", props.id, actor, "--probe" }, nil, nil, function(res: any)
									local list = res.sessions or {}
									local item = list[1]
									local pr = item and item.probe
									if pr and pr.ok then
										zeron.toast(`{actor} valid (HTTP {pr.status or "ok"})`)
									elseif pr and pr.status then
										zeron.toast(`{actor} failed probe (HTTP {pr.status})`)
									elseif pr and pr.error then
										zeron.toast(`{actor}: {pr.error}`)
									else
										zeron.toast(`Checked {actor}`)
									end
								end)
							end,
						},
						ui.switch(function(): string
							return if confirm_delete_actor:get() == actor then "confirm" else "idle"
						end, {
							idle = IconButton {
								icon = "close",
								label = `Delete {actor}`,
								size = "sm",
								on_click = function()
									confirm_delete_actor:set(actor)
								end,
							},
							confirm = ui.row {
								gap = "$space.2",
								Button {
									"Confirm delete",
									tone = "danger",
									size = "sm",
									busy = is_busy,
									on_click = function()
										confirm_delete_actor:set(nil)
										if expanded_actor:peek() == actor then
											expanded_actor:set(nil)
										end
										act({ "hq", "session-delete", props.id, actor }, `Deleted {actor}`)
									end,
								},
								Button {
									"Cancel",
									tone = "ghost",
									size = "sm",
									on_click = function()
										confirm_delete_actor:set(nil)
									end,
								},
							},
						}),
					},
				},
				ui.show(function(): boolean
					return expanded_actor:get() == actor
				end, ui.column {
					w_full = true,
					px = "$space.4",
					pb = "$space.4",
					pt = "$space.2",
					gap = "$space.3",
					TextField {
						value = cookies_in,
						label = "Cookies JSON (merged with existing)",
						placeholder = '{"session_id": "..."}',
						w_full = true,
					},
					TextField {
						value = header_in,
						label = "Header (Key: Value)",
						placeholder = "Authorization: Bearer ...",
						w_full = true,
					},
					ui.row {
						w_full = true,
						items = "center",
						justify = "between",
						gap = "$space.3",
						ui.row {
							gap = "$space.2",
							items = "center",
							Switch {
								value = merge_in,
								label = "Merge with existing credentials",
								on_change = function(on: boolean)
									merge_in:set(on)
								end,
							},
							Text { "Merge with existing credentials", style = "caption", tone = "secondary" },
						},
						ui.row {
							gap = "$space.2",
							items = "center",
							Button {
								"Cancel",
								tone = "secondary",
								size = "sm",
								on_click = function()
									cookies_in:set("")
									header_in:set("")
									expanded_actor:set(nil)
								end,
							},
							Button {
								"Save and verify",
								tone = "primary",
								size = "sm",
								busy = is_busy,
								on_click = function()
									local ck = cookies_in:peek()
									local hd = header_in:peek()
									if not string.match(ck, "%S") and not string.match(hd, "%S") then
										zeron.toast("Enter cookies JSON or a header first")
										return
									end
									-- Pass inline credentials over stdin so secrets never appear in process argv.
									local stdin_json = ui.json.encode({
										cookies_json = if string.match(ck, "%S") then ck else nil,
										header = if string.match(hd, "%S") then hd else nil,
										merge = merge_in:peek(),
									})
									act(
										{ "hq", "session-set", props.id, actor, "--stdin", "--probe" },
										nil,
										{ stdin = stdin_json },
										function(res: any)
											cookies_in:set("")
											header_in:set("")
											expanded_actor:set(nil)
											local pr = res.probe
											if pr and pr.ok then
												zeron.toast(`Saved & verified {actor} (HTTP {pr.status or "ok"})`)
											elseif pr and pr.status then
												zeron.toast(`Saved {actor}, probe returned HTTP {pr.status}`)
											else
												zeron.toast(`Saved {actor} credentials`)
											end
										end
									)
								end,
							},
						},
					},
				}),
			}
		end
		local function sessions_tab(): Node
			return ui.column {
				w_full = true,
				Settings.Each(sessions, session_row, { key = function(s: any): any
					return s.actor or s.actor_profile
				end }),
				ui.show(function(): boolean
					return #sessions:get() == 0
				end, Settings.Group { Settings.Row { label = "No sessions yet", description = "Register actor cookies or bearer tokens with hb session set or hb session import." } }),
			}
		end
		local function expiry_banner(): Node
			return ui.presence(function(): string
				local x = d:get()
				local r = row()
				local is_paused = (x and x.status == "paused") or r.status == "paused"
				local why = (x and x.paused and x.paused ~= "" and x.paused) or (r.paused and r.paused ~= "" and r.paused) or ""
				local exp_actors: { string } = {}
				for _, s in sessions:get() do
					if is_session_expired(s) then
						table.insert(exp_actors, tostring(s.actor or s.actor_profile or ""))
					end
				end
				if #exp_actors == 0 and not (is_paused and string.find(string.lower(why), "session", 1, true) ~= nil) then
					return ""
				end
				return `{if is_paused then "1" else "0"}|{table.concat(exp_actors, ",")}|{why}`
			end, function(key: string): Node
				if key == "" then
					return ui.div {}
				end
				local paused_flag, actors_str, why = string.match(key, "^(%d)|([^|]*)|(.*)$")
				local is_paused = paused_flag == "1"
				local title = if why and why ~= ""
					then `Hunt paused: {why}`
					elseif is_paused then `Hunt paused: {actors_str} session expired`
					else `{actors_str} session expired`
				return Banner {
					tone = "warning",
					title = title,
					body = "Refresh credentials below to resume.",
					action = if is_paused
						then {
							label = "Resume",
							on_click = function()
								act({ "hq", "hunt", props.id }, "Resumed")
							end,
						}
						else nil,
				}
			end, { w_full = true })
		end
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
									act({ "hq", "note", props.id, note:peek() }, "Agents will read it", nil, function()
										note:set("")
									end)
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
					end, Settings.Group { Settings.Row { label = "Nothing yet", description = "What agents find out, and why you dismissed reports, shows here." } }),
				},
			}
		end

		local function split_lines(raw: string): { string }
			local out: { string } = {}
			for line in string.gmatch(raw, "[^\r\n]+") do
				local trimmed = string.match(line, "^%s*(.-)%s*$") or ""
				if trimmed ~= "" then
					table.insert(out, trimmed)
				end
			end
			return out
		end

		local function save_settings()
			if busy:peek() then
				return
			end
			local args: { string } = { "hq", "edit", props.id }
			local x = d:peek()
			local urls = split_lines(urls_text:peek())
			if x and x.surface == "web" and #urls == 0 then
				zeron.toast("Web targets need at least one in-scope URL")
				return
			end
			for _, u in urls do
				table.insert(args, "--url")
				table.insert(args, u)
			end
			local excludes = split_lines(excludes_text:peek())
			if #excludes == 0 then
				table.insert(args, "--clear-excludes")
			else
				for _, e in excludes do
					table.insert(args, "--exclude")
					table.insert(args, e)
				end
			end
			local hdrs = split_lines(headers_text:peek())
			if #hdrs == 0 then
				table.insert(args, "--clear-headers")
			else
				for _, h in hdrs do
					table.insert(args, "-H")
					table.insert(args, h)
				end
			end
			local rps = string.match(max_rps_text:peek(), "^%s*(.-)%s*$") or ""
			if rps ~= "" then
				table.insert(args, "--max-rps")
				table.insert(args, rps)
			end
			table.insert(args, "--policy-text")
			table.insert(args, policy_text:peek())
			busy:set(true)
			hb(args, function(data: any, why: string?)
				busy:set(false)
				if data then
					settings_synced:set(false)
					zeron.toast("Target settings saved")
					load()
					props.changed()
				else
					zeron.toast(why or "Couldn't save settings")
				end
			end)
		end

		local function delete_target_now()
			if busy:peek() then
				return
			end
			busy:set(true)
			hb({ "hq", "delete", props.id }, function(data: any, why: string?)
				busy:set(false)
				if data then
					confirm_delete:set(false)
					zeron.toast("Target deleted")
					props.changed()
					props.back()
				else
					zeron.toast(why or "Couldn't delete target")
				end
			end)
		end

		local function settings_tab(): Node
			return ui.column {
				w_full = true,
				gap = "$space.6",
				Settings.Section {
					title = "Scope & rate limits",
					description = "Changes apply live to any running web proxy within 2 seconds.",
					Settings.Group {
						Settings.Row {
							label = "In-scope URLs",
							description = "One base URL or domain per line",
							stacked = true,
							control = TextArea { value = urls_text, placeholder = "https://app.example.com", rows = 3, w_full = true },
						},
						Settings.Row {
							label = "Excluded hosts or paths",
							description = "One out-of-scope pattern per line",
							stacked = true,
							control = TextArea { value = excludes_text, placeholder = "https://app.example.com/logout", rows = 2, w_full = true },
						},
						Settings.Row {
							label = "Required safe-harbor headers",
							description = "One 'Header: Value' pair per line",
							stacked = true,
							control = TextArea { value = headers_text, placeholder = "X-Bug-Bounty: researcher", rows = 2, w_full = true },
						},
						Settings.Row {
							label = "Max RPS",
							description = "Per-host rate ceiling (0.05 to 10.0)",
							control = TextField { value = max_rps_text, placeholder = "0.8", w = 100 },
						},
						Settings.Row {
							label = "Policy text",
							description = "Program rules checked for AI/automation restrictions",
							stacked = true,
							control = TextArea { value = policy_text, placeholder = "Program scope and rules", rows = 3, w_full = true },
						},
						Settings.Row {
							label = "Save configuration",
							description = "Updates scope hash and hot-reloads the web proxy",
							control = Button {
								"Save changes",
								id = "hackbot-hq-target-save",
								tone = "primary",
								size = "sm",
								busy = is_busy,
								on_click = save_settings,
							},
						},
					},
				},
				Settings.Section {
					title = "Lifecycle",
					Settings.Group {
						Settings.Row {
							label = function(): string
								local x = d:get()
								return if x and x.status == "archived" then "Unarchive target" else "Archive target"
							end,
							description = function(): string
								local x = d:get()
								return if x and x.status == "archived"
									then "Restore this target to the active Targets list"
									else "Stop hunting, close any active proxy, and hide from the default target list"
							end,
							control = ui.switch(function(): string
								local x = d:get()
								return if x and x.status == "archived" then "archived" else "active"
							end, {
								archived = Button {
									"Unarchive",
									id = "hackbot-hq-target-unarchive",
									tone = "secondary",
									size = "sm",
									busy = is_busy,
									on_click = function()
										act({ "hq", "unarchive", props.id }, "Target restored")
									end,
								},
								active = Button {
									"Archive",
									id = "hackbot-hq-target-archive",
									tone = "secondary",
									size = "sm",
									busy = is_busy,
									on_click = function()
										act({ "hq", "archive", props.id }, "Target archived")
									end,
								},
							}),
						},
						Settings.Row {
							label = "Delete target",
							description = "Permanently removes this target and all candidates, verdicts, sessions, and observations",
							control = ui.switch(function(): string
								return if confirm_delete:get() then "confirm" else "idle"
							end, {
								idle = Button {
									"Delete",
									id = "hackbot-hq-target-delete",
									tone = "secondary",
									size = "sm",
									busy = is_busy,
									on_click = function()
										confirm_delete:set(true)
									end,
								},
								confirm = ui.row {
									gap = "$space.2",
									Button {
										"Confirm delete",
										id = "hackbot-hq-target-delete-confirm",
										tone = "danger",
										size = "sm",
										busy = is_busy,
										on_click = delete_target_now,
									},
									Button {
										"Cancel",
										tone = "ghost",
										size = "sm",
										on_click = function()
											confirm_delete:set(false)
										end,
									},
								},
							}),
						},
					},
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
							local x = d:get()
							local st = if x then x.status else r.status
							local hunting = if x and x.hunting ~= nil then x.hunting else r.hunting
							local hq_paused = if x then x.hq_paused == true else false
							local state = if r.paused and r.paused ~= ""
								then r.paused
								elseif st == "done" then "finished"
								elseif not hunting then "Resting"
								elseif hq_paused then "HQ paused"
								else st or ""
							local parts: { string } = {}
							if type(r.about) == "string" and r.about ~= "" then
								table.insert(parts, r.about)
							end
							local vlabel = if x and type(x.web_variant_label) == "string" and x.web_variant_label ~= ""
								then x.web_variant_label
								elseif type(r.web_variant_label) == "string" and r.web_variant_label ~= "" then r.web_variant_label
								else nil
							if vlabel then
								table.insert(parts, vlabel)
							end
							if state ~= "" then
								table.insert(parts, state)
							end
							return P.join(parts)
						end),
					},
					Button {
						"Export reports",
						id = "hackbot-hq-target-export",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							exporting:set(not exporting:peek())
						end,
					},
					ui.switch(function(): string
						local r = row()
						local x = d:get()
						local st = if x then x.status else r.status
						if st == "archived" then
							return "archived"
						end
						if st == "paused" then
							return "paused"
						end
						local hunting = if x and x.hunting ~= nil then x.hunting else r.hunting
						return if hunting then "on" else "off"
					end, {
						archived = Button {
							"Unarchive",
							id = "hackbot-hq-target-header-unarchive",
							tone = "secondary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "unarchive", props.id }, "Target restored")
							end,
						},
						paused = Button {
							"Resume",
							id = "hackbot-hq-target-resume",
							tone = "primary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "hunt", props.id }, "Resumed")
							end,
						},
						on = Button {
							"Rest",
							id = "hackbot-hq-target-rest",
							tone = "secondary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "rest", props.id }, "Nothing new starts here")
							end,
						},
						off = Button {
							id = "hackbot-hq-target-start",
							if row().status == "done" then "Run again" else "Start",
							tone = "secondary",
							size = "sm",
							busy = is_busy,
							on_click = function()
								act({ "hq", "hunt", props.id }, function(res: any): string
									return if res.resumed then "Hunting started. HQ resumed." else "Hunting started."
								end)
							end,
						},
					}),
				},
				expiry_banner(),
				ui.show(function(): boolean
					return exporting:get()
				end, ui.row {
					w_full = true,
					gap = "$space.2",
					items = "center",
					flex_wrap = true,
					P.caption("Export target reports as"),
					Button {
						"SARIF",
						id = "hackbot-hq-target-export-sarif",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							export_target("sarif", "SARIF")
						end,
					},
					Button {
						"JSONL",
						id = "hackbot-hq-target-export-jsonl",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							export_target("jsonl", "JSONL")
						end,
					},
					Button {
						"HTML",
						id = "hackbot-hq-target-export-html",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							export_target("html", "HTML")
						end,
					},
					Button {
						"Markdown",
						id = "hackbot-hq-target-export-markdown",
						tone = "secondary",
						size = "sm",
						busy = is_busy,
						on_click = function()
							export_target("markdown", "Markdown")
						end,
					},
				}),
				ui.column {
					w_full = true,
					gap = "$space.2",
					P.Strip {
						items = function(): { any }
							return P.queue_items(row().queue)
						end,
						over = over,
						h = 10,
						only = function(): string?
							return only:get()
						end,
						on_pick = function()
							tab:set("candidates")
						end,
						quiet = true,
					},
					ui.column { w_full = true, min_h = "$font.line.sm", legend() },
				},
			},
			Settings.Section { title = "Scout", scout() },
			ui.column {
				w_full = true,
				gap = "$space.4",
				Tabs {
					value = tab,
					options = {
						{ value = "candidates", label = "Candidates", count = function(): number
							return #(d:get() or { candidates = {} }).candidates
						end },
						{ value = "agents", label = "Agents", count = function(): number
							return #agents:get()
						end },
						{ value = "learned", label = "Learned", count = function(): number
							return #notes:get() + #learned:get()
						end },
						{ value = "sessions", label = "Sessions", count = function(): number
							return #sessions:get()
						end },
						{ value = "settings", label = "Settings" },
					},
					rule = true,
				},
				P.stale_banner(function(): boolean
					return d:get() ~= nil
				end, function(): string?
					return err:get()
				end, load),
				ui.presence(function(): string
					return if d:get() == nil then (if err:get() then "failed" else "loading") else tab:get()
				end, function(kind: string): Node
					if kind == "loading" then
						return ui.column { w_full = true, py = "$space.7", items = "center", label = "Candidates", status.Spinner { size = 16 } }
					elseif kind == "failed" then
						return EmptyState { icon = "danger-triangle", title = "Can't read this target", body = err:peek() or "", size = "sm", action = { label = "Try again", on_click = load } }
					elseif kind == "sessions" then
						return sessions_tab()
					elseif kind == "settings" then
						return settings_tab()
					elseif kind == "learned" then
						return learned_tab()
					elseif kind == "agents" then
						return ui.column {
							w_full = true,
							Settings.Each(agents, agent, { key = function(a: any): any
								return a.run_id
							end }),
							ui.show(function(): boolean
								return #agents:get() == 0
							end, Settings.Group { Settings.Row { label = "No agents yet", description = "The scout starts when you press Start." } }),
						}
					end
					return ui.column {
						w_full = true,
						gap = "$space.3",
						filter_bar(),
						bulk_bar(),
						Settings.Each(candidates, candidate, { key = function(c: any): any
							return c.id
						end }),
						ui.show(function(): boolean
							return #candidates:get() == 0
						end, Settings.Group { Settings.Row { label = function(): string
							return if only:get() or sev_filter:get() or (query:get() or "") ~= "" then "None like that" else "No candidates yet"
						end, description = "The scout lists what looks wrong as it reads." } }),
					}
				end, { w_full = true }),
			}
		)
	end)
end
