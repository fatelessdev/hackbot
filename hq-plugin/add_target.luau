--!strict
-- Add target: pick a live bounty program from the synced catalog, enter a
-- custom web target, or point Hackbot at a local source folder.

local Text = require("@ds/text")
local Badge = require("@ds/badge").Badge
local Banner = require("@ds/banner").Banner
local Breadcrumbs = require("@ds/layout").Breadcrumbs
local Button = require("@ds/button")
local EmptyState = require("@ds/empty_state")
local Settings = require("@ds/settings")
local Switch = require("@ds/switch")
local Tabs = require("@ds/tabs")
local TextArea = require("@ds/text_area")
local TextField = require("@ds/text_field")
local status = require("@ds/status")

local PLATFORMS = {
	{ value = "all", label = "All platforms" },
	{ value = "yeswehack", label = "YesWeHack" },
	{ value = "hackerone", label = "HackerOne" },
	{ value = "intigriti", label = "Intigriti" },
	{ value = "bugcrowd", label = "Bugcrowd" },
}

local MANUAL_PLATFORMS = {
	{ value = "yeswehack", label = "YesWeHack" },
	{ value = "hackerone", label = "HackerOne" },
	{ value = "intigriti", label = "Intigriti" },
	{ value = "bugcrowd", label = "Bugcrowd" },
	{ value = "other", label = "Other" },
}

local CAMPAIGN_MODES = {
	{ value = "bounty", label = "Bounty" },
	{ value = "vdp", label = "VDP" },
}

local IMPORT_FORMATS = {
	{ value = "auto", label = "Auto" },
	{ value = "openapi", label = "OpenAPI" },
	{ value = "postman", label = "Postman" },
	{ value = "har", label = "HAR" },
	{ value = "graphql", label = "GraphQL" },
	{ value = "burp", label = "Burp" },
	{ value = "urls", label = "URLs" },
}

local function trim(s: string): string
	return (string.gsub(s, "^%s*(.-)%s*$", "%1"))
end

local function split_lines(s: string): { string }
	local out: { string } = {}
	for line in string.gmatch(s .. "\n", "([^\r\n]*)\r?\n") do
		local cleaned = trim(line)
		if cleaned ~= "" then
			table.insert(out, cleaned)
		end
	end
	return out
end

local function ai_badge(st: string): Node
	if st == "allowed" then
		return Badge { "AI allowed", tone = "info" }
	elseif st == "restricted" then
		return Badge { "AI restricted", tone = "warning" }
	elseif st == "prohibited" then
		return Badge { "AI prohibited", tone = "danger" }
	end
	return Badge { "AI unknown", tone = "neutral" }
end

return function(zeron: any, hb: any, P: any): any
	return ui.component(function(props: { width: State<number>, back: () -> (), added: (d: any) -> () }): Node
		local tab = ui.use_state("catalog")
		local busy = ui.use_state(nil :: string?)

		-- Bounty catalog state
		local query = ui.use_state("")
		local platform = ui.use_state("all")
		local bounty_only = ui.use_state(false)
		local catalog = ui.use_state(nil :: any)
		local loading = ui.use_state(true)
		local search_err = ui.use_state(nil :: string?)
		local syncing = ui.use_state(false)
		local sync_err = ui.use_state(nil :: string?)
		local catalog_err = ui.use_state(nil :: string?)
		local search_seq = 0

		-- Manual web state
		local m_handle = ui.use_state("")
		local m_platform = ui.use_state("yeswehack")
		local m_urls = ui.use_state("")
		local m_import_files = ui.use_state("")
		local m_import_format = ui.use_state("auto")
		local m_excludes = ui.use_state("")
		local m_headers = ui.use_state("")
		local m_mode = ui.use_state("bounty")
		local m_rps = ui.use_state("0.8")
		local m_policy = ui.use_state("")
		local m_err = ui.use_state(nil :: string?)

		-- Local folder state
		local l_repo = ui.use_state("")
		local l_name = ui.use_state("")
		local l_err = ui.use_state(nil :: string?)

		local function is_busy(key: string): () -> boolean
			return function(): boolean
				return busy:get() == key
			end
		end

		local function run_search()
			search_seq += 1
			local seq = search_seq
			loading:set(true)
			search_err:set(nil)
			local args: { string } = { "intake", "search", "--limit", "25" }
			local q = trim(query:peek())
			if q ~= "" then
				table.insert(args, "--query")
				table.insert(args, q)
			end
			local p = platform:peek()
			if p ~= "all" then
				table.insert(args, "--platform")
				table.insert(args, p)
			end
			if bounty_only:peek() then
				table.insert(args, "--bounty-only")
			end
			hb(args, function(d: any, why: string?)
				if seq ~= search_seq then
					return
				end
				loading:set(false)
				if d then
					catalog:set(d)
					search_err:set(nil)
				else
					search_err:set(why or "Couldn't search the bounty catalog")
				end
			end)
		end

		local function sync_catalog()
			if syncing:peek() then
				return
			end
			syncing:set(true)
			sync_err:set(nil)
			hb({ "intake", "sync" }, function(d: any, why: string?)
				syncing:set(false)
				if d then
					zeron.toast("Bounty catalog synced")
					run_search()
				else
					sync_err:set(why or "Couldn't sync the bounty catalog. Manual web and Local folder still work offline.")
				end
			end)
		end

		-- Debounced catalog search on mount and whenever filters change.
		ui.effect(function()
			local _q = query:get()
			local _p = platform:get()
			local _b = bounty_only:get()
			search_seq += 1
			local seq = search_seq
			ui.after(200, function()
				if seq == search_seq then
					run_search()
				end
			end)
		end)

		local function add_from_catalog(p: any)
			local key = `catalog:{p.platform}:{p.handle}`
			if busy:peek() then
				return
			end
			busy:set(key)
			catalog_err:set(nil)
			hb({ "hq", "add-web", "--from-catalog", tostring(p.handle), "--platform", tostring(p.platform) }, function(d: any, why: string?)
				busy:set(nil)
				if d then
					props.added(d)
				else
					catalog_err:set(why or "Couldn't add that program")
				end
			end)
		end

		local function submit_manual()
			if busy:peek() then
				return
			end
			local handle = trim(m_handle:peek())
			local urls = split_lines(m_urls:peek())
			local import_files = split_lines(m_import_files:peek())
			if handle == "" then
				m_err:set("Enter a target handle.")
				return
			end
			if #urls == 0 and #import_files == 0 then
				m_err:set("Enter at least one in-scope URL or domain, or attach a spec file.")
				return
			end
			local rps_text = trim(m_rps:peek())
			local rps_num = tonumber(rps_text)
			if rps_text ~= "" and (rps_num == nil or rps_num <= 0) then
				m_err:set("Max RPS must be a positive number (for example 0.8).")
				return
			end
			local args: { string } = {
				"hq",
				"add-web",
				"--handle",
				handle,
				"--platform",
				m_platform:peek(),
				"--campaign-mode",
				m_mode:peek(),
			}
			if rps_text ~= "" then
				table.insert(args, "--max-rps")
				table.insert(args, rps_text)
			end
			for _, u in urls do
				table.insert(args, "--url")
				table.insert(args, u)
			end
			if #import_files > 0 then
				for _, spec_path in import_files do
					table.insert(args, "--import-file")
					table.insert(args, spec_path)
				end
				table.insert(args, "--import-format")
				table.insert(args, m_import_format:peek())
			end
			for _, ex in split_lines(m_excludes:peek()) do
				table.insert(args, "--exclude")
				table.insert(args, ex)
			end
			for _, h in split_lines(m_headers:peek()) do
				table.insert(args, "--header")
				table.insert(args, h)
			end
			local policy = trim(m_policy:peek())
			if policy ~= "" then
				table.insert(args, "--policy-text")
				table.insert(args, policy)
			end
			busy:set("manual")
			m_err:set(nil)
			hb(args, function(d: any, why: string?)
				busy:set(nil)
				if d then
					props.added(d)
				else
					m_err:set(why or "Couldn't add web target")
				end
			end)
		end

		local function submit_local()
			if busy:peek() then
				return
			end
			local folder = trim(l_repo:peek())
			if folder == "" then
				l_err:set("Enter a local folder path.")
				return
			end
			local args: { string } = { "hq", "add", folder }
			local nm = trim(l_name:peek())
			if nm ~= "" then
				table.insert(args, "--name")
				table.insert(args, nm)
			end
			busy:set("local")
			l_err:set(nil)
			hb(args, function(d: any, why: string?)
				busy:set(nil)
				if d then
					props.added(d)
				else
					l_err:set(why or "Couldn't add local folder")
				end
			end)
		end

		local function program_row(p: any): Node
			local status_str = tostring(p.anti_ai_status or "unknown")
			local prohibited = status_str == "prohibited"
			local meta: { string } = {
				tostring(p.platform or ""),
				P.count(tonumber(p.in_scope_count) or 0, "in-scope asset"),
			}
			if type(p.in_scope_sample) == "table" and #p.in_scope_sample > 0 then
				local sample: { string } = {}
				for _, asset in p.in_scope_sample do
					table.insert(sample, tostring(asset))
				end
				table.insert(meta, table.concat(sample, ", "))
			end
			local key = `catalog:{p.platform}:{p.handle}`
			local left_nodes: { Node } = {
				ui.row {
					w_full = true,
					items = "center",
					gap = "$space.2",
					flex_wrap = true,
					P.name_text(tostring(p.name or p.handle or "")),
					ai_badge(status_str),
				},
				Text { P.join(meta), literal = true, style = "caption", tone = "tertiary", wrap = true },
			}
			if prohibited then
				table.insert(
					left_nodes,
					Text { "Prohibited by program AI policy — cannot be added.", style = "caption", tone = "secondary", wrap = true }
				)
			elseif status_str == "restricted" or status_str == "unknown" then
				-- Show why, and where to read the policy, before the person adds it.
				local why: { string } = {}
				if type(p.anti_ai_hits) == "table" and #p.anti_ai_hits > 0 then
					local hits: { string } = {}
					for _, h in p.anti_ai_hits do
						table.insert(hits, `"{tostring(h)}"`)
					end
					table.insert(why, `Policy says {table.concat(hits, ", ")}`)
				elseif status_str == "unknown" then
					table.insert(why, "No AI rule found in the policy")
				end
				if type(p.url) == "string" and p.url ~= "" then
					table.insert(why, p.url)
				end
				if #why > 0 then
					table.insert(left_nodes, Text { P.join(why), literal = true, style = "caption", tone = "secondary", wrap = true })
				end
			end
			local action_btn: Node
			if prohibited then
				action_btn = Button {
					"Blocked",
					tone = "ghost",
					size = "sm",
					disabled = true,
				}
			else
				action_btn = Button {
					"Add",
					tone = if status_str == "allowed" then "primary" else "secondary",
					size = "sm",
					busy = is_busy(key),
					on_click = function()
						add_from_catalog(p)
					end,
				}
			end
			return ui.row {
				w_full = true,
				items = "center",
				gap = "$space.3",
				px = "$space.4",
				py = "$space.3",
				opacity = if prohibited then 0.75 else 1,
				ui.column {
					grow = 1,
					basis = 0,
					min_w = 0,
					gap = "$zeron.space.hair",
					table.unpack(left_nodes),
				},
				ui.div { shrink = 0, action_btn },
			}
		end

		local function choice_row(label: string, state: State<string>, options: { { value: string, label: string } }): Node
			local buttons: { Node } = {}
			for _, opt in options do
				table.insert(
					buttons,
					ui.switch(function(): string
						return if state:get() == opt.value then "on" else "off"
					end, {
						on = Button {
							opt.label,
							tone = "secondary",
							size = "sm",
							on_click = function()
								state:set(opt.value)
							end,
						},
						off = Button {
							opt.label,
							tone = "ghost",
							size = "sm",
							on_click = function()
								state:set(opt.value)
							end,
						},
					})
				)
			end
			return ui.column {
				w_full = true,
				gap = "$space.2",
				Text { label, style = "caption", tone = "secondary" },
				ui.row { w_full = true, gap = "$space.2", flex_wrap = true, items = "center", table.unpack(buttons) },
			}
		end

		local function catalog_tab(): Node
			local platform_buttons: { Node } = {}
			for _, opt in PLATFORMS do
				table.insert(
					platform_buttons,
					ui.switch(function(): string
						return if platform:get() == opt.value then "on" else "off"
					end, {
						on = Button {
							opt.label,
							tone = "secondary",
							size = "sm",
							on_click = function()
								platform:set(opt.value)
							end,
						},
						off = Button {
							opt.label,
							tone = "ghost",
							size = "sm",
							on_click = function()
								platform:set(opt.value)
							end,
						},
					})
				)
			end

			return ui.column {
				w_full = true,
				gap = "$space.4",
				ui.presence(function(): string
					local e = sync_err:get()
					return if e then `err:{e}` else ""
				end, function(key: string): Node
					if key == "" then
						return ui.div {}
					end
					return Banner {
						tone = "danger",
						title = "Catalog sync failed",
						body = sync_err:peek() or "",
						action = {
							label = if syncing:get() then "Syncing..." else "Retry",
							on_click = sync_catalog,
						},
					}
				end, { w_full = true }),
				ui.presence(function(): string
					local c = catalog:get()
					if not c or not c.stale then
						return ""
					end
					return `{tostring(c.age_hours or "never")}|{tostring(syncing:get())}`
				end, function(key: string): Node
					if key == "" then
						return ui.div {}
					end
					local c = catalog:peek()
					local age = if c then c.age_hours else nil
					local title = if type(age) == "number"
						then `Catalog is {math.max(1, math.floor(age + 0.5))}h old.`
						else "Catalog has not been synced yet."
					return Banner {
						tone = "warning",
						title = title,
						body = "Sync to refresh scope and AI policies.",
						action = {
							label = if syncing:peek() then "Syncing..." else "Sync catalog",
							on_click = sync_catalog,
						},
					}
				end, { w_full = true }),
				ui.presence(function(): string
					return catalog_err:get() or ""
				end, function(msg: string): Node
					if msg == "" then
						return ui.div {}
					end
					return Banner {
						tone = "danger",
						title = "Couldn't add program",
						body = msg,
						action = {
							label = "Dismiss",
							on_click = function()
								catalog_err:set(nil)
							end,
						},
					}
				end, { w_full = true }),
				ui.column {
					w_full = true,
					gap = "$space.3",
					ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						TextField { value = query, placeholder = "Search programs or domains...", grow = 1, w_full = true },
						Button {
							"Search",
							tone = "secondary",
							size = "sm",
							busy = function(): boolean
								return loading:get()
							end,
							on_click = run_search,
						},
					},
					ui.row {
						w_full = true,
						gap = "$space.3",
						items = "center",
						flex_wrap = true,
						ui.row { grow = 1, min_w = 0, gap = "$space.2", flex_wrap = true, items = "center", table.unpack(platform_buttons) },
						ui.row {
							shrink = 0,
							gap = "$space.2",
							items = "center",
							Switch {
								value = bounty_only,
								label = "Bounty only",
								on_change = function(on: boolean)
									bounty_only:set(on)
								end,
							},
							Text { "Bounty only", style = "caption", tone = "secondary" },
						},
					},
				},
				ui.presence(function(): string
					if search_err:get() then
						return `err:{search_err:get()}`
					end
					local c = catalog:get()
					if loading:get() and c == nil then
						return "loading"
					end
					if c == nil then
						return "empty"
					end
					local keys: { string } = { tostring(c.total or 0), tostring(c.stale) }
					for _, p in c.programs or {} do
						table.insert(keys, `{p.platform}:{p.handle}:{p.anti_ai_status}:{p.in_scope_count}`)
					end
					return table.concat(keys, "|")
				end, function(key: string): Node
					if string.sub(key, 1, 4) == "err:" then
						return Banner {
							tone = "danger",
							title = "Couldn't read the bounty catalog",
							body = search_err:peek() or "",
							action = { label = "Retry", on_click = run_search },
						}
					elseif key == "loading" then
						return ui.column { w_full = true, py = "$space.7", items = "center", label = "Bounty catalog", status.Spinner { size = 16 } }
					end
					local c = catalog:peek()
					local programs = if c and type(c.programs) == "table" then c.programs else {}
					if #programs == 0 then
						local is_stale = c == nil or c.stale == true
						return EmptyState {
							size = "sm",
							icon = "shield-check",
							title = if is_stale and trim(query:peek()) == "" then "No catalog programs yet" else "No matching programs",
							body = if is_stale
								then "Sync the public bounty-targets-data catalog to browse programs, or switch to Manual web or Local folder."
								else "Try a different search term, platform filter, or toggle off Bounty only.",
							action = if is_stale
								then { label = "Sync catalog", on_click = sync_catalog }
								else nil,
						}
					end
					local rows: { Node } = {}
					for _, p in programs do
						table.insert(rows, program_row(p))
					end
					return Settings.Group(rows)
				end, { w_full = true }),
			}
		end

		local function manual_tab(): Node
			return ui.column {
				w_full = true,
				gap = "$space.4",
				ui.presence(function(): string
					return m_err:get() or ""
				end, function(msg: string): Node
					if msg == "" then
						return ui.div {}
					end
					return Banner {
						tone = "danger",
						title = "Couldn't add web target",
						body = msg,
						action = {
							label = "Dismiss",
							on_click = function()
								m_err:set(nil)
							end,
						},
					}
				end, { w_full = true }),
				Settings.Group {
					ui.column {
						w_full = true,
						gap = "$space.4",
						p = "$space.4",
						ui.column {
							w_full = true,
							gap = "$zeron.space.hair",
							P.name_text("Custom web target"),
							Text { "Enter in-scope base URLs/domains and/or attach OpenAPI, Postman, HAR, GraphQL, or Burp spec files. Nothing starts until you press Start.", style = "caption", tone = "tertiary", wrap = true },
						},
						TextField { value = m_handle, placeholder = "acme-staging", label = "Handle", w_full = true },
						choice_row("Platform", m_platform, MANUAL_PLATFORMS),
						ui.column {
							w_full = true,
							gap = "$space.1",
							Text { "In-scope URLs (one per line; optional when spec files are attached)", style = "caption", tone = "secondary", wrap = true },
							TextArea { value = m_urls, placeholder = "https://app.example.com\nhttps://api.example.com", rows = 4, w_full = true },
						},
						ui.column {
							w_full = true,
							gap = "$space.1",
							Text { "API / scope spec files (optional, one local path per line)", style = "caption", tone = "secondary", wrap = true },
							TextArea { value = m_import_files, placeholder = "/path/to/openapi.yaml\n/path/to/collection.postman_collection.json\n/path/to/schema.graphql", rows = 3, w_full = true },
						},
						choice_row("Spec format", m_import_format, IMPORT_FORMATS),
						ui.column {
							w_full = true,
							gap = "$space.1",
							Text { "Excludes (optional, one host or path pattern per line)", style = "caption", tone = "secondary" },
							TextArea { value = m_excludes, placeholder = "admin.example.com\n/billing/*", rows = 2, w_full = true },
						},
						ui.column {
							w_full = true,
							gap = "$space.1",
							Text { "Safe-harbor headers (optional, one Key: Value per line)", style = "caption", tone = "secondary" },
							TextArea { value = m_headers, placeholder = "X-Bug-Bounty: your-handle", rows = 2, w_full = true },
						},
						choice_row("Campaign mode", m_mode, CAMPAIGN_MODES),
						TextField { value = m_rps, placeholder = "0.8", label = "Max RPS (0.05 to 10.0)", w_full = true },
						ui.column {
							w_full = true,
							gap = "$space.1",
							Text { "Policy text (optional, checked for AI restrictions)", style = "caption", tone = "secondary" },
							TextArea { value = m_policy, placeholder = "Paste relevant program rules or AI policy clauses", rows = 3, w_full = true },
						},
						ui.row {
							w_full = true,
							justify = "end",
							gap = "$space.2",
							Button {
								"Cancel",
								tone = "ghost",
								size = "sm",
								on_click = props.back,
							},
							Button {
								"Add target",
								id = "hackbot-hq-add-manual-submit",
								tone = "primary",
								size = "sm",
								busy = is_busy("manual"),
								on_click = submit_manual,
							},
						},
					},
				},
			}
		end

		local function local_tab(): Node
			return ui.column {
				w_full = true,
				gap = "$space.4",
				ui.presence(function(): string
					return l_err:get() or ""
				end, function(msg: string): Node
					if msg == "" then
						return ui.div {}
					end
					return Banner {
						tone = "danger",
						title = "Couldn't add local folder",
						body = msg,
						action = {
							label = "Dismiss",
							on_click = function()
								l_err:set(nil)
							end,
						},
					}
				end, { w_full = true }),
				Settings.Group {
					ui.column {
						w_full = true,
						gap = "$space.4",
						p = "$space.4",
						ui.column {
							w_full = true,
							gap = "$zeron.space.hair",
							P.name_text("Local workspace folder"),
							Text { "A folder with source code you're allowed to test, one repository or several. Nothing starts until you press Start.", style = "caption", tone = "tertiary", wrap = true },
						},
						TextField { value = l_repo, placeholder = "/home/you/code/project", label = "Folder", w_full = true },
						TextField { value = l_name, placeholder = "project", label = "Name", w_full = true },
						ui.row {
							w_full = true,
							justify = "end",
							gap = "$space.2",
							Button {
								"Cancel",
								tone = "ghost",
								size = "sm",
								on_click = props.back,
							},
							Button {
								"Add folder",
								id = "hackbot-hq-add-local-submit",
								tone = "primary",
								size = "sm",
								busy = is_busy("local"),
								on_click = submit_local,
							},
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
				Breadcrumbs { size = "sm", items = { { label = "Hackbot HQ", on_click = props.back }, { label = "Add target" } } },
				ui.column {
					w_full = true,
					gap = "$space.1",
					Text { "Add target", style = "title", heading = 1 },
					Text { "Pick a live bounty program from the catalog, enter custom web URLs, or point at a local folder.", style = "body", tone = "secondary", wrap = true },
				},
				Tabs {
					value = tab,
					options = {
						{ value = "catalog", label = "Bounty catalog" },
						{ value = "manual", label = "Manual web" },
						{ value = "local", label = "Local folder" },
					},
					rule = true,
				},
				ui.presence(function(): string
					return tab:get()
				end, function(kind: string): Node
					if kind == "manual" then
						return manual_tab()
					elseif kind == "local" then
						return local_tab()
					end
					return catalog_tab()
				end, { w_full = true }),
			}
		)
	end)
end
