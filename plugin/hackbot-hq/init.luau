--!strict
-- Hackbot HQ: lean UI-only Mission Control page. Reads `hb status --json` and
-- dispatches Brake 3 claim actions through `hb claim <action>`; holds nothing
-- but the last answer. Built once: rows follow their state (zgx rule 3).

local zeron = require("./zeron")("hackbot-hq")
local Badge = require("@ds/badge")
local Button = require("@ds/button")
local banner = require("@ds/banner")
local progress = require("@ds/progress")

local XS = "$font.size.xs"
-- Claims an operator can no longer act on, and the tone a human status wears.
local SETTLED = { approved = true, auto_submitted_neon = true, dismissed = true }
local HUMAN_TONE = { auto_submitted_neon = "success", approved = "success", captcha_paused = "warning", held = "warning", dismissed = "danger" }

local function tone_for_claim(c: any): any
	if HUMAN_TONE[c.human_status] then
		return HUMAN_TONE[c.human_status]
	elseif c.falsifier_verdict == "reject" or c.mech_gate_status == "fail" then
		return "danger"
	end
	return if c.falsifier_verdict == "stage" and c.mech_gate_status == "pass" then "info" else "neutral"
end
local function strikes(r: any): number return tonumber(r.loop_strike_count) or 0 end
local function budget_used(t: any): number
	local budget = tonumber(t.budget_reqs) or 0
	return if budget > 0 then math.clamp((tonumber(t.spent_reqs) or 0) / budget, 0, 1) else 0
end

-- hb prints one JSON object on stdout even when it fails (exit 1 with {"ok": false, "error": …}).
local function decode(res: any): (any, string?)
	local ok, data = pcall(ui.json.decode, res.stdout or "")
	if ok and type(data) == "table" then
		return (if data.ok then data else nil), (if data.ok then nil else tostring(data.error or "hb reported an error"))
	end
	local said = if res.stderr and res.stderr ~= "" then res.stderr else res.stdout
	return nil, if said and said ~= "" then said else `hb exited with status {res.status}`
end

local function note(text: string): Node return ui.text { text, text_size = XS, color = "$text.secondary" } end
local function spread(...: any): Node return ui.row { w_full = true, justify = "between", items = "center", gap = "$space.2", ... } end
local function card(title: string, empty: () -> boolean, empty_text: string, rows: Node): Node
	return ui.column { w_full = true, p = "$space.3", gap = "$space.2", rounded = "$radius.md", border = 1, border_color = "$border.subtle", bg = "$surface.raised",
		ui.text { title, weight = "$font.weight.semibold", text_size = "$font.size.sm", color = "$text.primary" },
		ui.show(empty, note(empty_text)),
		rows,
	}
end

local MissionControl = ui.component(function(_props: { page: any }): Node
	local status = ui.use_state(nil :: any)
	local err = ui.use_state(nil :: string?)
	local busy = ui.use_state(false)
	local acting = ui.use_state(nil :: string?)

	-- One hb call: `done` gets its answer, or nil with the reason left in `err`.
	local function hb(args: { string }, timeout: number, done: (any) -> ())
		zeron.run("hb", args, { timeout = timeout }):after(function(res: any)
			local data, why = decode(res)
			err:set(why)
			done(data)
		end, function(why: any)
			err:set(tostring(why))
			done(nil)
		end)
	end

	local function refresh()
		if busy:peek() then return end
		busy:set(true)
		hb({ "status", "--json" }, 15, function(data: any)
			busy:set(false)
			if data then status:set(data) end
		end)
	end
	local function act(action: string, claim_id: string)
		if acting:peek() then return end
		acting:set(`{claim_id}|{action}`)
		hb({ "claim", action, claim_id }, 30, function(data: any)
			acting:set(nil)
			if data then zeron.toast(`{claim_id}: {action}`); refresh() end
		end)
	end

	-- Timers made in an effect belong to it; `hb status` has no event to wait on.
	ui.effect(function()
		ui.after(0, refresh)
		zeron.every(30, refresh)
	end)

	local function list(field: string): any
		return ui.computed(function(): { any }
			local s = status:get()
			return if s and type(s[field]) == "table" then s[field] else {}
		end)
	end
	local targets, runs, claims = list("targets"), list("active_runs"), list("claims")
	local function frozen(): string
		local s, out = status:get(), {}
		for host, rem in (if s and type(s.frozen_hosts) == "table" then s.frozen_hosts else {}) do
			table.insert(out, `{host} ({math.ceil(tonumber(rem) or 0)}s)`)
		end
		return table.concat(out, ", ")
	end
	local function target_row(_t: any, _i: number, row: any): Node
		return ui.column { w_full = true, gap = "$space.1",
			spread(
				ui.text { function(): string local t = row:get() return `{t.target_id} · {t.surface_type} ({t.freshness_tier})` end, text_size = XS },
				ui.row { gap = "$space.1",
					Badge.Badge { function(): string return tostring(row:get().campaign_mode) end, tone = "neutral" },
					Badge.Badge { function(): string local t = row:get() return `{t.exec_mode} · {t.spent_reqs}/{t.budget_reqs} reqs` end, tone = "info", tabular = true },
				}
			),
			progress.ProgressBar { value = function(): number return budget_used(row:get()) end, size = "thin", w_full = true, tone = function(): any
				local f = budget_used(row:get())
				return if f >= 0.95 then "danger" elseif f >= 0.8 then "warning" else "accent"
			end },
		}
	end

	-- Run and claim rows are keyed with what sets their tones and actions, so only a row whose standing changed is made again.
	local function run_row(r: any, _i: number, row: any): Node
		local chat = if type(r.chat_id) == "string" and r.chat_id ~= "" then r.chat_id else nil
		return spread(
			ui.text { function(): string local v = row:get() return `{v.task_kind} · {v.model_id} · script={v.script_mode} · strikes={strikes(v)}` end, text_size = XS },
			ui.row { gap = "$space.1", items = "center",
				Badge.Badge { tostring(r.status), tone = if strikes(r) > 0 then "warning" else "success", dot = true },
				if chat then Button { "Open", tone = "secondary", size = "xs", on_click = function() zeron.open({ session = chat }) end } else nil,
			}
		)
	end
	local function claim_row(c: any, _i: number, row: any): Node
		local id = tostring(c.claim_id)
		local function button(label: string, action: string, tone: any): Node
			return Button { label, tone = tone, size = "sm", on_click = function() act(action, id) end,
				busy = function(): boolean return acting:get() == `{id}|{action}` end }
		end
		return ui.column { w_full = true, gap = "$space.2",
			spread(
				ui.text { function(): string local v = row:get() return `{v.claim_id} · {v.cwe} · {v.severity_est} (by {v.authored_by})` end, text_size = XS, weight = "$font.weight.medium" },
				Badge.Badge { `gate1={c.mech_gate_status} · brake2={c.falsifier_verdict} · {c.human_status}`, tone = tone_for_claim(c) }
			),
			if SETTLED[c.human_status] then nil else ui.row { gap = "$space.2",
				button("Approve", "approve", "primary"), button("Stage Draft", "stage-draft", "secondary"),
				button("Hold", "hold", "secondary"), button("Dismiss", "dismiss", "ghost") },
		}
	end
	local function failed(title: string): Node
		return banner.Callout { tone = "danger", title = title, body = function(): string return err:get() or "" end,
			action = { label = "Retry", on_click = refresh } }
	end

	local function ready(): Node
		return ui.column { w_full = true, gap = "$space.3",
			ui.show(function(): boolean return err:get() ~= nil end, failed("Last hb call failed")),
			ui.show(function(): boolean return frozen() ~= "" end, banner.Callout { tone = "warning", title = "WAF cooldown", body = frozen }),
			card("Targets & Budget", function(): boolean return #targets:get() == 0 end, "No queued or active targets.",
				ui.each(targets, target_row, { key = function(t: any): string return tostring(t.target_id) end, w_full = true, gap = "$space.3" })),
			card("Active Lanes (fast_pass / conveyor / deep_swarm)", function(): boolean return #runs:get() == 0 end, "No active lane runs.",
				ui.each(runs, run_row, { key = function(r: any): string return `{r.run_id}|{r.status}|{strikes(r) > 0}|{r.chat_id}` end, w_full = true, gap = "$space.2" })),
			card("Claims & Brake 3 Review Queue", function(): boolean return #claims:get() == 0 end, "No claims awaiting triage.",
				ui.each(claims, claim_row, { key = function(c: any): string return `{c.claim_id}|{c.human_status}|{tone_for_claim(c)}` end, w_full = true, gap = "$space.3" })),
		}
	end
	local function summary(): string
		local s = status:get() or {}
		return `bootstrap={s.bootstrap_vdps_cleared}/3 · deep_swarm={s.deep_swarm_max} · vpn={tostring(s.vpn_mode)}`
	end
	return ui.scroll { w_full = true, h_full = true,
		ui.column { w_full = true, items = "center", p = "$space.6",
			ui.column { w_full = true, max_w = ui.raw(960, "the builtin pages' reading width"), gap = "$space.4",
				spread(
					ui.row { gap = "$space.2", items = "center",
						ui.text { "Hackbot HQ", text_size = "$font.size.lg", weight = "$font.weight.semibold" },
						ui.show(function(): boolean return status:get() ~= nil end, Badge.Badge { summary, tone = "accent" }),
					},
					Button { "Refresh", tone = "secondary", size = "sm", busy = busy, on_click = refresh }
				),
				-- Keyed by which kind shows, never by the data (zgx rule 3).
				ui.presence(function(): string
					return if status:get() ~= nil then "ready" elseif err:get() ~= nil then "failed" else "loading"
				end, function(kind: string): Node
					if kind == "loading" then return note("Reading hb status…") end
					return if kind == "failed" then failed("Can't read hb status") else ready()
				end, { w_full = true }),
			},
		},
	}
end)

zeron.page { id = "hackbot-hq", title = "Hackbot HQ", icon = "shield", build = function(page: any): Node
	return MissionControl { page = page }
end }
