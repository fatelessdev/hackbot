--!strict
-- The small pieces every Hackbot HQ view draws with: its words, the strip
-- (one segment a candidate), the page's column, its rows. On Zeron's
-- design system throughout; every value is a token.

local Text = require("@ds/text")
local Banner = require("@ds/banner").Banner
local Icon = require("@ds/icon")
local Settings = require("@ds/settings")
local status = require("@ds/status")

local M = {}

-- Three hues, and greys: working, needs you, stuck.
M.YOU, M.STUCK, M.WORKING = "$zeron.tone.info.ink", "$zeron.tone.warning.ink", "$zeron.switch.on"

M.SEVERITY = { low = "Low", medium = "Medium", high = "High", critical = "Critical" } :: { [string]: string }
function M.severity_tone(sev: string): string
	if sev == "critical" or sev == "high" then
		return "danger"
	elseif sev == "medium" then
		return "warning"
	end
	return "neutral"
end
-- A candidate's status in words, in the order its legend lists them.
M.STATES = {
	{ key = "reported", one = "reported" },
	{ key = "held", one = "held" },
	{ key = "tiebreak", one = "with agent 4" },
	{ key = "checking", one = "with agent 3" },
	{ key = "proving", one = "with agent 2" },
	{ key = "queued", one = "waiting" },
	{ key = "unproved", one = "unproved" },
	{ key = "closed", one = "dropped" },
}

-- A target's queue counts as strip segments, in the legend's order, and in
-- words: "5 candidates · 1 reported · 3 dropped".
function M.queue_items(queue: any): { any }
	local out: { any } = {}
	for _, st in M.STATES do
		for i = 1, (queue or {})[st.key] or 0 do
			table.insert(out, { id = `{st.key}{i}`, state = st.key })
		end
	end
	return out
end

function M.queue_words(queue: any): string
	local total, out = 0, {} :: { string }
	for _, st in M.STATES do
		local n = (queue or {})[st.key] or 0
		total += n
		if n > 0 then
			table.insert(out, `{n} {st.one}`)
		end
	end
	if total == 0 then
		return "No candidates yet"
	end
	table.insert(out, 1, M.count(total, "candidate"))
	return M.join(out)
end

function M.state_words(key: string): string
	for _, s in M.STATES do
		if s.key == key then
			return s.one
		end
	end
	return key
end

-- "now", "4m", "2h", "3d".
function M.ago(seconds: any): string
	local s = tonumber(seconds)
	if s == nil then
		return ""
	elseif s < 60 then
		return "now"
	elseif s < 3600 then
		return `{s // 60}m`
	elseif s < 86400 then
		return `{s // 3600}h`
	end
	return `{s // 86400}d`
end

function M.count(n: number, one: string, many: string?): string
	return `{n} {if n == 1 then one else many or one .. "s"}`
end

function M.join(list: { string }): string
	return table.concat(list, " · ")
end

function M.caption(t: any, tone: any?): Node
	return Text { t, style = "caption", tone = tone or "tertiary", truncate = true, min_w = 0 }
end

function M.ring(size: number?): Node
	return status.StatusIcon { kind = "working", size = size or 14 }
end

function M.glyph(name: any, tone: any?, size: number?): Node
	return ui.div { shrink = 0, color = tone or "$text.tertiary", Icon { name = name, size = size or 14 } }
end

function M.name_text(t: any): Node
	return ui.text { t, text_size = "$font.size.md", line_height = "$font.line.md", weight = "$font.weight.medium", wrap = true, min_w = 0 }
end

-- A segment: violet while an agent has it, blue once reported, amber while
-- held, grey once dropped, hollow when nobody could prove it. `h` is its height.
local function segment(state: string, h: number, dim: () -> boolean, props: { [string]: any }): Node
	local hollow = state == "unproved"
	local fill = ({ reported = M.YOU, held = M.STUCK, proving = M.WORKING, checking = M.WORKING, tiebreak = M.WORKING, closed = "$text.disabled", queued = "$zeron.secondary.bg" } :: { [string]: string })[state]
	return ui.column {
		grow = 1,
		basis = 0,
		min_w = 0,
		h = "100%",
		justify = "center",
		cursor = if props.on_click then "pointer" else nil,
		on_hover = props.on_hover,
		on_click = props.on_click,
		opacity = function(): number
			return if dim() then 0.35 elseif state == "queued" then 0.6 else 1
		end,
		ui.div {
			w_full = true,
			h = h,
			rounded = "$radius.sm",
			bg = if hollow then nil else fill,
			border = if hollow then 1 else 0,
			border_color = M.STUCK,
		},
	}
end

-- The strip: `items` (a function) gives `{ id, name, state }`s. Hovered, a
-- segment names itself in the line under it, which is always there (nothing
-- moves); `rest` is what that line says otherwise. Keyed by each segment's
-- identity and state: a reading that changes nothing makes nothing again.
M.Strip = ui.component(function(props: { items: () -> { any }, rest: (() -> string)?, over: State<any>?, h: number?, only: (() -> string?)?, on_pick: ((id: string) -> ())?, quiet: boolean? }): Node
	local mine = ui.use_state(nil :: any)
	local over = props.over or mine
	local h = props.h or 6
	local list = ui.computed(props.items)
	return ui.column {
		w_full = true,
		gap = "$zeron.space.tight",
		ui.row {
			w_full = true,
			h = h * 2,
			gap = "$zeron.space.hair",
			items = "center",
			ui.each(list, function(item: any): Node
				return segment(item.state, h, function(): boolean
					local f = if props.only then props.only() else nil
					return f ~= nil and f ~= item.state
				end, {
					on_hover = if item.name
						then function(inside: boolean)
							if inside then
								over:set(item)
							elseif over:peek() == item then
								over:set(nil)
							end
						end
						else nil,
					on_click = if props.on_pick and item.id
						then function()
							(props.on_pick :: any)(item.id)
						end
						else nil,
				})
			end, {
				key = function(item: any): any
					return `{item.id}|{item.state}`
				end,
				direction = "row",
				w_full = true,
				h_full = true,
				gap = "$zeron.space.hair",
			}),
		},
		if props.quiet then nil else M.caption(function(): string
			local o = over:get()
			return if o then `{o.name} · {M.state_words(o.state)}` elseif props.rest then props.rest() else ""
		end),
	}
end)

-- The page's column: scrolling, at a reading width, its gutter tightening
-- in a narrow pane; its width kept in `width`.
function M.page(width: State<number>, ...: Node): Node
	local function gutter(): string
		return if width:get() < 640 then "$space.4" else "$space.6"
	end
	return ui.column {
		w_full = true,
		h_full = true,
		on_resize = function(sz: any)
			local v = if type(sz) == "table" then (sz.w or sz.width) else sz
			if type(v) == "number" and v > 0 and math.floor(v) ~= width:peek() then
				width:set(math.floor(v))
			end
		end,
		ui.scroll {
			w_full = true,
			h_full = true,
			fade = { 16, 16 },
			fade_overflow = true,
			ui.column {
				w_full = true,
				items = "center",
				px = gutter,
				pt = gutter,
				pb = "$space.6",
				ui.column { w_full = true, max_w = ui.raw(860, "a reading column"), gap = "$space.6", ... },
			},
		},
	}
end

-- Words that can be pressed: no box of their own.
function M.link(props: { id: string?, label: string, on_click: () -> (), [number]: Node }): Node
	local p: { [any]: any } = {
		id = props.id,
		role = "button",
		label = props.label,
		focusable = true,
		self = "start",
		shrink = 0,
		gap = "$zeron.space.tight",
		items = "center",
		cursor = "pointer",
		color = "$text.tertiary",
		hover = { color = "$text.secondary" },
		focus = { outline = 1, outline_offset = 2, outline_color = "$focus.ring" },
		on_click = props.on_click,
	}
	for i, c in ipairs(props :: any) do
		p[i] = c
	end
	return ui.row(p)
end

-- A line of what happened.
function M.event(e: any, open: (() -> ())?): Node
	return ui.row {
		w_full = true,
		gap = "$space.3",
		items = "center",
		h = 28,
		px = Settings.inset(),
		rounded = "$radius.md",
		hover = if open then { bg = "$hover" } else nil,
		cursor = if open then "pointer" else nil,
		on_click = open,
		if e.icon == "working" then M.ring() else M.glyph(e.icon),
		Text { e.title, style = "caption", truncate = true, min_w = 0, shrink = 0 },
		Text { e.under or "", style = "caption", tone = "tertiary", truncate = true, grow = 1, min_w = 0 },
		M.caption(M.ago(e.at)),
	}
end

-- Shown above already-loaded data when a background refresh fails.
function M.stale_banner(has_data: () -> boolean, get_err: () -> string?, retry: () -> ()): Node
	return ui.presence(function(): string
		if has_data() and get_err() ~= nil then
			return get_err() or ""
		end
		return ""
	end, function(why: string): Node
		if why == "" then
			return ui.div {}
		end
		return ui.div {
			w_full = true,
			px = "$space.4",
			pt = "$space.3",
			Banner {
				tone = "warning",
				title = "Showing last reading — refresh failed",
				body = why,
				action = { label = "Try again", on_click = retry },
			},
		}
	end, { w_full = true })
end

-- What opens under a thing to take some words: a box, Send and Cancel.
M.Ask = ui.component(function(props: { open: State<boolean>, placeholder: string, send: string, busy: () -> boolean, on_send: (text: string, clear: () -> ()) -> () }): Node
	local TextArea = require("@ds/text_area")
	local Button = require("@ds/button")
	local text = ui.use_state("")
	return ui.show(function(): boolean
		return props.open:get()
	end, ui.column {
		w_full = true,
		gap = "$space.2",
		TextArea { value = text, placeholder = props.placeholder, rows = 2, w_full = true },
		ui.row {
			gap = "$space.2",
			Button {
				props.send,
				tone = "secondary",
				size = "sm",
				busy = props.busy,
				on_click = function()
					if string.match(text:peek(), "%S") then
						props.on_send(text:peek(), function()
							text:set("")
						end)
					end
				end,
			},
			Button {
				"Cancel",
				tone = "ghost",
				size = "sm",
				on_click = function()
					props.open:set(false)
				end,
			},
		},
	})
end)

return M
