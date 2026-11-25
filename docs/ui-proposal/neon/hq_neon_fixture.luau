-- Views (hq.view): home, quiet, target, claim, question, engine
ui.theme.strict("warn")
local ds = require("@ds")
ds.setup()

local Text = require("@ds/text")
local FadeText = require("@ds/fade_text")
local BadgeMod = require("@ds/badge")
local Badge = BadgeMod.Badge
local Count = BadgeMod.Count
local Tag = BadgeMod.Tag
local Button = require("@ds/button")
local IconButton = require("@ds/icon_button").IconButton
local Icon = require("@ds/icon")
local Settings = require("@ds/settings")
local Tabs = require("@ds/tabs")
local Segmented = require("@ds/segmented")
local Tile = require("@ds/tile")
local ListRow = require("@ds/list_row").ListRow
local TextField = require("@ds/text_field")
local TextArea = require("@ds/text_area")
local ProgressBar = require("@ds/progress").ProgressBar
local BannerMod = require("@ds/banner")
local Banner = BannerMod.Banner
local Callout = BannerMod.Callout
local layout = require("@ds/layout")
local Stat = require("@ds/stat")
local Switch = require("@ds/switch")
local NumberStepper = require("@ds/stepper")
local Surface = require("@ds/surface")
local status = require("@ds/status")
local material = require("@ds/material")

---------------------------------------------------------------------------
-- State
---------------------------------------------------------------------------

local view = ui.state("hq.view", "home")
local home_tab = ui.state("hq.home_tab", "targets")
local target_tab = ui.state("hq.target_tab", "slices")
local slice_filter = ui.state("hq.slice_filter", "all")
local expanded_slice = ui.state("hq.slice_open", "p2p-auth")
local hovered_home_slice = ui.state("hq.home_hover", {} :: { [string]: number? })
local hovered_target_slice = ui.state("hq.target_hover", nil :: number?)
local bundle_open = ui.state("hq.bundle_open", false)
local reject_open = ui.state("hq.reject_open", false)
local reject_reason = ui.state("hq.reject_reason", "")
local claim_decision = ui.state("hq.claim_decision", nil :: string?)
local question_answer = ui.state("hq.question_answer", "")
local question_sent = ui.state("hq.question_sent", false)
local note_draft = ui.state("hq.note_draft", "")
local notes_list = ui.state("hq.notes", {
	{ id = "n1", text = "Skip rate-limit DoS — out of scope for Arc's program.", added = "2d ago" },
	{ id = "n2", text = "Focus on state transitions after chain reorg and peer reconnect.", added = "14h ago" },
})
local facts_list = ui.state("hq.facts", {
	{ id = "f1", text = "Peer handshake rejects mismatched protocol versions before auth checks run.", source = "Rejected claim #14", tone = "neutral" },
	{ id = "f2", text = "Mempool enforces a 4,096 tx cap globally, not per peer identity.", source = "Quick pass", tone = "info" },
	{ id = "f3", text = "RPC batch handler requires localhost bind; unreachable from public P2P.", source = "Deep pass", tone = "info" },
	{ id = "f4", text = "WAL replay checksums headers with blake3 before touching consensus state.", source = "Deep pass", tone = "info" },
	{ id = "f5", text = "Validator signer keys are zeroized on drop when keystore lock releases.", source = "Swarm", tone = "accent" },
})
local hunting_on = ui.state("hq.hunting", true)
local max_agents = ui.state("hq.max_agents", 5)
local swarm_slots = ui.state("hq.swarm_slots", 1)
local log_mode = ui.state("hq.log_mode", "plain")
local width = ui.state("hq.w", 960)

local function narrow(): boolean
	return width:get() < 680
end

local function gutter(): string
	return if width:get() < 640 then "$space.4" else "$space.6"
end

---------------------------------------------------------------------------
-- Sample Data (grounded strictly in real SQLite + easy-to-add fields)
---------------------------------------------------------------------------

type SliceItem = {
	id: string,
	name: string,
	where: string,
	boundary: string,
	question: string,
	state: string, -- "claimed" | "swarm" | "deep" | "quick" | "stalled" | "dead_end" | "queued"
	quick: { status: string, label: string, tone: string? }?,
	deep: { status: string, label: string, tone: string? }?,
	swarm: { status: string, label: string }?,
	outcome: string,
	outcome_tone: string?,
	run_detail: string,
}

local ARC_SLICES: { SliceItem } = {
	{
		id = "mempool-eviction",
		name = "mempool eviction",
		where = "crates/txpool/src/evict.rs",
		boundary = "P2P TxAnnounce -> pending pool replacement",
		question = "Can a peer evict another user's pending transaction with an old nonce?",
		state = "claimed",
		quick = { status = "eye", label = "Suspicious", tone = "warning" },
		deep = { status = "shield-check", label = "Found it", tone = "success" },
		swarm = nil,
		outcome = "Ready for you",
		outcome_tone = "success",
		run_detail = "Deep pass (DeepSeek V4.1 · 11m) produced claim #19. Sandbox Check passed and GLM-5.3 agreed.",
	},
	{
		id = "validator-keys",
		name = "validator key handling",
		where = "crates/signer/src/init.rs",
		boundary = "Keystore load -> signing loop -> zeroize",
		question = "Can a crashed reload leave double-signing state unlocked across restarts?",
		state = "swarm",
		quick = { status = "check", label = "Clear" },
		deep = { status = "info-circle", label = "Unsure" },
		swarm = { status = "working", label = "3 agents · 14m" },
		outcome = "Swarm active",
		outcome_tone = "accent",
		run_detail = "Escalated after deep pass found an ambiguous lockfile recovery path. Lead + 2 agents investigating in Workstream.",
	},
	{
		id = "consensus-wal",
		name = "consensus WAL replay",
		where = "crates/malachite-app/src/wal.rs",
		boundary = "Crash log -> vote recovery -> height commit",
		question = "Can truncated WAL frames skip equivocation checks on startup?",
		state = "deep",
		quick = { status = "check", label = "Clear" },
		deep = { status = "working", label = "Reading · 6m", tone = "info" },
		swarm = nil,
		outcome = "Deep running",
		outcome_tone = "info",
		run_detail = "DeepSeek V4.1 inspecting frame truncation recovery after Quick pass mapped entry points.",
	},
	{
		id = "p2p-auth",
		name = "peer handshake auth",
		where = "crates/p2p/src/auth.rs",
		boundary = "Noise handshake -> peer session resume",
		question = "Does peer reconnect accept an expired session ticket after key rotation?",
		state = "stalled",
		quick = { status = "eye", label = "Suspicious", tone = "warning" },
		deep = { status = "danger-triangle", label = "Stalled · 24m", tone = "warning" },
		swarm = nil,
		outcome = "Retry 2",
		outcome_tone = "warning",
		run_detail = "No new tool output for 24m (strike 2 of 3). Last line: building harness for noise key rotation test.",
	},
	{
		id = "block-parts",
		name = "block proposal parts",
		where = "crates/node/src/parts.rs",
		boundary = "Gossip part ingestion -> assembly buffer",
		question = "Can out-of-order part indices allocate unbounded assembly buffers?",
		state = "quick",
		quick = { status = "working", label = "Scanning · 2m", tone = "info" },
		deep = { status = "minus", label = "Next" },
		swarm = nil,
		outcome = "Quick running",
		outcome_tone = "neutral",
		run_detail = "Quick pass mapping buffer cap invariants before handing facts to Deep pass.",
	},
	{
		id = "header-sync",
		name = "header checksum sync",
		where = "crates/sync/src/headers.rs",
		boundary = "Peer header batch -> light verification",
		question = "Can forged parent hashes bypass batch verification?",
		state = "dead_end",
		quick = { status = "eye", label = "Suspicious", tone = "warning" },
		deep = { status = "close-circle", label = "Didn't hold" },
		swarm = nil,
		outcome = "Ruled out",
		outcome_tone = "neutral",
		run_detail = "Control test succeeded too; Check rejected the claim and saved the checksum guard as a Fact.",
	},
	{
		id = "rpc-batch",
		name = "JSON-RPC batch limits",
		where = "crates/rpc/src/batch.rs",
		boundary = "HTTP batch -> method dispatch",
		question = "Can nested batch calls bypass per-request compute caps?",
		state = "dead_end",
		quick = { status = "check", label = "Clear" },
		deep = { status = "check", label = "Bounded" },
		swarm = nil,
		outcome = "Ruled out",
		outcome_tone = "neutral",
		run_detail = "Verified hard depth=1 and localhost-only bind; recorded as Fact #3.",
	},
	{
		id = "gossip-fanout",
		name = "gossip peer scoring",
		where = "crates/p2p/src/score.rs",
		boundary = "Score decay -> peer disconnect",
		question = "Can Sybil peers eclipse honest validators via score manipulation?",
		state = "dead_end",
		quick = { status = "check", label = "Clear" },
		deep = { status = "check", label = "Bounded" },
		swarm = nil,
		outcome = "Ruled out",
		outcome_tone = "neutral",
		run_detail = "Outbound anchor slots are pinned independently of gossip score.",
	},
	{
		id = "state-proof",
		name = "merkle state proofs",
		where = "crates/store/src/proof.rs",
		boundary = "Proof decode -> root check",
		question = "Can duplicate branch nodes forge an empty-leaf proof?",
		state = "dead_end",
		quick = { status = "check", label = "Clear" },
		deep = { status = "check", label = "Bounded" },
		swarm = nil,
		outcome = "Ruled out",
		outcome_tone = "neutral",
		run_detail = "Strict canonical bitmask enforced during decode.",
	},
	{
		id = "fee-gas",
		name = "gas refund accounting",
		where = "crates/vm/src/gas.rs",
		boundary = "Revert path -> fee rebate",
		question = "Can nested call reverts double-credit gas refunds?",
		state = "dead_end",
		quick = { status = "check", label = "Clear" },
		deep = { status = "check", label = "Bounded" },
		swarm = nil,
		outcome = "Ruled out",
		outcome_tone = "neutral",
		run_detail = "Checked snapshot rollback; refund counter restores cleanly on revert.",
	},
	{
		id = "precompile-bounds",
		name = "precompile input bounds",
		where = "crates/precompiles/src/pq.rs",
		boundary = "Calldata slice -> signature verify",
		question = "Can malformed signature lengths panic the precompile runner?",
		state = "queued",
		quick = { status = "check", label = "Clear · 3m" },
		deep = { status = "minus", label = "Queued" },
		swarm = nil,
		outcome = "Queued for deep",
		outcome_tone = "neutral",
		run_detail = "Quick pass finished (doesn't close slice); queued for deep pass next.",
	},
	{
		id = "snapshot-import",
		name = "state snapshot import",
		where = "crates/sync/src/snapshot.rs",
		boundary = "Chunk stream -> RocksDB write",
		question = "Can out-of-range chunk offsets overwrite adjacent keys?",
		state = "queued",
		quick = { status = "check", label = "Clear · 2m" },
		deep = { status = "minus", label = "Queued" },
		swarm = nil,
		outcome = "Queued for deep",
		outcome_tone = "neutral",
		run_detail = "Quick pass finished; waiting for a deep pass slot.",
	},
	{
		id = "ipc-socket",
		name = "local admin IPC",
		where = "crates/node/src/ipc.rs",
		boundary = "Unix socket -> operator commands",
		question = "Are filesystem permissions tight enough on the admin socket?",
		state = "queued",
		quick = nil,
		deep = nil,
		swarm = nil,
		outcome = "Not started",
		outcome_tone = "neutral",
		run_detail = "Queued for quick pass.",
	},
	{
		id = "bridge-relay",
		name = "bridge deposit relay",
		where = "crates/bridge/src/relay.rs",
		boundary = "L1 log proof -> mint credit",
		question = "Can reorged deposit logs replay after finality lag?",
		state = "queued",
		quick = nil,
		deep = nil,
		swarm = nil,
		outcome = "Not started",
		outcome_tone = "neutral",
		run_detail = "Queued for quick pass.",
	},
}

type MiniSlice = { name: string, state: string, summary: string }

local LEDGER_SLICES: { MiniSlice } = {
	{ name = "transfer auth", state = "claimed", summary = "transfer auth · Reviewer asked 1 question · Waiting on you" },
	{ name = "webhook sigs", state = "deep", summary = "webhook sigs · Deep pass active (paused on host cooldown)" },
	{ name = "idempotency key", state = "dead_end", summary = "idempotency key · Ruled out (Check caught false lead -> Fact)" },
	{ name = "batch payout", state = "dead_end", summary = "batch payout · Ruled out cleanly after deep pass" },
	{ name = "currency rounding", state = "dead_end", summary = "currency rounding · Ruled out cleanly" },
	{ name = "oauth callback", state = "dead_end", summary = "oauth callback · Ruled out cleanly" },
	{ name = "export csv", state = "quick_done", summary = "export csv · Quick pass done (unclosed) · Queued for deep" },
	{ name = "role invites", state = "quick_done", summary = "role invites · Quick pass done (unclosed) · Queued for deep" },
	{ name = "api key rotation", state = "quick_done", summary = "api key rotation · Quick pass done (unclosed) · Queued for deep" },
	{ name = "ledger lock", state = "queued", summary = "ledger lock · Not started yet" },
	{ name = "refund race", state = "queued", summary = "refund race · Not started yet" },
	{ name = "audit stream", state = "queued", summary = "audit stream · Not started yet" },
}

local LUMEN_SLICES: { MiniSlice } = {
	{ name = "vault withdraw", state = "quick", summary = "vault withdraw · Quick pass scanning (3m)" },
	{ name = "share pricing", state = "quick_done", summary = "share pricing · Quick pass done · Queued for deep" },
	{ name = "oracle stale check", state = "quick_done", summary = "oracle stale check · Quick pass done · Queued for deep" },
	{ name = "flashloan guard", state = "quick_done", summary = "flashloan guard · Quick pass done · Queued for deep" },
	{ name = "fee collector", state = "quick_done", summary = "fee collector · Quick pass done · Queued for deep" },
	{ name = "pause guardian", state = "queued", summary = "pause guardian · Queued" },
	{ name = "upgrade timelock", state = "queued", summary = "upgrade timelock · Queued" },
	{ name = "permit2 nonce", state = "queued", summary = "permit2 nonce · Queued" },
	{ name = "erc4626 rounding", state = "queued", summary = "erc4626 rounding · Queued" },
}

local function arc_mini(): { MiniSlice }
	local out: { MiniSlice } = {}
	for _, s in ARC_SLICES do
		local st = if s.state == "queued" and s.quick ~= nil then "quick_done" else s.state
		table.insert(out, {
			name = s.name,
			state = st,
			summary = `{s.name} · {s.outcome} · {s.where}`,
		})
	end
	return out
end

local AGENTS_DATA = {
	{ id = "a1", target = "arc-node", slice = "validator key handling", pass = "Swarm", model = "Lead + 2 agents", line = "Checking lockfile crash recovery across 2 worktrees", elapsed = "14m", state = "working", tone = "accent" },
	{ id = "a2", target = "arc-node", slice = "consensus WAL replay", pass = "Deep", model = "DeepSeek V4.1", line = "Tracing truncated frame path in malachite-app/wal.rs", elapsed = "6m", state = "working", tone = "info" },
	{ id = "a3", target = "arc-node", slice = "peer handshake auth", pass = "Deep", model = "DeepSeek V4.1", line = "No progress for 24m · strike 2 of 3 (last: building harness)", elapsed = "24m", state = "stalled", tone = "warning" },
	{ id = "a4", target = "arc-node", slice = "block proposal parts", pass = "Quick", model = "DeepSeek V4.1", line = "Mapping gossip assembly buffer caps", elapsed = "2m", state = "working", tone = "neutral" },
	{ id = "a5", target = "lumen-vault", slice = "vault withdraw", pass = "Quick", model = "DeepSeek V4.1", line = "Reading ERC-4626 redeem path and rounding checks", elapsed = "3m", state = "working", tone = "neutral" },
}

local ACTIVITY_DATA = {
	{ kind = "shield-check", tone = "$zeron.tone.success.ink", title = "Review agreed", detail = "arc-node · Stale nonce eviction · GLM-5.3 confirmed — waiting on you", when = "2m", to = "claim" },
	{ kind = "working", tone = nil, title = "Swarm started", detail = "arc-node · validator key handling (lead + 2 agents) after deep pass was unsure", when = "6m", to = "target" },
	{ kind = "chat-round-line", tone = "$zeron.tone.warning.ink", title = "Reviewer asked a question", detail = "ledger-api · GLM-5.3 asked whether auth middleware runs on /transfer", when = "9m", to = "question" },
	{ kind = "danger-triangle", tone = "$zeron.tone.warning.ink", title = "Host cooling down", detail = "api.ledger.dev answered 429 · paused requests for 11m", when = "11m", to = "engine" },
	{ kind = "close-circle", tone = "$text.tertiary", title = "Check stopped a false lead", detail = "arc-node · header checksum sync (control succeeded too) · saved as Fact", when = "21m", to = "target" },
	{ kind = "check", tone = "$text.tertiary", title = "Quick pass finished 4 slices", detail = "lumen-vault · recorded 3 facts, queued for deep pass", when = "48m", to = "home" },
}

local ENGINE_LOGS = {
	{ plain = "01:49  Review agreed on claim #19 (arc-node) — moved to Waiting for you", raw = '{"ts":"01:49:12Z","ev":"review.agreed","claim":"clm_019","model":"glm-5.3-flash"}' },
	{ plain = "01:47  Sandbox Check passed for claim #19 (repro=0, control=1, 2.5s)", raw = '{"ts":"01:47:04Z","ev":"check.passed","claim":"clm_019","repro_exit":0,"ctrl_exit":1}' },
	{ plain = "01:45  Escalated validator key handling to Swarm workstream (slot 1/1)", raw = '{"ts":"01:45:31Z","ev":"swarm.started","target":"arc-node","slice":"validator-keys","agents":3}' },
	{ plain = "01:42  Paused api.ledger.dev for 15m after HTTP 429 response", raw = '{"ts":"01:42:08Z","ev":"host.cooldown","host":"api.ledger.dev","status":429,"ttl_s":900}' },
	{ plain = "01:31  Check rejected header-sync lead (control exited 0) -> wrote Fact #1", raw = '{"ts":"01:31:55Z","ev":"check.rejected","slice":"header-sync","fact_written":true}' },
	{ plain = "01:28  Strike 2 recorded for peer-handshake-auth (silent 20m); waiting on user", raw = '{"ts":"01:28:10Z","ev":"run.strike","slice":"p2p-auth","strikes":2,"max":3}' },
}

---------------------------------------------------------------------------
-- Shared Helpers
---------------------------------------------------------------------------

local function caption(t: any, tone: any?): Node
	return Text { t, style = "caption", tone = tone or "tertiary", truncate = true, min_w = 0 }
end

local function glyph(name: any, tone: string?, size: number?): Node
	return ui.div { shrink = 0, color = tone or "$text.tertiary", Icon { name = name, size = size or 14 } }
end

local function icon_tile(name: any, tone: string?): Node
	local bg = if tone then `$zeron.tone.{tone}.wash` else "$zeron.secondary.bg"
	local fg = if tone then `$zeron.tone.{tone}.ink` else "$text.secondary"
	return ui.row {
		w = 28,
		h = 28,
		shrink = 0,
		items = "center",
		justify = "center",
		rounded = "$radius.lg",
		bg = bg,
		color = fg,
		Icon { name = name, size = 15 },
	}
end

-- Consistent color mapping for the Territory Strip across Home & Target.
local function slice_color(state: string): string
	if state == "claimed" then
		return "$zeron.tone.success.ink"
	elseif state == "swarm" then
		return "$accent"
	elseif state == "deep" then
		return "$zeron.tone.info.ink"
	elseif state == "stalled" then
		return "$zeron.tone.warning.ink"
	elseif state == "quick" then
		return "$text.secondary"
	elseif state == "quick_done" then
		return "$border.strong"
	elseif state == "dead_end" then
		return "$text.disabled"
	end
	return "$border.subtle"
end

-- The signature visual: one discrete rounded micro-segment per slice.
-- Hovering any segment updates a reserved single-line caption below it (zero layout jump).
local function territory_strip(slices: { MiniSlice }, height: number, hovered_idx: () -> number?, on_hover_idx: (number?) -> (), on_pick: ((number) -> ())?): Node
	local segs: { Node } = {}
	for i, s in slices do
		local idx = i
		local color = slice_color(s.state)
		local is_half = s.state == "quick_done"
		table.insert(segs, ui.div {
			grow = 1,
			basis = 0,
			min_w = 0,
			h = height,
			rounded = "$radius.sm",
			bg = if is_half then "$border.subtle" else color,
			border = if is_half then 1 else 0,
			border_color = if is_half then "$border.strong" else "$border.subtle",
			cursor = if on_pick then "pointer" else nil,
			opacity = function(): number
				local h = hovered_idx()
				if h == nil then
					return 1
				end
				return if h == idx then 1 else 0.45
			end,
			on_hover = function(inside: boolean)
				if inside then
					on_hover_idx(idx)
				elseif hovered_idx() == idx then
					on_hover_idx(nil)
				end
			end,
			on_click = if on_pick then function()
				on_pick(idx)
			end else nil,
		})
	end
	return ui.row {
		w_full = true,
		gap = "$zeron.space.hair",
		items = "center",
		table.unpack(segs),
	}
end

local function page_shell(...: Node): Node
	local children = { ... }
	return ui.column {
		w_full = true,
		h_full = true,
		on_resize = function(sz: any)
			local v = if type(sz) == "table" then (sz.w or sz.width) else sz
			if type(v) == "number" and v > 0 then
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
				ui.column {
					w_full = true,
					max_w = ui.raw(860, "reading-width briefing column"),
					gap = "$space.5",
					table.unpack(children),
				},
			},
		},
	}
end

-- Clickable Engine Pill in Home's header (replaces the top-level Health tab).
local function engine_pill(quiet_mode: boolean): Node
	local label = function(): string
		if not hunting_on:get() then
			return "Paused"
		end
		return if quiet_mode then "Hunting · 6s" else "Hunting · 4s"
	end
	return ui.button {
		label = "Open engine inspector",
		h = 26,
		px = "$space.2",
		gap = "$zeron.space.tight",
		items = "center",
		shrink = 0,
		rounded = "$radius.full",
		bg = "$zeron.secondary.bg",
		border = 1,
		border_color = "$border.subtle",
		cursor = "pointer",
		hover = { bg = "$zeron.secondary.hover" },
		active = { bg = "$pressed" },
		on_click = function()
			view:set("engine")
		end,
		ui.show(
			function(): boolean
				return hunting_on:get()
			end,
			status.StatusIcon { kind = "working", size = 12 },
			glyph("moon", "$zeron.tone.warning.ink", 12)
		),
		ui.text {
			label,
			tabular = true,
			text_size = "$font.size.xs",
			weight = "$font.weight.medium",
			color = "$text.primary",
		},
		glyph("alt-arrow-right", "$text.tertiary", 11),
	}
end

-- Honest "How Hackbot is working" two-part card (replaces the lying 7-stage pipeline).
local function working_card(quiet_mode: boolean): Node
	local function live_chip(n: string, label: string, sub: string, active: boolean, tone: string?): Node
		return ui.column {
			grow = 1,
			basis = 0,
			min_w = 0,
			gap = "$zeron.space.hair",
			ui.row {
				gap = "$zeron.space.tight",
				items = "center",
				h = 22,
				ui.text {
					n,
					literal = true,
					tabular = true,
					text_size = "$font.size.xl",
					line_height = "$font.line.xl",
					weight = "$font.weight.semibold",
					color = if n == "0" then "$text.disabled" elseif tone then tone else "$text.primary",
				},
				if active then status.StatusIcon { kind = "working", size = 12 } else nil,
			},
			Text { label, style = "label", tone = if n == "0" then "tertiary" else "secondary", truncate = true },
			Text { sub, style = "caption", tone = "tertiary", truncate = true },
		}
	end

	local live_half = ui.column {
		grow = 1,
		basis = 0,
		min_w = 0,
		px = "$space.4",
		py = "$space.3",
		gap = "$space.3",
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			Text { "Running now", style = "label", tone = "tertiary", grow = 1 },
			layout.Link {
				if quiet_mode then "3 agents" else "5 agents",
				size = "sm",
				tone = "quiet",
				on_click = function()
					home_tab:set("agents")
				end,
			},
		},
		ui.row {
			w_full = true,
			gap = "$space.3",
			items = "start",
			live_chip("2", "Quick", "DeepSeek", true),
			live_chip(if quiet_mode then "1" else "2", "Deep", if quiet_mode then "DeepSeek" else "1 stalled", true, if quiet_mode then nil else "$zeron.tone.info.ink"),
			live_chip(if quiet_mode then "0" else "1", "Swarm", if quiet_mode then "idle" else "3 agents", not quiet_mode, if quiet_mode then nil else "$accent"),
			live_chip(if quiet_mode then "0" else "1", "Review", "GLM-5.3", not quiet_mode),
		},
	}

	local funnel_half = ui.column {
		grow = 1,
		basis = 0,
		min_w = 0,
		px = "$space.4",
		py = "$space.3",
		gap = "$space.3",
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			Text { "Brakes this week (claims)", style = "label", tone = "tertiary", grow = 1 },
			layout.Link {
				"Engine",
				size = "sm",
				tone = "quiet",
				on_click = function()
					view:set("engine")
				end,
			},
		},
		ui.row {
			w_full = true,
			gap = "$space.2",
			items = "center",
			flex_wrap = true,
			Stat {
				value = if quiet_mode then "7" else "10",
				label = "leads",
				size = "$font.size.xl",
				line = "$font.line.xl",
			},
			glyph("arrow-right", "$text.disabled", 12),
			Stat {
				value = if quiet_mode then "3" else "6",
				label = "checked",
				size = "$font.size.xl",
				line = "$font.line.xl",
			},
			glyph("arrow-right", "$text.disabled", 12),
			Stat {
				value = if quiet_mode then "0" else "4",
				label = "agreed",
				size = "$font.size.xl",
				line = "$font.line.xl",
			},
			glyph("arrow-right", "$text.disabled", 12),
			Stat {
				value = if quiet_mode then "0" else "2",
				label = "waiting",
				tone = if quiet_mode then "$text.tertiary" else "$zeron.tone.success.ink",
				size = "$font.size.xl",
				line = "$font.line.xl",
			},
		},
		Text {
			if quiet_mode
				then "Brakes caught all 7 false leads and saved 7 facts — nothing wasted your time."
				else "Deep pass beat quick pass 3 of 12 times · 6 rejected leads saved as Facts.",
			style = "caption",
			tone = "tertiary",
			wrap = true,
		},
	}

	return ui.div {
		w_full = true,
		rounded = "$radius.xl",
		bg = material.pick("$zeron.settings.tint", "$zeron.settings.card"),
		border = 1,
		border_color = "$zeron.settings.edge",
		overflow = "hidden",
		direction = function(): Direction
			return if narrow() then "column" else "row"
		end,
		live_half,
		ui.show(narrow, Settings.Rule(), ui.div { w = 1, self = "stretch", bg = "$zeron.settings.rule" }),
		funnel_half,
	}
end

local function activity_rail(rows: { any }): Node
	local items: { Node } = {}
	for i, r in rows do
		if i > 1 then
			table.insert(items, Settings.Rule())
		end
		table.insert(items, ListRow {
			label = r.title,
			on_click = function()
				if r.to then
					view:set(r.to)
				end
			end,
			ui.row {
				w_full = true,
				px = "$space.4",
				py = "$zeron.space.snug",
				gap = "$space.3",
				items = "center",
				if r.kind == "working" then status.StatusIcon { kind = "working", size = 14 } else glyph(r.kind, r.tone, 14),
				ui.column {
					grow = 1,
					min_w = 0,
					gap = "$zeron.space.hair",
					Text { r.title, style = "body", weight = "$font.weight.medium", truncate = true, min_w = 0 },
					Text { r.detail, style = "caption", tone = "tertiary", wrap = true },
				},
				Text { r.when, style = "caption", tone = "tertiary", tabular = true, shrink = 0 },
			},
		})
	end
	return Settings.Group { ui.column { w_full = true, table.unpack(items) } }
end

---------------------------------------------------------------------------
-- View 1 & 2: Home (active) and Quiet (0 findings all week)
---------------------------------------------------------------------------

local function waiting_row(icon_name: any, icon_tone: string, title: string, badge_label: string, badge_tone: any, meta: string, actions: Node, on_open: () -> ()): Node
	return ui.row {
		w_full = true,
		px = "$space.4",
		py = "$space.3",
		gap = "$space.3",
		items = "center",
		flex_wrap = true,
		hover = { bg = "$hover" },
		ui.row {
			grow = 1,
			basis = 0,
			min_w = 220,
			gap = "$space.3",
			items = "center",
			cursor = "pointer",
			on_click = on_open,
			icon_tile(icon_name, icon_tone),
			ui.column {
				grow = 1,
				min_w = 0,
				gap = "$space.1",
				Text { title, style = "body", weight = "$font.weight.medium", wrap = true },
				ui.row {
					gap = "$space.2",
					items = "center",
					flex_wrap = true,
					Badge { badge_label, tone = badge_tone, size = "sm" },
					Text { meta, style = "caption", tone = "tertiary", truncate = true, min_w = 0 },
				},
			},
		},
		ui.row { shrink = 0, gap = "$space.2", items = "center", actions },
	}
end

local function target_row(id: string, name: string, hue: string, subtitle: string, live_kind: any?, live_text: string, live_tone: string?, slices: { MiniSlice }, default_line: string, badge_text: string, badge_tone: any?, age: string): Node
	local function get_hover(): number?
		return hovered_home_slice:get()[id]
	end
	local function set_hover(idx: number?)
		local next_map = table.clone(hovered_home_slice:peek())
		next_map[id] = idx
		hovered_home_slice:set(next_map)
	end

	local live_parts: { Node } = {}
	if live_kind == "working" then
		table.insert(live_parts, status.StatusIcon { kind = "working", size = 12 })
	elseif live_kind then
		table.insert(live_parts, glyph(live_kind, live_tone or "$text.tertiary", 12))
	end
	table.insert(live_parts, Text { live_text, style = "caption", tone = if live_tone == "$zeron.tone.warning.ink" then "primary" else "secondary", truncate = true, min_w = 0 })

	return ListRow {
		label = name,
		on_click = function()
			view:set("target")
		end,
		ui.column {
			w_full = true,
			px = "$space.4",
			py = "$space.3",
			gap = "$space.2",
			ui.row {
				w_full = true,
				items = "center",
				gap = "$space.3",
				Tile { label = name, hue = hue, size = 28 },
				ui.column {
					grow = 1,
					basis = 0,
					min_w = 0,
					gap = "$zeron.space.hair",
					ui.row {
						gap = "$space.2",
						items = "center",
						FadeText { name, shrink = 1, min_w = 0, text_size = "$font.size.md", weight = "$font.weight.medium", color = "$text.primary" },
						ui.show(function(): boolean
							return not narrow()
						end, Text { subtitle, style = "caption", tone = "tertiary", truncate = true, min_w = 0 }),
					},
					ui.row {
						gap = "$zeron.space.tight",
						items = "center",
						table.unpack(live_parts),
					},
				},
				ui.row {
					shrink = 0,
					gap = "$space.2",
					items = "center",
					if badge_text ~= "" then Badge { badge_text, tone = badge_tone or "neutral", size = "sm" } else caption("None yet"),
					Text { age, style = "caption", tone = "tertiary", tabular = true },
				},
			},
			ui.column {
				w_full = true,
				gap = "$space.1",
				territory_strip(slices, 8, get_hover, set_hover, nil),
				-- Fixed single-line reserved readout so hovering any slice segment never moves the page.
				ui.text {
					function(): string
						local idx = get_hover()
						if idx and slices[idx] then
							return slices[idx].summary
						end
						return default_line
					end,
					literal = true,
					truncate = true,
					w_full = true,
					text_size = "$font.size.xs",
					line_height = "$font.line.xs",
					color = function(): string
						return if get_hover() ~= nil then "$text.secondary" else "$text.tertiary"
					end,
				},
			},
		},
	}
end

local function agents_list(): Node
	local rows: { Node } = {}
	for i, a in AGENTS_DATA do
		if i > 1 then
			table.insert(rows, Settings.Rule())
		end
		local is_stalled = a.state == "stalled"
		table.insert(rows, ui.row {
			w_full = true,
			px = "$space.4",
			py = "$space.3",
			gap = "$space.3",
			items = "center",
			flex_wrap = true,
			hover = { bg = "$hover" },
			ui.row {
				grow = 1,
				basis = 0,
				min_w = 220,
				gap = "$space.3",
				items = "center",
				cursor = "pointer",
				on_click = function()
					view:set("target")
				end,
				if is_stalled then glyph("danger-triangle", "$zeron.tone.warning.ink", 15) else status.StatusIcon { kind = "working", size = 15 },
				ui.column {
					grow = 1,
					min_w = 0,
					gap = "$zeron.space.hair",
					ui.row {
						gap = "$space.2",
						items = "center",
						FadeText { a.slice, shrink = 1, min_w = 0, text_size = "$font.size.md", weight = "$font.weight.medium", color = "$text.primary" },
						Badge { a.pass, tone = a.tone :: any, size = "sm" },
					},
					Text { `{a.target} · {a.model} · {a.line}`, style = "caption", tone = if is_stalled then "secondary" else "tertiary", truncate = true, min_w = 0 },
				},
			},
			ui.row {
				shrink = 0,
				gap = "$space.2",
				items = "center",
				Text { a.elapsed, style = "caption", tone = "tertiary", tabular = true },
				Button {
					tone = "secondary",
					size = "xs",
					on_click = function() end,
					Icon { name = "split-columns", size = 12 },
					"Open chat",
				},
			},
		})
	end
	return Settings.Group { ui.column { w_full = true, table.unpack(rows) } }
end

local function home_view(quiet_mode: boolean): Node
	local arc_s = arc_mini()
	local quiet_arc: { MiniSlice } = {}
	for _, s in arc_s do
		table.insert(quiet_arc, {
			name = s.name,
			state = if s.state == "claimed" or s.state == "stalled" then "dead_end" else s.state,
			summary = if s.state == "claimed" or s.state == "stalled" then `{s.name} · Ruled out cleanly` else s.summary,
		})
	end

	local head = ui.column {
		w_full = true,
		gap = "$space.2",
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			flex_wrap = true,
			ui.row {
				grow = 1,
				min_w = 220,
				gap = "$space.3",
				items = "center",
				Text { "Hackbot HQ", style = "title", heading = 1 },
				engine_pill(quiet_mode),
			},
			ui.row {
				shrink = 0,
				gap = "$space.2",
				items = "center",
				Button {
					tone = "ghost",
					size = "sm",
					on_click = function()
						hunting_on:toggle()
					end,
					ui.text {
						function(): string
							return if hunting_on:get() then "Pause" else "Resume"
						end,
					},
				},
				Button {
					tone = "secondary",
					size = "sm",
					on_click = function() end,
					Icon { name = "plus", size = 14 },
					"New target",
				},
			},
		},
		Text {
			if quiet_mode
				then "Nothing waiting on you. Checked 18 areas this week, ruled out 11, and caught 7 false leads before they reached you."
				else "5 agents working on 2 targets. 1 finding passed both checks, 1 reviewer question, and 1 stalled agent need you.",
			style = "body",
			tone = "secondary",
			wrap = true,
		},
	}

	local sections: { Node } = { head }

	if not quiet_mode then
		-- Active operational alert promoted onto Home (never buried in a Health tab).
		table.insert(sections, Banner {
			tone = "warning",
			title = "api.ledger.dev cooling down",
			body = "Answered 429 rate limit · resumes in 11m",
			action = {
				label = "Details",
				on_click = function()
					view:set("engine")
				end,
			},
		})

		-- Waiting for you: the ONE screen section with a primary white button (Review).
		table.insert(sections, Settings.Section {
			title = "Waiting for you",
			trail = Count { n = 3, tone = "accent" },
			Settings.Group {
				waiting_row(
					"shield-check",
					"danger",
					"Stale nonce evicts another peer's transaction",
					"High",
					"danger",
					"arc-node · mempool · Check passed · GLM-5.3 agreed",
					ui.row {
						gap = "$space.2",
						items = "center",
						Button {
							"Review",
							tone = "primary",
							size = "sm",
							on_click = function()
								view:set("claim")
							end,
						},
						Button { "Hold", tone = "ghost", size = "sm", on_click = function() end },
					},
					function()
						view:set("claim")
					end
				),
				waiting_row(
					"chat-round-line",
					"warning",
					"Does auth middleware run on /transfer?",
					"Question",
					"warning",
					"ledger-api · GLM-5.3 couldn't tell from evidence alone",
					Button {
						"Answer",
						tone = "secondary",
						size = "sm",
						on_click = function()
							view:set("question")
						end,
					},
					function()
						view:set("question")
					end
				),
				waiting_row(
					"danger-triangle",
					"warning",
					"Peer handshake auth stalled for 24m",
					"Retry 2",
					"neutral",
					"arc-node · Deep pass (DeepSeek) · no progress since 01:28",
					ui.row {
						gap = "$space.2",
						items = "center",
						Button {
							tone = "secondary",
							size = "sm",
							on_click = function()
								view:set("target")
							end,
							"Open chat",
						},
						Button { "Skip", tone = "ghost", size = "sm", on_click = function() end },
					},
					function()
						view:set("target")
					end
				),
			},
			ui.row {
				px = Settings.inset(),
				gap = "$space.2",
				items = "center",
				status.StatusIcon { kind = "working", size = 12 },
				Text { "1 other candidate in Review (GLM-5.3 Flash checking evidence…)", style = "caption", tone = "tertiary", truncate = true, min_w = 0 },
			},
		})
	end

	-- Honest machine summary + Brake funnel (replaces the lying 7-stage pipeline).
	table.insert(sections, Settings.Section {
		title = "How it's working",
		working_card(quiet_mode),
	})

	-- Lower tabs: Targets · Agents · Activity (Health tab removed completely).
	local tabs_section = ui.column {
		w_full = true,
		gap = "$space.3",
		Tabs {
			value = home_tab,
			label = "Hackbot views",
			rule = true,
			options = {
				{ value = "targets", label = "Targets", count = 3 },
				{ value = "agents", label = "Agents", count = if quiet_mode then 3 else 5 },
				{ value = "activity", label = "Activity" },
			},
		},
		ui.presence(function(): string
			return home_tab:get()
		end, function(t: string): Node
			if t == "agents" then
				return agents_list()
			elseif t == "activity" then
				return activity_rail(ACTIVITY_DATA)
			end
			return Settings.Group {
				target_row(
					"arc",
					"arc-node",
					"orange",
					"Arc · source code",
					"working",
					if quiet_mode then "1 deep · 1 quick active" else "Swarm (3 agents) + 2 deep · 1 stalled",
					nil,
					if quiet_mode then quiet_arc else arc_s,
					if quiet_mode
						then "14 slices · 7 ruled out · 5 facts · 34% req budget (hover any segment)"
						else "14 slices · 1 ready · 5 ruled out · 5 facts · 34% req budget (hover any segment)",
					if quiet_mode then "" else "1 ready",
					"success",
					"2m"
				),
				target_row(
					"ledger",
					"ledger-api",
					"violet",
					"Ledger · web app",
					if quiet_mode then "working" else "danger-triangle",
					if quiet_mode then "1 deep active · 4 ruled out" else "Cooling down (11m) · Review asked a question",
					if quiet_mode then nil else "$zeron.tone.warning.ink",
					LEDGER_SLICES,
					"12 slices · 4 ruled out · 3 quick done · 68% req budget",
					if quiet_mode then "" else "1 question",
					"warning",
					"9m"
				),
				target_row(
					"lumen",
					"lumen-vault",
					"emerald",
					"Lumen · smart contracts",
					"working",
					"Quick pass running · 4 of 9 skimmed",
					nil,
					LUMEN_SLICES,
					"9 slices · 4 quick done (unclosed) · 12% req budget",
					"",
					nil,
					"3m"
				),
			}
		end, { w_full = true }),
	}

	table.insert(sections, tabs_section)
	return page_shell(table.unpack(sections))
end

---------------------------------------------------------------------------
-- View 3: Target Atlas (arc-node)
---------------------------------------------------------------------------

local function pass_chip(kind: string, label: string, icon_name: string, tone: string?, on_click: () -> ()): Node
	local is_live = icon_name == "working"
	local fg = if tone then `$zeron.tone.{tone}.ink` else "$text.secondary"
	local bg = if tone then `$zeron.tone.{tone}.wash` else "$zeron.secondary.bg"
	return ui.button {
		label = `{kind}: {label}`,
		h = 22,
		px = "$space.2",
		gap = "$space.1",
		items = "center",
		shrink = 0,
		rounded = "$radius.md",
		bg = bg,
		cursor = "pointer",
		hover = { bg = "$zeron.secondary.hover" },
		active = { bg = "$pressed" },
		on_click = on_click,
		if is_live then status.StatusIcon { kind = "working", size = 11 } else glyph(icon_name, fg, 11),
		ui.text { `{kind}: {label}`, text_size = "$font.size.xs", weight = "$font.weight.medium", color = fg },
		glyph("arrow-up-right", "$text.tertiary", 10),
	}
end

local function slice_row(s: SliceItem): Node
	local function is_open(): boolean
		return expanded_slice:get() == s.id
	end
	local pass_line: { Node } = {}
	if s.quick then
		table.insert(pass_line, pass_chip("Quick", s.quick.label, s.quick.status, s.quick.tone, function() end))
	else
		table.insert(pass_line, Badge { "Quick: Queued", tone = "neutral", size = "sm" })
	end
	if s.deep then
		table.insert(pass_line, pass_chip("Deep", s.deep.label, s.deep.status, s.deep.tone, function() end))
	end
	if s.swarm then
		table.insert(pass_line, pass_chip("Swarm", s.swarm.label, s.swarm.status, "accent", function() end))
	end
	table.insert(pass_line, ui.div { grow = 1 })
	table.insert(pass_line, Text { s.where, style = "mono", tone = "tertiary", truncate = true, min_w = 0 })

	local steer_btns: { Node } = {}
	if s.state == "claimed" then
		table.insert(steer_btns, Button {
			"Review claim #19",
			tone = "primary",
			size = "xs",
			on_click = function()
				view:set("claim")
			end,
		})
	end
	table.insert(steer_btns, Button {
		tone = "secondary",
		size = "xs",
		on_click = function() end,
		Icon { name = "split-columns", size = 12 },
		"Open latest chat",
	})
	if s.swarm == nil then
		table.insert(steer_btns, Button {
			tone = "secondary",
			size = "xs",
			on_click = function() end,
			Icon { name = "users-group-rounded", size = 12 },
			"Send Swarm",
		})
	end
	table.insert(steer_btns, Button { "Re-run deep", tone = "ghost", size = "xs", on_click = function() end })
	table.insert(steer_btns, Button { "Skip slice", tone = "ghost", size = "xs", on_click = function() end })

	return ui.column {
		w_full = true,
		Surface {
			depth = "flat",
			interactive = true,
			selected = is_open,
			rounded = 0,
			border = 0,
			w_full = true,
			px = "$space.4",
			py = "$space.3",
			gap = "$space.2",
			ui.column {
				w_full = true,
				gap = "$space.1",
				cursor = "pointer",
				on_click = function()
					expanded_slice:set(if expanded_slice:peek() == s.id then "" else s.id)
				end,
				ui.row {
					w_full = true,
					items = "center",
					gap = "$space.2",
					ui.div {
						w = 7,
						h = 7,
						shrink = 0,
						rounded = "$radius.full",
						bg = slice_color(if s.state == "queued" and s.quick ~= nil then "quick_done" else s.state),
					},
					FadeText { s.name, grow = 1, min_w = 0, text_size = "$font.size.md", weight = "$font.weight.medium", color = "$text.primary" },
					Badge { s.outcome, tone = (s.outcome_tone or "neutral") :: any, size = "sm" },
					ui.div {
						shrink = 0,
						color = "$text.tertiary",
						Icon {
							name = function(): any
								return if is_open() then "alt-arrow-down" else "alt-arrow-right"
							end,
							size = 12,
						},
					},
				},
				Text { s.question, style = "caption", tone = "secondary", wrap = true },
			},
			ui.row {
				w_full = true,
				gap = "$space.2",
				items = "center",
				flex_wrap = true,
				table.unpack(pass_line),
			},
		},
		-- Inline steering & run inspector (no 4th navigation depth, keeps Swarm & chats 1 click away).
		ui.show(is_open, ui.column {
			w_full = true,
			px = "$space.4",
			py = "$space.3",
			gap = "$space.2",
			bg = "$zeron.settings.note",
			ui.row {
				w_full = true,
				gap = "$space.2",
				items = "center",
				flex_wrap = true,
				Text { "Boundary:", style = "label", tone = "tertiary" },
				Text { s.boundary, style = "mono", tone = "secondary", truncate = true, min_w = 0 },
			},
			Text { s.run_detail, style = "caption", tone = "secondary", wrap = true },
			ui.row {
				w_full = true,
				gap = "$space.2",
				items = "center",
				flex_wrap = true,
				pt = "$space.1",
				table.unpack(steer_btns),
			},
		}),
	}
end

local function target_memory_tab(): Node
	local function add_note()
		local t = string.gsub(note_draft:peek(), "^%s*(.-)%s*$", "%1")
		if t == "" then
			return
		end
		local next_notes = table.clone(notes_list:peek())
		table.insert(next_notes, 1, { id = `n{#next_notes + 1}`, text = t, added = "just now" })
		notes_list:set(next_notes)
		note_draft:set("")
	end

	return ui.column {
		w_full = true,
		gap = "$space.5",
		Settings.Section {
			title = "Your notes to agents",
			description = "Inherited by every quick pass, deep pass, and swarm that starts on arc-node.",
			Settings.Group {
				ui.row {
					w_full = true,
					px = "$space.4",
					py = "$space.3",
					gap = "$space.2",
					items = "center",
					TextField {
						value = note_draft,
						placeholder = "Tell future agents what to focus on or ignore on arc-node…",
						size = "sm",
						grow = 1,
						w_full = true,
						on_commit = function()
							add_note()
						end,
					},
					Button { "Add note", tone = "secondary", size = "sm", on_click = add_note },
				},
				ui.presence(function(): string
					local keys = {}
					for _, n in notes_list:get() do
						table.insert(keys, n.id)
					end
					return table.concat(keys, ",")
				end, function(): Node
					local out: { Node } = {}
					for i, n in notes_list:peek() do
						if i > 1 then
							table.insert(out, Settings.Rule())
						end
						table.insert(out, ui.row {
							w_full = true,
							px = "$space.4",
							py = "$space.3",
							gap = "$space.3",
							items = "center",
							glyph("lightbulb-minimalistic", "$accent", 15),
							ui.column {
								grow = 1,
								min_w = 0,
								gap = "$zeron.space.hair",
								Text { n.text, style = "body", wrap = true },
								Text { `Added {n.added} · inherited by all future runs`, style = "caption", tone = "tertiary" },
							},
							IconButton {
								icon = "close",
								label = "Remove note",
								size = "sm",
								tone = "quiet",
								on_click = function()
									local next_notes = {}
									for _, item in notes_list:peek() do
										if item.id ~= n.id then
											table.insert(next_notes, item)
										end
									end
									notes_list:set(next_notes)
								end,
							},
						})
					end
					return ui.column { w_full = true, table.unpack(out) }
				end, { w_full = true }),
			},
		},
		Settings.Section {
			title = "Learned facts",
			description = "What agents and rejected claims discovered. Remove any fact that looks wrong.",
			ui.presence(function(): string
				local keys = {}
				for _, f in facts_list:get() do
					table.insert(keys, f.id)
				end
				return table.concat(keys, ",")
			end, function(): Node
				local rows: { Node } = {}
				for i, f in facts_list:peek() do
					if i > 1 then
						table.insert(rows, Settings.Rule())
					end
					table.insert(rows, ui.row {
						w_full = true,
						px = "$space.4",
						py = "$space.3",
						gap = "$space.3",
						items = "center",
						ui.column {
							grow = 1,
							min_w = 0,
							gap = "$space.1",
							Text { f.text, style = "body", wrap = true },
							ui.row { gap = "$space.2", items = "center", Badge { f.source, tone = f.tone :: any, size = "sm" } },
						},
						Button {
							"Forget",
							tone = "ghost",
							size = "xs",
							on_click = function()
								local next_f = {}
								for _, item in facts_list:peek() do
									if item.id ~= f.id then
										table.insert(next_f, item)
									end
								end
								facts_list:set(next_f)
							end,
						},
					})
				end
				return Settings.Group { ui.column { w_full = true, table.unpack(rows) } }
			end, { w_full = true }),
		},
	}
end

local function target_view(): Node
	local minis = arc_mini()
	local filter_opts = {
		{ id = "all", label = "All 14" },
		{ id = "active", label = "Active 3" },
		{ id = "claimed", label = "Claimed 1" },
		{ id = "stalled", label = "Stalled 1" },
		{ id = "dead_end", label = "Ruled out 5" },
		{ id = "queued", label = "Queued 4" },
	}
	local filter_tags: { Node } = {}
	for _, fo in filter_opts do
		local fid = fo.id
		table.insert(filter_tags, Tag {
			fo.label,
			size = "sm",
			selected = function(): boolean
				return slice_filter:get() == fid
			end,
			on_click = function()
				slice_filter:set(fid)
			end,
		})
	end

	local function matches_filter(s: SliceItem, f: string): boolean
		if f == "all" then
			return true
		elseif f == "active" then
			return s.state == "swarm" or s.state == "deep" or s.state == "quick"
		end
		return s.state == f
	end

	local target_activity = {
		ACTIVITY_DATA[1],
		ACTIVITY_DATA[2],
		ACTIVITY_DATA[5],
	}

	return page_shell(
		layout.Breadcrumbs {
			size = "sm",
			items = {
				{
					label = "Hackbot HQ",
					on_click = function()
						view:set("home")
					end,
				},
				{ label = "arc-node" },
			},
		},
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.3",
			flex_wrap = true,
			ui.row {
				grow = 1,
				min_w = 220,
				items = "center",
				gap = "$space.3",
				Tile { label = "arc-node", hue = "orange", size = 32 },
				ui.column {
					grow = 1,
					min_w = 0,
					gap = "$zeron.space.hair",
					Text { "arc-node", style = "title", heading = 1 },
					Text { "Arc · source code · 412 of 1,200 requests · synced 18m ago", style = "caption", tone = "tertiary", wrap = true },
				},
			},
			ui.row {
				shrink = 0,
				gap = "$space.2",
				items = "center",
				Button { "Pause", tone = "secondary", size = "sm", on_click = function() end },
				Button {
					tone = "secondary",
					size = "sm",
					on_click = function() end,
					Icon { name = "users-group-rounded", size = 14 },
					"Open swarm",
				},
			},
		},
		-- Honest full-target Territory Strip (all 14 slices visible; click any segment to inspect it).
		Settings.Section {
			title = "Territory",
			trail = caption("14 slices · click any segment to jump"),
			Settings.Group {
				ui.column {
					w_full = true,
					px = "$space.4",
					py = "$space.3",
					gap = "$space.2",
					territory_strip(minis, 12, function(): number?
						return hovered_target_slice:get()
					end, function(idx: number?)
						hovered_target_slice:set(idx)
					end, function(idx: number)
						local picked = ARC_SLICES[idx]
						if picked then
							slice_filter:set("all")
							target_tab:set("slices")
							expanded_slice:set(picked.id)
						end
					end),
					ui.text {
						function(): string
							local idx = hovered_target_slice:get()
							if idx and minis[idx] then
								return minis[idx].summary
							end
							return "1 ready for you · 1 swarm · 2 passes running · 1 stalled · 5 ruled out · 4 queued"
						end,
						literal = true,
						truncate = true,
						w_full = true,
						text_size = "$font.size.xs",
						line_height = "$font.line.xs",
						color = function(): string
							return if hovered_target_slice:get() ~= nil then "$text.primary" else "$text.tertiary"
						end,
					},
				},
			},
		},
		ui.column {
			w_full = true,
			gap = "$space.3",
			Tabs {
				value = target_tab,
				label = "Target sections",
				rule = true,
				options = {
					{ value = "slices", label = "Slices", count = #ARC_SLICES },
					{
						value = "memory",
						label = "Memory & Notes",
						count = function(): number
							return #notes_list:get() + #facts_list:get()
						end,
					},
					{ value = "activity", label = "Activity" },
				},
			},
			ui.presence(function(): string
				return target_tab:get()
			end, function(t: string): Node
				if t == "memory" then
					return target_memory_tab()
				elseif t == "activity" then
					return activity_rail(target_activity)
				end
				return ui.column {
					w_full = true,
					gap = "$space.3",
					ui.row { w_full = true, gap = "$space.2", flex_wrap = true, table.unpack(filter_tags) },
					ui.presence(function(): string
						return slice_filter:get()
					end, function(f: string): Node
						local list: { Node } = {}
						for _, s in ARC_SLICES do
							if matches_filter(s, f) then
								if #list > 0 then
									table.insert(list, Settings.Rule())
								end
								table.insert(list, slice_row(s))
							end
						end
						return Settings.Group { ui.column { w_full = true, table.unpack(list) } }
					end, { w_full = true }),
				}
			end, { w_full = true }),
		}
	)
end

---------------------------------------------------------------------------
-- View 4: Claim Dossier (Brake 3 Courtroom Brief)
---------------------------------------------------------------------------

local function code_well(cmd: string, output: string): Node
	return ui.column {
		w_full = true,
		px = "$space.3",
		py = "$space.2",
		gap = "$space.1",
		rounded = "$radius.md",
		bg = "$zeron.prose.code.bg",
		border = 1,
		border_color = "$zeron.prose.code.edge",
		Text { `$ {cmd}`, style = "mono", tone = "primary", wrap = true },
		Text { output, style = "mono", tone = "tertiary", wrap = true },
	}
end

local function proof_block(icon_name: any, title: string, subtitle: string, badge_label: string, badge_tone: any, body: Node): Node
	return ui.column {
		w_full = true,
		px = "$space.4",
		py = "$space.3",
		gap = "$space.3",
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.3",
			icon_tile(icon_name, badge_tone),
			ui.column {
				grow = 1,
				min_w = 0,
				gap = "$zeron.space.hair",
				Text { title, style = "body", weight = "$font.weight.medium", wrap = true },
				Text { subtitle, style = "caption", tone = "tertiary", wrap = true },
			},
			Badge { badge_label, tone = badge_tone, size = "sm", dot = true },
		},
		body,
	}
end

local function claim_view(): Node
	return page_shell(
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			flex_wrap = true,
			ui.div {
				grow = 1,
				min_w = 200,
				layout.Breadcrumbs {
					size = "sm",
					items = {
						{
							label = "Hackbot HQ",
							on_click = function()
								view:set("home")
							end,
						},
						{
							label = "arc-node",
							on_click = function()
								view:set("target")
							end,
						},
						{ label = "Claim #19" },
					},
				},
			},
			Button {
				tone = "secondary",
				size = "sm",
				on_click = function() end,
				Icon { name = "split-columns", size = 14 },
				"Open agent chat",
			},
		},
		ui.column {
			w_full = true,
			gap = "$space.2",
			ui.row {
				gap = "$space.2",
				items = "center",
				flex_wrap = true,
				Badge { "High", tone = "danger", size = "md" },
				Text { "arc-node · mempool eviction · CWE-345 · found 18m ago", style = "caption", tone = "tertiary" },
			},
			Text { "Stale nonce evicts another peer's transaction", style = "title", heading = 1, wrap = true },
			Text {
				"Any connected peer can replay an old transaction announcement with a stale nonce and force the node to drop a different user's valid pending transaction from the mempool. One attacker can keep a victim out of the pool indefinitely.",
				style = "body",
				tone = "secondary",
				wrap = true,
			},
		},
		ui.show(function(): boolean
			return claim_decision:get() ~= nil
		end, Banner {
			tone = "success",
			title = function(): string
				local d = claim_decision:get()
				if d == "approved" then
					return "Approved — clean report copied for submission"
				elseif d == "rejected" then
					return "Rejected — saved as a Fact on arc-node"
				end
				return "Held for later"
			end,
			body = "Hackbot never submits automatically.",
		}),
		Settings.Section {
			title = "Why to believe it",
			description = "Every finding must pass an independent sandbox re-run (no AI) and a second model family before reaching you.",
			Settings.Group {
				proof_block(
					"check-circle",
					"It reproduces",
					"Re-ran inside a clean sandbox with no AI · exit 0 in 1.4 s",
					"Passed",
					"success",
					code_well(
						"cargo test -p arc-mempool --test replay stale_announce_evicts",
						"running 1 test\ntest stale_announce_evicts_peer ... ok  (victim tx dropped from pool)"
					)
				),
				proof_block(
					"check-circle",
					"The control fails, as it should",
					"Same test with a fresh nonce leaves the pool intact · exit 1 as required",
					"Held",
					"success",
					code_well(
						"cargo test -p arc-mempool --test replay fresh_announce_keeps",
						"running 1 test\ntest fresh_announce_keeps_pool ... ok  (victim tx kept; eviction failed as expected)"
					)
				),
				proof_block(
					"shield-check",
					"A different model agreed",
					"GLM-5.3 Flash reviewed the sealed evidence alone — independent of DeepSeek V4.1",
					"Agreed",
					"success",
					ui.column {
						w_full = true,
						px = "$space.3",
						py = "$space.2",
						rounded = "$radius.md",
						bg = "$zeron.settings.note",
						border = 1,
						border_color = "$border.subtle",
						Text {
							"\"Checked whether nonce eviction is intended DoS rate-limiting. It isn't: `evict.rs:118` compares only the nonce against the slot without verifying that the sender matches the existing transaction's signer. Control proof rules out harness noise.\"",
							style = "body",
							tone = "secondary",
							wrap = true,
						},
					}
				),
				ui.column {
					w_full = true,
					ListRow {
						label = "Sealed evidence bundle",
						on_click = function()
							bundle_open:toggle()
						end,
						ui.row {
							w_full = true,
							px = "$space.4",
							py = "$space.3",
							gap = "$space.3",
							items = "center",
							icon_tile("document", nil),
							ui.column {
								grow = 1,
								min_w = 0,
								gap = "$zeron.space.hair",
								Text { "Sealed evidence bundle", style = "body", weight = "$font.weight.medium" },
								Text { "4 archived files · sandbox log, repro patch, control log, sha256 manifest", style = "caption", tone = "tertiary", wrap = true },
							},
							ui.div {
								shrink = 0,
								color = "$text.tertiary",
								Icon {
									name = function(): any
										return if bundle_open:get() then "alt-arrow-down" else "alt-arrow-right"
									end,
									size = 14,
								},
							},
						},
					},
					ui.show(function(): boolean
						return bundle_open:get()
					end, ui.column {
						w_full = true,
						px = "$space.4",
						pb = "$space.3",
						gap = "$space.1",
						bg = "$zeron.settings.note",
						layout.KeyValue {
							dense = true,
							key_width = 96,
							items = {
								{ key = "Archive", value = "var/claims/clm_019/bundle.tar.zst", mono = true },
								{ key = "Digest", value = "sha256:9f4c2a1b…88e1 (verified)", mono = true },
								{ key = "Isolation", value = "bwrap · no host files · no raw network" },
							},
						},
					}),
				},
			},
		},
		Settings.Section {
			title = "Details",
			Settings.Group {
				Settings.Row { label = "Severity", control = Text { "High · 7.1", style = "caption", tone = "secondary" } },
				Settings.Row { label = "Weakness", control = Text { "CWE-345 · Insufficient authenticity check", style = "caption", tone = "secondary" } },
				Settings.Row { label = "Where", control = Text { "crates/txpool/src/evict.rs:118", style = "mono", tone = "secondary" } },
				Settings.Row { label = "Found by", control = Text { "Deep pass · DeepSeek V4.1 Flash", style = "caption", tone = "secondary" } },
			},
		},
		layout.Divider { strong = true },
		ui.column {
			w_full = true,
			gap = "$space.3",
			ui.row {
				w_full = true,
				gap = "$space.2",
				items = "center",
				flex_wrap = true,
				Button {
					"Approve & copy draft",
					tone = "primary",
					on_click = function()
						reject_open:set(false)
						claim_decision:set("approved")
					end,
				},
				Button {
					"Hold for later",
					tone = "secondary",
					on_click = function()
						reject_open:set(false)
						claim_decision:set("held")
					end,
				},
				Button {
					"Reject & save as Fact",
					tone = "ghost",
					on_click = function()
						reject_open:toggle()
					end,
				},
			},
			Text { "Brake 3: Hackbot never submits reports automatically. Rejecting saves your reason as a Fact so agents don't repeat it.", style = "caption", tone = "tertiary", wrap = true },
			ui.show(function(): boolean
				return reject_open:get()
			end, Settings.Group {
				ui.column {
					w_full = true,
					px = "$space.4",
					py = "$space.3",
					gap = "$space.2",
					Text { "Why isn't this worth submitting? (Saved as an inherited Fact on arc-node)", style = "caption", tone = "secondary", wrap = true },
					ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						TextField {
							value = reject_reason,
							placeholder = "e.g., Duplicate of known issue, or intended peer eviction policy…",
							size = "sm",
							grow = 1,
							w_full = true,
						},
						Button {
							"Confirm reject",
							tone = "danger",
							size = "sm",
							on_click = function()
								claim_decision:set("rejected")
								reject_open:set(false)
							end,
						},
					},
				},
			}),
		}
	)
end

---------------------------------------------------------------------------
-- View 5: Reviewer Question (Brake 2 asked 1 question)
---------------------------------------------------------------------------

local function question_view(): Node
	return page_shell(
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			flex_wrap = true,
			ui.div {
				grow = 1,
				min_w = 200,
				layout.Breadcrumbs {
					size = "sm",
					items = {
						{
							label = "Hackbot HQ",
							on_click = function()
								view:set("home")
							end,
						},
						{ label = "ledger-api" },
						{ label = "Question" },
					},
				},
			},
			Button {
				tone = "secondary",
				size = "sm",
				on_click = function() end,
				Icon { name = "split-columns", size = 14 },
				"Open agent chat",
			},
		},
		ui.column {
			w_full = true,
			gap = "$space.2",
			ui.row {
				gap = "$space.2",
				items = "center",
				Badge { "Reviewer question", tone = "warning", size = "md" },
				Text { "ledger-api · transfer auth · GLM-5.3 Flash · 9m ago", style = "caption", tone = "tertiary" },
			},
			Text { "Does auth middleware run on /transfer?", style = "title", heading = 1, wrap = true },
			Text {
				"An agent reproduced an unauthenticated POST /transfer in the local test harness, and the control test held. The second model paused because production gateway routing lives outside this repository.",
				style = "body",
				tone = "secondary",
				wrap = true,
			},
		},
		ui.show(function(): boolean
			return question_sent:get()
		end, Banner {
			tone = "success",
			title = "Answer sent to GLM-5.3 Flash",
			body = "Review resumed · your note was also saved to ledger-api memory.",
		}),
		Settings.Section {
			title = "Why the reviewer paused",
			Settings.Group {
				Settings.Row { icon = "check-circle", label = "Sandbox check passed", description = "POST /transfer succeeded unauthenticated locally; malformed body failed as expected", control = Badge { "Passed", tone = "success", dot = true } },
				ui.column {
					w_full = true,
					px = "$space.4",
					py = "$space.3",
					gap = "$space.2",
					Text { "GLM-5.3 Flash asks:", style = "label", tone = "tertiary" },
					Text {
						"\"In `cmd/server/routes.go:84`, `/transfer` is registered outside `AuthGroup`. If an external proxy (nginx / Cloudflare Access) enforces JWT checks in front of `/transfer`, this is not exploitable. Can you confirm how production routes `/transfer`?\"",
						style = "body",
						tone = "primary",
						wrap = true,
					},
				},
			},
		},
		Settings.Section {
			title = "Your answer",
			description = "Answer in plain English. Your answer resolves this review and is saved as a Fact for future runs on ledger-api.",
			Settings.Group {
				ui.column {
					w_full = true,
					px = "$space.4",
					py = "$space.3",
					gap = "$space.3",
					TextArea {
						value = question_answer,
						placeholder = "e.g., No external proxy sits in front of /transfer in prod — it's exposed directly. Or: nginx checks JWT before proxying.",
						rows = 3,
						max_rows = 6,
						w_full = true,
					},
					ui.row {
						w_full = true,
						gap = "$space.2",
						items = "center",
						flex_wrap = true,
						Button {
							"Send answer & resume review",
							tone = "primary",
							size = "sm",
							on_click = function()
								question_sent:set(true)
							end,
						},
						Button {
							"Reject & save as Fact",
							tone = "ghost",
							size = "sm",
							on_click = function()
								view:set("home")
							end,
						},
					},
				},
			},
		}
	)
end

---------------------------------------------------------------------------
-- View 6: Engine Inspector (On-demand Glass Box — replaces Health tab)
---------------------------------------------------------------------------

local function meter(value: number, words: string, tone: any?): Node
	return ui.row {
		gap = "$space.2",
		items = "center",
		shrink = 0,
		ProgressBar {
			value = function(): number?
				return value
			end,
			size = "thin",
			w = 88,
			tone = tone,
		},
		ui.row { w = 64, justify = "end", Text { words, style = "caption", tone = "secondary", tabular = true } },
	}
end

local function engine_view(): Node
	return page_shell(
		ui.row {
			w_full = true,
			items = "center",
			gap = "$space.2",
			ui.div {
				grow = 1,
				layout.Breadcrumbs {
					size = "sm",
					items = {
						{
							label = "Hackbot HQ",
							on_click = function()
								view:set("home")
							end,
						},
						{ label = "Engine" },
					},
				},
			},
			Button {
				tone = "secondary",
				size = "sm",
				on_click = function()
					hunting_on:toggle()
				end,
				ui.text {
					function(): string
						return if hunting_on:get() then "Pause hunting" else "Resume hunting"
					end,
				},
			},
		},
		ui.column {
			w_full = true,
			gap = "$space.1",
			Text { "Engine & Loop", style = "title", heading = 1 },
			Text { "How the deterministic orchestrator is moving work on this laptop. No AI in the scheduler; never submits.", style = "caption", tone = "secondary", wrap = true },
		},
		Callout {
			tone = "warning",
			title = "api.ledger.dev is cooling down",
			body = "Target host answered HTTP 429. Hackbot paused requests to this host and resumes automatically in 11 minutes.",
			action = {
				label = "Open ledger-api",
				on_click = function()
					view:set("target")
				end,
			},
		},
		Settings.Section {
			title = "Loop & safety",
			Settings.Group {
				Settings.Row { label = "Orchestrator", description = "Deterministic loop · last heartbeat 4 s ago", control = Badge { "Running", tone = "success", dot = true } },
				Settings.Row { label = "Sandbox", description = "Agents run isolated from your personal files and raw network", control = Badge { "Isolated", tone = "success", dot = true } },
				Settings.Row { label = "Provider limits", description = "Reactive pause on limit errors (no provider currently paused)", control = Badge { "Clear", tone = "success" } },
				Settings.Row { label = "Submitting reports", description = "Brake 3 enforced — only you can approve and submit", control = Badge { "Manual only", tone = "neutral" } },
			},
		},
		Settings.Section {
			title = "This week · How passes performed",
			Settings.Group {
				Settings.Row { label = "Findings that held up", description = "Passed sandbox Check and independent second-model Review", control = meter(0.6, "6 of 10", "success") },
				Settings.Row { label = "Deep passes that beat quick pass", description = "Found something after quick pass marked the slice clear", control = meter(0.25, "3 of 12", "accent") },
				Settings.Row { label = "False leads stopped by Check", description = "Failed sandbox re-run or control test · saved as Facts", control = Text { "4", style = "caption", tone = "secondary", tabular = true } },
				Settings.Row { label = "Stuck agents restarted", description = "Auto-retried after silence timeout", control = Text { "2", style = "caption", tone = "secondary", tabular = true } },
			},
		},
		Settings.Section {
			title = "Controls",
			Settings.Group {
				Settings.Row { label = "Autonomous hunting", description = "Start quick and deep passes automatically as slots free up", control = Switch { value = hunting_on, label = "Autonomous hunting" } },
				Settings.Row { label = "Max parallel agents", description = "Across all active targets on this laptop", control = NumberStepper { value = max_agents, min = 1, max = 8, step = 1, size = "sm", label = "Max parallel agents" } },
				Settings.Row { label = "Concurrent swarms", description = "Each swarm uses a lead plus up to 3 agents", control = NumberStepper { value = swarm_slots, min = 1, max = 3, step = 1, size = "sm", label = "Concurrent swarms" } },
			},
		},
		Settings.Section {
			title = "Event log",
			trail = Segmented {
				value = log_mode,
				label = "Log format",
				options = {
					{ value = "plain", label = "Plain" },
					{ value = "raw", label = "Raw JSON" },
				},
			},
			ui.presence(function(): string
				return log_mode:get()
			end, function(mode: string): Node
				local rows: { Node } = {}
				for i, entry in ENGINE_LOGS do
					if i > 1 then
						table.insert(rows, Settings.Rule())
					end
					table.insert(rows, ui.row {
						w_full = true,
						px = "$space.4",
						py = "$space.2",
						Text {
							if mode == "raw" then entry.raw else entry.plain,
							style = if mode == "raw" then "mono" else "caption",
							tone = "secondary",
							wrap = true,
						},
					})
				end
				return Settings.Group { ui.column { w_full = true, table.unpack(rows) } }
			end, { w_full = true }),
		}
	)
end

---------------------------------------------------------------------------
-- Root (exact fixture shell shape)
---------------------------------------------------------------------------

return ui.column {
	id = "root",
	w_full = true,
	h_full = true,
	theme = "zeron-dark",
	bg = "$zeron.window",
	p = "$space.1",
	ui.column {
		w_full = true,
		h_full = true,
		rounded = "$zeron.inset.radius",
		bg = "$zeron.inset.bg",
		border = 1,
		border_color = "$zeron.inset.edge",
		overflow = "hidden",
		ui.presence(function(): string
			return view:get()
		end, function(v: string): Node
			if v == "quiet" then
				return home_view(true)
			elseif v == "target" then
				return target_view()
			elseif v == "claim" then
				return claim_view()
			elseif v == "question" then
				return question_view()
			elseif v == "engine" then
				return engine_view()
			end
			return home_view(false)
		end, { w_full = true, h_full = true }),
	},
}
