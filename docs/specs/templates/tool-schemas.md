# Native `hb_*` Droid Tool Descriptions & Schemas (Copy-Paste Ready for `daemon/droid/src/tools/hackbot/`)

> **Applies to:** Variants 02–07 (all native Droid CodeMode variants).  
> **Target Module in `daemon/droid`:** `src/tools/hackbot/definitions.ts` + `src/tools/hackbot/executor.ts` (registered ONLY when `sandboxProfile === "hackbot-airgap"`, forwarding structured JSON + `HB_CAP_TOKEN` over `/run/hackbot/hb.sock`).  
> **Design Rules Followed:**
> 1. Exact Droid `createTool({...})` contract (`packages/droid-core/src/tools/definitions/cli/readCli.ts`).
> 2. Flat input schemas (single object with `op` enum — zero nested root unions, keeping JSON Schema & Script `declare const tools` tiny!).
> 3. Self-describing Tier-2 deferred names (`deferred: true`) because `droid/src/agent/deferredTools.ts:373` matches `ToolSearch` keywords against tool names only.
> 4. Turn-1 exposed schemas (`4` core tools + `4` deferred names) strictly budgeted under `<= 700` tokens!

---

## Tier 1 — Always-Loaded Core Tools (`deferred: false`, Cache-Pinned on Turn 1)

### 1. `hb_http` (`id: 'hb-http'`)
```ts
export const hbHttpSchema = z.object({
  op: z.enum(['fetch', 'replay', 'obs_get', 'obs_list']),
  actor: z.string().optional().describe('Actor profile: unauth, user_a, user_b, admin'),
  url: z.string().optional().describe('Target URL (for fetch)'),
  method: z.string().optional().describe('HTTP verb (default GET)'),
  headers: z.record(z.string()).optional().describe('Extra request headers'),
  json: z.unknown().optional().describe('JSON request body (serialized cleanly, no quoting)'),
  body: z.string().optional().describe('Raw request body string'),
  body_file: z.string().optional().describe('Path to file used as request body'),
  flow_id: z.string().optional().describe('Captured flow_id (for replay or obs_get)'),
  set: z.record(z.unknown()).optional().describe('Dot-path overrides for replay (e.g. {"body.org_id": "..."})'),
  no_follow: z.boolean().optional().describe('Do not follow 3xx redirects'),
  via_browser: z.boolean().optional().describe('Send through Browser A when cf_clearance is TLS-bound'),
  filter: z.string().optional().describe('Substring filter for obs_list'),
  limit: z.number().int().min(1).max(100).optional().describe('Max rows for obs_list (default 20)'),
});

export const hbHttpTool = createTool({
  id: 'hb-http',
  llmId: 'hb_http',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot HTTP',
  description:
    'Send scoped HTTP/GraphQL requests (fetch), mutate and replay captured flows (replay), or inspect recorded traffic (obs_get, obs_list) through Hackbot gateway. Returns compact receipt {flow_id, status, elapsed_ms, size_bytes, headers, preview, body_file, auto_ids, signals}. Use Read/Grep on body_file for full bodies.',
  deferred: false,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbHttpSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

### 2. `hb_browse` (`id: 'hb-browse'`)
```ts
export const hbBrowseSchema = z.object({
  op: z.enum([
    'open', 'snapshot', 'click', 'fill', 'type', 'press', 'select', 'upload',
    'wait_for', 'batch', 'eval', 'cookies', 'dialog', 'console',
    'react', 'webmcp', 'unlock_flags', 'screenshot', 'record', 'handoff',
  ]),
  actor: z.string().describe('Isolated Browser A actor: unauth, user_a, user_b, admin'),
  url: z.string().optional().describe('URL for open'),
  ref: z.string().optional().describe('Accessibility ref (@e3) or CSS selector'),
  value: z.string().optional().describe('Text/option/file path/JS code/handoff message'),
  actions: z.array(z.array(z.string())).optional().describe('Multi-step commands for batch'),
  path: z.string().optional().describe('Output path for screenshot/record or init script'),
  annotate: z.boolean().optional().describe('Draw numbered @eN labels on screenshot'),
});

export const hbBrowseTool = createTool({
  id: 'hb-browse',
  llmId: 'hb_browse',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot Browser A',
  description:
    'Drive isolated host agent-browser for SPA interaction, compact @eN snapshots, unredacted HAR & HttpOnly cookie sync, React fiber inspection (react), WebMCP discovery, dark-launch flag unlocks (unlock_flags), XSS dialog/console capture, annotated screenshots (pass path to image()), video PoC (record), and visible human login/CAPTCHA handoff.',
  deferred: false,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbBrowseSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

### 3. `hb_state` (`id: 'hb-state'`)
```ts
export const hbStateSchema = z.object({
  op: z.enum(['status', 'scope', 'fact_add', 'fact_list', 'obj_add', 'obj_list', 'session_list', 'evidence_index', 'compact_brief']),
  kind: z.string().optional().describe('Fact category (auth, waf, policy, unknown, primitive)'),
  text: z.string().optional().describe('Fact text (for fact_add)'),
  actor: z.string().optional().describe('Owner actor (for obj_add/obj_list)'),
  entity_type: z.string().optional().describe('Object entity type (org, project, invoice, invite)'),
  field_name: z.string().optional().describe('Field name carrying ID (e.g. project_id)'),
  value: z.string().optional().describe('Object ID value'),
  canary: z.string().optional().describe('Unique canary string embedded in object for leak detection'),
  flow_id: z.string().optional().describe('Read-back verification flow_id for obj_add'),
  collection: z.enum(['routes', 'graphql_ops', 'flags', 'sinks', 'unknowns']).optional().describe('Summary-first retained collection to page (for evidence_index)'),
  filter: z.string().optional().describe('Substring filter for evidence_index'),
  offset: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(50).optional(),
});

export const hbStateTool = createTool({
  id: 'hb-state',
  llmId: 'hb_state',
  uiGroupId: ToolUIGroupId.Read,
  displayName: 'Hackbot State',
  description:
    'Read/write durable target state in SQLite: approved scope & exclusions (scope), target status (status), durable facts & unknowns (fact_add/fact_list), seeded actor_objects & canaries (obj_add/obj_list), actor session health (session_list), summary-first retained evidence paging (evidence_index), and compact checkpoint summary (compact_brief).',
  deferred: false,
  executionLocation: ToolExecutionLocation.Client,
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbStateSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.None],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

### 4. `hb_finding` (`id: 'hb-finding'`)
```ts
export const hbFindingSchema = z.object({
  op: z.enum(['candidate_add', 'candidate_amend', 'candidate_list', 'candidate_show', 'verdict_set']),
  candidate_id: z.number().int().optional().describe('Candidate ID (for amend/show/verdict_set)'),
  title: z.string().optional().describe('One-line vulnerability title'),
  at: z.array(z.string()).optional().describe('Affected URLs, GraphQL ops, or site-repo file:line refs'),
  story: z.string().optional().describe('Attacker story, root cause, and observed impact'),
  chain_of: z.array(z.number().int()).optional().describe('Linked candidate IDs for chained exploits'),
  decision: z.enum(['proved', 'drop', 'unproved']).optional().describe('Verdict decision (for verdict_set)'),
  rule: z.string().optional().describe('Drop rule: bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate'),
  reason: z.string().optional().describe('Evidence-backed verdict rationale'),
  primitive_summary: z.string().nullable().optional().describe('1-line real primitive/guard pattern citing flow_id; null if fake'),
  proof_flows: z.array(z.string()).optional().describe('Verified gateway flow_ids proving the break'),
  control_flows: z.array(z.string()).optional().describe('Verified negative-control flow_ids'),
  no_control_reason: z.string().optional().describe('Explicit reason if negative control is N/A'),
  oob_hits: z.array(z.string()).optional().describe('Verified interactsh oob_hit_ids'),
  artifacts: z.array(z.string()).optional().describe('Screenshot/dialog/video paths in notes/shared'),
  severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  cvss: z.string().optional().describe('Observed-impact CVSS 3.1 vector'),
  cwe: z.string().optional().describe('CWE-NNN'),
  report_path: z.string().optional().describe('Path to redacted report-<N>.md'),
  file: z.enum(['approve', 'hold']).optional().describe('Final Gate filing decision (final_gate only)'),
  hold_reason: z.string().optional().describe('Why operator review is required when file=hold'),
});

export const hbFindingTool = createTool({
  id: 'hb-finding',
  llmId: 'hb_finding',
  uiGroupId: ToolUIGroupId.Write,
  displayName: 'Hackbot Finding',
  description:
    'File or inspect candidates (candidate_add, candidate_amend, candidate_list, candidate_show) and record gateway-verified verdicts (verdict_set). Every proved verdict requires SQLite-verified proof_flows/oob_hits/artifacts + control_flows and observed-impact CVSS 3.1.',
  deferred: false,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbFindingSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.None],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

---

## Tier 2 — Deferred Specialist Tools (`deferred: true`, ~10 Tokens Total Until `ToolSearch`)

### 5. `hb_sweep_authz_fk_workflow` (`id: 'hb-sweep-authz-fk-workflow'`)
```ts
export const hbSweepSchema = z.object({
  op: z.enum(['authz_matrix', 'fk_graft', 'workflow', 'soft404', 'error_precedence', 'id_swap']),
  url: z.string().optional().describe('Endpoint URL or URL template with {id}'),
  method: z.string().optional().describe('HTTP method'),
  body_file: z.string().optional().describe('Request body file for authz_matrix'),
  actors: z.array(z.string()).optional().describe('Actors to compare (default: unauth, user_a, user_b, admin)'),
  flow_id: z.string().optional().describe('Captured valid write/GraphQL flow_id (for fk_graft)'),
  from_actor: z.string().optional().describe('Victim owner whose actor_objects IDs are grafted (user_a)'),
  as_actor: z.string().optional().describe('Attacker executing the mutated request (user_b)'),
  verify_canary: z.boolean().optional().describe('Automatically run owner read-back to rule out EMPTY_200_NOOP'),
  workflow_id: z.string().optional().describe('Recorded workflow ID (for Add-On A Step-Skip/Replay/Swap)'),
});

export const hbSweepTool = createTool({
  id: 'hb-sweep-authz-fk-workflow',
  llmId: 'hb_sweep_authz_fk_workflow',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot Sweep (AuthZ / FK-Graft / Workflow)',
  description:
    'Deterministic multi-actor authorization and workflow testing: authz_matrix (diff unauth/user_a/user_b/admin), fk_graft (graft victim entity IDs into attacker POST/PATCH/GraphQL bodies + automatic canary read-back), workflow (Step-Skip, Out-of-Order, Replay-After-Revoke, Mid-Flow Actor Swap), soft404, and error_precedence.',
  deferred: true,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbSweepSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

### 6. `hb_race_burst` (`id: 'hb-race-burst'`)
```ts
export const hbRaceSchema = z.object({
  flow_id: z.string().describe('Captured state-changing flow_id to burst concurrently'),
  actor: z.string().describe('Actor sending the burst'),
  count: z.number().int().min(2).max(10).default(10).describe('Concurrent requests (max 10, <25ms HTTP/2 spread)'),
  set: z.record(z.unknown()).optional().describe('Optional body/header dot-path overrides'),
});

export const hbRaceTool = createTool({
  id: 'hb-race-burst',
  llmId: 'hb_race_burst',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot Race Burst',
  description:
    'Fire one bounded synchronized HTTP/2 burst (2-10 requests, <25ms spread, 15s cooldown/host) over a single CurlAsyncSession to prove TOCTOU double-spend, coupon/invite reuse, OAuth code reuse, or quota bypasses. Always confirm impact via follow-up read-back.',
  deferred: true,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbRaceSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

### 7. `hb_oob_canary` (`id: 'hb-oob-canary'`)
```ts
export const hbOobSchema = z.object({
  op: z.enum(['new', 'poll']),
  label: z.string().optional().describe('Short label for new canary (e.g. ssrf-webhook, pdf-render)'),
  probe_id: z.string().optional().describe('Allocated probe_id to poll for DNS/HTTP/SMTP hits'),
});

export const hbOobTool = createTool({
  id: 'hb-oob-canary',
  llmId: 'hb_oob_canary',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot OOB Canary',
  description:
    'Allocate (new) or check (poll) encrypted interactsh-client out-of-band canaries to prove blind SSRF, webhook SSRF, blind XSS, or async XXE. Returns unforgeable oob_hit_ids with source IP, raw headers, and body excerpt.',
  deferred: true,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbOobSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

### 8. `hb_recon_js_subdomains` (`id: 'hb-recon-js-subdomains'`)
```ts
export const hbReconSchema = z.object({
  op: z.enum(['subdomains', 'archive', 'well_known', 'probe', 'crawl', 'js_mirror', 'js_decompile', 'js_extract']),
  target: z.string().optional().describe('In-scope domain or base URL'),
  urls: z.array(z.string()).max(25).optional().describe('Up to 25 in-scope URLs (for probe or js_mirror)'),
  depth: z.number().int().min(1).max(3).optional().describe('Crawl depth for katana (1-3)'),
  filter: z.string().optional().describe('Summary-first filter when paging js_extract output'),
  offset: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});

export const hbReconTool = createTool({
  id: 'hb-recon-js-subdomains',
  llmId: 'hb_recon_js_subdomains',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot On-Demand Recon & JS Decompile',
  description:
    'On-demand extra discovery when a new in-scope subdomain or lazy JS chunk appears mid-hunt: subdomains (subfinder), archive (passive gau, 0 target packets), well_known (~25 curated metadata paths), probe (httpx), crawl (katana), and offline js_mirror / js_decompile (.js.map + wakaru + wasm-decompile) / js_extract (jsluice + GraphQL AST, summary-first).',
  deferred: true,
  executionLocation: ToolExecutionLocation.Client,
  inputSchema: hbReconSchema,
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: true,
});
```

---

## External Check (Pass / Fail Criterion)

1. **Static Budget & Constraint Check (Verified via script before building `droid.exe`):**
   - Total serialized JSON Schema + descriptions of all 4 Tier-1 tools (`hb_http`, `hb_browse`, `hb_state`, `hb_finding`) + 4 Tier-2 deferred tool names MUST measure **`<= 1,100` tokens** (`<= 4,400` chars).
   - Every Tier-2 tool name contains `>= 2` concrete capability keywords matching `ToolSearch` keyword mode (`deferredTools.ts:373`).
   - Zero nested root unions (`oneOf`/`anyOf` at top level) so Droid renders flat inline schemas.
2. **Runtime Parity Check (`daemon/droid`):**
   - Registering `src/tools/hackbot/` with `sandboxProfile !== "hackbot-airgap"` adds **0** tools to normal Zeron coding sessions (`parity.ts` passes with 0 drift!).
   - With `sandboxProfile === "hackbot-airgap"`, `verifier` and `final_gate` cannot invoke `hb_browse`, `hb_sweep_authz_fk_workflow`, `hb_race_burst`, `hb_oob_canary`, or `hb_recon_js_subdomains` (`resolveAirgapRestrictToolIds` rejects them).
- **FAIL:** Any leak into non-Hackbot Zeron sessions, Turn-1 schema bloat `> 1,500` tokens, or broken TypeScript declaration generation inside `nestedToolDeclarations.ts`.
