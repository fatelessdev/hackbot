# Native `hb_*` Droid Tool Descriptions & Schemas (1:1 With `daemon/droid/src/tools/hackbot/`)

> **Applies to:** Variants 02–07 (all native Droid CodeMode variants; Variant 01 omits them via `enable_native_web_tools=False` to benchmark CLI-only).  
> **Target Module in `daemon/droid`:** `src/tools/hackbot/definitions.ts` + `src/tools/hackbot/client.ts` + `src/tools/hackbot/executor.ts` (registered ONLY when `sandboxProfile === "hackbot-airgap"`, forwarding structured JSON + `HB_CAP_TOKEN` over `hbSandbox.socketPath` / `/run/hackbot/hb.sock`).  
> **Design Rules Followed:**
> 1. Exact Droid `createTool({...})` contract (`packages/droid-core/src/tools/definitions/cli/readCli.ts`).
> 2. Flat input schemas (single object with `op` enum — zero nested root unions, keeping JSON Schema & Script `declare const tools` tiny!).
> 3. Self-describing Tier-2 deferred names (`deferred: true`) because `droid/src/agent/deferredTools.ts:373` matches `ToolSearch` keywords against tool names only.
> 4. **6 live tools only (`2` core + `4` deferred):** Native HTTP/browser (`curl`, `python3`, `agent-browser --proxy "$HB_PROXY_URL"`) run directly through transparent `WebScopeProxy` via auto-exported `HbSandbox` proxy env, and Stage 0 handles host recon automatically (`stage0.py`). Retired `hb-http`, `hb-browse`, and `_op_recon` wrappers are deleted (`obs_get`/`obs_list` live on `hb_state`; `js_mirror`/`js_decompile`/`js_extract` live on `hb_js_decompile`).
> 5. Turn-1 exposed schemas (`2` core tools + `4` deferred names) strictly budgeted under `<= 1,000` tokens (`<= 4,000` chars).

---

## Tier 1 — Always-Loaded Core Tools (`deferred: false`, Cache-Pinned on Turn 1)

### 1. `hb_state` (`id: 'hb-state'`)
```ts
export const hbStateSchema = z.object({
  op: z.enum([
    'status',
    'scope',
    'obs_get',
    'obs_list',
    'fact_add',
    'fact_list',
    'obj_add',
    'obj_list',
    'session_set',
    'session_import',
    'session_check',
    'session_list',
    'evidence_index',
    'compact_brief',
    'graph_summary',
    'hyp_add',
    'hyp_update',
    'prim_add',
    'unknown_resolve',
  ]),
  kind: z.string().optional(),
  text: z.string().optional(),
  summary: z.union([z.string(), z.boolean()]).optional(),
  actor: z.string().optional(),
  cookies: z.record(z.string()).optional(),
  headers: z.record(z.string()).optional(),
  entity_type: z.string().optional(),
  field_name: z.string().optional(),
  value: z.string().optional(),
  canary: z.string().optional(),
  flow_id: z.string().optional(),
  flow_ids: z.array(z.string()).optional(),
  brief: z.boolean().optional(),
  body_only: z.boolean().optional(),
  raw_headers: z.boolean().optional(),
  path: z.string().optional(),
  method: z.string().optional(),
  since: z.string().optional(),
  body_grep: z.string().optional(),
  hypothesis_id: z.string().optional(),
  subsystem: z.string().optional(),
  claim: z.string().optional(),
  status: z.string().optional(),
  priority: z.number().optional(),
  needs: z.array(z.string()).optional(),
  gives: z.array(z.string()).optional(),
  ruled_out: z.array(z.string()).optional(),
  unknown_id: z.string().optional(),
  area: z.string().optional(),
  collection: z.enum(['routes', 'graphql_ops', 'feature_flags', 'sinks', 'flows', 'objects', 'unknowns', 'hypotheses']).optional(),
  filter: z.string().optional(),
  offset: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});

export const hbStateTool = createTool({
  id: 'hb-state',
  llmId: 'hb_state',
  uiGroupId: ToolUIGroupId.ViewFile,
  displayName: 'Hackbot State & Observations',
  description:
    'Read/write durable target state, AttackGraph, and recorded proxy flows in SQLite: scope, status, flow receipts/lists (obs_get, obs_list), facts (fact_add/fact_list), actor objects (obj_add/obj_list), actor sessions (session_set, session_check, session_list), live AttackGraph (graph_summary, hyp_add, hyp_update, prim_add, unknown_resolve), evidence_index, and compact_brief.',
  deferred: false,
  executionLocation: ToolExecutionLocation.Client,
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbStateSchema,
  outputSchemas: { result: z.unknown() },
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [],
  toolkit: Toolkit.Base,
  isToolEnabled: airgapOnly,
});
```

### 2. `hb_finding` (`id: 'hb-finding'`)
```ts
export const hbFindingSchema = z.object({
  op: z.enum(['candidate_add', 'candidate_amend', 'candidate_list', 'candidate_show', 'verdict_set']),
  candidate_id: z.number().int().optional(),
  title: z.string().optional(),
  at: z.array(z.string()).optional(),
  story: z.string().optional(),
  chain_of: z.array(z.number().int()).optional(),
  decision: z.enum(['proved', 'drop', 'unproved']).optional(),
  rule: z.string().optional().describe('bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate'),
  reason: z.string().optional(),
  primitive_summary: z.string().nullable().optional().describe('1-line real primitive citing flow_id; null if fake'),
  proof_flows: z.array(z.string()).optional(),
  control_flows: z.array(z.string()).optional(),
  no_control_reason: z.string().optional(),
  oob_hits: z.array(z.string()).optional(),
  artifacts: z.array(z.string()).optional(),
  severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  cvss: z.string().optional(),
  cwe: z.string().optional(),
  report_path: z.string().optional(),
  file: z.enum(['approve', 'hold']).optional(),
  hold_reason: z.string().optional(),
});

export const hbFindingTool = createTool({
  id: 'hb-finding',
  llmId: 'hb_finding',
  uiGroupId: ToolUIGroupId.EditFile,
  displayName: 'Hackbot Finding',
  description:
    'File or inspect candidates (candidate_add, candidate_amend, candidate_list, candidate_show) and record gateway-verified verdicts (verdict_set). Every proved verdict requires SQLite-verified proof_flows/oob_hits/artifacts + control_flows and observed-impact CVSS 3.1.',
  deferred: false,
  executionLocation: ToolExecutionLocation.Client,
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbFindingSchema,
  outputSchemas: { result: z.unknown() },
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [],
  toolkit: Toolkit.Base,
  isToolEnabled: airgapOnly,
});
```

---

## Tier 2 — Deferred Specialist Tools (`deferred: true`, ~10 Tokens Total Until `ToolSearch`)

### 3. `hb_sweep_authz_fk_workflow` (`id: 'hb-sweep-authz-fk-workflow'`)
```ts
export const hbSweepSchema = z.object({
  op: z.enum(['authz_matrix', 'fk_graft', 'workflow', 'soft404', 'error_precedence', 'id_swap']),
  url: z.string().optional().describe('Endpoint URL or URL template with {id}'),
  method: z.string().optional().describe('HTTP method'),
  body_file: z.string().optional().describe('Request body file for authz_matrix'),
  actors: z.array(z.string()).optional().describe('Actors to compare (default: unauth plus all registered target actor sessions)'),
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
    'Deterministic multi-actor authorization and workflow testing: authz_matrix (diff unauth + all registered target actor sessions), fk_graft (graft victim entity IDs into attacker POST/PATCH/GraphQL bodies + automatic canary read-back), workflow (Step-Skip, Out-of-Order, Replay-After-Revoke, Mid-Flow Actor Swap), soft404, and error_precedence.',
  deferred: true,
  executionLocation: ToolExecutionLocation.Client,
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbSweepSchema,
  outputSchemas: { result: z.unknown() },
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: airgapOnly,
});
```

### 4. `hb_race_burst` (`id: 'hb-race-burst'`)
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
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbRaceSchema,
  outputSchemas: { result: z.unknown() },
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: airgapOnly,
});
```

### 5. `hb_oob_canary` (`id: 'hb-oob-canary'`)
```ts
export const hbOobSchema = z.object({
  op: z.enum(['new', 'list', 'poll']),
  label: z.string().optional().describe('Short label for new canary (e.g. ssrf-webhook, pdf-render)'),
  probe_id: z.string().optional().describe('Allocated probe_id to poll for DNS/HTTP/SMTP hits'),
  wait_seconds: z.number().min(0).max(60).optional().describe('Optional wait seconds (0..60) polling every 2s until a hit arrives'),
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
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbOobSchema,
  outputSchemas: { result: z.unknown() },
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [SandboxSideEffect.Network],
  toolkit: Toolkit.Base,
  isToolEnabled: airgapOnly,
});
```

### 6. `hb_js_decompile` (`id: 'hb-js-decompile'`)
```ts
export const hbJsDecompileSchema = z.object({
  op: z.enum(['js_mirror', 'js_decompile', 'js_extract']),
  urls: z.array(z.string()).max(25).optional().describe('Up to 25 in-scope JS/WASM URLs (for js_mirror)'),
  filter: z.string().optional().describe('Summary-first filter when paging js_extract output'),
  offset: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});

export const hbJsDecompileTool = createTool({
  id: 'hb-js-decompile',
  llmId: 'hb_js_decompile',
  uiGroupId: ToolUIGroupId.ExecuteTerminalCommand,
  displayName: 'Hackbot JS Decompile & Extract',
  description:
    'On-demand JS/WASM bundle intelligence when new lazy chunks appear mid-hunt: js_mirror (save in-scope JS/sourcemap/WASM into shared/js/), js_decompile (.js.map unpack + wakaru + wasm-decompile), and js_extract (jsluice + offline GraphQL AST schema, summary-first).',
  deferred: true,
  executionLocation: ToolExecutionLocation.Client,
  modelResultBudgetBytes: MODEL_TEXT_BUDGET_BYTES,
  inputSchema: hbJsDecompileSchema,
  outputSchemas: { result: z.unknown() },
  isVisibleToUser: false,
  isTopLevelTool: true,
  requiresConfirmation: false,
  sideEffects: [],
  toolkit: Toolkit.Base,
  isToolEnabled: airgapOnly,
});
```

---

## External Check (Pass / Fail Criterion)

1. **Static Budget & Constraint Check (`bun test src/tools/hackbot/hackbotTools.test.ts`):**
   - Total serialized JSON Schema + descriptions of all 2 Tier-1 tools (`hb_state`, `hb_finding`) + 4 Tier-2 deferred tool names MUST measure **`<= 1,000` tokens** (`<= 4,000` chars).
   - Every Tier-2 tool name contains `>= 2` concrete capability keywords matching `ToolSearch` keyword mode (`deferredTools.ts:373`).
   - Zero nested root unions (`oneOf`/`anyOf` at top level) and zero retired tool IDs (`hb-http`, `hb-browse`, `hb-recon-js-subdomains`) in `HACKBOT_NATIVE_TOOL_IDS`.
2. **Runtime Parity Check (`daemon/droid` + `tests/web/test_live_prod_wiring.py`):**
   - Registering `src/tools/hackbot/` with `sandboxProfile !== "hackbot-airgap"` adds **0** tools to normal Zeron coding sessions.
   - Live web roles (`web_deep`, `cartographer`, `chainer`, `verifier`, live `web_broad`) receive all 6 live native CodeMode tools; offline web roles (`final_gate`, `jury`, Variant 06 offline `web_broad`) receive only offline `hb-state`, `hb-finding`, `hb-js-decompile` (and zero live-network tools).
- **FAIL:** Any leak into non-Hackbot Zeron sessions, any surviving retired wrapper (`hb-http`/`hb-browse`/`hb-recon-js-subdomains`), Turn-1 schema bloat `> 1,000` tokens, or broken `hbSandbox.socketPath` forwarding in `HackbotGatewayToolExecutor`.
