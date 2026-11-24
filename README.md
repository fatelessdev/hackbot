# Hackbot — Phase 1 core

Scoped capability gateway, hunt store, Daemon IPC client and evidence packager.
Workers (stock Droid in `bwrap --unshare-net`) have **no network**; their only egress
is the gateway Unix socket `/run/hackbot/hb.sock`, which enforces scope, SSRF guard,
budget and rate limits before dialing anything.

## Implementation status

The specs in [`docs/`](docs/) are **v5.1 Final**. This Python package is the earlier
**Phase 1 (v4.1) build** and has **not** yet been brought up to v5.1, so the code and the
specs intentionally differ. Known gaps the v5.1 rebuild will close (deferred until Arch
bring-up; Phase 1 is not restarted yet):

- **Store:** code has the v4.1 **16-table** `HuntStore` (`store.py`); v5.1 specifies a lean
  **7-table** `hunt.sqlite` (`targets, runs, sessions, observations, facts, hypotheses, claims`)
  plus `var/logs/events.jsonl` and flat `var/twins/<program>/*.txt`.
- **Supervision:** add the automatic **Post-Run Neon Review** (fires when 0 claims pass Brake 1).
- **Falsifier:** enforce **opposite frontier family** (Opus 4.8 ↔ Neon) in the 1-step Clean-Room check.
- **Workstreams:** the `daemon-v2` `workstream_launch.rs:94-113` autonomy / `DROID_SESSION_OPTION` fix.

Nothing here has been run yet (build-only: `py_compile`-clean, no tests, no live sockets/Docker).
See `../HANDOFF.md` for the full history.

## Layout

```
hackbot/
  config.py   HackbotConfig (defaults <- ~/.config/hackbot/config.yaml <- env)
  models.py   PointerEnvelope, ApprovedScope/ScopeRule/ScopeDecision, Fetch*, SessionRecord,
              ExecutiveRequest, WorkerAskRequest, PackResult
  util.py     prefixed ULIDs (prg_ tgt_ run_ clm_ dec_ flw_ dnl_ art_ sym_ ep_ obj_ ses_ fct_ hyp_ ded_),
              path_shape, hashing
  store.py    HuntStore: SQLite WAL, 16 tables + target_facts_fts (FTS5), write_tx (BEGIN IMMEDIATE),
              run-scoped CallerContext authorization, Target Brief renderer, AST symbol set-diff
  scope.py    ScopeEngine: approved-scope hash binding, exact/label-boundary wildcard/CIDR, deny-wins,
              scheme/port/method/path, Host-header 421, DNS + SSRF IP guard, jittered token bucket,
              429/503 circuit breaker, persistent /panic flag
  gateway.py  hb daemon: newline JSON-RPC 2.0 over UDS + Browser A HTTP/CONNECT proxy (127.0.0.1:18940)
  ipc.py      Daemon Engine WebSocket client (create_chat / get_chat / send_message / falsifier) + ResourcePool
  pack.py     pack_claim: deterministic bundle + manifest (sha256) + secret/path redaction
  hb.py       HbClient + module-level helpers (`import hackbot.hb as hb`) + pure-JSON CLI
deploy/arch/  systemd --user unit + heavy slice, Droid sandbox settings, zram, HuntDeck compose, installer
```

## Trust model

| Caller | Proves identity with | Can touch |
|---|---|---|
| operator (HQ / human) | `~/.local/share/hackbot/operator-token` (0600; sandbox `denyRead`) | any target; `scope.load/approve`, `decision.record`, `unpanic`, `pack` |
| worker (sandboxed Droid) | `HACKBOT_RUN_ID` of a live `runs` row | only that run's target; never writes `observations`/`denials`/`model_telemetry` |
| Browser A (Playwright) | proxy basic auth `username=<target_id>`, `password=<run_id or operator token>` | that target's scope only |

No request leaves the box unless: panic is off -> scheme ok -> program scope loaded **and** its hash equals
`programs.approved_scope_hash` -> host passes deny/allow -> port/method/path ok -> Host header matches authority
-> breaker closed -> every resolved IP is public -> budget remains -> token bucket grants. The dialer pins DNS to
the vetted IPs (curl `RESOLVE`; the proxy connects to the vetted IP directly) and redirects are never followed.

## Domain-module hooks (`intake.py`, `browse.py`, `gate.py`)

Drop the files into `hackbot/`; nothing else changes.

* **Gateway (RPC):** at start the gateway lazy-imports each module and calls `register(gateway)` if present.
  Use `gateway.register_method(name, async_handler(params, caller), operator_only=False)`.
  Unregistered `browse.*`, `otp.*`, `gate.*`, `ask_neon`, `intake.*` fall back to
  `module.handle_rpc(gateway, method, params, caller)`; absent module -> error `data.kind == "not_configured"`.
  Available to modules: `gateway.store`, `gateway.scope`, `gateway.config`, `await gateway.fetch(FetchRequest, caller)`,
  `gateway.proxy_settings_for(target_id, run_id)`, `gateway.add_event_listener(cb)`, `await gateway.emit(PointerEnvelope)`,
  `RpcError`, `not_configured()`.
* **CLI:** `hb intake ...` -> `hackbot.intake.cli(argv, client)`; `hb browse ...` -> `hackbot.browse.cli`;
  `hb otp read ...` -> `browse.otp_cli(argv, client)` (else `browse.cli(["otp","read",...])`);
  `hb gate ...` -> `hackbot.gate.cli`; `hb ask-neon ...` -> `gate.ask_neon_cli` (else `gate.cli(["ask-neon",...])`).
  Return any JSON-serialisable value (sync or async); `hb` wraps it in `{"ok": true, "result": ...}`.

## CLI (pure JSON, never prompts)

```
hb daemon | status | ping | panic [--reason] | unpanic
hb scope check <url> --target T | scope load <file> --program P | scope approve --program P [--hash H]
hb fetch <url> --target T [-X POST] [--actor user_a] [-H k:v] [--data ...|--json-body '{}']
hb session {list,get,set,delete} | hb fact {add,brief,search} | hb hyp {list,add,close}
hb obs {list,get} | hb obj {add,list} | hb claim {submit,list,get} | hb pack <claim_id> [--out DIR] [--local]
hb rpc <method> --params '{...}' | hb intake|browse|gate|ask-neon ... | hb otp read ...
```

`hb daemon` is long-running and prints NDJSON lifecycle events; every other command prints exactly one JSON document.

## Arch Linux bring-up checklist

Nothing was executed on Windows beyond `python -m py_compile`. On Arch:

1. `bash deploy/arch/install-arch.sh` (review first): packages, zram 8 GB, `0700` dirs, `/run/hackbot` symlink,
   venv `pip install -e .[browser]`, user unit + slice, Droid sandbox settings, HuntDeck compose staged.
2. `systemctl --user status hackbot-gateway` and `ls -l /run/hackbot/hb.sock` (expect `srw-rw----`).
3. `hb ping` and `hb status` as operator; check `domain_modules` once intake/browse/gate are dropped in.
4. Scope binding: `hb scope load scope.yaml --program prg_X` then `hb scope approve --program prg_X --hash <hash>`.
5. Guard checks (expect denials in `denials`): apex vs `*.` wildcard, `evil-example.com`, `http://169.254.169.254/`,
   `http://[::1]/`, a hostname resolving to RFC1918, `Host:` mismatch (421), `file://`, budget 0.
6. Verify curl_cffi DNS pinning (`meta.json` -> `"dns_pinned": true`) with the installed curl_cffi version.
7. Browser A: Playwright `proxy=gateway.proxy_settings_for(target, run)`; confirm out-of-scope CONNECT -> 403.
8. Verify the Droid sandbox reaches the socket through the `/run/hackbot` symlink; if bwrap needs the real path,
   add `/run/user/<uid>/hackbot/hb.sock` to `allowUnixSockets`.
9. Daemon IPC: confirm envelope/method names in `hackbot/ipc.py` constants against daemon-v2 on the live port (27690 -> 27654).
10. `hb panic` tears down in-flight fetches + proxy tunnels; `hb unpanic` (operator) restores.
11. Then run `pytest` (dev extra) — first test run happens here, not on Windows.
