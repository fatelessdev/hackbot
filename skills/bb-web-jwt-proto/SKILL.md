---
name: "bb-web-jwt-proto"
description: "Activate when traffic carries JWT/JWE tokens, gRPC-Web/Protobuf bodies, or .wasm client auth/crypto modules."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-jwt-proto` — Offline JWT/JOSE, Protobuf & WASM Micro-Skill

1. **JWT / JOSE Offline Analysis (`0 RPS` via `Execute`):**
   - Inspect token header & claims: `hb jwt inspect <token>` (checks `alg`, `kid`, `jku`, `x5u`, `iss`, `aud`, `exp`, tenant/role claims).
   - Craft targeted tampered tokens: `hb jwt tamper <token> --attack <alg-none|rs2hs|kid|jku|claim> [--set role=admin]`.
   - Replay tampered token through `hb_http(fetch/replay)` with a strict negative control (invalid signature returns `401`, tampered attack returns `200` + `CANARY_LEAK`).
2. **gRPC-Web / Protobuf Decoding (`0 RPS` via `Execute`):**
   - Decode raw binary/base64 Protobuf frames without `.proto` files: `hb proto decode --flow <flow_id>`.
   - Inspect field numbers for hidden `org_id`/`role`/`price`/admin boolean flags; re-encode tampered fields and replay via `hb_http(replay)` + `user_a` canary read-back.
3. **WebAssembly Client Modules (`0 RPS`):**
   - If Stage 0 decompiled `.wasm` into `<shared>/js/wasm/` (`wasm-decompile`), `Read`/`Grep` for hardcoded signing secrets, client-side license/role checks, or weak token derivation; prove server-side trust break live.
