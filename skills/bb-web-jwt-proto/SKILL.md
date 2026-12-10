---
name: "bb-web-jwt-proto"
description: "Activate when traffic carries JWT/JWE tokens, gRPC-Web/Protobuf bodies, or .wasm client auth/crypto modules."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-jwt-proto` — Offline JWT/JOSE, Protobuf & WASM Micro-Skill

1. **JWT / JOSE Offline Analysis (`0 RPS` via `Execute`):**
   - Inspect stored (Bearer or cookie-borne) or raw token header & claims: `hb jwt inspect --actor user_a` (or `hb jwt inspect <token>`).
   - Craft targeted tampered tokens: `hb jwt tamper --actor user_a --mode alg_none --claims-json '{"role":"admin"}'` (or `--mode hs256|kid|jku|x5u|jwk|claim`; `--pubkey-file` accepts PEM or JWKS JSON; run `hb oob new` or pass `--jku-url` for `jku`/`x5u`).
   - Replay tampered token via auto-proxied `curl -si -H "Authorization: Bearer <tampered>" <url>` with a strict negative control (invalid/unprivileged token returns `401`/`403`, tampered attack returns `200` + secret/canary).
2. **gRPC-Web / Protobuf Decoding (`0 RPS` via `Execute`):**
   - Decode lossless binary/base64/flow Protobuf frames without `.proto` files: `hb proto decode <flow_id|data> [--part auto|request|response]`.
   - Inspect field numbers for hidden `org_id`/`role`/`price`/admin boolean flags; re-encode tampered fields and replay via auto-proxied `curl`/`python3` + `user_a` canary read-back.
3. **WebAssembly Client Modules (`0 RPS`):**
   - If Stage 0 decompiled `.wasm` into `<shared>/js/wasm/` (`wasm-decompile`), `Read`/`Grep` for hardcoded signing secrets, client-side license/role checks, or weak token derivation; prove server-side trust break live.
