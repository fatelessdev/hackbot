---
name: "bb-web-desync"
description: "Activate when reverse-proxy/CDN headers (Via, CF-Ray, X-Amz-Cf-Id, X-Varnish, nginx/haproxy/envoy) suggest HTTP/1.1 or HTTP/2 framing splits."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-desync` — HTTP/1.1 & HTTP/2 Protocol Desync Micro-Skill

1. **Host-Layer Timing Diagnostic (`hb desync`):**
   - Never bypass `WebScopeProxy` or open raw sockets in the sandbox; use `hb desync "<url>" --mode cl-te|te-cl|h2-cl|h2-te --actor user_a`.
   - Each call sends 1 clean baseline control + at most 2 bounded timing probes (`>= 15s` per-host cooldown) with safe-harbor headers and DNS pinning enforced on the host.
2. **Non-Destructive Verification & Negative Controls:**
   - Use timing-based and isolated self-differential checks only; never queue data onto shared connections used by other users.
   - Compare `control_flow_id` (`control_elapsed_ms`, `control_status`) against `probe_flow_id` (`probe_elapsed_ms`, `timing_delta_ms`, `DESYNC_TIMING_DELTA` / `DESYNC_PROBE_TIMEOUT` / `H2_STREAM_RESET`).
   - Re-verify once on a second isolated probe (`--probes 2`) to rule out transient network jitter before filing.
3. **Impact & Proof Gate:**
   - Bare timing delay or `400`/`RST_STREAM` alone is Low/Info; demonstrate concrete self-isolated differential impact (e.g., front-end access-control bypass, internal header/route discrepancy, or reproducible framing split) and cite both `probe_flow_id` (`proof_flows`) and `control_flow_id` (`control_flows`).
