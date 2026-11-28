---
name: "bb-web-oauth"
description: "Activate when target uses OAuth2/OIDC/SSO/SAML, /.well-known/openid-configuration, or magic-link/invite auth."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-oauth` — OAuth2 / OIDC / SSO / Invite Micro-Skill

1. **Discovery:** Inspect `/.well-known/openid-configuration` (from Stage-0 `well-known`) and login redirects in `hb obs list` / `hb obs get <flow_id>`. Map `authorize`, `callback`, `token`, `redirect_uri`, `state`, `nonce`, and PKCE (`code_challenge`).
2. **`redirect_uri` & Open Redirect Chaining:** Test path traversal (`/../`), sibling subdomain, query/fragment smuggling, and chaining with any `bar` Open Redirect on an allowed host to exfiltrate `code`/`access_token` (`hb oob new` / `hb oob poll` or attacker-controlled URL).
3. **CSRF / Account Link & Pre-Account Takeover:** Test missing/reusable `state` on `/callback` (linking attacker's OAuth identity to victim's session), unverified-email SSO auto-merge, and invite/magic-link acceptance across mismatched emails via auto-proxied `curl`/`python3`.
4. **Code / Token Reuse & Revocation:** Run `hb race <url> -X POST --actor user_a --count 8 --body '...'` to test concurrent `authorization_code` or invite redemption; check if password reset, org removal, or SSO unlink fails to revoke active refresh tokens/cookies.
5. **Proof Bar:** Demonstrate actual victim token capture, cross-account login, or persistent post-revoke access with `user_a`/`user_b` `flow_id`s and negative control.
