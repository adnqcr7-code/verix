# VERIX (Vercel) — security notes

Scope: Discord slash endpoint + public account search. **No Discord token on
Vercel** — only `DISCORD_PUBLIC_KEY` (a public key; leaking it is harmless).
There is no database here; the registry is code (`lib/registry.js`), so the
"one hack leaks everything" risk is mostly: (1) a poisoned registry/feed entry
turning VERIX itself into a phishing/XSS vector, and (2) defamation via false
flags. Both are guarded in code; see `test-security.js` (`node test-security.js`).

## In code
- Ed25519 verify with strict sig/timestamp/key shapes, 5-min replay window,
  fail-closed on missing/malformed env. Commands are read-only/idempotent, so
  in-window replay can only duplicate a reply.
- 64 KB body cap (declared + streamed), 5 s body deadline, shape-guarded JSON,
  generic errors (no stacks), `allowed_mentions:{parse:[]}` + markdown/mention
  escaping + defanged domains in replies, `/checkuser` replies ephemeral.
- Search page renders only via `textContent`; evidence URLs must be https
  (validated in API whitelist *and* in the page); registry flags returned as
  whitelisted copies — internal entry fields can never leak via the API, and
  an entry without valid https evidence never flags anyone.
- Feed fetch: hardcoded URLs, redirects refused, 8 MB / 200k-entry caps,
  domain-shape validation, public-suffix (`co.uk`, `github.io`, `vercel.app`…)
  and official-domain entries rejected, partial/failed refresh keeps the old
  list, failures negative-cached 5 min.
- CSP (`default-src 'none'; script-src 'self'`…), nosniff, frame-deny,
  no-referrer, Permissions-Policy via `vercel.json` + API headers in code.
- Best-effort per-instance rate limits (search 60/min/IP, bad-signature
  60/min/IP). Serverless instances are parallel/ephemeral — see below.

## Recommended Vercel dashboard settings (not in code)
1. **Firewall → Rate limiting**: rule for `/api/search` (e.g. 60 req/min/IP,
   challenge/block) and a looser flood rule for `/api/interactions`
   (do NOT tight-limit by IP there — Discord sends from shared IPs; the
   signature check is the gate). Enable Attack Challenge Mode only if abused.
2. **Env vars**: `DISCORD_PUBLIC_KEY` only. Never add the bot token to Vercel.
   Mark envs Sensitive, Production-only; rotate = update Discord app key +
   env together.
3. **Deployment Protection** for Preview deployments (SSO/password) so preview
   URLs aren't public attack surface; keep Production public (Discord needs it).
4. Keep **Git integration** limited to the owner account; require review/2FA on
   GitHub + Vercel — account takeover, not code, is the realistic "one hack".
5. Function region/timeout defaults are fine; no cron, no storage add-ons.

## Remaining risks / accepted
- In-window (≤5 min) replay of a captured signed interaction: duplicate
  read-only reply only. Tightening the window risks Discord clock/delivery
  skew; dedupe would need shared storage.
- Upstream feed compromise can still add *plausible* phishing domains (false
  positives for lookalike domains) — bounded by sanitizer + official immunity.
  Pinning feed commits would trade freshness for integrity; not done.
- Registry integrity = repo integrity. Anyone who can commit an entry with
  https "evidence" can flag an account; protect the repo accordingly.
- `/api/search?q=` puts searched IDs in URLs/logs (IDs are public identifiers;
  accepted). Rate limiting in code is per-instance best-effort only.
- Cold-start `/check` may classify before the feed finishes (1.2 s budget vs
  Discord's ~3 s ack deadline); phrase rules always run.
