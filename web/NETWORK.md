# VERIX Network v1 — API + provisioning

VERIX's own flagged-account network. Other bots/servers query it; reports and
appeals come in through it; **nothing is ever flagged automatically** — a human
reviewer approves each report, and approval requires verified redacted
evidence (innocent people blurred). Design: `../verix-teams/database/DESIGN.md`.

Status: built locally, **not deployed** until Adnan reviews and provisions
storage (below). Search and Discord lookups use published network verdicts.

## Provisioning (what Adnan must do before deploy)

The API needs a real store. Vercel functions have no disk that survives, so
reports/appeals/verdicts live in Upstash Redis (REST), provisioned through
Vercel's Marketplace. No credentials exist in code; nothing works until these
env vars are set, and endpoints fail with a clear 503 rather than pretending.

1. Vercel dashboard → project `verix` → Storage / Marketplace → **Upstash
   Redis** → create a free database, connect it to the project. This sets
   `KV_REST_API_URL` + `KV_REST_API_TOKEN` (or `UPSTASH_REDIS_REST_URL` +
   `UPSTASH_REDIS_REST_TOKEN`) automatically.
2. Set `VERIX_ADMIN_TOKEN` in project env vars: a long random secret
   (≥32 chars, e.g. `openssl rand -hex 32`). This is the moderation key.
   Server-side only, never in client code, never in git/chat.
3. Redeploy. Then verify: `GET /api/v1/lookup?id=<any valid id>` returns
   `no_reports` (not 503), and admin `list_pending` with the token returns
   empty lists.

Do **not** set `VERIX_ALLOW_MEMORY_STORE` in production — it exists only so
tests/dev can run without Redis; data in it evaporates and differs per
instance.

Honest limits of this storage choice: Redis hashes (`verix:reports`,
`verix:appeals`, `verix:verdicts`, audit list `verix:audit`) are fine at v1
scale (tens of lookups/day, tiny write volume). There are no multi-record
transactions; concurrent admin actions on the same case could race — single
moderator makes this a non-issue for now. The private-vault half of DESIGN.md
(raw evidence, encryption, four-eyes) is NOT in this tier: evidence files
themselves are never uploaded here, only https links to already-redacted
evidence at approval time. Reporter contact/description/explanation are
private fields: stored, shown only to admin, never in public responses or
audit details.

## Endpoints

Base: `https://verix-lol-7097.vercel.app` (once deployed). All JSON,
`Cache-Control: no-store`. IDs are Discord snowflakes as **strings**
(17–19 digits). Usernames are never searchable.

### GET /api/v1/lookup?id=<discord_id>
Rate limit 60/min/IP. `400` invalid ID, `503` store not configured.
```json
{ "discord_id": "1058897343283323456", "verdict": "flagged",
  "source": "VERIX Network", "reason_category": "fake_giveaway",
  "date": "2026-12-16", "evidence_url": "https://…(redacted)",
  "appeal_pending": false,
  "appeal_url": "/appeal.html" }
```
or `"verdict": "no_reports"` with a note that this is **not a guarantee**.
Under-review, suppressed, removed, and never-reported are indistinguishable.

### POST /api/v1/lookup  `{ "ids": ["…", …] }`
Batch, max 100, rate limit 20/min/IP. Invalid entries return
`verdict: "invalid_id"` in place; duplicates deduped. `{results, count}`.

### POST /api/v1/report
Rate limit 5/hour/IP. Body: `discord_id` (required), `reason_category`
(required; `phishing|malware|impersonation|fake_giveaway|account_theft|
payment_scam|qr_scam|other`), `description` (required, private),
`evidence_url` (https only) **or** `evidence_note` (at least one required),
optional `username_at_report` (display-only), optional `reporter_contact`
(private). Unknown fields rejected.
→ `201 {ok, case_id: "rpt_…", status: "pending", note}`. Pending reports are
not public and do not flag anyone. Duplicate pending report (same ID +
evidence URL) returns the existing case with `duplicate: true`.

### POST /api/v1/appeal
Rate limit 5/hour/IP. Body: `discord_id` or `case_id`, `grounds`
(`not_me|account_compromised|evidence_wrong|reformed|other`), `explanation`,
optional `contact`. → `201 {ok, case_id: "apl_…", status: "open",
ack_due_at (+72h), decision_due_at (+14d)}`. Response shape is identical
whether or not the ID is flagged (no oracle). A flagged verdict gains
`appeal_pending: true`; suppression is a separate admin decision.

### POST /api/v1/admin  (Bearer VERIX_ADMIN_TOKEN, constant-time, fail-closed)
Rate limit 30/min/IP before auth. Body `{action, …}`:
- `list_pending` → pending reports + open appeals (private fields, admin only)
- `approve` `{case_id, redacted_evidence_url, redaction_verified: true}` —
  422 without verified redacted https evidence; publishes the verdict
- `reject` `{case_id, note?}`
- `remove` `{discord_id}` — verdict removed (publicly = no_reports)
- `suppress` / `unsuppress` `{discord_id}` — hide/show while an appeal is decided
- `appeal_decide` `{case_id, decision: "granted"|"denied", note?}`
- `audit` `{limit?}` — audit entries (no private data in details)

Every mutation is audit-logged (`verix:audit`).

## Tests
`node test-network.js` (core), `node test-network-api.js` (handlers),
`node test-security.js` (existing, must stay green).

## Local review and scanner checks

Run `npm test` in web with Node 22 or 24. Run `npm run dev` and open
http://127.0.0.1:4180 for a local test with fictional data. The harness
disables Redis credentials, excludes admin and Discord routes, and loses
records on restart. Deploy the web directory with Vercel for persistent use.

Message scan runs English rules in the browser. It never follows links.
Selecting a candidate ID sends only that ID to search. Confirm it matches
the sender before reporting. The report form receives the ID via a URL
fragment. Write a separate, redacted summary and provide supporting evidence.

The server scores the submitted description independently. The admin
`list_pending` action returns reports by descending `triage.score` with
newest first on ties. Review `triage.signals` and `pending_for_id` as context.
The score is a rule total, not a measured probability. Repeated submissions
do not raise it. Older reports without scores remain in the queue.
Review the actual evidence before deciding. No score publishes a verdict.

Non-report limits are local to each process. Configure shared edge limits before
public roll-out. Duplicate URL detection scans stored reports and concurrent
submissions may race. Plan an atomic index before high-volume use.

Community intake accepts an optional private `perspective` of `recipient`,
`witness` or `moderator`. It is self-reported and confers no privileges or
priority. Browser and API checks reject common credential patterns. Reviewers
still need to examine evidence for private information before publication.

## Discord sign-in and abuse controls

Guest reports remain available. To enable optional login, register the exact
callback below under OAuth2 redirects in the Discord Developer Portal, replacing
the sample origin with your canonical HTTPS website origin.

    https://your-site.example/api/discord?action=callback

Set these environment variables on the web server only and redeploy.

- VERIX_ORIGIN is the canonical HTTPS origin, with no path or trailing slash.
- DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET are the OAuth application credentials.
  Do not use the bot token.
- VERIX_SESSION_SECRET is a separate, stable random secret of at least 32 characters.
  Generate one locally with `openssl rand -hex 32`. Keep it out of source control.
  Changing it invalidates sessions and changes the keyed quota identifiers.

Use the canonical domain for sign-in. The sign-in control is hidden when OAuth
is not configured. Only the identify scope is requested. The server discards
the Discord profile and grant after deriving a keyed reporter identifier.
The signed HttpOnly cookie expires after 24 hours. Sign-out clears that cookie.
Reporter status is private and grants no reviewer privileges.

Use an Upstash database supporting EVAL, SET and expiry. Shared fixed windows
allow 5 valid report attempts per hour and 2 per target per 24 hours per IP
and separately per signed-in account. Retries count. The existing local
IP throttle also counts invalid requests. Use a trusted ingress that sets
the actual client IP. Memory mode is for development only.

An authenticated reviewer can reject with `confirm_abuse: true` and a private
`note` of 12–1000 characters. This pauses the source IP for one hour, including
shared users, and any linked reporter account for seven days. Use only for
confirmed deliberate abuse. Ordinary rejection does not trigger a pause.
Appeals and lookup remain available. Guests changing networks may evade IP
limits. Reports never become public based on volume or sign-in alone.
