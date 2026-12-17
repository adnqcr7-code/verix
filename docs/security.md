# Security
- Minimum Discord permissions; no DMs; no unnecessary privileged intents.
- Treat message content as untrusted input. Never open suspicious URLs automatically. Never execute downloaded files.
- Cloud AI is opt-in and disabled by default. Redact before any cloud submission. Never send tokens, passwords, or unnecessary personal info.
- No automatic punishment. Moderators make final decisions.
- Hash indicators (SHA-256) instead of storing raw values where possible. Don't store whole conversations.
- Keep an audit trail of moderator actions.

## v0.2 hardening (2026-12-16)
- Bot token: env/stdin only, never in code, DB, logs, or chat. If a token is ever pasted anywhere, reset it in the Developer Portal immediately — reset kills the old token.
- Vercel slash endpoint holds NO token, only the public key. Every request must carry a valid Ed25519 signature, timestamp within 5 minutes (replay protection), body capped at 64 KB, input capped at 2000 chars.
- All bot replies use allowed_mentions=none: a scam message containing @everyone can never make VERIX ping the server.
- Detections store risk + explanation only, never raw message text or conversations.
- Invite permissions are the minimum: view channel, send messages, embed links, read history. No ban/kick/delete permissions requested.

## Security audit 2026-12-16 (Python bot)
Fixed: ReDoS in send-money phrase (26.7s on 100k chars; all phrase spans now
bounded, classify input capped at 8000, URLs capped at 50, details/explanations
capped and stripped of `@<>`/markdown so a domain or poisoned feed source can
never ping/format through VERIX); mod-alert send now uses allowed_mentions=none
and same-guild check (was the one unprotected send); feed file/response size
caps, entry validation on fetch AND load (TLDs, official domains, public
suffixes like co.uk/github.io rejected; malformed feed degrades to no-feed
instead of crashing every message; shrunken refresh refused; atomic 0600
write; reload on mtime change); token/API key are SecretStr (repr can no
longer leak them); warn_threshold/log_level/database_path/retention validated
(threshold 0 warned on clean messages; `..` DB paths rejected); REST runner no
longer logs message content/usernames/server names to stdout/journal, token
prompt is hidden (getpass), 429 retries bounded (3, wait capped 60s), API IDs
validated before URL interpolation; per-user command cooldown (5s), per
channel+author warning cooldown (60s), alert cooldown (30s); slash replies
ephemeral, stats mod-only (Manage Messages); least-privilege intents
(guilds+guild_messages+message_content only) and invite perms 68608
(view/send/read-history, scope bot+applications.commands; Embed Links dropped);
DB forced 0600, symlink DB refused, secure_delete on, explanations capped
1000, IDs validated, 90-day retention prune on connect (RETENTION_DAYS);
DB failure no longer suppresses the warning; generic error replies (no
tracebacks/internals to users); discord/aiohttp loggers capped at WARNING so
DEBUG can never dump gateway payloads/message content; dependency upper bounds.

### Self-hosting hardening (Dell / Arch, 24/7)
- Dedicated user + perms: `useradd -r -m verix`, repo in `/home/verix/verix`,
  `chmod 700 data`, `chmod 600 .env data/verix.db data/known_bad_domains.json`.
  Token only in `.env` (600) or a systemd credential — never in the unit file,
  shell history, or chat. Bot warns at startup if `.env` is group/world-readable.
- systemd sandbox (`/etc/systemd/system/verix.service`): `User=verix`,
  `WorkingDirectory=/home/verix/verix`, `ExecStart=.../.venv/bin/python -m verix`,
  `Restart=on-failure`, `NoNewPrivileges=true`, `ProtectSystem=strict`,
  `ProtectHome=read-only` + `ReadWritePaths=/home/verix/verix/data`,
  `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`,
  `RestrictAddressFamilies=AF_INET AF_INET6`, `MemoryMax=512M`, `CPUQuota=50%`.
  Journal then holds no message content (verify: `journalctl -u verix`).
- Discord side: Message Content intent ON, Server Members/Presence OFF;
  invite with the `invite.py` link only (68608); alert channel private to mods
  (VERIX also refuses cross-server alert channels); bot role below mod roles,
  no Administrator anywhere.
- DB backup/encryption: rows are IDs+risk+explanation only, but still treat
  as evidence — nightly `sqlite3 data/verix.db ".backup /tmp/v.db"` then
  encrypt off-box (`age -r <pubkey>` or `gpg -c`), delete the plaintext copy,
  test a restore. Full-disk encryption (LUKS) covers the live file.
- Updates: `git pull` only from the known remote, review the diff, then
  `.venv/bin/pip install -e .` in the venv (never system pip / sudo pip),
  run `.venv/bin/python -m pytest -q && .venv/bin/python eval_corpus.py`,
  refresh feeds with `.venv/bin/python -m verix.intelligence.feeds`
  (refuses shrunken/poisoned refreshes), restart, watch journal 5 min.
  Periodically: `.venv/bin/pip install pip-audit && .venv/bin/pip-audit`.
- Token-reset runbook (do this before 24/7 hosting — old token was pasted in
  chat once): Developer Portal -> app -> Bot -> Reset Token -> copy once ->
  put in `.env` on the Dell (`chmod 600`) -> restart service -> confirm
  "VERIX is online" -> old token is dead the moment reset completes; if a
  token ever leaks again, reset first, investigate second. Also rotate the
  vault entry / delete stale copies, and enable 2FA on the Discord account.
