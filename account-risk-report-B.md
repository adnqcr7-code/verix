# VERIX account-risk — Worker B report (2026-12-16)

## Files changed
- `~/workspace/verix-vercel/lib/registry.js` — extended `search(q, opts?)`
  (backward compatible: same `verdict/flags/notes/account_created`, plus new
  `signals[]`, `username`, `account_age_days`, `age_tier`). `opts` may carry
  `{username, avatar, now}`; username may also ride in the query next to the ID.
- `~/workspace/verix/src/verix/intelligence/account_risk.py` — NEW Python mirror,
  `assess_account(query, username=None, avatar=<unset>, entries=None, now_ms=None)`
  + `username_signals()`. Same codes/strengths/notes as JS.
- `~/workspace/verix/tests/test_account_risk.py` — NEW, 11 tests.

Not deployed, not pushed, no tokens touched. Callers (`api/search.js`,
`api/interactions.js` checkuser) need no changes.

## Verdict rules (unchanged, enforced by tests)
`flagged` only from evidence-backed registry entries matching the ID;
otherwise `no_reports` (ID given) / `need_id` (no ID). Username signals are
notes with strength `info|weak|notable` — never a verdict, never "100% scammer".

## Signals added (all computable from ID + optional username/avatar)
1. **Account age tiers** from snowflake: `brand_new` (<1d), `very_new` (<7d),
   `new` (<30d), `young` (<90d, weak), `settling` (<180d, info),
   `established` (info, with "old accounts get stolen/resold" caveat).
   Plus validity: `invalid_future` (creation date in future) and
   `pre_launch` (before Discord's 2015-05-13 launch) — both notable
   "likely typo / made-up ID" notes.
2. **Impersonation patterns**, matched after NFKC + Cyrillic/Greek homoglyph
   folding + leet folding (0→o, 1→i/l, 3→e, 4→a, 5→s, 7→t, @→a, $→s) +
   separator removal + repeated-letter squeeze, so `disc0rd_support`,
   `discоrd.staff` (Cyrillic о), `diiiscord-support`, `fr33_n1tro_claim` hit:
   - `fake_discord_authority` — discord + staff/support/admin/mod/official/
     team/helpdesk/security/trust/verify…
   - `fake_platform_support` — steam/roblox/paypal/binance/coinbase/metamask/
     trustwallet/ledger/epicgames/fortnite/minecraft/twitch/youtube/
     instagram/tiktok + support/admin/staff/official/recovery/security
   - `crypto_support` — crypto/wallet/bitcoin/eth/seedphrase + support/
     recovery/help…; `seedphrase` standalone
   - `giveaway_bait` — nitro/robux/vbucks/mrbeast/giveaway + free/gift/claim/
     drop/gen/generator/official/winner/prize
   - `beaming` — beaming/beamer/cookielogger/tokenlogger/tokengrabber/
     accountstealer standalone; beam/cookie/token/account + method/logger/
     grabber/stealer/limiteds…
   - `discord_in_name` (weak) — contains "discord" without authority combo
     (Discord bans it in real usernames → display-name dressing)
   - `authority_word` (weak) — bare official/verified/staff/support/admin token
3. **Name-trick signals**: `invisible_chars` (zero-width chars in name),
   `mixed_scripts` (Latin + Cyrillic/Greek lookalikes) — both notable.
4. **Structure (weak only, explicit "plenty of real users" wording)**:
   `digit_suffix` (ends in 4+ digits), `digit_run` (5+ digit run),
   `all_digits_name`.
5. **Default avatar** (`default_avatar`, weak) — ONLY when caller passes
   avatar data: `null`/empty (Discord API = no custom avatar) or an
   `/embed/avatars/N.png` URL. Absent input → no signal, no guessing.
   Custom hash → no signal.
6. **Combined** `young_plus_bait_name` (notable note): account <30d AND a
   notable name pattern — "standard fake-support setup", still not a verdict.

Deliberately NOT added (not honestly computable): avatar-image heuristics,
"gibberish name" scoring, follower/server counts, anything needing API data
that isn't passed in.

## Tests
- JS: 17 `node -e` cases — old clean (info only), leet/homoglyph/invisible-char
  fake staff, crypto support, beaming, nitro bait username-only → `need_id`,
  digit suffix weak, future ID, pre-launch ID, avatar null/embed/custom/absent,
  FP check `steampunk_support_main` → only weak `authority_word`,
  `support_main_99` → weak only. All as expected.
- Python: `tests/test_account_risk.py` **11/11 pass**.
- Full suite: 26 passed, **2 failed** — `tests/test_corpus.py`
  (`test_scam_recall`, `test_legit_precision`) in the message classifier.
  That file is untracked/in-flight from another worker; I touched no
  detection code. Flagging, not fixing (out of my lane).

## Example output (JS)
2-day-old account, username `disc0rd_support`, avatar null →
verdict `no_reports`, tier `very_new`, signals: `account_age/notable`,
`fake_discord_authority/notable`, `default_avatar/weak`,
`young_plus_bait_name/notable`, notes include "No reports found… not a
guarantee" + "Real Discord staff never DM you to verify your account."

Username-only `fr33_n1tro_claim` → verdict `need_id` + `giveaway_bait/notable`
note. Name patterns inform; they never accuse.
