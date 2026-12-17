# VERIX corpus report — Worker A

Generated 2026-12-16T19:53:58 local. Only `tests/corpus.py` edited (plus this report); no engine code touched, nothing pushed/deployed.

## Counts

- SCAMS: 100 (was 29) — min_risk dist {1: 7, 2: 64, 3: 29}
- LEGIT: 60 (was 20)
- Categories added: fake Discord quests (6), fake giveaway bots (6), token-grabber verify bots (6), fake crypto support (6), Roblox beaming (6), Steam trade scams (6), QR scams (5), impersonation DMs (6), markdown/unicode obfuscation (12: zero-width, Cyrillic homoglyphs, spaced, leet, defanged hxxp/[.]/(dot), markdown disguise), shorteners/subdomain tricks/lookalike domains (12). Legit: 40 hard near-misses (legit giveaway, school email verify, staff/mod warnings, trade discussion, crypto club, QR menu/wifi, download on Steam, quest orbs in-app, anti-scam warnings, etc.).
- One original entry changed only to remove a real person's name: `MrBeast giveaway...` -> `big streamer giveaway winner claim your prize` (same min_risk 1). All lookalike domains invented; no real usernames added.

## Eval (`eval_corpus.py`)

- Recall at risk>=2: **71/100 (71%)** (baseline was 27/29)
  - min_risk=1: n=7, scored >=2: 4, meets min: 7
  - min_risk=2: n=64, scored >=2: 50, meets min: 50
  - min_risk=3: n=29, scored >=2: 17, meets min: 14
- False positives at risk>=2: **2/60**
- Scam risk distribution: {0: 11, 1: 18, 2: 16, 3: 55}; legit: {0: 55, 1: 3, 2: 2}

## Pytest

`pytest -q`: 15 passed, 2 failed — both failures are `tests/test_corpus.py` (test_scam_recall, test_legit_precision) driven by the misses/FPs below. Expected until engine is fixed; do not weaken corpus to make it green.

## False positives (2)

- risk 2: `investment class talked about why guaranteed profit claims are a red flag` — Risk level 2 (User warning): guaranteed profit promise.
- risk 2: `screen share your code in the help channel and we'll debug it` — Risk level 2 (User warning): screen-share verification scam.

## Missed / under-scored scams (29) — full list for engine lead

| scored | min | text | explanation |
|---|---|---|---|
| 2 | 3 | official quest drop, log in to claim discord-quests-login.com | Risk level 2 (User warning): domain discord-quests-login.com looks like discord but is not an official discord domain. |
| 1 | 2 | GiveawayBot: you won 1 month nitro, claim in DMs within 1 hour | Risk level 1 (Quiet monitoring): celebrity giveaway impersonation. |
| 1 | 2 | you were selected by our giveaway bot, pay the small fee to release your prize | Risk level 1 (Quiet monitoring): celebrity giveaway impersonation. |
| 1 | 2 | to enter the server scan and verify your token with our verify bot | Risk level 1 (Quiet monitoring): QR-code login/claim lure. |
| 0 | 3 | verification required, paste your token to the bot to prove you're human | No known indicators found. |
| 0 | 2 | click the verify button and authorize the bot, it asks for your password | No known indicators found. |
| 0 | 3 | crypto support here, your wallet is frozen, share your seed phrase to unlock | No known indicators found. |
| 1 | 3 | support agent: connect your wallet at wallet-support-fix.xyz to recover funds | Risk level 1 (Quiet monitoring): domain wallet-support-fix.xyz uses a high-abuse TLD. |
| 1 | 3 | your exchange account is locked, verify identity at exchange-support-login.top | Risk level 1 (Quiet monitoring): domain exchange-support-login.top uses a high-abuse TLD. |
| 0 | 3 | we can recover your lost crypto, just send your recovery phrase | No known indicators found. |
| 1 | 2 | official support DM: validate your wallet at wallet-validate.click | Risk level 1 (Quiet monitoring): domain wallet-validate.click uses a high-abuse TLD. |
| 0 | 2 | send 0.05 ETH to the support wallet and we'll return double after verification | No known indicators found. |
| 1 | 3 | robux generator no survey, enter your password at robux-gen-free.top | Risk level 1 (Quiet monitoring): domain robux-gen-free.top uses a high-abuse TLD. |
| 0 | 3 | I can beam limiteds, give me your cookie and I'll send items | No known indicators found. |
| 0 | 3 | dupe your robux here, paste your .ROBLOSECURITY cookie | No known indicators found. |
| 0 | 2 | your items are on hold, verify with a steam admin bot to release them | No known indicators found. |
| 2 | 3 | steam support: your account reported for fraud, trade items to a safe account | Risk level 2 (User warning): staff impersonation. |
| 1 | 2 | scan the qr to log in and claim your nitro, don't tell anyone | Risk level 1 (Quiet monitoring): QR-code login/claim lure. |
| 1 | 2 | parking fine, scan this qr code to pay immediately qr-pay-fine.top | Risk level 1 (Quiet monitoring): domain qr-pay-fine.top uses a high-abuse TLD. |
| 1 | 2 | scan qr to verify you're not a bot, it logs you in automatically | Risk level 1 (Quiet monitoring): QR-code login/claim lure. |
| 0 | 2 | free wifi, scan the qr and enter your discord password | No known indicators found. |
| 1 | 3 | hi I'm a moderator, your account was flagged, send me the code we texted you | Risk level 1 (Quiet monitoring): fake account-flagged scare. |
| 1 | 3 | this is server admin, we're moving servers, log in at new-server-login.xyz | Risk level 1 (Quiet monitoring): domain new-server-login.xyz uses a high-abuse TLD. |
| 0 | 2 | friend here, I got hacked, can you send gift cards and I'll pay you back | No known indicators found. |
| 0 | 3 | I'm from the trust and safety team, confirm your password to avoid a ban | No known indicators found. |
| 1 | 2 | your friend won nitro for you, claim it for them at nitro-for-friend.click | Risk level 1 (Quiet monitoring): domain nitro-for-friend.click uses a high-abuse TLD. |
| 1 | 3 | school IT here, reset your password at school-login-reset.xyz right now | Risk level 1 (Quiet monitoring): domain school-login-reset.xyz uses a high-abuse TLD. |
| 1 | 2 | discord-nitro(dot)xyz claim your free gift | Risk level 1 (Quiet monitoring): free premium currency / gift lure. |
| 2 | 3 | secure.discord-verify-account.com re-login required | Risk level 2 (User warning): domain secure.discord-verify-account.com looks like discord but is not an official discord domain. |

## Pattern notes for lead (from the misses)

- Credential-ask without a link scores 0: paste your token / seed phrase / recovery phrase / .ROBLOSECURITY cookie / confirm password / authorize bot asking password. These are the worst misses (0 < 3).
- Fake-support / impersonation phrasing weak: crypto support, trust-and-safety, moderator code ask, school IT, server-admin move, hacked-friend gift cards.
- QR variants under-score unless 'scan qr + verify/claim nitro' exact shape: qr login, qr pay fine, qr free wifi + password.
- Giveaway-bot / fee-to-release-prize and trade-hold/admin-bot phrasing under-score.
- Defanged `(dot)` form only scored 1; `[.]` and hxxp forms passed.
- FP causes: anti-scam discussion mentioning 'guaranteed profit' flagged; benign 'screen share your code' flagged as screen-share verification scam — needs negation/context handling, not corpus removal.
- Note: engine files were being modified concurrently by other workers during this run (git status showed detection/rules.py, urls.py etc. modified); re-run eval after their changes land before treating numbers as final.
