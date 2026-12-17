# Setup — test VERIX in your Discord server

## 1. Create the bot (2 minutes, in Discord)
1. Go to https://discord.com/developers/applications → **New Application** → name it `VERIX`
2. Left sidebar → **Bot** → **Reset Token** → copy the token (you only see it once)
3. Same Bot page → turn **ON** "Message Content Intent" → Save
   (without this, Discord sends the bot empty messages and detection can't work)
4. **General Information** → copy the **Application ID**

## 2. Invite it to a test server
```bash
python invite.py <APPLICATION_ID>
```
Open the printed link, pick a server you own/manage, Authorize.
Permissions asked: view channel, send messages, embed links, read history. Nothing else.

## 3. Run it
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
cp .env.example .env     # paste your token after DISCORD_TOKEN=
python -m verix
```
You should see `VERIX is online as VERIX#...`.

## 4. Test in Discord
- `!verix ping`
- `!verix check free nitro at discord-nitro.xyz` → risk 3/3
- Post `free robux claim at roblox-free.xyz` as a normal message → VERIX replies with a warning
- Post a normal message with https://discord.com → silence (correct)
- `!verix stats`

## Optional: mod alert channel
Make a private `#verix-alerts` channel, right-click → Copy Channel ID
(Developer Mode on in Discord settings), set `DISCORD_ALERT_CHANNEL_ID=` in `.env`, restart.
Risk-3 detections then also post there with a jump link.

## Rules VERIX follows
Servers only (no DMs), ignores other bots, never bans/deletes/accuses,
detections stored locally in `data/verix.db`, cloud AI off by default.
